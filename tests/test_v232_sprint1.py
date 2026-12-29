"""Sprint 1 (v2.3.2) unit tests: prod DB safety, credential/perimeter leaks, and scoring integrity."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import sqlalchemy as sa

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import cli  # noqa: E402
import profiler  # noqa: E402


def test_mask_db_url_strict_query_allowlist_and_host_redaction():
    url = (
        "postgresql+psycopg://admin:SuperSecret@prod-db.internal:5432/billing_prod"
        "?sslmode=require&application_name=sf&connect_timeout=5"
        "&sslkey=/etc/ssl/priv.key&sslpassword=KEYPASS&custom_secret=XYZ"
    )
    masked = profiler.mask_db_url(url)
    # Secrets & unknown query params must be redacted
    assert "SuperSecret" not in masked
    assert "KEYPASS" not in masked
    assert "priv.key" not in masked
    assert "XYZ" not in masked
    # Safe allowlisted query params preserved
    assert "sslmode=require" in masked
    assert "application_name=sf" in masked
    assert "connect_timeout=5" in masked

    # Default redact_target=True strips internal hostname, DB name, and username
    redacted_target = profiler.mask_db_url(url, redact_target=True)
    assert "prod-db.internal" not in redacted_target
    assert "billing_prod" not in redacted_target
    assert "admin" not in redacted_target
    assert "postgresql" in redacted_target


def test_check_dangling_fks_skips_large_table_without_false_healthy(tmp_path: Path):
    db_path = tmp_path / "fk_large.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
    conn.execute("CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER)")
    conn.execute("INSERT INTO parent VALUES (1)")
    conn.execute("INSERT INTO child VALUES (1, 999)")
    conn.commit()
    conn.close()

    engine, _, metadata = profiler.reflect_schema(f"sqlite:///{db_path}")
    try:
        finding = profiler.check_dangling_fks(
            engine,
            metadata,
            "child",
            "parent_id",
            "parent",
            "id",
            child_row_count=2_000_000,
            parent_row_count=100,
            max_scan_rows=500_000,
        )
        assert finding is not None
        assert finding["status"] == "SKIPPED_LARGE_TABLE"
        assert finding["orphan_row_count"] is None
    finally:
        engine.dispose()


def test_check_dangling_fks_timeout_returns_skipped_timeout(tmp_path: Path):
    db_path = tmp_path / "fk_timeout.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
    conn.execute("CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER)")
    conn.commit()
    conn.close()

    engine, _, metadata = profiler.reflect_schema(f"sqlite:///{db_path}")
    try:
        # Simulate statement_timeout / SQLAlchemyError on execute
        mock_engine = MagicMock()
        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.execute.side_effect = sa.exc.OperationalError("SELECT 1", {}, Exception("statement timeout"))
        mock_engine.connect.return_value = mock_conn

        finding = profiler.check_dangling_fks(
            mock_engine,
            metadata,
            "child",
            "parent_id",
            "parent",
            "id",
        )
        assert finding is not None
        assert finding["status"] == "SKIPPED_TIMEOUT"
        assert finding["orphan_row_count"] is None
    finally:
        engine.dispose()


def test_pg_get_table_row_count_never_falls_back_to_count_star_when_reltuples_neg1():
    mock_engine = MagicMock()
    mock_engine.dialect.name = "postgresql"
    mock_conn = MagicMock()
    mock_conn.__enter__.return_value = mock_conn
    # reltuples = -1, relkind = 'r'
    mock_conn.execute.return_value.fetchone.return_value = (-1, "r")
    mock_engine.connect.return_value = mock_conn

    metadata = sa.MetaData()
    est = profiler.get_table_row_count(mock_engine, metadata, "huge_table")
    assert est == -1
    # Must only have executed the catalog query, never COUNT(*)
    assert mock_conn.execute.call_count == 1


def test_profile_column_preserves_timestamptz_and_varchar_length():
    col_tz, _ = profiler.profile_column(
        table_name="events",
        col_name="created_at",
        declared_type="TIMESTAMPTZ",
        nullable=False,
        is_pk=False,
        sample_rows_list=[{"created_at": "2026-12-29T10:00:00+00:00"}],
        rules={},
    )
    assert col_tz["recommended_target_type"] == "TIMESTAMPTZ"

    col_vc, _ = profiler.profile_column(
        table_name="users",
        col_name="country_code",
        declared_type="VARCHAR(2)",
        nullable=False,
        is_pk=False,
        sample_rows_list=[{"country_code": "GB"}],
        rules={},
    )
    assert col_vc["recommended_target_type"] == "VARCHAR(2)"


def test_sequence_lag_penalizes_score_and_p0_worst_table_cap():
    # 10 clean tables + 1 broken table + 2 lagging sequences
    tables_profile = {
        f"lookup_{i}": {
            "table_readiness_score": 100,
            "dms_blockers": [],
            "dangling_fk_findings": [],
            "columns": {},
        }
        for i in range(10)
    }
    tables_profile["core_orders"] = {
        "table_readiness_score": 100,
        "dms_blockers": [{"blocker_id": "missing_primary_key_for_cdc", "severity": "CRITICAL"}],
        "dangling_fk_findings": [],
        "columns": {},
    }
    seq_lags = [
        {"table": "core_orders", "column": "id", "severity": "HIGH", "lag": 50},
        {"table": "invoices", "column": "id", "severity": "HIGH", "lag": 12},
    ]

    score_no_lag, _, _, _ = profiler.calculate_readiness_scores(
        {k: dict(v) for k, v in tables_profile.items()}, False, {}, sequence_lag_findings=[]
    )
    score_with_lag, grade, _, blocker_counts = profiler.calculate_readiness_scores(
        {k: dict(v) for k, v in tables_profile.items()}, False, {}, sequence_lag_findings=seq_lags
    )
    assert score_with_lag < score_no_lag
    assert blocker_counts["p0_blockers"] >= 3  # 1 CRITICAL DMS + 2 lagged sequences
    # P0 blockers must cap grade so clean lookup tables cannot dilute into Low Risk
    assert grade != "Low Risk"


def test_cli_env_var_db_url_and_label_and_traceback_scrubbing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    db_path = tmp_path / "env_test.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO t VALUES (1, 'ok')")
    conn.commit()
    conn.close()

    out_dir = tmp_path / "out"
    monkeypatch.setenv("SCHEMAFIRST_DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setattr(
        sys,
        "argv",
        ["schemafirst", "audit", "--out-dir", str(out_dir), "--label", "staging-billing-pg14"],
    )
    cli.main()
    profile_text = (out_dir / "profile.json").read_text(encoding="utf-8")
    html_text = (out_dir / "migration_readiness_report.html").read_text(encoding="utf-8")
    assert "staging-billing-pg14" in profile_text
    assert "staging-billing-pg14" in html_text
    assert str(db_path) not in profile_text

    # Traceback scrubbing on failed connection
    secret_url = "postgresql+psycopg://u:UltraSecret99@internal.corp:5432/prod"
    monkeypatch.setenv("SCHEMAFIRST_DB_URL", secret_url)
    monkeypatch.setattr(sys, "argv", ["schemafirst", "audit", "--out-dir", str(tmp_path / "out2")])
    with pytest.raises(SystemExit):
        cli.main()
    captured = capsys.readouterr()
    assert "UltraSecret99" not in captured.err
    assert "UltraSecret99" not in captured.out
