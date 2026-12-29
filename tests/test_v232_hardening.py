"""
Hardening unit tests for SchemaFirst:
  1. Wired max_scan_rows -> SKIPPED_LARGE_TABLE with zero score penalty
  2. Non-destructive dbt staging codegen (dates, negatives, NHS numbers)
  3. P0/P1/P2 counters include CRITICAL column flaws and real dangling FKs
  4. Five zero-scan PostgreSQL pg_catalog upgrade checks
"""
from __future__ import annotations

import sqlite3
from unittest.mock import MagicMock

from jinja2 import Environment, FileSystemLoader

import codegen
import profiler


def test_wired_max_scan_rows_preserves_skipped_large_table_and_no_penalty(tmp_path):
    db_path = tmp_path / "fk_skip.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY)")
    conn.execute(
        "CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parents(id))"
    )
    conn.executemany("INSERT INTO parents VALUES (?)", [(i,) for i in range(1, 21)])
    conn.executemany("INSERT INTO children VALUES (?, ?)", [(i, i) for i in range(1, 21)])
    conn.commit()
    conn.close()

    profile = profiler.run_profile(
        f"sqlite:///{db_path}",
        out_path=None,
        max_scan_rows=5,  # 20 rows > 5 -> must skip FK orphan scan
    )

    edges = profile["topology"]["edges"]
    assert any(e["status"] == "SKIPPED_LARGE_TABLE" for e in edges)
    assert profile["executive_summary"]["blocker_counts"]["referential_integrity_failures"] == 0
    assert profile["tables"]["children"]["table_readiness_score"] == 100

    # Must also render HTML dossier without TypeError on orphan_row_count=None
    import reportgen

    html_out = tmp_path / "report.html"
    reportgen.generate_dossier(profile, str(html_out))
    html = html_out.read_text(encoding="utf-8")
    assert "SKIPPED_LARGE_TABLE" in html


def test_non_destructive_dbt_codegen_preserves_dates_negatives_and_nhs():
    env = Environment(loader=FileSystemLoader("templates"), autoescape=False)
    table_profile = {
        "columns": {
            "event_date": {
                "declared_type": "TEXT",
                "flaws": [{"flaw_id": "mixed_date_locales", "severity": "MEDIUM"}],
            },
            "balance": {
                "declared_type": "INTEGER",
                "flaws": [{"flaw_id": "negative_unsigned_field", "severity": "MEDIUM"}],
            },
            "notes": {
                "declared_type": "TEXT",
                "flaws": [{"flaw_id": "shadow_nhs_number", "severity": "CRITICAL"}],
            },
        }
    }

    for dialect in ("postgresql", "sqlite"):
        sql = codegen.generate_dbt_staging_sql("orders", table_profile, env, dialect=dialect)
        # Dates: no silent ELSE NULL wipe, and companion parse flag emitted
        assert "ELSE NULL END" not in sql
        assert '"event_date_parse_flag"' in sql
        # Negatives: no < 0 THEN NULL wipe, and companion negative flag emitted
        assert "< 0 THEN NULL" not in sql
        assert '"balance_is_negative"' in sql
        # NHS: no blind regex redaction without Modulus-11
        assert "[REDACTED_NHS]" not in sql
        assert "Modulus-11" in sql


def test_p0_counter_increments_on_critical_column_flaws_and_caps_score():
    tables_profile = {
        "users": {
            "dms_blockers": [],
            "dangling_fk_findings": [
                {"status": "SKIPPED_LARGE_TABLE", "orphan_row_count": 0},
                {"status": "ORPHANED_RECORDS_DETECTED", "orphan_row_count": 3},
            ],
            "columns": {
                "notes": {
                    "flaws": [
                        {
                            "flaw_id": "shadow_uk_nino",
                            "category": "shadow_pii_exposures",
                            "severity": "CRITICAL",
                        }
                    ]
                }
            },
        },
        # Many clean tables to verify P0 cap still holds
        **{
            f"lookup_{i}": {
                "dms_blockers": [],
                "dangling_fk_findings": [],
                "columns": {},
            }
            for i in range(10)
        },
    }
    score, _grade, _hours, counts = profiler.calculate_readiness_scores(
        tables_profile, has_fk_cycles=False, rules={}
    )
    assert counts["p0_blockers"] == 1
    assert counts["p1_high"] == 1  # only the real ORPHANED_RECORDS_DETECTED FK
    assert counts["referential_integrity_failures"] == 1
    assert score <= 79


def test_pg_upgrade_catalog_checks_mocked_postgres_and_sqlite(tmp_path):
    # SQLite returns applicable=False
    db_path = tmp_path / "lite.db"
    sqlite3.connect(db_path).close()
    lite_engine = profiler.sa.create_engine(f"sqlite:///{db_path}")
    lite_res = profiler.check_pg_upgrade_catalog(lite_engine)
    lite_engine.dispose()
    assert lite_res["applicable"] is False

    # Mocked PostgreSQL engine returning all 5 catalog checks
    mock_engine = MagicMock()
    mock_engine.dialect.name = "postgresql"

    def _exec(stmt, params=None):
        sql = str(stmt)
        res = MagicMock()
        if "datcollversion" in sql:
            res.fetchone.return_value = ("appdb", "en_US.UTF-8", "2.31", "2.36")
        elif "pg_extension" in sql:
            res.fetchall.return_value = [("pg_stat_statements", "1.9"), ("uuid-ossp", "1.1")]
        elif "SHOW wal_level" in sql:
            res.scalar.return_value = "replica"
        elif "relreplident" in sql:
            res.fetchall.return_value = [("audit_events", "d")]
        elif "relpersistence = 'u'" in sql:
            res.fetchall.return_value = [("scratch_cache",)]
        elif "pg_sequences" in sql:
            res.fetchall.return_value = [("public", "orders_id_seq", 1_900_000_000)]
        return res

    mock_conn = MagicMock()
    mock_conn.execute.side_effect = _exec
    mock_engine.connect.return_value.__enter__.return_value = mock_conn

    pg_res = profiler.check_pg_upgrade_catalog(mock_engine)
    assert pg_res["applicable"] is True
    assert pg_res["collation_drift"]["status"] == "DRIFT_DETECTED"
    assert len(pg_res["extensions"]) == 2
    assert pg_res["logical_replication"]["wal_level"] == "replica"
    assert pg_res["logical_replication"]["tables_missing_pk_default_replica_identity"] == ["audit_events"]
    assert pg_res["unlogged_tables"] == ["scratch_cache"]
    assert len(pg_res["int4_sequence_saturation"]) == 1
    assert pg_res["int4_sequence_saturation"][0]["pct_used"] > 80.0


def test_run_profile_handles_none_row_count_estimate(tmp_path, monkeypatch):
    """Un-analyzed PostgreSQL tables return row_count_estimate=None (reltuples=-1) and must not crash."""
    db_path = tmp_path / "unanalyzed.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'a')")
    conn.commit()
    conn.close()

    monkeypatch.setattr(profiler, "get_table_row_count", lambda *args, **kwargs: None)
    profile = profiler.run_profile(f"sqlite:///{db_path}", out_path=None)
    assert profile["tables"]["items"]["row_count_estimate"] is None
    assert profile["tables"]["items"]["is_sampled"] is False

