"""
tests/test_v230_invariants.py
=============================
Blind formal invariant verification suite for SchemaFirst v2.3.0.
"""
import json
import os
import re
import sqlite3
from pathlib import Path

import pytest
import yaml

import codegen
import flaw_catalog
import profiler
import reportgen
import seed_dirty_gov_db


def _strip_sql_comments(sql: str) -> str:
    """Remove -- line comments and /* ... */ block comments to detect empty chunks."""
    no_block = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    lines = [re.sub(r"--.*$", "", line) for line in no_block.splitlines()]
    return "\n".join(lines).strip()


def _split_sql_statements(sql: str) -> list[str]:
    """Split a SQL script on semicolons and return non-empty, non-comment statements."""
    statements: list[str] = []
    for chunk in sql.split(";"):
        if _strip_sql_comments(chunk):
            statements.append(chunk.strip())
    return statements


def _substitute_dbt_source(sql: str) -> str:
    """Replace dbt {{ source('...', '<table>') }} macros with quoted table identifiers."""
    return re.sub(
        r"\{\{\s*source\(\s*['\"][^'\"]+['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\)\s*\}\}",
        r'"\1"',
        sql,
    )


# ---------------------------------------------------------------------------
# Group 1: SQLite Runtime Execution Invariant (Issue #1)
# ---------------------------------------------------------------------------


def test_sqlite_runtime_execution_invariant(tmp_path: Path):
    db_path = tmp_path / "dirty_gov.db"
    profile_path = tmp_path / "profile.json"
    out_dir = tmp_path / "dbt_out"

    seed_dirty_gov_db.seed_database(str(db_path))
    profiler.run_profile(f"sqlite:///{db_path}", out_path=str(profile_path))
    codegen.compile_dbt_package(profile_path=str(profile_path), out_dir=str(out_dir))

    # dbt_project.yml must exist and parse as valid YAML with name and model-paths
    dbt_project_yml = out_dir / "dbt_project.yml"
    assert dbt_project_yml.exists(), "dbt_project.yml must be generated"
    parsed_project = yaml.safe_load(dbt_project_yml.read_text(encoding="utf-8"))
    assert isinstance(parsed_project, dict)
    assert parsed_project.get("name")
    assert parsed_project.get("model-paths")

    # Execute 100% of generated diagnostics/*.sql against SQLite
    diag_files = sorted((out_dir / "diagnostics").glob("*.sql"))
    assert len(diag_files) > 0, "Expected at least one diagnostic SQL file"

    # Execute 100% of generated models/staging/stg_*.sql against SQLite
    stg_files = sorted((out_dir / "models" / "staging").glob("stg_*.sql"))
    assert len(stg_files) > 0, "Expected at least one staging model SQL file"

    conn = sqlite3.connect(str(db_path))
    try:
        for diag_file in diag_files:
            raw_sql = diag_file.read_text(encoding="utf-8")
            stmts = _split_sql_statements(raw_sql)
            for idx, stmt in enumerate(stmts):
                try:
                    conn.execute(stmt).fetchall()
                except sqlite3.Error as exc:
                    pytest.fail(
                        f"Diagnostic SQL failed on SQLite ({diag_file.name} stmt #{idx + 1}): {exc}\nSQL:\n{stmt}"
                    )

        for stg_file in stg_files:
            raw_sql = stg_file.read_text(encoding="utf-8")
            exec_sql = _substitute_dbt_source(raw_sql)
            stmts = _split_sql_statements(exec_sql)
            assert len(stmts) > 0, f"Staging model {stg_file.name} had no executable SQL"
            for idx, stmt in enumerate(stmts):
                try:
                    conn.execute(stmt).fetchall()
                except sqlite3.Error as exc:
                    pytest.fail(
                        f"Staging model failed on SQLite ({stg_file.name} stmt #{idx + 1}): {exc}\nSQL:\n{stmt}"
                    )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Group 2: PostgreSQL Dialect & Runtime Invariant (Issue #1)
# ---------------------------------------------------------------------------


def test_postgres_null_byte_poison_forbids_chr0():
    artifacts = flaw_catalog.build_remediation_artifacts(
        "postgres_null_byte_poison",
        "legacy_notes",
        "citizens",
        dialect="postgresql",
    )
    assert "CHR(0)" not in artifacts["dbt_sql_expr"].upper()
    assert "CHR(0)" not in artifacts["diagnostic_sql"].upper()

    compiled, _, _ = codegen.compile_column_sql(
        "legacy_notes",
        {"flaws": [{"flaw_id": "postgres_null_byte_poison"}], "type": "TEXT"},
        dialect="postgresql",
    )
    assert "CHR(0)" not in compiled.upper()


def test_postgres_money_column_casts_text_before_regexp_or_to_numeric():
    compiled, _, _ = codegen.compile_column_sql(
        "amount_due",
        {
            "flaws": [
                {"flaw_id": "text_currency"},
                {"flaw_id": "legacy_proprietary_datatype"},
            ],
            "type": "MONEY",
        },
        dialect="postgresql",
    )
    upper = compiled.upper()
    if "REGEXP_REPLACE" in upper:
        assert "::TEXT" in upper or "AS TEXT" in upper, (
            f"MONEY column must cast to text before REGEXP_REPLACE on PostgreSQL: {compiled}"
        )
    else:
        assert "NUMERIC" in upper, (
            f"MONEY column must cast to numeric or ::text before REGEXP_REPLACE on PostgreSQL: {compiled}"
        )


def test_postgres_negative_unsigned_text_col_casts_before_comparison():
    from jinja2 import Environment, FileSystemLoader

    env = Environment(loader=FileSystemLoader("templates"), autoescape=False)
    stg_sql = codegen.generate_dbt_staging_sql(
        "t",
        {
            "columns": {
                "qty_text": {
                    "flaws": [{"flaw_id": "negative_unsigned_field"}],
                    "declared_type": "TEXT",
                }
            }
        },
        env,
        dialect="postgresql",
    )
    assert '"qty_text" < 0' not in stg_sql, (
        f"TEXT column must be cast to numeric before '< 0' on PostgreSQL: {stg_sql}"
    )
    assert "AS NUMERIC) < 0" in stg_sql
    assert '"qty_text_is_negative"' in stg_sql


def test_postgres_live_runtime_execution(tmp_path: Path):
    pg_url = os.environ.get("SCHEMAFIRST_TEST_PG_URL")
    if not pg_url:
        pytest.skip("SCHEMAFIRST_TEST_PG_URL is not set; skipping live PostgreSQL test")

    import psycopg
    from psycopg import sql as psql

    profile_path = tmp_path / "pg_profile.json"
    out_dir = tmp_path / "pg_dbt_out"

    profiler.run_profile(pg_url, out_path=str(profile_path))
    codegen.compile_dbt_package(profile_path=str(profile_path), out_dir=str(out_dir))

    pg_conninfo = pg_url.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(
        pg_conninfo,
        options="-c default_transaction_read_only=on -c statement_timeout=15000",
        autocommit=True,
    ) as conn:
        for diag_file in sorted((out_dir / "diagnostics").glob("*.sql")):
            for stmt in _split_sql_statements(diag_file.read_text(encoding="utf-8")):
                conn.execute(psql.SQL(stmt)).fetchall()

        for stg_file in sorted((out_dir / "models" / "staging").glob("stg_*.sql")):
            exec_sql = _substitute_dbt_source(stg_file.read_text(encoding="utf-8"))
            for stmt in _split_sql_statements(exec_sql):
                conn.execute(psql.SQL(stmt)).fetchall()


# ---------------------------------------------------------------------------
# Group 3: Shadow FK Soundness Invariant (Issue #2)
# ---------------------------------------------------------------------------


def test_shadow_fk_soundness_on_demo_db(tmp_path: Path):
    db_path = tmp_path / "demo_fk.db"
    profile_path = tmp_path / "profile.json"
    seed_dirty_gov_db.seed_database(str(db_path))
    profiler.run_profile(f"sqlite:///{db_path}", out_path=str(profile_path))

    profile = json.loads(profile_path.read_text(encoding="utf-8"))

    ct_fks = profile["tables"]["council_tax_accounts"]["inferred_fks"]
    collector_targets = [
        (fk["parent_table"], fk["parent_col"])
        for fk in ct_fks
        if fk["child_col"] == "collector_code"
    ]
    assert ("staff", "staff_code") in collector_targets
    assert ("case_correspondence", "handled_by_code") not in collector_targets

    audit_fks = profile["tables"]["legacy_audit_log"]["inferred_fks"]
    actor_targets = [
        (fk["parent_table"], fk["parent_col"])
        for fk in audit_fks
        if fk["child_col"] == "actor_code"
    ]
    assert ("staff", "staff_code") in actor_targets
    assert ("case_correspondence", "handled_by_code") not in actor_targets


def test_shadow_fk_no_false_positive_on_unrelated_tables(tmp_path: Path):
    db_path = tmp_path / "unrelated.db"
    profile_path = tmp_path / "profile.json"

    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE support_tickets (ticket_id INTEGER PRIMARY KEY, product_id INTEGER)")
    conn.executemany(
        "INSERT INTO customers (customer_id, name) VALUES (?, ?)",
        [(i, f"Customer {i}") for i in range(1, 6)],
    )
    conn.executemany(
        "INSERT INTO support_tickets (ticket_id, product_id) VALUES (?, ?)",
        [(i, i) for i in range(1, 6)],
    )
    conn.commit()
    conn.close()

    profiler.run_profile(f"sqlite:///{db_path}", out_path=str(profile_path))
    profile = json.loads(profile_path.read_text(encoding="utf-8"))

    all_inferred = [
        fk
        for tbl in profile["tables"].values()
        for fk in tbl.get("inferred_fks", [])
    ]
    assert all_inferred == [], f"Expected 0 inferred FKs on unrelated tables, got: {all_inferred}"


def test_shadow_fk_never_targets_non_pk_non_unique_column(tmp_path: Path):
    db_path = tmp_path / "non_unique_parent.db"
    profile_path = tmp_path / "profile.json"

    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE correspondence (id INTEGER PRIMARY KEY, handler_code TEXT)")
    conn.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY, handler_code TEXT)")
    # handler_code is neither PK nor unique in correspondence
    conn.executemany(
        "INSERT INTO correspondence (id, handler_code) VALUES (?, ?)",
        [(1, "STF-001"), (2, "STF-001"), (3, "STF-002"), (4, "STF-003")],
    )
    conn.executemany(
        "INSERT INTO audit_events (id, handler_code) VALUES (?, ?)",
        [(1, "STF-001"), (2, "STF-002"), (3, "STF-003")],
    )
    conn.commit()
    conn.close()

    profiler.run_profile(f"sqlite:///{db_path}", out_path=str(profile_path))
    profile = json.loads(profile_path.read_text(encoding="utf-8"))

    for tbl_name, tbl in profile["tables"].items():
        for fk in tbl.get("inferred_fks", []):
            assert not (fk["parent_table"] == "correspondence" and fk["parent_col"] == "handler_code"), (
                f"Non-PK, non-unique column correspondence.handler_code was chosen as FK parent for {tbl_name}: {fk}"
            )


# ---------------------------------------------------------------------------
# Group 4: Composite PK & Sampling Invariant (Issue #3)
# ---------------------------------------------------------------------------


def test_composite_pk_and_sampling_metadata(tmp_path: Path):
    db_path = tmp_path / "composite_pk.db"
    profile_path = tmp_path / "profile.json"
    out_dir = tmp_path / "dbt_out"

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE billing ("
        "tenant_id INTEGER, "
        "billing_month TEXT, "
        "amount REAL, "
        "PRIMARY KEY (tenant_id, billing_month))"
    )
    conn.executemany(
        "INSERT INTO billing (tenant_id, billing_month, amount) VALUES (?, ?, ?)",
        [
            (1, "2026-01", 10.0),
            (1, "2026-02", 20.0),
            (2, "2026-01", 30.0),
        ],
    )
    conn.commit()
    conn.close()

    profiler.run_profile(f"sqlite:///{db_path}", out_path=str(profile_path))
    codegen.compile_dbt_package(profile_path=str(profile_path), out_dir=str(out_dir))

    profile = json.loads(profile_path.read_text(encoding="utf-8"))

    # Sampling metadata contract
    assert "sample_limit" in profile["metadata"]
    billing_meta = profile["tables"]["billing"]
    assert "rows_sampled" in billing_meta
    assert "is_sampled" in billing_meta

    # Zero duplicate_key_values flaws on composite PK table
    for col_name, col_meta in billing_meta["columns"].items():
        flaw_ids = [f["flaw_id"] for f in col_meta.get("flaws", [])]
        assert "duplicate_key_values" not in flaw_ids, (
            f"Composite PK column billing.{col_name} must not trigger duplicate_key_values"
        )

    # src_legacy.yml must NOT emit per-column unique tests on tenant_id or billing_month
    src_yml_path = out_dir / "models" / "staging" / "src_legacy.yml"
    assert src_yml_path.exists()
    src_yml = yaml.safe_load(src_yml_path.read_text(encoding="utf-8"))
    billing_src = next(
        t
        for src in src_yml.get("sources", [])
        for t in src.get("tables", [])
        if t.get("name") == "billing"
    )
    for col in billing_src.get("columns", []):
        if col.get("name") in {"tenant_id", "billing_month"}:
            tests = col.get("tests", []) + col.get("data_tests", [])
            assert "unique" not in tests, (
                f"Composite PK column {col['name']} must not have a per-column unique test in src_legacy.yml"
            )


# ---------------------------------------------------------------------------
# Group 5: Detector Precision & Recall Invariant (Issue #4)
# ---------------------------------------------------------------------------


def test_shadow_nhs_number_finds_valid_after_invalid_10_digit_token():
    match = flaw_catalog.detect_shadow_nhs_number(
        ["Order ref 0123456788 - patient NHS 943 476 5919"],
        "notes",
    )
    assert match is not None
    assert match.flaw_id == "shadow_nhs_number"
    assert match.affected_count == 1


def test_control_chars_diagnostic_sql_excludes_whitespace():
    artifacts = flaw_catalog.build_remediation_artifacts(
        "control_chars",
        "body_text",
        "notes",
        dialect="postgresql",
    )
    diag_sql = artifacts["diagnostic_sql"]
    assert r"[\x01-\x1f]" not in diag_sql
    assert r"[\x01-\x08\x0b\x0c\x0e-\x1f]" in diag_sql


def test_detector_false_positive_guards():
    # LONGTEXT / LONGBLOB must NOT trigger legacy_proprietary_datatype
    for mysql_type in ("LONGTEXT", "LONGBLOB"):
        flaws = flaw_catalog.detect_column_flaws(
            values=["hello world", "sample body"],
            col_name="payload",
            declared_type=mysql_type,
            is_pk=False,
        )
        flaw_ids = [f["flaw_id"] for f in flaws]
        assert "legacy_proprietary_datatype" not in flaw_ids, (
            f"{mysql_type} must not trigger legacy_proprietary_datatype"
        )

    # generated_by / feedback must NOT trigger date / currency / unsigned false positives
    for col_name, sample_vals in (
        ("generated_by", ["system_cron", "admin_user", "batch_worker"]),
        ("feedback", ["Good service", "No issues reported", "Fast turnaround"]),
    ):
        flaws = flaw_catalog.detect_column_flaws(
            values=sample_vals,
            col_name=col_name,
            declared_type="TEXT",
            is_pk=False,
        )
        flaw_ids = {f["flaw_id"] for f in flaws}
        forbidden = {
            "impossible_or_sentinel_date",
            "mixed_date_locales",
            "text_currency",
            "negative_unsigned_field",
        }
        assert flaw_ids.isdisjoint(forbidden), (
            f"Column '{col_name}' triggered false-positive flaws: {flaw_ids & forbidden}"
        )


# ---------------------------------------------------------------------------
# Group 6: Security, rules.yaml, Version & Path A Hook Invariant (Issue #5 + v2.3.0)
# ---------------------------------------------------------------------------


def test_reflect_schema_missing_sqlite_raises_without_creating_file(tmp_path: Path):
    missing_db = tmp_path / "definitely_does_not_exist_v230.db"
    assert not missing_db.exists()

    with pytest.raises(FileNotFoundError):
        profiler.reflect_schema(f"sqlite:///{missing_db}")

    assert not missing_db.exists(), "reflect_schema must not create a missing SQLite file on disk"


def test_mask_db_url_redacts_password_and_sslpassword_preserving_sslmode():
    url = "postgresql+psycopg://u:secretpass@host:5432/db?sslpassword=SUPER_SECRET&sslmode=require"
    masked = profiler.mask_db_url(url)
    assert "secretpass" not in masked
    assert "SUPER_SECRET" not in masked
    assert "sslmode=require" in masked


def test_whitespace_padded_keys_fires_on_fk_column():
    flaws = flaw_catalog.detect_column_flaws(
        values=["  STF-001  ", "STF-002", "STF-003 "],
        col_name="officer_code",
        declared_type="TEXT",
        is_pk=False,
        is_fk=True,
    )
    flaw_ids = [f["flaw_id"] for f in flaws]
    assert "whitespace_padded_keys" in flaw_ids


def test_reportgen_default_branding_and_pyproject_version():
    assert "oranmcclintock10@gmail.com" in reportgen.DEFAULT_BRANDING["brand_footer"]

    repo_root = Path(__file__).resolve().parent.parent
    pyproject_text = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "2.3.4"' in pyproject_text
