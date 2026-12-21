"""Invariant & unit tests for the 3-tier PostgreSQL forward-testing benchmark."""

import random
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from benchmarks import pg_forward_test as pft  # noqa: E402


def test_fuzzer_determinism_and_chaos_features():
    """Same (seed, idx) must produce identical DDL with exotic types & quoted identifiers."""
    name1, ddl1, schema1 = pft.generate_fuzzed_schema(random.Random(42), 1)
    name2, ddl2, schema2 = pft.generate_fuzzed_schema(random.Random(42), 1)

    assert name1 == name2 == "chaos_1"
    assert schema1 == schema2 == "fuzz_ns_1"
    assert ddl1 == ddl2
    for expected in (
        '"user"',
        '"order"',
        '"Order-ID"',
        '"First Name"',
        "INTERVAL",
        "INT4RANGE",
        "CIDR",
        "MACADDR",
        "XML",
        "BIT VARYING(16)",
        "GENERATED ALWAYS AS",
        "CREATE VIEW",
        "CREATE MATERIALIZED VIEW",
        "empty_staging",
    ):
        assert expected in ddl1, f"Missing chaos feature {expected!r} in fuzzed DDL"


def test_oss_sanitizer_preserves_ddl_and_logs_skipped():
    """Sanitizer must never strip CREATE TABLE/VIEW/INDEX and must log all stripped lines."""
    sample = "\n".join([
        "CREATE EXTENSION IF NOT EXISTS pg_trgm;",
        "CREATE EXTENSION IF NOT EXISTS postgis;",
        "SET transaction_timeout = 0;",
        "ALTER TABLE public.users OWNER TO prod_admin;",
        "GRANT ALL ON TABLE public.users TO app_role;",
        r"\restrict abc123",
        "CREATE TABLE public.users (id SERIAL PRIMARY KEY, name TEXT);",
        "CREATE INDEX idx_users_name ON public.users (name);",
        "CREATE VIEW public.v_users AS SELECT id FROM public.users;",
    ])
    sanitized, skipped = pft.sanitize_oss_sql_dump(sample)

    assert "CREATE EXTENSION IF NOT EXISTS pg_trgm;" in sanitized
    assert "CREATE TABLE public.users" in sanitized
    assert "CREATE INDEX idx_users_name" in sanitized
    assert "CREATE VIEW public.v_users" in sanitized
    assert len(skipped) == 5
    assert any("postgis" in s for s in skipped)
    assert any("transaction_timeout" in s for s in skipped)


def test_scorecard_accounting_invariants():
    """Scorecard must separate load/audit/sql errors and never report 100% SQL when errors exist."""
    results = [
        {
            "tier": "oss_production",
            "status": "LOAD_ERROR",
            "diag_passed": 0,
            "diag_total": 0,
            "stg_passed": 0,
            "stg_total": 0,
            "load_errors": ["missing ext"],
            "audit_errors": [],
            "sql_exec_errors": [],
        },
        {
            "tier": "oss_production",
            "status": "PASS",
            "diag_passed": 5,
            "diag_total": 5,
            "stg_passed": 3,
            "stg_total": 3,
            "load_errors": [],
            "audit_errors": [],
            "sql_exec_errors": [],
        },
        {
            "tier": "chaos_fuzzer",
            "status": "SQL_EXEC_ERROR",
            "diag_passed": 4,
            "diag_total": 5,
            "stg_passed": 2,
            "stg_total": 2,
            "load_errors": [],
            "audit_errors": [],
            "sql_exec_errors": ["bad cast"],
        },
    ]
    tiers = pft.compute_tier_scorecard(results)

    oss = tiers["oss_production"]
    assert oss["schemas_passed"] <= oss["schemas_audited"] <= oss["schemas_loaded"] <= oss["schemas_total"]
    assert oss["load_errors_count"] == 1
    assert oss["load_success_rate_pct"] == 50.0
    assert oss["sql_success_rate_pct"] == 100.0

    chaos = tiers["chaos_fuzzer"]
    assert chaos["sql_exec_errors_count"] == 1
    assert chaos["sql_success_rate_pct"] < 100.0
