#!/usr/bin/env python3
"""
2-Tier PostgreSQL Forward-Testing & SQL Success-Rate Benchmark for SchemaFirst.

Tier A: 10 curated real-world / realistic PostgreSQL schemas (Pagila, Northwind,
        Chinook, DellStore e-commerce, Gitea forge, Discourse non-public schema,
        Cal.com scheduling, SaaS partitioned/ENUM, Finance ledger, Dirty Legacy).
Tier B: N seeded dynamically fuzzed PostgreSQL schemas with randomized types,
        composite PKs, non-public schemas, and adversarial dirty cell values.

Executes 100% of generated `diagnostics/*.sql` and substituted `stg_*.sql` live
against PostgreSQL 14 and PostgreSQL 16 (read-only) and writes a JSON scorecard.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql as psql

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import codegen  # noqa: E402
import profiler  # noqa: E402
import reportgen  # noqa: E402

CACHE_DIR = REPO_ROOT / "benchmarks" / ".cache"

PUBLIC_SQL_URLS = {
    "pagila": "https://raw.githubusercontent.com/devrimgunduz/pagila/master/pagila-schema.sql",
    "northwind": "https://raw.githubusercontent.com/pthom/northwind_psql/master/northwind.sql",
    "chinook": "https://raw.githubusercontent.com/lerocha/chinook-database/master/ChinookDatabase/DataSources/Chinook_PostgreSql.sql",
}

CURATED_DDL: dict[str, tuple[str, str | None]] = {
    "dellstore_ecom": (
        """
        CREATE TABLE customers (
            customerid SERIAL PRIMARY KEY,
            firstname VARCHAR(50) NOT NULL,
            lastname VARCHAR(50) NOT NULL,
            email VARCHAR(100),
            creditcard VARCHAR(50),
            income INTEGER
        );
        CREATE TABLE products (
            prod_id SERIAL PRIMARY KEY,
            category INTEGER NOT NULL,
            title VARCHAR(100) NOT NULL,
            price NUMERIC(12, 2) NOT NULL
        );
        CREATE TABLE orders (
            orderid SERIAL PRIMARY KEY,
            orderdate DATE NOT NULL,
            customerid INTEGER REFERENCES customers(customerid),
            netamount NUMERIC(12, 2) NOT NULL,
            tax NUMERIC(12, 2) NOT NULL,
            totalamount NUMERIC(12, 2) NOT NULL
        );
        CREATE TABLE orderlines (
            orderlineid INTEGER NOT NULL,
            orderid INTEGER NOT NULL REFERENCES orders(orderid),
            prod_id INTEGER NOT NULL REFERENCES products(prod_id),
            quantity SMALLINT NOT NULL,
            PRIMARY KEY (orderid, orderlineid)
        );
        INSERT INTO customers (firstname, lastname, email, creditcard, income) VALUES
          ('Jane', 'Doe', 'jane@example.com', '4111-xxxx-1111', 65000),
          ('John', 'Roe', 'john@example.com', '5500-xxxx-0004', 82000);
        INSERT INTO products (category, title, price) VALUES
          (1, 'Database Internals', 49.99),
          (2, 'PostgreSQL High Availability', 39.50);
        INSERT INTO orders (orderdate, customerid, netamount, tax, totalamount) VALUES
          ('2026-11-01', 1, 49.99, 10.00, 59.99),
          ('2026-11-02', 2, 39.50, 7.90, 47.40);
        INSERT INTO orderlines VALUES (1, 1, 1, 1), (1, 2, 2, 1);
        """,
        None,
    ),
    "gitea_forge": (
        """
        CREATE TABLE repository (
            id BIGSERIAL PRIMARY KEY,
            owner_id BIGINT NOT NULL,
            name VARCHAR(255) NOT NULL,
            description TEXT,
            avatar BYTEA,
            is_private BOOLEAN DEFAULT FALSE,
            num_stars INTEGER DEFAULT 0,
            created_unix BIGINT
        );
        CREATE TABLE issue (
            id BIGSERIAL PRIMARY KEY,
            repo_id BIGINT NOT NULL REFERENCES repository(id),
            index BIGINT NOT NULL,
            name VARCHAR(255),
            content TEXT,
            is_closed BOOLEAN DEFAULT FALSE
        );
        CREATE TABLE issue_label (
            issue_id BIGINT NOT NULL REFERENCES issue(id),
            label_id BIGINT NOT NULL,
            PRIMARY KEY (issue_id, label_id)
        );
        INSERT INTO repository (owner_id, name, description, avatar, num_stars, created_unix) VALUES
          (1, 'schemafirst', 'Read-only schema auditor', E'\\\\x89504e47', 42, 1700000000),
          (2, 'quotanap', 'Quota-aware agent harness', E'\\\\xdeadbeef', 10, 1700000100);
        INSERT INTO issue (repo_id, index, name, content, is_closed) VALUES
          (1, 1, 'Dialect SQL', 'Fix CHR(0) and MONEY casts', TRUE),
          (1, 2, 'Shadow FKs', 'Restrict parent candidates to PK/UNIQUE', TRUE);
        INSERT INTO issue_label VALUES (1, 10), (1, 20), (2, 10);
        """,
        None,
    ),
    "discourse_forum": (
        """
        CREATE SCHEMA IF NOT EXISTS app_forum;
        CREATE TABLE app_forum.users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(60) UNIQUE NOT NULL,
            email VARCHAR(255),
            ip_address INET,
            meta JSONB,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        CREATE TABLE app_forum.topics (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES app_forum.users(id),
            title VARCHAR(255) NOT NULL,
            views INTEGER DEFAULT 0,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        CREATE TABLE app_forum.posts (
            id SERIAL PRIMARY KEY,
            topic_id INTEGER REFERENCES app_forum.topics(id),
            user_id INTEGER REFERENCES app_forum.users(id),
            post_number INTEGER NOT NULL,
            raw TEXT,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        INSERT INTO app_forum.users (username, email, ip_address, meta) VALUES
          ('alice', 'alice@example.com', '192.168.1.10', '{"trust_level": 3}'::jsonb),
          ('bob', 'bob@example.com', '10.0.0.5', '{"trust_level": 1}'::jsonb);
        INSERT INTO app_forum.topics (user_id, title, views) VALUES
          (1, 'PG 14 to 17 upgrade notes', 120),
          (2, 'Sequence lag after COPY', 85);
        INSERT INTO app_forum.posts (topic_id, user_id, post_number, raw) VALUES
          (1, 1, 1, 'Watch out for missing PKs on Blue/Green logical replication.'),
          (2, 2, 1, 'Always run setval() after bulk COPY loads.');
        """,
        "app_forum",
    ),
    "calcom_scheduling": (
        """
        CREATE TABLE hosts (
            id UUID PRIMARY KEY,
            email VARCHAR(255) UNIQUE NOT NULL,
            timezone VARCHAR(64) NOT NULL,
            tags TEXT[],
            settings JSONB
        );
        CREATE TABLE bookings (
            id UUID PRIMARY KEY,
            host_id UUID REFERENCES hosts(id),
            attendee_email VARCHAR(255) NOT NULL,
            start_time TIMESTAMPTZ NOT NULL,
            end_time TIMESTAMPTZ NOT NULL,
            status VARCHAR(32) NOT NULL
        );
        INSERT INTO hosts VALUES
          ('11111111-1111-1111-1111-111111111111', 'host1@cal.test', 'Europe/London', ARRAY['eng','oncall'], '{"buffer": 15}'::jsonb),
          ('22222222-2222-2222-2222-222222222222', 'host2@cal.test', 'America/New_York', ARRAY['sales'], '{"buffer": 10}'::jsonb);
        INSERT INTO bookings VALUES
          ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'guest@example.com', '2026-12-22 10:00:00+00', '2026-12-22 10:30:00+00', 'ACCEPTED');
        """,
        None,
    ),
    "saas_partitioned": (
        """
        CREATE TYPE plan_tier AS ENUM ('free', 'pro', 'enterprise');
        CREATE TABLE tenants (
            tenant_id UUID PRIMARY KEY,
            slug VARCHAR(64) UNIQUE NOT NULL,
            tier plan_tier NOT NULL DEFAULT 'free',
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        CREATE TABLE audit_events (
            event_id BIGINT NOT NULL,
            tenant_id UUID NOT NULL,
            occurred_at DATE NOT NULL,
            payload JSONB,
            PRIMARY KEY (event_id, occurred_at)
        ) PARTITION BY RANGE (occurred_at);
        CREATE TABLE audit_events_2026 PARTITION OF audit_events
            FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
        INSERT INTO tenants VALUES
          ('33333333-3333-3333-3333-333333333333', 'acme', 'enterprise'),
          ('44444444-4444-4444-4444-444444444444', 'beta', 'pro');
        INSERT INTO audit_events VALUES
          (1, '33333333-3333-3333-3333-333333333333', '2026-06-15', '{"action":"login"}'::jsonb),
          (2, '44444444-4444-4444-4444-444444444444', '2026-09-20', '{"action":"export"}'::jsonb);
        """,
        None,
    ),
    "finance_ledger": (
        """
        CREATE TABLE accounts (
            account_code VARCHAR(20) PRIMARY KEY,
            account_name VARCHAR(100) NOT NULL,
            opening_balance MONEY NOT NULL,
            credit_limit NUMERIC(18, 4) NOT NULL,
            fx_rate DOUBLE PRECISION DEFAULT 1.0
        );
        CREATE TABLE ledger_entries (
            entry_id SERIAL PRIMARY KEY,
            account_code VARCHAR(20) REFERENCES accounts(account_code),
            posted_date TEXT,
            gross_amount TEXT,
            quantity_units TEXT,
            memo TEXT
        );
        INSERT INTO accounts VALUES
          ('ACC-100', 'Operating', '$10,000.00'::money, 50000.0000, 1.0),
          ('ACC-200', 'Payroll', '$2,500.50'::money, 25000.0000, 1.27);
        INSERT INTO ledger_entries (account_code, posted_date, gross_amount, quantity_units, memo) VALUES
          ('ACC-100', '2026-03-15', '$1,200.00', '10', 'Monthly invoice'),
          ('ACC-200', '15/03/2026', 'TBD', '-5', 'Adjustment pending');
        """,
        None,
    ),
    "dirty_legacy": (
        """
        CREATE TABLE staff (
            staff_code VARCHAR(20) PRIMARY KEY,
            full_name TEXT NOT NULL
        );
        INSERT INTO staff VALUES ('STF-001', 'Alice Smith'), ('STF-002', 'Bob Jones');

        CREATE TABLE legacy_claims (
            claim_id SERIAL PRIMARY KEY,
            officer_code VARCHAR(20),
            amount_due MONEY,
            assessment_date TEXT,
            dob_str TEXT,
            arrears_text TEXT,
            raw_blob BYTEA,
            notes TEXT
        );
        INSERT INTO legacy_claims (claim_id, officer_code, amount_due, assessment_date, dob_str, arrears_text, raw_blob, notes) VALUES
          (10, 'STF-001', '$1,250.50'::money, '29/03/2023', '1990-02-30', '-15', E'\\\\x010203', 'Patient NHS 943 476 5919 with mojibake Roofâ€™s'),
          (11, 'STF-002', '$400.00'::money, '2023-03-29', '1900-01-01', 'TBD - see notes', E'\\\\x040506', 'NINO QQ 12 34 56 C ref'),
          (12, 'STF-999', '$0.00'::money, '1900-01-01', '1985-06-15', '25', E'\\\\x070809', 'Dr. Smith routine note');

        CREATE TABLE billing_composite (
            tenant_id INTEGER NOT NULL,
            billing_month VARCHAR(7) NOT NULL,
            amount NUMERIC(10, 2),
            PRIMARY KEY (tenant_id, billing_month)
        );
        INSERT INTO billing_composite VALUES (1, '2026-01', 100.00), (1, '2026-02', 120.00), (2, '2026-01', 90.00);
        """,
        None,
    ),
}


def generate_fuzzed_schema(rng: random.Random, idx: int) -> tuple[str, str, str | None]:
    """Generate a deterministic, randomized adversarial PostgreSQL schema."""
    use_custom_schema = (idx % 2 == 1)
    schema_name = f"fuzz_ns_{idx}" if use_custom_schema else None
    prefix = f'"{schema_name}".' if schema_name else ""

    ddl_parts: list[str] = []
    if schema_name:
        ddl_parts.append(f'CREATE SCHEMA IF NOT EXISTS "{schema_name}";')

    # Parent table
    ddl_parts.append(
        f"""
        CREATE TABLE {prefix}ref_entities (
            entity_code VARCHAR(24) PRIMARY KEY,
            label TEXT NOT NULL,
            meta JSONB
        );
        INSERT INTO {prefix}ref_entities VALUES
          ('ENT-001', 'Alpha', '{{"v": 1}}'::jsonb),
          ('ENT-002', 'Beta', '{{"v": 2}}'::jsonb);
        """
    )

    # Randomized dirty table
    dirty_dates = ["'1990-02-30'", "'29/03/2023'", "'2023-03-29'", "'1900-01-01'", "'not-a-date'"]
    dirty_money = ["'$1,234.56'::money", "'$0.00'::money", "'$99.95'::money"]
    dirty_nums = ["'-42'", "'TBD'", "'Dr. Jones'", "'100.50'", "'---'", "'.'"]
    dirty_notes = [
        "'Patient NHS 943 476 5919'",
        "'Ref NINO QQ 12 34 56 C'",
        "'Mojibake Roofâ€™s cafeÃ©'",
        "'Plain note\nwith newline\tand tab'",
        "'Normal record 1234567890'",
    ]

    use_composite = rng.choice([True, False])
    pk_clause = "PRIMARY KEY (id, tenant_bucket)" if use_composite else "PRIMARY KEY (id)"
    ddl_parts.append(
        f"""
        CREATE TABLE {prefix}fuzz_records (
            id SERIAL NOT NULL,
            tenant_bucket SMALLINT NOT NULL,
            entity_code VARCHAR(24),
            amount_money MONEY,
            created_date_str TEXT,
            arrears_count TEXT,
            tags TEXT[],
            raw_bytes BYTEA,
            free_notes TEXT,
            {pk_clause}
        );
        """
    )

    for row_i in range(1, 7):
        ent = rng.choice(["'ENT-001'", "'ENT-002'", "'ENT-ORPHAN'"])
        d_str = rng.choice(dirty_dates)
        m_str = rng.choice(dirty_money)
        n_str = rng.choice(dirty_nums)
        note_str = rng.choice(dirty_notes)
        ddl_parts.append(
            f"INSERT INTO {prefix}fuzz_records (id, tenant_bucket, entity_code, amount_money, created_date_str, arrears_count, tags, raw_bytes, free_notes) "
            f"VALUES ({row_i * 10}, {row_i % 3}, {ent}, {m_str}, {d_str}, {n_str}, ARRAY['a','b'], E'\\\\x0102', {note_str});"
        )

    return f"fuzz_{idx}", "\n".join(ddl_parts), schema_name


def ensure_cached_sql(name: str, url: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = CACHE_DIR / f"{name}.sql"
    if not target.exists():
        urllib.request.urlretrieve(url, target)
    return target


def recreate_db(port: int, dbname: str) -> None:
    with psycopg.connect(
        f"host=127.0.0.1 port={port} user=postgres password=sf dbname=postgres",
        autocommit=True,
    ) as conn:
        conn.execute(psql.SQL("DROP DATABASE IF EXISTS {}").format(psql.Identifier(dbname)))
        conn.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(dbname)))


def load_sql_file(port: int, dbname: str, sql_path: Path) -> None:
    env = os.environ.copy()
    env["PGPASSWORD"] = "sf"
    subprocess.run(
        ["psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", dbname, "-q", "-f", str(sql_path)],
        env=env,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def load_sql_str(port: int, dbname: str, sql_text: str) -> None:
    with psycopg.connect(
        f"host=127.0.0.1 port={port} user=postgres password=sf dbname={dbname}",
        autocommit=True,
    ) as conn:
        conn.execute(psql.SQL(sql_text))


def execute_generated_sql(db_url: str, dbt_dir: Path, schema: str | None = None) -> dict[str, Any]:
    pg_conninfo = db_url.replace("postgresql+psycopg://", "postgresql://")
    diag_total = diag_passed = 0
    stg_total = stg_passed = 0
    errors: list[str] = []

    with psycopg.connect(
        pg_conninfo,
        options="-c default_transaction_read_only=on -c statement_timeout=15000",
        autocommit=True,
    ) as conn:
        if schema:
            conn.execute(psql.SQL("SET search_path TO {}, public").format(psql.Identifier(schema)))

        for sql_file in sorted((dbt_dir / "diagnostics").glob("*.sql")):
            raw = sql_file.read_text(encoding="utf-8")
            for stmt in raw.split(";"):
                lines = [ln for ln in stmt.splitlines() if ln.strip() and not ln.strip().startswith("--")]
                clean = "\n".join(lines).strip()
                if not clean:
                    continue
                diag_total += 1
                try:
                    conn.execute(psql.SQL(clean)).fetchmany(5)
                    diag_passed += 1
                except psycopg.Error as exc:
                    errors.append(f"[DIAG {sql_file.name}] {exc} :: {clean[:140]}")

        src_re = re.compile(r"\{\{\s*source\([^,]+,\s*'([^']+)'\s*\)\s*\}\}")
        for sql_file in sorted((dbt_dir / "models" / "staging").glob("stg_*.sql")):
            raw = sql_file.read_text(encoding="utf-8")

            def _repl(m: re.Match[str]) -> str:
                tbl = m.group(1)
                return f'"{schema}"."{tbl}"' if schema else f'"{tbl}"'

            exec_sql = src_re.sub(_repl, raw)
            stg_total += 1
            try:
                conn.execute(psql.SQL(exec_sql)).fetchmany(5)
                stg_passed += 1
            except psycopg.Error as exc:
                errors.append(f"[STG {sql_file.name}] {exc}")

    return {
        "diag_total": diag_total,
        "diag_passed": diag_passed,
        "stg_total": stg_total,
        "stg_passed": stg_passed,
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="SchemaFirst 2-tier PostgreSQL forward-testing benchmark.")
    parser.add_argument("--pg14-port", type=int, default=5438)
    parser.add_argument("--pg16-port", type=int, default=5439)
    parser.add_argument(
        "--pg-target",
        action="append",
        default=None,
        metavar="LABEL:PORT",
        help="Target Postgres instance as label:port (e.g. pg17:5432). Repeatable; overrides --pg14-port/--pg16-port.",
    )
    parser.add_argument("--fuzz-count", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--out",
        default=str(REPO_ROOT / "benchmarks" / "latest_scorecard.json"),
        help="Path to write JSON scorecard",
    )
    args = parser.parse_args()

    rng = random.Random(args.seed)
    workloads: list[tuple[str, str, Any, str | None]] = []

    # Tier A: 3 public downloaded SQL dumps + 7 curated DDL schemas = 10 schemas
    for name, url in PUBLIC_SQL_URLS.items():
        workloads.append((name, "file", ensure_cached_sql(name, url), None))
    for name, (ddl, pg_schema) in CURATED_DDL.items():
        workloads.append((name, "str", ddl, pg_schema))

    # Tier B: N seeded fuzzed schemas
    for i in range(1, args.fuzz_count + 1):
        fname, fddl, fschema = generate_fuzzed_schema(rng, i)
        workloads.append((fname, "str", fddl, fschema))

    if args.pg_target:
        pg_instances: list[tuple[str, int]] = []
        for spec in args.pg_target:
            if ":" not in spec:
                parser.error(f"Invalid --pg-target {spec!r}; expected LABEL:PORT (e.g. pg17:5432)")
            label, port_str = spec.rsplit(":", 1)
            pg_instances.append((label.strip(), int(port_str)))
    else:
        pg_instances = [("pg14", args.pg14_port), ("pg16", args.pg16_port)]
    results: list[dict[str, Any]] = []
    tot_diag = tot_diag_ok = tot_stg = tot_stg_ok = 0
    schemas_ok = 0

    for pg_label, port in pg_instances:
        print(f"\n=== Forward-Testing {pg_label} (port {port}) ===")
        for dbname, kind, src, pg_schema in workloads:
            recreate_db(port, dbname)
            if kind == "file":
                load_sql_file(port, dbname, src)
            else:
                load_sql_str(port, dbname, src)

            db_url = f"postgresql+psycopg://postgres:sf@127.0.0.1:{port}/{dbname}"
            out_dir = Path(f"/tmp/sf_bench/{pg_label}/{dbname}")
            out_dir.mkdir(parents=True, exist_ok=True)
            profile_path = out_dir / "profile.json"
            dbt_dir = out_dir / "generated_dbt"
            html_path = out_dir / "migration_readiness_report.html"

            prof = profiler.run_profile(db_url, out_path=str(profile_path), schema=pg_schema)
            codegen.compile_dbt_package(str(profile_path), str(dbt_dir))
            reportgen.generate_report(str(profile_path), str(html_path), dbt_dir=str(dbt_dir))

            res = execute_generated_sql(db_url, dbt_dir, schema=pg_schema)
            tot_diag += res["diag_total"]
            tot_diag_ok += res["diag_passed"]
            tot_stg += res["stg_total"]
            tot_stg_ok += res["stg_passed"]
            passed = len(res["errors"]) == 0
            if passed:
                schemas_ok += 1

            results.append({
                "pg_version": pg_label,
                "database": dbname,
                "schema": pg_schema or "public",
                "tables": prof["executive_summary"]["total_tables"],
                "readiness_score": prof["executive_summary"]["overall_readiness_score"],
                "diag_passed": res["diag_passed"],
                "diag_total": res["diag_total"],
                "stg_passed": res["stg_passed"],
                "stg_total": res["stg_total"],
                "errors": res["errors"],
            })

            status = "PASS" if passed else f"FAIL ({len(res['errors'])})"
            print(
                f"  [{pg_label}/{dbname:<18}] {status:<10} "
                f"tables={prof['executive_summary']['total_tables']:<3} "
                f"diag={res['diag_passed']}/{res['diag_total']} "
                f"stg={res['stg_passed']}/{res['stg_total']}"
            )
            for err in res["errors"][:3]:
                print(f"      ERROR: {err}")

    total_sql = tot_diag + tot_stg
    total_sql_ok = tot_diag_ok + tot_stg_ok
    success_rate = round((total_sql_ok / total_sql * 100.0) if total_sql else 100.0, 2)

    scorecard = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "curated_schemas": len(PUBLIC_SQL_URLS) + len(CURATED_DDL),
        "fuzzed_schemas": args.fuzz_count,
        "total_audits": len(results),
        "audits_100pct_pass": schemas_ok,
        "diagnostic_queries_executed": tot_diag,
        "diagnostic_queries_passed": tot_diag_ok,
        "staging_models_executed": tot_stg,
        "staging_models_passed": tot_stg_ok,
        "overall_sql_success_rate_pct": success_rate,
        "details": results,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")

    print("\n=== FORWARD-TEST SCORECARD ===")
    print(f"  Audits passed:       {schemas_ok}/{len(results)}")
    print(f"  Diagnostic SQL:      {tot_diag_ok}/{tot_diag}")
    print(f"  Staging models SQL:  {tot_stg_ok}/{tot_stg}")
    print(f"  Overall SQL success: {success_rate:.2f}%")
    print(f"  Scorecard saved:     {out_path}")
    sys.exit(0 if total_sql_ok == total_sql else 1)


if __name__ == "__main__":
    main()
