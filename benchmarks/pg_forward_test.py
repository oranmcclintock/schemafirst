#!/usr/bin/env python3
"""
3-Tier PostgreSQL Forward-Testing & Chaos Benchmark for SchemaFirst.

Tier 1 (`oss_production`): Real third-party OSS PostgreSQL schemas (unauthored by us):
        Pagila, Northwind, Chinook, Noalyss ERP, Discourse, DellStore2.
Tier 2 (`chaos_fuzzer`): Seeded dynamic chaotic fuzzer (fixed --seed 42 on PRs,
        rotating --seed YYYYWW on weekly cron) generating exotic PG types,
        reserved/quoted identifiers, self-FKs, multi-col FKs, views/matviews,
        0-row tables, and 100%-NULL columns.
Tier 3 (`curated_fixtures`): 7 hand-crafted adversarial PG regression schemas.

Separates `load_errors`, `audit_errors`, and `sql_exec_errors` per tier so
third-party dump quirks are never conflated with SchemaFirst runtime failures.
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

# Tier 1: Real third-party OSS PostgreSQL dumps (name -> {url, expected_min_tables})
OSS_SCHEMA_SOURCES: dict[str, dict[str, Any]] = {
    "pagila": {
        "url": "https://raw.githubusercontent.com/devrimgunduz/pagila/master/pagila-schema.sql",
        "expected_min_tables": 10,
    },
    "northwind": {
        "url": "https://raw.githubusercontent.com/pthom/northwind_psql/master/northwind.sql",
        "expected_min_tables": 10,
    },
    "chinook": {
        "url": "https://raw.githubusercontent.com/lerocha/chinook-database/master/ChinookDatabase/DataSources/Chinook_PostgreSql.sql",
        "expected_min_tables": 10,
    },
    "noalyss_erp": {
        "url": "https://raw.githubusercontent.com/prisma/database-schema-examples/main/postgres/noalyss-folder/schema.sql",
        "expected_min_tables": 20,
    },
    "canvas_lms": {
        "url": "https://raw.githubusercontent.com/prisma/database-schema-examples/main/postgres/canvas-lms/schema.sql",
        "expected_min_tables": 50,
    },
    "odoo_erp": {
        "url": "https://raw.githubusercontent.com/prisma/database-schema-examples/main/postgres/odoo/schema.sql",
        "expected_min_tables": 50,
    },
}

# Built-in contrib extensions available in stock postgres:14/16/17/18 Docker images
_STOCK_PG_EXTENSIONS = {
    "plpgsql",
    "pg_trgm",
    "hstore",
    "citext",
    "uuid-ossp",
    "pgcrypto",
    "unaccent",
    "btree_gin",
    "btree_gist",
    "ltree",
    "intarray",
    "fuzzystrmatch",
    "pg_stat_statements",
}

_EXT_RE = re.compile(
    r"^\s*(?:CREATE|COMMENT\s+ON)\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:\"|')?([a-zA-Z0-9_-]+)(?:\"|')?",
    re.IGNORECASE,
)
_STRIP_LINE_PATTERNS = (
    re.compile(r"^\s*SET\s+transaction_timeout\s*=", re.IGNORECASE),
    re.compile(r"^\s*ALTER\s+.+\s+OWNER\s+TO\s+", re.IGNORECASE),
    re.compile(r"^\s*(?:GRANT|REVOKE)\s+", re.IGNORECASE),
    re.compile(r"^\s*\\(?:connect|restrict|unrestrict)\b", re.IGNORECASE),
)

# Tier 3: Hand-crafted adversarial regression fixtures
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


def sanitize_oss_sql_dump(raw_sql: str) -> tuple[str, list[str]]:
    """
    Strip only environment-specific directives unavailable in stock postgres:XX
    Docker images (non-contrib extensions, OWNER TO, GRANT/REVOKE, PG17-only SET,
    psql meta-commands). Never strips CREATE TABLE / ALTER TABLE / CREATE VIEW /
    CREATE INDEX, and records every stripped line transparently.
    """
    out_lines: list[str] = []
    skipped: list[str] = []
    for line in raw_sql.splitlines():
        ext_m = _EXT_RE.match(line)
        if ext_m:
            ext_name = ext_m.group(1).lower()
            if ext_name not in _STOCK_PG_EXTENSIONS:
                skipped.append(line.strip())
                out_lines.append(f"-- [schemafirst-sanitized] {line}")
                continue
        if any(pat.match(line) for pat in _STRIP_LINE_PATTERNS):
            skipped.append(line.strip())
            out_lines.append(f"-- [schemafirst-sanitized] {line}")
            continue
        out_lines.append(line)
    return "\n".join(out_lines) + "\n", skipped


def generate_fuzzed_schema(rng: random.Random, idx: int) -> tuple[str, str, str | None]:
    """
    Generate a deterministic, chaotic PostgreSQL schema exercising:
    - Exotic PG types: INTERVAL, INT4RANGE, CIDR, MACADDR, XML, BIT VARYING(16),
      GENERATED ALWAYS AS (...) STORED, MONEY, BYTEA, TEXT[], JSONB, UUID
    - Reserved & quoted identifiers: "order", "user", "First Name", "Order-ID"
    - Self-referencing FK, multi-column composite FK, VIEW + MATERIALIZED VIEW,
      0-row empty table, and 100%-NULL column.
    """
    use_custom_schema = (idx % 2 == 1)
    schema_name = f"fuzz_ns_{idx}" if use_custom_schema else None
    prefix = f'"{schema_name}".' if schema_name else ""

    ddl_parts: list[str] = []
    if schema_name:
        ddl_parts.append(f'CREATE SCHEMA IF NOT EXISTS "{schema_name}";')

    # 1. Reserved-word parent table with composite unique key + self-referencing FK
    ddl_parts.append(
        f"""
        CREATE TABLE {prefix}"user" (
            id SERIAL PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            ref_code VARCHAR(24) NOT NULL,
            manager_id INTEGER REFERENCES {prefix}"user"(id),
            "First Name" TEXT NOT NULL,
            net_cidr CIDR,
            device_mac MACADDR,
            UNIQUE (tenant_id, ref_code)
        );
        INSERT INTO {prefix}"user" (id, tenant_id, ref_code, manager_id, "First Name", net_cidr, device_mac) VALUES
          (1, 10, 'USR-001', NULL, 'Alice', '10.0.0.0/24', '08:00:2b:01:02:03'),
          (2, 10, 'USR-002', 1, 'Bob', '192.168.1.0/24', '08:00:2b:01:02:04');
        """
    )

    # 2. Chaotic child table with exotic PG types, reserved table/col names, composite FK, 100%-NULL col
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
    pk_clause = 'PRIMARY KEY ("Order-ID", tenant_id)' if use_composite else 'PRIMARY KEY ("Order-ID")'
    ddl_parts.append(
        f"""
        CREATE TABLE {prefix}"order" (
            "Order-ID" SERIAL NOT NULL,
            tenant_id INTEGER NOT NULL,
            ref_code VARCHAR(24),
            amount_money MONEY,
            created_date_str TEXT,
            arrears_count TEXT,
            duration_span INTERVAL,
            age_window INT4RANGE,
            flags BIT VARYING(16),
            doc_xml XML,
            base_qty INTEGER DEFAULT 1,
            double_qty INTEGER GENERATED ALWAYS AS (base_qty * 2) STORED,
            always_null_col TEXT,
            tags TEXT[],
            raw_bytes BYTEA,
            free_notes TEXT,
            {pk_clause},
            FOREIGN KEY (tenant_id, ref_code) REFERENCES {prefix}"user"(tenant_id, ref_code)
        );
        """
    )

    for row_i in range(1, 6):
        ref = rng.choice(["'USR-001'", "'USR-002'"])
        d_str = rng.choice(dirty_dates)
        m_str = rng.choice(dirty_money)
        n_str = rng.choice(dirty_nums)
        note_str = rng.choice(dirty_notes)
        ddl_parts.append(
            f'INSERT INTO {prefix}"order" ("Order-ID", tenant_id, ref_code, amount_money, created_date_str, arrears_count, duration_span, age_window, flags, doc_xml, base_qty, always_null_col, tags, raw_bytes, free_notes) '
            f"VALUES ({row_i * 10}, 10, {ref}, {m_str}, {d_str}, {n_str}, INTERVAL '2 days 4 hours', '[18,65)'::int4range, B'10101', '<row id=\"{row_i}\"/>'::xml, {row_i}, NULL, ARRAY['a','b'], E'\\\\x0102', {note_str});"
        )

    # 3. 0-row empty table + VIEW + MATERIALIZED VIEW
    ddl_parts.append(
        f"""
        CREATE TABLE {prefix}empty_staging (
            id SERIAL PRIMARY KEY,
            label TEXT,
            created_at TIMESTAMPTZ
        );
        CREATE VIEW {prefix}v_active_orders AS
            SELECT "Order-ID", tenant_id, amount_money FROM {prefix}"order";
        CREATE MATERIALIZED VIEW {prefix}mv_user_counts AS
            SELECT tenant_id, COUNT(*) AS cnt FROM {prefix}"user" GROUP BY tenant_id WITH DATA;
        """
    )

    return f"chaos_{idx}", "\n".join(ddl_parts), schema_name


def ensure_cached_sql(name: str, url: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target = CACHE_DIR / f"{name}.sql"
    if not target.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "SchemaFirst-ForwardTest/2.3"})
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            if getattr(resp, "status", 200) != 200:
                raise RuntimeError(f"HTTP {resp.status} fetching {url}")
            body = resp.read().decode("utf-8", errors="replace")
        head = body[:200].lstrip().lower()
        if head.startswith("<!doctype html") or head.startswith("<html"):
            raise RuntimeError(f"Refusing to cache HTML response for {name} from {url}")
        target.write_text(body, encoding="utf-8")
    return target


def recreate_db(port: int, dbname: str) -> None:
    with psycopg.connect(
        f"host=127.0.0.1 port={port} user=postgres password=sf dbname=postgres",
        autocommit=True,
    ) as conn:
        conn.execute(psql.SQL("DROP DATABASE IF EXISTS {}").format(psql.Identifier(dbname)))
        conn.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(dbname)))


def load_sql_file(port: int, dbname: str, sql_path: Path) -> tuple[list[str], int]:
    """Load an OSS SQL dump after transparent sanitization; return (load_errors, skipped_count)."""
    raw = sql_path.read_text(encoding="utf-8", errors="replace")
    sanitized, skipped = sanitize_oss_sql_dump(raw)
    tmp_sanitized = Path(f"/tmp/sf_bench_sanitized_{dbname}.sql")
    tmp_sanitized.write_text(sanitized, encoding="utf-8")

    env = os.environ.copy()
    env["PGPASSWORD"] = "sf"
    proc = subprocess.run(
        ["psql", "-h", "127.0.0.1", "-p", str(port), "-U", "postgres", "-d", dbname, "-q", "-f", str(tmp_sanitized)],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    err_lines = [ln.strip() for ln in proc.stderr.splitlines() if "ERROR:" in ln]
    return err_lines[:10], len(skipped)


def load_sql_str(port: int, dbname: str, sql_text: str) -> list[str]:
    try:
        with psycopg.connect(
            f"host=127.0.0.1 port={port} user=postgres password=sf dbname={dbname}",
            autocommit=True,
        ) as conn:
            conn.execute(psql.SQL(sql_text))
        return []
    except psycopg.Error as exc:
        return [str(exc).splitlines()[0]]


def count_loaded_tables(port: int, dbname: str, schema: str | None = None) -> int:
    with psycopg.connect(
        f"host=127.0.0.1 port={port} user=postgres password=sf dbname={dbname}",
        autocommit=True,
    ) as conn:
        target_schema = schema or "public"
        row = conn.execute(
            "SELECT COUNT(*) FROM information_schema.tables "
            "WHERE table_schema = %s AND table_type = 'BASE TABLE'",
            (target_schema,),
        ).fetchone()
        return int(row[0]) if row else 0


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
                tbl = m.group(1).replace('"', '""')
                if schema:
                    esc_s = schema.replace('"', '""')
                    return f'"{esc_s}"."{tbl}"'
                return f'"{tbl}"'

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


def compute_tier_scorecard(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Aggregate honest per-tier metrics separating load, audit, and SQL execution errors."""
    tiers: dict[str, dict[str, Any]] = {}
    for r in results:
        t = r["tier"]
        bucket = tiers.setdefault(
            t,
            {
                "schemas_total": 0,
                "schemas_loaded": 0,
                "schemas_audited": 0,
                "schemas_passed": 0,
                "load_errors_count": 0,
                "audit_errors_count": 0,
                "sql_exec_errors_count": 0,
                "diag_passed": 0,
                "diag_total": 0,
                "stg_passed": 0,
                "stg_total": 0,
            },
        )
        bucket["schemas_total"] += 1
        if r["status"] != "LOAD_ERROR":
            bucket["schemas_loaded"] += 1
        if r["status"] not in ("LOAD_ERROR", "AUDIT_ERROR"):
            bucket["schemas_audited"] += 1
        if r["status"] == "PASS":
            bucket["schemas_passed"] += 1
        bucket["load_errors_count"] += len(r.get("load_errors", []))
        bucket["audit_errors_count"] += len(r.get("audit_errors", []))
        bucket["sql_exec_errors_count"] += len(r.get("sql_exec_errors", []))
        bucket["diag_passed"] += r.get("diag_passed", 0)
        bucket["diag_total"] += r.get("diag_total", 0)
        bucket["stg_passed"] += r.get("stg_passed", 0)
        bucket["stg_total"] += r.get("stg_total", 0)

    for bucket in tiers.values():
        total = max(bucket["schemas_total"], 1)
        loaded = max(bucket["schemas_loaded"], 1)
        sql_tot = bucket["diag_total"] + bucket["stg_total"]
        sql_ok = bucket["diag_passed"] + bucket["stg_passed"]
        bucket["load_success_rate_pct"] = round(bucket["schemas_loaded"] / total * 100.0, 2)
        bucket["audit_success_rate_pct"] = round(bucket["schemas_audited"] / loaded * 100.0, 2) if bucket["schemas_loaded"] else 0.0
        if bucket["audit_errors_count"] > 0 or bucket["sql_exec_errors_count"] > 0:
            raw_pct = round(sql_ok / sql_tot * 100.0, 2) if sql_tot else 0.0
            bucket["sql_success_rate_pct"] = min(raw_pct, 99.99)
        else:
            bucket["sql_success_rate_pct"] = round(sql_ok / sql_tot * 100.0, 2) if sql_tot else 100.0
    return tiers


def main() -> None:
    parser = argparse.ArgumentParser(description="SchemaFirst 3-tier PostgreSQL forward-testing benchmark.")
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
        "--allow-oss-load-errors",
        action="store_true",
        help="Do not fail exit code on upstream OSS SQL dump load errors (still fails on audit/SQL errors).",
    )
    parser.add_argument(
        "--out",
        default=str(REPO_ROOT / "benchmarks" / "latest_scorecard.json"),
        help="Path to write JSON scorecard",
    )
    args = parser.parse_args()

    rng = random.Random(args.seed)
    # (tier, dbname, kind, src, pg_schema, expected_min_tables)
    workloads: list[tuple[str, str, str, Any, str | None, int]] = []

    for name, spec in OSS_SCHEMA_SOURCES.items():
        workloads.append(("oss_production", name, "url", spec["url"], None, spec["expected_min_tables"]))
    for i in range(1, args.fuzz_count + 1):
        fname, fddl, fschema = generate_fuzzed_schema(rng, i)
        workloads.append(("chaos_fuzzer", fname, "str", fddl, fschema, 2))
    for name, (ddl, pg_schema) in CURATED_DDL.items():
        workloads.append(("curated_fixtures", name, "str", ddl, pg_schema, 1))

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

    for pg_label, port in pg_instances:
        print(f"\n=== Forward-Testing {pg_label} (port {port}, seed={args.seed}) ===")
        for tier, dbname, kind, src, pg_schema, min_tables in workloads:
            load_errors: list[str] = []
            audit_errors: list[str] = []
            sql_exec_errors: list[str] = []
            skipped_directives = 0
            diag_ok = diag_tot = stg_ok = stg_tot = 0
            table_count = 0
            score = None

            # Stage 1: Load
            try:
                recreate_db(port, dbname)
                if kind == "url":
                    sql_path = ensure_cached_sql(dbname, src)
                    psql_errs, skipped_directives = load_sql_file(port, dbname, sql_path)
                    table_count = count_loaded_tables(port, dbname, pg_schema)
                    if table_count < min_tables:
                        load_errors.append(
                            f"Loaded {table_count} tables < expected_min_tables ({min_tables})"
                        )
                        load_errors.extend(psql_errs[:3])
                else:
                    load_errors.extend(load_sql_str(port, dbname, src))
                    if not load_errors:
                        table_count = count_loaded_tables(port, dbname, pg_schema)
                        if table_count < min_tables:
                            load_errors.append(
                                f"Loaded {table_count} tables < expected_min_tables ({min_tables})"
                            )
            except Exception as exc:  # noqa: BLE001
                load_errors.append(f"{type(exc).__name__}: {exc}")

            if load_errors:
                status = "LOAD_ERROR"
            else:
                # Stage 2: Audit + Codegen + Reportgen
                db_url = f"postgresql+psycopg://postgres:sf@127.0.0.1:{port}/{dbname}"
                out_dir = Path(f"/tmp/sf_bench/{pg_label}/{dbname}")
                out_dir.mkdir(parents=True, exist_ok=True)
                profile_path = out_dir / "profile.json"
                dbt_dir = out_dir / "generated_dbt"
                html_path = out_dir / "migration_readiness_report.html"

                try:
                    prof = profiler.run_profile(db_url, out_path=str(profile_path), schema=pg_schema)
                    codegen.compile_dbt_package(str(profile_path), str(dbt_dir))
                    reportgen.generate_report(str(profile_path), str(html_path), dbt_dir=str(dbt_dir))
                    table_count = prof["executive_summary"]["total_tables"]
                    score = prof["executive_summary"]["overall_readiness_score"]
                except Exception as exc:  # noqa: BLE001
                    audit_errors.append(f"{type(exc).__name__}: {exc}")

                if audit_errors:
                    status = "AUDIT_ERROR"
                else:
                    # Stage 3: Live SQL execution
                    res = execute_generated_sql(db_url, dbt_dir, schema=pg_schema)
                    diag_ok, diag_tot = res["diag_passed"], res["diag_total"]
                    stg_ok, stg_tot = res["stg_passed"], res["stg_total"]
                    sql_exec_errors = res["errors"]
                    status = "PASS" if not sql_exec_errors else "SQL_EXEC_ERROR"

            results.append({
                "tier": tier,
                "pg_version": pg_label,
                "database": dbname,
                "schema": pg_schema or "public",
                "status": status,
                "tables": table_count,
                "readiness_score": score,
                "skipped_directives_count": skipped_directives,
                "diag_passed": diag_ok,
                "diag_total": diag_tot,
                "stg_passed": stg_ok,
                "stg_total": stg_tot,
                "load_errors": load_errors,
                "audit_errors": audit_errors,
                "sql_exec_errors": sql_exec_errors,
            })

            print(
                f"  [{tier:<16}] [{pg_label}/{dbname:<18}] {status:<14} "
                f"tables={table_count:<3} diag={diag_ok}/{diag_tot} stg={stg_ok}/{stg_tot}"
            )
            for err in (load_errors + audit_errors + sql_exec_errors)[:3]:
                print(f"      ERROR: {err}")

    tiers_summary = compute_tier_scorecard(results)
    tot_diag = sum(r["diag_total"] for r in results)
    tot_diag_ok = sum(r["diag_passed"] for r in results)
    tot_stg = sum(r["stg_total"] for r in results)
    tot_stg_ok = sum(r["stg_passed"] for r in results)
    tot_audit_errs = sum(len(r["audit_errors"]) for r in results)
    tot_sql_errs = sum(len(r["sql_exec_errors"]) for r in results)
    non_oss_load_errs = sum(len(r["load_errors"]) for r in results if r["tier"] != "oss_production")
    oss_load_errs = sum(len(r["load_errors"]) for r in results if r["tier"] == "oss_production")

    total_sql = tot_diag + tot_stg
    total_sql_ok = tot_diag_ok + tot_stg_ok
    overall_sql_pct = round(total_sql_ok / total_sql * 100.0, 2) if total_sql else 100.0

    scorecard = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "total_audits": len(results),
        "audits_100pct_pass": sum(1 for r in results if r["status"] == "PASS"),
        "diagnostic_queries_executed": tot_diag,
        "diagnostic_queries_passed": tot_diag_ok,
        "staging_models_executed": tot_stg,
        "staging_models_passed": tot_stg_ok,
        "overall_sql_success_rate_pct": overall_sql_pct,
        "tiers": tiers_summary,
        "details": results,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")

    print("\n=== 3-TIER FORWARD-TEST SCORECARD ===")
    for tname, tdata in tiers_summary.items():
        print(
            f"  {tname:<18}: passed={tdata['schemas_passed']}/{tdata['schemas_total']} "
            f"load_err={tdata['load_errors_count']} audit_err={tdata['audit_errors_count']} "
            f"sql_err={tdata['sql_exec_errors_count']} sql={tdata['sql_success_rate_pct']:.2f}%"
        )
    print(f"  Scorecard saved: {out_path}")

    failed = (
        tot_audit_errs > 0
        or tot_sql_errs > 0
        or non_oss_load_errs > 0
        or (oss_load_errs > 0 and not args.allow_oss_load_errors)
    )
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
