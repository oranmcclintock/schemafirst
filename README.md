# SchemaFirst (`schemafirst`)

[![PG 14/16/17/18 Forward-Test](https://github.com/oranmcclintock/schemafirst/actions/workflows/pg-forward-test.yml/badge.svg)](https://github.com/oranmcclintock/schemafirst/actions/workflows/pg-forward-test.yml)

**Find every missing primary key, circular foreign key, lagged sequence, encoding bug, and unmasked PII column before a PostgreSQL or SQLite migration breaks cutover.**

`schemafirst` (v2.3.4) runs strictly read-only (`default_transaction_read_only=on`, `lock_timeout=2000`, `statement_timeout`, SQLite `?mode=ro`) with zero outbound network calls and zero raw cell values written to disk. Verified weekly in CI across **PostgreSQL 14, 16, 17, and 18** on 18 schemas (Canvas LMS, Odoo ERP, Noalyss ERP, Pagila, Northwind, Chinook, 5 weekly randomized schemas, and 7 legacy fixtures): **72/72 audits, 4,400+ live SQL queries, 0 runtime errors**.

```text
PostgreSQL 14-18 / SQLite (default_transaction_read_only=on, statement_timeout)
        |  SELECT metadata + bounded sample (no writes, no network calls)
        v
  schemafirst audit
        |---> migration_readiness_report.html  (offline, zero raw rows)
        |---> generated_dbt/                   (dbt_project.yml + stg_*.sql)
        +---> diagnostics/*_audit.sql          (run locally inside perimeter)
```

### 10-second quickstart

```bash
# Run without cloning (requires uv or pipx)
uvx --from "schemafirst-cli[postgres]" schemafirst seed-demo --out /tmp/demo.db
uvx --from "schemafirst-cli[postgres]" schemafirst audit --db sqlite:////tmp/demo.db --out-dir ./audit_out

# Or install globally with pipx / pip
pipx install "schemafirst-cli[postgres]"
```

![SchemaFirst CLI demo](assets/demo.gif)

![SchemaFirst v2.3.4 offline HTML report preview (Canvas LMS, 227 tables, PostgreSQL)](assets/report-preview.png)

Live CI-generated reports: [All 18 schemas](https://oranmcclintock.github.io/schemafirst/) | [Canvas LMS (227t, PG)](https://oranmcclintock.github.io/schemafirst/dossiers/canvas_lms.html) | [Odoo ERP (168t, PG)](https://oranmcclintock.github.io/schemafirst/dossiers/odoo_erp.html) | Generated dbt & diagnostic SQL: [`demo_dossier/generated_dbt/`](demo_dossier/generated_dbt/)

### Upgrading off PostgreSQL 14 before Extended Support surcharges? (Azure Feb 1 / AWS Mar 1)

`schemafirst` is MIT-licensed and free. It automates structural pre-flight checks before a PostgreSQL 14 to 16/17/18 upgrade or migration, while keeping scope transparent:

| Scope | Status |
| :--- | :--- |
| Missing PKs, LOB/encoding corruption, shadow FKs, orphan counts, sequence lag (`setval()`), PG 14 Extended Support alert, `datcollversion` collation drift, `pg_extension` inventory, `wal_level`/`relreplident`, `UNLOGGED` tables, `INT4` sequence saturation, dbt staging + diagnostic SQL | **Automated in v2.3.4** |

Questions, bug reports, or feedback on a dev/staging run: open a [GitHub Issue](https://github.com/oranmcclintock/schemafirst/issues) or email `oranmcclintock10@gmail.com`.

## Core invariants

The tool runs locally with no network calls and no external SaaS dependencies. It connects to target databases in read-only mode and never alters source tables, rows, or schemas.

All outputs follow a Zero-PII contract. `profile.json`, the HTML dossier, and the generated SQL files record only counts, rates, column metadata, and rule IDs. Raw cell values, sample orphan keys, and partial PII masks are never written to disk.

## Installation

Requires Python 3.10 or newer.

Install the base package for SQLite:

```bash
pip install schemafirst-cli
```

Install with the PostgreSQL driver (`psycopg`):

```bash
pip install "schemafirst-cli[postgres]"
```

## Quickstart

Generate a synthetic SQLite database containing common legacy schema defects, then run an audit against it:

```bash
schemafirst seed-demo
schemafirst audit --db sqlite:///demo_legacy_council.db --out-dir ./demo_dossier
```

This writes five outputs into `./demo_dossier`:

- `profile.json`: machine-readable audit evidence, readiness score, and topological load order
- `migration_readiness_report.html`: self-contained HTML dossier that opens offline in any browser
- `generated_dbt/dbt_project.yml`: minimal dbt project manifest for the generated staging package
- `generated_dbt/models/staging/`: dbt staging model templates (`stg_*.sql`) and `src_legacy.yml` source definitions
- `generated_dbt/diagnostics/`: read-only SQL queries for investigating flagged defects

## PostgreSQL usage

Point `--db` at a PostgreSQL connection URL using the `postgresql+psycopg://` dialect:

```bash
schemafirst audit \
  --db "postgresql+psycopg://readonly_user:password@db.internal:5432/legacy_db" \
  --out-dir ./audit_out
```

Generated PostgreSQL diagnostic queries use POSIX word boundaries (`\y`) for regex rules and read-only `SELECT` statements.

## Customizing HTML report headers and rules

You can customize the HTML report header and adjust detection rules without touching Python.

### Customizing HTML report headers

Pass header flags directly to `schemafirst audit`:

```bash
schemafirst audit \
  --db sqlite:///demo_legacy_council.db \
  --out-dir ./audit_out \
  --brand-name "Platform Engineering" \
  --brand-color "#1E40AF" \
  --brand-footer "Internal Pre-Upgrade Audit"
```

Or load defaults from a YAML or JSON config file via `--brand-config`:

```bash
schemafirst audit \
  --db sqlite:///demo_legacy_council.db \
  --out-dir ./audit_out \
  --brand-config ./branding.yaml
```

CLI flags override values from `--brand-config`. Brand colors accept 3-digit or 6-digit hex values (`#RGB` or `#RRGGBB`), and logo URLs accept `https://`, `http://`, or `data:image/...;base64,` URIs.

### External `rules.yaml`

Override the built-in ruleset with `--rules <path>` to toggle rule packs (`aws_dms_cdc`, `uk_shadow_pii`, `schema_integrity`, `data_hygiene`), disable individual rules, tune `fk_inference.min_overlap_ratio`, or add `custom_rules` regex detectors:

```bash
schemafirst audit \
  --db sqlite:///demo_legacy_council.db \
  --out-dir ./audit_out \
  --rules ./custom_rules.yaml
```

See [rules.yaml](rules.yaml) for the default configuration format.

## Docker

Build the container image with PostgreSQL support included:

```bash
docker build -t schemafirst:2.3.4 .
```

Run an audit against a local SQLite file:

```bash
docker run --rm -v "$(pwd):/work" -w /work schemafirst:2.3.4 \
  audit --db sqlite:///demo_legacy_council.db --out-dir /work/audit_out
```

Run an audit against a PostgreSQL server:

```bash
docker run --rm -v "$(pwd)/audit_out:/out" schemafirst:2.3.4 \
  audit --db "postgresql+psycopg://readonly_user:password@host.docker.internal:5432/legacy_db" --out-dir /out
```

## Detection categories

`schemafirst audit` groups findings into four categories:

- DMS CDC blockers: missing primary keys, wide LOB columns, NUL bytes (`0x00`), CP1252 mojibake sequences, and legacy proprietary types
- Referential integrity: declared foreign keys, inferred shadow foreign keys, circular dependency detection, and separate counts for orphaned rows vs. distinct orphan keys
- Data hygiene: currency strings in numeric columns, non-numeric text in numeric fields, impossible or sentinel dates, mixed date locales, negative values in unsigned fields, overloaded free-text columns, and control characters
- Shadow PII: UK National Insurance numbers, Modulus-11 validated NHS numbers, and legacy redaction markers

## Development

Run the test suite and linter:

```bash
pytest
ruff check .
```