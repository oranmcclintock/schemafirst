"""
cli.py
======
Unified Command Line Interface for SchemaFirst.

Commands:
  schemafirst seed-demo [--out demo_legacy_council.db]
  schemafirst audit --db <db_url> [--out-dir ./audit_output] [--rules rules.yaml]
"""
from __future__ import annotations

import argparse
import os
import re
import sys

import codegen
import profiler
import reportgen
import seed_dirty_gov_db


def print_cli_summary(profile: dict, html_report_path: str, dbt_dir: str):
    exec_sum = profile.get("executive_summary", {})
    meta = profile.get("metadata", {})
    b_counts = exec_sum.get("blocker_counts", {})

    print("\n" + "=" * 76)
    print(" SCHEMAFIRST MIGRATION READINESS AUDIT COMPLETE (v2.3.4)")
    print("=" * 76)
    print(f" Source Target:        {meta.get('source_redacted_url')}")
    print(f" Overall Readiness:    {exec_sum.get('overall_readiness_score')}/100")
    print(f" Readiness Grade:      {exec_sum.get('readiness_grade')}")
    effort_band = exec_sum.get("effort_band") or f"{exec_sum.get('estimated_remediation_hours')} hours"
    print(f" Remediation Effort:   {effort_band}")
    print(
        f" Severity Breakdown:   P0={b_counts.get('p0_blockers', 0)}  "
        f"P1={b_counts.get('p1_high', 0)}  P2={b_counts.get('p2_cleanup', 0)}"
    )
    print("-" * 76)
    print(" Findings by Category:")
    print(f"   [1] Replication & Encoding:     {b_counts.get('dms_replication_blockers', 0)}")
    print(f"   [2] Referential Integrity:      {b_counts.get('referential_integrity_failures', 0)}")
    print(f"   [3] Data Hygiene:               {b_counts.get('semantic_data_rot', 0)}")
    print(f"   [4] Personal Data Matches:      {b_counts.get('shadow_pii_exposures', 0)}")
    pg_checks = profile.get("pg_upgrade_checks") or {}
    if pg_checks.get("applicable"):
        lr = pg_checks.get("logical_replication") or {}
        coll = pg_checks.get("collation_drift") or {}
        print("-" * 76)
        print(" PostgreSQL Upgrade Catalog Checks (zero table scans):")
        print(f"   * Collation Status:             {coll.get('status', 'UNAVAILABLE')}")
        print(f"   * Installed Extensions:         {len(pg_checks.get('extensions') or [])}")
        print(
            f"   * Logical Replication:          wal_level={lr.get('wal_level') or 'unknown'}, "
            f"{len(lr.get('tables_missing_pk_default_replica_identity') or [])} table(s) missing PK w/ default replica identity"
        )
        print(f"   * UNLOGGED Tables:              {len(pg_checks.get('unlogged_tables') or [])}")
        print(f"   * INT4 Sequences >70% Full:     {len(pg_checks.get('int4_sequence_saturation') or [])}")
    print("-" * 76)
    print(" Generated Artifacts:")
    print(f"   * Executive HTML Dossier:       {html_report_path}")
    print(f"   * Raw Audit Evidence Contract:  {os.path.join(os.path.dirname(html_report_path), 'profile.json')}")
    print(f"   * dbt Staging & Quarantine:     {dbt_dir}/models/staging/")
    print(f"   * DBA Diagnostic SQL Queries:   {dbt_dir}/diagnostics/")
    print("=" * 76 + "\n")


def cmd_seed_demo(args):
    out = seed_dirty_gov_db.seed_database(args.out)
    print(f"Successfully generated corrupted UK council test database: {out}")


def _scrub_secret_text(text: str, raw_db_url: str) -> str:
    """Scrubs raw db_url and inline password substrings from error messages."""
    scrubbed = text.replace(raw_db_url, profiler.mask_db_url(raw_db_url, redact_target=True))
    m = re.search(r"://[^/@:]+:([^/@]+)@", raw_db_url)
    if m and m.group(1):
        scrubbed = scrubbed.replace(m.group(1), "***")
    return scrubbed


def cmd_audit(args):
    db_url = args.db or os.environ.get("SCHEMAFIRST_DB_URL") or os.environ.get("DATABASE_URL")
    if not db_url:
        print(
            "Error: Database URL required via --db, SCHEMAFIRST_DB_URL, or DATABASE_URL.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    if args.db and re.search(r"://[^/@:]+:[^/@]+@", args.db):
        print(
            "[!] Warning: Password passed via --db CLI flag (visible in process table). "
            "Prefer SCHEMAFIRST_DB_URL or DATABASE_URL environment variable.",
            file=sys.stderr,
        )

    branding = reportgen.resolve_branding(
        brand_config_path=args.brand_config,
        brand_name=args.brand_name,
        brand_color=args.brand_color,
        brand_logo=args.brand_logo,
        brand_footer=args.brand_footer,
    )

    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)

    profile_json_path = os.path.join(out_dir, "profile.json")
    html_report_path = os.path.join(out_dir, "migration_readiness_report.html")
    dbt_dir = os.path.join(out_dir, "generated_dbt")

    display_target = args.label or profiler.mask_db_url(db_url, redact_target=True)
    print(f"[*] Profiling legacy database: {display_target}...")
    try:
        profile = profiler.run_profile(
            db_url=db_url,
            out_path=profile_json_path,
            rules_path=args.rules,
            schema=args.schema,
            statement_timeout_ms=args.statement_timeout,
            label=args.label,
            max_scan_rows=args.max_scan_rows,
        )
    except Exception as exc:  # noqa: BLE001
        safe_msg = _scrub_secret_text(str(exc), db_url)
        print(f"Error: Audit failed ({type(exc).__name__}): {safe_msg}", file=sys.stderr)
        raise SystemExit(1) from None

    print("[*] Compiling dbt staging package and diagnostic packs...")
    codegen.compile_dbt_package(profile_path=profile_json_path, out_dir=dbt_dir)

    print("[*] Generating air-gapped HTML schema audit...")
    reportgen.generate_dossier(
        profile=profile,
        output_html_path=html_report_path,
        dbt_dir=dbt_dir,
        branding=branding,
    )

    print_cli_summary(profile, html_report_path, dbt_dir)


def main():
    parser = argparse.ArgumentParser(
        prog="schemafirst",
        description="SchemaFirst: Read-Only Pre-Migration Schema Profiler & dbt Compiler",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 2.3.4",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # seed-demo subcommand
    p_seed = subparsers.add_parser("seed-demo", help="Generate corrupted UK council demo database")
    p_seed.add_argument("--out", default="demo_legacy_council.db", help="Target SQLite file path (default: demo_legacy_council.db)")
    p_seed.set_defaults(func=cmd_seed_demo)

    # audit subcommand
    p_audit = subparsers.add_parser("audit", help="Run full discovery, dbt compiler, and HTML dossier pipeline")
    p_audit.add_argument("--db", default=None, help="Database connection URL (or set SCHEMAFIRST_DB_URL / DATABASE_URL)")
    p_audit.add_argument("--label", default=None, help="Optional safe display label for HTML title and profile.json")
    p_audit.add_argument("--max-scan-rows", type=int, default=500_000, help="Skip full-table FK orphan joins above this row estimate (default: 500000)")
    p_audit.add_argument("--out-dir", default="./audit_output", help="Output directory for generated dossier and dbt package")
    p_audit.add_argument("--rules", default=None, help="Path to custom rules.yaml file")
    p_audit.add_argument("--schema", default=None, help="Optional database schema name to profile")
    p_audit.add_argument(
        "--statement-timeout",
        type=int,
        default=30000,
        help="Statement timeout in milliseconds for PostgreSQL queries (default: 30000)",
    )
    p_audit.add_argument("--brand-name", default=None, help="White-label brand name for HTML dossier header")
    p_audit.add_argument("--brand-color", default=None, help="White-label hex brand color (e.g. #0F172A)")
    p_audit.add_argument("--brand-logo", default=None, help="White-label logo URL (https://, http://, or data:image/...;base64,...)")
    p_audit.add_argument("--brand-footer", default=None, help="White-label footer text for HTML dossier")
    p_audit.add_argument("--brand-config", default=None, help="Path to YAML or JSON branding configuration file")
    p_audit.set_defaults(func=cmd_audit)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
