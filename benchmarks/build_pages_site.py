#!/usr/bin/env python3
"""
Static GitHub Pages site builder for SchemaFirst.

Combines the PG 14/16/17/18 forward-test scorecards, real production dossiers
(Odoo ERP, Canvas LMS), and the UK Council demo dossier into a clean,
zero-overflow `_site/` directory ready for `actions/deploy-pages@v4`.
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _find_scorecards(scorecards_dir: Path) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    if not scorecards_dir.exists():
        return found
    for path in sorted(scorecards_dir.rglob("scorecard-pg*.json")):
        key = path.stem.replace("scorecard-", "")
        found[key] = json.loads(path.read_text(encoding="utf-8"))
    return found


def _render_index_html(
    merged: dict[str, Any],
    base_url: str,
    dossier_entries: list[dict[str, Any]],
) -> str:
    base_clean = base_url.rstrip("/")
    canonical = f"{base_clean}/"
    totals = merged["totals"]
    versions = merged["versions"]
    gen_at = html.escape(str(merged["generated_at"])[:19].replace("T", " ") + " UTC")
    seed_val = next((sc.get("seed") for sc in versions.values() if "seed" in sc), "42")

    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "SoftwareApplication",
            "name": "SchemaFirst",
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Linux, macOS, Windows",
            "url": canonical,
            "description": (
                "Read-only PostgreSQL & SQLite pre-migration schema auditor and dbt staging generator. "
                "Verified live across PostgreSQL 14, 16, 17, and 18."
            ),
        },
        ensure_ascii=False,
    ).replace("<", "\\u003c").replace(">", "\\u003e")

    rows_html: list[str] = []
    for pg_key in ("pg14", "pg16", "pg17", "pg18"):
        sc = versions.get(pg_key)
        if not sc:
            rows_html.append(
                f"<tr><td><code>{html.escape(pg_key.upper())}</code></td>"
                "<td colspan=\"5\">No scorecard in local dry-run</td></tr>"
            )
            continue
        tiers = sc.get("tiers", {})
        oss = tiers.get("oss_production", {})
        chaos = tiers.get("chaos_fuzzer", {})
        curated = tiers.get("curated_fixtures", {})
        sql_exec = int(sc.get("diagnostic_queries_executed", 0)) + int(sc.get("staging_models_executed", 0))
        sql_ok = int(sc.get("diagnostic_queries_passed", 0)) + int(sc.get("staging_models_passed", 0))
        pct = float(sc.get("overall_sql_success_rate_pct", 0.0))
        rows_html.append(
            "<tr>"
            f"<td><code>PostgreSQL {html.escape(pg_key.replace('pg', ''))}</code></td>"
            f"<td>{oss.get('schemas_passed', 0)}/{oss.get('schemas_total', 0)}</td>"
            f"<td>{chaos.get('schemas_passed', 0)}/{chaos.get('schemas_total', 0)}</td>"
            f"<td>{curated.get('schemas_passed', 0)}/{curated.get('schemas_total', 0)}</td>"
            f"<td class=\"num\">{sql_ok}/{sql_exec}</td>"
            f"<td class=\"num\"><strong>{pct:.2f}%</strong></td>"
            "</tr>"
        )

    tier_labels = [
        ("oss_production", "Open-source Postgres schemas (PG 16)"),
        ("chaos_fuzzer", f"Weekly randomized schemas (PG 16, seed {seed_val})"),
        ("curated_fixtures", "Edge-case regression schemas (PG 16)"),
        ("sqlite_demo", "SQLite demo"),
    ]
    dossier_sections: list[str] = []
    for tkey, tlabel in tier_labels:
        items = [d for d in dossier_entries if d["tier"] == tkey]
        if not items:
            continue
        li_html = []
        for d in items:
            href = html.escape(d["href"])
            name = html.escape(d["name"])
            meta = html.escape(d["meta"])
            li_html.append(f'<li><a href="{href}"><code>{name}</code></a>: {meta}</li>')
        dossier_sections.append(f"<h3>{html.escape(tlabel)}</h3>\n      <ul>\n        " + "\n        ".join(li_html) + "\n      </ul>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="icon" href="data:,">
  <title>SchemaFirst: Live PostgreSQL 14/16/17/18 Forward-Test &amp; Demo Dossiers</title>
  <meta name="description" content="Read-only PostgreSQL and SQLite pre-migration schema auditor. Live forward-test scorecard across PG 14, 16, 17, and 18 plus sample HTML dossiers.">
  <link rel="canonical" href="{html.escape(canonical)}">
  <script type="application/ld+json">{json_ld}</script>
  <style>
    :root {{ --background: #ffffff; --brand-accent: #0F172A; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--background); color: #111; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; overflow-wrap: anywhere; }}
    a {{ color: var(--brand-accent); overflow-wrap: anywhere; }}
    .wrap {{ max-width: 960px; margin: 0 auto; padding: 24px 16px 48px; }}
    header {{ border-bottom: 2px solid var(--brand-accent); padding-bottom: 12px; margin-bottom: 24px; }}
    h1 {{ font-size: 20px; margin: 0 0 6px; }}
    h2 {{ font-size: 16px; margin: 24px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #ccc; }}
    p {{ margin: 0 0 10px; }}
    ul {{ margin: 8px 0 16px; padding-left: 20px; }}
    li {{ margin-bottom: 6px; }}
    .kpi-strip {{ display: flex; flex-wrap: wrap; gap: 16px 28px; margin: 14px 0 20px; }}
    .stat-card {{ min-width: 140px; }}
    .stat-label {{ font-size: 12px; color: #555; }}
    .stat-val {{ font-size: 18px; font-weight: 600; font-variant-numeric: tabular-nums; }}
    .table-wrap {{ max-width: 100%; overflow-x: auto; margin: 10px 0 16px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #ddd; }}
    th {{ border-bottom: 1px solid #999; font-weight: 600; }}
    .num {{ font-variant-numeric: tabular-nums; }}
    .callout {{ padding: 8px 10px; border-left: 3px solid #666; background: #f8f8f8; margin: 12px 0; font-size: 13px; }}
    footer {{ border-top: 1px solid #ccc; margin-top: 32px; padding-top: 12px; font-size: 12px; color: #555; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>SchemaFirst live demo &amp; test runs</h1>
      <p>Read-only PostgreSQL and SQLite pre-migration auditor. Run one command before a migration to surface missing PKs, circular FKs, sequence lag, encoding corruption, and unmasked PII without writing raw cell values to disk.</p>
      <p><code>schemafirst audit --db postgresql+psycopg://readonly@host:5432/db --out-dir ./audit_out</code></p>
    </header>
    <main>
      <h2>Start here (best examples to inspect)</h2>
      <ul>
        <li><a href="dossiers/council.html"><strong>UK Council Legacy DB (SQLite, 36.8k rows, score 48/100)</strong></a>: full walkthrough showing missing PKs, inferred shadow FKs, orphan counts, CP1252 mojibake, UK NINO/NHS patterns, and generated dbt SQL.</li>
        <li><a href="dossiers/dirty_legacy.html"><strong>Dirty Legacy Postgres (PG 16, score 67/100)</strong></a>: shows PostgreSQL <code>MONEY</code>/<code>BYTEA</code>, sequence lag (<code>setval()</code> reset SQL), impossible dates (<code>1990-02-30</code>), and composite PKs.</li>
        <li><a href="dossiers/odoo_erp.html"><strong>Odoo ERP (PG 16, 168 tables)</strong></a>: real third-party ERP schema showing missing PKs for logical replication and 197 circular FK cycles.</li>
      </ul>

      <section class="kpi-strip" aria-label="Forward-test summary">
        <div class="stat-card"><div class="stat-label">CI audits passed</div><div class="stat-val">{totals["audits_passed"]}/{totals["audits_total"]}</div></div>
        <div class="stat-card"><div class="stat-label">Live SQL queries run</div><div class="stat-val">{totals["sql_passed"]}/{totals["sql_executed"]}</div></div>
        <div class="stat-card"><div class="stat-label">Tables checked</div><div class="stat-val">{totals["tables"]}</div></div>
        <div class="stat-card"><div class="stat-label">Last CI run</div><div class="stat-val" style="font-size:14px">{gen_at}</div></div>
      </section>

      <div class="callout">
        Read-only (<code>default_transaction_read_only=on</code>, <code>statement_timeout</code>) with no raw cell values written to disk.
        JSON outputs: <a href="latest_scorecard.json">latest_scorecard.json</a>, <a href="profile.json">profile.json</a>, <a href="https://github.com/oranmcclintock/schemafirst">GitHub</a>.
      </div>

      <h2>PostgreSQL 14, 16, 17, and 18 test matrix</h2>
      <div class="table-wrap" tabindex="0">
        <table>
          <thead>
            <tr>
              <th scope="col">Engine</th>
              <th scope="col">OSS Prod</th>
              <th scope="col">Chaos Fuzzer</th>
              <th scope="col">Curated</th>
              <th scope="col">Live SQL Executed</th>
              <th scope="col">Pass Rate</th>
            </tr>
          </thead>
          <tbody>
            {"".join(rows_html)}
          </tbody>
        </table>
      </div>

      <details>
        <summary>Browse all {len(dossier_entries)} generated reports from this CI run (OSS, weekly randomized, fixtures)</summary>
        {"".join(dossier_sections)}
      </details>
    </main>
    <footer>
      Generated by SchemaFirst v2.3.1 (read-only schema audit). Want a free 10-min async teardown of a redacted <code>profile.json</code> for a Pre-Migration Cutover Kit? Email <a href="mailto:oranmcclintock10@gmail.com">oranmcclintock10@gmail.com</a>.
    </footer>
  </div>
</body>
</html>
"""


def build_site(
    scorecards_dir: Path,
    dossiers_dir: Path | None,
    demo_dossier_dir: Path,
    out_dir: Path,
    base_url: str = "https://schemafirst.parkanore.com",
    strict: bool = False,
) -> Path:
    """Build the complete static GitHub Pages site in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dossiers_out = out_dir / "dossiers"
    dossiers_out.mkdir(parents=True, exist_ok=True)

    scorecards = _find_scorecards(scorecards_dir)
    if strict and len(scorecards) < 4:
        raise FileNotFoundError(
            f"Expected 4 PG scorecards in {scorecards_dir}, found {sorted(scorecards.keys())}"
        )

    tot_sql_exec = 0
    tot_sql_ok = 0
    tot_tables = 0
    tot_audits = 0
    tot_audits_ok = 0
    for sc in scorecards.values():
        tot_sql_exec += int(sc.get("diagnostic_queries_executed", 0)) + int(sc.get("staging_models_executed", 0))
        tot_sql_ok += int(sc.get("diagnostic_queries_passed", 0)) + int(sc.get("staging_models_passed", 0))
        tot_tables += sum(int(d.get("tables", 0)) for d in sc.get("details", []))
        tot_audits += int(sc.get("total_audits", 0))
        tot_audits_ok += int(sc.get("audits_100pct_pass", 0))

    merged = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url.rstrip("/"),
        "versions": scorecards,
        "totals": {
            "tables": tot_tables,
            "sql_executed": tot_sql_exec,
            "sql_passed": tot_sql_ok,
            "audits_passed": tot_audits_ok,
            "audits_total": tot_audits,
        },
    }
    (out_dir / "latest_scorecard.json").write_text(json.dumps(merged, indent=2), encoding="utf-8")

    # Dynamically discover all dossiers from PG 16 forward-test run + SQLite council demo
    pg16_details = {
        d["database"]: d
        for d in (scorecards.get("pg16", {}).get("details", []))
        if "database" in d
    }
    dossier_entries: list[dict[str, Any]] = []

    if dossiers_dir and dossiers_dir.exists():
        for html_src in sorted(dossiers_dir.glob("*/migration_readiness_report.html")):
            dbname = html_src.parent.name
            dest_name = f"{dbname}.html"
            shutil.copy2(html_src, dossiers_out / dest_name)
            detail = pg16_details.get(dbname, {})
            tier = detail.get("tier", "oss_production")
            tables = detail.get("tables", "?")
            score = detail.get("readiness_score")
            score_txt = f"score {score}/100" if score is not None else "audited"
            sql_ok = int(detail.get("diag_passed", 0)) + int(detail.get("stg_passed", 0))
            sql_tot = int(detail.get("diag_total", 0)) + int(detail.get("stg_total", 0))
            dossier_entries.append({
                "tier": tier,
                "name": dbname,
                "href": f"dossiers/{dest_name}",
                "meta": f"{tables} tables, {score_txt}, {sql_ok}/{sql_tot} live SQL passed",
            })

    if strict and not dossier_entries:
        raise FileNotFoundError(f"No PG 16 dossiers found under {dossiers_dir}")

    council_html = demo_dossier_dir / "migration_readiness_report.html"
    council_profile = demo_dossier_dir / "profile.json"
    if council_html.exists():
        shutil.copy2(council_html, dossiers_out / "council.html")
        dossier_entries.append({
            "tier": "sqlite_demo",
            "name": "uk_council_legacy_sqlite",
            "href": "dossiers/council.html",
            "meta": "15 tables, 36.8k rows (missing PKs, shadow FKs, CP1252 mojibake, UK NINO/NHS patterns)",
        })
    elif strict:
        raise FileNotFoundError(f"Missing council demo HTML: {council_html}")

    if council_profile.exists():
        shutil.copy2(council_profile, out_dir / "profile.json")
    elif strict:
        raise FileNotFoundError(f"Missing council profile.json: {council_profile}")

    # Write index.html
    (out_dir / "index.html").write_text(
        _render_index_html(merged, base_url, dossier_entries),
        encoding="utf-8",
    )

    # Write CNAME, robots.txt, sitemap.xml, llms.txt
    base_clean = base_url.rstrip("/")
    hostname = urlparse(base_clean).hostname or "schemafirst.parkanore.com"
    (out_dir / "CNAME").write_text(f"{hostname}\n", encoding="utf-8")
    (out_dir / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\n\nSitemap: {base_clean}/sitemap.xml\n",
        encoding="utf-8",
    )

    urls = [f"{base_clean}/"] + [f"{base_clean}/{d['href']}" for d in dossier_entries]
    sitemap_entries = "\n".join(f"  <url><loc>{html.escape(u)}</loc></url>" for u in urls)
    (out_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{sitemap_entries}\n"
        "</urlset>\n",
        encoding="utf-8",
    )

    llms_lines = [
        "# SchemaFirst",
        "",
        "Read-only PostgreSQL and SQLite pre-migration schema auditor and dbt staging generator.",
        "",
        "## Live Demo & Verification",
        f"- Hub & PG 14/16/17/18 Scorecard: {base_clean}/",
        f"- Machine-Readable Scorecard: {base_clean}/latest_scorecard.json",
        f"- Sample Audit Profile JSON: {base_clean}/profile.json",
    ]
    for d in dossier_entries:
        llms_lines.append(f"- {d['name']} ({d['meta']}): {base_clean}/{d['href']}")
    (out_dir / "llms.txt").write_text("\n".join(llms_lines) + "\n", encoding="utf-8")

    return out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="Build static GitHub Pages site for SchemaFirst.")
    parser.add_argument("--scorecards", required=True, help="Directory containing scorecard-pg*.json files")
    parser.add_argument("--dossiers-dir", default=None, help="Directory containing odoo_erp/ and canvas_lms/ dossiers")
    parser.add_argument("--demo-dossier-dir", default="demo_dossier", help="Path to committed demo_dossier/")
    parser.add_argument("--out-dir", default="_site", help="Output directory for static site")
    parser.add_argument("--base-url", default="https://schemafirst.parkanore.com", help="Canonical base URL")
    parser.add_argument("--strict", action="store_true", help="Fail if any required scorecard or dossier is missing")
    args = parser.parse_args()

    build_site(
        scorecards_dir=Path(args.scorecards),
        dossiers_dir=Path(args.dossiers_dir) if args.dossiers_dir else None,
        demo_dossier_dir=Path(args.demo_dossier_dir),
        out_dir=Path(args.out_dir),
        base_url=args.base_url,
        strict=args.strict,
    )
    print(f"Built static Pages site in {args.out_dir}")


if __name__ == "__main__":
    main()
