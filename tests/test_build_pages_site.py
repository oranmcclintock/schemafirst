"""Unit and invariant tests for benchmarks/build_pages_site.py."""

import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from benchmarks import build_pages_site as bps  # noqa: E402


def _make_scorecard(pg_label: str, diag_ok: int, diag_tot: int, stg_ok: int, stg_tot: int, tables: int) -> dict:
    return {
        "generated_at": "2026-12-21T14:20:00+00:00",
        "seed": 42,
        "total_audits": 18,
        "audits_100pct_pass": 18,
        "diagnostic_queries_executed": diag_tot,
        "diagnostic_queries_passed": diag_ok,
        "staging_models_executed": stg_tot,
        "staging_models_passed": stg_ok,
        "overall_sql_success_rate_pct": 100.0,
        "tiers": {
            "oss_production": {"schemas_passed": 6, "schemas_total": 6, "sql_success_rate_pct": 100.0},
            "chaos_fuzzer": {"schemas_passed": 5, "schemas_total": 5, "sql_success_rate_pct": 100.0},
            "curated_fixtures": {"schemas_passed": 7, "schemas_total": 7, "sql_success_rate_pct": 100.0},
        },
        "details": [
            {"pg_version": pg_label, "database": "odoo_erp", "tables": tables, "status": "PASS"},
        ],
    }


def _seed_inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    sc_dir = tmp_path / "scorecards"
    sc_dir.mkdir()
    for pg, tbls in (("pg14", 550), ("pg16", 554), ("pg17", 554), ("pg18", 554)):
        (sc_dir / f"scorecard-{pg}.json").write_text(
            json.dumps(_make_scorecard(pg, 600, 600, 550, 550, tbls)),
            encoding="utf-8",
        )

    dossiers_dir = tmp_path / "dossiers-pg16"
    for name in ("odoo_erp", "canvas_lms"):
        d = dossiers_dir / name
        d.mkdir(parents=True)
        (d / "migration_readiness_report.html").write_text(
            f"<!DOCTYPE html><html><head><title>{name}</title></head><body><h1>{name}</h1></body></html>",
            encoding="utf-8",
        )

    demo_dir = tmp_path / "demo_dossier"
    demo_dir.mkdir()
    (demo_dir / "migration_readiness_report.html").write_text(
        "<!DOCTYPE html><html><head><title>Council</title></head><body><h1>Council</h1></body></html>",
        encoding="utf-8",
    )
    (demo_dir / "profile.json").write_text(json.dumps({"metadata": {"schemafirst_version": "2.3.1"}}), encoding="utf-8")
    return sc_dir, dossiers_dir, demo_dir


def test_build_site_emits_all_artifacts_and_conserves_totals(tmp_path: Path):
    sc_dir, dossiers_dir, demo_dir = _seed_inputs(tmp_path)
    out_dir = tmp_path / "_site"

    bps.build_site(
        scorecards_dir=sc_dir,
        dossiers_dir=dossiers_dir,
        demo_dossier_dir=demo_dir,
        out_dir=out_dir,
        base_url="https://schemafirst.parkanore.com",
        strict=True,
    )

    for rel in (
        "index.html",
        "dossiers/council.html",
        "dossiers/odoo_erp.html",
        "dossiers/canvas_lms.html",
        "latest_scorecard.json",
        "profile.json",
        "CNAME",
        "robots.txt",
        "sitemap.xml",
        "llms.txt",
    ):
        assert (out_dir / rel).exists(), f"Missing generated Pages artifact: {rel}"

    assert (out_dir / "CNAME").read_text(encoding="utf-8").strip() == "schemafirst.parkanore.com"
    assert "Sitemap: https://schemafirst.parkanore.com/sitemap.xml" in (out_dir / "robots.txt").read_text(encoding="utf-8")
    assert "/dossiers/odoo_erp.html" in (out_dir / "sitemap.xml").read_text(encoding="utf-8")
    assert (out_dir / "llms.txt").read_text(encoding="utf-8").startswith("# SchemaFirst")

    merged = json.loads((out_dir / "latest_scorecard.json").read_text(encoding="utf-8"))
    assert merged["totals"]["sql_executed"] == 4 * (600 + 550)
    assert merged["totals"]["sql_passed"] == 4 * (600 + 550)
    assert merged["totals"]["tables"] == 550 + 554 + 554 + 554

    index_html = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "oranmcclintock10@gmail.com" in index_html
    assert '<link rel="canonical" href="https://schemafirst.parkanore.com/">' in index_html
    assert "application/ld+json" in index_html
    assert "/home/" not in index_html
    assert "sweeny" not in index_html

    # CSS <= 60 lines and >= 12px floor
    style_m = re.search(r"<style>(.*?)</style>", index_html, re.DOTALL)
    assert style_m is not None
    style_txt = style_m.group(1)
    assert "--background:" in style_txt
    assert len(style_txt.splitlines()) <= 60
    for px_m in re.finditer(r"font-size\s*:\s*(\d+)px", style_txt):
        assert int(px_m.group(1)) >= 12


def test_build_site_strict_fails_on_missing_dossier(tmp_path: Path):
    sc_dir, dossiers_dir, demo_dir = _seed_inputs(tmp_path)
    (dossiers_dir / "odoo_erp" / "migration_readiness_report.html").unlink()
    (dossiers_dir / "canvas_lms" / "migration_readiness_report.html").unlink()
    out_dir = tmp_path / "_site"

    with pytest.raises(FileNotFoundError):
        bps.build_site(
            scorecards_dir=sc_dir,
            dossiers_dir=dossiers_dir,
            demo_dossier_dir=demo_dir,
            out_dir=out_dir,
            strict=True,
        )
