"""Sprint 2 (v2.3.2) unit tests: false-positive guards and PyPI Trusted Publishing workflow."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import flaw_catalog as fc  # noqa: E402


def test_categorical_rate_plan_and_price_tier_do_not_trigger_non_numeric():
    assert fc.detect_non_numeric_in_numeric_col(
        ["enterprise", "pro", "free", "starter"], "rate_plan"
    ) is None
    assert fc.detect_non_numeric_in_numeric_col(
        ["tier_a", "tier_b", "tier_c"], "price_tier"
    ) is None
    # Mixed numeric + dirty text MUST still fire
    match = fc.detect_non_numeric_in_numeric_col(
        ["100.00", "250.50", "TBD", "400.00"], "total_amount"
    )
    assert match is not None
    assert match.flaw_id == "non_numeric_in_numeric_col"


def test_urls_and_timestamps_do_not_trigger_overloaded_freetext():
    assert fc.detect_overloaded_freetext(
        ["See https://example.com/docs/123", "Contact mailto:ops@example.com", "Logged at 14:30:00"],
        "notes",
    ) is None
    # Actual packed key:value pairs MUST still fire
    match = fc.detect_overloaded_freetext(
        ["epc:D asbestos:CHECK damp_flag:TRUE"],
        "notes",
    )
    assert match is not None
    assert match.flaw_id == "overloaded_freetext_column"


def test_pypi_trusted_publishing_workflow_is_valid():
    wf_path = REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml"
    assert wf_path.exists()
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    job = data["jobs"]["build-and-publish"]
    assert job["permissions"]["id-token"] == "write"
    assert any(
        "pypa/gh-action-pypi-publish" in str(step.get("uses", ""))
        for step in job["steps"]
    )
