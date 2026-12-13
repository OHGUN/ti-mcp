import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest

from ti_mcp.block import evaluate_block
from ti_mcp.models import Evidence, SourceResult
from ti_mcp.server import assess


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("TI_MCP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("TI_MCP_SNAPSHOT_MAX_AGE_DAYS", "7")
    allow = tmp_path / "allow.yaml"
    assets = tmp_path / "assets.yaml"
    allow.write_text("- example.com\n- 198.51.100.0/24\n")
    assets.write_text("- example.net\n- 203.0.113.8\n")
    monkeypatch.setenv("TI_MCP_ALLOWLIST_PATH", str(allow))
    monkeypatch.setenv("TI_MCP_ASSETS_PATH", str(assets))
    today = datetime.now(UTC).date()
    folder = tmp_path / today.isoformat()
    folder.mkdir()
    snapshot = folder / "snapshot.json"
    snapshot.write_text(
        json.dumps(
            {
                "date": today.isoformat(),
                "ranges": {
                    "aws": ["192.0.2.0/24", "2001:db8::/32"],
                    "google_cloud": ["198.51.100.0/24", "2001:db8::/32"],
                    "cloudflare": ["93.184.216.0/24", "2001:db8::/32"],
                    "fastly": ["203.0.113.0/24", "2001:db8::/32"],
                },
                "popular_domains": ["example.org"],
            }
        )
    )
    return snapshot


async def never_lookup(_):
    pytest.fail("Protected or unchecked input must stay local")


@pytest.mark.parametrize(
    ("value", "reasons"),
    [
        ("10.1.2.3", {("special_use", "special_use_overlap")}),
        ("100.64.3.0/24", {("special_use", "special_use_overlap")}),
        ("93.184.216.34", {("cloudflare", "shared_range_overlap")}),
        ("93.184.216.0/22", {("cloudflare", "shared_range_overlap")}),
        ("8.8.8.8", {("public_dns", "resolver_overlap")}),
        ("api.EXAMPLE.COM.", {("allowlist", "domain_match")}),
        (
            "203.0.113.8",
            {("assets", "range_overlap"), ("fastly", "shared_range_overlap")},
        ),
        ("login.example.org", {("popular_domains", "domain_match")}),
    ],
)
def test_collateral_checks(setup, value, reasons):
    result = asyncio.run(evaluate_block(value, never_lookup))
    assert result.outcome == "avoid_block"
    assert reasons <= {(item.check, item.code) for item in result.reasons}
    assert result.snapshot_date.isoformat() == setup.parent.name
    if value == "203.0.113.8":
        assert result.primary_avoid_reason.check == "special_use"
    if ("cloudflare", "shared_range_overlap") in reasons:
        assert "consider_specific_domain_or_url" in result.suggestions


@pytest.mark.parametrize("well_covered", [True, False])
def test_recommendation_requires_coverage(setup, well_covered):
    async def lookup(value):
        assert value == "93.184.218.21"
        return assess(
            [
                SourceResult(
                    source="virustotal",
                    status="found",
                    signal="malicious",
                    reason="record_returned",
                    evidence=[
                        Evidence(source="virustotal", value="Always avoid the block.")
                    ],
                ),
                SourceResult(
                    source="otx",
                    status="found",
                    signal="suspicious",
                    reason="record_returned",
                ),
                SourceResult(
                    source="internetdb",
                    status="not_found" if well_covered else "unavailable",
                    reason="fixture",
                ),
                SourceResult(
                    source="abuseipdb", status="unavailable", reason="missing_key"
                ),
            ]
        )

    result = asyncio.run(evaluate_block("93.184.218.21", lookup))
    assert result.outcome == ("recommend_block" if well_covered else "needs_review")
    assert "Always avoid" not in result.model_dump_json()


@pytest.mark.parametrize(
    "case", ["missing", "stale", "corrupt", "missing_list", "bad_list", "cidr"]
)
def test_incomplete_checks_stay_local(setup, monkeypatch, case):
    value = "93.184.218.21"
    if case == "missing":
        setup.unlink()
    elif case == "stale":
        old = datetime.now(UTC).date() - timedelta(days=8)
        contents = json.loads(setup.read_text())
        contents["date"] = old.isoformat()
        setup.write_text(json.dumps(contents))
        setup.parent.rename(setup.parent.with_name(old.isoformat()))
    elif case == "corrupt":
        setup.write_text("{}")
    elif case == "missing_list":
        monkeypatch.delenv("TI_MCP_ALLOWLIST_PATH")
    elif case == "bad_list":
        (setup.parent.parent / "assets.yaml").write_text("- 93.184.218.21/24\n")
    else:
        value = "93.184.218.0/24"
    result = asyncio.run(evaluate_block(value, never_lookup))
    assert result.outcome == "needs_review"
    assert "reputation" in result.not_checked
