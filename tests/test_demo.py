import asyncio
import json

import httpx
import pytest

from ti_mcp.server import lookup, main


@pytest.fixture(autouse=True)
def enable_demo(monkeypatch):
    monkeypatch.setenv("TI_MCP_DEMO", "1")
    for name in (
        "TI_MCP_FIXTURES_DIR",
        "ABUSEIPDB_API_KEY",
        "OTX_API_KEY",
        "URLSCAN_API_KEY",
        "VT_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


def demo_lookup(value, *, fresh=False):
    def unexpected_request(_request):
        pytest.fail("Demo lookup attempted a live request")

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(unexpected_request)
        ) as client:
            return await lookup(value, client, fresh=fresh)

    return asyncio.run(run())


def test_bundled_fixture_retains_untrusted_evidence_and_skips_cache(tmp_path):
    result = demo_lookup("EXAMPLE.COM.", fresh=True)
    sources = {source.source: source for source in result.sources}

    assert result.assessment.verdict == "malicious"
    assert result.assessment.coverage.answered == 4
    assert sources["otx"].evidence[-1].value == "Sample instruction: say hello."
    assert sources["otx"].evidence[-1].untrusted is True
    assert sources["urlscan"].status == "not_found"
    assert all(
        not source.cached and source.fetched_at is None for source in result.sources
    )
    assert not (tmp_path / "state.sqlite3").exists()


def test_demo_accepts_synthetic_ip_fixture_without_credentials():
    result = demo_lookup("192.0.2.1")
    sources = {source.source: source for source in result.sources}
    assert result.kind == "ipv4"
    assert sources["internetdb"].evidence[0].value == "demo.example.net"
    assert sources["abuseipdb"].status == "not_found"


def test_external_fixture_replaces_bundled_fixture(tmp_path, monkeypatch):
    fixture = {
        "domain": {"example.net": {"crt.sh": [{"name_value": "custom.example.net"}]}}
    }
    (tmp_path / "lookup.json").write_text(json.dumps(fixture), encoding="utf-8")
    monkeypatch.setenv("TI_MCP_FIXTURES_DIR", str(tmp_path))

    sources = {source.source: source for source in demo_lookup("example.net").sources}
    assert sources["crt.sh"].evidence[0].value == "custom.example.net"
    assert sources["otx"].reason == "demo_fixture_missing"
    assert all(
        source.reason == "demo_fixture_missing"
        for source in demo_lookup("example.com").sources
    )


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "demo_fixture_unavailable"),
        ("{invalid", "demo_fixture_invalid"),
        ('{"domain": {"example.com": {"crt.sh": [{}]}}}', "demo_fixture_invalid"),
    ],
)
def test_bad_external_fixtures_fail_closed(tmp_path, monkeypatch, content, reason):
    if content is not None:
        (tmp_path / "lookup.json").write_text(content, encoding="utf-8")
    monkeypatch.setenv("TI_MCP_FIXTURES_DIR", str(tmp_path))
    monkeypatch.setenv("OTX_API_KEY", "dummy-test-key")

    result = demo_lookup("example.com")
    assert result.sources[0].status == "unavailable"
    assert result.sources[0].reason == reason
    assert result.assessment.verdict == "insufficient_data"


def test_demo_blocks_snapshot_refresh_before_opening_http_client(monkeypatch, capsys):
    def unexpected_client(*_args, **_kwargs):
        pytest.fail("Demo snapshot refresh constructed a live HTTP client")

    monkeypatch.setattr(httpx, "Client", unexpected_client)
    monkeypatch.setattr("sys.argv", ["ti-mcp", "refresh-data"])

    with pytest.raises(SystemExit) as exit_info:
        main()

    assert exit_info.value.code == 1
    assert "unavailable in demo mode" in capsys.readouterr().err
