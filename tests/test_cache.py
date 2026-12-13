import asyncio
from datetime import UTC, datetime
from email.utils import format_datetime

import httpx
import pytest

from ti_mcp import server


@pytest.fixture
def local_state(tmp_path, monkeypatch):
    monkeypatch.setenv("TI_MCP_CACHE_PATH", str(tmp_path / "state.sqlite3"))
    for key in ("ABUSEIPDB_API_KEY", "OTX_API_KEY", "URLSCAN_API_KEY", "VT_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("TI_MCP_CRT_SH_BUDGET", "20/60")
    clock = [1_800_000_000.0]
    monkeypatch.setattr(server, "time", lambda: clock[0], raising=False)
    return clock


def lookup(value, respond, *, fresh=False):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            options = {"fresh": True} if fresh else {}
            return await server.lookup(value, client, **options)

    return asyncio.run(run()).sources[0]


def test_cache_hit_keeps_original_timestamp_and_marks_evidence(local_state):
    def respond(request):
        assert request.url.params["q"] == "example.test"
        return httpx.Response(200, json=[{"name_value": "Untrusted example evidence"}])

    first = lookup("EXAMPLE.TEST.", respond)
    assert not getattr(first, "cached", True)
    assert first.fetched_at == datetime.fromtimestamp(local_state[0], UTC)
    local_state[0] += 1

    def unexpected(_):
        pytest.fail("The normalized domain should be served from SQLite")

    second = lookup("example.test", unexpected)
    assert second.cached
    assert second.fetched_at == first.fetched_at
    assert second.evidence[0].untrusted is True
    assert second.evidence[0].value == "Untrusted example evidence"


def test_miss_expires_earlier_than_found(local_state, monkeypatch):
    monkeypatch.setenv("TI_MCP_CRT_SH_TTL_FOUND", "60")
    monkeypatch.setenv("TI_MCP_CRT_SH_TTL_NOT_FOUND", "10")

    def respond(request):
        if request.url.params["q"] == "miss.test":
            return httpx.Response(200, json=[])
        return httpx.Response(200, json=[{"name_value": "found.test"}])

    assert lookup("miss.test", respond).status == "not_found"
    assert lookup("found.test", respond).status == "found"
    local_state[0] += 10
    assert not getattr(lookup("miss.test", respond), "cached", True)
    assert lookup("found.test", respond).cached
    local_state[0] += 50
    assert not lookup("found.test", respond).cached


def test_unavailable_is_not_cached_and_fresh_replaces_cached_answer(local_state):
    responses = iter([httpx.Response(503), httpx.Response(200, json=[])])
    assert lookup("example.test", lambda _: next(responses)).status == "unavailable"
    assert lookup("example.test", lambda _: next(responses)).status == "not_found"

    def hit(_):
        return httpx.Response(200, json=[{"name_value": "example.test"}])

    assert lookup("example.test", hit, fresh=True).status == "found"
    assert lookup("example.test", hit).cached


def test_budget_persists_across_lookups_and_fresh_respects_it(local_state, monkeypatch):
    monkeypatch.setenv("TI_MCP_CRT_SH_BUDGET", "1/60")

    def respond(_):
        return httpx.Response(200, json=[])

    lookup("example.test", respond)

    def unexpected(_):
        pytest.fail("A spent budget must prevent a network request")

    spent = lookup("example.test", unexpected, fresh=True)
    assert spent.status == "unavailable"
    assert spent.reason == "local_budget_exhausted"
    assert spent.fetched_at is None
    local_state[0] += 60
    assert lookup("different.test", respond).status == "not_found"


@pytest.mark.parametrize("as_http_date", [False, True])
def test_retry_after_blocks_followup_across_indicators(local_state, as_http_date):
    deadline = datetime.fromtimestamp(local_state[0] + 30, UTC)
    retry_after = format_datetime(deadline, usegmt=True) if as_http_date else "30"
    first = lookup(
        "example.test",
        lambda _: httpx.Response(429, headers={"Retry-After": retry_after}),
    )
    assert first.retry_after.value == retry_after

    def unexpected(_):
        pytest.fail("No network request should run during a provider cooldown")

    limited = lookup("different.test", unexpected)
    assert limited.reason == "rate_limited"
    assert limited.fetched_at is None
    local_state[0] += 30
    assert lookup("different.test", lambda _: httpx.Response(200, json=[])).status == (
        "not_found"
    )


def test_status_omits_keys_and_cache_clear_preserves_budget(
    local_state, monkeypatch, capsys
):
    monkeypatch.setenv("TI_MCP_CRT_SH_BUDGET", "2/60")
    monkeypatch.setenv("VT_API_KEY", "fixture-value-do-not-return")

    def respond(request):
        if request.url.host == "crt.sh":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    def statuses():
        tool = getattr(server, "source_status", None)
        assert callable(tool)
        return {item.source: item for item in asyncio.run(tool())}

    lookup("example.test", respond)
    before = statuses()
    assert before["crt.sh"].cache_entries == 1
    assert before["crt.sh"].remaining_budget["60"] == 1
    assert before["virustotal"].key_configured
    assert "fixture-value-do-not-return" not in before["virustotal"].model_dump_json()

    monkeypatch.setattr("sys.argv", ["ti-mcp", "cache", "clear"])
    server.main()
    assert "cache" in capsys.readouterr().out.lower()
    after = statuses()
    assert after["crt.sh"].cache_entries == 0
    assert after["crt.sh"].remaining_budget["60"] == 1


def test_url_paths_and_queries_are_kept_as_supplied(local_state, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "fixture")

    def respond(_):
        return httpx.Response(404)

    assert lookup(" https://example.test/Path?a=1&b=2 ", respond).status == "not_found"
    assert not getattr(
        lookup("https://example.test/path?b=2&a=1", respond), "cached", True
    )
    assert lookup("https://example.test/Path?a=1&b=2", respond).cached


def test_concurrent_lookups_cannot_overspend_the_same_budget(local_state, monkeypatch):
    monkeypatch.setenv("TI_MCP_CRT_SH_BUDGET", "1/60")

    async def respond(_):
        await asyncio.sleep(0)
        return httpx.Response(200, json=[])

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            return await asyncio.gather(
                server.lookup("first.test", client),
                server.lookup("second.test", client),
            )

    assert sorted(result.sources[0].reason for result in asyncio.run(run())) == [
        "local_budget_exhausted",
        "no_certificate_record",
    ]


@pytest.mark.parametrize(
    ("original", "canonical", "expected_source"),
    [
        ("2001:0DB8:0:0:0:0:0:1", "2001:db8::1", "internetdb"),
        ("A" * 64, "a" * 64, "otx"),
    ],
)
def test_normalized_indicators_reuse_the_same_cache_entry(
    local_state, monkeypatch, original, canonical, expected_source
):
    if expected_source == "otx":
        monkeypatch.setenv("OTX_API_KEY", "fixture")
    initial = lookup(original, lambda _: httpx.Response(404))
    assert initial.source == expected_source
    assert not initial.cached

    def unexpected(_):
        pytest.fail("The canonical spelling should reuse the result")

    assert lookup(canonical, unexpected).cached


def test_lowered_ttl_applies_to_previously_cached_results(local_state, monkeypatch):
    lookup("example.test", lambda _: httpx.Response(200, json=[]))
    local_state[0] += 10
    monkeypatch.setenv("TI_MCP_CRT_SH_TTL_NOT_FOUND", "0")
    result = lookup(
        "example.test",
        lambda _: httpx.Response(200, json=[{"name_value": "example.test"}]),
    )
    assert result.status == "found"
    assert not result.cached


def test_lookup_fails_closed_when_database_is_unavailable(
    local_state, monkeypatch, tmp_path
):
    monkeypatch.setenv("TI_MCP_CACHE_PATH", str(tmp_path))

    def unexpected(_):
        pytest.fail("Do not issue a request without a local quota reservation")

    result = lookup("example.test", unexpected)
    assert result.reason == "local_state_unavailable"
    assert result.fetched_at is None


def test_status_with_no_database_does_not_create_one(local_state, tmp_path):
    statuses = asyncio.run(server.source_status())
    assert {item.source for item in statuses} == {
        "crt.sh",
        "internetdb",
        "otx",
        "virustotal",
        "urlscan",
        "abuseipdb",
    }
    assert all(item.cache_entries == 0 for item in statuses)
    assert not (tmp_path / "state.sqlite3").exists()
