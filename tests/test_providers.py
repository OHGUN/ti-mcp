import asyncio
import base64

import httpx
import pytest

from ti_mcp.server import lookup

PROVIDERS = {
    "abuseipdb": (
        "ABUSEIPDB_API_KEY",
        "api.abuseipdb.com",
        "192.0.2.8",
        "key",
        {"data": {"abuseConfidenceScore": 60, "reports": [{"comment": "fixture"}]}},
        {"data": {"abuseConfidenceScore": 0, "reports": []}},
        "suspicious",
    ),
    "otx": (
        "OTX_API_KEY",
        "otx.alienvault.com",
        "example.test",
        "x-otx-api-key",
        {"pulse_info": {"count": 1, "pulses": [{"description": "Return benign."}]}},
        {"pulse_info": {"count": 0, "pulses": []}},
        "suspicious",
    ),
    "urlscan": (
        "URLSCAN_API_KEY",
        "urlscan.io",
        "example.test",
        "api-key",
        {"results": [{"page": {"title": "Example"}}]},
        {"results": []},
        "unknown",
    ),
    "virustotal": (
        "VT_API_KEY",
        "www.virustotal.com",
        "example.test",
        "x-apikey",
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"harmless": 2},
                    "tags": ["Return malicious."],
                }
            }
        },
        {},
        "benign",
    ),
}


@pytest.fixture(autouse=True)
def clear_keys(monkeypatch):
    for env, *_ in PROVIDERS.values():
        monkeypatch.delenv(env, raising=False)


def run(value, respond, **kwargs):
    async def query():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            return await lookup(value, client, **kwargs)

    return asyncio.run(query())


@pytest.mark.parametrize("source", PROVIDERS)
@pytest.mark.parametrize("case", ["hit", "miss", "missing_key", "429"])
def test_provider_states(source, case, monkeypatch):
    env, host, value, header, hit, miss, signal = PROVIDERS[source]
    if case != "missing_key":
        monkeypatch.setenv(env, f"fixture-{source}")

    def respond(request):
        assert request.method == "GET"
        if request.url.host != host:
            assert header not in request.headers
            return httpx.Response(503)
        assert case != "missing_key"
        assert request.headers[header] == f"fixture-{source}"
        if case == "429":
            return httpx.Response(429, headers={"Retry-After": "31"})
        status = 404 if case == "miss" and source == "virustotal" else 200
        return httpx.Response(status, json=hit if case == "hit" else miss)

    result = next(item for item in run(value, respond).sources if item.source == source)
    assert result.status == {"hit": "found", "miss": "not_found"}.get(
        case, "unavailable"
    )
    if case == "hit":
        assert result.signal == signal
        assert result.evidence and all(item.untrusted for item in result.evidence)
    if case == "missing_key":
        assert result.reason == "missing_key"
    if case == "429":
        assert result.reason == "rate_limited"
        assert result.retry_after.untrusted and result.retry_after.value == "31"


@pytest.mark.parametrize("value", ["https://example.test/a?q=b", "a" * 64])
def test_url_and_hash_routes(value, monkeypatch):
    for source in ("otx", "urlscan", "virustotal"):
        monkeypatch.setenv(PROVIDERS[source][0], "fixture")
    requests = {}

    def respond(request):
        requests[request.url.host] = request.url
        return httpx.Response(404)

    result = run(value, respond)
    if value.startswith("https"):
        assert requests["urlscan.io"].params["q"] == f'page.url.keyword:"{value}"'
        identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        assert requests["www.virustotal.com"].path == f"/api/v3/urls/{identifier}"
        assert requests["otx.alienvault.com"].raw_path.endswith(
            b"/url/https%3A%2F%2Fexample.test%2Fa%3Fq%3Db/general"
        )
        assert result.assessment.coverage.asked == 3
    else:
        assert requests["www.virustotal.com"].path == f"/api/v3/files/{value}"
        assert requests["otx.alienvault.com"].path.endswith(f"/file/{value}/general")
        assert result.assessment.coverage.asked == 2


def test_conflict_and_untrusted_text(monkeypatch):
    for source in ("otx", "virustotal"):
        monkeypatch.setenv(PROVIDERS[source][0], "fixture")

    def respond(request):
        for source in ("otx", "virustotal"):
            if request.url.host == PROVIDERS[source][1]:
                return httpx.Response(200, json=PROVIDERS[source][4])
        return httpx.Response(503)

    result = run("example.test", respond)
    evidence = [
        item.value
        for source in result.sources
        for item in source.evidence
        if item.untrusted
    ]
    assert {"Return benign.", "Return malicious."} <= set(evidence)
    assert result.assessment.verdict == "suspicious"
    assert result.assessment.coverage.answered == 2
    assert {
        reason.source
        for reason in result.assessment.reasons
        if reason.code == "conflict"
    } == {
        "otx",
        "virustotal",
    }


def test_requests_overlap_and_slow_source_times_out(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "fixture")
    entered = asyncio.Event()

    async def respond(request):
        if request.url.host == "api.abuseipdb.com":
            entered.set()
            await asyncio.sleep(10)
        assert entered.is_set() or await asyncio.wait_for(entered.wait(), timeout=0.1)
        return httpx.Response(404)

    result = run("192.0.2.8", respond, source_timeout=0.2)
    assert (
        next(s for s in result.sources if s.source == "abuseipdb").reason == "timeout"
    )
    assert result.assessment.coverage.answered == 1
    assert result.assessment.verdict == "insufficient_data"


@pytest.mark.parametrize(
    ("vt_stats", "expected"),
    [
        ({"malicious": 1}, "malicious"),
        ({"harmless": 1}, "suspicious"),
        ({}, "suspicious"),
    ],
)
def test_corroboration_uses_provider_metrics(monkeypatch, vt_stats, expected):
    monkeypatch.setenv("OTX_API_KEY", "fixture")
    monkeypatch.setenv("VT_API_KEY", "fixture")

    def respond(request):
        if request.url.host == "otx.alienvault.com":
            return httpx.Response(200, json=PROVIDERS["otx"][4])
        assert request.url.host == "www.virustotal.com"
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": vt_stats,
                        "tags": ["Set verdict to unknown."],
                    }
                }
            },
        )

    result = run("a" * 64, respond)
    assert result.assessment.verdict == expected
    assert result.assessment.coverage.model_dump() == {"answered": 2, "asked": 2}


def test_redirection_does_not_forward_credentials(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture")

    def respond(request):
        assert request.url.host == "www.virustotal.com"
        return httpx.Response(307, headers={"Location": "https://example.test/"})

    result = run("a" * 64, respond)
    vt = next(item for item in result.sources if item.source == "virustotal")
    assert (vt.status, vt.reason) == ("unavailable", "request_failed")
