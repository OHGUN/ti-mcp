import io
from zipfile import ZipFile

import httpx
import pytest

from ti_mcp.snapshots import FEEDS, POPULAR_LIMIT, read_snapshot, refresh_snapshot

IPV4 = "192.0.2.0/24"
IPV6 = "2001:db8::/32"

FIXTURES = {
    "aws": {
        "prefixes": [{"ip_prefix": IPV4}],
        "ipv6_prefixes": [{"ipv6_prefix": IPV6}],
    },
    "google_cloud": {"prefixes": [{"ipv4Prefix": IPV4}, {"ipv6Prefix": IPV6}]},
    "cloudflare": {"result": {"ipv4_cidrs": [IPV4], "ipv6_cidrs": [IPV6]}},
    "fastly": {"addresses": [IPV4], "ipv6_addresses": [IPV6]},
}


def test_refresh_validates_all_feeds_before_replacing_snapshot(tmp_path):
    urls = {url: provider for provider, url in FEEDS.items()}
    archive_bytes = io.BytesIO()
    with ZipFile(archive_bytes, "w") as archive:
        archive.writestr(
            "top-1m.csv",
            "".join(
                f"{rank},site{rank}.example\n" for rank in range(1, POPULAR_LIMIT + 1)
            ),
        )
    requested = []
    fail = False

    def respond(request):
        assert request.method == "GET"
        provider = urls[str(request.url)]
        requested.append(provider)
        if provider == "tranco":
            return httpx.Response(
                200, content=b"invalid" if fail else archive_bytes.getvalue()
            )
        return httpx.Response(200, json=FIXTURES[provider])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        path = refresh_snapshot(client, tmp_path)
        before = path.read_bytes()
        assert set(requested) == set(FEEDS)
        assert len(read_snapshot(tmp_path).popular_domains) == POPULAR_LIMIT
        fail = True
        with pytest.raises(ValueError, match="Tranco feed"):
            refresh_snapshot(client, tmp_path)
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]
