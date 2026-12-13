import csv
import io
import json
import os
import tempfile
from datetime import UTC, date, datetime
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from zipfile import BadZipFile, ZipFile

import httpx
from pydantic import BaseModel, field_validator

from .indicators import classify

Network = IPv4Network | IPv6Network
FEEDS = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "google_cloud": "https://www.gstatic.com/ipranges/cloud.json",
    "cloudflare": "https://api.cloudflare.com/client/v4/ips",
    "fastly": "https://api.fastly.com/public-ip-list",
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",
}
RANGE_PROVIDERS = tuple(name for name in FEEDS if name != "tranco")
POPULAR_LIMIT = 10_000
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024


class Snapshot(BaseModel):
    date: date
    ranges: dict[str, list[Network]]
    popular_domains: frozenset[str]

    @field_validator("ranges")
    @classmethod
    def validate_ranges(
        cls, ranges: dict[str, list[Network]]
    ) -> dict[str, list[Network]]:
        if set(ranges) != set(RANGE_PROVIDERS) or any(
            {network.version for network in networks} != {4, 6}
            for networks in ranges.values()
        ):
            raise ValueError("Missing provider ranges")
        return ranges

    @field_validator("popular_domains")
    @classmethod
    def validate_domains(cls, domains: frozenset[str]) -> frozenset[str]:
        if not domains or any(
            classify(domain) != ("domain", domain) for domain in domains
        ):
            raise ValueError("Invalid popular domains")
        return domains


def utc_date() -> date:
    return datetime.now(UTC).date()


def data_directory() -> Path:
    default = Path.home() / ".local" / "share" / "ti-mcp"
    return Path(os.environ.get("TI_MCP_DATA_DIR", str(default))).expanduser()


def read_snapshot(directory: Path) -> Snapshot | None:
    if not directory.exists():
        return None
    candidates = []
    for path in directory.glob("????-??-??/snapshot.json"):
        try:
            day = date.fromisoformat(path.parent.name)
        except ValueError:
            continue
        candidates.append((day, path))
    if not candidates:
        return None
    day, path = max(candidates)
    snapshot = Snapshot.model_validate_json(path.read_bytes())
    if day != snapshot.date:
        raise ValueError("Snapshot date does not match its directory")
    return snapshot


def download(client: httpx.Client, provider: str) -> bytes:
    try:
        with client.stream("GET", FEEDS[provider]) as response:
            response.raise_for_status()
            data = bytearray()
            for chunk in response.iter_bytes(chunk_size=64 * 1024):
                data.extend(chunk)
                if len(data) > MAX_DOWNLOAD_BYTES:
                    raise ValueError("Feed exceeds size limit")
    except (httpx.HTTPError, ValueError) as error:
        raise ValueError(f"{provider} download failed") from error
    return bytes(data)


def parse_ranges(provider: str, data: bytes) -> list[Network]:
    payload = json.loads(data)
    if provider == "aws":
        values = [row["ip_prefix"] for row in payload["prefixes"]]
        values.extend(row["ipv6_prefix"] for row in payload["ipv6_prefixes"])
    elif provider == "google_cloud":
        values = [
            row.get("ipv4Prefix") or row["ipv6Prefix"] for row in payload["prefixes"]
        ]
    elif provider == "cloudflare":
        values = payload["result"]["ipv4_cidrs"] + payload["result"]["ipv6_cidrs"]
    else:
        values = payload["addresses"] + payload["ipv6_addresses"]
    networks = {ip_network(value) for value in values}
    if {net.version for net in networks} != {4, 6}:
        raise ValueError("Incomplete address families")
    return sorted(
        networks, key=lambda net: (net.version, int(net.network_address), net.prefixlen)
    )


def parse_popular(data: bytes) -> frozenset[str]:
    with ZipFile(io.BytesIO(data)) as archive:
        with archive.open("top-1m.csv") as entries:
            rows = csv.reader(io.TextIOWrapper(entries, encoding="utf-8"))
            domains = set()
            for expected_rank in range(1, POPULAR_LIMIT + 1):
                rank, domain = next(rows, ("", ""))
                kind, normalized = classify(domain)
                if rank != str(expected_rank) or kind != "domain":
                    raise ValueError("Invalid Tranco ranking row")
                domains.add(normalized)
            return frozenset(domains)


def refresh_snapshot(client: httpx.Client, directory: Path) -> Path:
    ranges = {}
    for provider in RANGE_PROVIDERS:
        data = download(client, provider)
        try:
            ranges[provider] = parse_ranges(provider, data)
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{provider} feed is invalid or incomplete") from error
    data = download(client, "tranco")
    try:
        popular = parse_popular(data)
    except (BadZipFile, KeyError, ValueError, csv.Error) as error:
        raise ValueError("Tranco feed is invalid or incomplete") from error

    snapshot = Snapshot(date=utc_date(), ranges=ranges, popular_domains=popular)
    target = directory / snapshot.date.isoformat() / "snapshot.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(snapshot.model_dump_json().encode())
            handle.close()
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
    return target
