import asyncio
import ipaddress
import os
from base64 import urlsafe_b64encode
from urllib.parse import quote

import httpx

from .models import Evidence, Kind, Signal, Source, SourceResult

CREDENTIALS = {
    "abuseipdb": ("ABUSEIPDB_API_KEY", "Key"),
    "otx": ("OTX_API_KEY", "X-OTX-API-KEY"),
    "urlscan": ("URLSCAN_API_KEY", "API-Key"),
    "virustotal": ("VT_API_KEY", "x-apikey"),
}
SOURCES: dict[Kind, tuple[Source, ...]] = {
    "ipv4": ("internetdb", "abuseipdb", "otx", "virustotal"),
    "ipv6": ("internetdb", "abuseipdb", "otx", "virustotal"),
    "domain": ("crt.sh", "otx", "urlscan", "virustotal"),
    "url": ("otx", "urlscan", "virustotal"),
    "hash": ("otx", "virustotal"),
}


def request(source: Source, kind: Kind, value: str) -> tuple[str, dict[str, str]]:
    if source == "crt.sh":
        return "https://crt.sh/", {"q": value, "output": "json"}
    if source == "internetdb":
        return f"https://internetdb.shodan.io/{value}", {}
    if source == "abuseipdb":
        return "https://api.abuseipdb.com/api/v2/check", {
            "ipAddress": value,
            "maxAgeInDays": "90",
            "verbose": "",
        }
    if source == "otx":
        segment = {
            "ipv4": "IPv4",
            "ipv6": "IPv6",
            "domain": "domain",
            "url": "url",
            "hash": "file",
        }[kind]
        identifier = quote(value, safe="")
        return (
            f"https://otx.alienvault.com/api/v1/indicators/{segment}/{identifier}/general",
            {},
        )
    if source == "urlscan":
        field = "page.domain" if kind == "domain" else "page.url.keyword"
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return "https://urlscan.io/api/v1/search/", {
            "q": f'{field}:"{escaped}"',
            "size": "20",
        }

    collection = {
        "ipv4": "ip_addresses",
        "ipv6": "ip_addresses",
        "domain": "domains",
        "url": "urls",
        "hash": "files",
    }[kind]
    identifier = (
        urlsafe_b64encode(value.encode()).decode().rstrip("=")
        if kind == "url"
        else value
    )
    return f"https://www.virustotal.com/api/v3/{collection}/{identifier}", {}


def count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Invalid provider count")
    return value


def rows(value: object) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise ValueError("Invalid provider rows")
    return value


def fields(items: list[dict], *names: str) -> list[str]:
    return [
        row[name]
        for row in items[:20]
        for name in names
        if isinstance(row.get(name), str)
    ]


def found(
    source: Source,
    values: list[str],
    signal: Signal = "unknown",
    **metrics: int,
) -> SourceResult:
    return SourceResult(
        source=source,
        status="found",
        reason="record_returned",
        evidence=[Evidence(source=source, value=value[:2048]) for value in values[:20]],
        signal=signal,
        metrics=metrics,
    )


def missing(source: Source, reason: str = "no_record") -> SourceResult:
    return SourceResult(source=source, status="not_found", reason=reason)


def parse(source: Source, payload, value: str) -> SourceResult:
    if source == "crt.sh":
        records = rows(payload)
        if not records:
            return missing(source, "no_certificate_record")
        if not all(isinstance(row.get("name_value"), str) for row in records):
            raise ValueError("Invalid certificate record")
        return found(source, fields(records, "name_value"))

    if source == "internetdb":
        if not isinstance(payload["ip"], str) or ipaddress.ip_address(
            payload["ip"]
        ) != ipaddress.ip_address(value):
            raise ValueError("Mismatched IP")
        values = payload["hostnames"]
        if not isinstance(values, list) or not all(
            isinstance(item, str) for item in values
        ):
            raise ValueError("Invalid hostnames")
        return found(source, values)

    if source == "abuseipdb":
        data = payload["data"]
        score = count(data["abuseConfidenceScore"])
        reports = rows(data.get("reports", []))
        total = count(data.get("totalReports", len(reports)))
        if score > 100:
            raise ValueError("Invalid confidence score")
        if score == 0 and total == 0:
            return missing(source, "no_abuse_reports")
        return found(
            source,
            fields(reports, "comment"),
            "suspicious",
            abuse_score=score,
            reports=total,
        )

    if source == "otx":
        info = payload["pulse_info"]
        pulses = rows(info["pulses"])
        total = count(info["count"])
        if total == 0 and not pulses:
            return missing(source, "no_pulses")
        return found(
            source, fields(pulses, "name", "description"), "suspicious", pulses=total
        )

    if source == "urlscan":
        results = rows(payload["results"])
        if not results:
            return missing(source, "no_archived_scans")
        pages = rows([row["page"] for row in results[:20]])
        return found(source, fields(pages, "title"))

    attributes = payload["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})
    malicious = count(stats.get("malicious", 0))
    suspicious = count(stats.get("suspicious", 0))
    harmless = count(stats.get("harmless", 0))
    if malicious:
        signal = "malicious"
    elif suspicious:
        signal = "suspicious"
    else:
        signal = "benign" if harmless else "unknown"
    tags = attributes.get("tags", [])
    names = attributes.get("names", [])
    if not isinstance(tags, list) or not isinstance(names, list):
        raise ValueError("Invalid VirusTotal text fields")
    values = [item for item in tags[:20] + names[:20] if isinstance(item, str)]
    return found(
        source,
        values,
        signal,
        malicious=malicious,
        suspicious=suspicious,
        harmless=harmless,
    )


async def query(
    client: httpx.AsyncClient, source: Source, kind: Kind, value: str, timeout: float
) -> SourceResult:
    headers = {"Accept": "application/json"}
    if source in CREDENTIALS:
        env, header = CREDENTIALS[source]
        key = os.getenv(env, "").strip()
        if not key:
            return SourceResult(
                source=source, status="unavailable", reason="missing_key"
            )
        headers[header] = key

    url, params = request(source, kind, value)
    try:
        async with asyncio.timeout(timeout):
            response = await client.get(
                url, params=params, headers=headers, follow_redirects=False
            )
            if response.status_code == 404 and source in {
                "internetdb",
                "otx",
                "virustotal",
            }:
                return missing(
                    source, "no_ip_record" if source == "internetdb" else "no_record"
                )
            if response.status_code == 429:
                retry = response.headers.get("Retry-After")
                return SourceResult(
                    source=source,
                    status="unavailable",
                    reason="rate_limited",
                    retry_after=Evidence(source=source, value=retry) if retry else None,
                )
            response.raise_for_status()
            return parse(source, response.json(), value)
    except (TimeoutError, httpx.TimeoutException):
        reason = "timeout"
    except httpx.HTTPError:
        reason = "request_failed"
    except (AttributeError, KeyError, TypeError, ValueError):
        reason = "invalid_response"
    return SourceResult(source=source, status="unavailable", reason=reason)
