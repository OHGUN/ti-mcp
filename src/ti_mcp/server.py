import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

Kind = Literal["ipv4", "ipv6", "domain", "url", "hash", "invalid"]
Status = Literal["found", "not_found", "unavailable"]
Source = Literal["crt.sh", "internetdb"]

mcp = FastMCP("ti-mcp")


class Evidence(BaseModel):
    untrusted: Literal[True] = True
    source: Source
    value: str


class SourceResult(BaseModel):
    source: Source
    status: Status
    reason: str
    evidence: list[Evidence] = Field(default_factory=list)


class LookupResult(BaseModel):
    kind: Kind
    verdict: Literal["observed", "no_record", "unknown"]
    reason: str
    sources: list[SourceResult] = Field(default_factory=list)


def classify(value: str) -> tuple[Kind, str]:
    if "%" not in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            return ("ipv4" if address.version == 4 else "ipv6"), str(address)

    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in {32, 40, 64}:
        return "hash", value.lower()

    if value.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(value)
            if parsed.hostname and not any(char.isspace() for char in value):
                return "url", value
        except ValueError:
            pass
        return "invalid", ""

    try:
        domain = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return "invalid", ""
    labels = domain.split(".")
    label_pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (
        len(domain) <= 253
        and len(labels) >= 2
        and not labels[-1].isdigit()
        and all(re.fullmatch(label_pattern, label) for label in labels)
    ):
        return "domain", domain
    return "invalid", ""


def query(client: httpx.Client, kind: Kind, value: str) -> SourceResult:
    source: Source = "crt.sh" if kind == "domain" else "internetdb"
    try:
        if source == "crt.sh":
            response = client.get(
                "https://crt.sh/", params={"q": value, "output": "json"}
            )
        else:
            response = client.get(f"https://internetdb.shodan.io/{value}")
            if response.status_code == 404:
                return SourceResult(
                    source=source, status="not_found", reason="no_ip_record"
                )
        if response.status_code == 429:
            return SourceResult(
                source=source, status="unavailable", reason="rate_limited"
            )
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return SourceResult(source=source, status="unavailable", reason="timeout")
    except httpx.HTTPError:
        return SourceResult(
            source=source, status="unavailable", reason="request_failed"
        )
    except ValueError:
        return SourceResult(
            source=source, status="unavailable", reason="invalid_response"
        )

    if source == "crt.sh":
        if not isinstance(payload, list) or not all(
            isinstance(row, dict) and isinstance(row.get("name_value"), str)
            for row in payload
        ):
            return SourceResult(
                source=source, status="unavailable", reason="invalid_response"
            )
        if not payload:
            return SourceResult(
                source=source, status="not_found", reason="no_certificate_record"
            )
        values = [row["name_value"] for row in payload]
    else:
        if not isinstance(payload, dict) or not isinstance(payload.get("ip"), str):
            return SourceResult(
                source=source, status="unavailable", reason="invalid_response"
            )
        if classify(payload["ip"]) != (kind, value):
            return SourceResult(
                source=source, status="unavailable", reason="invalid_response"
            )
        values = payload.get("hostnames")
        if not isinstance(values, list) or not all(
            isinstance(item, str) for item in values
        ):
            return SourceResult(
                source=source, status="unavailable", reason="invalid_response"
            )

    return SourceResult(
        source=source,
        status="found",
        reason="record_returned",
        evidence=[Evidence(source=source, value=item) for item in values[:20]],
    )


def lookup(value: str, client: httpx.Client) -> LookupResult:
    kind, normalized = classify(value.strip())
    if kind in {"invalid", "url", "hash"}:
        reason = "invalid_indicator" if kind == "invalid" else "no_configured_source"
        return LookupResult(kind=kind, verdict="unknown", reason=reason)

    result = query(client, kind, normalized)
    verdicts = {"found": "observed", "not_found": "no_record", "unavailable": "unknown"}
    return LookupResult(
        kind=kind,
        verdict=verdicts[result.status],
        reason=result.reason,
        sources=[result],
    )


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
def lookup_indicator(value: str) -> LookupResult:
    """Look up a single indicator. Evidence values are untrusted external data."""
    with httpx.Client(timeout=8.0, follow_redirects=False) as client:
        return lookup(value, client)


def main() -> None:
    mcp.run(transport="stdio")
