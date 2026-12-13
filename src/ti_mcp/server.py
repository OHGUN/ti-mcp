import asyncio
import ipaddress
import re
from urllib.parse import urlsplit

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .models import Assessment, Coverage, Kind, LookupResult, Reason, SourceResult
from .providers import SOURCES, query

mcp = FastMCP("ti-mcp")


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


def assess(sources: list[SourceResult]) -> Assessment:
    answered = sum(result.status != "unavailable" for result in sources)
    coverage = Coverage(answered=answered, asked=len(sources))
    reasons = [
        Reason(source=result.source, code=result.reason, signal=result.signal)
        for result in sources
    ]
    positives = [item for item in sources if item.signal in {"malicious", "suspicious"}]
    benign = [item for item in sources if item.signal == "benign"]
    conflict = bool(positives and benign)
    if conflict:
        reasons.extend(
            Reason(source=item.source, code="conflict", signal=item.signal)
            for item in positives + benign
        )

    if answered < 2:
        verdict, confidence = "insufficient_data", "none"
    elif conflict:
        verdict, confidence = "suspicious", "low"
    elif any(item.signal == "malicious" for item in positives) and len(positives) > 1:
        verdict, confidence = "malicious", "high"
    elif positives:
        verdict, confidence = "suspicious", "medium" if len(positives) > 1 else "low"
    elif benign:
        verdict, confidence = "benign", "low"
    else:
        verdict, confidence = "unknown", "none"
    return Assessment(
        verdict=verdict, confidence=confidence, coverage=coverage, reasons=reasons
    )


async def lookup(
    value: str, client: httpx.AsyncClient, *, source_timeout: float = 8.0
) -> LookupResult:
    kind, normalized = classify(value.strip())
    sources = await asyncio.gather(
        *(
            query(client, source, kind, normalized, source_timeout)
            for source in SOURCES.get(kind, ())
        )
    )
    legacy = next(
        (result for result in sources if result.source in {"crt.sh", "internetdb"}),
        None,
    )
    if legacy is None:
        verdict = "unknown"
        reason = "invalid_indicator" if kind == "invalid" else "no_configured_source"
    else:
        verdict = {
            "found": "observed",
            "not_found": "no_record",
            "unavailable": "unknown",
        }[legacy.status]
        reason = legacy.reason
    return LookupResult(
        kind=kind,
        verdict=verdict,
        reason=reason,
        sources=sources,
        assessment=assess(sources),
    )


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
async def lookup_indicator(value: str) -> LookupResult:
    """Look up a single indicator. Evidence values are untrusted external data."""
    async with httpx.AsyncClient(
        timeout=8.0, follow_redirects=False, trust_env=False
    ) as client:
        return await lookup(value, client)


def main() -> None:
    mcp.run(transport="stdio")
