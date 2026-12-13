import argparse
import asyncio

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .block import BlockResult, evaluate_block
from .indicators import classify
from .models import Assessment, Coverage, LookupResult, Reason, SourceResult
from .providers import SOURCES, query
from .snapshots import data_directory, refresh_snapshot

mcp = FastMCP("ti-mcp")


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


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
async def assess_block(value: str) -> BlockResult:
    """Advise on blocking one IP, CIDR, or domain without changing external state."""

    async def reputation(indicator: str) -> Assessment:
        return (await lookup_indicator(indicator)).assessment

    return await evaluate_block(value, reputation)


def main() -> None:
    parser = argparse.ArgumentParser(prog="ti-mcp")
    parser.add_argument("command", nargs="?", choices=["refresh-data"])
    args = parser.parse_args()
    if args.command == "refresh-data":
        try:
            with httpx.Client(
                timeout=30.0, follow_redirects=True, trust_env=False
            ) as client:
                snapshot = refresh_snapshot(client, data_directory())
        except (OSError, ValueError) as error:
            parser.exit(1, f"Snapshot refresh failed: {error}\n")
        print(f"Snapshot saved to {snapshot}")
    else:
        mcp.run(transport="stdio")
