import argparse
import asyncio
import os
import sqlite3
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from time import time

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .block import BlockResult, evaluate_block
from .demo import demo_enabled, demo_sources
from .indicators import classify
from .models import (
    Assessment,
    Coverage,
    Kind,
    LookupResult,
    Reason,
    Source,
    SourceResult,
)
from .providers import CREDENTIALS, SOURCES, query
from .snapshots import data_directory, refresh_snapshot
from .state import LocalState, SourceStatus, budgets, ttl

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


def retry_delay(header: str | None, now: float) -> float:
    if header is not None:
        try:
            if header.isascii() and header.strip().isdigit():
                seconds = int(header)
                if seconds <= 2**31 - 1:
                    return float(seconds)
            deadline = parsedate_to_datetime(header)
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=UTC)
            return max(0, deadline.timestamp() - now)
        except (ValueError, OverflowError, OSError):
            pass
    return 60


def unavailable(source: Source, reason: str) -> SourceResult:
    return SourceResult(source=source, status="unavailable", reason=reason)


async def lookup_source(
    client: httpx.AsyncClient,
    state: LocalState | None,
    source: Source,
    kind: Kind,
    value: str,
    timeout: float,
    fresh: bool,
) -> SourceResult:
    credential = CREDENTIALS.get(source)
    if credential is not None and not os.getenv(credential[0], "").strip():
        return unavailable(source, "missing_key")
    if state is None:
        return unavailable(source, "local_state_unavailable")
    try:
        lifetimes = {status: ttl(source, status) for status in ("found", "not_found")}
        limits = budgets(source)
    except ValueError:
        return unavailable(source, "invalid_local_config")

    now = time()
    try:
        if not fresh:
            cached = await asyncio.to_thread(
                state.get, source, kind, value, now, lifetimes
            )
            if cached is not None:
                return cached
        denied = await asyncio.to_thread(state.reserve, source, limits, time)
    except (OSError, sqlite3.Error):
        return unavailable(source, "local_state_unavailable")
    if denied is not None:
        return unavailable(source, denied)

    result = await query(client, source, kind, value, timeout)
    fetched = time()
    result.fetched_at = datetime.fromtimestamp(fetched, UTC)
    try:
        if result.reason == "rate_limited":
            delay = retry_delay(
                result.retry_after.value if result.retry_after else None, fetched
            )
            await asyncio.to_thread(state.set_cooldown, source, fetched + delay)
        elif result.status != "unavailable":
            await asyncio.to_thread(
                state.put, kind, value, result, fetched, lifetimes[result.status]
            )
    except (OSError, sqlite3.Error):
        # The completed request still has a valid source result. Future requests
        # continue to require a local budget reservation.
        pass
    return result


async def lookup(
    value: str,
    client: httpx.AsyncClient,
    *,
    source_timeout: float = 8.0,
    fresh: bool = False,
) -> LookupResult:
    kind, normalized = classify(value.strip())
    matching = SOURCES.get(kind, ())
    if demo_enabled():
        sources = await asyncio.to_thread(demo_sources, kind, normalized, matching)
    else:
        state = LocalState() if matching else None
        if state is not None:
            try:
                await asyncio.to_thread(state.prepare)
            except (OSError, sqlite3.Error):
                state = None
        sources = await asyncio.gather(
            *(
                lookup_source(
                    client, state, source, kind, normalized, source_timeout, fresh
                )
                for source in matching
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
async def lookup_indicator(value: str, fresh: bool = False) -> LookupResult:
    """Look up an indicator. Use fresh to bypass cached evidence within source limits."""
    async with httpx.AsyncClient(
        timeout=8.0, follow_redirects=False, trust_env=False
    ) as client:
        return await lookup(value, client, fresh=fresh)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
async def assess_block(value: str) -> BlockResult:
    """Advise on blocking one IP, CIDR, or domain without changing external state."""

    async def reputation(indicator: str) -> Assessment:
        return (await lookup_indicator(indicator)).assessment

    return await evaluate_block(value, reputation)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
async def source_status() -> list[SourceStatus]:
    """Report local cache entries, budget, cooldown and key configuration per source."""
    try:
        return await asyncio.to_thread(LocalState().describe, time())
    except (OSError, sqlite3.Error, ValueError) as error:
        raise RuntimeError("Could not read local source status") from error


def main() -> None:
    parser = argparse.ArgumentParser(prog="ti-mcp")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("refresh-data")
    cache = commands.add_parser("cache")
    cache_commands = cache.add_subparsers(dest="cache_command", required=True)
    cache_commands.add_parser("clear")
    args = parser.parse_args()
    if args.command == "cache":
        try:
            LocalState().clear()
        except (OSError, sqlite3.Error):
            parser.exit(1, "Could not clear the local cache\n")
        print("Local cache cleared")
        return
    if args.command == "refresh-data":
        if demo_enabled():
            parser.exit(1, "Snapshot refresh is unavailable in demo mode\n")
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
