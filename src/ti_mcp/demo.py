import json
import os
from importlib.resources import files
from pathlib import Path

from .models import Kind, Source, SourceResult
from .providers import parse

MAX_FIXTURE_BYTES = 1024 * 1024


def demo_enabled() -> bool:
    return os.getenv("TI_MCP_DEMO") == "1"


def demo_sources(
    kind: Kind, value: str, sources: tuple[Source, ...]
) -> list[SourceResult]:
    if not sources:
        return []
    directory = os.getenv("TI_MCP_FIXTURES_DIR")
    fixture = (
        Path(directory).expanduser() / "lookup.json"
        if directory
        else files("ti_mcp").joinpath("demo-fixtures.json")
    )
    try:
        with fixture.open("rb") as stream:
            raw = stream.read(MAX_FIXTURE_BYTES + 1)
        if len(raw) > MAX_FIXTURE_BYTES:
            raise ValueError("Fixture exceeds the size limit")
        cases = json.loads(raw.decode("utf-8"))
        indicators = cases.get(kind, {})
        responses = indicators.get(value, {})
        if not isinstance(responses, dict):
            raise ValueError("Expected a source mapping")
    except OSError:
        return [unavailable(source, "demo_fixture_unavailable") for source in sources]
    except (AttributeError, ValueError, RecursionError):
        return [unavailable(source, "demo_fixture_invalid") for source in sources]

    results = []
    for source in sources:
        if source not in responses:
            results.append(unavailable(source, "demo_fixture_missing"))
            continue
        try:
            results.append(parse(source, responses[source], value))
        except (AttributeError, KeyError, TypeError, ValueError):
            results.append(unavailable(source, "demo_fixture_invalid"))
    return results


def unavailable(source: Source, reason: str) -> SourceResult:
    return SourceResult(source=source, status="unavailable", reason=reason)
