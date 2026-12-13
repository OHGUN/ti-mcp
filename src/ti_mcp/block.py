import os
from collections.abc import Awaitable, Callable
from datetime import date
from ipaddress import ip_network
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from .indicators import classify
from .models import Assessment
from .snapshots import (
    Network,
    data_directory,
    read_snapshot,
    utc_date,
)

SPECIAL_RANGES = tuple(
    map(
        ip_network,
        (
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/96",
            "::ffff:0:0/96",
            "2001:db8::/32",
            "fc00::/7",
            "fe80::/10",
            "fec0::/10",
            "ff00::/8",
        ),
    )
)
PUBLIC_DNS = tuple(
    map(
        ip_network,
        (
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "9.9.9.9",
            "149.112.112.112",
            "2620:fe::fe",
            "2620:fe::9",
            "208.67.222.222",
            "208.67.220.220",
            "2620:119:35::35",
            "2620:119:53::53",
        ),
    )
)
LOCAL_LISTS = {"allowlist": "TI_MCP_ALLOWLIST_PATH", "assets": "TI_MCP_ASSETS_PATH"}


class BlockReason(BaseModel):
    check: str
    code: str


class BlockResult(BaseModel):
    outcome: Literal["avoid_block", "needs_review", "recommend_block"] = "needs_review"
    primary_avoid_reason: BlockReason | None = None
    reasons: list[BlockReason] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=list)
    snapshot_date: date | None = None
    assessment: Assessment | None = None
    suggestions: list[str] = Field(default_factory=list)


def domain_matches(domain: str, domains: set[str] | frozenset[str]) -> bool:
    labels = domain.split(".")
    return any(".".join(labels[index:]) in domains for index in range(len(labels) - 1))


def overlaps(target: Network, networks: tuple[Network, ...] | list[Network]) -> bool:
    return any(
        target.version == net.version and target.overlaps(net) for net in networks
    )


def read_local_list(path: Path) -> tuple[list[Network], set[str]]:
    entries = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not all(
        isinstance(entry, str) for entry in entries
    ):
        raise ValueError("Expected a YAML sequence of strings")
    networks = []
    domains = set()
    for entry in entries:
        entry = entry.strip()
        try:
            if "%" in entry:
                raise ValueError("Scoped IPs are unsupported")
            networks.append(ip_network(entry))
        except ValueError:
            kind, domain = classify(entry)
            if kind != "domain":
                raise ValueError("Expected an IP, CIDR, or domain") from None
            domains.add(domain)
    return networks, domains


def check_local_lists(result: BlockResult, target: Network | None, domain: str) -> None:
    for check, env in LOCAL_LISTS.items():
        path = os.getenv(env)
        try:
            if not path:
                raise ValueError("Missing list path")
            networks, domains = read_local_list(Path(path).expanduser())
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            result.not_checked.append(check)
            result.reasons.append(BlockReason(check=check, code="list_unavailable"))
            continue
        if target is not None and overlaps(target, networks):
            avoid(result, check, "range_overlap")
        elif target is None and domain_matches(domain, domains):
            avoid(result, check, "domain_match")


def avoid(result: BlockResult, check: str, code: str) -> None:
    reason = BlockReason(check=check, code=code)
    if result.primary_avoid_reason is None:
        result.primary_avoid_reason = reason
    result.outcome = "avoid_block"
    result.reasons.append(reason)


def check_snapshot(result: BlockResult, target: Network | None, domain: str) -> None:
    check = "cloud_cdn_ranges" if target is not None else "popular_domains"
    try:
        snapshot = read_snapshot(data_directory())
    except (OSError, ValueError):
        snapshot = None
        code = "snapshot_invalid"
    else:
        code = "snapshot_missing"
    if snapshot is None:
        result.not_checked.append(check)
        result.reasons.append(BlockReason(check=check, code=code))
        return

    result.snapshot_date = snapshot.date
    try:
        max_age = int(os.environ.get("TI_MCP_SNAPSHOT_MAX_AGE_DAYS", "7"))
        if max_age < 0:
            raise ValueError("Negative snapshot age")
    except ValueError:
        result.not_checked.append(check)
        result.reasons.append(BlockReason(check=check, code="invalid_max_age"))
        return
    if not 0 <= (utc_date() - snapshot.date).days <= max_age:
        result.not_checked.append(check)
        result.reasons.append(BlockReason(check=check, code="snapshot_not_current"))
        return

    if target is not None:
        for provider, ranges in snapshot.ranges.items():
            if overlaps(target, ranges):
                avoid(result, provider, "shared_range_overlap")
                if not result.suggestions:
                    result.suggestions.append("consider_specific_domain_or_url")
    elif domain_matches(domain, snapshot.popular_domains):
        avoid(result, check, "domain_match")


async def evaluate_block(
    value: str, reputation: Callable[[str], Awaitable[Assessment]]
) -> BlockResult:
    result = BlockResult()
    value = value.strip()
    target = None
    domain = ""
    try:
        if "%" in value:
            raise ValueError("Scoped IPs are unsupported")
        target = ip_network(value)
    except ValueError:
        kind, domain = classify(value)
        if kind != "domain":
            result.reasons.append(BlockReason(check="input", code="invalid_indicator"))
            result.not_checked.extend(
                [
                    "special_use",
                    "allowlist",
                    "assets",
                    "public_dns",
                    "cloud_cdn_ranges",
                    "popular_domains",
                    "reputation",
                ]
            )
            return result

    if target is not None and (
        overlaps(target, SPECIAL_RANGES)
        or any(
            not address.is_global or address.is_reserved
            for address in (target.network_address, target.broadcast_address)
        )
    ):
        avoid(result, "special_use", "special_use_overlap")

    check_local_lists(result, target, domain)
    if target is not None and overlaps(target, PUBLIC_DNS):
        avoid(result, "public_dns", "resolver_overlap")
        result.suggestions.append("consider_specific_domain_or_url")
    check_snapshot(result, target, domain)

    if target is not None and target.num_addresses > 1:
        result.reasons.append(
            BlockReason(check="reputation", code="cidr_reputation_unsupported")
        )
        result.not_checked.append("reputation")
        return result
    prerequisite_missing = bool(result.not_checked)
    if target is None:
        result.not_checked.append("domain_resolution")
    if result.outcome == "avoid_block" or prerequisite_missing:
        result.not_checked.append("reputation")
        return result

    assessment = await reputation(
        str(target.network_address) if target is not None else domain
    )
    result.assessment = assessment
    coverage = assessment.coverage
    well_covered = coverage.asked > 0 and coverage.answered * 4 >= coverage.asked * 3
    if not well_covered:
        result.reasons.append(BlockReason(check="reputation", code="low_coverage"))
    elif assessment.verdict == "malicious" and assessment.confidence == "high":
        result.outcome = "recommend_block"
        result.reasons.append(
            BlockReason(check="reputation", code="corroborated_malicious")
        )
    else:
        result.reasons.append(
            BlockReason(check="reputation", code="no_strong_malicious_verdict")
        )
    return result
