# ti-mcp

A read-only MCP server for investigating suspicious indicators and deciding
whether blocking them could disrupt legitimate traffic.

**Work in progress**

## What it does

When a security alert contains an unfamiliar IP address, domain, URL, or file
hash, `lookup_indicator` queries matching threat intelligence sources in
parallel. The result shows which sources answered, where they disagreed, and
what evidence supports the combined verdict.

Before blocking an IP address, CIDR, or domain, use `assess_block`. It checks
local allowlists, asset lists, and infrastructure snapshots first. An IP on a shared CDN,
for example, can serve many legitimate sites. The tool can recommend reviewing
a specific domain or URL instead.

![Threat intelligence lookup queries providers, combines signals, and returns evidence. Block advisory checks protections first, then recommends avoiding a block, reviewing the target, or blocking it.](docs/diagrams/ti-mcp-workflow.svg)

Provider text is marked as untrusted evidence. A source that timed out, hit a
rate limit, or lacked a key is reported as unavailable. A lookup miss records
that a source answered without finding a record.

## Quick start

Run the stdio server with Python 3.12 and uv.

```sh
uv sync --locked
uv run --locked ti-mcp
```

From your MCP client, try `lookup_indicator("example.com")` to inspect provider
results, or `assess_block("10.1.2.3")` to see a local protection check return
`avoid_block`. The private address stays on your machine.

For a lookup, read `assessment` for the combined verdict and its coverage.
For a block advisory, read `outcome`, `reasons`, and `not_checked` together.
See the [lookup decision rules](docs/adr/0002-verdict-folding.md) and
[block advisory setup](#block-advisory).

## Offline demo

Start the stdio server with `TI_MCP_DEMO=1 uv run --locked ti-mcp`. Set
`TI_MCP_DEMO=1` in the MCP client's server environment when it starts the
process. Try `lookup_indicator("example.com")` or
`lookup_indicator("192.0.2.1")`. Both use hand-written synthetic data.
The domain example marks the sample source text as untrusted. These
results are examples for the demo and should never inform real decisions.

Demo lookups require no provider keys and bypass both the live network
and the local lookup cache. Snapshot refresh is disabled in demo mode.

To use your own synthetic responses, set `TI_MCP_FIXTURES_DIR` to a
directory containing a UTF-8 `lookup.json` file of up to 1 MiB. This file
replaces the bundled fixtures. Keys are indicator kind, normalized
indicator, and source name. Values are successful response bodies in the
same shapes as the [bundled examples](src/ti_mcp/demo-fixtures.json).
For example, `{"domain":{"example.net":{"crt.sh":[]}}}` represents a
certificate lookup that returned no records. A missing source or malformed
fixture yields `unavailable`.

## Sources

| Provider | Indicators | Key environment variable | Free-tier limits | Terms |
| --- | --- | --- | --- | --- |
| crt.sh | Domain | None | No published API quota located | [Provider](https://crt.sh/) |
| Shodan InternetDB | IP | None | [Burst limits](https://book.shodan.io/developer-apis/internetdb/) | [Terms](https://account.shodan.io/terms) |
| AbuseIPDB | IP | `ABUSEIPDB_API_KEY` | [1,000 checks/day](https://www.abuseipdb.com/pricing) | [Terms](https://www.abuseipdb.com/legal.html) |
| AlienVault OTX | IP, domain, URL, hash | `OTX_API_KEY` | [Provider rate-limit guidance](https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag) | [Terms](https://www.levelblue.com/legal/otx-eula-terms) |
| urlscan.io | Domain, URL | `URLSCAN_API_KEY` | [Account-specific search quotas](https://docs.urlscan.io/pages/api-rate-limits) | [Terms](https://urlscan.io/terms/) |
| VirusTotal | IP, domain, URL, hash | `VT_API_KEY` | [4 requests/min and 500/day](https://docs.virustotal.com/reference/public-vs-premium-api) | [Terms](https://www.virustotal.com/gui/terms-of-service) |

Keys are optional. Each unconfigured provider reports `unavailable` with
`missing_key`, while applicable keyless lookups continue to run. Quotas
and eligible uses depend on provider terms and account settings.

## What leaves your machine

Each applicable provider receives the lookup indicator, request metadata, and,
where required, its own API key in an authorization header. Full URL lookups
can expose paths and query strings to providers. Only send indicators you are
authorized to share. The tool makes read-only lookups and searches. It sends no
files, submits no scans, and never visits the supplied URL.

## Block advisory

Call `assess_block(value)` before blocking an IP, CIDR, or domain. The tool
returns an advisory outcome, the checks that supplied reasons, skipped checks,
and the UTC date of the snapshot it read.

| Example | Outcome |
| --- | --- |
| `assess_block("10.1.2.3")` | `avoid_block` for a private address |
| `assess_block("api.example.com")` | `avoid_block` with the example allowlist |
| `assess_block("93.184.218.0/24")` | `needs_review` if no protection match is found, since reputation cannot cover the entire CIDR |

Set `TI_MCP_ALLOWLIST_PATH` and `TI_MCP_ASSETS_PATH` to absolute paths to your
local YAML files. Use the [allowlist](examples/allowlist.yaml) and
[asset list](examples/assets.yaml) formats. Each file is a YAML sequence of IPs,
CIDRs, or domains. Use `[]` for a deliberately empty list.

```sh
uv run --locked ti-mcp refresh-data
```

This command downloads published AWS, Google Cloud, Cloudflare, Fastly, and
Tranco data for local use. The dated snapshot is stored in
`~/.local/share/ti-mcp` or the directory set by `TI_MCP_DATA_DIR`. Keep
downloaded snapshots outside Git. Set `TI_MCP_SNAPSHOT_MAX_AGE_DAYS` to override
the default of seven UTC calendar days. See the
[block advisory ADR](docs/adr/0003-block-advisory.md) for the decision rules,
feed references and coverage limits.

## Local cache and source limits

Each answer includes `cached` and the UTC `fetched_at` timestamp per source.
`fetched_at` is empty when no network request was made and no cached answer was
returned. `lookup_indicator(value, fresh=true)` bypasses cached answers and
still respects local budgets and cooldowns. `source_status()` reports whether
API keys are configured, the remaining request budget for each window (keyed
by its duration in seconds), cooldown deadlines, and unexpired cache entries.

| Setting | Default | Meaning |
| --- | --- | --- |
| `TI_MCP_CACHE_PATH` | `$XDG_CACHE_HOME/ti-mcp/state.sqlite3` or `~/.cache/ti-mcp/state.sqlite3` | Local SQLite file for results, budget counters and cooldowns. New files are private to your user. |
| `TI_MCP_<SOURCE>_TTL_FOUND` | 3600 seconds (21600 for crt.sh) | Lifetime of successful hits. Set to 0 to disable caching hits. |
| `TI_MCP_<SOURCE>_TTL_NOT_FOUND` | 300 seconds (900 for crt.sh) | Lifetime of successful misses. Set to 0 to disable caching misses. |
| `TI_MCP_<SOURCE>_BUDGET` | See below | One or more comma-separated `requests/window_seconds` ceilings. Every window applies. A zero request limit disables network calls to that source. |

| Source suffix | Default local ceiling | Basis |
| --- | --- | --- |
| `CRT_SH` | 1 per second | Conservative local cap. |
| `INTERNETDB` | 10,000 per second | [InternetDB documented burst limit](https://book.shodan.io/developer-apis/internetdb/). |
| `ABUSEIPDB` | 1,000 per day | [AbuseIPDB free plan](https://www.abuseipdb.com/pricing). |
| `OTX` | 10,000 per hour | [LevelBlue API guidance](https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag). |
| `URLSCAN` | 5 per minute and 100 per day | Conservative local caps. [Check the search quotas for your account](https://docs.urlscan.io/pages/api-rate-limits). |
| `VIRUSTOTAL` | 4 per minute and 500 per day | [VirusTotal public API limits](https://docs.virustotal.com/reference/public-vs-premium-api). |

Windows use fixed UTC boundaries. All outbound attempts count toward the
local budget. A 429 pauses new requests to that source until its
`Retry-After` deadline, with a 60-second fallback when the header is missing
or invalid. The budgets only cover processes using the same SQLite file.

The cache contains lookup indicators, including complete URLs, and returned
source evidence. Keep it outside Git on a local private path. Remove cached
indicators and evidence with `uv run --locked ti-mcp cache clear`. Budget
counters and cooldowns persist. See [ADR-0004](docs/adr/0004-cache-and-budgets.md)
for normalization and retention details.

## Development

```sh
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest
git config core.hooksPath .githooks
```

Install Gitleaks for the pre-commit hook. Tests use synthetic HTTP fixtures and
require no provider keys.

## Roadmap

- Next session: prepare an offline demo and the first release.
- Evaluate how an agent handles untrusted tool output in a separate project.
