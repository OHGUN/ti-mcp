# ti-mcp

A read-only MCP server that enriches threat indicators with public observations.

**Work in progress**

Run the stdio server with Python 3.12 and uv.

```sh
uv sync --locked
uv run --locked ti-mcp
```

Call `lookup_indicator(value)` with an IP address, domain, HTTP(S) URL, or
MD5, SHA-1, or SHA-256 file hash. Read `assessment` for the combined verdict,
confidence, coverage and source-attributed reasons. The [verdict ADR](docs/adr/0002-verdict-folding.md)
documents how observations, missing results and conflicts affect that verdict.

## Sources

| Provider | Indicators | Key environment variable | Free-tier limits | Terms |
| --- | --- | --- | --- | --- |
| crt.sh | Domain | None | No published API quota located | [Provider](https://crt.sh/) |
| Shodan InternetDB | IP | None | [Burst limits](https://book.shodan.io/developer-apis/internetdb/) | [Terms](https://account.shodan.io/terms) |
| AbuseIPDB | IP | `ABUSEIPDB_API_KEY` | [1,000 checks/day](https://www.abuseipdb.com/pricing) | [Terms](https://www.abuseipdb.com/legal.html) |
| AlienVault OTX | IP, domain, URL, hash | `OTX_API_KEY` | [Provider rate-limit guidance](https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag) | [Terms](https://www.levelblue.com/legal/otx-eula-terms) |
| urlscan.io | Domain, URL | `URLSCAN_API_KEY` | [12,500 searches/month on Community](https://urlscan.io/pricing/), plus [shorter limits](https://docs.urlscan.io/pages/api-rate-limits) | [Terms](https://urlscan.io/terms/) |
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

- Next session: add a block-safety recommendation with allowlist, asset, cloud, and CDN checks.
- Add caching and manage provider request limits.
- Evaluate how an agent handles untrusted tool output in a separate project.
