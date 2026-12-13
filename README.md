# ti-mcp

A read-only MCP server that enriches threat indicators with public observations.

**Work in progress**

Run the stdio server with Python 3.12 and uv.

```sh
uv sync --locked
uv run --locked ti-mcp
```

Call `lookup_indicator(value)` with a domain or IP address. The server queries
crt.sh for domains and Shodan InternetDB for IPs. It sends the indicator to the
corresponding provider. URLs and hashes are recognized and stay local in this
first version. Source observations do not establish whether an indicator is malicious.

## Development

```sh
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest
git config core.hooksPath .githooks
```

Install Gitleaks for the pre-commit hook. Tests use synthetic HTTP responses and
require no provider keys.

## Roadmap

- Next session: add AbuseIPDB, OTX, URLScan and VirusTotal, then combine results.
- Add a block-safety check, caching and rate limits.
- Evaluate how an agent handles untrusted tool output in a separate project.
