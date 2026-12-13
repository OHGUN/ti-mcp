# ADR-0004 — Cache source results and enforce local request budgets

## Decision

Store each successful source result in SQLite under the source, indicator
kind, and normalized value. Domains are lowercased, stripped of one trailing
dot, and converted to ASCII with IDNA. IP addresses use canonical notation
and hashes use lowercase. URL normalization trims surrounding whitespace and
preserves the URL itself, including case, escaping, ports, query order, and
fragments. Some providers use exact URL strings or derive lookup IDs from them.

Keep the source statuses and untrusted evidence markers through the cache
round trip. Use a shorter default lifetime for `not_found` than for `found`.
`unavailable` results never enter the cache. Recompute the combined assessment
on each lookup. The original fetch timestamp remains attached to cache hits.
A fresh lookup bypasses cached responses and counts against the request budget.

Persist per-source request counts and cooldowns in the same file. Reserve
an attempt in a short transaction before issuing a network request. When
any configured window is exhausted, return `local_budget_exhausted`. A 429
sets a source-wide cooldown using either form of `Retry-After`, with a
60-second fallback for absent or unusable values. An existing later cooldown
takes precedence. Requests already in flight may complete.

## Privacy and operational limits

The cache stores the indicators queried, including URL paths and query
strings, alongside the source evidence. Use a private local path. API keys
are read from the environment and are excluded from SQLite and
`source_status()`. Cached results and budgets are scoped to a source within
one database. Use separate files for accounts that should stay isolated.

Expired entries stop serving immediately and are removed during subsequent
successful cache writes. Run `ti-mcp cache clear` to remove cached indicators
and evidence while preserving quota counters and cooldowns. The command
clears the current SQLite cache and cannot remove older backups.

Local ceilings do not account for requests made with the same credential
by other clients or installations. Review the current provider quota for
your account and adjust the limits if needed. When the local database cannot
reserve the request, the source returns `local_state_unavailable` and sends
no request.
