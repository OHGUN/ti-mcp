# ADR 0002 — Verdict folding

Each applicable provider is queried concurrently through its read-only HTTPS
endpoint with an eight-second deadline. Source ordering in the response is
deterministic. A missing credential, timeout, HTTP error or malformed response
returns `unavailable`. HTTP 429 uses `rate_limited` and preserves a supplied
`Retry-After` as untrusted evidence. Providers distinguish misses from errors
using HTTP 404 where supported or an empty successful response.

## Signals

| Source | Signal and structured evidence |
| --- | --- |
| AbuseIPDB | Reports or a positive abuse score yield `suspicious`. The score and count are separate numeric metrics. |
| AlienVault OTX | Presence in a community pulse yields `suspicious`. The pulse count is a numeric metric. |
| urlscan.io | An archived scan yields `unknown`. |
| VirusTotal | Positive malicious count yields `malicious`, otherwise positive suspicious count yields `suspicious`, otherwise positive harmless count yields `benign`. Reports without any of these signals yield `unknown`. |
| crt.sh and InternetDB | Certificate and hostname observations yield `unknown`. |

Misses and unavailable sources yield `unknown`. Source text such as pulse
descriptions, tags, page titles and report comments stays in the evidence
envelopes defined in ADR 0001. Only structured metrics or record presence
drive decisions. Limit returned free text to 20 values of at most 2,048 characters
per source. The caller still needs to treat every evidence value as untrusted.

## Combined assessment

`assessment.coverage.asked` is the number of applicable sources, including
those skipped for missing keys. `answered` counts `found` and `not_found`.
The assessment includes a reason for each applicable source.

| First matching condition | Verdict | Confidence |
| --- | --- | --- |
| Fewer than two sources answered | `insufficient_data` | none |
| Positive and benign signals disagree | `suspicious` | low |
| A malicious signal and another positive source | `malicious` | high |
| At least one positive signal | `suspicious` | low for one source, medium for multiple |
| A benign signal with no positive signal | `benign` | low |
| No directional signal | `unknown` | none |

A positive signal is `malicious` or `suspicious`. Conflicts add a
source-attributed `conflict` reason for each opposing source. Confidence
describes corroboration within this rule set. It is an ordinal label and
providers may share upstream data. This assessment alone does not authorize
blocking. Requiring two answers avoids presenting one source as a combined
assessment while preserving its individual signal.

The public tool name and input stay unchanged. The original top-level
`verdict` and `reason` continue to describe the first-session keyless lookup.
Consumers should read `assessment.verdict` for the combined verdict across
providers.
