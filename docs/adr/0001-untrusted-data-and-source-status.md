# ADR 0001 — Untrusted data and source status

The MCP tool returns typed results. Every external string that reaches the caller
is an evidence value with a fixed source label and `untrusted: true`. The tool
uses local reason codes so provider text cannot become an instruction in a status
message. Consumers should treat evidence as data and enforce tool permissions
independently of these labels.

The first adapters use crt.sh certificate records and InternetDB hostname
observations. Each request targets a fixed provider endpoint. Tests model provider
responses with synthetic data.

| Source status | Verdict | Meaning |
| --- | --- | --- |
| found | observed | A provider returned a record |
| not_found | no_record | The provider reported no matching record |
| unavailable | unknown | A request failed or the response was unusable |

A lookup without a configured provider also yields `unknown`. These verdicts
describe data availability. A recorded certificate or hostname alone does not
support classifying an indicator as malicious or safe.

References: [crt.sh](https://crt.sh/),
[InternetDB](https://book.shodan.io/developer-apis/internetdb/),
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).
