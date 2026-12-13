# ADR 0003 — Block advisory

Blocking an IP, range, or domain can affect infrastructure that legitimate users
depend on. The read-only MCP tool `assess_block(value)` checks for collateral
damage before considering reputation. It never changes a firewall or visits the
supplied domain.

## Check order

1. Check IP and CIDR targets against Python `ipaddress` classifications and
   overlapping special-use space, including the CGNAT range. Reject malformed
   CIDRs with host bits set rather than silently widening them.
2. Check the user allowlist and asset list. IP and CIDR entries match overlapping
   ranges. Domain entries match the name and its subdomains at label boundaries.
   Treat an unconfigured, unreadable, or malformed list as a check that could
   not run. An explicit YAML `[]` means the owner configured an empty list.
3. Check known public resolvers and published AWS, Google Cloud, Cloudflare, and
   Fastly ranges for IP and CIDR targets. Suggest considering a specific domain
   or URL for a confirmed threat on shared infrastructure.
4. Check domain names against the first 10,000 Tranco domains, including
   subdomains.
5. Evaluate reputation using ADR 0002 when the preceding required checks ran
   and found no protected target. An advisory recommendation requires a
   `malicious` assessment with `high` confidence and at least three quarters
   of the applicable sources answering. With the current IP and domain
   providers, that means three of four. Use the existing coverage definition,
   which counts a confirmed miss as an answer.

The first protection match sets `primary_avoid_reason`. Other protection matches
and unavailable checks remain visible. `avoid_block` takes precedence when any
protection matched. Otherwise, unavailable prerequisites, weak reputation, or a
multi-address CIDR yield `needs_review`. Protected targets and targets with
incomplete protection checks stay local. Provider free text plays no role in
the decision. Reasons use fixed check names and codes.

## Snapshots and gaps

The `refresh-data` command validates the feeds and publishes one snapshot
atomically under the UTC download date. A failed refresh leaves prior data
available. The tool reads the latest local snapshot without downloading it.
Snapshots older than seven UTC calendar days by default, future-dated snapshots,
and invalid or missing snapshots cannot support a recommendation.

The ranges cover only the listed providers and may omit customer-owned
prefixes. Resolver coverage is limited to the configured static addresses.
The popularity check covers a subset of Tranco. Domain names are not resolved,
so cloud/CDN hosts reached through DNS are not identified by the domain path.
The tool reports that gap in `not_checked`. Individual reputation checks
cannot establish the reputation of every IP in a multi-address CIDR.

Feed references: [AWS](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html),
[Google Cloud](https://docs.cloud.google.com/vpc/docs/configure-private-google-access),
[Cloudflare](https://www.cloudflare.com/ips/),
[Fastly](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/),
and [Tranco methodology and attribution](https://tranco-list.eu/).
See [IANA special-purpose IPv4 space](https://www.iana.org/assignments/iana-ipv4-special-registry)
and the [public resolver reference](https://portal.ct.gov/-/media/despp/dset/cts/cisa-resources/nifog_final_03dec24.pdf#page=157).
