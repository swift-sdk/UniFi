# DNS policies

Official Network Integration API, tag "DNS Policies". Source: `upstream/public/network-v11.0.97.json`.

## Availability

- First published in Network API v10.1.84 (absent from v10.0.162). The routes and schemas are identical from v10.1.84 through v11.0.97.
- Live-verified on Network application 11.0.104.

## Routes

| Method | Path | Success | Library |
|-|-|-|-|
| GET | `/v1/sites/{siteId}/dns/policies` | 200, page envelope | `site(id).dns.policies.list(page:filter:)` |
| POST | `/v1/sites/{siteId}/dns/policies` | 201, policy | `mutations(approvedBy:).site(id).dns.policies.create(_:)` |
| GET | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | 200, policy | `site(id).dns.policies.get(_:)` |
| PUT | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | 200, policy | `...dns.policies.update(_:to:)` |
| DELETE | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | 200, empty body | `...dns.policies.delete(_:)` |

- `siteId` and `dnsPolicyId` are UUIDs (`GET /v1/sites` lists site ids, not the legacy `default` name).
- List: `offset` (default 0), `limit` (default 25, max 200) and `filter`. Filterable: `type`, `id`, `enabled`, `domain`, `ipv4Address`, `ipv6Address`, `targetDomain`, `mailServerDomain`, `text`, `serverDomain`, `ipAddress`, `ttlSeconds`, `priority`, `service`, `protocol`, `port`, `weight`. Syntax: `domain.eq('a.lan')`, `domain.like('*.lan')`, `and(...)`, `or(...)`, `not(...)`; strings in single quotes.
- PUT takes the same body as POST: a full replacement, not a partial update. Mutations read the policy first and pass it to the `MutationApprover`.

## Variants

One schema discriminated on `type`. Every policy has `enabled`; responses add `id` and `metadata.origin`. All fields below are required.

| `type` | `UniFi.DNS.Record` | Fields | Bounds |
|-|-|-|-|
| `A_RECORD` | `.a` | `domain`, `ipv4Address`, `ttlSeconds` | TTL 0...86400 |
| `AAAA_RECORD` | `.aaaa` | `domain`, `ipv6Address`, `ttlSeconds` | TTL 0...86400 |
| `CNAME_RECORD` | `.cname` | `domain`, `targetDomain`, `ttlSeconds` | TTL 0...604800 |
| `MX_RECORD` | `.mx` | `domain`, `mailServerDomain`, `priority` | priority 0...65535 |
| `TXT_RECORD` | `.txt` | `domain`, `text` | text 1...1024 chars |
| `SRV_RECORD` | `.srv` | `domain`, `service`, `protocol`, `serverDomain`, `port`, `priority`, `weight` | 0...65535 each |
| `FORWARD_DOMAIN` | `.forwardDomain` | `domain`, `ipAddress` (v4 or v6 DNS server) | |

Domain names are 1...127 characters. `UniFi.DNS.Draft` enforces only these documented bounds; name syntax, wildcards and address formats are left to the gateway. TTL is whole seconds and always present; the schema has no separate "automatic" value. Policies created in the Network UI with the default TTL report `0`.

There is no grouping, multi-domain field, bulk endpoint or zone resource: one policy holds one domain. Metadata has only `origin`, so there is no native place to mark policies as managed by a tool.

## Wildcards

The schema does not mention wildcards. Observed on 11.0.104 with `t_unifi_live`:

- `A_RECORD` with domain `*.<ns>` is accepted and stored verbatim.
- It answers `x.<ns>` and `x.y.<ns>` (multiple labels), not the apex `<ns>`.
- An explicit A record for `host.<ns>` takes precedence over the wildcard.

Not tested: a top-level `*.lan` (deliberately), wildcards on other record types.

## Live verification

`with_dev_environment sbm test --product t_unifi_live` (needs `UNIFI_GATEWAY`, `UNIFI_API_KEY`; optional `UNIFI_SITE_ID`, `UNIFI_DNS_SERVER`). It works only inside a fresh `<random>.unifi-sdk-test.lan` namespace pointing at 192.0.2.0/24, queries the gateway directly with `dig`, and deletes every policy it created (confirming 404), also on failure. Leftovers are printed by id.
