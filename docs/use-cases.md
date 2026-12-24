---
description: "Configuration examples: caching resolver, RPZ blocking, authoritative zones from files or PostgreSQL, and deployment behind a load balancer."
---

# Configuration examples

The DNS server is one binary, `rdns`, configured by one TOML file. The management API needs PostgreSQL, and the web UI is a separate container. The examples below show common deployment shapes; test capacity and availability on your own hardware.

## Self-hosted caching resolver

Run a local caching resolver with upstream forwarders and serve-stale resilience:

```toml
[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1", "9.9.9.9"]
# DNSSEC validation covers a defined subset of cases; see RFC Compliance.
dnssec = true
qname_minimization = true

[cache]
max_entries = 1_000_000
max_bytes = 268_435_456
serve_stale = true
```

Leave `forwarders` empty to resolve iteratively from the root hints. With `dnssec = true`, forwarders must return DNSSEC records (`RRSIG`, `DNSKEY`, `DS`), or recursive answers fail with `SERVFAIL`; at startup `rdns` checks that each forwarder, or two root servers in iterative mode, returns the signed root `DNSKEY` RRset. RFC 5011 trust-anchor refresh is opt-in: set `dnssec_trust_anchor_state_file` under `[resolver]` to a file in a directory that exists and only the service user can write.

## Forward a private zone to its own servers

Send one domain, such as an Active Directory zone, to the servers that hold it and resolve everything else as usual:

```toml
[resolver]
dnssec = true

[[resolver.forward_zones]]
name = "corp.local"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false
```

The most specific zone wins. `dnssec` defaults to `true`, and an unsigned private zone then fails with `SERVFAIL` unless the public DNS proves it unsigned, which it cannot do for a name that does not exist there (`corp.local`) or for a zone whose own name is the forwarded one. With `dnssec = false` the zone's data is served without validation and without the AD bit, like a negative trust anchor (RFC 7646): anyone who can alter traffic between `rdns` and those servers can forge it. Data for other names is still validated, including names outside the zone that its servers return.

With `source = "database"` and the management API enabled, you can manage these zones without a restart, from the **Forward zones** page of the web UI or with `rdns-admin`:

```sh
rdns-admin forward-zones set corp.local --forwarder 10.0.0.10 --forwarder 10.0.0.11 --no-dnssec
```

A zone set this way overrides the entry of the same name in the file; see [Forward zones](/api#forward-zones-mgmt-018).

The [Active Directory](/active-directory) page covers reverse zones, SRV records and a read-only copy.

## Authoritative zones from RFC 1035 files

```toml
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
```

`rdns-control reload-zones` reloads the files atomically; the management API needs the PostgreSQL source.

## Network-wide ad and tracker blocking

Block or rewrite names with Response Policy Zones. QNAME triggers, exact and wildcard, are supported; IP and name-server triggers are not.

```toml
[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"

[[rpz.zones]]
name = "rpz.malware"
file = "/etc/rdns/rpz/malware.rpz"
```

## PostgreSQL-backed authoritative DNS with the management API

Manage authoritative zones through REST, `rdns-admin`, MCP, or the Web UI, with `LISTEN/NOTIFY` hot reloads and periodic revision reconciliation:

```toml
[server]
mode = "authoritative"

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:8080"
token_env = "RDNS_API_TOKEN"
```

To let a team sign in with its own accounts and change only its own zones, add an identity provider: see [Sign-in with an identity provider](operations.md#sign-in-with-an-identity-provider).

## Behind a load balancer or virtual IP

Bind explicit physical or virtual IP addresses behind a load balancer or keepalived VIP after verifying health checks (`GET /api/v1/health`), failover behavior, and capacity for your environment:

```toml
[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]
tcp = ["192.168.1.1:53", "192.168.1.254:53"]
```
