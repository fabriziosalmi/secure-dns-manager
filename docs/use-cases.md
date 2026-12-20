# Use Cases

The DNS server is one binary, `rdns`, configured by one TOML file. The management API needs PostgreSQL, and the web UI is a separate container. The examples below show common deployment shapes; test capacity and availability on your own hardware.

## Self-Hosted Homelab Resolver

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

## Network-Wide Ad and Tracker Blocking

Block or rewrite names with Response Policy Zones. QNAME triggers, exact and wildcard, are supported; IP and name-server triggers are not.

```toml
[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"

[[rpz.zones]]
name = "rpz.malware"
file = "/etc/rdns/rpz/malware.rpz"
```

## PostgreSQL-Backed Authoritative DNS with Management API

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

## Multi-Instance Authoritative or Resolver Topology

Bind explicit physical or virtual IP addresses behind a load balancer or keepalived VIP after verifying health checks (`GET /api/v1/health`), failover behavior, and capacity for your environment:

```toml
[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]
tcp = ["192.168.1.1:53", "192.168.1.254:53"]
```
