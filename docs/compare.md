# Comparison

Side-by-side comparison of Secure DNS Manager (built on the `rDNS` Rust engine) against established DNS servers, stating clearly where it is complete and where it is partial or intentionally scoped out.

| Feature | Secure DNS Manager (rDNS) | Unbound | BIND | PowerDNS | CoreDNS | Pi-hole |
|---|---|---|---|---|---|---|
| Language | Rust | C | C | C++ | Go | PHP / dnsmasq |
| Memory-safe implementation language | yes | no | no | no | yes | partial |
| Recursive resolver | yes | yes | yes | yes (Recursor) | yes | via dnsmasq |
| Authoritative server | yes | no | yes | yes | yes | no |
| DNS-over-TLS | yes | yes | yes | yes | yes | no |
| DNSSEC validation | partial | yes | yes | yes | via plugin | no |
| RPZ filtering | yes | yes | yes | via Lua | via plugin | lists only |
| PostgreSQL backend | yes | no | no | yes | via plugin | no |
| Prometheus metrics | yes | no | via patch | yes | yes | via exporter |
| Capsicum sandbox (FreeBSD) | yes | partial | no | no | no | no |
| Single binary | yes | no | no | no | yes | no |
| License | MIT | BSD | MPL-2.0 | GPLv2 | Apache 2.0 | EUPL |

See [RFC Compliance](/RFC_COMPLIANCE) and [Record Type Support](/RECORD_TYPE_SUPPORT) for exact protocol boundaries and verification status.
