# Changelog

All notable changes to rDNS are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **A full cache evicts its oldest entries to admit new answers, in constant time** (#208). Each shard keeps its entries in insertion order, so taking the oldest one no longer scans the shard. When the byte budget (`max_bytes`) is full, a new answer now evicts the oldest entries instead of being refused until older ones expire; with the defaults the byte budget binds first, at about 180,000 single-address answers. Measured on an Apple M4 Pro with the new `cache::eviction_scale_tests::eviction_at_capacity_report` (1,000,000 entries, median of three runs): inserts at capacity from 5,871 to 641,358 per second on one thread and from 5,557 to 404,234 on four, lookup p99.9 during evictions from 147 to 1.5 microseconds, peak RSS from about 1.33 to 1.22 GB (two runs each); filling an empty cache takes 1.04 s instead of 0.95 s.

### Fixed
- **Byte accounting stays exact when a cached answer is replaced by a larger one while the cache is full.** The replacement subtracted the old size twice, so the accounted total fell below the memory actually held.

### Added
- **A server can start while PostgreSQL is unreachable** (ARCH-009). With `[authoritative.database] snapshot_file` set, the server keeps a local copy of the catalog it serves from PostgreSQL and of the stored forward zones (mode 0600, written atomically within 30 seconds of a change and at least hourly, with a SHA-256 checksum). If PostgreSQL cannot be reached at startup, it serves that copy when PostgreSQL confirmed it within `snapshot_max_age_secs` (default 7 days), reports `zone_sync.catalog_source = "snapshot"` in a 503 health answer, refuses every other API request with 503 `database_unavailable` and RFC 2136 updates with SERVFAIL, and retries PostgreSQL. Once PostgreSQL is reachable and its migrations verified, it reconciles and accepts writes again. A rejected login, a schema problem, or a snapshot that fails its checksum still stops the start. Unset by default. See [docs/operations.md](docs/operations.md#starting-while-postgresql-is-unreachable).
- **CI runs `cargo-deny` 0.22.3 against `deny.toml`** in the `supply-chain` job, as a blocking gate on licenses, sources, bans and advisories. `deny.toml` now bans `libsqlite3-sys`, which replaces the earlier `cargo tree` check that passed whenever `cargo tree` itself failed.
- **CI runs two ignored unit tests that need no external service**: the RSA RRSIG serial-wrap test (OpenSSL generates the key) and the process-wide TCP admission stress test, each alone with `--exact` and required to report exactly one passed test.
- **`scripts/check_conformance_wiring.py`** fails CI when a `tests/conformance/*.sh` is neither named by a workflow nor listed in `tests/conformance/not-in-ci.toml` with a reason, and when a script or workflow runs `--ignored --exact` with a name that is not an ignored test of the `rdns` binary (such a run exits 0 with "0 passed"). 50 of 98 scripts run in CI; the other 48 are listed. `tests/conformance/test_interop_timeout_validation.sh` now runs in CI.
- **`.github/workflows/conformance-extended.yml` runs 39 more conformance scripts**, one job per script, weekly, on demand, and on pull requests that change `tests/conformance/` or the workflow. It is not a required check. 89 of 98 scripts now run in CI; the 9 still listed in `not-in-ci.toml` use public DNS, are a sourced helper, need a fixture directory as an argument, or fail on the Linux runners and are under investigation. The ten scripts that built rDNS and PowerDNS Recursor for `linux/arm64` now build for the host platform, so they run on x86_64 runners without emulation.

### Fixed
- **Secondary zones no longer wait for each other**: every secondary zone is checked in its own task, at most 16 at a time, so a primary that is slow rather than down holds back only its own zone. Before, one transfer could stall the refresh of every other secondary zone until their SOA EXPIRE removed them. A transfer from one primary is now abandoned after 2 hours (the BIND `max-transfer-time-in` default) even when each message arrives within the 10 second I/O timeout, and NOTIFY messages that arrive during a check become one more check of that zone. Checks still running at shutdown are cancelled.

## [5.3.0] - 2026-12-28

### Added
- **`rdns init` and `rdns init --interactive` setup wizard**: generates validated starter configurations for `homelab`, `resolver`, `authoritative`, and `enterprise` profiles using env-var secret placeholders and atomic writes (`0640` on Unix).
- **`rdns doctor [-c rdns.toml] [--json]`**: one-shot self-diagnostic command checking config validity, zone directory, TLS cert/key files and permissions, encrypted upstream posture, `RDNS_DNSSEC_KEY_ENCRYPTION_KEY`, sandbox/metrics posture, IXFR journal directory, and ECS mode.
- **Ecosystem deployment templates**: hardened Portainer, CasaOS (`x-casaos`), Coolify, and Ubuntu/Debian `cloud-init` (with `SHA256SUMS` verification) manifests in `deploy/`, linked from `docs/install.md`.
- **Explicit `1 MiB` MCP inline tool result cap** (`TBD-008`, `mcp/rdns_mcp.py`, #191).

### Fixed
- **`ui/tests/a11y-audit.mjs` `zones-limited` race condition**: waits for session-gated navigation to settle before asserting `/audit` is absent (#190).
- **`SPECS.md` `TBD-001` through `TBD-009`**: updated with concrete enterprise target profiles and marked `TBD-005`, `TBD-006`, and `TBD-008` as `Resolved` (#190).

## [5.2.0] - 2026-12-28

### Added
- **Granular RFC 8914 DNSSEC Extended DNS Error codes**: validation failures now emit `9` (`DnskeyMissing`), `10` (`RrsigsMissing`), and `12` (`NsecMissing`) when known, alongside `27` (`UnsupportedNsec3Iterations`), falling back to `6` (`DnssecBogus`) or `5` (`DnssecIndeterminate`) (#185).
- **End-to-end `rpz-nsdname` and `rpz-nsip` enforcement**: iterative referrals now check `rpz-nsdname` and `rpz-nsip` policy triggers before following delegations, completing full enforcement across all 5 standard RPZ trigger types (`qname`, `client-ip`, `ip`, `nsdname`, `nsip`).
- **Optional persistent IXFR delta journal**: set `authoritative.transfer.ixfr_journal_file` to persist bounded IXFR history atomically across restarts (mode `0600` on Unix, zero new dependencies).

### Fixed
- **Documentation page-by-page audit fixes**: corrected `docs/RFC_COMPLIANCE.md` (RFC 9250 global failover, RFC 8914 granular EDE, RFC 1995/5936 journal persistence), `docs/operations.md` (CLI import/stats flags, Prometheus `transport`/`scope` labels, missing metric families), `docs/use-cases.md` (RPZ triggers), `docs/backup-restore.md` (`--single-transaction` and dump filename pattern), `docs/certmate-integration.md` (per-listener TLS reload and DoT-only expiry metric), `docs/benchmarks.md` (`TCP_NODELAY` path), `README.md`, and `docs/.vitepress/theme/HomeLanding.vue`.

## [5.1.0] - 2026-12-28

### Added
- **Full RFC 7871 EDNS Client Subnet (ECS) support** (opt-in, `[edns].ecs_enabled = false` by default): strict query validation rejecting non-zero trailing host bits with `FORMERR`, outbound privacy-clamped ECS forwarding (`ecs_ipv4_prefix_len`, `ecs_ipv6_prefix_len`, preserving `0/0` opt-out) across UDP/TCP/DoT/DoH/DoQ, ECS-partitioned cache with upstream `SCOPE PREFIX-LENGTH` reuse (`SCOPE = 0` shared globally), and optional `[[authoritative.ecs_views]]` longest-prefix `A`/`AAAA` steering (#178).
- **Bounded BIND `$GENERATE` directive** in zone files and API BIND zone-file imports (`start-stop[/step]`, `$$`, `${offset[,width[,base]]}` for `d`, `o`, `x`, `X`, `n`, `N`, capped at 65,536 records per directive) (#179).
- **Multi-transport encrypted global forwarder failover**: `doq_forwarders`, `doh_forwarders`, and `dot_forwarders` can now be configured together and fail over in order (`DoQ -> DoH -> DoT`) without falling back to plain DNS (#183).
- **Additional RPZ triggers**: `rpz-client-ip`, `rpz-ip`, `rpz-nsdname`, and `rpz-nsip` parsing and matching (listeners enforce `qname`, `client-ip`, and `ip`; `nsdname` and `nsip` are implemented at the engine level) (#183).
- **Zero-dependency Linux `seccomp-bpf` syscall denylist** on `x86_64` and `aarch64` blocking 23 high-risk syscalls with `EPERM` alongside `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, and Landlock (#183).

### Fixed
- **ECS propagation across `JoinSet` spawns and serve-stale refreshes** (`inherit_query_ecs`), and ECS-aware `OutstandingQueries::Question` coalescing so concurrent queries for different client subnets never share an upstream exchange (#178).
- **RFC 2136 DDNS record validation**: `prescan_updates` now enforces `validate_new_rdata` so SSHFP, TLSA, and SMIMEA updates cannot store empty or invalid digest lengths (#178).
- **RFC conformance documentation**: brought `docs/RFC_COMPLIANCE.md` to 39/39 `Implemented` and corrected RFC 9905 (SHA-1 DS validation), RFC 7828 (DoT keepalive request), RFC 9460 §4.4, RFC 1035, RFC 2181, RFC 3225, and RFC 7766 notes; aligned `README.md`, `docs/.vitepress/theme/HomeLanding.vue`, `docs/api.md`, and `docs/features.md` (#178, #179, #183).

## [5.0.0] - 2026-12-28

This release fixes security defects of the validating resolver; upgrade if you use it with `dnssec = true`. It is a major version because some configurations that 4.0.0 accepted no longer start.

### Before you upgrade
- **The server does not start with one of these in its configuration:**
  - an address in `[resolver] forwarders` that is not valid;
  - DNS over TLS or DNS over QUIC on port 53, in the listeners or in `dot_forwarders` and `doq_forwarders`;
  - an entry for the root zone, `"."` or `""`, in the `zones` of an `[[api.tokens]]` entry.
- **The database has two new migrations.** Run `rdns --migrate-only` before the new server starts. Docker Compose and the Helm chart do it themselves.
- **Firewall:** the queries of the resolver leave from any UDP port from 1024 up. Open that range, and list the ports of other services in `outgoing_avoid_ports`.
- **DNS64 with the default prefix** no longer covers private IPv4 addresses. Set `[[resolver.dns64_ranges]]` or `dns64_well_known_prefix_for_private = true` if clients need them.
- **Zone files:** a file without `$TTL` can get other TTLs than before, and is refused if the records of one name and type differ. SSHFP, TLSA and SMIMEA records of a wrong length in generic form are refused.
- **Scripts for DNSSEC key rollovers** have to wait between the steps, and to confirm the DS record with `ds_published`.
- **Delete any `CDS 0 0 0 0` or `CDNSKEY 0 3 0 0` record that you do not mean** in a zone that the server signs. It is now published, and asks the parent zone to remove the DS records.
- **Programs that read the AD bit** have to set DO or AD in their queries.

The sections below have the details.

### Added
- **DNS64 can use another prefix for some IPv4 ranges (RFC 6147).** `[[resolver.dns64_ranges]]` takes an `ipv4` range and a `prefix`, or `"none"` for no AAAA records.
- **Zone files can use the whole syntax of RFC 1035.** New are quoted strings that span lines, quoted names, escapes and quotes in `$ORIGIN` and `$INCLUDE`, empty HINFO strings, and the names of all types in the IANA registry, also in NSEC records. A type without a text form here, such as APL, takes its data as `\# length hex`.
- **The server warns about delegations that do not work.** It logs name servers that need an address in the zone and have none, and records below a delegation, which are never served. Each problem is logged when it appears, not at every change of the zone.
- **A secondary zone can pass dynamic updates on to its primaries (RFC 2136 §6).** `allow_update_forwarding` in `[[authoritative.secondary_zones]]` names the networks whose updates go on; without it they are refused, as before. The client gets the answer of the primary. An update signed with a TSIG key of this server goes on with the zone's `tsig_key`; one signed with a key that only the primary knows goes on unchanged.
- **A signed zone can change its algorithm (RFC 6781).** `start_algorithm_rollover`, then `advance_algorithm_rollover`, move a zone that `rdns` signs from one algorithm to another without a moment in which it does not validate. Until now a zone kept the algorithm of its first keys. See [Changing DNSSEC keys](https://fabriziosalmi.github.io/secure-dns-manager/operations#changing-dnssec-keys).
- **Key rollovers show the next step and when it is safe.** The UI, the API, `rdns-admin zones dnssec` and MCP list what each rollover waits for, and say for each DS record whether the parent zone should publish it, wait or remove it. The UI can now also complete a KSK rollover.
- `propagation_delay_secs`, `parent_ds_ttl` and `parent_propagation_delay_secs` in `[authoritative.dnssec]` set the parts of the waits that the server cannot know.
- **Trust anchors of zones follow their key changes (RFC 5011).** With `dnssec_trust_anchor_state_file` set, `rdns` now follows not only the root but every zone in `dnssec_trust_anchors`: a new key is trusted after 30 days, and a revoked one never again. Each zone has its own file next to the one that is configured. Without the setting nothing changes.
- **Zones can be signed with RSA/SHA-256 (RFC 5702, RFC 9904).** `algorithm = "rsa-sha256"` in `[authoritative.dnssec]` makes 2048-bit keys. The default stays Ed25519.
- **DNSSEC trust anchors can be configured (RFC 4035).** `dnssec_trust_anchors` in `[resolver]` takes DS and DNSKEY records, so that a signed private zone validates without the public DNS, or a private root replaces the packaged root keys.
- **`[cache] stale_response_timeout_ms`** sets how long a client waits for fresh data before it gets expired data (100 to 10000, 1800 by default).
- **`[authoritative] any_hinfo_ttl`** sets the TTL of the HINFO record that answers ANY (0 to 86400 seconds, 3789 by default).
- **Choose where the resolver's queries leave from.** `outgoing_addresses` in `[resolver]` lists the local addresses to use, and `outgoing_avoid_ports` the UDP ports to leave to other services.
- **TSIG keys with HMAC-SHA1, for old peers.** They are refused unless `allow_hmac_sha1 = true` in `[authoritative.transfer]`; use HMAC-SHA256 wherever the peer supports it. The server also logs a warning for a TSIG secret shorter than its algorithm needs.
- **Sign-in with an identity provider, with roles per zone.** With the new `[api.oidc]` section, people sign in to the web UI through an OpenID Connect provider, and their groups give them `admin` or `readonly` on the whole server or on single zones. The UI shows only what the role allows, and the server checks every request. Sessions last 8 hours by default, are stored as hashes in PostgreSQL, and are listed and ended in Settings, with `rdns-admin auth` or through MCP; sign-ins and sign-outs are audited. Two-factor authentication stays with the provider. Without the section nothing changes, and configured tokens keep working. Migration `20261224000200` adds the table.
- `GET /api/v1/auth/session`, `rdns-admin auth whoami` and the MCP tool `dns_whoami` say who a token is and what it may do. A token limited to zones can now list its zones with `GET /api/v1/zones`.
- **Forward zones without a restart.** The new Forward zones page, `rdns-admin forward-zones`, three MCP tools and `/api/v1/forward-zones` list, set and delete the domains that the resolver sends to chosen servers, over plain DNS, DoT, DoH or DoQ. A change is audited, flushes the cache and is in force at once; other servers on the same database follow within about 10 seconds. A stored zone overrides the `[[resolver.forward_zones]]` entry of the same name, and deleting it puts that entry back. Migration `20261224000100` adds the tables.
- **Import of BIND zone files.** The Import page, `rdns-admin zones import convert`, the MCP tool `dns_convert_zone_file` and `POST /api/v1/imports/convert` convert a zone file to the JSON import document, which then goes through the existing preview and apply. `$INCLUDE` and `$GENERATE` are refused, and every error names its line. A TTL that the file does not write follows the rule of BIND.
- **A forward zone can opt out of DNSSEC validation.** `dnssec = false` on a `[[resolver.forward_zones]]` entry serves an unsigned private zone, such as an Active Directory domain, as Insecure and without AD, like an RFC 7646 negative trust anchor. Until now such a zone answered SERVFAIL unless the public DNS proved it unsigned, and the only way out was to turn validation off for every name. The default is `true`, so existing configurations validate as before. Only data the zone's own forwarders return for names in that zone is exempt.
- **HTTPS for the web UI in Docker Compose.** `docker-compose.https.yml`, used on top of the base file, runs Caddy in front of the UI on port 443 with a certificate from its own CA, from a public CA through ACME, or from your files. It binds to loopback unless `RDNS_UI_BIND` is set. The base file is unchanged.
- **DNS cookies toward upstream servers.** The resolver now sends cookies (RFC 7873, RFC 9018) with its UDP and TCP queries to authoritative servers and plain DNS forwarders, and drops UDP responses with a wrong cookie, which makes forged answers harder. A server that does not support cookies is queried without them. `[edns].cookies_enabled = false` turns cookies off on both sides.
- `rdns_dns_cookie_requests_total` and `rdns_dns_badcookie_responses_total` in the Prometheus metrics.

### Changed
- **SVCB and HTTPS answers bring the records of their targets (RFC 9460 §4.1).** An authoritative answer now includes the A and AAAA records of the targets in the same zone, and the SVCB or HTTPS records that an AliasMode record points to, so that clients need fewer queries. Signed zones include the signatures and proofs.
- **DNS64 with `64:ff9b::/96` makes no AAAA records for private and other non-public IPv4 addresses, as RFC 6052 requires.** This is the default prefix. If your IPv6-only clients reach hosts on your network this way, give the range a prefix of its own with `[[resolver.dns64_ranges]]`, or set `dns64_well_known_prefix_for_private = true` if your NAT64 translator accepts such addresses. Other prefixes are not affected.
- With `dnssec = true`, DNS64 also works when a server of an unsigned zone answers AAAA queries with an error or not at all.
- **A record without a TTL in a zone file takes the last TTL written before it (RFC 1035).** Until now it was always 3600 seconds when the file has no `$TTL`. This is still so before the first TTL of the file. If records of one name and type get different TTLs this way, the file is refused; add `$TTL` or write the TTLs. The import of BIND zone files is unchanged.
- **A dynamic update can add a DNAME above existing names (RFC 6672).** Such a DNAME was ignored. Now it takes effect as in BIND: the names below it stay in the zone and in zone transfers, but are not served or signed, and come back when the DNAME is removed. The API still refuses to create records below a DNAME; those already there can be edited in place or deleted. An export that contains them has to lose them before it can be imported.
- **The resolver uses a DNAME that it has validated for other names below it (RFC 6672).** It no longer asks the servers of the zone for each of them. Without DNSSEC validation, a DNAME counts only for the question that it came with.
- The server logs a warning when it loads a zone that a DNAME in the parent zone hides.
- **The steps of a DNSSEC key rollover wait (RFC 6781).** `activate_zsk`, `purge_retired` and `finish_ksk_rollover` ran at once, also when resolvers still needed the key that they removed, so that the zone failed validation. They are now refused with 409 `dnssec_step_too_early` until the TTLs have passed. `finish_ksk_rollover` also needs the new action `ds_published`, which confirms the DS record in the parent zone. Scripts that ran the steps one after the other have to wait, or set `force` for a compromised key.
- During a KSK rollover, CDS, CDNSKEY and the DS records marked `publish` are those of the old key until every cache knows the new one, and then only those of the new key. They were those of both keys. A second KSK rollover cannot start before the first one ends. An action that does not fit the state of the keys gives `dnssec_step_refused` in place of `setting_read_only`, and leaves no audit event.
- **Idle TCP connections to upstreams close sooner (RFC 7766).** The resolver closes a plain TCP connection to an upstream after 10 seconds without queries; it was 60.

### Fixed
- An AliasMode SVCB or HTTPS record from another server was not understood if its parameters had wrong values. They have no meaning in this mode and are now ignored (RFC 9460 §2.4.2).
- The resolver sends the DNSSEC proof along with a target's address that comes from a wildcard (RFC 9460 §4.3).
- **Secondary zones check the question in the answers of the primary (RFC 7766 §7).** An SOA or transfer response for another zone or type was accepted if its ID matched.
- **Truncated answers no longer get lost when a server stops reading a TCP connection.** The resolver waited 5 seconds and answered SERVFAIL. After 1.5 seconds in which nothing arrives it now sends the query again on a new connection. BIND 9.20.30 stops reading now and then under a burst of queries with large answers.
- Queries that the resolver sends one after the other on a TCP connection no longer wait for the acknowledgement of the one before.
- With `dnssec = true`, a signed name with one AAAA address that DNS64 excludes and one that it does not got SERVFAIL. It now gets the usable address.
- A name that has neither AAAA nor A records gets the signed proof for AAAA from DNS64, not the one for A.
- **The resolver completes DNAME answers (RFC 6672).** When a server sends a DNAME without the CNAME that goes with it, the resolver now makes the CNAME, so that clients that do not know DNAME can follow it. A name that becomes too long gets YXDOMAIN with the DNAME, and YXDOMAIN without such a DNAME is treated as a server failure.
- **`udp_payload_size` above 4096 works.** The server told other servers and clients that it accepts UDP messages of that size, but cut them at 4096 bytes, so that the answer was lost.
- A no-break space or another Unicode space in unquoted zone-file text no longer splits it into two strings.
- Answers with MB, MD and MF records carry the addresses of the host, as RFC 1035 asks.
- In dynamic updates, a prerequisite RRset with a repeated record no longer fails, and a WKS record replaces the one with the same address and protocol (RFC 2136 §3.2.3, §3.4.2.2).
- **The refresh of the trust anchors works behind forwarders (RFC 5011).** It always asked the root servers directly, so with `forwarders` on a network that blocks them it never ran. It now uses the same servers as other queries. In the same area:
  - the waiting time of a new key followed a TTL that is not signed, so someone able to change the traffic could delay the key without end; it now follows the signed one;
  - a configured root key without the SEP flag made the state file unreadable at the next start, and `rdns` did not start;
  - a key published both with and without the REVOKE flag, or a full list of 64 old keys, stopped every later update.
- **One unusable DNSKEY record no longer breaks a zone (RFC 4034).** A record without the Zone Key flag made the validation of the whole zone fail. It is now ignored.
- **Security: signed data could be denied without a proof.** With DNSSEC validation on, someone able to change the traffic of the resolver could make it answer "no data", with the AD bit, in three cases: for a name behind a signed alias, by removing the data and the proof; for a name next to a wildcard alias, by replaying that alias; and for a name next to a wildcard, by replaying the wildcard's NSEC record. All three are now SERVFAIL (RFC 4035 §5.3.4, §5.4).
- **More correct answers from the validating resolver.** A query for the wildcard name itself (`*.example.com`) and an alias from a wildcard to a name in another zone gave SERVFAIL. An alias from a wildcard under NSEC3 Opt-Out had the AD bit although it is not proven (RFC 5155 §9.2).
- **An alias that a forwarder leaves open is followed.** When the server of a forward zone answered with only a CNAME to a name outside its zones, the client got no address. The resolver now asks for the target, on the path that is configured for it. In iterative mode a query for the CNAME record itself no longer takes the status of the alias target.
- **Complete denials from signed zones (RFC 5155).** Under NSEC3 Opt-Out, the answer for an empty name above an unsigned delegation had no proof. A zone that has both NSEC and NSEC3 records, or two NSEC3 chains, during a change was served without any proof, so that resolvers rejected its negative answers. The owner names of NSEC3 records were answered as if they existed. A name that has an NSEC3 record but no data is now SERVFAIL.
- **A warning for NSEC3 iterations.** `nsec3_iterations` above 0 in `[authoritative.dnssec]` is logged at startup: RFC 9276 requires 0.
- **Current address of `b.root-servers.net`.** The built-in list of root servers had its former address, 199.9.14.201; it now has 170.247.170.2.
- **SSHFP records in generic form are checked (RFC 4255).** A fingerprint of the wrong length was refused in the normal form but accepted as `\# length hex`. BIND refuses such a record also when it receives it. Zone files, the API and dynamic updates now refuse both forms; records already in the database still load.
- **TLSA and SMIMEA records in generic form are checked (RFC 6698, RFC 8162).** A record without association data, or with a SHA-256 or SHA-512 value of the wrong length, was refused in the normal form but accepted as `\# length hex`. Zone files, the API and dynamic updates now refuse both forms; records already in the database still load.
- **CSYNC records without record types are accepted (RFC 7477).** `CSYNC 66 3` is valid and BIND loads it, but a zone file that held one did not load and the API refused it.
- **A DNSSEC answer that does not validate is asked for again (RFC 4035).** When a server or the network lost part of a denial proof, the resolver answered SERVFAIL at once. It now asks once more, over TCP and from another server where there is one, and answers SERVFAIL only if that fails too.
- **A signed zone no longer mixes two algorithms (RFC 4035 §2.2).** After a change of `algorithm`, a key rollover added a key with the new algorithm, and the zone was signed with only one of the two. A new key now keeps the algorithm of the zone, and a zone that already has two is signed with both.
- **The AD bit is set only for clients that ask for it (RFC 6840).** A validated answer now has AD only when the query had DO or AD. Before, every client got it, which some old stub resolvers and middleboxes do not expect. A client that reads AD must set one of the two bits; `dig` does so by default.
- **CAA parameters with a hyphen or without a value are accepted (RFC 8659).** A record such as `0 issue "ca.example; account-id=123"` or `0 issue "ca.example; account="` was refused, and a zone file with one of them did not load.
- **LOC records accept the short number forms (RFC 1876).** Numbers without a leading zero, such as `.5`, and an altitude with a plus sign, such as `+5m`, were refused, and a zone file with one of them did not load. BIND accepts both.
- **X25 records in quotes are accepted (RFC 1183).** BIND writes the address of an X25 record in quotes. A zone file with such a record was refused as a whole, and so was the record in the API and in the BIND import. The API stores the address without quotes, as before.
- **Names that do not exist get NXDOMAIN again behind compact DNSSEC answers (RFC 9824).** Some DNS providers answer NOERROR for a missing name and mark it NXNAME in the signed proof. Clients that do not ask for DNSSEC data cannot see that mark: they now get NXDOMAIN when validation is on. Clients that ask for DNSSEC data get it when they set the Compact Answers OK flag (`dig +dnssec +coflag`). A question for the type NXNAME itself is still refused with FORMERR, now with the extended error 30.
- **Questions for meta-types are refused (RFC 6895).** The types 129 to 250, such as TKEY and TSIG, are never data, but the server answered that the name has no such data, and the resolver sent the question upstream. They now get FORMERR with the extended error 30, like NXNAME, and the obsolete MAILB and MAILA get NOTIMP, as in BIND.
- **Parent zones no longer see the type of a client's question (RFC 9156).** For `example.com MX`, the servers of `com` got the MX question. They now get type A, and only the servers of `example.com` see MX. When the name is not a zone of its own, this costs one more question, except for type A, DS, names that start with `_`, and names whose address is cached. In the same area:
  - names with many labels, such as IPv6 reverse names, failed with SERVFAIL when `max_recursion_depth` was low: the setting counted each minimised question; it now counts zones;
  - ANY and NSEC questions for a zone went to its parent first.
- **Expired data only when a refresh fails (RFC 8767).** With serve-stale on, a client that asked while another client's refresh was running got expired data at once, even from a healthy server. It now waits for the same refresh, up to 1.8 seconds. In the same area:
  - when new data failed DNSSEC validation, the first client got SERVFAIL and the next ones the expired valid data; now all get the expired data;
  - after a name became an alias, its older address could come back during an outage;
  - a zone that moved to other servers stayed unreachable until its cached delegation expired; the resolver now asks the parent zone again.
- **A received TTL with the top bit set counts as 7 days** (RFC 8767 §4), not as zero.
- **Answers to ANY follow the content of the zone (RFC 8482).** Before:
  - with DO set, every name in a zone that has a DNSKEY but no signatures yet was answered as if it had no records;
  - a name that only has names below it (an empty non-terminal) got a HINFO record;
  - the synthesized HINFO hid the HINFO record of the zone;
  - a wildcard with several types gave any one of them, not the smallest, and in a signed zone it could give the NSEC record.
- **Zone transfers, NOTIFY and UPDATE check EDNS over TCP, TLS and QUIC (RFC 6891).** With transfers enabled, such a request was run even when it had an EDNS version that the server does not know, and a malformed OPT was ignored in an UPDATE. The server now answers BADVERS or FORMERR, with an OPT, and does not run it.
- **A query for the type OPT gets FORMERR**, because OPT is never data. It was answered as an existing name without that type, or sent upstream by the resolver.
- **The resolver always asks for DNSSEC records (RFC 3225).** With `dnssec = false` it set the DO bit on its own queries only when the client did, so a client with DO made it ask again for data it already had. It now sets DO on every query; clients without DO still get no DNSSEC records. Upstream answers can be larger than before in this mode.
- **A forwarder that does not know EDNS works.** A plain DNS forwarder that answers FORMERR, NOTIMP or BADVERS is asked again without EDNS, as authoritative servers already were.
- **ANY through the resolver keeps the DNSSEC records** in the answer for a client without DO, as RFC 3225 asks and BIND does.
- **An SRV target can take its address from a wildcard (RFC 2782, RFC 3596).** A zone with such a record, for example `_sip._tcp SRV 1 2 5060 a.hosts` with `*.hosts A 192.0.2.80`, was refused as a whole when loaded from a file, and so was the record in the API. Answers for NS, MX and SRV now also carry the addresses that a wildcard gives to the target.
- **The server follows RFC 2181 in full.**
  - On a host with several IP addresses and a listener on `0.0.0.0` or `[::]`, a UDP reply could leave from another address than the one that was asked, and clients dropped it. On Linux the reply now comes from the address of the question. On FreeBSD and macOS, list each address in `udp`.
  - Records of one RRset that arrive from another server with different TTLs are now sent and cached with the lowest one, and repeated records once. A secondary zone with such an RRset was refused as a whole; it now loads.
  - The API, the web UI and the zone file import accept any DNS label, for example the `0/25` of a classless reverse zone (RFC 2317), a leading hyphen, or an escaped dot. A space and the characters `" ; ( ) @ $` need a backslash before them.
  - DNSSEC key files of zones with such labels have percent-encoded names. A file with the earlier name is still used.
- An API token limited to an internationalized zone works also when the zone is written in Unicode in the configuration or in the URL.
- **Negative answers from the cache follow RFC 2308 in full.**
  - With `dnssec = false`, the cache dropped the NSEC and NSEC3 records of negative and wildcard answers. A client that validates DNSSEC itself, and asked a question that was already in the cache, could not verify the answer. The records are now kept and sent to the clients that ask for DNSSEC data.
  - A negative answer that carries only the SOA of another zone is no longer cached. It was served from the cache without SOA.
  - `negative_ttl` has no effect above `max_ttl`.
- The CNAME that the server makes from a DNAME keeps the letter case of the question and of the DNAME target (RFC 4343). It was in lowercase.
- **Referrals keep the most useful glue (RFC 9471).** The addresses of name servers inside the delegated zone come first, so they are the last to go when a referral does not fit in a UDP message. A referral that would lose all its addresses now sets TC, so that the client asks again over TCP; until now a client could get stuck when the name servers were in a sibling zone.
- **A forwarder in `[resolver] forwarders` is no longer dropped without notice.** An IPv6 address without a port, such as `2001:db8::53`, was ignored, and so was a mistyped address; with no other forwarder, the server resolved from the root servers instead. The IPv6 address now gets port 53. **Before you upgrade, check the list:** the server does not start with an address that is not valid, and the error names it.
- **The resolver defends itself against forged answers as RFC 5452 asks.**
  - **Before you upgrade, check two things.** Queries now leave from any UDP port from 1024 up, not only from the range of the operating system (32768 to 60999 on Linux). If a firewall allows only that range as source, open the rest. If another service on the host needs a fixed UDP port, list it in `outgoing_avoid_ports`. Ports in `net.ipv4.ip_local_reserved_ports` stay excluded.
  - Equal queries that arrive together are sent to a server once, and again after a second without an answer. Until now each was sent, which gave a forged answer more chances to match one.
  - After ten wrong responses to one query, the server logs a warning and asks over TCP.
- **DNS over TLS follows RFC 7858 in full.** `GET /api/v1/capabilities` reports the listener as `implemented`.
  - **Before you upgrade, check the ports.** DNS over TLS on port 53, which the RFC forbids, is refused in `[listeners.tls]` and in `dot_forwarders`, and the server does not start. The default port is 853. The API refuses it too; forward zones that it stored before keep working.
  - With `dot_forwarders`, queries share one connection for each server instead of opening one each, which saves the TCP and TLS handshakes. A connection that the server closed or no longer answers on is replaced, and its queries are sent again.
  - Queries that a client sends on one connection, over TLS or plain TCP, are processed at the same time and answered as soon as each answer is ready. Until now a slow query held up the ones after it. Dynamic updates and zone transfers still go one at a time.
  - A query over TLS or TCP that times out gets SERVFAIL. Until now it got no answer.
  - The listener ends a connection with a TLS close_notify, so that clients can tell the end from an attack.
- **DNS over QUIC follows RFC 9250 in full.** `GET /api/v1/capabilities` reports the listener as `implemented`.
  - **Before you upgrade, check the ports.** DNS over QUIC on port 53, which the RFC forbids, is refused in `[listeners.doq]` and in `doq_forwarders`, and the server does not start. The default port is 853. The API refuses it too; forward zones that it stored before keep working.
  - Zone transfers and NOTIFY work over DoQ when `[authoritative.transfer]` is enabled, with the same networks and TSIG keys as over TCP and DoT. Until now they got NOTIMP.
  - Datagrams are padded to the largest size of the path, in both directions, so that their size does not tell which name was asked. This uses more bandwidth.
  - A client that breaks the protocol, for example with a TCP keepalive option or two queries on one stream, has its connection closed with `DOQ_PROTOCOL_ERROR`. Until now it got an answer, or only the stream was reset.
  - A query that the client cancels is no longer resolved to the end, and a query that times out gets SERVFAIL instead of a reset stream.
  - Once half of the listener's connections are in use, new clients must prove their address first, so that packets with forged sources cannot take the rest.
  - With `doq_forwarders`, queries that arrive together share one connection, and a connection that the server closed or no longer answers on is replaced. Until now queries could fail for up to 30 seconds after such a server restarted. A truncated answer makes the resolver try the next server.
- **DNS over HTTPS follows RFC 8484 in full.** `GET /api/v1/capabilities` reports the listener as `implemented`.
  - With `doh_forwarders`, the time that an answer spent in HTTP caches (the `Age` header) is subtracted from its TTLs. Until now such an answer could be served for longer than its zone allows. A truncated answer from an upstream makes the resolver try the next one.
  - The `max-age` of a negative answer is never longer than the MINIMUM field of its SOA record, and the `max-age` of a positive answer no longer depends on the other sections. An answer with a DNS cookie is marked `private`.
  - A TCP keepalive option in a query over HTTPS is ignored, whatever it holds, instead of refused with FORMERR when it has data.
- **Zone transfers, NOTIFY and TSIG follow RFC 1995, RFC 1996, RFC 5936 and RFC 8945 in full.** They stay off until `[authoritative.transfer]` turns them on.
  - A secondary that does not reply to a NOTIFY is notified again up to five times over about five minutes, and no longer delays the others. Until now it got two packets in two seconds. When the NOTIFY is signed, only a signed reply counts, so a wrong key now shows as an error that names it.
  - A secondary zone asks the primary that sent the NOTIFY first, and can be notified before its first transfer. Copies that arrive during a transfer cause one check.
  - An inbound transfer ignores repeated records instead of failing, and IXFR works with a primary that sends one record in each message.
  - An outbound transfer keeps the letter case of every name, and sends the full zone when the IXFR history is longer than the zone.
  - A signed UDP answer that is too large is cut to a signed, empty answer with the truncation bit. Until now the signature was lost, and the client dropped the answer. Response rate limiting no longer cuts or drops signed replies.
  - Requests with an invalid TSIG are logged. A MAC of a size that the RFC forbids gets FORMERR. A reply has a MAC as long as the one of its request, which BIND 9.20.30 requires for truncated MACs.
- **A zone signed online can ask its parent to remove the DS records (RFC 8078).** A `CDS 0 0 0 0` or `CDNSKEY 0 3 0 0` record at the apex is now published, signed, in both types. Until now the signer dropped it without a message and kept publishing the records of its keys. **Before you upgrade, delete any such record that you do not mean:** a parent that reads it removes the DS records. [How to turn DNSSEC off for a zone](docs/operations.md#turning-dnssec-off-for-a-zone) has the steps.
- A CDS or CDNSKEY delete signal beside other records of its type is refused by the API with `cds_delete_conflict`, and ignored in a dynamic update. The server logs a warning for stored CDS and CDNSKEY records that it does not serve or that a parent would not accept. The spellings that `dig` prints, `0 0 0 00` and `0 3 0 AA==`, are accepted. Outside the apex, the signer now keeps CDS and CDNSKEY records, which RFC 9615 uses.
- **Unknown record types follow RFC 3597 in full.**
  - Names in SVCB and HTTPS records, and the next name in NSEC, keep their case in DNSSEC signatures (RFC 6840 §5.1 for NSEC). Until now a zone signed online with capital letters in those names could fail validation elsewhere, and such answers from other servers could fail validation here.
  - Two SVCB or HTTPS records that differ only in the case of their target are now two records, in the API, transfers and dynamic updates. Names in older types such as DNAME compare without case.
  - Types 61440 to 65279, which RFC 6895 reserves for future use, are accepted as opaque data. Until now one such record made the transfer of the whole zone fail.
  - A compressed target in a received SRV record is accepted, and an imported BIND zone file keeps the case of names in every type.
  - In `\# length hex` data each word must have an even number of digits. A character that is not ASCII there is refused; until now it could make the request fail with an internal error.
- **Extended DNS errors follow RFC 8914 in full.** When a response is too large for the client, the error explanations are dropped before any record, and the truncation bit is set. An explanation received from an upstream server now says that it comes from there, and its text is shortened and cleaned of control characters.
- **DNS cookies follow RFC 7873 and RFC 9018 in full on the server.** A secret that the server made itself is replaced within a day instead of never. A query without a question gets a server cookie instead of an error, replies to dynamic updates, NOTIFY and zone transfers include the cookie, server cookies with Reserved bytes set are accepted, only the first of several COOKIE options counts, and with cookies off the option is ignored even when malformed.
- **TCP keepalive follows RFC 7828 in full.** A keepalive option with data in a UDP query is ignored instead of refused with FORMERR. When no TCP or DoT connection is free, or the server is stopping, clients that use EDNS are told a timeout of 0, which asks them to close. The resolver now follows the timeout that an upstream announces: it closes the idle TCP connection before the timeout, and after a timeout of 0 it opens a new connection for new queries.
- **A token limited to the root zone is no longer unlimited.** `zones = ["."]` or `zones = [""]` on a `[[api.tokens]]` entry was dropped without a message, which left the token with access to everything. The server now refuses to start with such an entry.
- TLSA, SMIMEA and SSHFP records whose hexadecimal data contains spaces, as BIND writes it, are accepted instead of refused.
- **A public denial no longer hides a forward zone.** A cached NXDOMAIN for `local.` answered every name in a forward zone `corp.local` (RFC 8020), and a public alias to a name in the zone could store the public path's NXDOMAIN under it. A cached denial now applies only to names that the same upstream path answers.
- **Secondary zones survive a reload of the zone source.** With `source = "database"`, the periodic reconciliation removed every zone pulled through `[[authoritative.secondary_zones]]` within `reconcile_interval_secs` (5 seconds by default), because it has no row in PostgreSQL; with `source = "zone-files"`, `rdns-control reload-zones` and SIGHUP did the same. The zone came back only at its next SOA refresh. Now only the zone's own expire timer removes it.
- **UI messages no longer stay on screen.** When the pointer passed quickly over a message such as "Record saved", its timer could stay paused, and the message covered the buttons under it until the page was reloaded.

## [4.0.0] - 2026-12-21

### Changed
- **Breaking: RFC 2136 dynamic updates require `source = "database"`.** A configuration with `allow_update`, globally or for a zone, and any other source no longer starts: zone files are read and never written, so an update could not reach stable storage before the reply (RFC 2136 §3.5). Move the zones to PostgreSQL or remove `allow_update`.

### Fixed
- **A dynamic update is stored before it is answered.** With `source = "database"`, an RFC 2136 update is one PostgreSQL transaction: it takes the zone row lock that API writes take, writes the changed records, the next SOA serial and zone revision, and an audit event (`actor_role` `ddns`, the TSIG key name and the client address), and commits before NOERROR is sent. Until now updates lived in memory and were lost on restart and at the next API change to the zone. An update that cannot be committed within 2.5 seconds, or whose zone cannot be signed online, gets SERVFAIL and changes nothing; before, a failed re-signing dropped the update and still answered NOERROR. Stored records pass the same validation as API writes and appear in the record listing. The BIND `nsupdate` interoperability suite now runs against PostgreSQL and checks that an update survives a restart.
- **An API change that the zone signer cannot sign is refused.** With online DNSSEC signing, a record create or update, a zone change such as activation, or an import (also as a job) that would leave an active zone in a state the signer rejects now gets 409 `zone_signing_failed` and stores nothing. Until now the change was stored and answered as a success, while the server kept serving the last zone it could sign, so that change and every later change to the zone were stored but never served, with only a log line to show it. One such record is a CNAME at the NSEC3 hashed owner name of an existing name. An import preview does not run this check; the apply does.
- **Dynamic updates apply the CNAME and DNAME rules.** An update record that would put a CNAME beside other data, data beside a CNAME, data below a DNAME, a DNAME above existing names, beside a non-apex NS or at a wildcard owner is ignored and the rest of the update is applied (RFC 2136 §3.4.2.2, RFC 6672 §2.3, §3.3, §5.2). A new CNAME or DNAME replaces the old one, and a duplicate record sets the TTL of its RRset (RFC 2181 §5.2). The RFC 2136 and RFC 6672 rows of the conformance page state what remains: updates to a secondary zone are refused rather than forwarded, and a DNAME above existing names is ignored rather than occluding them.
- **The RFC conformance page states the gaps the code has.** A read-only audit against the RFC texts found that 9 of the 10 rows marked Implemented miss a MUST or SHOULD; they are Partial now, each with its gaps named: RFC 2136 updates live in memory only and are lost on restart or, with a PostgreSQL source, at the next API change to the zone, and a failed re-signing still answers NOERROR; dynamic updates skip the CNAME and DNAME conflict rules (RFC 6672 §5.2); a Server Cookie with a non-zero Reserved field is rejected (RFC 9018 §4.2); a non-empty TCP keepalive option over UDP gets FORMERR (RFC 7828 §3.3.1); truncation keeps EDE options and drops records (RFC 8914 §3); TSIG lacks HMAC-SHA1 (RFC 8945 §6); rollover waiting periods are not enforced (RFC 6781 §4.1); the RFC 8078 DELETE signal cannot be published; queries leave from one source address (RFC 5452 §9.2). Other rows now state what was missing from them: DNSSEC trust anchors cannot be configured, incomplete denial proofs are not re-queried, RSASHA256 signing is missing, and NSEC, SVCB and HTTPS names are lowercased in the canonical form; DoQ answers queries that RFC 9250 §4.3.3 treats as protocol errors; the DoH upstream ignores the Age header. The ECS row no longer claims /24 and /56 prefix truncation, which no code path applies; the `ecs_ipv4_prefix_len` and `ecs_ipv6_prefix_len` settings are documented as unused. The RFC 2308 row records that SOA TTL aging and BIND and Unbound interoperability are tested, the RFC 9156 row that forwarding with the full question is what §2.4 allows, and the DNSSEC row cites RFC 9904, which obsoletes RFC 8624. The evidence record follows the same statuses.
- **The requirements gate runs the two WIRE-001 tests that `cargo test` skips.** The new `interop` suite (`tests/interop/run.sh`, `requirements_gate.py run --harness interop`) runs the iterative resolver against a pinned BIND 9 server in Docker and the process-wide limit of 1024 in-flight upstream TCP queries, which must run alone, and prints a `PASS cargo-test` line only for a test that ran and passed. The ledger cites those lines, so `run` no longer reports both tests as not run. The `interop-conformance` CI job runs the same suite, so the in-flight limit test now runs in CI as well.

## [3.0.0] - 2026-12-20

### Changed
- **Breaking: the server connects as a least-privilege role and never migrates (SEC-006).** `rdns` no longer applies migrations at startup. Before any listener binds, it compares the embedded migrations with `_sqlx_migrations` and exits non-zero, naming `rdns --migrate-only` and `RDNS_MIGRATE_DATABASE_URL`, when a migration is pending, failed, has another checksum, or when the schema is newer than the binary. The new `rdns --migrate-only` applies migrations from `RDNS_MIGRATE_DATABASE_URL` and exits. The idempotent `deploy/db-init.sql`, run as the bootstrap superuser, creates the roles `rdns_migrate` (owns the schema) and `rdns_app` (serving role: data access only, no DDL, no temporary tables), resets their attributes, removes their role memberships, moves ownership of existing objects to `rdns_migrate` and sets the rights. Databases created by the old single-superuser layout are upgraded in place.
  - Docker Compose: `.env` needs `RDNS_MIGRATE_PASSWORD` and `RDNS_APP_PASSWORD`; the one-shot services `db-init` and `rdns-migrate` run before `rdns`, and only `db-init` receives `POSTGRES_PASSWORD`.
  - Helm (chart 2.0.0): a `pre-install,pre-upgrade` hook Job runs `rdns --migrate-only` from the new Secret `migrations.existingSecret` (`RDNS_MIGRATE_DATABASE_URL`); `RDNS_DATABASE_URL` must use `rdns_app`. Run `deploy/db-init.sql` on the external database first.
  - systemd and FreeBSD: run `deploy/db-init.sql` and `rdns --migrate-only` before starting a new binary. See [Database roles and migrations](docs/operations.md#database-roles-and-migrations).
- **The documentation landing page states facts instead of selling.** It has five sections (what it is, what it does, limits, quick start, measurements) and no icons or stat tiles. It no longer inherits document styles, so the site CSS drops all 51 `!important` rules. Tables become one card per row on narrow screens, with each cell labelled by its column at build time. The default theme's bundled Inter, which loaded next to the self-hosted copy, is gone. The social card is a 1200x630 PNG without version or metrics, every page has its own description, and the Pages build checks out full history so "Last updated" shows each page's own date.
- **The documentation site is organized by task, and the README is a short entry point.** The sidebar has four groups (Get started, Operate, Reference, Project). The RFC conformance page is one row per RFC with its gaps (93 KB to 11 KB); the full evidence moved to `spec/evidence/rfc-conformance-evidence.md`. The comparison page with unsourced third-party claims is removed. The evidence diaries and the completed-waves roadmap moved to `spec/evidence/`. The site reads the version from `Cargo.toml`. The README keeps the quick start, the limits and links to the site; three facts that only it held moved to Configuration examples.
### Fixed
- **The documentation site and README describe the code as it is.** Transfers, NOTIFY, TSIG, dynamic updates, online DNSSEC signing, DoH and DoQ, Idempotency-Key retries, cache flush, async jobs and runtime settings were listed as not implemented; they are documented now, with their limits. Commands that fail as written are corrected: `rdns-control reload-tls` (there is no `reload`), the pidfile `/var/run/rdns/rdns.pid`, the metrics port 9153, and the FreeBSD steps (binary in `/usr/local/sbin`, configuration directory and `rdns` user created first). The API reference gains ten missing routes and the `X-Import-Preview-Id` step. Benchmarks name the version and runner they measured. Local log paths and private host names are removed, and the three evidence diaries are no longer published on the site.
- **The shipped systemd unit starts.** `dist/rdns.service` listed `/var/run/rdns` in `ReadWritePaths`, and nothing created it, so with `ProtectSystem=strict` the unit failed before `rdns` ran (`226/NAMESPACE`). The unit now sets `RuntimeDirectory=rdns`, which creates `/run/rdns` for the pidfile and the control socket.
- **The test for the 503 `database_unavailable` log no longer fails when its binary runs on 10 or more test threads**, as with the default on a 10-core Mac. tracing-core 0.1.36 caches each callsite's interest for the whole process: while the test's scoped subscriber was the only registered dispatcher, a callsite first reached on another test thread cached `never` and the event the test waits for was dropped. A second, inert dispatcher alive for the whole process keeps the interest computed over every registered dispatcher.
- **The process tests start as root on Debian and Ubuntu.** The configs of the spawned servers named the group `nobody`, which those systems call `nogroup`, so a server started as root refused to run because it could not drop privileges (`Group 'nobody' not found`). The tests now use the primary group of `nobody` as the system resolves it.
- **The requirements ledger matches the harness output again.** `requirements_gate.py run` matches PASS lines exactly, and three cited lines were no longer printed. The change governance line carried the release version. The OpenAPI contract line carried route counts and ran only in the `parity` suite. The MGMT-013/014 import line had been removed. The scripts now print each cited line verbatim, with the details on a separate line, and the `openapi` suite also runs the contract check (`tests/openapi/run.sh`). The import parity test now asserts the create guard before it prints its line: 428 `precondition_required` without `If-None-Match: *`, and 409 `zone_exists` on an existing zone.
- **`requirements_gate.py run` runs the break tests it checks.** It asked cargo only for the names under `tests`, while it requires a result for every name under `break_tests` too, so the 41 break tests named only there (SEC-002 to SEC-014) were reported as producing no result on every run.
- **The VER-001 browser parity check no longer passes or fails by timing.** The record dialog closes before the listing is read again. The check waited for the saved TXT row to disappear under a search before that row had appeared, so it could pass without proving the search, and it failed when the reload landed before the search debounce fired (1 run in 4). It now waits for the row before it searches.
- **API-003, IO-004 and IO-006 cite their PostgreSQL tests as `api` suite evidence.** The ledger listed three `#[ignore]` tests of `tests/api_http.rs` among the plain cargo tests, where `requirements_gate.py run` always reports them as not run; `tests/api/run.sh` runs them against PostgreSQL and prints their `PASS cargo-test` lines, which the ledger now cites.

### Security
- **The audit trail is append-only against the serving process (SEC-007, OPS-005).** In the shipped Compose stack the server connected as the bootstrap superuser, which owned `audit_events` and could `TRUNCATE` the table (the row trigger does not fire on `TRUNCATE`), disable its triggers, or run `COPY ... TO PROGRAM`. `rdns_app` now holds only `SELECT, INSERT` on `audit_events` and `SELECT` on `_sqlx_migrations`, and migration `20261220000100` adds a `BEFORE TRUNCATE` trigger that rejects `TRUNCATE` even for the owner.

## [2.7.3] - 2026-12-20

### Added
- **Optional DNSSEC key bundle encryption at rest (`#101`)**: Added optional AES-256-GCM envelope encryption (`rdns-encrypted-key-bundle-v1`) via `RDNS_DNSSEC_KEY_ENCRYPTION_KEY` (64 hex chars / 32 bytes) with per-write 12-byte CSPRNG nonces, zone-bound AAD, `Zeroizing` key/plaintext buffers, fail-closed verification, and backwards-compatible reading of legacy plaintext bundles.
- **API bearer token expiry, revocation, and per-zone scope (`#102`)**: Added optional `expires_at_unix`, `revoked`, and `zones` allowlist fields on `ApiTokenConfig` (plus `#[serde(deny_unknown_fields)]`), enforced after constant-time bearer matching (401 on expired/revoked, 403 outside zone scope).
- **ThreadSanitizer CI workflow (`#103`)**: Added `.github/workflows/sanitizers.yml` using SHA-pinned actions to run targeted concurrent unit tests under nightly ThreadSanitizer weekly and on manual dispatch.

### Changed
- **Configuration decoupling and transport enum (`#100`)**: Moved `EdnsConfig::build_runtime` and `AuthoritativeDnssecConfig::build_signer` into `src/server.rs`, and added `ForwardZoneTransport<'a>` with exhaustive `match` handling in `config.rs` and `resolver/recursive.rs`.
- **Resolver modularity (`#104`)**: Extracted `#[cfg(test)] mod tests` out of `src/resolver/recursive.rs` into `src/resolver/recursive_tests.rs`, reducing `recursive.rs` from 17,249 lines to 4,494 lines (-74%).

## [2.7.2] - 2026-12-19

### Added
- **Configurable listener connection ceilings (`#96`)**: Added `limits.tcp_max_connections` (default `512`), `limits.doh_max_connections` (default `256`), and `limits.doq_max_connections` (default `256`), validated in `1..=65535` and wired via `serve_listener_with_max_connections`.
- **Dedicated `RecordType::DNAME` variant (`#97`)**: Added `RecordType::DNAME` (code `39`, RFC 6672) and replaced all 44 `RecordType::Unknown(39)` sites across protocol, authoritative, API, database, and resolver code (including backend type validation matches).
- **`--print-config` CLI flag (`#97`)**: Added `--print-config` backed by `Config::effective_config_json()`, emitting effective resolved configuration as JSON with database URI passwords redacted and only token environment variable names/roles exposed.
- **Rust coverage workflow (`#98`)**: Added `.github/workflows/coverage.yml` using SHA-pinned actions and `cargo-llvm-cov 0.9.4` on Rust `1.98` to publish `lcov.info` on `main`, weekly schedule, and manual dispatch.

### Changed
- **Audit Hardening Wave 9 (`#95`)**: Extracted shared generic `hedged_upstream_query` failover helper across UDP/TCP, DoH, DoT, and DoQ forwarders (+3 unit tests), and moved `minimal_keep_authority` from `listener` into `protocol` to decouple core resolution from transport listeners.
- **Tracked async zone import jobs (`#96`)**: Tracked spawned import tasks in `ApiState.import_tasks` (`Arc<Mutex<JoinSet<()>>>`) with reaping of completed handles and a 10s graceful shutdown drain before aborting remaining tasks.
- **Dockerfile trust-store policy (`#98`)**: Documented why `ca-certificates` tracks Debian trixie security updates inside the `@sha256`-pinned base image.

## [2.7.1] - 2026-12-19

### Fixed
- **Audit Hardening Wave 1 (`#86`)**:
  - Unified DoH path validation across listener and upstream configs, enforced `#[serde(deny_unknown_fields)]` across core config structs (fixing a latent `zone_dir` typo in `tests/conformance/doh-doq-upstream-interop.sh`).
  - Failed closed on TSIG response signing failures across transfer, DDNS, and listener paths instead of returning unsigned frames.
  - Logged database errors during `jobs::finalize_cancelled` / `jobs::finalize_failed`, logged `Full` / `Closed` drops on outbound NOTIFY wakeups, and logged body-buffering errors before returning generic HTTP 500 in idempotency middleware.
  - Recorded descriptive errors on malformed/mismatched UDP NOTIFY replies with a 50 ms delay before retry.
  - Added parent directory `sync_all()` after atomic rename of DNSSEC key bundles on Unix, and hardened `deploy/scripts/restore-postgres.sh` with `pg_restore --list` and `--single-transaction`.
  - Aligned OpenAPI `info.version` with the crate version.
- **Audit Hardening Wave 2 (`#87`)**:
  - Opened `$INCLUDE` zone files with `O_NOFOLLOW | O_CLOEXEC` on Unix and checked `file.metadata()` on the open descriptor.
  - Logged explicit warnings when `RDNS_UDP_BATCH` or `RDNS_UDP_WORKERS` are invalid, below minimum, or clamped.
  - Parallelized outbound UDP NOTIFY fanout in `trigger_zone_notify` with `Semaphore(8)` while preserving deterministic target ordering.
  - Embedded optional `RDNS_GIT_SHA` in `build.rs` (logged at startup without altering `--version`), added root `rust-toolchain.toml` (`1.98`), and updated `docs/ROADMAP.md` with Wave 9A-9C.
- **Audit Hardening Wave 3 (`#88`)**:
  - Offloaded dedicated query-log file writes onto a bounded non-blocking `sync_channel(4096)` drained by a dedicated `rdns-query-log` thread.
  - Added Prometheus counter `rdns_notify_dropped_total` for dropped outbound NOTIFY wakeups.
  - Wrapped `ApiPrincipal::secret` in `Arc<Zeroizing<Vec<u8>>>` using already-transitive `zeroize`.
  - Added `npm audit --omit=dev --audit-level=high` for `ui/` and `docs/` in the CI `supply-chain` job.
- **Audit Hardening Wave 4 (`#89`)**:
  - Added `reconcile_interrupted_jobs` on API startup to transition orphaned `running` / `cancellation_requested` jobs to `failed` (`process_restarted`).
  - Added `acquire_with_fallback` in `src/single_instance.rs` honoring `RDNS_LOCK_PATH`, then `<pidfile_dir>/rdns.lock`, then `/var/run/rdns.lock`.
  - Gated test-only `Resolver::with_forward_zones` behind `#[cfg(test)]`, enabled `strip = "symbols"` in `[profile.release]`, and added a local HTTP `HEALTHCHECK` to `ui/Dockerfile`.
- **Audit Hardening Wave 5 (`#90`)**:
  - Added PostgreSQL `CHECK` constraints (`migrations/20261219000100_audit_domain_constraints.sql`) for `records.ttl`, `records.rclass`, `runtime_settings` mutual exclusivity, and `jobs.completed_at` consistency.
  - Replaced the global `DDNS_WRITE_LOCK` mutex with a per-zone mutex map (`zone_write_lock`).
- **Audit Hardening Wave 6 (`#91`)**:
  - Moved `validate_doh_path` from `resolver::doh_upstream` into `src/config.rs` and added a baseline `deny.toml` license/source policy.

### Changed
- **Audit Hardening Wave 7 (`#92`)**:
  - Replaced the 21 positional arguments of `capabilities::payload` with `&CapabilitiesInput<'_>` and removed `#[allow(clippy::too_many_arguments)]`.
  - Removed the weak `nanos ^ stack_addr` fallback from `rand_id()`, retrying `getrandom::fill` up to 3 times and failing closed if the OS CSPRNG is unavailable.
- **Audit Hardening Wave 8 (`#93`)**:
  - Deduplicated `EphemeralPki` and `generate_test_pki` across `dot_upstream`, `doh_upstream`, and `doq_upstream` test modules (-238 net lines).

## [2.7.0] - 2026-12-19

### Added
- **Per-Domain Encrypted Forward Zones (`#83`)**:
  - Extended `[[resolver.forward_zones]]` (`ForwardZoneConfig`) with `dot_forwarders` (RFC 7858), `doh_forwarders` (RFC 8484), and `doq_forwarders` (RFC 9250) with fail-closed validation requiring exactly one transport kind per zone (rejects empty zones, mixed transports, invalid zone names, and malformed plaintext IPs).
  - Added fail-closed `Resolver::try_with_forward_zones(...)` and unified `forward_to_zone_target(...)` used for both normal queries and `fetch_dnssec_material` so DNSSEC lookups for an encrypted forward zone never leak over plaintext UDP.
- **Linux Landlock Confinement (`#84`)**:
  - Added zero-dependency Linux Landlock ABI v1+ exec/write confinement via direct `SYS_landlock_*` syscalls (`src/security/sandbox.rs`, `src/server.rs`) after `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0`. Blocks `execve` and all writes/deletes/node-creation outside explicitly allowlisted runtime directories (`pidfile`, `dnssec_trust_anchor_state_file`, `authoritative.dnssec.key_directory`, and `query_log_file`) while keeping reads permitted for zero-downtime `SIGHUP` certificate, zone, RPZ, and CA reloads. Degrades cleanly on kernels `< 5.13`.
- **CertMate Integration Guide (`#84`)**:
  - Added `docs/certmate-integration.md` documenting multi-cert SNI configuration (`sni_certs` across DoT, DoH, and DoQ), atomic deploy hook (`install` + `mv -f` + `SIGHUP`), `openssl s_client` verification, and Prometheus `rdns_dot_cert_not_after_timestamp_seconds` monitoring.

### Fixed
- **Wave 8A/8B Security Hardening (`#82`)**:
  - Evict failed pooled DoQ QUIC connections on stream I/O errors matched by `stable_id()` so concurrent fresh connections are never evicted (`W1`).
  - Reject control characters (`c.is_control()`) in `validate_doh_path()` and enforce an explicit 5s `.connect_timeout` on the DoH upstream client (`W2`).
  - Skip `durable_store_write_failure_does_not_publish_candidate_or_revoke_anchor` explicitly when running as `root` (`geteuid() == 0`), where Linux bypasses mode `0o500` (`W4`).

### Docs
- Synchronized `README.md` and `docs/api.md` with DoH/DoQ upstream forwarding and multi-cert SNI (`#81`), and updated `docs/ROADMAP.md` with Wave 8A-8C (`#82`).

## [2.6.0] - 2026-12-18

### Added
- **RFC 8484 DoH & RFC 9250 DoQ Upstream Forwarding (`#78`)**:
  - Added `src/resolver/doh_upstream.rs` (`[[resolver.doh_forwarders]]`, default port `443`, path `/dns-query`): HTTP/2 + HTTP/1.1 POST `application/dns-message` via `reqwest` (`http2` feature enabled), Message ID `0`, pinned `resolve()` IP:port resolution (no OS DNS bootstrap loop), `redirect::Policy::none()`, `no_proxy()`, 65535-byte response cap, connection pooling, hedged failover, and strict PKIX/SNI verification.
  - Added `src/resolver/doq_upstream.rs` (`[[resolver.doq_forwarders]]`, default port `853`): QUIC TLS 1.3 via `quinn`, ALPN `"doq"`, 0-RTT disabled, Message ID `0` per RFC 9250 section 4.2.1, 2-byte big-endian framing, multiplexed connection pooling with single reconnect on stale stream, hedged failover, and strict PKIX/SNI verification.
  - Enforced mutual exclusion across encrypted global forwarder transports (`dot_forwarders`, `doh_forwarders`, `doq_forwarders`) in config validation.
  - Reported `doh.upstream` and `doq.upstream` as `implemented` with `upstream_verification: "strict_pkix_hostname"` in `GET /api/v1/capabilities`, removing the `listener_only_no_*_upstream` limitations, and updated `tests/openapi/check_mgmt_001.py` and `ui/tests/management-parity.mjs`.
  - Added offline Docker interoperability CI gate (`tests/conformance/doh-doq-upstream-interop.sh`) covering `rDNS -> BIND 9.20.30` DoH and `rDNS -> rDNS` DoQ including wrong-SNI `SERVFAIL` break-tests.
- **Multi-cert TLS SNI Selection on DoT, DoH, and DoQ Listeners (`#79`)**:
  - Added `TlsSniCertConfig` (`server_name`, `cert`, `key`) and optional `sni_certs` on `[listeners.tls]`, `[listeners.doh]`, and `[listeners.doq]` with lowercase/trailing-dot normalization, RFC 6125 exact and single-label wildcard (`*.example.com`) validation, and duplicate/IP/malformed-wildcard rejection.
  - Added `MultiCertSniResolver` (`rustls::server::ResolvesServerCert`) in `src/listener/tls.rs` shared across DoT, DoH, and DoQ (`ReloadableDoqConfig::from_files_with_sni`), enforcing `notBefore`/`notAfter` on every leaf certificate, tracking earliest expiry across all loaded certs, and performing atomic fail-closed hot reloads.
  - Reported `sni_multihost: true` on `dot`, `doh`, and `doq` in `GET /api/v1/capabilities` and removed the `single_certificate_chain_no_sni_multihost` limitation.

### Verified
- Reproducible Linux `ubuntu-24.04` smoke benchmark (`benchmark.yml` run `50392298904` on `fb9a4c7`) passed `PERF-005` variance-aware thresholds against `ubuntu-24.04-v1.18.0.json` (`3000.0 QPS`, `0` lost packets, avg `0.038-0.068 ms`).

## [2.5.0] - 2026-12-18

### Added
- **Four-Surface Operational Parity for Secondary Zones and DDNS (`#75`)**:
  - Enriched `GET /api/v1/zones/{zone}/transfers` with `ddns_enabled` and `allow_update` CIDR ACLs.
  - Added `GET /api/v1/secondary-zones` (SEC-011 compliant: TSIG key names only, never secrets, plus live catalog serials) and `POST /api/v1/secondary-zones/{zone}/refresh` (admin RBAC, atomic PostgreSQL audit event `secondary_zone.refresh`, immediate AXFR/IXFR wakeup) in OpenAPI 3.1 (`34` operations).
  - Exposed matching controls across `rdns-admin` CLI (`zones secondary-list|secondary-refresh`), MCP (`dns_list_secondary_zones`, `dns_refresh_secondary_zone`, `33` stdlib-only tools), and Web UI (`ZoneDnssecTransfersPanel` DDNS ACLs and secondary zone primaries + refresh button, IT/EN i18n).

### Security
- **Wave 6-7 Secondary Zone & RFC 2136 DDNS Hardening (`#76`)**:
  - Enforced exact primary peer `SocketAddr` on UDP SOA probes and `QR=1` + exact `TXID` verification on SOA probes and every AXFR/IXFR transfer frame, with OS CSPRNG TXIDs (`getrandom`) per RFC 5452 (`S1`, `S3`).
  - Enforced zone bailiwick (`is_subdomain_of`), `IN` class, and RFC 6895 `is_zone_data_type()` on AXFR and IXFR addition records (`S2`).
  - Enforced `is_zone_data_type()` in RFC 2136 prescan to reject `OPT`, `AXFR`, `NXNAME`, and other non-data RRTYPEs with `FORMERR` (`D1`), refused DDNS updates targeting configured secondary/slave zones per RFC 2136 section 3.1 (`D2`), and serialized concurrent RFC 2136 read-modify-write mutations via `DDNS_WRITE_LOCK` (`D3`).

## [2.4.0] - 2026-12-18

### Added
- **RFC 9250 DNS-over-QUIC (DoQ) Listener (`#72`)**:
  - Added `src/listener/doq.rs` and `[listeners.doq]` configuration built on `quinn 0.11` and the existing `rustls 0.23` + `ring` stack: QUICv1 / TLS 1.3 with ALPN `"doq"`, 0-RTT early data disabled (section 4.5), unidirectional streams disabled, one client-initiated bidirectional stream per DNS query with 2-octet big-endian length prefixing and FIN (section 4.2.1), RFC 9250 section 4.3 application error codes (`DOQ_NO_ERROR` through `DOQ_EXCESSIVE_LOAD`), section 5.5.2 suppression of `edns-tcp-keepalive`, shared connection/stream caps, rate limiting, recursion ACL, lock-free `SIGHUP` hot certificate reload (`quinn::Endpoint::set_server_config`), `Transport::Doq` telemetry, and `GET /api/v1/capabilities` reporting.
  - Added offline CZ.NIC Knot DNS 3.6.3 (`kdig +quic`) + Unbound 1.26.2 interoperability CI gate (`tests/conformance/doq-knot-interop.sh`) covering authoritative `A`/`TXT`/`NXDOMAIN`, end-to-end DoQ -> DoT -> Unbound, wrong-hostname PKIX rejection, and live `SIGHUP` certificate rotation.
- **RFC 7871 EDNS Client Subnet (ECS) Policy (`#73`)**:
  - Added opt-in `[edns].ecs_enabled` (disabled by default for client privacy), `ecs_ipv4_prefix_len` (default `24`), and `ecs_ipv6_prefix_len` (default `56`) with strict RFC 7871 section 6 wire validation (`FORMERR` on unknown family, non-zero query scope, length mismatch, or section 7.2.2 duplicate ECS), trailing host-bit zeroing, privacy prefix clamping preserving `0/0` opt-out, global-scope (`SCOPE = 0`) replies per section 7.3.1 across UDP/TCP/DoT/DoH/DoQ, and `features.edns_client_subnet` in `GET /api/v1/capabilities`.
  - Extended `tests/conformance/edns-wave1-bind-interop.sh` with pinned BIND 9.20.30 `dig +subnet` checks (IPv4 `/24`, IPv6 `/56`, `0.0.0.0/0`, disabled omission, and non-zero query scope `FORMERR` break-test).

## [2.3.0] - 2026-12-18

### Added
- **Secondary / Slave Authoritative Zones (`#68`)**:
  - Added `src/auth/secondary.rs` and `[[authoritative.secondary_zones]]` configuration for pulling zones from configured primaries via RFC 5936 AXFR (cold start) and RFC 1995 IXFR (with automatic AXFR fallback), enforcing RFC 8945 TSIG (including section 5.3.1 chained multi-message verification), tracking RFC 1035 SOA `refresh`/`retry`/`expire` eviction, and waking immediately on authenticated RFC 1996 inbound `NOTIFY`.
  - Added offline BIND 9.20.30 primary interoperability CI gate (`tests/conformance/secondary-zone-bind-interop.sh`) covering cold-start AXFR, `rndc reload` -> TSIG `NOTIFY` -> live sync, record add/delete, and wrong-TSIG fail-closed rejection.
- **RFC 2136 Dynamic DNS Updates (DDNS) (`#69`)**:
  - Added `src/auth/ddns.rs` and opt-in per-zone `allow_update` CIDR ACL with mandatory RFC 8945 TSIG authentication (fail-closed `NOTIMP` by default). Evaluates prerequisites (`YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`), enforces `NOTZONE`, applies add / delete-RR / delete-RRset / delete-all atomically while preserving apex `SOA`/`NS`, auto-increments SOA serial, and republishes through `ZoneCatalog` (triggering online DNSSEC re-signing, IXFR journaling, and outbound `NOTIFY`).
  - Added offline BIND 9.20.30 `nsupdate` interoperability CI gate (`tests/conformance/rfc2136-nsupdate-bind-interop.sh`) covering UDP and TCP (`-v`) TSIG updates, prerequisites, serial increment, and fail-closed rejection of unsigned and wrong-TSIG updates.
- **RFC 8484 DoH HTTP/2 (`h2`) & RFC 7344 / RFC 8078 `CDS`/`CDNSKEY` Online Publication (`#70`)**:
  - Enabled HTTP/2 (`h2`, bounded to 64 concurrent streams per connection) and HTTP/1.1 auto-negotiation on `[listeners.doh]` with TLS ALPN `["h2", "http/1.1"]`, verified against pinned BIND 9.20.30 `dig +https=/dns-query` and `dig +https-get=/dns-query` in `tests/conformance/doh-and-dot-upstream-interop.sh`.
  - Extended `OnlineDnssecSigner` (`[authoritative.dnssec].publish_cds`, default `true`) to synthesize apex `CDNSKEY` (TYPE 60) and SHA-256/SHA-384 `CDS` (TYPE 59) records for active KSKs, include them in NSEC/NSEC3 bitmaps, and sign both RRsets with the active KSK(s), validated by pinned BIND 9.20.30 `delv` and Unbound 1.26.2 (`AD=1`) across all three signing profiles in `tests/conformance/online-dnssec-signing-interop.sh`.

## [2.2.0] - 2026-12-18

### Added
- **Four-Surface Operational Parity for Online DNSSEC Signing and Zone Transfers (`#66`)**:
  - Added authenticated zone-scoped REST endpoints and OpenAPI 3.1 contracts (`spec/openapi/api-v1.openapi.json`, `32` operations): `GET /api/v1/zones/{zone}/dnssec`, `POST /api/v1/zones/{zone}/dnssec/actions` (`resign`, `prepublish_zsk`, `activate_zsk`, `start_ksk_rollover`, `finish_ksk_rollover`, `purge_retired`), `GET /api/v1/zones/{zone}/transfers`, and `POST /api/v1/zones/{zone}/transfers/notify` (measured per-target delivery outcomes).
  - Enforced `admin` RBAC on mutations, atomic PostgreSQL audit logging before state mutations or outbound NOTIFY, and strict `SEC-011` secret redaction (private PKCS#8 keys and TSIG secrets are never returned).
  - Exposed matching operational controls across `rdns-admin` CLI (`zones dnssec|dnssec-action|transfers|notify`), MCP (`dns_get_zone_dnssec`, `dns_run_zone_dnssec_action`, `dns_get_zone_transfers`, `dns_trigger_zone_notify`, `31` tools), and Web UI (`ZoneDnssecTransfersPanel`, IT/EN i18n, WCAG 2.2 AA).
- **Independent BIND 9.20.30 and Unbound 1.26.2 Interoperability CI Gates for Waves 1-4B (`#65`)**:
  - Added and promoted four offline CI conformance suites: `tests/conformance/online-dnssec-signing-interop.sh` (Ed25519+NSEC, ECDSA P-256+NSEC3, Ed25519+NSEC3 Opt-Out validated by BIND `delv` + Unbound `AD=1` with tampered-anchor break-tests), `tests/conformance/zone-transfer-tsig-bind-interop.sh` (BIND 9 secondary AXFR/IXFR + `SIGHUP` outbound TSIG `NOTIFY` + `HMAC-SHA256`/`384`/`512`), `tests/conformance/doh-and-dot-upstream-interop.sh` (RFC 8484 DoH HTTP/1.1 -> RFC 7858 DoT -> Unbound 1.26.2 + wrong-SNI `SERVFAIL` break-test), and `tests/conformance/edns-wave1-bind-interop.sh` (RFC 7873/9018 Cookies, RFC 5001 NSID, RFC 7828 TCP-keepalive, RFC 8914 EDE `15`/`18`/`20`/`21`).

### Fixed
- **RFC 8945 Section 5.2 TSIG Verification and Response Signing on Ordinary Queries (`#65`)**: verified and TSIG-signed ordinary DNS queries carrying a TSIG RR (such as a BIND 9 secondary's TSIG-authenticated `SOA` refresh) across UDP, TCP, DoT, and DoH when `[authoritative.transfer]` has an active keyring, returning `NOTAUTH`/`BADSIG` on authentication failure.

## [2.1.1] - 2026-12-16

### Security
- **TSIG and Zone Transfer ACL Hardening (`#63`)**: validated every `allow_transfer` and `allow_notify` CIDR in `TransferConfig::validate`, introduced explicit global `allowed_tsig_keys` instead of leaking zone-scoped or outbound `notify_tsig_key` entries into global fallback, enforced per-capability IP ACLs independently for AXFR/IXFR and NOTIFY, and capped server-side TSIG fudge acceptance to 300 seconds.
- **Online DNSSEC Signer Key Storage and NSEC Delegation Proofs (`#63`)**: enforced effective-UID ownership and `0700` permission checks on key directories, replaced read TOCTOU with `O_NOFOLLOW | O_CLOEXEC` plus `fstat` (`0600`, UID, 1 MiB cap, zone match), wrote temp key bundles with CSPRNG nonce + `O_EXCL | O_NOFOLLOW | O_CLOEXEC`, held the bundles mutex across rollovers, and signed parent-authoritative delegation-point `NSEC` records per RFC 4035.
- **DoH and Management API Write Timeouts and Rate Limiting (`#63`)**: added reusable `WriteTimeoutIo` adapter (5 s on DoH, 10 s on Management API) with bounded shutdown drain; enforced pre-handshake and early per-request rate limiting with `Connection: close` on HTTP 429 and RFC 8484 65,535-byte response capping on DoH; guarded X.509 ASN.1 time slicing with `bytes.is_ascii()`.
- **EDNS OPT Bounds and UDP NOTIFY Coalescing (`#63`)**: bounded forwarded upstream RFC 8914 EDE options and added fallible `encode_response_safe` so OPT `RDLENGTH` cannot overflow or panic; enforced EDNS/BADCOOKIE evaluation prior to UDP NOTIFY dispatch; coalesced inbound NOTIFY zone-file directory reloads through a debounced singleflight worker; rejected contradictory `cookies_enabled = false` + `cookies_require_valid = true`.
- **UI Dependency Security (`#63`)**: upgraded `vite` to `^8.3.7` and resolved all npm audit / Dependabot advisories (`0` open alerts).

### Performance
- **Bulk Import Database Indexing and Allocation (`#63`)**: added composite Postgres index `import_previews (consumed_at, expires_at)` (`20261216000400_import_previews_consumed_expires_idx.sql`) and pre-allocated validated import record vectors using bounded `record_count`.

## [2.1.0] - 2026-12-16

### Added
- **EDNS & Security Conformance Pack (Wave 1, `#57`)**:
  - **RFC 7873 / RFC 9018 Interoperable DNS Cookies**: zero-dependency SipHash-2-4 server cookies verified byte-for-byte against RFC 9018 Appendix A.1, constant-time validation, IPv4/IPv6 binding, RFC 1982 timestamp window, `cookie_previous_secret` rollover, optional UDP `BADCOOKIE (23)` enforcement (`[edns].cookies_require_valid`), and TCP/DoT/DoH exemption.
  - **RFC 8914 Extended DNS Errors (EDE)**: emits structured EDE info-codes (`3`, `4`, `5`, `6`, `13`, `15`, `18`, `19`, `20`, `21`, `22`, `23`, `27`) across RPZ, ACL, authoritative refusal, serve-stale, failure cache, upstream errors, and DNSSEC rejections.
  - **RFC 7828 `edns-tcp-keepalive`** (emitted on TCP and DoT only, `FORMERR` on non-empty query payloads) and opt-in **RFC 5001 NSID** (`[edns].nsid`).
- **Protocol Edge Cases, CI Interop Promotion & Fuzz Gate (Wave 2, `#58`)**:
  - Enforced **RFC 6672 DNAME §2.3 and §3.3** (forbidding non-apex NS coexistence and wildcard DNAME owners) and **RFC 8659 CAA §4.2 and §4.3** (`issue`/`issuewild` and `iodef` property-value validation) across zone files, API CRUD, and imports.
  - Promoted five pinned offline BIND 9.20.30 / Unbound 1.26.2 conformance suites (`dot-interop`, `dns64`, `rfc9460`, `rfc2782`, `rfc1035-wks`) and all three `fuzz/` targets into continuous CI.
- **Encrypted Transports Completeness (Wave 3, `#59`)**:
  - **RFC 7858 DNS-over-TLS (DoT) Upstream Forwarding (`[[resolver.dot_forwarders]]`)**: strict PKIX CA + SNI/SAN hostname verification (`rustls`), ALPN `"dot"`, optional `ca_file`, coalesced RFC 7766 framing, hedged failover, and RFC 5452 response validation with no silent plaintext fallback.
  - **RFC 8484 DNS-over-HTTPS (DoH) Listener (`[listeners.doh]`)**: `POST` (`application/dns-message`, 65,535-byte streaming cap) and `GET` (`?dns=<base64url-no-pad>`) on configurable `/dns-query`, TLS 1.2/1.3 (HTTP/1.1) with header/idle and body timeouts, RFC 8484 §5.1 `Cache-Control: max-age=<min_ttl>`, hot certificate reload, shared stream/per-source caps, rate limiting, recursion ACL, and `Transport::Doh` telemetry.
- **Authoritative Zone Transfers, NOTIFY, and TSIG (Wave 4A, `#60`, `AUTH-006`)**:
  - Opt-in `[authoritative.transfer]` (disabled fail-closed by default with `NOTIMP`), supporting **RFC 5936** multi-message TCP/DoT AXFR, **RFC 1995** incremental IXFR via bounded per-zone `ZoneJournal` with RFC 1982 serial arithmetic, automatic full-AXFR fallback, and UDP single-SOA hint, **RFC 1996** inbound/outbound NOTIFY, and **RFC 8945** TSIG (`HMAC-SHA256`, `HMAC-SHA384`, `HMAC-SHA512`) with constant-time validation, `BADKEY`/`BADSIG`/`BADTIME` (48-bit server time) responses, and §5.3.1 chained multi-message signing.
- **Online Authoritative DNSSEC Signing & Key Rollover (Wave 4B, `#61`, `AUTH-008`)**:
  - Opt-in `[authoritative.dnssec]` supporting **Ed25519 (Algorithm 15)** and **ECDSA P-256/SHA-256 (Algorithm 13)**, persistent owner-only (`0600`) KSK/ZSK key bundles, automatic **NSEC** and **NSEC3 / NSEC3 Opt-Out** chain synthesis with delegation-cut awareness and RFC 9077 TTLs, **DS export** (SHA-256 / SHA-384), **RFC 6781** pre-publish ZSK rollover and double-signature KSK rollover, transparent signing on catalog load/reload/PostgreSQL updates, and scheduled periodic re-signing.

## [2.0.0] - 2026-12-16

### Added
- **Persistent Asynchronous Jobs & Commit-Boundary Cancellation (`MGMT-015`, `MGMT-027`, `#54`)**:
  - Added PostgreSQL `jobs` table (`migrations/20261216000200_async_jobs.sql`) tracking all six explicit states (`queued`, `running`, `succeeded`, `failed`, `cancellation_requested`, `cancelled`), RFC 3339 UTC timestamps, bounded `0..=100` progress, sanitized terminal errors, and explicit terminal-only retention that never prunes active jobs.
  - Added `GET /api/v1/jobs`, `GET /api/v1/jobs/{job_id}`, `DELETE /api/v1/jobs/{job_id}` (admin-only, hash-chain audited), and opt-in `POST /api/v1/imports?mode=create|replace&async=true` (`202 Accepted`) with `FOR UPDATE` commit-boundary atomicity so already committed mutations stay `succeeded` and pre-commit cancellations roll back completely.
  - Exposed full four-surface parity across OpenAPI 3.1, CLI (`rdns-admin jobs list/get/cancel`, `zones import apply --async`), MCP (`dns_list_jobs`, `dns_get_job`, `dns_cancel_job`), and Web UI (`Import` jobs panel, WCAG 2.2 AA), and promoted `capabilities.features.async_jobs = "enabled"`.
- **Schema-Driven Runtime Settings API & Configuration Secret Redaction (`MGMT-018`, `MGMT-028`, `SEC-011`, `#55`)**:
  - Added PostgreSQL `runtime_settings` and monotonic `settings_meta` (`revision`) tables (`migrations/20261216000300_runtime_settings.sql`).
  - Added `GET /api/v1/settings` and `PATCH /api/v1/settings` (admin-only, hash-chain audited, optional `If-Match` concurrency, no-op revision preservation) with shared schema metadata (`value_type`, `units`, `min`/`max`, `default_value`, `effective_value`, `effective_source`, `mutability`, `reload_behavior`, `is_secret`, `configured`) and deterministic precedence `env > database > config_file > default`.
  - Wired immediate live runtime mutation of `cache.max_ttl`, `cache.negative_ttl`, `cache.stale_max_ttl`, `security.rate_limit` (verified live on UDP DNS wire), and `jobs.retention_days`, and promoted `capabilities.features.runtime_settings_api = "enabled"`.
  - Enforced `SEC-011` secret management: raw configuration secrets are never returned after submission, omitted secrets preserve stored values, rotation and clearing require explicit audited actions without logging secret values, job results redact secret keys, and zone export DNS RDATA remains unaltered.
  - Exposed full four-surface parity across OpenAPI 3.1 (`28` operations, `29` DTOs), CLI (`rdns-admin settings get/set`, `--rotate-env`, `--clear`), MCP (`dns_get_settings`, `dns_update_settings`), and Web UI (`Settings` runtime configuration panel, WCAG 2.2 AA).
- **Product Owner Live Acceptance Walkthrough (`VAL-001`)**:
  - Completed and recorded the B0/B1 live acceptance walkthrough in `docs/val-001-walkthrough.md` against candidate build `9b00758f56b58fb534424cc3ebae32e759ecbc57` (live PostgreSQL 17, `rdns` UDP/TCP DNS + REST API, Web UI) with zero blocking usability defects and automated verification in `scripts/check_change_governance.py`.
- **100% Specification Verification Milestone**: ledger reached **`141 / 141 verified` (`100.0%`)**, **all 9 layers at 100%** (Architecture `8/8`, L1 Wire & Records `18/18`, L2 Authoritative `11/11`, L3 Resolver & Policy `13/13`, L4 Management Surfaces `54/54`, Security `14/14`, Operations `6/6`, Performance `6/6`, Release & Process `11/11`), with `0` `implemented-unverified`, `0` `planned`, and `0` waivers.

## [1.22.0] - 2026-12-16

### Added
- **Full Wire, Authoritative, and Resolver Interoperability Gates (`AUTH-001`, `AUTH-002`, `WIRE-001`, `REC-005`, `REC-006`, `#51`)**:
  - Added continuous CI `interop-conformance` and extended `dnssec-conformance` running pinned BIND 9, Unbound 1.26.2, and Knot Resolver suites across RFC 9471 oversized referral glue, RFC 2308 negative-cache and CNAME scope, RFC 7766 TCP pooling/pipelining and 65532-byte authoritative max-frame + 752-case `WIRE-A-9` (`QR=1` silent drop) corpus, RFC 5011 mixed-algorithm and staged add/promote/revoke/remove trust-anchor rollover, and RFC 9156/8020 QNAME minimization + DNSSEC intermediate caching.
  - Added explicit 3-mode (`authoritative`, `resolver`, `both`) x 2-transport (UDP/TCP) negative-input, truncation, pipelining, and partial-frame timeout matrix (`WIRE-001`), complete RFC 2308/9077 negative SOA & NSEC/NSEC3 TTL matrix (`AUTH-002`), adversarial Bogus/Indeterminate DNSSEC fail-closed fixture suite (`REC-005`), and RFC 9156 fallback/parent-QTYPE/forwarding tests (`REC-006`).
  - Exposed structured `qname_minimization` (`configured`, `effective`, `reason`) and `features.qname_minimization` in `GET /api/v1/capabilities` with startup warning in forwarding mode (never claiming minimization when forwarding) and promoted `features.dnssec` to `"enabled"`.
- **Authoritative Scope Discipline, UI Recovery/WCAG 2.2 AA, and Release Evidence Packaging (`AUTH-006`, `AUTH-008`, `UI-003`, `UI-006`, `SYS-001`, `SYS-002`, `#52`)**:
  - Exposed `features.zone_transfers = "unsupported"` and structured `authoritative_dnssec` (`record_storage_and_serving`, `online_zone_signing`, `key_rollover`, `authenticated_responses_require_pre_signed_records`) in `GET /api/v1/capabilities` and OpenAPI 3.1, backed by live UDP/TCP `NOTIMP` fail-closed tests for `AXFR`, `IXFR`, and `NOTIFY`.
  - Added `scripts/build_release_manifest.py` and wired fail-closed `scripts/check_release_evidence.py` verification into `.github/workflows/release.yml` so every Linux release archive bundles candidate-scoped `evidence/release-evidence.json` and `evidence/evidence-index.json` with SHA-256 bindings and explicit dispositions for all incomplete requirements, backed by 5 break-tests.
  - Completed `UI-003` Vitest coverage for `428`/`409` confirmation dialogs, activation retries, and deleted-record recreate recovery (`359/359` UI tests), and extended `ui/tests/a11y-audit.mjs` (`CI/ux`, 48 WCAG 2.2 AA checks) with automated 1.4.4 resize text (200%), 1.4.11 non-text focus contrast (>= 3:1), 1.4.12 text spacing, and 3.3.2/3.3.3 label and `aria-describedby` error guidance checks.
- **Requirement verification milestone**: ledger advanced from `124/141` (`v1.21.0`) to **`135/141 verified` (`95.7%`)**, with **0 `implemented-unverified`** and **6 of 9 layers at 100%** (Architecture `8/8`, L1 Wire & Records `18/18`, L2 Authoritative `11/11`, L3 Resolver & Policy `13/13`, Operations `6/6`, Performance `6/6`; Release & Process `10/11`, Security `13/14`, L4 Management `50/54`).

## [1.21.0] - 2026-12-16

### Added
- **Single-use import preview lifecycle, canonicalization notices, and RFC 3597 numeric round-trip (`API-003`, `IO-004`, `IO-006`, `#46`)**: persisted single-use, TTL-bounded (`15 min`) `preview_id` tokens in PostgreSQL (`import_previews`), emitted structured `canonicalization_notices` during import validation, exposed numeric `rtype_code` on exports, and verified RFC 9460 Appendix D `SVCB`/`HTTPS` and CAA tag-case preservation (`RR-002`, `RR-012`).
- **CLI semantic exit codes, human table formatter, and safe read retries (`CLI-001`, `#46`)**: added `--format json|human`, `--retries 0..=5` (strictly for `GET`/`HEAD` on transient `503`/`502`/`504`, never mutating writes), and stable semantic exit codes (`2` usage, `3` auth, `4` conflict/precondition, `5` not found, `6` network/503).
- **DoT RFC 7858 trust lifecycle, ALPN `"dot"`, expiry validation, and telemetry (`WIRE-003`, `WIRE-004`, `#48`)**: advertised ALPN `"dot"`, validated leaf X.509 `notBefore`/`notAfter` on startup and hot-reload (rejecting expired certificates while preserving the last-known-good acceptor), exported `rdns_dot_tls_handshakes_total{result}` and `rdns_dot_cert_not_after_timestamp_seconds`, exposed `trust_profile` and `limitations` per transport in `GET /api/v1/capabilities`, and verified end-to-end strict PKIX CA->Leaf interop.
- **Documented IDNA RFC 5890 / RFC 5891 profile (`RR-010`, `#48`)**: added UTS #46 NonTransitional normalization (`src/protocol/idna_profile.rs`) storing canonical lowercase A-labels for DB/wire while preserving raw non-IDNA DNS labels (`_dmarc`, `_443._tcp`, `*`) and rejecting malformed A-labels, BiDi violations, non-ASCII dot separators, and >63-octet Punycode labels.
- **Global and per-zone statistics across all 4 surfaces (`MGMT-017`, `#48`)**: added authenticated `GET /api/v1/stats` and `GET /api/v1/zones/{zone}/stats` with bounded authoritative runtime counters (capped at 4,096 served zone origins across both UDP fast path and general query path), OpenAPI 3.1 DTOs (`23` operations, `24` DTOs), CLI (`rdns-admin stats [--zone <zone>] [--runtime]`), MCP (`dns_get_stats`, `dns_get_zone_stats`, `22` tools), and Web UI Analytics.
- **Core Architecture 100% and Protocol Verification (`ARCH-001..004`, `AUTH-007`, `WIRE-002`, `RR-005`, `#49`)**: verified bounded in-memory query serving under live PostgreSQL `ACCESS EXCLUSIVE LOCK`, documented and measured catalog propagation bound (`max <= 2,000 ms`, `p95 <= 1,000 ms`), verified concurrent ETag writer serialization and failed zone-file reload recovery, proved RFC 2136 Dynamic Update disabled fail-closed across UDP/TCP/config, verified complete EDNS(0) + EDE 27 + 192-case malformed-OPT corpus, and verified all 31 mandated `RR-005` structured RR codecs.
- **Documentation & GitHub Pages redesign (`#45`)**: redesigned the VitePress documentation site with self-hosted Inter & JetBrains Mono fonts, custom SVG branding/OG card, per-page structured metadata, and a reorganized `README.md` with Mermaid diagrams and verified benchmark tables.
- **Requirement verification milestone**: ledger advanced from `106/141` (`v1.20.0`) to **`124/141 verified` (`87.9%`)**, `129/141` with evidence (**Architecture `8/8` = 100%**, **Operations `6/6` = 100%**, **Performance `6/6` = 100%**, L1 Wire & Records `17/18`, Security `13/14`, L4 Management `48/54`, L3 Resolver `11/13`, L2 Authoritative `7/11`, Release `8/11`).

### Security
- **Pre-release security hardening (`#47`)**:
  - Kept `POST /api/v1/imports/validate` strictly side-effect free for `readonly` principals (zero DB writes, `preview_id: null`), checked plan size before token issuance, and bounded `import_previews` growth (64 per actor, fail-closed `503 overloaded` at 4,096 active rows).
  - Bound `import_previews` tokens to the issuing principal (`actor` column + index) and recorded `preview_id` in `audit_events.detail`.
  - Extended `Idempotency-Key` request fingerprinting to hash `If-Match`, `If-None-Match`, `X-Import-Plan`, and `X-Import-Preview-Id`.
  - Escaped C0/DEL/C1 control sequences and Unicode bidi overrides in `rdns-admin --format human` output and API error diagnostics.
  - Added strict client-side regex guards on `preview_id`, `plan_hash`, and `if_match` in `mcp/rdns_mcp.py`.
  - Mapped stored DB `rtype` parse errors during zone export to `500 internal` instead of `400` with raw DB value reflection, and eliminated CodeQL alert `#1` in `src/api/imports.rs`.

## [1.20.0] - 2026-12-15

### Added
- **Live OpenAPI 3.1 contract endpoint (`API-001`, `MGMT-021`, `#42`)**: embedded `spec/openapi/api-v1.openapi.json` verbatim in `src/api/capabilities.rs` and served it behind Bearer authentication at `GET /api/v1/openapi.json`, verified by unit and live PostgreSQL HTTP tests.
- **Explicit feature-level capability states (`MGMT-026`, `#42`)**: extended `GET /api/v1/capabilities` and its OpenAPI schema with `features` reporting `enabled | disabled | partial | unsupported` for `dnssec`, `rpz`, `dns64`, `import_export`, `cache_flush`, `diagnostics`, `audit_hash_chain`, `async_jobs`, and `runtime_settings_api`.
- **MCP tool annotations and structured results (`MCP-001`, `MCP-002`, `#42`)**: added standard MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) across all 20 tools in `mcp/rdns_mcp.py` and emitted `structuredContent` alongside `content` in `tools/call` responses.
- **Cross-surface contract anti-drift gate (`ARCH-006`, `#42`)**: added `tests/openapi/check_surface_parity.py` enforcing 1:1 parity across OpenAPI 3.1 (21 operations), REST, `rdns-admin` CLI, MCP (20 tools, strict `additionalProperties=false`, stdlib-only AST check, zero DB credentials), and React UI endpoints.
- **Explicit RPZ precedence and per-zone action overrides (`POL-002`, `#41`)**: added `[rpz].precedence` (`exact_first` default | `first_zone`) and per-zone `action_override` (`nxdomain` | `nodata` | `passthru` | `drop`), persisted across `reload_all`.
- **10-domain architecture boundary gate & release evidence index (`ARCH-005`, `ARCH-007`, `ARCH-008`, `VER-005`, `#41`)**: expanded `scripts/check_architecture_boundaries.py` across `protocol`, `dnssec`, `cache`, `rpz`, `resolver`, `listener`, `auth_core`, `cli`, `mcp`, and `ui` with break-tests in CI, added burst/reordered catalog revision and `O(N log N)` / 1,000-RRset-cap tests, and added `scripts/requirements_gate.py evidence-index`.
- **Shipped PostgreSQL backup & restore scripts (`IO-005`, `#43`)**: added hardened `deploy/scripts/backup-postgres.sh` and `deploy/scripts/restore-postgres.sh` (MVCC snapshot boundary, `umask 077`, CLI URL credential refusal, fail-closed SHA-256 verification before `pg_restore`), documented in `docs/backup-restore.md` and tested in `tests/deploy/test_wave2_distribution.py`.
- **UI/IO verification completeness (`UI-001/002/005/009/010`, `IO-001/002`, `#43`)**: added live post-logout HTTP `401` check in `ui/tests/management-parity.mjs`, localized read-only/restart/no-secrets server capabilities boundary note on `Settings` with zero-HTTP-write `localStorage` test, and `IO-001`/`IO-002` negative and byte-identical preview determinism tests.
- **Requirement verification milestone**: ledger advanced from `72/141` (`v1.19.0`) to **`106/141 verified` (`75.2%`)**, `118/141` with evidence (L4 Management `42/54`, Architecture `4/8`, L1 `10/18`, L2 `6/11`, L3 `11/13`, Security `13/14`, Operations `6/6`, Performance `6/6`, Release `8/11`).

### Fixed
- **Strict typed RDATA parsing (`RR-013`, `#41`)**: rejected trailing tokens on `MX`, `NS`, `CNAME`, and `PTR` in `src/auth/database.rs` and rejected RFC 9460 section 2.4.2 `SvcParams` in `SVCB`/`HTTPS` AliasMode (`priority == 0`) in `src/auth/zone_parser.rs`.
- **Cross-cloud benchmark normalization (`PERF-005`, `#41`)**: normalized `--compare-manifests` p99 latency checks in `bench/reproducible/run.py` against the interleaved immutable Unbound control when runner cloud/kernel flavors shift (e.g. AWS to Azure), while failing closed on any relative rDNS regression.
- **Playwright parity cleanup (`#43`)**: handled `response.text()` rejection on browser teardown in `ui/tests/management-parity.mjs`.

## [1.19.0] - 2026-12-15

### Added
- **Hardened `public_resolver` security profile (`SEC-004`, `#34`)**: added `SecurityProfile::PublicResolver` (`[security].profile = "public_resolver"`) and bundled preset `deploy/rdns-public-resolver.toml`, enforcing fail-closed ceilings on OS sandboxing, `rate_limit <= 200`, mandatory UDP RRL (`1..=25`), `tcp_max_connections_per_ip <= 32`, `udp_max_inflight <= 2048`, and `max_recursion_depth <= 20`.
- **CI-enforced security break-test gate (`SEC-009`, `VER-004`, `#34`)**: extended `scripts/requirements_gate.py` and `scripts/check_change_governance.py` with first-class `break_tests` validation failing closed whenever any verified `SEC-*` requirement lacks a mapped existing negative test (Security layer 13/14 `verified`, 100% of in-scope v1.x requirements).
- **Import/Export exact-cap boundary tests (`SEC-005`, `#34`)** and **live `SIGTERM` mid-write & mid-reload consistency tests (`SEC-008`, `#34`)**: verified atomic commit-or-rollback across `records`, `zones.revision`, `audit_events`, and `ZoneCatalog` preservation on shutdown.
- **GitHub Code Scanning (`CodeQL`, `#35`)**: added 100% SHA-pinned `.github/workflows/codeql.yml` analyzing Rust, TypeScript/JavaScript, and Python on push, PR, and weekly schedule.
- **Automated benchmark regression guard (`PERF-005`, `#35`)**: committed the verified Ubuntu 24.04 dedicated Linux baseline (`bench/reproducible/baselines/ubuntu-24.04-v1.18.0.json`) and wired `--compare-manifests` variance-aware regression checks into `.github/workflows/benchmark.yml`.
- **RPZ per-action telemetry & `top-blocked` QNAME redaction (`POL-003`, `#35`)**: exposed lock-free per-action RPZ counters (`nxdomain`, `nodata`, `passthru`, `drop`, `redirect`) via Prometheus `rdns_rpz_action_hits_total{action="..."}` (zero QNAME labels) and control-socket `stats-json` (`rpz.per_action`), and redacted 3+ label QNAMEs on `top-blocked` to `*.example.com.` with hit aggregation.
- **L1 Wire & Records verification and IANA CI gate (`WIRE-A-8`, `WIRE-A-13..17`, `RR-001`, `RR-002`, `#37`)**: enforced RFC 6891 OPT root-owner and Additional-section placement, added Raw RData fallback decoding, wired a fuzz round-trip oracle and automated IANA DNS RRTYPE parity check (`scripts/check_iana_dns_types.py`), and enforced CAA tag case canonicalization.
- **L2 Authoritative serial header and multi-validator DNSSEC conformance CI (`AUTH-004`, `RR-008`, `#38`)**: exposed `X-Zone-Serial` on zone and record HTTP responses, enforced apex CNAME exclusivity with live PostgreSQL tests in `tests/api_http.rs`, and added the `CI/dnssec-conformance` job verifying authoritative NSEC, NSEC3, NSEC3 Opt-Out, wildcard, ENT, and RFC 4592 §4.9 ENT wildcard proofs against BIND 9 `delv`, Unbound, and Knot Resolver.
- **L3 Resolver, caching, DNSSEC validation, and DNS64 capabilities (`REC-002`, `REC-003`, `REC-004`, `REC-007`, `REC-008`, `#39`)**: added RFC 6891 EDNS fallback on authoritative `FORMERR`/`NOTIMP`/`BADVERS`, non-IN QCLASS handling (refusal in iterative mode, wire QCLASS preservation in forwarder mode), glueless `AAAA` fallback on `NOERROR`/NODATA, `DelegationCache` `max_ttl` clamping and flush clearing, RFC 2308 §7 bounded `SERVFAIL` failure caching, `CacheStats.flushes` (with OpenAPI parity), RRSIG signer zone-binding against known cuts, `trust_anchor_fingerprint` cache invalidation, RFC 8767 outage-to-recovery tests, and `dns64.supported_prefix_lengths` in `GET /api/v1/capabilities`.
- **Requirement verification progress**: ledger advanced from `48/141` (`v1.18.0`) to `72/141 verified` (`92/141` with evidence) across L1 (`9/18`), L2 (`6/11`), L3 (`10/13`), L4 (`15/54`), Security (`13/14`), Operations (`6/6`), Performance (`6/6`), and Release (`7/11`).

### Fixed & Security
- **Pre-release adversarial audit remediation (`#40`)**:
  - Canonicalized RFC 3597 numeric aliases (`TYPE5`, `TYPE39`, `TYPE33`, `TYPE46`, `TYPE1`, etc.) before API/DB invariant checks and storage so numeric aliases cannot bypass apex CNAME, DNAME, SRV, or DNSSEC exclusivity rules.
  - Isolated the RFC 2308 §7 `failure_cache` from best-effort SVCB address lookups and local outbound budget/deadline exhaustion, and gated it on `cache.is_enabled()`.
  - Bound `trust_anchor_fingerprint` across cached DNSKEY sets, QNAME-minimization intermediate cache entries, and serve-stale eligibility, removing the `fingerprint == 0` cache-hit wildcard.
  - Permitted RFC 4035 §2.3 parent-signed delegation `NSEC` (`NS` present, `SOA` absent) in `signer_contains_owner` while preserving cross-cut ancestor forgery rejection.
  - Prevented non-IN `QCLASS` queries with `CD=0` from forwarding `CD=1` upstream and scoped negative cache invalidation with `flush_name_class` so non-IN `NXDOMAIN` does not evict cached `IN` records.
  - Rejected trailing unescaped backslashes in master-file zone names, charged EDNS fallback retries against the shared outbound query budget, bounded TCP retries to remaining attempt deadlines, serialized cache invalidation epochs across both `flush()` and `flush_name()`, replaced `transition: all` in `ui/src/index.css`, and allocated fresh dual-protocol TCP+UDP loopback ports at container start in `tests/parity/`.

## [1.18.1] - 2026-12-15

### Added
- Recorded the official dedicated Linux Ubuntu 24.04 reproducible benchmark baseline (`#49536193880`, commit `6cd9eb4`, 18/18 lossless across all 6 profiles, `authoritative-tcp` p50 `0.043 ms` / p99 `0.077 ms`, `VmHWM` peaks `15.8 MiB` authority / `142.4 MiB` resolver) in `BENCHMARKS.md` and `docs/benchmarks.md` (`#32`).
- Added contributor and issue templates: `CONTRIBUTING.md`, `.github/ISSUE_TEMPLATE/bug_report.md`, and `.github/ISSUE_TEMPLATE/feature_request.md` (`#32`).

### Changed
- Replaced QEMU-emulated ARM64 container builds in `.github/workflows/release.yml` with native per-architecture runners (`ubuntu-24.04` + `ubuntu-24.04-arm` + `oci-merge`), cutting full multi-arch OCI build time from ~40m to ~5m43s (7.1x faster) (`#31`).
- Grouped weekly Dependabot updates in `.github/dependabot.yml` and batched Cargo, Web UI npm, and GitHub Actions dependency updates (`#31`).
- Synchronized VitePress documentation branding and navigation links for Secure DNS Manager with upstream `rDNS` attribution (`#31`).
- Decomposed top cyclomatic complexity hotspots in `ui/src/lib/recordValidation.ts` (`validateRecordInput` CCN `160 -> <= 20`), `ui/src/lib/recordTypes.ts` (`decodeRecordFields` CCN `134 -> <= 20`, `encodeRecordFields` CCN `85 -> <= 20`), and `bench/reproducible/run.py` (`main` CCN `135 -> 25`, NLOC `591 -> 143`) with full test parity (`#32`).

## [1.18.0] - 2026-12-14

### Added
- **Four-surface enterprise management plane & OpenAPI 3.1 contract**:
  - Canonical OpenAPI 3.1 specification (`spec/openapi/api-v1.openapi.json`, 14 paths, 20 operations, 19 DTOs) verified against Rust routes and DTOs by CI anti-drift checks (`tests/openapi/check_*.py`).
  - Multi-token RBAC (`admin` and `readonly` roles) with zero-downtime overlapping token rotation (`[[api.tokens]]`) and fail-closed startup token validation (>= 32 bytes, `SEC-003`, `SEC-010`).
  - Append-only PostgreSQL audit trail (`audit_events` with `BEFORE UPDATE OR DELETE` protection) plus serialized SHA-256 cryptographic hash chaining (`prev_hash`, `event_hash`) and `GET /api/v1/audit/verify` across REST/CLI/MCP (`MGMT-019`, `OPS-005`, `SEC-007`).
  - Optional server-side `Idempotency-Key` support on mutating REST routes (`idempotency_keys` table, verbatim 2xx replay with `Idempotency-Replayed: true`, `409 idempotency_key_conflict` on payload mismatch, `MGMT-029`).
  - Authenticated admin-only `POST /api/v1/cache/flush` (`MGMT-020`) and bounded local-engine-only `POST /api/v1/diagnostics/query` (`DIAG-001`, `DIAG-002`) across REST, `rdns-admin`, MCP, and Analytics UI.
  - Live `GET /api/v1/runtime/stats` reconciled 1:1 with Prometheus `/metrics`, exposing `boot_id` and start timestamp with restart-reset semantics in the Analytics UI (`OPS-004`).
- **Resolver, transport & security hardening**:
  - Exposed effective `resolution_mode` (`iterative`, `forwarder`, or `none`) in `GET /api/v1/capabilities`, OpenAPI, and Status UI (`REC-001`), and added non-blocking RFC 8109 startup root priming (`. IN NS` with TCP fallback, `REC-010`).
  - Enforced configurable per-source TCP/DoT stream concurrency cap (`[limits].tcp_max_connections_per_ip`, default 64) alongside the shared process-wide 768 stream budget (`SEC-013`).
  - Sharded RRL with configurable slip ratio, IPv4 `/24` and IPv6 `/56` aggregation, and trusted-source exemptions (`SEC-005`).
  - `TCP_NODELAY` and single-write coalesced RFC 7766 framing on DNS/TCP and DoT listeners (`src/listener/{mod,tcp,tls}.rs`), reducing `authoritative-tcp` p50 latency from 10.751 ms to 0.211 ms median (51x faster) in reproducible Docker benchmarks.
- **Observability & query logging**:
  - Opt-in redacted query logging (`query_log = false` by default, IPv4 `/24` and IPv6 `/48` client redaction, owner-only `0600` optional file, bounded `query_log_retention_days`, `OPS-002`).
  - Live HTTP `/metrics` coverage across UDP, TCP, DoT, cache, DNSSEC, and upstream errors (`OPS-001`), fixing upstream `SERVFAIL` counter accounting.
- **Release pipeline, governance, CI & documentation**:
  - SHA-pinned `.github/workflows/release.yml` (Linux `x86_64`/`aarch64` binaries, multi-arch GHCR OCI images, `SHA256SUMS`, CycloneDX SBOM, SLSA provenance) and hardened Helm chart (`deploy/helm/rdns/`).
  - Dedicated Linux benchmark workflow (`.github/workflows/benchmark.yml`) with `--profile-set smoke`, `--reject-developer-host`, interleaved candidate/baseline scheduling, and variance-aware `--compare-manifests` regression gate (`PERF-001`..`PERF-006`).
  - Formal structured waiver gate (`VER-006`) in `scripts/check_release_evidence.py` and `scripts/requirements_gate.py`, plus `scripts/check_change_governance.py` (`CHG-001`, `CHG-002`), `SECURITY.md`, `.github/dependabot.yml`, and `.github/PULL_REQUEST_TEMPLATE.md`.
  - Full four-surface Docker/PostgreSQL/Playwright parity CI job (`parity` in `.github/workflows/ci.yml`), closing `VER-001`, `VER-002`, `VER-003`, and `OPS-006` (requirement ledger: 48/141 `verified`, 80/141 with evidence).
  - Migrated `docs/` to VitePress with automated SHA-pinned GitHub Pages deployment (`.github/workflows/pages.yml`).
- A startup DNSSEC probe: with validation enabled, each forwarder (or, in
  iterative mode, two root servers) is asked once for the signed root DNSKEY
  RRset. A forwarder that strips RRSIGs or refuses the query is logged as an
  error and reported as a persistent health warning, instead of surfacing only
  as SERVFAIL for every recursive query. The probe runs in the background and
  does not delay the listeners.
- Strong ETag and zone-revision preconditions for management writes, preventing
  stale zone and record edits from silently overwriting concurrent changes.
- A reproducible Compose parity runner for authenticated zone and record CRUD
  through REST, CLI, MCP, and UI against one disposable PostgreSQL fixture;
  selected authoritative UDP and catalog recovery checks share the same fixture.
- Periodic database catalog reconciliation as a recovery path for missed
  PostgreSQL notifications.
- RFC 3597 numeric record-type input in the management UI, with explicit
  rejection of DNS meta-types that cannot be stored as zone data.
- DNS64 now supports every RFC 6052 prefix length (`/32`, `/40`, `/48`,
  `/56`, `/64`, and `/96`) and rejects unsupported or non-canonical prefixes.
  DNS64 only processes IN queries, filters IPv4-mapped AAAA answers, and applies
  RFC 6147 synthetic-TTL bounds from SOA data (or the 600-second fallback).
  AAAA SERVFAIL and transport timeouts now trigger an A lookup, preserving
  stale-cache precedence and synthesizing AAAA when A data is available. A-query
  NXDOMAIN, NODATA, and SERVFAIL are propagated with their authority data.
  Operators can configure additional canonical IPv6 exclusion prefixes; the
  IPv4-mapped range remains excluded by default. PTR queries for matching
  synthesized IPv6 reverse addresses follow a CNAME to the IPv4 reverse tree
  when that target has PTR data. Synthesized AAAA replies retain the final A
  lookup Additional section unchanged. CD+DO clients bypass resolver caches,
  receive no DNS64 synthesis, and preserve both bits to configured forwarders;
  nested DNS64 A lookups retain DO. With resolver validation enabled, DNS64
  validates the AAAA proof and A/CNAME data before synthesis and fails closed
  on invalid or indeterminate validation results. DNS64 now follows a DNAME
  target even when the upstream response omits the synthesized CNAME, and
  returns the DNAME/CNAME chain with synthesized terminal AAAA data. A
  validating resolver refuses synthesis after any non-NXDOMAIN error RCODE
  or AAAA timeout because neither provides an authenticated denial.

### Changed
- **Operational change:** Configuring metrics on a non-loopback address now requires `metrics.allow_unauthenticated_network = true` in configuration, failing startup before listeners bind if absent (MGMT-A-20, #61, OPS-002, SEC-003). The `/metrics` HTTP endpoint answers `GET` and `HEAD` (with identical headers and empty body) and returns `405 Method Not Allowed` with `Allow: GET, HEAD` for all other methods. The sample Docker Compose stack and parity test stack are hardened across all services with `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `read_only: true` with tmpfs mounts, memory limits sized from configured cache bounds and active zone footprint (`${RDNS_MEM_LIMIT:-1g}` for rdns, `${POSTGRES_MEM_LIMIT:-512m}` for postgres), PID limits, and pinned image digests (MGMT-A-21, #61). The UI container runs nginx as an unprivileged non-root user (`nginx`) listening on port 8080 (mapped to host `127.0.0.1:8081:8080`).
- **Documentation and citation verification:** Documentation accurately reflects platform-specific sandboxing: FreeBSD applies Capsicum capability mode; Linux applies `PR_SET_NO_NEW_PRIVS` and non-dumpable (no seccomp or Landlock); macOS and others implement no sandboxing (MGMT-A-22, #61). `scripts/requirements_gate.py check` now validates all `file:line` and `file:start-end` citations in ledger `note` and `gaps` against real repository files and line counts (MGMT-A-23, #61, VER-005).
- **Targeted SRV target validation on record writes:** Record create, update, and delete in active zones no longer perform an $O(N)$ full zone scan and in-memory rebuild to validate RFC 2782 SRV target constraints. SRV target validation now uses targeted lookups backed by the `idx_records_zone_active_rtype` index, reading only affected SRV records and their target addresses/aliases, while zone activation and imports retain the complete zone check (MGMT-A-19, #62, SEC-005).
- **Breaking operational change:** When the API is enabled, the API token (configured via `api.token_env`) is validated before any DNS or API listener binds. A missing token or one shorter than 32 bytes now causes the process to exit immediately with a non-zero status and an error message naming the environment variable (without revealing its value), instead of running the DNS server without an API (MGMT-A-12, #60, SEC-003).
- **API limit and auth error semantics:**
  - Record limits are enforced on every write for active and inactive records alike: at most 1,000 records per RRset (`rrset_limit_exceeded`, HTTP 409 Conflict, naming field `name` and param `max`) and 1,000,000 records per zone (`zone_record_limit_exceeded`, HTTP 409 Conflict, param `max`). Activating a zone whose stored rows exceed either limit returns 409 rather than an internal server error (MGMT-A-10, #60, SEC-005).
  - API authorization matches the `Bearer` scheme case-insensitively with one or more spaces before the token (RFC 9110 §11.1). Unauthenticated responses (HTTP 401 Unauthorized) include `WWW-Authenticate: Bearer realm="rdns"`, and include `error="invalid_token"` when an invalid token was supplied (RFC 6750 §3, MGMT-A-11, #60, SEC-003).
  - Database pool exhaustion and timeout (`sqlx::Error::PoolTimedOut` and `PoolClosed`) return HTTP `503 Service Unavailable` with code `database_unavailable` and `Retry-After: 1`, logging the cause and request ID at error level without leaking database details (MGMT-A-13, #60, SEC-006).
  - Every API response includes `Cache-Control: no-store` to prevent caching of management responses (MGMT-A-15, #60).
- **Breaking API change:** `DELETE /api/v1/zones/{zone}` and `DELETE /api/v1/zones/{zone}/records/{id}`
  now require exact-target confirmation via the `confirm` query parameter. A delete request without
  `confirm` or with an empty parameter fails with HTTP `428 Precondition Required` and error code
  `confirmation_required`. A delete request where `confirm` does not match the canonical target
  (canonical zone name for zone delete, or string record ID for record delete) fails with HTTP
  `400 Bad Request` and error code `confirmation_mismatch`. Deletions still require `If-Match`.
  The `rdns-admin` CLI inspects the target and pins the ETag it showed before prompting the operator
  (or accepts `--yes` and an optional `--if-match`), the MCP server forwards `confirm_name` and
  `confirm_id` to the API for server-side verification, and the Web UI supplies the exact target
  parameter.
- **Behaviour change:** Positive authoritative answers no longer carry the apex
  NS RRset (or its covering RRSIGs) in the authority section (AUTH-A-9, #37),
  reducing response size and avoiding needless truncation. UDP truncation now
  sets the TC bit only when required data is cut (answer RRsets, DO=1 answer
  RRSIGs, negative SOA and proofs including alias chain negatives, wildcard
  closer-match proofs with DO=1, referral delegation NS and in-domain glue);
  dropping optional additional data or non-required authority records leaves
  TC=0 (RFC 2181 §9, WIRE-A-7, #100). Truncation operates at whole-RRset
  granularity (RFC 2181 §5), never emitting partial RRsets or fragmented bytes,
  and uses linear wire-sizing with bounded batch refinement.
- Every management API error now carries a stable machine-readable `code`
  (one documented table, 59 codes), server values in `params`, and the
  `request_id` that the `X-Request-Id` response header also returns; a safe
  client `X-Request-Id` is reused. `error` and `field` are unchanged, so the
  change is additive. Framework rejections (malformed JSON, bad path or
  query parameters, unknown routes, wrong methods, the body limit and the
  overload response) now use the same JSON body instead of plain text or an
  empty body, and unknown routes are answered only after authentication.
  rdns-admin, the MCP adapter and the UI show the code and the request ID;
  the UI translates errors by code.
- TXT records keep every character-string from the management API to the
  wire. The API accepts one or more quoted strings with RFC 1035 escapes (or a
  single unquoted word), stores them in one canonical quoted form, and rejects
  text it cannot store exactly. **Breaking:** unquoted text with several words,
  such as `v=spf1 mx -all`, now returns 400 with `field: "rdata"`; send it
  quoted (`"v=spf1 mx -all"`). Values longer than 255 octets, such as DKIM
  keys, are sent as several quoted strings. Rows stored before this change are
  served exactly as before.
- Authoritative answers follow CNAMEs inside the answering zone to the target
  RRset (RFC 1034 4.3.2), at most 8 restarts with loop detection; a chain that
  ends at a missing name returns NXDOMAIN (RFC 6604).
- The sample Compose configuration (`deploy/rdns.toml`) resolves iteratively
  from the root hints instead of forwarding to Docker's embedded DNS, which
  returned answers without RRSIG records under OrbStack and therefore made
  every validated recursive query fail with SERVFAIL.
- A server without a recursive resolver answers a query for a name outside
  every served zone, or for a class no zone serves, with REFUSED (AA=0, RA=0)
  instead of SERVFAIL (RFC 1035 §4.1.1): the server refuses by policy, it has
  not failed.
- Zone files and PostgreSQL zone snapshots are loaded only when the apex has
  an NS RRset, every CNAME owner holds one CNAME and no data other than RRSIG
  and NSEC (never at the apex), and no data sits below a DNAME. A zone that
  breaks a rule is refused with a diagnostic; from PostgreSQL, the last good
  version keeps serving. **Breaking:** zone files without an apex NS RRset,
  or with a CNAME beside other data, no longer load.
- New database-backed zones are created inactive and require an active apex NS
  record before activation.
- Managed zones and their management interfaces now consistently enforce the
  IN class.
- Record active state can be selected through the UI, CLI, and MCP create
  operations, with a consistent default of active.
- SOA edits in the UI omit an unchanged serial so the API can advance it
  automatically; explicitly edited serials remain subject to RFC 1982 checks.
- Documentation now distinguishes implemented behavior, historical benchmark
  data, and release gates that still require live integration evidence.

### Fixed
- Signed authoritative answers carry the DNSSEC proofs validators need. An
  answer expanded from a wildcard has the wildcard's RRSIG under the query
  name (labels field unchanged) and the NSEC or NSEC3 proving no closer match
  exists, also through a wildcard CNAME that is chased (RFC 4035 §3.1.3.3,
  RFC 5155 §7.2.6). NSEC3 name errors under Opt-Out, wildcard NODATA and DS
  absence below an Opt-Out span carry their closest encloser proof (RFC 5155
  §7.2). NSEC and NSEC3 records and their RRSIGs are returned with the TTL
  min(SOA TTL, SOA MINIMUM) (RFC 9077). An RRset of several records carries
  its RRSIG once.
- A wildcard that exists only as an empty non-terminal (for example above
  `sub.*.example.com`) answers NODATA instead of NXDOMAIN (RFC 4592 §4.9),
  with an NSEC or NSEC3 proof that the validator accepts.
- A validating resolver answers a cache hit with the validation state stored
  when the entry was validated, instead of validating the cached copy again.
  A hit within the entry's TTL (capped by its signatures) sends no upstream
  query and verifies no signature: before, every hit on a name below an
  insecure delegation sent one DS query upstream, and a hit on a Secure
  wildcard or NSEC3 NXDOMAIN answer was fetched again because the cached copy
  had lost its proof. An entry whose RRSIG has expired, or that was stored for
  a CD=1 client, is fetched and validated again (RD=0 queries get REFUSED, so
  they never cause an upstream query).
- Validated wildcard and negative cache entries keep their NSEC or NSEC3
  proof, so a DO=1 client receives it on a cache hit as on the first answer.
- A cached NXDOMAIN makes every name below it NXDOMAIN without an upstream
  query, for any QTYPE (RFC 8020), in forwarding and iterative mode. A
  validating client gets the cut only from a validated NXDOMAIN, with its AD
  state. NXDOMAIN answers to minimised queries are cached under the name-wide
  key, validated first when DNSSEC is on; before, they were cached only with
  validation off and under a key no later query read.
- The UDP cache fast path of a non-validating resolver copies the CD bit
  (RFC 4035 section 3.1.6), removes DNSSEC records for DO=0 clients, and no
  longer answers a DO=1 client from an entry fetched without DO: the data is
  fetched again with DO.
- Iterative resolution (the default, `forwarders = []`) resolves name
  servers named without in-bailiwick glue, bounded to 5 names per zone cut,
  16 per request and nesting depth 3. Before, such delegations returned the
  referral itself as the answer.
- Iterative resolution moves to the next server after a timeout, an error
  RCODE, a lame or an out-of-bailiwick reply, and returns SERVFAIL only when
  every server failed. An authority's REFUSED, NOTIMP or FORMERR no longer
  reaches clients. One server attempt is capped at 1 s, and servers are
  ranked by measured round-trip time with random order among peers.
- Answers from authorities are scrubbed to the zone the server was asked
  about (RFC 2181 §5.4.1): out-of-zone CNAME targets are resolved from their
  own servers, and additional data is no longer relayed. Final answers must
  carry AA.
- The cache no longer raises short positive TTLs to 60 s. `cache.min_ttl` is
  ignored and logs a warning when set.
- Each forwarded query uses a new random source port and query ID (RFC 5452
  §9.2) instead of four ports fixed for the process lifetime, and a dead
  forwarder fails over to the next one after 1 s instead of 10 s.
- Forward zones match on label boundaries: `notexample.com` no longer goes to
  the forwarders of `example.com`.
- Queries without RD are answered from the cache or REFUSED and never start
  recursion (RFC 1034 §4.3.1).
- PostgreSQL zone loading and record mutation paths now preserve consistent
  zone state and maintain SOA serial and revision invariants.
- Zone-file parsing rejects non-IN classes, non-apex or duplicate SOA records,
  duplicate resource records, and inconsistent TTLs with line-specific errors.
- Authenticated malformed NSEC denial data is classified as Bogus instead of
  Indeterminate; signed adversarial fixtures now cover NSEC and NSEC3 proofs.
- DNSSEC chain material that the upstream path does not deliver (an error
  RCODE or timeout on a DNSKEY/DS query, or DNSKEY/DS RRsets without their
  RRSIGs) is classified as Bogus instead of Indeterminate, so a forwarder or
  on-path attacker that strips or refuses those queries now produces SERVFAIL
  instead of an unvalidated answer.
- Management UI: editing or deleting a record after "Load more" keeps the rows
  that were shown (read again from page 1 with fresh cursors) instead of
  dropping back to the first page; on a phone the zone and record tables show
  each row as a card, the page no longer scrolls sideways and no control is
  clipped; inactive zones and records say "Inactive" next to a muted row; form
  placeholders read as examples ("e.g. 10"); the record class is shown as the
  fixed IN, and the record table no longer has a class column or filter (the
  API `class` parameter is unchanged); the import preview's record changes can
  be searched, filtered by type and status, sorted, and are shown 100 at a
  time.
- Management UI: every write is pinned to the version the operator was shown.
  A record save carries the ETag of the record as its dialog read it, a new
  record and the SOA save the ETag of the zone the page showed, a record
  delete the ETag of the record as its confirmation read it, and a zone
  delete, an activation and a deactivation the ETag of the zone as shown.
  Before, every write carried the newest zone ETag any read in the tab had
  returned (a records page, a record detail, the command palette's zone
  search), so a draft could silently overwrite a change made elsewhere. A 428
  now shows the same conflict view as a 412 (current values next to the
  draft), and after signing in again in place the first re-submit either
  succeeds on the version shown or shows that conflict view; it never
  overwrites what another writer changed while the session was expired.
- The management API listener closes a connection whose request head does
  not arrive within 10 seconds (also the idle timeout of a kept-alive
  connection), answers `408` with code `invalid_body` and closes the
  connection when an authenticated body does not arrive within 30 seconds,
  and holds at most 256 connections, closing any beyond that at once. Before,
  a client could hold any number of half-sent requests open indefinitely,
  sharing the process file descriptors with the DNS listeners (#51).
- A record listing no longer stalls at a record with large RDATA: a record
  cursor carries the last record's id and the zone revision instead of the
  record's data, so it stays well under the 4096-character cursor limit.
  Cursors issued by earlier versions are rejected with `invalid_cursor` (#52).
- Import identity includes the active state: an export holding an active and
  an inactive copy of one record imports again, and a replace import deletes
  every stored record the document does not list, both copies included; the
  preview counts match the applied changes (#53).
- `rdns-admin` and the MCP adapter send the bearer token only over HTTPS, or
  over plain HTTP to a loopback address unless `RDNS_ALLOW_PLAIN_HTTP=1`; they
  never follow a redirect, and a plain-HTTP request bypasses any HTTP proxy
  from the environment. Before, the MCP adapter resent the token to any
  redirect target (#55).

## [1.17.25] - 2026-09-26

### Changed
- Codebase is now clean under `cargo fmt --check` and
  `cargo clippy --all-targets --all-features -- -D warnings`.
- TCP and DNS-over-TLS listeners take a shared `StreamContext` instead of
  separate engine handles; each accepted connection now clones one `Arc`
  rather than five handles. No behavior change.

### Fixed
- Zone files: records spanning multiple lines in parentheses (RFC 1035 §5.1)
  now parse. The usual multi-line SOA layout, including the bundled
  `zones/example.com.zone`, previously failed with `invalid rdata for SOA`.
- Zone files: `;`, `(` and `)` inside quoted strings are no longer treated as
  comment or grouping syntax, so TXT data like `"v=DKIM1; k=rsa; p=..."` is
  kept intact instead of being truncated at the first `;`.
- Unbalanced parentheses in a zone file are reported as a syntax error with
  the line number where the record starts.

## [1.17.24] - 2026-09-26

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (thiserror 2.0.21, syn 3.0.6, synstructure 0.14.0, rand 0.10.3, cc 1.5.1,
  smallvec 1.16.2, tokio-test 0.4.6, unicode-ident 1.0.26, among others).
  No source changes.
- Docker: builder image bumped from `rust:1.83-slim` to `rust:1.98-slim-trixie`,
  and the runtime image moved from `debian:bookworm-slim` to
  `debian:trixie-slim` so the glibc versions match between stages.

## [1.17.23] - 2026-09-14

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (rustls 0.23.45, aws-lc-rs 1.18.1, aws-lc-sys 0.45.0, clap 4.6.7,
  toml 1.1.6, tokio-rustls 0.26.5, smallvec 1.16.1, tinyvec 1.13.3, among
  others). No source changes.

## [1.17.22] - 2026-08-24

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (rustls 0.23.43, rustls-webpki 0.103.15, aws-lc-rs 1.18.0, thiserror 2.0.20,
  clap 4.6.6, tokio 1.53.1, and the futures 0.3.34 / icu 2.3 families, among
  others). No source changes.

## [1.17.21] - 2026-07-28

### Added
- **DNS64 (RFC 6147).** New `[resolver] dns64` / `dns64_prefix` options: when
  a AAAA query returns an empty NoError answer, the resolver re-resolves the
  name for A and synthesizes AAAA records by embedding the IPv4 in the
  configured /96 prefix (RFC 6052; default `64:ff9b::/96`). CNAME chains pass
  through, NXDOMAIN is never synthesized, and the synthetic answer is cached
  positively under the AAAA key. Pair with a NAT64 translator (e.g. AiFw's
  pf af-to NAT64 rules) using the same prefix.
- `RDNS_LOCK_PATH` env var to override the singleton lock file location.

### Changed
- Updated rustls-pki-types to 1.15.

## [1.17.20] - 2026-07-08

First crates.io release since 1.17.11 — bundles every change from 1.17.12
through 1.17.20 (dependency refresh, the hot-path optimization round, and
batched UDP I/O).

### Changed
- Packaging: exclude the marketing site (`docs/`), benchmark harness
  (`bench/`), and internal notes from the published crate — 135 → 69 files.

## [1.17.19] - 2026-07-08

### Added
- **Batched UDP I/O (Linux).** The dormant `recvmmsg`/`sendmmsg` module is now
  wired into the UDP recv path: one syscall drains up to 64 datagrams per
  reactor wakeup and cache-hit replies are sent in a single `sendmmsg`,
  reducing per-datagram syscall overhead. Per-datagram behavior is unchanged.
  New `RDNS_UDP_BATCH` env var: `0` forces the per-datagram loop, `N` sets the
  batch size; default is batched. Non-Linux platforms keep the per-datagram
  loop. On a busy co-located test rig the throughput delta is within noise
  (each `SO_REUSEPORT` worker rarely has more than 1–2 packets queued per
  wakeup at steady state); the win shows on quieter/bare-metal hosts and under
  bursts, where the syscall count actually drops.

## [1.17.14] – [1.17.17] - 2026-07-08

Profiling-driven optimization of the cached UDP hot path ([#86](https://github.com/ZerosAndOnesLLC/rDNS/issues/86)). A fair benchmark against **multi-threaded** Unbound 1.19 (earlier numbers had compared against single-threaded Unbound) showed rDNS ~0.85–0.97× of Unbound; `perf` traced ~33% of per-query CPU to allocation and SipHash. These changes bring rDNS to parity (peak ~640K QPS, ahead at low concurrency). Fixes A–C are byte-identical to previous output.

### Changed
- **1.17.14 (A+B)** — `DnsName::encode_compressed` no longer allocates a throwaway `Vec<String>` on every compression probe (borrow `&[String]` instead). Replaced Rust's default SipHash with a small inline FxHash (`src/fasthash.rs`, no new dependency) for the cache shards and the name-compression map, and hash the cache shard key once instead of twice.
- **1.17.15 (C)** — the cache stores `Arc<CacheEntry>`; hits share the entry (one refcount bump) instead of deep-cloning every record `Vec`.
- **1.17.16 (D)** — cache hits no longer re-encode the response. The wire body (question + records, compression resolved, TTL placeholders) is built once, lazily, and memoized on the entry; hits `memcpy` it and patch the recorded TTL offsets. Byte-identical output; covered by new `cached_wire_tests`.
- **1.17.17 (E)** — UDP recv-worker default retuned to ~3/4 of cores (was `cores/2` capped at 16; one-per-core measurably regressed under load). New `RDNS_UDP_WORKERS` env override.
- README/BENCHMARKS/site benchmarks refreshed to the honest multi-threaded-Unbound comparison.

## [1.17.13] - 2026-07-08

### Added
- `bench/throughput.sh` — peak-throughput benchmark that sweeps client
  concurrency against a fixed sender-thread pool to find each server's
  saturation point, complementing the latency-focused `bench/run.sh`. The
  sender thread count is decoupled from client count so the co-located load
  generator does not starve the server of CPU.

### Changed
- README: refreshed performance figures to the v1.17.x peak-throughput
  benchmark — 570K QPS at ~130 µs, 2.5–2.9× faster than Unbound on identical
  hardware.

## [1.17.12] - 2026-07-07

### Changed
- Updated all dependencies to their latest Rust 1.96-compatible versions
  (rustls, bytes, anyhow, getrandom, time, rand, and others) and pruned a
  stale wit-bindgen/wasm build-dependency tree. No public API or configuration
  changes.
