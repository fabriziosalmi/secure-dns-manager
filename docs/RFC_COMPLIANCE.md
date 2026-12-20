---
description: "Per-RFC conformance status: what the server covers and what it does not."
---

# RFC conformance

One row per RFC: what the server covers and what it does not. "Implemented" means the behavior the RFC defines for this kind of server is in place and tested; "Partial" means some of it is, and the last column names the gaps. The tests and interoperability runs behind each row are listed in the [evidence record](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/evidence/rfc-conformance-evidence.md), and requirement-level state is in [`spec/requirements.toml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/requirements.toml).

| RFC | Topic | Status | What is not covered |
| --- | --- | --- | --- |
| [1035](https://www.rfc-editor.org/rfc/rfc1035.html) | Message format, RR codecs, master files, authoritative service | Partial | Master-file parser supports a limited RR set; string-only parsing rejects `$INCLUDE`. Other requirements, unadvertised RR types and independent authority-to-authority interoperability remain open. |
| [1183](https://www.rfc-editor.org/rfc/rfc1183.html) | RP, AFSDB, X25, ISDN and RT records | Partial | Router selection semantics and full RFC 1183 conformance are outside the verified scope. |
| [1876](https://www.rfc-editor.org/rfc/rfc1876.html) | LOC geographic location record | Partial | Independent implementations and broader LOC interoperability are not certified. |
| [7477](https://www.rfc-editor.org/rfc/rfc7477.html) | CSYNC record format | Partial | rdns does not act as a parental agent: polling, DNSSEC validation of child data, all-or-nothing parent-zone updates, approval and reporting are unimplemented. |
| [4343](https://www.rfc-editor.org/rfc/rfc4343.html) | Case-insensitive matching and case preservation | Partial | Compression may change capitalization, as the RFC allows. Broader RR-type and independent interoperability coverage remain open. |
| [2181](https://www.rfc-editor.org/rfc/rfc2181.html) | CNAME exclusivity, TTL semantics and truncation | Partial | Checks cover management, storage and serving, not signature validity, signed-zone completeness or KEY-based secure update. Wider interoperability and remaining requirements remain open. |
| [9471](https://www.rfc-editor.org/rfc/rfc9471.html) | Glue requirements in referrals | Partial | No specific gap recorded. |
| [2782](https://www.rfc-editor.org/rfc/rfc2782.html), [3596](https://www.rfc-editor.org/rfc/rfc3596.html) | SRV and AAAA records | Partial | Root, out-of-zone and delegated SRV targets are excluded from target validation. Broader target constraints, master-file cases and independent interoperability remain open. |
| [2308](https://www.rfc-editor.org/rfc/rfc2308.html) | Negative answers and negative caching | Partial | Signed-zone SOA and RRSIG TTL on the wire, recursive TTL aging, independent resolver interoperability for these answers, and other cache cases remain open. |
| [8659](https://www.rfc-editor.org/rfc/rfc8659.html) | CAA records | Partial | CA-side policy processing and broader independent interoperability are outside authoritative serving scope. |
| [3597](https://www.rfc-editor.org/rfc/rfc3597.html) | Unknown RR types in generic form | Partial | No specific gap recorded. Non-data, query, meta and reserved type codes are rejected before generic parsing. |
| [6895](https://www.rfc-editor.org/rfc/rfc6895.html) | RRTYPE code ranges and registry policy | Partial | Per-type semantic codecs and independent interoperability remain incomplete. Private-use codes are accepted as a local policy. |
| [9824](https://www.rfc-editor.org/rfc/rfc9824.html) | NXNAME meta-type (QTYPE 128) | Partial | Optional EDE 30, broader query and transport combinations, and independent implementation interoperability remain unverified. |
| [4255](https://www.rfc-editor.org/rfc/rfc4255.html) | SSHFP records | Partial | DNSSEC-authenticated SSH client policy is outside this server's scope. |
| [6698](https://www.rfc-editor.org/rfc/rfc6698.html), [8162](https://www.rfc-editor.org/rfc/rfc8162.html) | TLSA and SMIMEA records | Partial | DANE and S-MIMEA client validation policy and interoperability remain untested. |
| [3225](https://www.rfc-editor.org/rfc/rfc3225.html) | DNSSEC DO bit signaling | Partial | Broader independent interoperability remains open. |
| [4033](https://www.rfc-editor.org/rfc/rfc4033.html), [4034](https://www.rfc-editor.org/rfc/rfc4034.html), [4035](https://www.rfc-editor.org/rfc/rfc4035.html), [5155](https://www.rfc-editor.org/rfc/rfc5155.html), [9276](https://www.rfc-editor.org/rfc/rfc9276.html), [8624](https://www.rfc-editor.org/rfc/rfc8624.html), [9905](https://www.rfc-editor.org/rfc/rfc9905.html) | DNSSEC records, validation and AD behavior | Partial | Not a complete validating resolver. Live checks cover listed zones and one forwarder; other zones, proof shapes and network paths remain open. Authoritative wildcard and Opt-Out proofs lack independent validation. |
| [5011](https://www.rfc-editor.org/rfc/rfc5011.html) | Automated trust-anchor maintenance | Partial | Refresh is opt-in. Not a conformance claim: further adversarial transition combinations and independent implementation and version interoperability remain unverified. |
| [6052](https://www.rfc-editor.org/rfc/rfc6052.html), [6147](https://www.rfc-editor.org/rfc/rfc6147.html) | DNS64 synthesis and IPv6 address translation | Partial | IN-class queries only. Open: broader DNAME chain and Additional-section cases, remaining DNS64 behaviors and exclusion profiles, DNSSEC interactions, independent NAT64 interoperability. |
| [6891](https://www.rfc-editor.org/rfc/rfc6891.html) | EDNS(0), OPT, payload size and versions | Partial | Broader independent EDNS interoperability remains open. Malformed-input coverage is a bounded corpus, not coverage-guided fuzzing. |
| [7766](https://www.rfc-editor.org/rfc/rfc7766.html) | DNS over TCP and truncation retry | Partial | Not every retry, timeout or resource schedule is covered. Broader peer, version and client interoperability, the RFC and DNSSEC matrix, and fault combinations remain open. |
| [7858](https://www.rfc-editor.org/rfc/rfc7858.html) | DNS over TLS listener and upstream forwarding | Partial | Each upstream query opens a new TLS connection; there is no connection pooling. |
| [8484](https://www.rfc-editor.org/rfc/rfc8484.html) | DNS over HTTPS listener | Partial | No specific gap recorded. POST bodies are capped at 65,535 bytes and HTTP/2 at 64 concurrent streams per connection. |
| [8482](https://www.rfc-editor.org/rfc/rfc8482.html) | Minimal ANY responses | Partial | Broader independent authority interoperability and class behavior beyond the managed IN-zone model remain unverified. |
| [8767](https://www.rfc-editor.org/rfc/rfc8767.html) | Serve-stale behavior | Partial | Independent recursive-resolver interoperability remains open. |
| [9156](https://www.rfc-editor.org/rfc/rfc9156.html) | QNAME minimization | Partial | Forwarding mode sends the original question. Additional authority response combinations and broader independent-client coverage remain open. |
| [9460](https://www.rfc-editor.org/rfc/rfc9460.html) | SVCB and HTTPS records | Partial | Other registered key semantics, more truncation cases, endpoint-specific DoH path behavior and independent recursive interoperability remain unverified. Keys 11 and 12 stay opaque. |
| [5001](https://www.rfc-editor.org/rfc/rfc5001.html) | Name server identifier (NSID) | Implemented | Opt-in, off by default. |
| [5452](https://www.rfc-editor.org/rfc/rfc5452.html) | Resilience against forged answers | Implemented | Applies to upstream responses to the iterative resolver. |
| [6672](https://www.rfc-editor.org/rfc/rfc6672.html) | DNAME redirection | Implemented | No specific limit recorded. |
| [7828](https://www.rfc-editor.org/rfc/rfc7828.html) | TCP keepalive EDNS option | Implemented | Answered on TCP and DoT listeners; never emitted over UDP. |
| [7873](https://www.rfc-editor.org/rfc/rfc7873.html), [9018](https://www.rfc-editor.org/rfc/rfc9018.html) | DNS cookies and interoperable server cookies | Implemented | UDP BADCOOKIE enforcement is optional; TCP and DoT are exempt. |
| [8914](https://www.rfc-editor.org/rfc/rfc8914.html) | Extended DNS errors (EDE) | Implemented | On by default; `[edns]` can turn it off. |
| [1995](https://www.rfc-editor.org/rfc/rfc1995.html), [1996](https://www.rfc-editor.org/rfc/rfc1996.html), [5936](https://www.rfc-editor.org/rfc/rfc5936.html), [8945](https://www.rfc-editor.org/rfc/rfc8945.html) | Zone transfer, NOTIFY and TSIG | Implemented | Opt-in, off by default (answers NOTIMP). IXFR history is a bounded in-memory journal. TSIG uses HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512. |
| [6781](https://www.rfc-editor.org/rfc/rfc6781.html) | Online signing and key rollover | Implemented | Opt-in, off by default. Signs with Ed25519 (algorithm 15) and ECDSA P-256 (algorithm 13). |
| [2136](https://www.rfc-editor.org/rfc/rfc2136.html) | Dynamic updates | Implemented | Off until `[authoritative.transfer]` is enabled and a client matches `allow_update`, globally or per zone. TSIG is required when `require_tsig` or `allowed_tsig_keys` is set. Apex SOA and NS are preserved. |
| [7344](https://www.rfc-editor.org/rfc/rfc7344.html), [8078](https://www.rfc-editor.org/rfc/rfc8078.html) | CDS and CDNSKEY publication | Implemented | Synthesized by the online signer for active KSKs; publication defaults to on. |
| [9250](https://www.rfc-editor.org/rfc/rfc9250.html) | DNS over QUIC listener | Partial | No specific gap recorded. 0-RTT and unidirectional streams are disabled. |
| [7871](https://www.rfc-editor.org/rfc/rfc7871.html) | EDNS client subnet (ECS) | Partial | Opt-in, off by default; source prefixes are truncated to /24 and /56 by default. Geo-differentiated authoritative answers and outbound ECS forwarding and cache splitting are out of scope. |

## DNSSEC validation work limits

Validation work is bounded per response (KeyTrap class, CVE-2023-50387). A response that exceeds a limit is SERVFAIL with RFC 8914 EDE 6 (DNSSEC Bogus) and EXTRA-TEXT `DNSSEC validation work limit exceeded`.

| Limit | Value |
| --- | --- |
| RRSIGs examined per RRset | at most 8 |
| DNSKEYs tried per algorithm and key tag | at most 4 |
| Signature verifications per response | at most 128 |
| Failed signature verifications per response | at most 16 |
| Legacy-size RSA exponents | bounded to 33 bits |

## Run the conformance checks

With the stack running and `RDNS_API_TOKEN` set in the shell without printing it:

```sh
RDNS_TEST_DNS_PORT=1053 python3 tests/conformance/dns_api_and_wire.py
```

The script creates a uniquely named zone, checks API validation and authoritative UDP and TCP answers with `dig`, and deletes the zone at the end. `cargo test --all-features` runs the wire codec and parser tests. Passing both does not make a Partial row complete.
