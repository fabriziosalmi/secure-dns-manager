---
layout: page
title: Features
heading: DNS capabilities and current limits.
eyebrow: Features
lede: Recursive resolution, authoritative zones, and management tools in one Rust project, with implementation status documented alongside each capability.
description: rDNS features — recursive resolver, authoritative server, DNS-over-TLS, RPZ filtering, sharded cache, Prometheus metrics, FreeBSD Capsicum sandbox.
---

<section class="section">
  <div class="container">

  <div class="split-row">
    <div>
      <h2>{% include icons/globe.svg %} Recursive resolver</h2>
      <p>Iterative resolution from root hints, CNAME chain following and configurable recursion depth. Iterative upstream queries use bounded cold-cache QNAME minimization (RFC 9156); forwarding mode passes the original question to its configured forwarder.</p>
      <p>Optionally run as a forwarder to upstream resolvers (Cloudflare, Google, Quad9) — same binary, configuration-driven.</p>
    </div>
    <pre><code>[resolver]
forwarders = []
# DNSSEC validation is enabled by default but remains partial.
dnssec = true
# RFC 9156 minimization is enabled for iterative resolution; forwarding passes the original question upstream.
qname_minimization = true
max_recursion_depth = 30</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/server.svg %} Authoritative server</h2>
      <p>Serve zones from RFC 1035 zone files, or from a PostgreSQL backend. PostgreSQL <code>LISTEN/NOTIFY</code> drives hot zone reloads without restart.</p>
      <p>AXFR/IXFR secondary transfers, DNS NOTIFY, and DNS UPDATE (RFC 2136) are not implemented; those opcodes or QTYPEs receive NOTIMP and cannot mutate zones. PostgreSQL LISTEN/NOTIFY is database change signaling, not the DNS NOTIFY opcode. RPZ policy files are loaded locally and can be reloaded manually; remote or periodic transfer is not available.</p>
      <p>DNSSEC resource records (including DS, DNSKEY, RRSIG, NSEC, and NSEC3 families) can be managed as supplied zone data and are persisted by PostgreSQL. This does not provide a zone signer, private-key management, or KSK/ZSK rollover. Serving pre-signed zones has selected interoperability evidence and remains partial; DNSSEC validation in the recursive resolver is a separate partial capability.</p>
      <p>Run authoritative-only, recursive-only, or both in the same process.</p>
    </div>
    <pre><code>[authoritative]
source = "database"

[authoritative.database]
connection = "postgresql://rdns:..."</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/lock.svg %} DNS-over-TLS</h2>
      <p>RFC 7858 encrypted DNS on port 853. TLS provided by rustls — no OpenSSL in the binary, no OpenSSL CVEs to track.</p>
    </div>
    <pre><code>[listeners.tls]
addresses = ["0.0.0.0:853"]
cert = "/etc/rdns/tls/cert.pem"
key  = "/etc/rdns/tls/key.pem"</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/shield.svg %} DNS security status</h2>
      <p>DNSSEC validation is partial: supported positive RRsets and selected NSEC/NSEC3 denial, wildcard, and CNAME-linked cases are covered by synthetic tests. Public-zone interoperability and broader adversarial cases remain unverified. Do not treat rDNS as a complete validating resolver.</p>
    </div>
    <pre><code>[resolver]
# DNSSEC validation is enabled by default but remains partial.
# Set dnssec = false to disable validation.</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/filter.svg %} RPZ filtering</h2>
      <p>Block or redirect domains via Response Policy Zones (QNAME triggers). Use for ad blocking, malware filtering, or parental controls.</p>
    </div>
    <pre><code>[[rpz.zones]]
name = "rpz.local"
file = "/etc/rdns/rpz/blocklist.rpz"</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/bolt.svg %} Sharded cache with serve-stale</h2>
      <p>256-shard concurrent cache built on <code>parking_lot::RwLock</code>. Cache hits take read locks only — no contention between workers. Negative caching, TTL caps (a received TTL is never raised), and RFC 8767 serve-stale for graceful degradation during upstream outages.</p>
    </div>
    <pre><code>[cache]
max_entries = 1_000_000
max_bytes = 268_435_456 # estimated retained-memory budget
serve_stale = true
stale_max_ttl = 86400
stale_answer_ttl = 30</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/terminal.svg %} Control CLI</h2>
      <p>Unix socket control interface. Flush the whole cache, flush a single name, dump stats — all without touching the running daemon's config.</p>
    </div>
    <pre><code>rdns-control stats
rdns-control flush-cache
rdns-control flush-name example.com</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/chart.svg %} Prometheus metrics</h2>
      <p>Per-listener QPS, cache hit rates, latency histograms, upstream resolution stats — all exposed at <code>/metrics</code> in Prometheus exposition format. Drop into your existing Grafana stack.</p>
    </div>
    <pre><code>[metrics]
enabled = true
address = "127.0.0.1:9153"</code></pre>
  </div>

  <div class="split-row">
    <div>
      <h2>{% include icons/database.svg %} Security hardening</h2>
      <p>Privilege dropping after bind. Platform sandboxing (FreeBSD Capsicum capability mode; Linux PR_SET_NO_NEW_PRIVS and non-dumpable, no seccomp or Landlock; no sandbox on macOS). PID file management. Single-instance enforcement via filesystem lock. Rate limiting per source.</p>
    </div>
    <pre><code>[security]
sandbox = true
rate_limit = 1000

[server]
user  = "rdns"
group = "rdns"</code></pre>
  </div>

  </div>
</section>

{% include cta.html %}
