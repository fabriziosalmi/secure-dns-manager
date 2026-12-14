---
layout: page
title: Configuration
heading: Configuration reference.
eyebrow: Docs
lede: rDNS reads one TOML file. Here's every section, every option.
description: rDNS configuration reference — every TOML section, the rdns-control CLI, and the Prometheus metrics endpoint.
---

<section class="section">
  <div class="container">

    <h2><code>[server]</code></h2>
    <pre><code>[server]
mode = "resolver"        # "resolver" | "authoritative" | "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"</code></pre>
    <p>Mode is config-driven — same binary, different behavior. User/group are dropped to after binding port 53.</p>

    <h2><code>[listeners]</code></h2>
    <pre><code>[listeners]
udp = ["0.0.0.0:53", "[::]:53"]
tcp = ["0.0.0.0:53", "[::]:53"]

[listeners.tls]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/tls/cert.pem"
key  = "/etc/rdns/tls/key.pem"</code></pre>
    <p>Each address in the list gets its own listener task. Use wildcard for HA (see <a href="{{ '/use-cases/' | relative_url }}">Use cases</a>).</p>

    <h2><code>[resolver]</code></h2>
    <pre><code>[resolver]
forwarders = []                  # empty = full recursive from root hints
# DNSSEC validation is enabled by default but only partially verified.
dnssec = true
# RFC 9156 iterative QNAME minimization; forwarding mode sends the original question.
qname_minimization = true
max_recursion_depth = 30</code></pre>

    <h2><code>[authoritative]</code></h2>
    <pre><code>[authoritative]
source = "none"                  # "zone-files" | "database" | "none"
directory = "/etc/rdns/zones"

[authoritative.database]
connection = "postgresql://rdns:password@localhost:5432/rdns"</code></pre>
    <p>PostgreSQL backend requires building with <code>--features postgres</code>.</p>
    <p>A zone file or a PostgreSQL zone is served only when its apex has an NS RRset, each CNAME owner holds one CNAME and no other data except RRSIG and NSEC (and is not the apex), and no data sits below a DNAME owner. A zone file that breaks a rule fails to load with a diagnostic; a PostgreSQL snapshot that breaks one is logged and the previous good version keeps serving. Without a recursive resolver, queries for names outside every served zone are answered REFUSED.</p>

    <h2><code>[cache]</code></h2>
    <pre><code>[cache]
max_entries = 1_000_000
max_bytes = 268_435_456 # estimated retained-memory budget
max_ttl = 86400
negative_ttl = 300
serve_stale = true
stale_max_ttl = 86400
stale_answer_ttl = 30</code></pre>
    <p>Serve-stale (RFC 8767) serves expired entries with a short TTL when upstream is down. Bounded by <code>stale_max_ttl</code>.</p>
    <p><strong>Deployment sizing rule:</strong> Process or container memory limits must be sized from configured bounds rather than idle test runs: <code>cache.max_bytes</code> plus authoritative zone data at approximately 270 MiB per 100,000 active records (measured in memory snapshot) plus runtime overhead. For example, with <code>cache.max_bytes = 268435456</code> (256 MiB), the compose stack defaults to at least 1 GiB (<code>${RDNS_MEM_LIMIT:-1g}</code>) to avoid OOM kills under normal cache and zone load.</p>

    <h2><code>[limits]</code></h2>
    <pre><code>[limits]
udp_max_inflight = 4096 # process-wide UDP cache-miss tasks; allowed range 1..8192</code></pre>
    <p>This bound is shared across all UDP listeners. Higher values permit more simultaneous forwarding work and may consume more memory; measure under representative load before changing it.</p>

    <h2><code>[rpz]</code></h2>
    <pre><code>[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"</code></pre>
    <p>RPZ files with QNAME triggers. Multiple zones allowed; first match wins.</p>

    <h2><code>[control]</code></h2>
    <pre><code>[control]
socket = "/var/run/rdns/control.sock"</code></pre>

    <h2><code>[metrics]</code></h2>
    <pre><code>[metrics]
enabled = false
address = "127.0.0.1:9153"
# allow_unauthenticated_network = false  # set to true if binding to a non-loopback address</code></pre>
    <p>Prometheus exposition format at <code>/metrics</code> (supports <code>GET</code> and <code>HEAD</code>). When binding to a non-loopback address, <code>allow_unauthenticated_network = true</code> must be explicitly set.</p>

    <h2><code>[logging]</code></h2>
    <pre><code>[logging]
level = "info"      # error | warn | info | debug | trace
format = "json"     # json | text</code></pre>

    <h2><code>[security]</code></h2>
    <pre><code>[security]
sandbox = true       # enable platform sandbox (Capsicum on FreeBSD, no-new-privs/non-dumpable on Linux)
rate_limit = 1000    # max QPS per source IP</code></pre>

    <h2><code>[edns]</code></h2>
    <pre><code>[edns]
udp_payload_size = 1232</code></pre>
    <p>Follows DNS Flag Day 2020. Values below 512 are clamped per RFC 6891.</p>

    <h2>The <code>rdns-control</code> CLI</h2>
    <pre><code>rdns-control stats
rdns-control flush-cache
rdns-control flush-name example.com
rdns-control reload-zones</code></pre>

    <h2>Metrics endpoint</h2>
    <p>Sample output at <code>/metrics</code>:</p>
    <pre><code># HELP rdns_queries_total Total queries received
# TYPE rdns_queries_total counter
rdns_queries_total{listener="udp:0.0.0.0:53"} 1245678

# HELP rdns_cache_hits_total Cache hit count
# TYPE rdns_cache_hits_total counter
rdns_cache_hits_total 982341

# HELP rdns_query_duration_seconds Query handling latency
# TYPE rdns_query_duration_seconds histogram</code></pre>

    <p class="mt-lg">The <a href="https://github.com/{{ site.repository }}/blob/main/rdns.toml.example">rdns.toml.example</a> in the repo is the source of truth.</p>
  </div>
</section>

{% include cta.html %}
