---
layout: page
title: Use cases
heading: Built for homelabs, labs and small networks.
eyebrow: Use cases
lede: rDNS is one binary with one config file. The deployment shape is whatever you want it to be.
description: rDNS deployment examples — self-hosted resolver, RPZ filtering, PostgreSQL-backed authoritative zones, and multi-instance network layouts. Capacity and availability claims require deployment-specific testing.
---

<section class="section">
  <div class="container">
    <div class="use-case-grid">

      <div class="use-case">
        <h3>{% include icons/server.svg %} Self-hosted homelab resolver</h3>
        <p>Replace your router's DNS with something you control. Use configured upstream resolvers and a local cache. DNSSEC validation covers a defined subset of cases; interoperability is incomplete, so do not rely on rDNS as a complete validating resolver.</p>
        <pre><code>[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1", "9.9.9.9"]
# DNSSEC validation is enabled by default but partial. QNAME minimization
# applies to iterative resolution only; forwarders receive the original question.
dnssec = true
qname_minimization = true

[cache]
max_entries = 1_000_000
max_bytes = 268_435_456 # estimated retained-memory budget
serve_stale = true</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/filter.svg %} Network-wide ad &amp; tracker blocking</h3>
        <p>Pi-hole-style blocking using standards-compliant Response Policy Zones. Load blocklists published as RPZ files; only QNAME triggers are supported.</p>
        <pre><code>[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"

[[rpz.zones]]
name = "rpz.malware"
file = "/etc/rdns/rpz/malware.rpz"</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/database.svg %} PostgreSQL-backed authoritative</h3>
        <p>Serve zones from PostgreSQL. <code>LISTEN/NOTIFY</code> triggers reloads, with periodic revision reconciliation as a recovery path. Capacity and end-to-end propagation bounds are not yet measured.</p>
        <pre><code>[server]
mode = "authoritative"

[authoritative]
source = "database"

[authoritative.database]
connection = "postgresql://rdns:..."</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/shield.svg %} Multiple DNS instances</h3>
        <p>Run multiple instances behind a virtual IP or load-balancing layer after testing health checks, state consistency, failover behavior, and capacity for your deployment. The example is a topology pattern, not an availability guarantee.</p>
        <pre><code>[listeners]
udp = ["0.0.0.0:53", "[::]:53"]
tcp = ["0.0.0.0:53", "[::]:53"]</code></pre>
        <p>Or bind both physical and VIP explicitly:</p>
        <pre><code>[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]
tcp = ["192.168.1.1:53", "192.168.1.254:53"]</code></pre>
      </div>

    </div>
  </div>
</section>

{% include cta.html %}
