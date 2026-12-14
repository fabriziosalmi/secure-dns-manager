---
layout: default
title: null
description: rDNS is a Rust DNS server with recursive resolution, authoritative zones, DNS-over-TLS, and RPZ. DNSSEC validation is partial. MIT licensed.
jsonld: software-application
---

<section class="hero">
  <div class="container">
    <p class="hero-eyebrow"><span class="dot"></span> v{{ site.version }} · MIT licensed · Under active development</p>
    <h1>A configurable DNS server. <span class="gradient-text">Written in Rust.</span></h1>
    <p class="lead">Recursive resolver, authoritative server, DNS-over-TLS, and RPZ filtering — in one Rust service. DNSSEC validation is partial; interoperability remains under verification. {% include icons/bolt.svg %}</p>
    <div class="hero-actions">
      <a class="btn btn-primary" href="{{ '/install/' | relative_url }}">Install rDNS →</a>
      <a class="btn btn-ghost" href="{{ '/benchmarks/' | relative_url }}">See the benchmarks</a>
    </div>

  </div>
</section>

<section class="section">
  <div class="container">
    <div class="section-title">
      <h4 class="label-uppercase">What's inside</h4>
      <h2>Core DNS capabilities, with limits documented.</h2>
    </div>
    <div class="feature-grid">
      <div class="feature-card">
        {% include icons/globe.svg %}
        <h3>Recursive resolver</h3>
        <p>Iterative resolution from root hints and CNAME chain following, with bounded cold-cache QNAME minimization. Forwarding mode passes the original question upstream.</p>
      </div>
      <div class="feature-card">
        {% include icons/server.svg %}
        <h3>Authoritative server</h3>
        <p>Serve zones from RFC 1035 zone files, or PostgreSQL with LISTEN/NOTIFY reloads and periodic revision reconciliation.</p>
      </div>
      <div class="feature-card">
        {% include icons/lock.svg %}
        <h3>DNS-over-TLS</h3>
        <p>RFC 7858 encrypted DNS on port 853, via rustls. No OpenSSL dependency.</p>
      </div>
      <div class="feature-card">
        {% include icons/shield.svg %}
        <h3>DNSSEC validation is partial</h3>
        <p>Selected positive and denial-proof paths are implemented and synthetically tested. Public-zone interoperability and broader adversarial cases remain open; this is not a complete validating-resolver claim.</p>
      </div>
      <div class="feature-card">
        {% include icons/filter.svg %}
        <h3>RPZ filtering</h3>
        <p>Block or redirect domains via Response Policy Zones. Ad blocking, malware filtering, parental controls.</p>
      </div>
      <div class="feature-card">
        {% include icons/chart.svg %}
        <h3>Prometheus metrics</h3>
        <p>Per-listener QPS, cache hit rate, latency histograms — all exposed at <code>/metrics</code>.</p>
      </div>
    </div>
    <p class="mt-lg"><a href="{{ '/features/' | relative_url }}">See all features →</a></p>
  </div>
</section>

<section class="section">
  <div class="container split-row">
    <div>
      <h4 class="label-uppercase">Performance</h4>
      <h2>Performance evidence is build-specific.</h2>
      <p>The repository contains a historical cached-query comparison for rDNS v1.17.17 and Unbound 1.19. It is not evidence for the current source tree. Current-build claims require a clean revision, matching binary digest, pinned environment, and retained raw samples.</p>
      <p><a href="{{ '/benchmarks/' | relative_url }}">Read the historical benchmark and reproduction notes →</a></p>
    </div>
    <div>
      <p class="label-uppercase">No current-build performance result is asserted here.</p>
    </div>
  </div>
</section>

<section class="section">
  <div class="container split-row">
    <div>
      <h4 class="label-uppercase">Safety</h4>
      <h2>Rust memory safety with operating-system controls.</h2>
      <p>Rust prevents many memory-safety errors by construction, but does not eliminate all security defects. The service also supports privilege dropping and platform-specific sandboxing: FreeBSD applies Capsicum capability mode; Linux applies PR_SET_NO_NEW_PRIVS and non-dumpable (no seccomp or Landlock); macOS and other platforms implement no sandboxing.</p>
      <p>rustls for TLS — no OpenSSL exposure.</p>
    </div>
    <div>
      <pre><code>[security]
sandbox = true
rate_limit = 1000

[server]
user = "rdns"
group = "rdns"</code></pre>
    </div>
  </div>
</section>

{% include cta.html %}
