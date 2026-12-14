---
layout: page
title: Benchmarks
heading: Historical cached-query comparison (rDNS v1.17.17).
eyebrow: Benchmarks
lede: Archived results compare rDNS v1.17.17 with Unbound 1.19 on the same host. The binary digest and exact source commit were not retained, so these results do not establish current-build performance.
description: Historical rDNS v1.17.17 cached-query measurements against Unbound 1.19, with the recorded workload and environment. Not current-build performance evidence.
---

## Reproducible in-container benchmark

The versioned harness in [`bench/reproducible`](../bench/reproducible) builds
the exact source commit, starts authoritative rDNS, recursive rDNS, and Unbound
on an isolated Docker network, validates response flags and A data, then runs
paired cache-hit and forwarded-miss profiles with `dnsperf`. The fixture has no
external DNS route. Any response loss or non-NOERROR response rejects the
sample. The default run uses three 10-second repetitions and writes raw output,
resource samples, a summary, and a provenance manifest under the ignored
`bench/results/runs/` directory.

Run a full baseline from a clean checkout:

```sh
python3 bench/reproducible/run.py \
  --duration 10 --repetitions 3 --clients 32 --threads 2 \
  --qps-cap 3000 --miss-count 120000
```

The QPS cap is an offered-load ceiling, not a measured maximum. Increase it
only as a separate load step and retain failed runs: nonzero loss means the
sample is rejected.

### Reproducible saturation curve

Pass `--saturation-qps-caps` to add a load curve to the fixed-load gate. Each
repetition measures all six profiles (authoritative UDP/TCP, rDNS and Unbound
cache hit, rDNS and Unbound forwarded miss) at every offered-load level. QPS
levels are sorted, then rotated/reversed across repetitions; rDNS/Unbound
measurement order alternates. Forwarded-miss peers receive the same unique
QNAME corpus at each level. The runner requires 10% more unique names than
`max(qps caps) × duration`, preventing a miss sample from silently turning
into cache hits after the corpus wraps.

Fixed-load samples continue to fail on loss or non-NOERROR replies. Saturation
samples preserve those outcomes in the manifest instead of discarding useful
overload data: they record offered cap, completed QPS, sent/completed/lost
counts, loss rate, response-code counts, latency histogram for completed
queries, and 1-second CPU/memory samples. Both modes explicitly set the
`dnsperf` response timeout to 5 seconds and per-client queue depth to 10,000;
these values are included in the manifest. An output that cannot be parsed, has
inconsistent counts, or returns a nonzero `dnsperf` status is still rejected.
No responses is retained as zero completed QPS with no fabricated latency
percentiles. A saturation run can therefore finish with an accepted manifest
whose samples are marked `overloaded_or_error`; this means the overload was
measured, not that the server met a zero-loss target.

Record a prediction before running the curve. Example for this host/workload:

> Prediction (before measurement): authoritative UDP and recursive cache-hit
> profiles will remain lossless through 6,000 offered QPS. At least one of
> authoritative TCP or forwarded-miss profiles will show loss or a non-NOERROR
> response by 24,000 offered QPS. If no such profile reaches that condition,
> report saturation as above 24,000 QPS for this test, without extrapolating.

Example full curve (five-second samples, three repetitions, 150,000 unique
miss names per peer/repetition):

```sh
python3 bench/reproducible/run.py \
  --duration 5 --repetitions 3 --clients 32 --threads 2 \
  --qps-cap 3000 --saturation-qps-caps 3000,6000,12000,18000,24000 \
  --miss-count 150000 \
  --prediction 'Prediction (before measurement): authoritative UDP and recursive cache-hit profiles will remain lossless through 6000 offered QPS; at least one of authoritative TCP or forwarded-miss profiles will show loss or a non-NOERROR response by 24000 offered QPS. Otherwise saturation is above the tested range and is not extrapolated.'
```

The load generator and each service remain capped at two CPUs and 1 GiB on an
isolated Docker network with no external DNS route. This curve measures one
build on one host. It does not replace interleaved paired cross-build runs or
establish an SLO.

The first recorded saturation curve ran on clean commit
`5f02659fb0223666c435ff3ab4a83453d6001bf6` with 32 clients, two threads,
five-second samples, three repetitions, and five offered-load levels (3k, 6k,
12k, 18k, 24k QPS). It measured all six profiles for 90 saturation samples;
the 20 fixed-load/warm-up samples also completed. All 150 manifest artifacts
were independently checked for file size and SHA-256, with no missing or
mismatched artifact. The rDNS and Unbound forwarded-miss profiles used the
same QNAME workload hash within each repetition and load level.

At 3k, 12k, and 18k QPS all six profiles were lossless. At 6k, one rDNS
forwarded-miss repetition lost 237 of 89,992 queries (0.790% for that sample;
0.263% across the three repetitions); all other profiles were lossless. At
24k, authoritative UDP/TCP and rDNS cache-hit remained lossless. Unbound
cache-hit lost 972/359,986 queries (0.270%), rDNS forwarded miss lost
4,067/359,917 (1.130%), and Unbound forwarded miss lost 231/359,907 (0.064%).
All completed answers were NOERROR. The isolated losses at 6k and 24k, with
lossless samples at 12k and 18k, make the observed curve non-monotonic; these
short samples do not identify a stable saturation knee. This is one build on
one Apple M4 host, not a capacity claim, SLO, or cross-build comparison.
The resource capture also reports the rDNS container at its configured 1-GiB
memory limit during recursive saturation: 3/9 cache-hit observations at 3k
and 10/11 forwarded-miss observations at 24k reached the cap. CPU samples
reached 157.29% of the two-CPU container allocation. The next run must validate
the cgroup/resource sampling behavior and use longer samples to characterize
this pressure before treating these loss points as a stable server limit.

Manifest: `bench/results/runs/20261029T050518Z-5f02659fb022/manifest.json`,
SHA-256 `cc5f8472db26262115772790db8b8dbab81f66ab846047b1695301f99a9195b9`;
binary SHA-256
`9665608582cab045c6f1e2bab1229ea3612fc71d62d9f90ef941610ba5516191`.
P0-D remains open pending longer/repeated stable saturation characterization,
paired cross-build measurements, and a CI/release benchmark policy.

The latest exact-source gate run is clean commit
`8cce0317a3f8162315edf48de90b3186af6aaee4` at an offered 10,000 QPS. All 18
measured samples completed with zero loss and only NOERROR responses
(1,798,692 queries sent/completed). The release binary SHA-256 is
`3a2e177468c0cf9df24fca8d9e03a3fd5ee4b02637642984c7b807776711bab5`; the
manifest SHA-256 is
`929f494c854fa85e9ec1d8c91cd29e13bb434fb5378485cd7cd4532a36aa699f`. The
manifest and raw bundle are retained locally under
`bench/results/runs/20261029T025622Z-8cce0317a3f8/`; all 45 retained artifact
hashes were verified. The same harness, duration, repetitions, clients,
threads, offered QPS, miss corpus, service/load-generator CPU and memory limits,
warmup, query-file hashes, and six-profile sequence were used for the
preceding failed 10,000-QPS run. The allocator chose a different isolated
RFC 2544 subnet, and the generated configs differ only by those addresses.

This passing run follows a verified RRL defect fix: the listener had treated
RFC 2544/6815 test sources in `198.18.0.0/15` as public. Unique-QNAME benchmark
traffic therefore filled the 100,000-entry response-rate-limit table and
subsequent legitimate responses were dropped. The listener now exempts that
laboratory-only range; regression tests verify both range boundaries, repeated
requests and that over 100,000 distinct benchmark keys do not populate the
limiter state. The failed runs are retained and remain evidence of the old
build's failure.

This fixed-load result does not characterize saturation, prove capacity or an
SLO, or establish a product comparison. P0-D remains open pending controlled
saturation characterization, paired cross-build comparisons on the same
runner, and a CI/release benchmark policy.

The earlier 3,000-QPS baseline was measured on clean commit
`8083aea117b557d6b831b7b01d177bd13e82374a`; all 18 samples passed
(539,633 queries sent/completed). Its release binary SHA-256 is
`a4ab0e1f0441a034d4e516db50ee5ff9049c02f1fd35bb8b3b7014c3ec2d5995`; the
manifest SHA-256 is
`223e5377a0b3c0bf25777993223c8e8cda4985b475d48c677e017cb1f9aaf7a1`. The
manifest and raw bundle are retained locally under
`bench/results/runs/20261029T010650Z-8083aea117b5/`. The six profiles each have
three 10-second samples. Median QPS ranged from 2,987.1 to 3,000.0; median
p50/p95/p99 latency in milliseconds was:

| Profile | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Authoritative UDP | 0.043 | 0.191 | 0.543 |
| Authoritative TCP | 10.751 | 12.031 | 13.055 |
| rDNS recursive cache hit | 0.069 | 0.127 | 0.207 |
| Unbound recursive cache hit | 0.037 | 0.095 | 0.623 |
| rDNS forwarded cache miss | 0.227 | 0.487 | 0.799 |
| Unbound forwarded cache miss | 0.105 | 0.351 | 0.799 |

These are local measurements under 2-CPU/1-GiB service and load-generator
container limits on an Apple M4/16-GiB laptop, with Docker 29.8.2 ARM64, Rust
1.99.0, dnsperf 2.14.0-5, and Unbound 1.26.2. The runner sampled the rDNS
container at a maximum 24.09% CPU and 288.3 MiB memory during forwarded-miss
profiles. This fixed-load run establishes neither capacity nor saturation,
an SLO, or a product comparison. This table is historical 3,000-QPS latency
evidence and is not a paired comparison with the 10,000-QPS run above. Earlier
failed runs at 5,000, 8,000 and 10,000 QPS on commit `8e17fe2...` are retained
under their respective run directories; the 10,000-QPS failure exposed the RRL
issue fixed by `e1e9df9`. P0-D remains open as described above.

## Historical comparison and one-off capture

Historical output below is not evidence for the current build. For each new
measurement, archive the raw tool output with source, binary, configuration,
workload, and lockfile hashes using `bench/capture.py`. The capture tool does
not run the benchmark, validate DNS responses, or make a performance claim.
It refuses a dirty checkout unless `--allow-dirty` is explicitly supplied;
dirty captures are marked non-release-grade in the manifest. Use a new,
uniquely named run directory for every measurement.

Example after running a benchmark and saving its complete output to
`/tmp/dnsperf-output.txt`:

```sh
python3 bench/capture.py \
  --binary target/release/rdns \
  --config bench/rdns-bench.toml \
  --workload bench/queryfile.txt \
  --output /tmp/dnsperf-output.txt \
  --run-dir bench/results/runs/2026-10-28T120000Z-rdns-50c-01 \
  --command 'dnsperf -s 127.0.0.1 -p 5553 -d bench/queryfile.txt -c 50 -l 30 -Q 1000000' \
  --environment clients=50 \
  --environment duration=30 \
  --environment qps_cap=1000000 \
  --environment repetitions=1
```

Each run directory contains `manifest.json` and an unchanged copy of the raw
output. The manifest records the exact Git commit and dirty state, SHA-256 for
the tested binary, configuration, workload, Cargo.lock, and raw output, plus
host and Rust compiler metadata. Only the documented non-secret benchmark
settings are accepted as extra environment fields. Keep run artifacts out of
source control unless they have been reviewed for size and provenance.
Capture each repetition in its own run directory; the capture tool does not
execute repeated measurements or verify that the declared count matches them.

`bench/capture.py` remains available for preserving a one-off external run. It
does not replace the isolated harness above. Do not use the historical
public-forwarder setup as a reproducible release benchmark.

Run the capture-tool regression suite with:

```sh
python3 -m unittest bench/test_capture.py
```

<section class="section">
  <div class="container">

    <h2>Head-to-head: queries per second</h2>
    <p>Historical cached-query throughput: 10-second runs, medians of 3, both servers configured to use all 24 cores. The archived run output reports zero packet loss; no binary digest or exact tested source commit was retained. These results do not apply to the current source tree.</p>

    <div class="bench-chart">
      <div class="bench-row rdns">
        <span class="label">rDNS, 50 clients</span>
        <div class="track"><div class="bar" data-pct="100"></div></div>
        <span class="value">639,581</span>
      </div>
      <div class="bench-row unbound">
        <span class="label">Unbound, 50</span>
        <div class="track"><div class="bar" data-pct="93"></div></div>
        <span class="value">596,564</span>
      </div>

      <div class="bench-row rdns">
        <span class="label">rDNS, 100</span>
        <div class="track"><div class="bar" data-pct="97"></div></div>
        <span class="value">621,983</span>
      </div>
      <div class="bench-row unbound">
        <span class="label">Unbound, 100</span>
        <div class="track"><div class="bar" data-pct="97"></div></div>
        <span class="value">621,024</span>
      </div>

      <div class="bench-row rdns">
        <span class="label">rDNS, 200</span>
        <div class="track"><div class="bar" data-pct="95"></div></div>
        <span class="value">605,527</span>
      </div>
      <div class="bench-row unbound">
        <span class="label">Unbound, 200</span>
        <div class="track"><div class="bar" data-pct="96"></div></div>
        <span class="value">615,914</span>
      </div>

      <div class="bench-row rdns">
        <span class="label">rDNS, 500</span>
        <div class="track"><div class="bar" data-pct="88"></div></div>
        <span class="value">565,544</span>
      </div>
      <div class="bench-row unbound">
        <span class="label">Unbound, 500</span>
        <div class="track"><div class="bar" data-pct="95"></div></div>
        <span class="value">609,617</span>
      </div>
    </div>

    <h2>Average latency</h2>
    <p>Under peak load, Unbound holds a latency edge; rDNS's advantage is single-client latency (see notes).</p>
    <div class="compare-table-wrap">
      <table class="compare-table">
        <thead>
          <tr><th>Clients</th><th>rDNS</th><th>Unbound</th></tr>
        </thead>
        <tbody>
          <tr><td>50</td><td>98 µs</td><td>76 µs</td></tr>
          <tr><td>100</td><td>110 µs</td><td>70 µs</td></tr>
          <tr><td>200</td><td>107 µs</td><td>74 µs</td></tr>
          <tr><td>500</td><td>116 µs</td><td>79 µs</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="section">
  <div class="container">
    <h2>Test environment</h2>
    <div class="compare-table-wrap">
      <table class="compare-table">
        <tbody>
          <tr><th>CPU</th><td>24 cores (AMD64)</td></tr>
          <tr><th>RAM</th><td>32 GB</td></tr>
          <tr><th>OS</th><td>Linux 6.6.87 (WSL2)</td></tr>
          <tr><th>rDNS</th><td>v1.17.17, release build (LTO fat, codegen-units=1, target-cpu=native)</td></tr>
          <tr><th>Unbound</th><td>1.19, num-threads: 24, so-reuseport: yes, module-config: iterator</td></tr>
          <tr><th>Workload</th><td>100 unique queries (A, AAAA, MX, NS, TXT, NXDOMAIN), all cached</td></tr>
          <tr><th>Tool</th><td><code>dnsperf</code>, 12 sender threads, 10s runs, medians of 3</td></tr>
        </tbody>
      </table>
    </div>
    <p>Both servers configured as forwarders to 1.1.1.1 with DNSSEC disabled, logging at error-only level.</p>
  </div>
</section>

<section class="section">
  <div class="container">
    <h2>The optimization journey</h2>
    <p>rDNS started at 29,630 QPS and reached 437,434 across five rounds, then a sixth <a href="https://github.com/ZerosAndOnesLLC/rDNS/issues/86">profiling round</a> took it to ~640,000. That sixth round is the most instructive: a fair benchmark against multi-threaded Unbound showed rDNS behind, and <code>perf</code> traced ~33% of per-query CPU to allocation and SipHash. Each round is a learning artifact for any high-performance Rust networking work.</p>

    <h3>v6: kill per-query allocation and hashing (+22%)</h3>
    <p>Cache hits were paying for a throwaway <code>Vec&lt;String&gt;</code> per name-compression probe, a double SipHash on every cache key, a deep clone of the whole cache entry, and a full re-encode (with fresh compression) of a response that never changes.</p>
    <p><strong>Fix:</strong> borrow instead of allocating in the compression probe; a small inline FxHash for the cache and compression map (hashing the shard key once); <code>Arc</code>-shared cache entries; and — the biggest win — precompute each response's wire body once and memoize it on the entry, so hits just copy it and patch the TTL fields. Byte-identical output; retuned the recv-worker count too.</p>

    <h3>v1 → v2: Concurrency (+216%)</h3>
    <p>The original UDP listener processed queries sequentially. Each query blocked the socket while waiting for upstream resolution.</p>
    <p><strong>Fix:</strong> Spawn a Tokio task per incoming query. Forwarder connection pool multiplexes queries over one connected UDP socket with oneshot-channel response dispatch.</p>

    <h3>v2 → v3: Reduce allocations (−9%, better scaling)</h3>
    <p>Spawning a task per query added clone overhead and full <code>Message::decode → encode</code> round trips.</p>
    <p><strong>Fix:</strong> Sync fast-path for cache hits, authoritative answers, and RPZ blocks — inline in the recv loop. Wire-format fast parser. Direct wire encode with TTL adjustment.</p>

    <h3>v3 → v4: Faster cache (+264%)</h3>
    <p>DashMap's coarse sharding and <code>get_mut</code> write-lock-on-hit became the bottleneck.</p>
    <p><strong>Fix:</strong> Custom 256-shard cache on <code>parking_lot::RwLock</code>. Cache hits take read locks only. LTO fat, single codegen unit, target-cpu native in the release profile.</p>

    <h3>v4 → v5: Eliminate socket contention (+41%)</h3>
    <p>Multiple workers sharing one socket caused kernel-level race on the receive buffer.</p>
    <p><strong>Fix:</strong> <code>SO_REUSEPORT</code> — separate socket per worker on the same port. Kernel distributes packets by flow hash. <code>SO_RCVBUF</code> increased to 4 MB.</p>
  </div>
</section>

<section class="section">
  <div class="container">
    <h2>Reproduce it</h2>
    <pre><code># Build with native CPU optimizations
RUSTFLAGS="-C target-cpu=native" cargo build --release

# Install tools
sudo apt-get install -y dnsperf unbound

# Run the benchmark suite
bash bench/run.sh

# Or manually:
./target/release/rdns -c bench/rdns-bench.toml &
dnsperf -s 127.0.0.1 -p 5553 -d bench/queryfile.txt -c 50 -l 10 -Q 500000</code></pre>

    <h3>Notes</h3>
    <ul>
      <li>Unbound runs multi-threaded (<code>num-threads: 24</code>, <code>so-reuseport: yes</code>) — a fair all-cores-vs-all-cores test. Earlier revisions compared against single-threaded Unbound and are superseded by these numbers.</li>
      <li>Single-client throughput is lower than Unbound because <code>SO_REUSEPORT</code> distributes by flow hash — one source, one worker. Not a realistic production scenario, but it means single-client latency stays very low.</li>
      <li>Medians of 3 runs with a co-located load generator, so ±5–10% variance is expected — read the result as parity, not a precise multiplier.</li>
      <li>These benchmarks measure cached query throughput only. Cold-cache depends on upstream latency.</li>
      <li>Results vary by hardware, kernel, and system load.</li>
    </ul>
  </div>
</section>

{% include cta.html %}
