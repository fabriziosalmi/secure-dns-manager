# Benchmarks

## Official Dedicated Linux Baseline (v1.18.0 / `6cd9eb4`, 18/18 Lossless)

Measured via `.github/workflows/benchmark.yml` (run `#49536193880`, `--reject-developer-host`, `--profile-set all`, `--duration 10`, `--repetitions 3`, 32 clients, 2 sender threads, 3,000 QPS offered cap) on an isolated Docker RFC 2544 network (`2 vCPU`, `1 GiB RAM` per container) running on GitHub-hosted Linux `ubuntu-24.04` (`x86_64`, kernel `7.0.0-1018-aws`):

- **Source provenance:** clean commit `6cd9eb43bf0bce9db6f6dac52b2fbec0201080c3` (`git_dirty: false`)
- **Binary SHA-256:** `0cb5cf7861d7f073262c029201ffe0283b61c954b93aa9e65d184e404d4333fa`
- **`Cargo.lock` SHA-256:** `2d59556d2ac77def6b055b94784b1e95510821d7971109933359aaa5937ee7d8`
- **Status:** `passed` (**18/18 lossless samples**, 0 failures, 100% `NOERROR`)
- **Memory peaks (`VmHWM` / cgroup):** `authority` `16,192 KiB` (`15.8 MiB`, cgroup `12.9 MiB`); `resolver` peak `145,868 KiB` (`142.4 MiB`, cgroup `139.7 MiB`).

| Profile / Target | Completed QPS (median) | `qps_stdev` | p50 (ms) | p95 (ms) | p99 (ms) | Lossless |
|---|---:|---:|---:|---:|---:|:---:|
| `authoritative-udp` (`rdns`) | 2,999.99 | 0.0006 | 0.044 | 0.067 | 0.087 | 3 / 3 |
| `authoritative-tcp` (`rdns`) | 3,000.00 | 0.0296 | 0.043 | 0.069 | 0.077 | 3 / 3 |
| `recursive-cache-hit` (`rdns`) | 3,000.00 | 0.0008 | 0.038 | 0.058 | 0.075 | 3 / 3 |
| `recursive-cache-hit` (`Unbound`) | 2,999.99 | 0.0052 | 0.036 | 0.051 | 0.063 | 3 / 3 |
| `recursive-miss-fwd` (`rdns`) | 2,999.99 | 0.0100 | 0.131 | 0.195 | 0.303 | 3 / 3 |
| `recursive-miss-fwd` (`Unbound`) | 2,999.99 | 0.0014 | 0.089 | 0.143 | 0.255 | 3 / 3 |

## DNS/TCP Low-Latency Framing (`TCP_NODELAY` + Single-Write Coalescing)

Measured with `bench/reproducible/run.py` on an isolated Docker network (`authoritative-tcp`, 3,000 QPS offered cap, 3 x 10s repetitions, 32 clients, 2 threads):

| Metric (`authoritative-tcp`) | Before (`1e79c2e`, laptop) | After (`f2730fd`, laptop) | Dedicated Linux (`6cd9eb4`) |
|---|---|---|---|
| p50 latency | 10.751 ms | 0.211 ms (-98.0%, 51x) | **0.043 ms** (250x faster) |
| p95 latency | 12.031 ms | 2.367 ms | **0.069 ms** |
| p99 latency | 12.799 ms | 2.367 ms (rep2) | **0.077 ms** |
| Completed QPS median | 2,988.07 QPS | 2,999.88 QPS (`qps_stdev = 0.040`) | **3,000.00 QPS** (`qps_stdev = 0.030`, 0% loss) |

Root cause: `src/listener/tcp.rs` and `src/listener/tls.rs` previously left `TCP_NODELAY` disabled and issued two separate writes per RFC 7766 DNS message (2-byte length prefix, then payload), triggering Nagle + Delayed ACK stalls (~10 ms/query). Coalescing prefix and payload into one write and enabling `TCP_NODELAY` eliminated the stall.

Note: developer-machine runs are not release SLOs; see `PERF-004` and `PERF-005` in `SPECS.md`.

## Reproducible In-Container Benchmark

The versioned harness in `bench/reproducible` builds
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

## Historical Cached-Query Comparison (rDNS v1.17.17)

Archived results compare rDNS v1.17.17 with Unbound 1.19 on the same 24-core AMD64 Linux host (10-second runs, medians of 3, cached workload). Because the binary digest and exact source commit were not retained, these numbers are historical context and do not establish current-build performance.

### Throughput (QPS) and Average Latency

| Clients | rDNS QPS | Unbound QPS | rDNS Avg Latency | Unbound Avg Latency |
|---|---|---|---|---|
| 50 | 639,581 | 596,564 | 98 us | 76 us |
| 100 | 621,983 | 621,024 | 110 us | 70 us |
| 200 | 605,527 | 615,914 | 107 us | 74 us |
| 500 | 565,544 | 609,617 | 116 us | 79 us |

### Historical Environment

- **CPU / RAM / OS**: 24 cores (AMD64), 32 GB RAM, Linux 6.6.87 (WSL2)
- **rDNS**: v1.17.17, release build (`LTO fat`, `codegen-units=1`, `target-cpu=native`)
- **Unbound**: 1.19 (`num-threads: 24`, `so-reuseport: yes`, `module-config: iterator`)
- **Workload / Tool**: 100 unique cached queries (A, AAAA, MX, NS, TXT, NXDOMAIN); `dnsperf`, 12 sender threads, 10s runs, medians of 3

### Historical Optimization Notes

- **v1 -> v2 (+216%)**: Tokio task per query with multiplexed upstream UDP socket.
- **v2 -> v3**: Sync fast-path for cache hits, authoritative answers, and RPZ blocks with direct wire encode and TTL patching.
- **v3 -> v4 (+264%)**: 256-shard cache on `parking_lot::RwLock` (read locks only on hits).
- **v4 -> v5 (+41%)**: `SO_REUSEPORT` per-worker sockets with 4 MB `SO_RCVBUF`.
- **v5 -> v6 (+22%, [upstream issue #86](https://github.com/ZerosAndOnesLLC/rDNS/issues/86))**: Borrowed name-compression probes, inline FxHash, `Arc`-shared cache entries, and memoized wire bodies.
