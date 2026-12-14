# Zone construction complexity benchmark

This release profile measures the production `Zone::new` plus repeated
`Zone::add_record` path with records prepared before timing. It exercises two
distributions: one RRset per record and 128 records per RRset. The report binds
raw sample times to the source commit, benchmark executable SHA-256, workload
SHA-256, Rust compiler, host OS/architecture, and logical CPU count.

Prediction, declared before measurement: for each profile, doubling accepted
records should keep median build-time growth below 3.0x. A global scan of all
previous records should trend toward 4.0x and fail the gate. The 3.0x threshold
allows headroom above the expected `N log N` envelope; it is a regression
screen, not a capacity SLO.

Run from a clean committed checkout with a pinned Rust toolchain and lockfile:

```sh
cargo run --locked --offline --manifest-path bench/zone-build/Cargo.toml --release -- \
  --sizes 4096,8192,16384 --repetitions 7 \
  --output bench/results/zone-build/zone-build.json
```

The default gate rejects dirty source, fewer than three measured repetitions,
non-doubling sizes, missing sizes, and any adjacent median ratio above 3.0. Use
`--allow-dirty` only for diagnostics; reports retain the dirty-tree marker and
must not be used as release evidence. Keep the complete JSON report with the
candidate evidence bundle.

The timed scope excludes database query/row decoding, DNS record parsing and
RDATA encoding. The profile does not establish PostgreSQL catalog reload time,
peak RSS at the one-million-record zone cap, worst-case allocation behavior,
or DNS serving latency. Those remain separate acceptance work.
