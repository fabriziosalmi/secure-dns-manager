# Coverage-guided fuzzing

This standalone cargo-fuzz package exercises production DNS wire decoding and
master-file parsing without enabling the server's default PostgreSQL feature.
The committed corpus contains one valid DNS query, a minimal valid zone, a
zone with every UI-advertised record type, and a valid include child. Generated
entries, crash artifacts, and coverage output are ignored.

## Prerequisites

- Rust nightly (the LibFuzzer sanitizer instrumentation requires nightly)
- [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)

Install with `rustup toolchain install nightly` and `cargo install cargo-fuzz`.
Run commands from the repository root. If your stable toolchain is the default,
put the nightly toolchain's `bin` directory first in `PATH` so `cargo fuzz`
uses its matching `rustc` and `cargo`.

## Targets

- `dns_message`: decodes arbitrary wire bytes; if decoding succeeds, encodes
  the message and decodes the output again.
- `zone_file`: sends valid UTF-8 input through the production zone parser with
  the fixed origin `fuzz.invalid`.
- `zone_file_include`: writes arbitrary bytes as a child `$INCLUDE` file under
  a uniquely created temporary directory, then parses the parent zone through
  the production file-backed parser. The directory is removed after each input.

Run a bounded, reproducible smoke pass for each target:

```sh
cargo fuzz run dns_message -- -runs=100000 -seed=20261028 -max_len=4096 -timeout=5 -rss_limit_mb=1024
cargo fuzz run zone_file -- -runs=100000 -seed=20261028 -max_len=4096 -timeout=5 -rss_limit_mb=1024
cargo fuzz run zone_file_include -- -runs=10000 -seed=20261028 -max_len=4096 -timeout=5 -rss_limit_mb=1024
```

These limits make a local smoke run repeatable and bounded; they are not a
substitute for sustained fuzzing, corpus review, sanitizer coverage analysis,
CI execution, or interoperability testing. A clean run only means that no
crash was found in that run's explored inputs. Preserve minimized regression
inputs in the matching `fuzz/corpus/<target>/` directory when a defect is
fixed; do not commit the generated corpus wholesale.
