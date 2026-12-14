FROM rust:1.98-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

WORKDIR /build
# Cache third-party dependencies separately so edits to the conformance harness
# do not force a full ARM64 rebuild of the Rust dependency graph.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs
RUN cargo test --locked --all-features --bin rdns --no-run

COPY . .
RUN cargo test --locked --all-features --bin rdns \
  resolver::recursive::tests::qname_minimization_validates_and_reuses_bind_signed_intermediates \
  --no-run

ENTRYPOINT ["cargo", "test", "--locked", "--all-features", "--bin", "rdns", "resolver::recursive::tests::qname_minimization_validates_and_reuses_bind_signed_intermediates", "--", "--ignored", "--exact", "--nocapture", "--test-threads=1"]
