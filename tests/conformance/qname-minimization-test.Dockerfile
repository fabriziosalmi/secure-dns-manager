FROM rust:1.98-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

WORKDIR /build
COPY . .
RUN cargo test --locked --all-features --bin rdns \
  resolver::iterator::tests::qname_minimization_interop_learns_referrals_across_delegations \
  --no-run

ENTRYPOINT ["cargo", "test", "--locked", "--all-features", "--bin", "rdns", "resolver::iterator::tests::qname_minimization_interop_learns_referrals_across_delegations", "--", "--ignored", "--exact", "--nocapture", "--test-threads=1"]
