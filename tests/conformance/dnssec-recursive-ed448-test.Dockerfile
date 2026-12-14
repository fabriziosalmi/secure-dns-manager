FROM rust:1.98-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

WORKDIR /build
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    /bin/bash -euo pipefail -c ' \
      cargo test --locked --all-features --bin rdns \
        resolver::recursive::tests::qname_minimization_validates_and_reuses_bind_signed_intermediates \
        --no-run > /tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }; \
      cat /tmp/build.log; \
      binary="$(sed -n "s/^  Executable unittests .* (\\(.*\\))$/\\1/p" /tmp/build.log | head -n 1)"; \
      test -x "$binary"; \
      cp "$binary" /usr/local/bin/rdns-dnssec-test'

ENTRYPOINT ["/usr/local/bin/rdns-dnssec-test", "resolver::recursive::tests::qname_minimization_validates_and_reuses_bind_signed_intermediates", "--ignored", "--exact", "--nocapture", "--test-threads=1"]
