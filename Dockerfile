FROM rust:1.98-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS builder

WORKDIR /build
COPY . .

RUN cargo build --release --locked

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# ca-certificates intentionally tracks Debian trixie security updates inside the
# @sha256-pinned base image so root trust stores never stay pinned to revoked CAs.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -s /usr/sbin/nologin rdns \
    && mkdir -p /etc/rdns/zones /var/run/rdns \
    && chown rdns:rdns /var/run/rdns

COPY --from=builder /build/target/release/rdns /usr/local/bin/rdns
COPY --from=builder /build/target/release/rdns-control /usr/local/bin/rdns-control
COPY --from=builder /build/target/release/rdns-admin /usr/local/bin/rdns-admin
COPY rdns.toml.example /etc/rdns/rdns.toml

ENV RDNS_LOCK_PATH=/var/run/rdns/rdns.lock

EXPOSE 53/udp 53/tcp 853/tcp 9153/tcp 8080/tcp

USER rdns
ENTRYPOINT ["/usr/local/bin/rdns"]
CMD ["-c", "/etc/rdns/rdns.toml"]
