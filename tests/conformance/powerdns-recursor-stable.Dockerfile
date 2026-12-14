# Stable PowerDNS Recursor test runtime. The base manifest, package version,
# repository channel, and signing-key fingerprint are pinned intentionally.
FROM debian:trixie@sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308

ARG DEBIAN_FRONTEND=noninteractive
ARG POWERDNS_RECURSOR_VERSION=5.4.9-1pdns.debian13

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
    && install -d /etc/apt/keyrings \
    && curl -fsSL https://repo.powerdns.com/FD380FBB-pub.asc -o /tmp/pdns.asc \
    && fingerprint="$(gpg --show-keys --with-colons /tmp/pdns.asc | awk -F: '$1 == "fpr" { print $10; exit }')" \
    && test "$fingerprint" = "9FAAA5577E8FCF62093D036C1B0C6205FD380FBB" \
    && install -m 0644 /tmp/pdns.asc /etc/apt/keyrings/pdns.asc \
    && echo 'deb [signed-by=/etc/apt/keyrings/pdns.asc] http://repo.powerdns.com/debian trixie-rec-54 main' > /etc/apt/sources.list.d/pdns.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "pdns-recursor=${POWERDNS_RECURSOR_VERSION}" \
    && pdns_recursor --version | grep -F 'PowerDNS Recursor 5.4.9' \
    && rm -rf /var/lib/apt/lists/* /tmp/pdns.asc

EXPOSE 5053/udp 5053/tcp
ENTRYPOINT ["pdns_recursor", "--daemon=no", "--config-dir=/etc/powerdns"]
