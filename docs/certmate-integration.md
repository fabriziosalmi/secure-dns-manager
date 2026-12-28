---
description: "Issue, renew and deploy TLS certificates for the DoT, DoH and DoQ listeners, and reload them without a restart."
---

# TLS certificates for DoT, DoH and DoQ

Use [CertMate](https://github.com/fabriziosalmi/certmate) to issue, renew, and deploy TLS certificates for the **DoT (RFC 7858)**, **DoH (RFC 8484)**, and **DoQ (RFC 9250)** listeners, and reload them without restarting the server. CertMate is a certificate manager by the same author; any tool that writes PEM files works the same way.

## How reloads work

- `rdns` supports per-hostname TLS SNI certificate selection (`sni_certs`) on `[listeners.tls]`, `[listeners.doh]`, and `[listeners.doq]` with exact hostnames and single-label wildcards (`*.example.com`, RFC 6125).
- On `SIGHUP` (or `rdns-control reload-tls`), each listener (DoT, DoH, DoQ) independently re-reads its default certificate and every configured `sni_certs` entry, validates `notBefore` and `notAfter` on every leaf certificate, and swaps atomically per listener. If any renewed certificate for a listener is missing, corrupt, or expired, that listener fails closed and keeps serving its last-known-good certificates.
- Reads remain permitted under Linux Landlock confinement (`[security].sandbox = true`), so `SIGHUP` certificate reloads keep working without restarting `rdns`.

## 1. Multi-cert SNI configuration

Configure a default certificate/key pair plus optional `sni_certs` entries pointing to the PEM paths deployed by CertMate:

```toml
[listeners.tls]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"

[[listeners.tls.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"

[[listeners.tls.sni_certs]]
server_name = "*.resolver.example.com"
cert = "/etc/rdns/certs/resolver.example.com/fullchain.pem"
key = "/etc/rdns/certs/resolver.example.com/privkey.pem"

[listeners.doh]
addresses = ["0.0.0.0:443", "[::]:443"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"
path = "/dns-query"

[[listeners.doh.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"

[listeners.doq]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"

[[listeners.doq.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"
```

Ensure private keys are readable only by root and the `rdns` service group (`0640 root:rdns`).

## 2. Atomic deploy hook after CertMate renewal

Write renewed files to a temporary path and rename atomically into place so `rdns` never observes a half-written PEM file, then trigger `SIGHUP`:

```bash
#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:?usage: deploy-rdns-cert.sh <domain> <fullchain.pem> <privkey.pem>}"
SRC_CERT="${2:?missing fullchain path}"
SRC_KEY="${3:?missing privkey path}"
DEST_DIR="/etc/rdns/certs/${DOMAIN}"

install -d -m 0750 -o root -g rdns "$DEST_DIR"
install -m 0644 -o root -g rdns "$SRC_CERT" "${DEST_DIR}/fullchain.pem.new"
install -m 0640 -o root -g rdns "$SRC_KEY" "${DEST_DIR}/privkey.pem.new"
mv -f "${DEST_DIR}/fullchain.pem.new" "${DEST_DIR}/fullchain.pem"
mv -f "${DEST_DIR}/privkey.pem.new" "${DEST_DIR}/privkey.pem"

# Trigger atomic validation and hot reload across DoT, DoH, and DoQ.
systemctl reload rdns || kill -HUP "$(cat /var/run/rdns/rdns.pid)"
```

## 3. Verification

Confirm the expected leaf certificate is served per SNI hostname without dropping existing connections:

```bash
# Exact SNI match (DoT)
openssl s_client -connect 127.0.0.1:853 -servername dns.example.com -alpn dot </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -dates

# Prometheus earliest-expiry metric for the DoT listener (default and DoT sni_certs; needs [metrics] enabled = true)
curl -fsS http://127.0.0.1:9153/metrics | grep rdns_dot_cert_not_after_timestamp_seconds
```

When using `[[resolver.dot_forwarders]]`, `[[resolver.doh_forwarders]]`, or `[[resolver.doq_forwarders]]` against a private CertMate CA, point `ca_file` at the exported CA bundle PEM.
