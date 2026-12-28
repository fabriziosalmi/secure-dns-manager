---
description: "Install Secure DNS Manager with Docker Compose, Helm, release archives, systemd, FreeBSD or from source, and prepare the PostgreSQL roles."
---

# Installation

Secure DNS Manager ships three binaries, `rdns` (the DNS server), `rdns-control` (local control socket) and `rdns-admin` (API client), as pre-built Linux `x86_64`/`aarch64` release archives, multi-arch GHCR OCI images, a hardened Kubernetes Helm chart, and a Docker Compose stack with PostgreSQL and the React UI.

## Quick start

::: code-group

```sh [Docker Compose]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
# Uncomment and set 32-byte random secrets for POSTGRES_PASSWORD,
# RDNS_MIGRATE_PASSWORD, RDNS_APP_PASSWORD and RDNS_API_TOKEN

docker compose up --build -d

# Verify DNS on loopback and UI on http://127.0.0.1:8081
dig @127.0.0.1 example.com
```

```sh [Kubernetes (Helm)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

# Prepare the roles first: psql as superuser -f deploy/db-init.sql
kubectl create secret generic rdns-secrets \
  --from-literal=RDNS_DATABASE_URL='postgres://rdns_app:...@db:5432/rdns' \
  --from-literal=RDNS_API_TOKEN="$(openssl rand -hex 32)"
kubectl create secret generic rdns-migrate-secrets \
  --from-literal=RDNS_MIGRATE_DATABASE_URL='postgres://rdns_migrate:...@db:5432/rdns'

helm upgrade --install secure-dns-manager ./deploy/helm/rdns \
  --set existingSecret=rdns-secrets \
  --set migrations.existingSecret=rdns-migrate-secrets
```

```sh [Release Binaries (GHCR / GitHub)]
# Download the Linux archives, CycloneDX SBOMs and SHA256SUMS from:
# https://github.com/fabriziosalmi/secure-dns-manager/releases

# Or pull the multi-arch OCI images from GHCR:
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:5.2.0
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:5.2.0

# Each archive, SHA256SUMS and image has a SLSA build provenance attestation:
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify SHA256SUMS --owner fabriziosalmi
gh attestation verify oci://ghcr.io/fabriziosalmi/secure-dns-manager/rdns:5.2.0 --owner fabriziosalmi
```

```sh [Linux (systemd)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

# Build (Rust 1.98 recommended, matching Dockerfile)
cargo build --release --locked

# Install binaries, config, and unit file
sudo install -Dm755 target/release/rdns /usr/local/bin/rdns
sudo install -Dm755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -Dm755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -Dm644 rdns.toml.example /etc/rdns/rdns.toml
sudo install -Dm644 dist/rdns.service /etc/systemd/system/rdns.service

sudo useradd -r -s /usr/sbin/nologin rdns

# PostgreSQL-backed authoritative mode only: prepare the roles and apply
# migrations before every start of a new binary (see the Operations Guide)
#   psql as superuser -f deploy/db-init.sql
#   RDNS_MIGRATE_DATABASE_URL=... rdns --migrate-only

sudo systemctl daemon-reload
sudo systemctl enable --now rdns

# Verify
dig @127.0.0.1 example.com
sudo systemctl status rdns
sudo rdns-control stats
```

```sh [FreeBSD (rc.d)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo build --release --locked

# dist/rdns.rc starts /usr/local/sbin/rdns
sudo install -m 755 target/release/rdns /usr/local/sbin/rdns
sudo install -m 755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -m 755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -d -m 755 /usr/local/etc/rdns
sudo install -m 644 rdns.toml.example /usr/local/etc/rdns/rdns.toml
sudo install -m 755 dist/rdns.rc /usr/local/etc/rc.d/rdns

# rdns starts as root, binds its ports, then drops to the user and group in
# rdns.toml; it refuses to keep running as root if that user is missing
sudo pw useradd rdns -d /nonexistent -s /usr/sbin/nologin -c "rdns DNS server"

# PostgreSQL-backed authoritative mode only: run deploy/db-init.sql and
# rdns --migrate-only first (see the Operations Guide)
sudo sysrc rdns_enable=YES
sudo service rdns start
```

```sh [Cargo]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo install --path . --locked
```

:::

## HTTPS for the web UI

The base Compose file publishes the UI over plain HTTP on `127.0.0.1` only. To open it from other machines, put HTTPS in front, because the browser sends the API token with every request. Add to `.env`:

```sh
RDNS_UI_HOST=dns.example.com   # name or IP address you type in the browser
RDNS_UI_BIND=10.0.0.53         # address of this host; default 127.0.0.1
RDNS_UI_TLS=internal           # see the table
```

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml up --build -d
```

Then open `https://dns.example.com`. Pass both `-f` options to every later `docker compose` command.

| `RDNS_UI_TLS` | Certificate | You need to |
| --- | --- | --- |
| `internal` (default) | From a CA that Caddy creates for this host | Trust that CA on each client |
| `you@example.com` | From a public CA through ACME, renewed automatically | Have a public name and port 443 reachable from the internet |
| `/certs/fullchain.pem /certs/privkey.pem` | Your own files, in `./certs` | Make root the owner of the key; after renewing, run `restart https` |

For `internal`, export the CA certificate and import it on the clients:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml \
  cp https:/data/caddy/pki/authorities/local/root.crt rdns-ui-ca.crt
```

Port 80 is not published, so `http://` does not redirect. Everyone who can reach port 443 sees the sign-in page: limit it to your management network with a firewall.

FreeBSD builds enter Capsicum capability mode automatically when `security.sandbox = true`.

## Minimal configuration

Generate a validated starter config with `rdns init` (or `rdns init --interactive`), or copy `rdns.toml.example`. Profiles: `homelab`, `resolver`, `authoritative`, `enterprise`. Verify readiness anytime with `rdns doctor -c rdns.toml`.

## Ecosystem templates

Ready-to-deploy hardened manifests (`read_only`, `cap_drop: ALL`, `no-new-privileges`, pinned image tags):

- **Portainer**: [`deploy/portainer/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/portainer/docker-compose.yml)
- **CasaOS**: [`deploy/casaos/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/casaos/docker-compose.yml)
- **Coolify**: [`deploy/coolify/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/coolify/docker-compose.yml)
- **cloud-init** (Ubuntu/Debian VM with SHA-256 verification): [`deploy/cloud-init/rdns.yaml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/cloud-init/rdns.yaml)

Example forwarder configuration:

```toml
[server]
mode = "resolver"

[listeners]
udp = ["127.0.0.1:53", "[::1]:53"]
tcp = ["127.0.0.1:53", "[::1]:53"]

[resolver]
forwarders = ["1.1.1.1", "9.9.9.9"]
dnssec = true
qname_minimization = true

[cache]
max_entries = 1_000_000
max_bytes = 268_435_456
serve_stale = true
```

Validate any configuration file before starting the daemon:

```sh
./target/release/rdns -c /etc/rdns/rdns.toml --check-config
```

See the [Operations Guide](/operations) for metrics, query logging, RBAC tokens, and production hardening checklists.
