# Installation

Secure DNS Manager builds on the `rDNS` Rust DNS engine (`rdns`, `rdns-control`, and `rdns-admin` binaries) and ships as pre-built Linux `x86_64`/`aarch64` release archives, multi-arch GHCR OCI images, a hardened Kubernetes Helm chart, and a Docker Compose stack with PostgreSQL and the React UI.

## Quick Start

::: code-group

```sh [Docker Compose]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
# Uncomment and set 32-byte random secrets for POSTGRES_PASSWORD and RDNS_API_TOKEN

docker compose up --build -d

# Verify DNS on loopback and UI on http://127.0.0.1:8081
dig @127.0.0.1 example.com
```

```sh [Kubernetes (Helm)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

# Create an external Secret containing RDNS_DATABASE_URL and RDNS_API_TOKEN
kubectl create secret generic rdns-secrets \
  --from-literal=RDNS_DATABASE_URL='postgres://...' \
  --from-literal=RDNS_API_TOKEN="$(openssl rand -hex 32)"

helm upgrade --install secure-dns-manager ./deploy/helm/rdns \
  --set existingSecret=rdns-secrets
```

```sh [Release Binaries (GHCR / GitHub)]
# Download verified Linux archives, CycloneDX SBOMs, and SHA256SUMS from:
# https://github.com/fabriziosalmi/secure-dns-manager/releases

# Or pull signed multi-arch OCI images from GHCR:
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:1.22.0
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:1.22.0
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
sudo systemctl daemon-reload
sudo systemctl enable --now rdns

# Verify
dig @127.0.0.1 example.com
sudo systemctl status rdns
rdns-control stats
```

```sh [FreeBSD (rc.d)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo build --release --locked

sudo install -m 755 target/release/rdns /usr/local/bin/rdns
sudo install -m 755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -m 755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -m 644 rdns.toml.example /usr/local/etc/rdns/rdns.toml
sudo install -m 755 dist/rdns.rc /usr/local/etc/rc.d/rdns

sudo sysrc rdns_enable=YES
sudo service rdns start
```

```sh [Cargo]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo install --path . --locked
```

:::

FreeBSD builds enter Capsicum capability mode automatically when `security.sandbox = true`.

## Minimal Configuration

Copy `rdns.toml.example` and adjust for your deployment profile. Example forwarder configuration:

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
