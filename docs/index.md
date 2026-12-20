---
layout: home
title: Secure DNS Manager
titleTemplate: Enterprise Rust DNS Platform
description: Enterprise authoritative and recursive DNS platform in Rust (built on rDNS) with a PostgreSQL control plane, REST/CLI/MCP/React UI parity, hash-chained audit logging, and SLSA-attested releases.
---

<HomeLanding>
<template #install>

::: code-group

```sh [Docker Compose]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
# Set 32-byte random secrets for POSTGRES_PASSWORD, RDNS_MIGRATE_PASSWORD,
# RDNS_APP_PASSWORD and RDNS_API_TOKEN

docker compose up --build -d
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

```sh [GHCR OCI Images]
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:2.7.3
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:2.7.3
```

```sh [Linux (systemd)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager
cargo build --release --locked

sudo install -Dm755 target/release/rdns /usr/local/bin/rdns
sudo install -Dm755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -Dm755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -Dm644 rdns.toml.example /etc/rdns/rdns.toml
sudo install -Dm644 dist/rdns.service /etc/systemd/system/rdns.service

sudo useradd -r -s /usr/sbin/nologin rdns
sudo systemctl daemon-reload && sudo systemctl enable --now rdns
```

```sh [Cargo]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager
cargo install --path . --locked
```

:::

</template>
</HomeLanding>
