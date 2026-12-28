---
layout: home
markdownStyles: false
title: Secure DNS Manager
titleTemplate: Server DNS in Rust con un'unica API di gestione
description: Server DNS autoritativo e ricorsivo in Rust, gestito tramite un'unica REST API, con CLI, adattatore MCP, web UI e audit log con catena di hash.
---

<HomeLanding>
<template #install>

::: code-group

```sh [Docker Compose]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
# Imposta segreti casuali da 32 byte per POSTGRES_PASSWORD, RDNS_MIGRATE_PASSWORD,
# RDNS_APP_PASSWORD e RDNS_API_TOKEN

docker compose up --build -d
dig @127.0.0.1 example.com
```

```sh [Kubernetes (Helm)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

# Prepara prima i ruoli: psql come superuser -f deploy/db-init.sql
kubectl create secret generic rdns-secrets \
  --from-literal=RDNS_DATABASE_URL='postgres://rdns_app:...@db:5432/rdns' \
  --from-literal=RDNS_API_TOKEN="$(openssl rand -hex 32)"
kubectl create secret generic rdns-migrate-secrets \
  --from-literal=RDNS_MIGRATE_DATABASE_URL='postgres://rdns_migrate:...@db:5432/rdns'

helm upgrade --install secure-dns-manager ./deploy/helm/rdns \
  --set existingSecret=rdns-secrets \
  --set migrations.existingSecret=rdns-migrate-secrets
```

```sh [Immagini OCI GHCR]
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:5.3.0
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:5.3.0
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
