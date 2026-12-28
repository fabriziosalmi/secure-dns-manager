---
description: "Installa Secure DNS Manager con Docker Compose, Helm, archivi di release, systemd, FreeBSD o da sorgenti, e prepara i ruoli PostgreSQL."
---

# Installazione

Secure DNS Manager distribuisce tre binari, `rdns` (il server DNS), `rdns-control` (socket di controllo locale) e `rdns-admin` (client API), come archivi di release Linux `x86_64`/`aarch64` precompilati, immagini OCI multi-arch su GHCR, un chart Helm hardening-ready per Kubernetes e uno stack Docker Compose con PostgreSQL e la UI React.

## Avvio rapido

::: code-group

```sh [Docker Compose]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
# Decommenta e imposta segreti casuali da 32 byte per POSTGRES_PASSWORD,
# RDNS_MIGRATE_PASSWORD, RDNS_APP_PASSWORD e RDNS_API_TOKEN

docker compose up --build -d

# Verifica il DNS su loopback e la UI su http://127.0.0.1:8081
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

```sh [Release Binaries (GHCR / GitHub)]
# Scarica gli archivi Linux, gli SBOM CycloneDX e SHA256SUMS da:
# https://github.com/fabriziosalmi/secure-dns-manager/releases

# Oppure scarica le immagini OCI multi-arch da GHCR:
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:5.3.0
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:5.3.0

# Ogni archivio, SHA256SUMS e immagine ha una attestazione di provenienza SLSA:
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify SHA256SUMS --owner fabriziosalmi
gh attestation verify oci://ghcr.io/fabriziosalmi/secure-dns-manager/rdns:5.3.0 --owner fabriziosalmi
```

```sh [Linux (systemd)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

# Compilazione (Rust 1.98 consigliato, in linea con il Dockerfile)
cargo build --release --locked

# Installa binari, configurazione e unit file
sudo install -Dm755 target/release/rdns /usr/local/bin/rdns
sudo install -Dm755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -Dm755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -Dm644 rdns.toml.example /etc/rdns/rdns.toml
sudo install -Dm644 dist/rdns.service /etc/systemd/system/rdns.service

sudo useradd -r -s /usr/sbin/nologin rdns

# Solo modalità autorevole con PostgreSQL: prepara i ruoli e applica
# le migrazioni prima di ogni avvio di un nuovo binario (vedi Guida operativa)
#   psql as superuser -f deploy/db-init.sql
#   RDNS_MIGRATE_DATABASE_URL=... rdns --migrate-only

sudo systemctl daemon-reload
sudo systemctl enable --now rdns

# Verifica
dig @127.0.0.1 example.com
sudo systemctl status rdns
sudo rdns-control stats
```

```sh [FreeBSD (rc.d)]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo build --release --locked

# dist/rdns.rc avvia /usr/local/sbin/rdns
sudo install -m 755 target/release/rdns /usr/local/sbin/rdns
sudo install -m 755 target/release/rdns-control /usr/local/bin/rdns-control
sudo install -m 755 target/release/rdns-admin /usr/local/bin/rdns-admin
sudo install -d -m 755 /usr/local/etc/rdns
sudo install -m 644 rdns.toml.example /usr/local/etc/rdns/rdns.toml
sudo install -m 755 dist/rdns.rc /usr/local/etc/rc.d/rdns

# rdns si avvia come root, esegue il bind delle porte e poi passa all'utente
# e gruppo indicati in rdns.toml; rifiuta di rimanere root se l'utente manca
sudo pw useradd rdns -d /nonexistent -s /usr/sbin/nologin -c "rdns DNS server"

# Solo modalità autorevole con PostgreSQL: esegui prima deploy/db-init.sql e
# rdns --migrate-only (vedi Guida operativa)
sudo sysrc rdns_enable=YES
sudo service rdns start
```

```sh [Cargo]
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cargo install --path . --locked
```

:::

## HTTPS per la UI web

Il file Compose di base pubblica la UI in HTTP semplice solo su `127.0.0.1`. Per aprirla da altre macchine, metti HTTPS davanti, perché il browser invia il token API con ogni richiesta. Aggiungi a `.env`:

```sh
RDNS_UI_HOST=dns.example.com   # nome o indirizzo IP digitato nel browser
RDNS_UI_BIND=10.0.0.53         # indirizzo di questo host; predefinito 127.0.0.1
RDNS_UI_TLS=internal           # vedi la tabella
```

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml up --build -d
```

Poi apri `https://dns.example.com`. Passa entrambe le opzioni `-f` a ogni successivo comando `docker compose`.

| `RDNS_UI_TLS` | Certificato | Cosa serve fare |
| --- | --- | --- |
| `internal` (predefinito) | Da una CA creata da Caddy per questo host | Installare quella CA come attendibile su ogni client |
| `you@example.com` | Da una CA pubblica tramite ACME, rinnovato automaticamente | Avere un nome pubblico e la porta 443 raggiungibile da Internet |
| `/certs/fullchain.pem /certs/privkey.pem` | I tuoi file, in `./certs` | Impostare root come proprietario della chiave; dopo il rinnovo eseguire `restart https` |

Per `internal`, esporta il certificato CA e importalo sui client:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml \
  cp https:/data/caddy/pki/authorities/local/root.crt rdns-ui-ca.crt
```

La porta 80 non è pubblicata, quindi `http://` non effettua reindirizzamenti. Chiunque possa raggiungere la porta 443 vede la pagina di accesso: limitane l'accesso alla rete di gestione tramite firewall.

Le build FreeBSD attivano automaticamente la modalità capability di Capsicum quando `security.sandbox = true`.

## Configurazione minima

Genera una configurazione iniziale validata con `rdns init` (oppure `rdns init --interactive`), o copia `rdns.toml.example`. Profili disponibili: `homelab`, `resolver`, `authoritative`, `enterprise`. Verifica lo stato in qualsiasi momento con `rdns doctor -c rdns.toml`.

## Template per l'ecosistema

Manifest hardened pronti per il deploy (`read_only`, `cap_drop: ALL`, `no-new-privileges`, tag immagine fissati):

- **Portainer**: [`deploy/portainer/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/portainer/docker-compose.yml)
- **CasaOS**: [`deploy/casaos/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/casaos/docker-compose.yml)
- **Coolify**: [`deploy/coolify/docker-compose.yml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/coolify/docker-compose.yml)
- **cloud-init** (VM Ubuntu/Debian con verifica SHA-256): [`deploy/cloud-init/rdns.yaml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/cloud-init/rdns.yaml)

Esempio di configurazione forwarder:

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

Valida qualsiasi file di configurazione prima di avviare il demone:

```sh
./target/release/rdns -c /etc/rdns/rdns.toml --check-config
```

Consulta la [Guida operativa](/it/operations) per metriche, query log, token RBAC e checklist di hardening per la produzione.
