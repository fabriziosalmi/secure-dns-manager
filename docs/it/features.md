---
description: "Cosa coprono il server DNS, l'API di gestione e l'hardening, e i limiti di ciascuna funzionalità."
---

# Funzionalità e limiti

Questa pagina elenca ciò che fa il server e dove si ferma ciascuna funzionalità. `GET /api/v1/capabilities` riporta quali funzionalità sono attive su un server in esecuzione.

## Resolver ricorsivo

Risoluzione iterativa dai root hints (con root priming RFC 8109 all'avvio autenticato, limitato dal TTL, filtrato dai bogon e con fallback automatico), risoluzione delle catene CNAME e profondità di ricorsione configurabile. Le query iterative verso l'alto usano una minimizzazione QNAME limitata a cache fredda (RFC 9156); la modalità forwarding inoltra la domanda originale ai forwarder configurati. Con la validazione DNSSEC attiva, un nome mancante in una zona che utilizza la negazione compatta (RFC 9824) viene restituito come NXDOMAIN ai client che non richiedono dati DNSSEC. La modalità di risoluzione attiva (`iterative` o `forwarder`) è riportata da `GET /api/v1/capabilities`.

```toml
[resolver]
forwarders = []
# La validazione DNSSEC è attiva per impostazione predefinita.
dnssec = true
# La minimizzazione RFC 9156 si applica alla risoluzione iterativa.
qname_minimization = true
max_recursion_depth = 30
```

`[[resolver.forward_zones]]` invia un dominio ai propri server. Una zona privata non firmata, come Active Directory, richiede `dnssec = false` nella propria voce; vedi [Esempi di configurazione](/it/use-cases#forward-a-private-zone-to-its-own-servers). Con PostgreSQL e l'API di gestione, le forward zone possono essere modificate anche [senza riavvio](/it/api#forward-zones-mgmt-018).

### Difese contro risposte falsificate

Ogni query DNS in chiaro verso un altro server esce da una porta UDP casuale tra 1024 e 65535 con un ID casuale e include un DNS cookie quando il server di destinazione lo supporta (RFC 5452, RFC 7873). Le query identiche che arrivano insieme vengono inviate una sola volta. Quando una query riceve dieci risposte errate, è probabile che qualcuno stia provando a indovinarla: il server registra un avviso e interroga via TCP.

Due impostazioni sono dedicate agli host con altri servizi o più indirizzi:

```toml
[resolver]
# Porte UDP che le query non devono usare, perché un altro servizio su questo
# host potrebbe averne bisogno, ad esempio RADIUS o una VPN.
outgoing_avoid_ports = ["1812-1813", "51820"]
# Indirizzi di questo host da cui partono le query. Più indirizzi rendono
# ancora più difficile falsificare una risposta. Predefinito: sceglie il SO.
outgoing_addresses = ["192.0.2.53", "192.0.2.54", "2001:db8::53"]
```

Anche le porte indicate nell'impostazione Linux `net.ipv4.ip_local_reserved_ports` vengono evitate. Il firewall deve consentire le query in uscita da qualsiasi porta sorgente e un eventuale NAT davanti al server non deve rinumerare le porte in sequenza.

## Server autorevole

Serve zone da file di zona RFC 1035 o da un backend PostgreSQL. PostgreSQL `LISTEN/NOTIFY` pilota i reload a caldo delle zone senza riavvio, supportato dalla riconciliazione periodica delle revisioni come percorso di recupero.

Con `snapshot_file` impostato, un server che all'avvio non raggiunge PostgreSQL serve in sola lettura l'ultimo catalogo confermato da PostgreSQL, finché PostgreSQL non torna ([Operazioni](/it/operations#avvio-con-postgresql-irraggiungibile)).

- **Trasferimenti di zona e NOTIFY:** disattivati per impostazione predefinita; AXFR, IXFR e NOTIFY ricevono in tal caso `NOTIMP`. Con `[authoritative.transfer]` `enabled = true`, il server serve AXFR (RFC 5936) su TCP, DoT e DoQ, e IXFR (RFC 1995) da un journal limitato in memoria con fallback AXFR, verso le reti in `allow_transfer`. Invia NOTIFY (RFC 1996) a `also_notify` e lo accetta da `allow_notify`. Un secondario che non risponde a un NOTIFY viene notificato di nuovo fino a cinque volte in circa cinque minuti. TSIG (RFC 8945) supporta HMAC-SHA256, HMAC-SHA384 e HMAC-SHA512, e HMAC-SHA1 per peer legacy con `allow_hmac_sha1 = true`; `require_tsig` lo rende obbligatorio.
- **Zone secondarie:** `[[authoritative.secondary_zones]]` scarica una zona dai suoi primari con refresh SOA e AXFR o IXFR, opzionalmente con chiave TSIG. Con `allow_update_forwarding`, inoltra gli aggiornamenti dinamici della zona ai primari.
- **Aggiornamenti dinamici (RFC 2136):** accettati solo dalle reti in `allow_update`, e con una chiave TSIG consentita quando `require_tsig` o `allowed_tsig_keys` sono impostati. Richiedono `source = "database"`. I prerequisiti vengono verificati prima di qualsiasi modifica. L'aggiornamento è un'unica transazione PostgreSQL con i record modificati, il nuovo seriale SOA e un evento di audit, e la risposta viene inviata dopo il commit, quindi l'aggiornamento sopravvive ai riavvii e alle successive modifiche via API. Un aggiornamento che non può essere salvato, o la cui zona non può essere firmata online, riceve SERVFAIL e non modifica nulla. Un record di aggiornamento CNAME o DNAME in conflitto con i dati su quel nome viene ignorato mentre il resto dell'aggiornamento viene applicato. Un DNAME aggiunto sopra nomi esistenti li nasconde finché non viene rimosso (RFC 6672).
- **Firma DNSSEC:** disattivata per impostazione predefinita. Con `[authoritative.dnssec]` `enabled = true`, le zone sono firmate online con Ed25519 (algoritmo 15, predefinito), ECDSA P-256 (algoritmo 13) o RSA/SHA-256 con chiavi a 2048 bit (algoritmo 8), con negazione NSEC3 (predefinita) o NSEC. Il server pubblica CDS e CDNSKEY, oppure il segnale che chiede al parent di rimuovere i record DS ([come disattivare DNSSEC](/it/operations#turning-dnssec-off-for-a-zone)), rifirma prima della scadenza delle firme e guida i [rollover di chiave e algoritmo](/it/operations#changing-dnssec-keys): mostra il passaggio successivo e lo rifiuta finché i resolver non hanno più bisogno di ciò che viene rimosso. RSA produce risposte più grandi e richiede più tempo per firmare, e la zona viene rifirmata a ogni modifica: sceglilo solo se richiesto da un registry o un validatore. `algorithm` vale per le zone che non hanno ancora chiavi; una zona cambia algoritmo con un algorithm rollover. I record DS, DNSKEY, RRSIG, NSEC e NSEC3 pre-firmati possono essere memorizzati e serviti così come sono. Una modifica tramite API di gestione che renderebbe non firmabile una zona attiva viene rifiutata con 409 `zone_signing_failed` senza salvare nulla.

```toml
[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
```

## Trasporti cifrati

Listener per DNS over TLS (RFC 7858), DNS over HTTPS (RFC 8484, HTTP/1.1 e HTTP/2, `GET` e `POST`) e DNS over QUIC (RFC 9250), basati su `rustls` senza dipendenza da OpenSSL. Ogni listener può selezionare un certificato per server name (`sni_certs`) e ricarica i certificati su `SIGHUP` o `rdns-control reload-tls`. Il resolver può inoltrare su DoT, DoH o DoQ (`dot_forwarders`, `doh_forwarders`, `doq_forwarders`) con verifica del certificato e del nome; più trasporti globali cifrati effettuano il failover in ordine (`DoQ -> DoH -> DoT`) senza ricadere su DNS in chiaro.

```toml
[listeners.tls]
addresses = ["0.0.0.0:853"]
cert = "/etc/rdns/tls/cert.pem"
key = "/etc/rdns/tls/key.pem"
```


## Gestione: un'unica API, quattro client

Tutte e quattro le interfacce di gestione condividono un unico contratto versionato (`/api/v1`, OpenAPI 3.1 in `spec/openapi/api-v1.openapi.json`), concorrenza ottimistica con `ETag` / `If-Match` forti, retry sicuri in scrittura con `Idempotency-Key` riservato agli admin (ritenzione di 24 ore), conferma esatta del target per l'eliminazione (`confirm`) e audit log append-only su PostgreSQL concatenato con hash SHA-256:

- **API REST**: endpoint JSON autenticati con RBAC multi-token a tempo costante (ruoli `admin` e `readonly`), `POST /api/v1/cache/flush`, `POST /api/v1/diagnostics/query`, `GET /api/v1/audit/verify`, codici errore leggibili da macchina e correlazione `X-Request-Id`.
- **CLI (`rdns-admin`)**: CLI JSON scriptabile per zone, record, import, export, capabilities, health, statistiche runtime, svuotamento cache, diagnostica query e verifica di audit log e catena hash.
- **Accesso e ruoli**: gli utenti accedono alla UI web tramite un provider OpenID Connect, con ruolo sull'intero server o su singole zone ricavato dai gruppi ([configurazione](/it/operations#sign-in-with-an-identity-provider)). L'autenticazione a due fattori è gestita dal provider. LDAP e SAML non sono supportati direttamente; un provider come Keycloak funge da bridge.
- **Server MCP (`mcp/rdns_mcp.py`)**: adattatore stdio JSON-RPC con validazione rigorosa dello schema in ingresso e sicurezza di retry a singolo invio in scrittura.
- **UI web (`ui/`)**: console React + TypeScript con localizzazione inglese/italiano, pannelli per svuotamento cache e diagnostica query, gestione di tastiera e focus e verifiche automatizzate axe-core per le regole WCAG 2.2 A e AA.

## Filtraggio RPZ

Blocca, scarta, lascia passare o reindirizza domini tramite Response Policy Zones (trigger QNAME esatti e wildcard). L'avvio fallisce in modo sicuro per impostazione predefinita (`fail_closed = true`), così file di policy malformati o mancanti bloccano l'avvio invece di lasciare il server non protetto; i reload validano ogni file prima di sostituire lo stato attivo. Precedenza di matching (`precedence = "exact_first"` predefinito oppure `"first_zone"`) e override opzionali per zona (`action_override = "nxdomain" | "nodata" | "passthru" | "drop"`) sono configurabili esplicitamente.

```toml
[rpz]
fail_closed = true
precedence = "exact_first"

[[rpz.zones]]
name = "rpz.local"
file = "/etc/rdns/rpz/blocklist.rpz"
# Opzionale: action_override = "drop"
```

## EDNS

DNS cookie (RFC 7873, RFC 9018), Extended DNS Errors (RFC 8914) e TCP keepalive (RFC 7828) sono attivi per impostazione predefinita. Il resolver usa inoltre i cookie con i server interrogati via UDP e TCP; `[edns].cookies_enabled = false` li disattiva su entrambi i lati. NSID (RFC 5001) ed EDNS Client Subnet (RFC 7871) sono disattivi per impostazione predefinita. Con `[edns].ecs_enabled = true`, il server applica una validazione rigorosa delle query, inoltra ECS limitato per la privacy verso l'alto con separazione della cache e riuso dello scope e supporta risposte `A`/`AAAA` basate sulla subnet tramite `[[authoritative.ecs_views]]` opzionale.

## Cache sharded con serve-stale

Cache concorrente a 256 shard basata su `parking_lot::RwLock`. Gli hit di cache acquisiscono solo lock in lettura. Supporta negative caching (RFC 2308), limitazione superiore del TTL (i TTL ricevuti non vengono mai aumentati) e serve-stale RFC 8767.

Quando si raggiunge `max_entries` o `max_bytes`, una nuova risposta rimuove la voce più vecchia di uno shard, in tempo costante, così una cache piena continua ad accettare nomi nuovi. Con i valori predefiniti si raggiunge prima il budget di byte: una risposta con un solo record di indirizzo vale circa 1,5 KB, quindi 256 MiB ne contengono circa 180.000.

```toml
[cache]
max_entries = 1_000_000
max_bytes = 268_435_456
serve_stale = true
stale_max_ttl = 86400
stale_answer_ttl = 30
stale_response_timeout_ms = 1800
```

## Hardening di sicurezza e rate limiting

- Response Rate Limiting (RRL) sharded con rapporto di slip configurabile, aggregazione IPv4 `/24` e IPv6 `/56` ed esenzioni per sorgenti attendibili.
- Limite di stream TCP/DoT concorrenti per sorgente (`tcp_max_connections_per_ip`, aggregato per host IPv4 e prefisso IPv6 `/64`) all'interno di un budget di processo condiviso di 768 connessioni.
- Riduzione dei privilegi dopo il bind dei socket, creazione del file PID protetta da symlink tramite `O_NOFOLLOW`, avvio dei task in background dopo il drop e sandboxing per piattaforma: modalità capability Capsicum su FreeBSD; su Linux `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0` e, su kernel 5.13 e successivi, un ruleset Landlock che nega `execve` e scritture su filesystem fuori dai percorsi runtime configurati, più una denylist `seccomp-bpf` che blocca syscall ad alto rischio su x86_64/aarch64; nessun sandbox SO su macOS.
- Validazione fail-closed all'avvio per i token API (minimo 32 byte), opt-in esplicito per metriche non-loopback e lock su filesystem per singola istanza.

```toml
[security]
sandbox = true
rate_limit = 1000

[server]
user = "rdns"
group = "rdns"
```

## Osservabilità e CLI di controllo

- Endpoint Prometheus `/metrics` a cardinalità limitata (solo `GET` e `HEAD`; `405` per altri metodi).
- Query logging opt-in con redazione (`query_log = false` per impostazione predefinita, redazione client IPv4 `/24` e IPv6 `/48`, file di log `0600` accessibile solo al proprietario, ritenzione limitata).
- CLI di controllo su Unix socket locale (`rdns-control stats`, `flush-cache`, `flush-name`).

## Confini architetturali

I confini delle dipendenze tra moduli sono verificati in CI tramite `scripts/check_architecture_boundaries.py` (`ARCH-005`):

| Dominio | Percorsi | Dipendenze vietate |
|---|---|---|
| Primitive di protocollo | `src/protocol/` | `api`, `auth`, `resolver`, `listener`, `rpz`, `cache`, `control`, `metrics`, `ui`, `mcp`, `sqlx`, `postgres` |
| DNSSEC | `src/dnssec/` | `api`, `auth`, `listener`, `control`, `metrics`, `ui`, `mcp`, `sqlx`, `postgres` |
| Cache e RPZ | `src/cache/`, `src/rpz/` | `api`, `auth`, `listener`, `control`, `ui`, `mcp`, `sqlx`, `postgres` |
| Resolver ricorsivo | `src/resolver/` | `api`, `control`, `ui`, `mcp`, `sqlx`, `postgres` |
| Listener di query | `src/listener/` | `auth::database`, `sqlx`, `postgres` (il percorso query risponde esclusivamente dalla memoria) |
| Core autorevole | `src/auth/{zone,zone_parser,zone_tree,engine,catalog}.rs` | `api`, `resolver`, `listener`, `control`, `ui`, `mcp`, `sqlx`, `postgres` (persistenza isolata in `src/auth/database.rs`) |
| Client di gestione | `src/bin/rdns_admin.rs`, `mcp/rdns_mcp.py`, `ui/src/` | Driver PostgreSQL diretti o connessioni `postgres://` (solo API REST) |
