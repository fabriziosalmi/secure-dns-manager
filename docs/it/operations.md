---
description: "Gestione operativa di Secure DNS Manager: operazioni per interfaccia, metriche, logging, ruoli e migrazioni del database e checklist di hardening."
---

# Operazioni di gestione e parità tra interfacce

Questa matrice descrive il contratto di gestione implementato. Distingue le operazioni che condividono il backend REST dalle funzioni specifiche del singolo client e dalle funzionalità previste che non esistono ancora. Una riga segnata come implementata non implica che tutti i client siano stati testati insieme contro un database live temporaneo.

## Matrice delle funzionalità

| Funzionalità | API REST | Web UI | `rdns-admin` | MCP | Limite attuale |
|---|---|---|---|---|---|
| Capacità | `GET /api/v1/capabilities` | Riepilogo stato/capacità | `capabilities` | `dns_capabilities` | Riporta versioni server/schema API e stato di listener/upstream per trasporto, senza segreti |
| Health check | `GET /api/v1/health` (richiede Bearer token) | Pagina di stato e indicatore nella barra laterale | `health` (richiede Bearer token) | `dns_api_health` (richiede Bearer token) | Stato autenticato di processo, database, disponibilità dei listener, sincronizzazione zone e avvisi configurati |
| Elenco zone | `GET /api/v1/zones` | Ricerca per nome, filtro stato, colonne nome e stato ordinabili | `zones list` (`--sort`) | `dns_list_zones` (`sort`) | Include zone attive e inattive, metadati di sincronizzazione `load_state` e paginazione a cursore vincolata a ordinamento e filtri |
| Lettura di una zona/SOA | `GET /api/v1/zones/{zone}` | Dettaglio zona | `zones get` | `dns_get_zone` | Include revisione, `load_state` ed ETag strong |
| Creazione zona | `POST /api/v1/zones` | Form; crea una bozza inattiva | `zones create`; crea una bozza inattiva | `dns_create_zone`; crea una bozza inattiva | Richiede ruolo admin; l'attivazione richiede un record NS attivo all'apex |
| Aggiornamento SOA o stato attivo della zona | `PATCH /api/v1/zones/{zone}` | Form e azioni attiva/disattiva | `zones update` | `dns_update_zone` | Richiede ruolo admin ed ETag corrente |
| Eliminazione zona | `DELETE /api/v1/zones/{zone}` | Conferma con nome esatto della zona | `zones delete`; conferma esplicita | `dns_delete_zone`; conferma con nome esatto | Richiede ruolo admin ed ETag corrente; elimina in cascata i record |
| Elenco record di zona | `GET /api/v1/zones/{zone}/records` | Ricerca, filtri tipo/classe/stato, colonne nome, tipo, TTL e stato ordinabili | `records list` (`--sort`) | `dns_list_records` (`sort`) | Paginazione a cursore vincolata a ordinamento, filtri e revisione zona ([Paginazione](/it/api#pagination)); la risposta include l'ETag della zona padre |
| Lettura di un record per ID | `GET /api/v1/zones/{zone}/records/{record_id}` | Caricamento dettaglio/modifica record | `records get` | `dns_get_record` | Restituisce un record e l'ETag corrente della zona padre sotto share lock di zona |
| Creazione record | `POST /api/v1/zones/{zone}/records` | Form sensibile al tipo, casella stato attivo, feedback di validazione | `records create --active true\|false` (predefinito true) | `dns_create_record` con `active` opzionale (predefinito true) | Richiede ruolo admin ed ETag corrente; le zone gestite sono solo IN |
| Aggiornamento record | `PUT /api/v1/zones/{zone}/records/{record_id}` | Form di modifica | `records update` | `dns_update_record` | Richiede ruolo admin ed ETag corrente |
| Eliminazione record | `DELETE /api/v1/zones/{zone}/records/{record_id}` | Conferma con nome esatto del record | `records delete`; conferma esplicita | `dns_delete_record`; conferma ID | Richiede ruolo admin ed ETag corrente |
| Esportazione zona (JSON v1) | `GET /api/v1/zones/{zone}/export` | Download esportazione canonica JSON v1 | `zones export` | `dns_export_zone` | Lettura snapshot sotto `REPEATABLE READ, READ ONLY`; limite risposta 1 MiB |
| Anteprima/applicazione importazione zona (JSON v1) | `POST /api/v1/imports/validate`, `POST /api/v1/imports` | Flusso di revisione/applicazione importazione | `zones import validate`, `zones import apply --preview-id` | `dns_validate_import`, `dns_start_import` | L'anteprima è in sola lettura (`readonly` o `admin`); l'applicazione richiede `admin`, `X-Import-Plan` e `If-Match`/`If-None-Match` (max 1 MiB, 10.000 record) |
| Conversione file di zona BIND | `POST /api/v1/imports/convert` | Pagina Import, selezionando un file di zona | `zones import convert` | `dns_convert_zone_file` | Sola lettura (`readonly` o `admin`); restituisce il documento JSON v1 per anteprima/applicazione importazione ([grammatica](/it/api#bind-zone-file-import)) |
| Statistiche di runtime | `GET /api/v1/runtime/stats` | Vista telemetria stato/runtime | `stats --runtime` | `dns_runtime_stats` | Snapshot versionato con `boot_id`, `started_at_unix_ms`, contatori cache e UDP. Inventario server/zona e contatori query: `GET /api/v1/stats` e `GET /api/v1/zones/{zone}/stats` (`rdns-admin stats`, `stats --zone`) |
| Eventi di audit | `GET /api/v1/audit` | Pagina log di audit con filtri zona/attore/azione e paginazione a cursore | `audit list` (`--zone`, `--actor`, `--action`, `--limit`, `--cursor`, `--all`) | `dns_list_audit_events` | Tabella PostgreSQL `audit_events` append-only scritta in transazione sulle mutazioni; sola lettura su tutte e quattro le interfacce |
| Utente corrente e sessioni di accesso | `GET` e `DELETE /api/v1/auth/session`, `GET /api/v1/auth/sessions`, `DELETE /api/v1/auth/sessions/{session_id}` | Nome nella barra laterale, disconnessione, sessioni aperte in Impostazioni | `auth whoami`, `auth sessions`, `auth revoke` | `dns_whoami`, `dns_list_sessions`, `dns_revoke_session` | Terminare la sessione di un'altra persona richiede il ruolo admin sul server ([regole](/it/api#sign-in-with-an-identity-provider-sec-015)) |
| Accesso con identity provider | `GET /api/v1/auth/methods`, `POST /api/v1/auth/oidc/start`, `POST /api/v1/auth/oidc/complete` | Pagina di accesso e avviso sessione scaduta | Non applicabile | Non applicabile | Richiede un browser e un utente umano; CLI e MCP usano token configurati |
| Tema e lingua | Non applicabile | Sistema/chiaro/scuro e italiano/inglese | Non applicabile | Non applicabile | Preferenze locali del browser, non impostazioni del server |
| Demo in sola lettura | Non applicabile | Sì | Non applicabile | Non applicabile | Dati sintetici; nessuna scrittura in rete; non costituisce evidenza di operatività live |
| Svuotamento cache | `POST /api/v1/cache/flush` | Pagina Analytics | `cache flush` | `dns_flush_cache` | Solo admin e tracciato in audit; svuota l'intera cache ricorsiva o un singolo nome |
| Importazioni asincrone | `POST /api/v1/imports?async=true`, `GET /api/v1/jobs`, `GET` e `DELETE /api/v1/jobs/{job_id}` | Pagina Import | `jobs list`, `jobs get`, `jobs cancel` | `dns_list_jobs`, `dns_get_job`, `dns_cancel_job` | L'annullamento non revoca un job di cui è già stato eseguito il commit |
| Impostazioni di runtime | `GET` e `PATCH /api/v1/settings` | Pagina Impostazioni | `settings get`, `settings set` | `dns_get_settings`, `dns_update_settings` | Solo admin per le modifiche; i segreti vengono segnalati come impostati o non impostati, mai restituiti |
| Zone di forward | `GET /api/v1/forward-zones`, `PUT` e `DELETE /api/v1/forward-zones/{zone}` | Pagina Forward zones | `forward-zones list`, `set`, `delete` | `dns_list_forward_zones`, `dns_set_forward_zone`, `dns_delete_forward_zone` | Richiede ruolo admin ed ETag della collezione per le modifiche; attive senza riavvio, con svuotamento della cache ([regole](/it/api#forward-zones-mgmt-018)) |

## Regole di scrittura condivise

- L'API REST è responsabile della persistenza e della validazione. La UI, la CLI e gli adapter MCP non si connettono direttamente a PostgreSQL.
- Ogni route eccetto le tre route di accesso richiede autenticazione Bearer; ogni route restituisce un header di correlazione `X-Request-Id`. I token hanno un ruolo (`admin` o `readonly`): i token `readonly` possono chiamare route `GET`/`HEAD`, `POST /api/v1/imports/convert` e `POST /api/v1/imports/validate`, mentre tutte le route di modifica richiedono `admin` (altrimenti HTTP 403).
- Ogni mutazione confermata inserisce una riga append-only in `audit_events` di PostgreSQL (`outcome = "committed"`) all'interno della stessa transazione; le scritture sottoposte a rollback non lasciano voci di audit orfane. I tentativi RBAC negati da parte di utenti `readonly` autenticati vengono salvati con `outcome = "denied"` (`action = "auth.denied"`), e i rifiuti 401 non autenticati emettono log strutturati `rdns::audit`. Token Bearer, password e campi RDATA grezzi vengono oscurati per impostazione predefinita prima della memorizzazione o del logging (`SEC-007`).

## Osservabilità, metriche e policy di query logging

### Metriche Prometheus (`OPS-001`, `OPS-002`)

Quando `[metrics].enabled = true`, il server espone il formato testuale Prometheus (`0.0.4`) su `GET` e `HEAD /metrics` (rifiutando gli altri metodi con HTTP 405 `Allow: GET, HEAD`). Il binding su interfacce non di loopback richiede esplicitamente `[metrics].allow_unauthenticated_network = true`.

| Famiglia metrica | Tipo | Unità | Etichette limitate |
|---|---|---|---|
| `rdns_queries_total` | counter | queries | `transport` (`udp`,`tcp`,`dot`,`doh`,`doq`), `rcode` (`NOERROR`,`FORMERR`,`SERVFAIL`,`NXDOMAIN`,`NOTIMP`,`REFUSED`,`BADVERS`,`OTHER`) |
| `rdns_query_path_total` | counter | queries | `path` (`authoritative`,`cache_hit`,`recursive`,`rpz`,`refused_acl`,`rate_limited`,`rrl_slipped`,`rrl_dropped`,`malformed`) |
| `rdns_query_duration_seconds` | histogram | seconds | `transport`, `le` (10 bucket fissi + `+Inf`) |
| `rdns_cache_{entries,max_entries,estimated_bytes,max_estimated_bytes}` | gauge | entries / bytes | nessuna |
| `rdns_cache_{hits,misses,insertions,admission_rejections,evictions}_total` | counter | events | nessuna |
| `rdns_udp_{inflight_rejections,resolution_timeouts}_total` | counter | queries | nessuna |
| `rdns_dnssec_validations_total` | counter | validations | `outcome` (`secure`,`insecure`,`bogus`,`indeterminate`) |
| `rdns_upstream_errors_total` | counter | errors | `kind` (`timeout`,`io_error`,`servfail`) |
| `rdns_stream_connections_active` / `rdns_stream_rejections_total` | gauge / counter | connections | `transport` (`tcp`,`dot`,`doh`,`doq`), `scope` (`listener`,`process`,`per_source`) |
| `rdns_dot_tls_handshakes_total` | counter | handshakes | `result` |
| `rdns_dot_cert_not_after_timestamp_seconds` | gauge | unix seconds | nessuna (scadenza foglia DoT più vicina tra predefinito e `sni_certs`) |
| `rdns_rpz_action_hits_total` | counter | hits | `action` |
| `rdns_notify_dropped_total` | counter | notifications | nessuna |
| `rdns_info` | gauge | constant `1` | `version` |
| `rdns_reloads_total` / `rdns_last_reload_timestamp_seconds` | counter / gauge | reloads / unix seconds | `component` (`rpz`,`tls`,`zones`), `result` (`ok`,`error`) |
| `rdns_rpz_zone_rules` / `rdns_rpz_zone_hits_total` | gauge / counter | rules / hits | `zone` (solo nomi delle zone RPZ configurate) |
| `rdns_dns_cookie_requests_total` | counter | queries | `result` (`malformed`,`client_only`,`invalid`,`valid`); query con cookie DNS, senza aggiornamenti dinamici e trasferimenti di zona TCP |
| `rdns_dns_badcookie_responses_total` | counter | responses | nessuna |
| `rdns_process_start_time_seconds` | gauge | unix seconds | nessuna |

Le metriche non allegano mai come etichette IP dei client, QNAME arbitrari, RDATA, token Bearer o altri valori controllati dall'utente.

### Policy di logging a livello di query (`OPS-002`)

- **Opt-in per impostazione predefinita**: `[logging].query_log = false`.
- **Oscurato per impostazione predefinita**: `[logging].query_log_redact = true` maschera le sorgenti IPv4 a `/24`, le sorgenti IPv6 a `/48`, omette le porte sorgente effimere e rimuove le etichette di sottodominio lasciando solo il suffisso finale di due etichette (`*.example.com.`, oppure `<redacted>` per query root o a singola etichetta).
- **Controllo degli accessi**: impostando `[logging].query_log_file` viene aperto un log query JSONL dedicato con permessi `0600` solo per il proprietario su Unix, isolando i log delle query dai normali log operativi stdout/stderr. Quando si scrive su stdout/journald, gli operatori devono limitare l'accesso in lettura al journal/unit al gruppo di servizio `rdns`.
- **Policy di conservazione**: `[logging].query_log_retention_days` (predefinito `7`, valido `1..=365`) dichiara la finestra massima di conservazione applicata da `logrotate` sull'host (`rotate <N>`, `daily`, `compress`, `create 0600 rdns rdns`) o da `systemd-journald` (`MaxRetentionSec=<N>day`).

### Riconciliazione statistiche dashboard e semantica di riavvio (`OPS-004`)

`GET /api/v1/runtime/stats` legge le stesse istanze atomiche `CacheStore` e `MetricsRegistry` che alimentano `/metrics` di Prometheus. Ogni risposta include `boot_id` (univoco per avvio del processo), `started_at_unix_ms` (corrispondente a `rdns_process_start_time_seconds`) e `sampled_at_unix_ms`. I contatori sono cumulativi dall'avvio del processo e si azzerano al riavvio; la UI Analytics mostra `boot_id` e `started_at_unix_ms` e visualizza un avviso esplicito di reset dei contatori ogni volta che `boot_id` cambia tra un polling e l'altro.
- Una nuova zona è una bozza inattiva. Prima dell'attivazione necessita di almeno un record IN NS attivo all'apex.
- Ogni mutazione di una zona esistente, comprese le mutazioni dei record, richiede l'ETag strong corrente di quella zona. Le precondizioni mancanti restituiscono HTTP 428; le precondizioni obsolete restituiscono HTTP 412 senza applicare la scrittura.
- I tipi di record esposti dalla UI e dall'API di gestione sono elencati in [`ui/src/lib/recordTypes.ts`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/ui/src/lib/recordTypes.ts). Alcuni tipi dispongono di editor di presentazione strutturati; altri usano RDATA RFC 3597 `\\# length hex` preservando il codice tipo registrato. L'input numerico `TYPE####` è accettato come dati RFC 3597 per i codici 1-127 e 256-65534; i tipi query/meta (128-255), OPT/41, 0 e 65535 vengono rifiutati. Questo elenco è un sottoinsieme supportato del registro IANA. Il supporto alla gestione dei record DNSSEC non implica che ogni operazione DNSSEC o percorso di validazione sia completo.
- Ricerca, filtro e ordinamento avvengono sul server per ogni interfaccia. La UI invia i parametri `q`, `type`, `class`, `active` e `sort` dell'API, mostra le righe nell'ordine restituito dall'API e legge le pagine successive tramite il cursore API; non filtra né ordina localmente.

## Evidenze di verifica e limiti

Le seguenti suite coprono parti di questa matrice:

| Evidenza | Comando o artefatto | Cosa copre | Cosa non dimostra |
|---|---|---|---|
| Test Rust | `cargo test --all-features` | Validazione API, invarianti di zona, costruzione argomenti/richieste CLI, DNS wire e unit test del resolver | Usabilità del browser o un limite di recupero per perdita di notifiche PostgreSQL |
| Test UI | `cd ui && npm test` | Comportamento ETag del client API, modalità demo, contratto dei tipi di record, impostazioni lingua/tema | CRUD UI autenticato contro un database live |
| Integrazione cross-surface | `tests/parity/run.sh` | REST, `rdns-admin`, MCP stdio, UI browser autenticata, risposte UDP autoritative selezionate, recupero da notifiche PostgreSQL perse, riconnessione backend del listener e preservazione last-known-good dopo caricamento di zona malformata; le osservazioni di propagazione locale hanno un limite di test di nove secondi | Copertura esaustiva di ogni tipo di record/caso RFC, concorrenza, SLA di propagazione in produzione o comportamento TCP/TLS |
| Test MCP | `python3 -m unittest discover -s mcp -p 'test*.py' -v` | Protocollo MCP, adapter HTTP e comportamento di sicurezza | Comportamento live a meno che non sia configurata la suite live esplicitamente abilitata |
| Integrazione API/wire | `python3 tests/conformance/dns_api_and_wire.py`; `tests/conformance/negative_soa_ttl_wire.py` (incluso in `tests/parity/run.sh`) | CRUD REST autenticato e risposte DNS UDP/TCP selezionate; il gate dedicato AUTH-002 verifica i TTL SOA negativi autoritativi in caso di discrepanza tra TTL SOA e MINIMUM | Parità completa UI/CLI/MCP o tutti i casi RFC DNS |

Il runner di parità stampa le evidenze per interfaccia relative alla fixture testata e rimuove le risorse Compose temporanee all'uscita. L'ambiente di runtime esatto, la revisione testata e l'output devono accompagnare l'accettazione della release; questa matrice campionata non sostituisce i gate di rilascio più ampi in [`SPECS.md`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/SPECS.md).

Il limite di propagazione è indicato nel [riferimento API](/it/api): entro 2 secondi su un database locale o in LAN. Uno snapshot del database non valido lascia invariata la risposta valida precedente.

## Ruoli e migrazioni del database

Il database utilizza tre ruoli PostgreSQL. Il processo server non applica mai migrazioni e non possiede mai privilegi DDL.

| Ruolo | Segreto | Usato da | Privilegi |
| --- | --- | --- | --- |
| Superuser di bootstrap (`POSTGRES_USER`, `rdns` in Compose) | `POSTGRES_PASSWORD` | Solo `deploy/db-init.sql` | Superuser; nessun servizio di runtime lo detiene |
| `rdns_migrate` | `RDNS_MIGRATE_PASSWORD` (`RDNS_MIGRATE_DATABASE_URL`) | `rdns --migrate-only` | Proprietario di ogni oggetto nello schema `public`; `USAGE, CREATE` sullo schema `public`; `CONNECT` sul database |
| `rdns_app` | `RDNS_APP_PASSWORD` (`RDNS_DATABASE_URL`) | il server `rdns` | `SELECT, INSERT, UPDATE, DELETE` sulle tabelle dati; `SELECT, INSERT` su `audit_events`; `SELECT` su `_sqlx_migrations`; `USAGE, SELECT, UPDATE` sulle sequenze; nessun `CREATE`, nessuna tabella temporanea, nessuna appartenenza ad altri ruoli |

Entrambi i ruoli sono `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. `PUBLIC` non possiede alcun diritto sul database e nessun `CREATE` sullo schema `public`.

La traccia di audit è append-only su due livelli: `rdns_app` non ha diritti di `UPDATE`, `DELETE` o `TRUNCATE` su `audit_events` e, non essendo proprietario, non può disabilitarne i trigger; i trigger rifiutano `UPDATE`, `DELETE` e `TRUNCATE` persino per il proprietario. Un superuser può comunque modificare qualsiasi tabella: mantenere le credenziali di bootstrap fuori da ogni servizio di runtime.

**Ordine per ogni deploy e aggiornamento:**

1. Eseguire `deploy/db-init.sql` con `psql` come superuser di bootstrap. È idempotente: crea i ruoli mancanti, ne reimposta attributi e password, rimuove qualsiasi appartenenza ad altri ruoli, trasferisce la proprietà degli oggetti esistenti a `rdns_migrate` e imposta i privilegi indicati sopra, così un database creato con il vecchio layout a singolo ruolo viene aggiornato sul posto e i diritti aggiunti manualmente vengono revocati. Le password vengono lette dall'ambiente tramite `\getenv`, mai dalla riga di comando:

   ```sh
   RDNS_APP_PASSWORD=... RDNS_MIGRATE_PASSWORD=... \
     psql -h <host> -U <superuser> -d rdns -v ON_ERROR_STOP=1 -f deploy/db-init.sql
   ```

   Impostare le variabili dal proprio secret manager o da un file di proprietà di root con permessi 0600 invece di digitarle in una shell.
2. Eseguire `RDNS_MIGRATE_DATABASE_URL=postgres://rdns_migrate:...@<host>:5432/rdns rdns --migrate-only`. Legge solo `RDNS_MIGRATE_DATABASE_URL` (non il file TOML), applica le migrazioni in sospeso, stampa `Database migrations applied successfully` ed esce con 0; in caso di errore esce con codice diverso da zero oscurando gli URL del database. Una seconda esecuzione è una no-op.
3. Avviare `rdns` con `RDNS_DATABASE_URL` per `rdns_app`. Prima che qualsiasi listener si metta in ascolto, confronta le migrazioni incorporate con `_sqlx_migrations` ed esce con codice diverso da zero, indicando `rdns --migrate-only` e `RDNS_MIGRATE_DATABASE_URL`, se una migrazione è in sospeso, fallita o ha un checksum diverso. Rifiuta inoltre uno schema più recente del binario (una versione applicata non incorporata), ad esempio dopo un rollback del binario.

Docker Compose esegue questi passaggi come servizi one-shot `db-init` e `rdns-migrate`; `rdns` si avvia solo dopo che entrambi hanno terminato con successo. Il chart Helm esegue il passaggio 2 come Job hook `pre-install,pre-upgrade` da `migrations.existingSecret`; il passaggio 1 richiede accesso superuser al database esterno e rimane un'attività dell'operatore. Per systemd e FreeBSD rc.d, eseguire i passaggi 1 e 2 prima di `systemctl start rdns` o `service rdns start`, e di nuovo prima di avviare un binario aggiornato.

### Rollback di un aggiornamento

Le migrazioni non hanno script di ritorno, e il server rifiuta uno schema più recente del suo binario (passaggio 3). Tornare a una release precedente significa quindi tornare al database com'era prima dell'aggiornamento:

1. Prima di ogni aggiornamento, eseguire il backup del database con `deploy/scripts/backup-postgres.sh`, e dei file DNSSEC se la firma o il tracciamento RFC 5011 sono attivi ([Backup e ripristino](/it/backup-restore)). Annotare il digest dell'immagine o l'archivio di rilascio in esecuzione.
2. Per il rollback, fermare `rdns`, ripristinare quel backup in un database vuoto con `deploy/scripts/restore-postgres.sh`, eseguirvi `deploy/db-init.sql` e avviare contro di esso l'immagine o il binario annotati. Non eseguire mai `rdns --migrate-only` della release più recente sul database ripristinato.
3. Le modifiche registrate dopo il backup non sono incluse: vanno rifatte dopo il rollback.

### Avvio con PostgreSQL irraggiungibile

Senza altre impostazioni, un server che all'avvio non raggiunge PostgreSQL esce con un codice diverso da zero. Con un file di snapshot parte invece dall'ultimo catalogo confermato da PostgreSQL:

```toml
[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
snapshot_file = "/var/lib/rdns/catalog.snapshot.json"
snapshot_max_age_secs = 604800   # 60..=31536000, predefinito 7 giorni
```

- **Cosa contiene il file.** Le righe salvate di ogni zona che il server serve da PostgreSQL, alla revisione caricata, e le forward zone salvate. Nessuna credenziale, token o chiave DNSSEC. Formato `secure-dns-manager.catalog-snapshot` v1: JSON con un checksum SHA-256 del contenuto.
- **Quando viene scritto.** Entro 30 secondi da una modifica del catalogo servito o delle forward zone, e almeno una volta all'ora finché PostgreSQL continua a confermare il catalogo. Ogni scrittura crea un file nuovo con permessi 0600 nella stessa cartella, lo sincronizza, lo rinomina sopra il vecchio e sincronizza la cartella: dopo un crash resta il file vecchio o quello nuovo. La cartella deve essere scrivibile dall'utente del servizio; con `[security] sandbox = true` viene aggiunta ai percorsi scrivibili.
- **Quando viene usato.** Solo se all'avvio la connessione fallisce perché PostgreSQL non è raggiungibile: connessione rifiutata, chiusa o scaduta, oppure PostgreSQL risponde con SQLSTATE di classe 08 o da 57P01 a 57P03. Un login rifiutato, un errore TLS, un database mancante, una migrazione in sospeso o fallita, o uno schema più recente del binario fermano l'avvio come senza snapshot. Lo stesso vale per un file con checksum errato, di un altro formato, o confermato l'ultima volta da più di `snapshot_max_age_secs`.
- **Mentre lo serve.** Le zone vengono caricate con gli stessi controlli usati per PostgreSQL, e firmate di nuovo con le chiavi in `key_directory` se la firma online è attiva. Le forward zone del file sono in vigore prima che qualsiasi listener risponda. `GET /api/v1/health` risponde 503 con `"database": "unavailable"`, `zone_sync.catalog_source = "snapshot"` e `zone_sync.snapshot_confirmed_at_unix_ms`. Ogni altra richiesta API riceve 503 `database_unavailable` dopo l'autenticazione, e gli aggiornamenti RFC 2136 ricevono SERVFAIL. Le impostazioni runtime salvate vengono applicate quando PostgreSQL torna.
- **Ripristino.** Il server riprova PostgreSQL dopo 1, 2, 4 e più secondi, con al massimo 30 secondi tra un tentativo e l'altro. Quando si connette verifica le migrazioni, applica le forward zone salvate e riconcilia il catalogo, poi segue PostgreSQL come dopo un avvio normale e accetta di nuovo le scritture. Se la verifica dello schema fallisce, continua a servire il file, rifiuta le scritture e registra il motivo a livello error a ogni tentativo.
- Il file è la copia di ciò che serve un singolo server. Va tenuto su un disco locale, uno per server. Non è un backup: vedi [Backup e ripristino](/it/backup-restore).

## Accesso con identity provider

Registrare un client presso il provider, di tipo *web* o *confidential*, con il flusso authorization code e questo redirect URI: l'indirizzo pubblico della UI web seguito da `/login/callback`. Poi aggiungere a `rdns.toml`:

```toml
[api.oidc]
issuer = "https://id.example.com/realms/ops"
client_id = "secure-dns-manager"
client_secret_env = "RDNS_OIDC_CLIENT_SECRET"
redirect_uri = "https://dns.example.com/login/callback"
display_name = "Example ID"          # the name on the button

# Everyone in this group administers the whole server.
[[api.oidc.roles]]
group = "dns-admins"
role = "admin"

# This group changes one zone and sees no other.
[[api.oidc.roles]]
group = "web-team"
role = "admin"
zones = ["shop.example.com"]
```

Inserire il segreto nell'ambiente di `rdns`, non nel file, e riavviare. Una persona che non appartiene a nessuno dei gruppi non può accedere.

| Impostazione | Predefinito | Significato |
|---|---|---|
| `issuer` | obbligatorio | L'issuer esattamente come riportato in `/.well-known/openid-configuration` del provider, incluso lo `/` finale se presente |
| `client_secret_env` | nessuno | Senza di esso, il server opera come client pubblico protetto solo da PKCE |
| `scopes` | `["profile", "email"]` | Richiesti in aggiunta a `openid`; alcuni provider richiedono `groups` qui |
| `groups_claim` | `groups` | Il claim con i gruppi dell'utente, nell'ID token o nella risposta userinfo |
| `username_claim` | `preferred_username` | Il nome nel log di audit. È un'etichetta: la sessione appartiene all'ID utente del provider |
| `session_minutes` | `480` | Da 5 a 1440. Limita anche per quanto tempo un gruppo rimosso mantiene il proprio ruolo |
| `ca_file` | CA di sistema | Bundle PEM per un provider dietro una CA privata |

Note:

- **La UI richiede HTTPS** (o `localhost`): i browser offrono lo SHA-256 necessario a PKCE solo in quel contesto. Anche l'issuer deve essere `https`, eccetto su loopback.
- **Risoluzione dei nomi.** `rdns` raggiunge il provider tramite il resolver del sistema operativo. Se questo coincide con `rdns` stesso, mantenere il nome del provider in una zona o in un forwarder che funzioni senza accesso autenticato.
- **Keycloak** non invia i gruppi per impostazione predefinita: aggiungere un mapper *Group Membership* con nome claim `groups` e *Full group path* disattivato, oppure scrivere i gruppi con il carattere `/` iniziale.
- **Authelia** richiede `scopes = ["profile", "email", "groups"]`.
- **Microsoft Entra ID** invia gli object ID dei gruppi, quindi usare quelli come `group`. Per un utente in più di 200 gruppi omette il claim e l'accesso viene rifiutato: limitare il claim ai gruppi assegnati all'applicazione, oppure usare i ruoli applicativi con `groups_claim = "roles"`.
- **Mantenere un token admin configurato.** Funziona anche quando il provider non è raggiungibile.
- Per rimuovere subito qualcuno, disabilitare l'account sul provider, poi terminare le sessioni aperte (`rdns-admin auth sessions`, `rdns-admin auth revoke <id>`). La disconnessione qui non chiude la sessione presso il provider.

## Modifica del segreto dei cookie DNS

Senza `[edns].cookie_secret` il server genera il proprio segreto e lo sostituisce entro un giorno, quindi non c'è nulla da fare.

I server che rispondono sullo stesso indirizzo, come un gruppo anycast, devono condividere lo stesso segreto configurato, che non viene mai sostituito automaticamente. RFC 7873 richiede di cambiarlo almeno ogni 36 giorni. Eseguire l'operazione in tre passaggi, in modo che ogni server accetti i cookie degli altri durante l'intero processo (RFC 9018 §5). `[edns]` viene letto solo all'avvio: riavviare ogni server a ogni passaggio.

1. Su ogni server, mantenere `cookie_secret` e impostare `cookie_previous_secret` al **nuovo** segreto (`openssl rand -hex 16`).
2. Quando tutti i server lo hanno ricevuto, scambiare i due valori su ogni server.
3. Almeno un'ora dopo l'ultimo riavvio del passaggio 2, rimuovere `cookie_previous_secret` ovunque.

## Modifica delle chiavi DNSSEC

Per una zona firmata da `rdns`, una nuova chiave o un nuovo algoritmo richiede diversi passaggi (RFC 6781 §4.1), perché i resolver conservano i record precedenti per il relativo TTL. Ogni passaggio è un'azione nel pannello DNSSEC della zona nella UI, nell'API, nella CLI o in MCP:

```bash
rdns-admin zones dnssec example.com
rdns-admin zones dnssec-action example.com --action start_ksk_rollover
```

Il primo comando, e la risposta di ogni azione, contiene `next_steps`: quale azione viene dopo e a partire da quando (`not_before_unix`). Un'azione eseguita troppo presto viene rifiutata con 409 `dnssec_step_too_early`.

| Modifica | Azioni, in ordine |
|---|---|
| Chiave di firma di zona (ZSK) | `prepublish_zsk`, `activate_zsk`, `purge_retired` |
| Chiave di firma delle chiavi (KSK) | `start_ksk_rollover`, nuovo record DS nella zona padre, `ds_published`, `finish_ksk_rollover --keep-key-tag <new>` |
| Algoritmo | `start_algorithm_rollover --algorithm <new>`, `advance_algorithm_rollover`, nuovo record DS nella zona padre, `ds_published`, `advance_algorithm_rollover`, `advance_algorithm_rollover` |

**Il record DS.** Il server indica per ogni record DS cosa deve fare la zona padre: `publish`, `wait` o `remove`. Sostituire i record DS presso il registrar solo quando il nuovo indica `publish`. Una zona padre che legge CDS o CDNSKEY lo fa autonomamente: questi record cambiano al termine dell'attesa, entro un'ora (`resign` lo fa subito). Il server non interroga la zona padre. Eseguire `ds_published` solo quando ogni server della zona padre espone il nuovo record DS e non più il vecchio:

```bash
for ns in $(dig +short NS com); do dig +short @"$ns" DS example.com; done
```

**I tempi di attesa** seguono i TTL della zona e tre impostazioni di `[authoritative.dnssec]`. Impostarle prima del primo rollover:

- `propagation_delay_secs` (3600): il tempo necessario affinché ogni server secondario riceva una nuova versione della zona. Se NOTIFY non raggiunge un secondario, può arrivare fino al tempo di refresh del record SOA.
- `parent_ds_ttl` (86400): il TTL dei record DS nella zona padre.
- `parent_propagation_delay_secs` (3600): come il primo parametro, ma per la zona padre.

**Algoritmo.** Durante il cambio la zona ha due firme per ogni record set, quindi le risposte e i trasferimenti di zona sono più grandi. `cancel_algorithm_rollover` riporta indietro finché il nuovo record DS può essere nella zona padre. Impostare anche `algorithm` nel file di configurazione, per le zone che ricevono le prime chiavi in seguito. Una release precedente a questa non può leggere il file delle chiavi di una zona nel mezzo di un cambio di algoritmo.

**Chiave compromessa.** `--force` salta le attese e la conferma del record DS. I resolver validanti possono quindi fallire per la zona finché le loro cache non scadono. Per una KSK compromessa, non rimuovere la vecchia chiave prima che la zona padre abbia il record DS della nuova: la versione della zona dell'attaccante sarebbe valida, mentre la propria no (RFC 6781 §4.2.1). Per una zona senza record DS nella zona padre, `--force` al posto di `ds_published` è innocuo.

**Trust anchor.** I resolver che hanno la KSK della zona come trust anchor configurato necessitano della nuova chiave prima di `finish_ksk_rollover`, o degli ultimi due passaggi di un cambio di algoritmo. `rdns` non imposta il flag REVOKE (RFC 5011) sulla vecchia chiave.

Mantenere i TTL della zona sotto `resign_before_expiry_secs` (3 giorni): una firma che scade in cache porta con sé il proprio record. In caso contrario il server registra un avviso.

## Disattivazione di DNSSEC per una zona

Una zona che smette di essere firmata mentre la zona padre conserva ancora i suoi record DS fallisce la validazione ovunque, quindi i record DS vanno rimossi per primi. Se la zona padre o il registrar legge CDS o CDNSKEY (RFC 7344, RFC 8078), la zona può farne richiesta:

1. Aggiungere il record `CDS 0 0 0 0` all'apex della zona, nella UI, tramite API, nel file di zona o con un aggiornamento dinamico. `CDNSKEY 0 3 0 0` ha lo stesso effetto. Il signer online pubblica quindi entrambi i segnali, firmati dalla KSK, al posto dei record delle proprie chiavi, anche con `publish_cds = false`.
2. Attendere finché la zona padre non pubblica più i record DS, poi attendere il TTL che avevano. La zona rimane firmata per tutto questo tempo. Se la zona padre non legge questi record, rimuovere i record DS presso il registrar.
3. Rimuovere la zona da `[authoritative.dnssec]` `zones`, oppure disattivare la firma, e riavviare. Eliminare i record aggiunti al passaggio 1.

Per annullare prima del passaggio 3, eliminare quei record: il server torna a pubblicare i CDS e CDNSKEY delle proprie chiavi.

Il segnale deve essere l'unico record del suo tipo all'apex. Un file di zona che contiene anche il CDS di una chiave non rimuove nulla: il server registra un avviso e continua a pubblicare i record delle proprie chiavi. Segnala inoltre eventuali record CDS e CDNSKEY che una zona padre ignorerebbe o rifiuterebbe.

## Checklist di deploy in produzione e hardening

- **Kubernetes / Helm (`deploy/helm/rdns/`)**:
  - Fornire `RDNS_DATABASE_URL` (ruolo `rdns_app`) e `RDNS_API_TOKEN` (>= 32 byte casuali) tramite un Secret esterno (`existingSecret`), mai in `values.yaml`.
  - Fornire `RDNS_MIGRATE_DATABASE_URL` (ruolo `rdns_migrate`) tramite un secondo Secret (`migrations.existingSecret`); solo il Job hook di migrazione lo monta. Preparare prima i ruoli con `deploy/db-init.sql` (vedere [Ruoli e migrazioni del database](#ruoli-e-migrazioni-del-database)).
  - Mantenere le impostazioni predefinite di sicurezza per pod/container: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault` e `automountServiceAccountToken: false`.
  - Fissare `image.digest` (`sha256:...`) dall'immagine di rilascio GHCR e verificarne l'attestazione di provenienza SLSA (`gh attestation verify`).
  - Mantenere `podDisruptionBudget.enabled: true` e `networkPolicy.enabled: true` con selettori pod/namespace espliciti per API (8080) e metriche (9153); terminare TLS davanti all'API di gestione.
  - La `config` del chart imposta `[api] allow_plain_http_network = true` e `[metrics] allow_unauthenticated_network = true`: l'API di gestione risponde in HTTP in chiaro sulla rete dei pod, quindi il suo token bearer attraversa quella rete senza cifratura, e le metriche non richiedono credenziali. Con la `networkPolicy` predefinita nessun pod è ammesso alle porte 8080 e 9153, purché il CNI del cluster applichi le NetworkPolicy. Prima di impostare `allowApiFromPodLabels`, mettere TLS sul percorso verso l'API (un sidecar che termina TLS o l'mTLS di una service mesh), oppure legare l'API al loopback dietro un sidecar di questo tipo e impostare `allow_plain_http_network = false`.
- **Linux systemd (`dist/rdns.service`)**:
  - Eseguire come utente dedicato `rdns:rdns` con `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes` e `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`.
  - Mantenere `/etc/rdns/rdns.toml` privo di credenziali in chiaro e passare i segreti tramite una riga `EnvironmentFile=` aggiunta alla unit, che punti a un file di proprietà di root con permessi `0600` (la unit distribuita non ne include una).
- **Docker Compose (`docker-compose.yml`)**:
  - Mantenere tutte le immagini fissate tramite digest `@sha256:`, `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`, `mem_limit`/`pids_limit` espliciti e porte pubblicate solo su loopback, salvo posizionamento esplicito dietro ACL di rete e TLS.

## Controlli di runtime aggiunti dalla v2.7.1 alla v2.7.3

- **Ispezione della configurazione effettiva (`--print-config`)**: eseguire `rdns -c /etc/rdns/rdns.toml --print-config` per emettere la configurazione effettiva risolta in formato JSON con le password degli URI del database oscurate (`<redacted>`) e le voci dei token API limitate a nomi delle variabili d'ambiente, ID e ruoli.
- **Percorso del lock singleton (`RDNS_LOCK_PATH`)**: sovrascrive il percorso predefinito del file di lock singleton; altrimenti `rdns` prova `<pidfile_dir>/rdns.lock` e ripiega su `/var/run/rdns.lock`.
- **Limiti configurabili dei listener (`[limits]`)**: `tcp_max_connections` (predefinito `512`), `doh_max_connections` (predefinito `256`) e `doq_max_connections` (predefinito `256`), ciascuno validato nell'intervallo `1..=65535`. `tcp_max_connections` vale per ciascun listener TCP; oltre a questo, tutti i listener TCP e DoT insieme accettano al massimo 768 connessioni (`MAX_DNS_STREAM_CONNECTIONS`), e ciascun listener DoT al massimo 256 (`MAX_DOT_CONNECTIONS`). Entrambi sono fissati in compilazione, quindi un `tcp_max_connections` oltre 768 non ammette altre connessioni. DoH e DoQ sono fuori da questo budget condiviso.
- **Crittografia opzionale delle chiavi DNSSEC a riposo (`RDNS_DNSSEC_KEY_ENCRYPTION_KEY`)**: accetta una chiave AES-256 di 64 caratteri esadecimali (32 byte) per cifrare i bundle di chiavi DNSSEC autoritative salvati (`rdns-encrypted-key-bundle-v1`, AES-256-GCM con nonce CSPRNG di 12 byte per scrittura e AAD vincolato alla zona). I bundle in chiaro legacy rimangono leggibili per consentire la migrazione.
- **Workflow di verifica continua**: `.github/workflows/coverage.yml` pubblica la copertura LCOV (`cargo-llvm-cov 0.9.4`) su `main`, su pianificazione settimanale e su avvio manuale; `.github/workflows/sanitizers.yml` esegue test unitari concorrenti mirati sotto ThreadSanitizer nightly ogni settimana e su avvio manuale.

## Contratti correlati

- [API REST e validazione](/it/api)
- [Contratto OpenAPI 3.1](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/api-v1.openapi.json)
- [Configurazione adapter MCP](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/mcp/README.md)
- [Requisiti di sistema e gate di rilascio](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/SPECS.md)
- [Conformità RFC](/it/RFC_COMPLIANCE)
