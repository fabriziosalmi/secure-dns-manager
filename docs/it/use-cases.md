---
description: "Esempi di configurazione: resolver con cache, blocco RPZ, zone autorevoli da file o PostgreSQL e deploy dietro bilanciatore di carico."
---

# Esempi di configurazione

Il server DNS è un singolo binario, `rdns`, configurato tramite un unico file TOML. L'API di gestione richiede PostgreSQL e la UI web è un container separato. Gli esempi seguenti mostrano le configurazioni di deploy più comuni; verifica capacità e disponibilità sul tuo hardware.

## Resolver con cache self-hosted

Esegui un resolver locale con cache, forwarder upstream e resilienza serve-stale:

```toml
[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1", "9.9.9.9"]
# La validazione DNSSEC è attiva per impostazione predefinita.
dnssec = true
qname_minimization = true

[cache]
max_entries = 1_000_000
max_bytes = 268_435_456
serve_stale = true
```

Lascia `forwarders` vuoto per risolvere in modo iterativo dai root hints. Con `dnssec = true`, i forwarder devono restituire i record DNSSEC (`RRSIG`, `DNSKEY`, `DS`), altrimenti le risposte ricorsive falliscono con `SERVFAIL`; all'avvio `rdns` verifica che ogni forwarder, oppure due root server in modalità iterativa, restituisca l'RRset `DNSKEY` della root firmato. L'aggiornamento dei trust anchor RFC 5011, che segue le rotazioni delle chiavi della root e di ogni zona in `dnssec_trust_anchors`, è opt-in: imposta `dnssec_trust_anchor_state_file` sotto `[resolver]` su un file in una directory esistente scrivibile solo dall'utente del servizio.

## Inoltrare una zona privata ai propri server

Invia un dominio specifico, come una zona Active Directory, ai server che la detengono e risolvi tutto il resto normalmente:

```toml
[resolver]
dnssec = true

[[resolver.forward_zones]]
name = "corp.local"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false
```

Vince la zona più specifica. `dnssec` è `true` per impostazione predefinita e una zona privata non firmata fallisce quindi con `SERVFAIL`, a meno che il DNS pubblico non dimostri che non è firmata, cosa impossibile per un nome che non esiste pubblicamente (`corp.local`) o per una zona il cui stesso nome è quello inoltrato. Con `dnssec = false` i dati della zona vengono serviti senza validazione e senza bit AD, come un negative trust anchor (RFC 7646): chiunque possa alterare il traffico tra `rdns` e quei server può falsificarli. I dati relativi ad altri nomi continuano a essere validati, inclusi i nomi esterni alla zona restituiti da quei server.

Se la zona è firmata, mantieni la validazione attiva e fornisci invece a `rdns` la chiave della zona come trust anchor:

```toml
[resolver]
dnssec_trust_anchors = [
  "corp.example. IN DS 12345 13 2 <digest>",
]

[[resolver.forward_zones]]
name = "corp.example"
forwarders = ["10.0.0.10"]
```

Ogni voce è un singolo record DS o DNSKEY, nel formato prodotto da `dig`, `dnssec-dsfromkey` o dai file `.key` di BIND. Ottienilo dal server che firma la zona, non attraverso la rete che vuoi proteggere.

- Per ogni nome decide da solo il trust anchor più vicino su quel nome o sopra di esso. Una firma o una negazione dalla zona padre o dalla root non conta per i nomi di `corp.example`.
- Le voci per la root (`.`) sostituiscono i root anchor inclusi nel pacchetto, per una root privata. Se imposti anche `dnssec_trust_anchor_state_file`, parti con un file nuovo: le chiavi apprese da un'altra root restano attendibili.
- Con un anchor obsoleto ogni nome della zona fallisce con `SERVFAIL`. Ci sono due modi per seguire un cambio della key-signing key:
  - Senza `dnssec_trust_anchor_state_file`, aggiungi la nuova chiave accanto a quella vecchia e riavvia `rdns` prima che la zona usi solo la nuova chiave.
  - Con esso, `rdns` segue la zona automaticamente (RFC 5011), se la zona pubblica la nuova chiave almeno 30 giorni prima di usarla da sola e poi revoca la vecchia con il flag REVOKE. `rdns` deve essere attivo e raggiungere la zona durante quel periodo. Ogni zona ha un proprio file accanto a quello configurato, ad esempio `trust-anchors.json.zone-corp.example.json`.
- Le chiavi apprese da `rdns` restano attendibili quando modifichi la configurazione. Se una chiave è stata compromessa, elimina anche il file di quella zona mentre `rdns` è fermo.
- `rdns` quando firma una zona non imposta il flag REVOKE sulle vecchie chiavi. Per una zona firmata da `rdns`, aggiorna gli anchor manualmente.
- Se una zona revoca tutti i suoi anchor, conta come una zona senza anchor: decide il trust anchor più vicino sopra di essa. Per ricominciare, inserisci la nuova chiave in `dnssec_trust_anchors` e riavvia `rdns`.
- `rdns` non si avvia con una voce non utilizzabile: un algoritmo con SHA-1 o sconosciuto, un digest type diverso da 2 (SHA-256) o 4 (SHA-384), o un record malformato.
- `dnssec = false` su una forward zone prevale su un trust anchor per la stessa zona.

Con `source = "database"` e l'API di gestione attiva, puoi gestire queste zone senza riavvio dalla pagina **Forward zones** della UI web o con `rdns-admin`:

```sh
rdns-admin forward-zones set corp.local --forwarder 10.0.0.10 --forwarder 10.0.0.11 --no-dnssec
```

Una zona impostata in questo modo sovrascrive la voce con lo stesso nome presente nel file; vedi [Forward zones](/it/api#forward-zones-mgmt-018).

La pagina [Active Directory](/it/active-directory) copre le zone inverse, i record SRV e una copia in sola lettura.

## Zone autorevoli da file RFC 1035

```toml
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
```

`rdns-control reload-zones` ricarica i file in modo atomico; l'API di gestione richiede la sorgente PostgreSQL.

## Blocco di pubblicità e tracker su tutta la rete

Blocca o riscrivi i nomi con le Response Policy Zones. I trigger `qname` (esatti e wildcard), `client-ip`, `ip`, `nsdname` e `nsip` sono tutti applicati end-to-end.

```toml
[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"

[[rpz.zones]]
name = "rpz.malware"
file = "/etc/rdns/rpz/malware.rpz"
```

## DNS autorevole su PostgreSQL con API di gestione

Gestisci le zone autorevoli tramite REST, `rdns-admin`, MCP o la UI web, con reload a caldo basati su `LISTEN/NOTIFY` e riconciliazione periodica delle revisioni:

```toml
[server]
mode = "authoritative"

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:8080"
token_env = "RDNS_API_TOKEN"
```

Per consentire a un team di accedere con i propri account e modificare solo le proprie zone, aggiungi un identity provider: vedi [Accesso tramite identity provider](/it/operations#sign-in-with-an-identity-provider).

## Dietro un bilanciatore di carico o un IP virtuale

Esegui il bind su indirizzi IP fisici o virtuali espliciti dietro un bilanciatore di carico o un VIP keepalived, dopo aver verificato health check (`GET /api/v1/health`), comportamento in failover e capacità nel tuo ambiente:

```toml
[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]
tcp = ["192.168.1.1:53", "192.168.1.254:53"]
```
