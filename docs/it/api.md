---
description: "Riferimento API REST: autenticazione, route, paginazione, ETag, retry, importazioni, codici di stato e codici di errore."
---

# API di gestione

L'API REST costituisce il contratto canonico del control plane per l'interfaccia web, `rdns-admin` e il server MCP. Viene esposta dal processo `rdns` quando sono configurati la modalità autoritativa PostgreSQL e `[api].enabled = true`.

## Autenticazione

Tutte le route di gestione, incluso il controllo di readiness `health`, richiedono l'header riportato di seguito. Le uniche route che non lo richiedono sono le tre utilizzate per l'accesso interattivo ([Accesso con un identity provider](#accesso-con-un-identity-provider-sec-015)).

```http
Authorization: Bearer <RDNS_API_TOKEN>
```

Il token proviene dalla variabile d'ambiente indicata da `[api].token_env` e deve essere lungo almeno 32 byte. Ulteriori principal configurati in `[[api.tokens]]` accettano anche i campi opzionali `expires_at_unix` (timestamp Unix in secondi; i token scaduti restituiscono `401`), `revoked` (booleano; i token revocati restituiscono `401`) e `zones` (allowlist di nomi di zona; se non vuota, l'accesso è limitato a `/api/v1/zones/{zone}...`, `/api/v1/secondary-zones/{zone}...` e agli endpoint di metadati `/health`, `/capabilities`, `/openapi.json`, restituendo `403` negli altri casi). Il listener predefinito è `127.0.0.1:8080`; per l'accesso remoto utilizzare un reverse proxy HTTPS fidato. L'API non dispone di TLS, pertanto `rdns` rifiuta l'avvio con un `[api].address` non-loopback a meno che `[api].allow_plain_http_network = true` non registri che la policy di deployment limita tale rete, come fa `deploy/rdns.toml` per la rete compose. CORS non è abilitato. L'API accetta JSON e restituisce ogni errore in formato JSON con un `code` stabile e un `request_id` (vedere [Errori](#errori)). Non espone dettagli SQL ai client.

L'API HTTP applica un limite di 1 MiB al body delle richieste. Le richieste più grandi restituiscono `413 Payload Too Large` (codice `payload_too_large`) prima della validazione dell'handler o delle scritture su database.

Il listener utilizza HTTP/1.1 e limita i client lenti o inattivi. L'header della richiesta deve arrivare interamente entro 10 secondi dall'apertura della connessione o dalla risposta precedente, quindi anche una connessione keep-alive inattiva per 10 secondi viene chiusa; una connessione il cui header non arriva in tempo viene chiusa senza risposta. Il body di una richiesta autenticata deve arrivare interamente entro 30 secondi dal relativo header; in caso contrario l'API risponde con `408 Request Timeout` e codice `invalid_body` e chiude la connessione. Il body di una richiesta priva di un token valido non viene mai letto. Il listener mantiene al massimo 256 connessioni simultanee; una connessione oltre tale soglia viene chiusa non appena accettata, senza risposta. Questi limiti sono valori fissi, come i limiti del body e delle richieste in-flight.

All'arresto del processo, i listener API, TCP DNS, DNS-over-TLS, metriche e controllo smettono di accettare nuove richieste; i listener UDP smettono di ricevere nuovi datagrammi. Tutti attendono il completamento del lavoro in-flight per un massimo di 10 secondi complessivi. Se al termine di tale scadenza condivisa rimane del lavoro pendente, il server registra il timeout e interrompe i task dei listener interessati.

## Route

| Metodo | Percorso | Risultato |
|---|---|---|
| `GET` | `/api/v1/auth/methods` | Nessuna autenticazione. L'identity provider con cui è possibile accedere (`oidc.display_name`), oppure `oidc: null` |
| `POST` | `/api/v1/auth/oidc/start` | Nessuna autenticazione. L'URL del provider da aprire, per i valori `state`, `nonce` e PKCE `code_challenge` generati dal browser |
| `POST` | `/api/v1/auth/oidc/complete` | Nessuna autenticazione. Scambia il code del provider con un token di sessione (`201`) |
| `GET` | `/api/v1/auth/session` | Identità e ruoli del chiamante, per un token configurato o una sessione |
| `DELETE` | `/api/v1/auth/session` | Disconnessione: termina la sessione del chiamante |
| `GET` | `/api/v1/auth/sessions` | Le sessioni di accesso aperte, dalla più recente, al massimo 500; mai i loro token |
| `DELETE` | `/api/v1/auth/sessions/{session_id}?confirm={session_id}` | Termina qualsiasi sessione (solo `admin`, tracciato in audit) |
| `GET` | `/api/v1/capabilities` | Versioni server/API, modalità, `resolution_mode` (`iterative`, `forwarder` o `none`) e stato effettivo indipendente dei trasporti listener/upstream |
| `GET` | `/api/v1/openapi.json` | Il documento OpenAPI 3.1 di questa API |
| `GET` | `/api/v1/health` | Readiness autenticata: `status`, `process`, `database` e `warnings` di configurazione. 200 quando PostgreSQL risponde; 503 con `status` e `database` impostati a `unavailable` quando non risponde. I dettagli dell'errore vengono scritti nei log, non restituiti. |
| `GET` | `/api/v1/runtime/stats` | Snapshot istantaneo dei contatori limitati della cache e del listener UDP con identità di avvio del processo |
| `GET` | `/api/v1/stats` | Inventario globale del server e contatori delle query autoritative |
| `GET` | `/api/v1/zones/{zone}/stats` | Inventario e contatori delle query autoritative per una singola zona |
| `POST` | `/api/v1/cache/flush` | Svuota l'intera cache ricorsiva (`{}`) oppure un singolo nome DNS canonico (`{"name":"..."}`); richiede il ruolo `admin` e registra un evento di audit transazionale `cache.flush` |
| `POST` | `/api/v1/diagnostics/query` | Esegue una query diagnostica DNS controllata sul motore server locale (`name`, `rtype` opzionale, `dnssec_ok` opzionale); consentito a `readonly` e `admin`, non interroga mai target arbitrari forniti dal chiamante |
| `GET` | `/api/v1/audit` | Eventi di audit di gestione append-only paginati (ordine cronologico inverso, filtrabili per `zone`, `actor`, `action`) con hash della catena SHA-256 (`prev_hash`, `event_hash`) |
| `GET` | `/api/v1/audit/verify` | Verifica la catena crittografica di hash SHA-256 su tutti gli eventi di audit concatenati (`valid`, `checked_events`, `first_broken_id`, `head_hash`) |
| `GET` | `/api/v1/zones` | Una pagina di zone, attive e inattive (vedere Paginazione) |
| `POST` | `/api/v1/zones` | Crea una zona |
| `GET` | `/api/v1/zones/{zone}` | Legge una zona |
| `GET` | `/api/v1/zones/{zone}/export` | Esporta uno snapshot JSON di zona coerente e versionato |
| `GET` | `/api/v1/zones/{zone}/dnssec` | Stato della firma online, chiavi pubbliche con i relativi stati, record DS esportati e passaggi successivi delle rotazioni di chiave |
| `POST` | `/api/v1/zones/{zone}/dnssec/actions` | Firma nuovamente la zona (`resign`), oppure esegue un passaggio di una rotazione di chiave o algoritmo ([le azioni e il loro ordine](/it/operations#changing-dnssec-keys)). `keep_key_tag` è per `finish_ksk_rollover`, `algorithm` per `start_algorithm_rollover`; `force: true` salta le attese |
| `GET` | `/api/v1/zones/{zone}/transfers` | ACL di trasferimento, target NOTIFY, nomi delle chiavi TSIG (mai i segreti) e stato del journal IXFR |
| `POST` | `/api/v1/zones/{zone}/transfers/notify` | Invia NOTIFY per la zona ai suoi secondari configurati |
| `GET` | `/api/v1/secondary-zones` | Zone secondarie configurate e relativo stato di sincronizzazione |
| `POST` | `/api/v1/secondary-zones/{zone}/refresh` | Aggiorna subito una zona secondaria dai suoi primari |
| `POST` | `/api/v1/imports/convert` | Conversione priva di effetti collaterali di un [file di zona BIND](#importazione-di-file-di-zona-bind) nel documento JSON di importazione |
| `POST` | `/api/v1/imports/validate?mode=create\|replace` | Validazione canonica e diff dell'importazione JSON, senza effetti collaterali |
| `POST` | `/api/v1/imports?mode=create\|replace[&async=true]` | Applica un piano di importazione precedentemente revisionato e vincolato alla revisione, in modo sincrono (`200`/`201`) oppure come job asincrono (`202 Accepted`) |
| `GET` | `/api/v1/jobs` | Elenca i job asincroni (filtro `state` e `limit` opzionali), con finestra di conservazione esplicita (`retention_days`) |
| `GET` | `/api/v1/jobs/{job_id}` | Ispeziona stato, timestamp, avanzamento limitato `0..=100`, risultato o errore terminale sicuro di un job asincrono |
| `DELETE` | `/api/v1/jobs/{job_id}` | Richiede l'annullamento di un job asincrono (solo `admin`, tracciato in audit); preserva `succeeded` se già eseguito il commit |
| `GET` | `/api/v1/settings` | Legge il catalogo delle impostazioni server guidato da schema (tipo, unità, intervallo, valore predefinito, valore/sorgente effettivi, mutabilità, comportamento di ricaricamento; i segreti sono oscurati a solo stato/sorgente) |
| `PATCH` | `/api/v1/settings` | Aggiorna impostazioni modificabili a runtime oppure ruota/azzera esplicitamente segreti modificabili (solo `admin`, tracciato in audit, restituisce lo stato effettivo post-aggiornamento e `ETag`) |
| `GET` | `/api/v1/forward-zones` | Elenca le forward zone in vigore, dal file di configurazione e dal database, con l'`ETag` della raccolta |
| `PUT` | `/api/v1/forward-zones/{zone}` | Crea o sostituisce una forward zone salvata (solo `admin`, tracciato in audit, `If-Match` obbligatorio, attiva subito senza riavvio) |
| `DELETE` | `/api/v1/forward-zones/{zone}?confirm={zone}` | Elimina una forward zone salvata (solo `admin`, tracciato in audit, `If-Match` obbligatorio) |
| `PATCH` | `/api/v1/zones/{zone}` | Modifica i campi SOA o lo stato attivo |
| `DELETE` | `/api/v1/zones/{zone}?confirm={zone}` | Elimina la zona e i relativi record (richiede conferma esatta del target) |
| `GET` | `/api/v1/zones/{zone}/records` | Una pagina dei record di una zona (vedere Paginazione) |
| `POST` | `/api/v1/zones/{zone}/records` | Crea un record |
| `GET` | `/api/v1/zones/{zone}/records/{id}` | Legge un singolo record |
| `PUT` | `/api/v1/zones/{zone}/records/{id}` | Sostituisce i campi del record forniti |
| `DELETE` | `/api/v1/zones/{zone}/records/{id}?confirm={id}` | Elimina un record (richiede conferma esatta del target) |

`GET /api/v1/capabilities` richiede il bearer token. Ogni direzione listener e upstream riporta lo stato di implementazione (`implemented`, `partially_supported` o `unsupported`) separatamente dallo stato di runtime (`enabled` o `disabled`). Questo mantiene espliciti i ruoli listener e upstream su UDP, TCP, DoT, DoH e DoQ. Vengono restituiti gli indirizzi dei listener configurati e i limiti di risorse effettivi; percorsi dei certificati e credenziali non vengono mai restituiti. Consultare il [frammento OpenAPI MGMT-001](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-001-capabilities.openapi.json).

I nomi di zona nei percorsi possono omettere il punto finale. I nomi di zona, i proprietari (owner) dei record e i due nomi del SOA vengono salvati in formato minuscolo con punto finale. I nomi di dominio in RDATA mantengono il maiuscolo/minuscolo inviato; il DNS li confronta senza distinzione tra maiuscole e minuscole. I proprietari dei record devono rientrare nella zona selezionata. I valori `SOA` vengono salvati sulla zona, non come record ordinari. Ogni oggetto zona, incluso ogni elemento elencato da `GET /zones`, comprende una `revision` monotonica e il relativo `etag` forte e opaco; le risposte per singola zona inviano inoltre lo stesso valore nell'header `ETag`. `GET /zones/{zone}/records` invia l'ETag della zona padre nel proprio header di risposta.

Ogni scrittura su una zona esistente, incluse creazione/aggiornamento/eliminazione di record e aggiornamento/eliminazione di zona, DEVE inviare l'ETag corrente esatto in `If-Match`. Le eliminazioni distruttive su singolo target (`DELETE /api/v1/zones/{zone}` e `DELETE /api/v1/zones/{zone}/records/{id}`) richiedono inoltre il parametro di query `confirm` corrispondente al target esatto (nome canonico della zona o ID decimale del record). Un `confirm` mancante o vuoto restituisce `428 confirmation_required`; un target non corrispondente restituisce `400 confirmation_mismatch`. Precondizioni mancanti restituiscono `428`; ETag obsoleti o deboli restituiscono `412` senza modificare dati né seriale SOA. Le scritture riuscite restituiscono il nuovo ETag. Una vera no-op restituisce l'ETag corrente e non incrementa la revisione di gestione né il seriale SOA. La creazione di una nuova zona restituisce revisione 1 e il relativo ETag iniziale.

### Paginazione

`GET /api/v1/zones` e `GET /api/v1/zones/{zone}/records` restituiscono una pagina nel formato `{"items": [...], "next_cursor": "..." | null}`, nell'ordine scelto da `sort`. Ogni valore di ordinamento definisce un ordine totale, quindi le pagine non ripetono né saltano mai un elemento di una raccolta invariata:

| `sort` | Route | Ordine |
|---|---|---|
| `name` (predefinito) | records | owner name, tipo, RDATA, id |
| `type` | records | tipo, owner name, RDATA, id |
| `ttl` | records | TTL, owner name, type, RDATA, id |
| `active` | records | active (`false` prima di `true`), owner name, tipo, RDATA, id |
| `name` (predefinito) | zones | nome |
| `active` | zones | active (`false` prima di `true`), nome |

Un `-` iniziale (`-name`, `-type`, `-ttl`, `-active`) ordina in senso decrescente: ogni componente dell'ordine viene invertito, quindi `-ttl` corrisponde all'elenco `ttl` letto al contrario: il TTL più alto per primo e, a parità di TTL, l'ultimo owner name, tipo, RDATA e id per primi. Il testo viene confrontato byte per byte (PostgreSQL `COLLATE "C"`), indipendentemente dalla collation del database, quindi `0` viene ordinato prima di `_` e `B` prima di `a`. Qualsiasi altro valore di `sort`, incluso un valore vuoto, restituisce `400` con `"field": "sort"`.

| Parametro | Route | Significato |
|---|---|---|
| `limit` | entrambe | Elementi per pagina, da 1 a 1000; predefinito 100 |
| `cursor` | entrambe | Il `next_cursor` della pagina precedente, invariato |
| `sort` | entrambe | Uno dei valori sopra; predefinito `name` |
| `q` | entrambe | ASCII stampabile, al massimo 253 caratteri, confrontato come sottostringa case-insensitive del nome di zona (zone) oppure di owner name, tipo, classe o RDATA (record). Vuoto significa nessun filtro. |
| `active` | entrambe | `true` o `false` |
| `type`, `class` | records | Corrispondenza esatta del mnemonico, input case-insensitive, come `TXT` o `IN` |

`next_cursor` è `null` nell'ultima pagina; una raccolta che termina esattamente sul confine di una pagina non produce una pagina finale vuota. Un cursore è opaco e valido solo per la stessa route, zona, ordinamento e filtri; `limit` può cambiare tra una pagina e l'altra. Qualsiasi altro cursore (incluso uno emesso da una versione precedente dell'API), un parametro sconosciuto o un valore fuori intervallo restituisce `400`. Un cursore di record identifica l'ultimo record della propria pagina tramite ID ed è vincolato alla revisione della zona, quindi la sua lunghezza non dipende dai dati del record. Un cursore di record è vincolato alla revisione della zona della prima pagina: se la zona cambia prima che venga letta la pagina successiva, l'API restituisce `412` e l'elenco ricomincia dalla prima pagina, in modo che una lettura completa non mescoli mai due revisioni. Ogni pagina di record invia l'ETag della zona. Gli elenchi di zone non sono vincolati a una revisione: una zona creata o eliminata durante la paginazione può comparire oppure no.

### Retry

Le letture (`GET`) e le anteprime di importazione (`POST /api/v1/imports/validate`) sono idempotenti e possono essere ritentate. L'interfaccia web, `rdns-admin` e l'adattatore MCP non ritentano mai autonomamente una scrittura. Una scrittura admin può includere un header `Idempotency-Key` da 1 a 128 caratteri ASCII visibili: il server conserva la risposta per 24 ore e la riproduce per la stessa chiave e lo stesso payload, mentre la stessa chiave con un payload diverso restituisce `409 idempotency_key_conflict`. L'header non ha effetto sulle richieste `readonly`. Ogni scrittura è inoltre condizionale: le scritture su una zona esistente portano `If-Match`, un'importazione di creazione porta `If-None-Match: *` e la creazione di una zona fallisce su un nome già esistente. Ripetere una scrittura già applicata restituisce quindi `412`, `409` o `404` e non modifica nulla. Dopo un esito sconosciuto, ad esempio un timeout o una connessione interrotta, rileggere la zona e decidere in base al suo stato attuale.

`GET /api/v1/zones/{zone}/export` restituisce il documento JSON `secure-dns-manager.zone-export` versione 1 utilizzato dall'esportazione dell'interfaccia. I metadati della zona e tutti i record, inclusi quelli inattivi, vengono letti in un unico snapshot PostgreSQL repeatable-read. I record sono ordinati per owner in case-folding, owner, tipo, classe, TTL, RDATA, quindi stato attivo. La risposta riporta la revisione dello snapshot in `ETag`; il documento omette ID di database, revisioni, ETag e segreti. Le esportazioni più grandi di 1 MiB restituiscono `413` senza restituire un documento parziale. Lo schema è documentato nel [frammento OpenAPI MGMT-016](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-016-zone-export.openapi.json).

## Importazione JSON canonica

Le route di importazione accettano solo il documento JSON `secure-dns-manager.zone-export` versione 1; un [file di zona BIND](#importazione-di-file-di-zona-bind) viene prima convertito in tale formato. Campi sconosciuti, tipi non supportati, RDATA non validi, record duplicati (stesso owner, tipo, classe, RDATA canonico e stato attivo) e documenti oltre i limiti fanno fallire la validazione; nessun record viene mai ignorato silenziosamente. Una zona può contenere una copia attiva e una inattiva dello stesso record, come consentito dall'API dei record; l'esportazione le include entrambe e vengono importate come due record. Il body della richiesta è limitato a 1 MiB, il numero di record a 10.000, gli RRset a 1.000 record e l'anteprima renderizzata a 8 MiB.

Chiamare `POST /api/v1/imports/validate?mode=create` per l'anteprima della creazione di una nuova zona oppure `...?mode=replace` per l'anteprima della sincronizzazione di una zona esistente. La validazione legge uno snapshot PostgreSQL coerente e non esegue alcuna scrittura. La risposta include tutte le creazioni/aggiornamenti/eliminazioni di record, le modifiche SOA, gli avvisi, i conflitti, l'ETag di base del target, il seriale SOA effettivo e un `plan_hash`.

L'applicazione del piano revisionato richiede l'invio dello stesso documento e della stessa modalità a `/api/v1/imports`. Per `create`, inviare `If-None-Match: *`; il server rifiuta un nome già esistente. Per `replace`, inviare `If-Match` con l'esatto `base_etag` dell'anteprima. Entrambe le modalità devono includere `X-Import-Plan` con il `plan_hash` dell'anteprima e `X-Import-Preview-Id` con il `preview_id` dell'anteprima. Un ID di anteprima può essere usato una sola volta e scade dopo 15 minuti; un ID sconosciuto, già usato o scaduto restituisce `412`. Il server blocca e rilegge la zona, ricalcola il piano e rifiuta revisioni obsolete o piani modificati prima di qualsiasi scrittura. L'applicazione è atomica per zona. Una no-op preserva la revisione e il seriale. La creazione preserva il seriale SOA sorgente; una sostituzione con modifiche avanza il seriale locale di uno secondo RFC 1982, mentre l'anteprima mostra sia il seriale sorgente sia quello effettivo. La sostituzione di una zona è un'operazione di sincronizzazione distruttiva: i record assenti dal documento vengono eliminati. A parità di owner, tipo, classe e RDATA canonico, un record del documento viene prima associato a un record memorizzato con lo stesso stato attivo (invariato o aggiornamento TTL); un record del documento rimasto senza associazione prende un record memorizzato residuo dell'altro stato, aggiornandone lo stato, oppure viene creato; ogni record memorizzato residuo viene eliminato. Anteprima e applicazione calcolano questo stesso piano.

Il frammento OpenAPI per l'importazione è [MGMT-013/014](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-013-014-import.openapi.json).

## Importazione di file di zona BIND

`POST /api/v1/imports/convert` riceve il testo di un file di zona e il nome della relativa zona e restituisce il documento JSON di importazione. Non salva nulla. Inviare il documento a `/api/v1/imports/validate` e `/api/v1/imports` come indicato sopra; la pagina Import esegue questi passaggi automaticamente.

```json
{ "zone": "example.com", "zone_file": "$TTL 1h\n@ IN SOA ns1 hostmaster 1 1h 15m 1w 5m\n@ NS ns1\nns1 A 192.0.2.1\n" }
```

```sh
rdns-admin zones import convert db.example.com --zone example.com > example.com.json
rdns-admin zones import validate example.com.json
```

La grammatica supportata:

| Input | Gestione |
| --- | --- |
| `$ORIGIN`, `$TTL`, `@`, nomi relativi | Supportati. Il documento contiene nomi assoluti. |
| Owner, classe o TTL omessi | Supportati. Senza `$TTL`, un record eredita l'ultimo TTL scritto prima di esso. Se il record SOA compare prima di qualsiasi TTL, il suo valore `minimum` diventa il predefinito del file. BIND si comporta allo stesso modo. |
| Unità TTL (`1h30m`), parentesi, commenti, stringhe tra virgolette, escape `\.` e `\DDD` | Supportati, anche nei nomi di record. Una stringa tra virgolette può estendersi su più righe. I commenti non vengono conservati. |
| RFC 3597 `TYPEnnn`, `CLASS1` e `\# length hex` | Supportati. I tipi privi di forma testuale qui, come APL, richiedono `\# length hex`; i loro nomi IANA sono noti, anche nei record NSEC. |
| `$GENERATE` | Supportato con un limite rigido di 65.536 record generati per direttiva (`start-stop[/step]`, `$$`, `${offset[,width[,base]]}` con `d`, `o`, `x`, `X`, `n`, `N`). |
| `$INCLUDE` e altre direttive | Rifiutate. Espanderle prima con `named-compilezone -o flat.zone example.com db.example.com`. |
| Classi diverse da `IN`, tipi che il server non può memorizzare, nomi esterni alla zona | Rifiutati |
| Due record identici o TTL diversi in uno stesso RRset | Rifiutati. BIND li accetta entrambi e `named-compilezone` li scrive uniti. |

Nulla viene saltato: il primo problema rifiuta il file e `params.line` indica la riga in cui inizia il record. Il body della richiesta è limitato a 1 MiB, dove JSON codifica ogni interruzione di riga e virgoletta come due byte, e un file a 10.000 record.

Tutti i record e la zona stessa vengono importati come attivi, quindi il file deve contenere un record NS all'apice di zona. Un file di zona firmato viene importato con i suoi record `RRSIG`, `NSEC` e `DNSKEY` così come sono e nulla rinnova tali firme: importare il file non firmato.

Quando un aggiornamento di zona modifica i campi SOA omettendo `soa_serial`, l'API avanza il seriale corrente di uno utilizzando l'aritmetica RFC 1982. Un seriale fornito esplicitamente è accettato solo se è più recente del seriale corrente secondo RFC 1982. L'interfaccia web omette un seriale invariato, quindi le modifiche SOA ordinarie utilizzano la politica automatica mentre un operatore può comunque richiedere esplicitamente un seriale più recente.

## Creazione di una zona

I campi JSON obbligatori sono `name`, `soa_mname` e `soa_rname`; gli altri campi hanno i valori predefiniti mostrati di seguito.

```json
{
  "name": "example.com.",
  "soa_mname": "ns1.example.com.",
  "soa_rname": "hostmaster.example.com.",
  "soa_serial": 1,
  "soa_refresh": 3600,
  "soa_retry": 900,
  "soa_expire": 604800,
  "soa_minimum": 300,
  "soa_ttl": 3600,
  "active": false
}
```

Le zone gestite vengono create come bozze inattive. Aggiungere almeno un record IN NS attivo all'apice della zona, quindi attivare la zona. L'attivazione fallisce con `409` finché questo requisito non è soddisfatto; una zona attiva non può perdere il proprio ultimo record NS attivo all'apice finché non viene disattivata.

## Tipi di record database supportati

L'elenco UI/API è mantenuto in [`recordTypes.ts`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/ui/src/lib/recordTypes.ts). Include il supporto nativo di presentazione per i comuni record di indirizzo, delega, posta, servizio, HINFO, DNAME, NAPTR, CERT, CDS, CDNSKEY, OPENPGPKEY, ZONEMD, NSEC, URI, SSHFP, TLSA, SMIMEA, CAA, DNSSEC, NSEC3, NSEC3PARAM, SVCB e HTTPS. NAPTR utilizza i campi numerici e le tre stringhe di caratteri tra virgolette specificate da [RFC 3403](https://www.rfc-editor.org/rfc/rfc3403.html). CERT utilizza il tipo di certificato, il key tag, l'algoritmo DNSSEC numerico e la presentazione Base64 di certificato o CRL definiti da [RFC 4398](https://www.rfc-editor.org/rfc/rfc4398.html); l'input CERT in formato wire RFC 3597 rimane leggibile e modificabile. CDS e CDNSKEY utilizzano i rispettivi campi di presentazione DS e DNSKEY, inclusi i segnali di eliminazione esatti di [RFC 8078](https://www.rfc-editor.org/rfc/rfc8078.html) `0 0 0 0` e `0 3 0 0`; il server pubblica questi record ma non contatta né modifica la zona padre. I segnali di bootstrapping autenticato di [RFC 9615](https://www.rfc-editor.org/rfc/rfc9615.html) non sono implementati. OPENPGPKEY utilizza la singola presentazione Base64 della chiave pubblica trasferibile grezza descritta dalla [RFC 7929 sperimentale](https://www.rfc-editor.org/rfc/rfc7929.html); le righe in formato wire RFC 3597 vengono convertite in tale editor. L'applicazione verifica la codifica Base64 ma non effettua il parsing dei pacchetti OpenPGP né conferma che l'input contenga materiale di chiave pubblica, quindi gli operatori devono fornire solo esportazioni di chiavi pubbliche. URI utilizza priorità, peso e un target URI assoluto tra virgolette come definito da [RFC 7553](https://www.rfc-editor.org/rfc/rfc7553.html); le righe in formato wire RFC 3597 vengono idratate nell'editor strutturato. ZONEMD utilizza i campi di presentazione di [RFC 8976](https://www.rfc-editor.org/rfc/rfc8976.html) (seriale, schema, algoritmo di hash e digest esadecimale) e idrata le righe legacy in formato wire RFC 3597. SHA-384 (algoritmo 1) deve essere lungo 48 ottetti, SHA-512 (algoritmo 2) 64 ottetti e altri algoritmi almeno 12 ottetti. Questo percorso di gestione memorizza e serve il digest fornito; non calcola né verifica il digest rispetto al contenuto della zona. NSEC utilizza il formato di presentazione di [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034.html) (dominio successivo e bitmap dei tipi RR) e idrata le righe legacy in formato wire RFC 3597. Il relativo editor gestisce i dati del record; non genera né mantiene una catena NSEC completa per l'intera zona. NSEC3 utilizza il formato di presentazione di [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155.html) (algoritmo, flag, iterazioni, salt, hash successivo e bitmap dei tipi) e idrata le righe legacy in formato wire RFC 3597. Gli hash SHA-1 devono decodificarsi in 20 ottetti. RFC 9276 richiede zero iterazioni per la pubblicazione a causa dei costi di CPU e denial-of-service sui resolver; è consigliato un salt vuoto. Questo editor gestisce singoli record e non genera né firma una catena NSEC3 completa. I valori numerici `TYPE####` usano RDATA opaco RFC 3597, per codici 1-127 e 256-65534; i tipi query/meta (128-255), OPT/41, 0 e 65535 vengono rifiutati. Ciò blocca gli alias numerici per OPT, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA e ANY. Il loader PostgreSQL preserva i payload opachi accettati tramite il loro codice wire. Le zone gestite usano la classe `IN`; `CH` e `HS` sono rifiutati finché le zone non saranno delimitate per classe end-to-end. I target di dominio in RDATA per `NS`, `CNAME`, `PTR`, `DNAME`, `MX` e `SRV` devono essere completamente qualificati e terminare con un punto; anche i nomi di sostituzione NAPTR devono essere completamente qualificati. I target SVCB/HTTPS accettano un nome completamente qualificato o `.`. Questo è un sottoinsieme esplicitamente supportato, non ogni tipo presente nel registro IANA. I record DNSSEC memorizzati non stabiliscono un ciclo di vita di zona firmata; vedere il [registro di conformità](/it/RFC_COMPLIANCE).

La creazione di un record accetta `active`; il valore predefinito è `true`. REST, UI, CLI e MCP espongono la stessa scelta.

Esempi:

```json
{"name":"www.example.com.","rtype":"A","rclass":"IN","ttl":300,"rdata":"192.0.2.10","active":true}
{"name":"example.com.","rtype":"MX","rclass":"IN","ttl":300,"rdata":"10 mail.example.com.","active":true}
{"name":"example.com.","rtype":"TXT","rclass":"IN","ttl":300,"rdata":"\"v=spf1 mx -all\"","active":true}
{"name":"sel._domainkey.example.com.","rtype":"TXT","rclass":"IN","ttl":300,"rdata":"\"v=DKIM1; k=rsa; p=MIIB...\" \"...rest of the key\"","active":true}
{"name":"example.com.","rtype":"DNSKEY","rclass":"IN","ttl":300,"rdata":"257 3 15 AQID","active":true}
{"name":"example.com.","rtype":"TYPE65400","rclass":"IN","ttl":300,"rdata":"\\# 3 010203","active":true}
```

Un RDATA TXT è composto da una o più stringhe di caratteri [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.14) di al massimo 255 ottetti ciascuna, scritte come stringhe tra virgolette separate da spazi, con gli escape di [§5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1) `\"`, `\\` e `\DDD`. Un valore più lungo di 255 ottetti, come una chiave DKIM, viene suddiviso in più stringhe; i verificatori SPF e DKIM le concatenano senza spazi. Una singola parola senza spazi né escape può essere inviata senza virgolette. Il testo non quotato con più parole viene rifiutato perché ambiguo: un file di zona legge `v=spf1 mx -all` come tre stringhe, mentre le versioni precedenti dell'API lo salvavano come una sola. L'API memorizza e restituisce la forma canonica: ogni stringa tra virgolette, un solo spazio tra le stringhe, caratteri ASCII stampabili lasciati invariati eccetto `"` e `\`, e ogni altro ottetto come `\DDD`. Le righe salvate prima di questa regola (ad esempio testo non quotato) mantengono l'unica stringa con cui venivano servite e vengono restituite, esportate e accettate nuovamente nella forma canonica di tale stringa. L'input RFC 3597 `\#` viene salvato così com'è fornito. Il parser di file di zona, l'API e il loader PostgreSQL condividono lo stesso parser: il testo accettato dall'API produce lo stesso RDATA wire su tutti e tre i percorsi.

I record CNAME attivi non possono coesistere con altri tipi di record attivi sullo stesso owner. Modifiche ed eliminazioni di record avanzano il seriale SOA a 32 bit, quindi eseguono il commit in modo transazionale. Le notifiche PostgreSQL attivano il ricaricamento immediato del catalogo; dopo la sottoscrizione/riconnessione del listener e ogni cinque secondi, il server riconcilia inoltre le revisioni delle zone persistite. Su un database locale o LAN, una modifica con commit raggiunge le risposte DNS entro 2 secondi, ed entro 1 secondo al 95° percentile; la suite di test dell'API misura questo valore su 10 modifiche consecutive.

## Codici di stato

- `200`: lettura o aggiornamento completato.
- `201`: zona o record creato.
- `202`: importazione asincrona accettata; seguire l'header `Location` fino al relativo job.
- `204`: eliminazione completata.
- `400`: nome, RDATA, TTL, valore SOA, scope del record, parametro di query, parametro di percorso o sintassi JSON non validi.
- `401`: bearer token mancante o non valido.
- `403`: il token è `readonly` e la richiesta effettua una scrittura, oppure il token non ha accesso a questa zona.
- `404`: zona, record o route non trovati.
- `405`: la route non accetta il metodo.
- `409`: zona o record duplicato, stato di attivazione/servizio non valido, conflitto RRset/CNAME o modalità di importazione in conflitto con l'esistenza della zona o i vincoli di servizio.
- `408`: il body di una richiesta autenticata non è arrivato interamente entro 30 secondi.
- `412`: ETag `If-Match` obsoleto o debole, piano di importazione cambiato, ID di anteprima importazione sconosciuto, già usato o scaduto, oppure elenco di record la cui zona è cambiata tra una pagina e l'altra.
- `413`: richiesta, importazione, anteprima importazione o esportazione zona oltre il limite di byte o record documentato.
- `415`: body JSON privo di `Content-Type: application/json`.
- `422`: body JSON ben formato con campo sconosciuto, campo mancante o valore di tipo errato.
- `428`: `If-Match` mancante per una scrittura su una zona esistente, `If-None-Match: *` per un'importazione di creazione, oppure `X-Import-Plan` o `X-Import-Preview-Id` per un'importazione.
- `500`: operazione fallita sul server, ad esempio un errore del database.
- `503`: l'API ha raggiunto il limite di richieste in-flight, oppure (solo `GET /health`) il database non risponde.

## Errori

Ogni risposta di errore, generata da un handler, da un controllo di autenticazione, dal limite o timeout del body, dal limite in-flight o da un body, percorso o query non leggibili dall'API, ha lo stesso body JSON:

```json
{"error": "record owner must be inside the selected zone", "code": "name_outside_zone", "field": "name", "request_id": "6f1c0e5d2b9a47e1a3c4d5e6f7a8b9c0"}
```

| Chiave | Sempre | Significato |
|---|---|---|
| `error` | sì | Messaggio leggibile in inglese. La formulazione può cambiare; non effettuarne il parsing. |
| `code` | sì | Codice stabile leggibile da macchina dalla tabella seguente. Un codice mantiene il proprio significato; un nuovo tipo di errore riceve un nuovo codice. |
| `field` | no | Il campo della richiesta (`name`, `rdata`, `soa_ttl`), percorso JSON (`zone.soa.mname`), parametro di query (`limit`, `q`, `type`) o parametro di percorso (`record_id`) a cui si riferisce l'errore. |
| `params` | no | Valori del server da cui dipende il messaggio, come dati strutturati: un limite (`min`, `max`, `max_bytes`, `max_length`), la label fallita (`label`), i valori ammessi (`allowed`), l'header richiesto (`header`), il numero del record importato (`record`, in base 1, con il campo indicato in `record_field`), un owner name (`owner`) o la diagnostica del parser DNS per RDATA (`detail`). |
| `request_id` | sì | L'ID della richiesta, inviato anche nell'header di risposta `X-Request-Id`. |

Un client traduce un errore tramite il suo `code`, compilando `params`; ricorre a `error` solo per un codice sconosciuto. I valori provenienti dal server (un limite, una label, un owner name) non fanno mai parte del testo traducibile: sono in `params`. Il `detail` RDATA è la diagnostica propria del parser del formato di presentazione DNS; è testo di protocollo e non viene tradotto. Un errore su un record di un documento di importazione mantiene il codice del record e aggiunge `params.record`, con `field` impostato a `records`.

I body di errore non contengono mai SQL, messaggi del database, stringhe di connessione, credenziali, stack trace o valori segreti. Un errore del database o un altro errore interno restituisce `500` con codice `internal` e messaggio `internal server error`; il server lo registra a livello error con lo stesso `request_id` e una causa generica (per un errore database, tipo e codice SQLSTATE, mai il testo).

### Request ID

Ogni richiesta API riceve un ID. Un client può inviare il proprio in `X-Request-Id`: viene riutilizzato se contiene da 1 a 64 caratteri tra lettere ASCII, cifre, `-`, `_`, `.` o `:`; qualsiasi altro valore, o l'assenza dell'header, viene sostituito con 32 cifre esadecimali casuali. Ogni risposta, di successo o di errore, include l'ID nell'header `X-Request-Id`, e ogni body di errore lo riporta come `request_id`. L'interfaccia web lo mostra insieme agli errori server, mentre `rdns-admin` e l'adattatore MCP lo stampano, così un operatore può citarlo e trovare la riga corrispondente nei log del server.

### Codici di errore

Stato indica lo stato HTTP restituito con il codice.

<!-- error-codes:start -->
| Codice | Stato | Significato |
|---|---|---|
| `unauthorized` | 401 | Il bearer token è mancante o errato. Il body è identico per ogni route, metodo e zona; differisce solo `request_id`. |
| `forbidden` | 403 | Il principal autenticato non dispone del ruolo `admin` richiesto per le operazioni di modifica, oppure è limitato ad alcune zone e ha richiesto altro. |
| `sign_in_failed` | 400 | L'identity provider o questo server ha rifiutato il code, il PKCE verifier, il nonce o l'ID token. Riavviare l'accesso. |
| `sign_in_not_allowed` | 403 | L'identity provider riconosce l'utente, ma nessuno dei suoi gruppi possiede un ruolo in `[[api.oidc.roles]]`. |
| `oidc_not_configured` | 404 | Il server non ha una sezione `[api.oidc]`. |
| `identity_provider_unavailable` | 502 | L'identity provider non è raggiungibile oppure le sue risposte non sono utilizzabili; il log del server ne riporta il motivo. |
| `session_not_found` | 404 | Nessuna sessione aperta ha questo ID, oppure il chiamante ha effettuato il logout con un token configurato, che non è una sessione. |
| `route_not_found` | 404 | Nessuna route API corrisponde a questo percorso (risposta dopo l'autenticazione). |
| `method_not_allowed` | 405 | La route non accetta questo metodo; `Allow` elenca i metodi accettati. |
| `unsupported_media_type` | 415 | Un body JSON è stato inviato senza `Content-Type: application/json`. |
| `payload_too_large` | 413 | Il body della richiesta supera 1 MiB. `params.max_bytes`. |
| `invalid_json` | 400 | Il body non è JSON sintatticamente valido. |
| `invalid_body` | 400, 408 | Il body non è stato letto correttamente (400), oppure non è arrivato interamente entro 30 secondi (408); dopo un 408 la connessione viene chiusa. |
| `unknown_field` | 422 (body), 400 (query) | La richiesta indica un campo o parametro di query non accettato dalla route; `field` lo nomina. |
| `missing_field` | 422 (body), 400 (query) | Un campo o parametro di query obbligatorio è assente; `field` lo nomina. |
| `invalid_field_value` | 422 | Un campo del body ha un tipo JSON errato o non rientra nel suo tipo intero; `field` ne indica il percorso. |
| `invalid_query` | 400 | Un parametro di query ha un valore del tipo errato, ad esempio `limit=abc`; `field` lo nomina. |
| `invalid_path_parameter` | 400 | Un parametro di percorso non è leggibile o è fuori intervallo, ad esempio un ID record che non è un intero positivo; `field` lo nomina. |
| `overloaded` | 503 | L'API sta servendo il numero massimo di richieste. Riprovare dopo `Retry-After` secondi. |
| `internal` | 500 | Operazione fallita sul server. Citare `request_id`; il log del server contiene la causa. |
| `empty_update` | 400 | Un aggiornamento non indica alcun campo da modificare. |
| `invalid_dns_name` | 400 | Un nome DNS non può essere analizzato, ad esempio per un escape non valido. |
| `dns_name_too_long` | 400 | Un nome DNS supera 255 ottetti. `params.max`. |
| `dns_label_too_long` | 400 | Una label DNS supera 63 ottetti. `params.max`. |
| `dns_name_empty_label` | 400 | Un nome DNS contiene una label vuota (due punti consecutivi). |
| `invalid_dns_label` | 400 | Una label contiene un escape non valido, oppure uno spazio, un carattere di controllo o uno tra `" ; ( ) @ $` senza backslash davanti; oppure una label internazionalizzata non è IDNA2008 valida. `params.label`. |
| `dns_label_hyphen` | 400 | Una label internazionalizzata inizia o termina con un trattino. `params.label`. |
| `root_name_not_allowed` | 400 | Il nome radice `.` non è consentito in questo campo. |
| `name_outside_zone` | 400 | L'owner del record non rientra nella zona. |
| `invalid_record_type` | 400 | Il tipo di record non è un mnemonico noto né un codice `TYPE####`. |
| `record_type_not_storable` | 400 | I tipi query, meta e riservati, oltre a SOA, non possono essere salvati come record. |
| `record_type_not_supported` | 400 | Il tipo di record non è supportato dal backend PostgreSQL. |
| `invalid_record_class` | 400 | La classe del record non è un mnemonico noto né un codice `CLASS####`. |
| `record_class_not_supported` | 400 | Le zone gestite supportano solo la classe `IN`. |
| `value_out_of_range` | 400 | Un numero è fuori dal suo intervallo, come un TTL negativo o un timer SOA oltre 2^32-1. `params.min`, `params.max`. |
| `soa_serial_not_newer` | 400 | Il seriale SOA non è più recente di quello corrente secondo RFC 1982. |
| `fqdn_required` | 400 | Un nome di dominio in RDATA deve essere completamente qualificato, con punto finale. |
| `invalid_rdata` | 400 | L'RDATA non può essere analizzato per il proprio tipo. `params.detail` è la diagnostica del parser. |
| `invalid_cursor` | 400 | Il cursore non è valido per questa raccolta, ordinamento e filtri; ricominciare l'elenco. |
| `invalid_sort` | 400 | Il valore di `sort` non è tra quelli accettati dalla raccolta. `params.allowed`. |
| `invalid_search` | 400 | `q` non è ASCII stampabile oppure supera `params.max_length`. |
| `unsupported_import_format` | 400 | Il documento di importazione non è `secure-dns-manager.zone-export` versione 1. |
| `invalid_zone_file` | 400 | Una riga di un file di zona BIND non può essere convertita. `params.line`; `params.detail` è la diagnostica del parser. |
| `zone_file_without_soa` | 400 | Un file di zona BIND non contiene alcun record SOA. |
| `invalid_forwarder` | 400 | Un server upstream di una forward zone non è utilizzabile. `field` ne indica il percorso; `params.forwarder` è il suo numero, a partire da 1, e `params.forwarder_field` è `address`, `server_name` o `path`. |
| `invalid_timestamp` | 400 | Un timestamp non è RFC 3339. |
| `duplicate_record` | 400 | Un documento di importazione ripete un record con lo stesso owner, tipo, classe, RDATA canonico e stato attivo. |
| `import_rrset_too_large` | 400 | Un RRset di un documento di importazione supera il limite di importazione. `params.max`. |
| `zone_not_found` | 404 | La zona non esiste. |
| `record_not_found` | 404 | Il record non esiste nella zona. |
| `forward_zone_not_found` | 404 | Nessuna forward zone salvata ha questo nome. |
| `job_not_found` | 404 | Il job asincrono non esiste. |
| `zone_exists` | 409 | Esiste già una zona con questo nome. |
| `record_exists` | 409 | La zona ha già un record con lo stesso owner, tipo, classe, stato e RDATA canonico. |
| `zone_created_inactive` | 409 | Una nuova zona deve essere creata inattiva e poi attivata. |
| `zone_requires_apex_ns` | 409 | Una zona attiva richiede almeno un record IN NS attivo al proprio apice. |
| `last_apex_ns` | 409 | L'ultimo NS attivo all'apice di una zona attiva non può essere rimosso; disattivare prima la zona. |
| `cname_conflict` | 409 (scrittura record), 400 (importazione) | Un CNAME condivide il proprio owner con altri dati attivi. `params.owner` in un'importazione. |
| `dname_conflict` | 409 (scrittura record), 400 (importazione) | Esisterebbero dati attivi sotto un owner DNAME attivo, oppure un owner conterrebbe due record DNAME (RFC 6672 §2.4). I record nascosti sotto un nuovo DNAME da un aggiornamento dinamico possono essere modificati sul posto o eliminati. I record NSEC3 e i relativi RRSIG sono esenti. |
| `cds_delete_conflict` | 409 (scrittura record), 400 (importazione) | Un segnale di eliminazione CDS o CDNSKEY (`0 0 0 0`, `0 3 0 0`) deve essere l'unico record attivo del suo tipo su quel nome (RFC 8078 §4). `params.owner` in un'importazione. |
| `rrset_ttl_mismatch` | 409 (scrittura record), 400 (importazione) | I record di uno stesso RRset attivo devono utilizzare il medesimo TTL. |
| `srv_target_alias` | 409 | Un target SRV nella zona è un alias. |
| `srv_target_missing_address` | 409 | Un target SRV nella zona non dispone di un record A o AAAA. |
| `zone_revision_exhausted` | 409 | La revisione di gestione della zona non può avanzare ulteriormente. |
| `zone_signing_failed` | 409 | La firma DNSSEC online rifiuta la zona così come la lascerebbe la modifica, pertanto la modifica non viene salvata. |
| `forward_zone_from_config_file` | 409 | La forward zone è definita solo nel file di configurazione; rimuoverla lì. |
| `forward_zone_limit_exceeded` | 409 | Non è possibile salvare ulteriori forward zone. `params.max`. |
| `resolver_disabled` | 409 | Questo server non esegue un resolver (`server.mode = "authoritative"`), quindi non può inoltrare una zona. |
| `import_conflict` | 409 | L'importazione non può essere applicata in questa modalità, oppure entra in conflitto con dati esistenti. |
| `precondition_required` | 428 | Un header di precondizione obbligatorio è assente. `params.header` è `If-Match`, `If-None-Match` o `X-Import-Plan`. |
| `precondition_failed` | 412 | L'ETag `If-Match` è obsoleto o debole; rileggere la zona. |
| `import_plan_stale` | 412 | `X-Import-Plan` non corrisponde più al piano calcolato dal server; generare nuovamente l'anteprima. |
| `import_preview_invalid` | 412 | `X-Import-Preview-Id` non corrisponde a un'anteprima emessa per questo piano, zona, modalità e revisione. |
| `import_preview_expired` | 412 | `X-Import-Preview-Id` è scaduto; validare nuovamente il documento. |
| `import_preview_reused` | 412 | `X-Import-Preview-Id` è già stato consumato; validare nuovamente il documento. |
| `listing_changed` | 412 | La zona è cambiata durante l'elenco paginato dei suoi record; ricominciare l'elenco. |
| `import_too_many_records` | 413 | Un documento di importazione contiene più record di quelli consentiti. `params.max`. |
| `import_preview_too_large` | 413 | Un'anteprima di importazione supera il limite di risposta. `params.max_bytes`. |
| `zone_export_too_large` | 413 | Un'esportazione di zona supera il limite di risposta. `params.max_bytes`. |
| `confirmation_required` | 428 | È richiesta la conferma esatta del target per le eliminazioni distruttive. `field` è `confirm`. |
| `confirmation_mismatch` | 400 | Il parametro di conferma non corrisponde al target. `field` è `confirm`. |
| `rrset_limit_exceeded` | 409 | Un RRset supera il limite di record. `field` è `name`, `params.max`. |
| `zone_record_limit_exceeded` | 409 | La zona supera il limite di record. `params.max`. |
| `database_unavailable` | 503 | Il database è temporaneamente non disponibile; riprovare dopo la durata indicata. `Retry-After`. |
| `invalid_idempotency_key` | 400 | L'header `Idempotency-Key` è vuoto, troppo lungo o contiene caratteri non validi. `field` è `Idempotency-Key`. |
| `idempotency_key_conflict` | 409 | L'`Idempotency-Key` è già stata usata con un payload di richiesta diverso. `field` è `Idempotency-Key`. |
| `unknown_setting` | 400 | La chiave di impostazione non è definita nello schema delle impostazioni del server. |
| `setting_read_only` | 409 | L'impostazione è in sola lettura o richiede un riavvio e non può essere modificata a runtime. |
| `dnssec_step_too_early` | 409 | Le cache potrebbero aver ancora bisogno di ciò che questo passaggio di rotazione chiave rimuove. `params.not_before_unix`, `params.seconds`. |
| `dnssec_step_refused` | 409 | Questo passaggio di rotazione chiave non è compatibile con lo stato delle chiavi. |
<!-- error-codes:end -->

L'anteprima di importazione (`POST /api/v1/imports/validate`) non è un errore, ma i suoi campi `conflicts` e `warnings` sono testuali: `conflict_codes` e `warning_codes` forniscono un codice per ciascuno, nello stesso ordine. Un conflitto è `zone_exists` (modalità create, la zona esiste) o `zone_not_found` (modalità replace, la zona non esiste); un avviso è `source_serial_informational` (il seriale SOA del documento viene mostrato ma il server applica il proprio seriale effettivo).

## CLI e MCP

L'interfaccia web vincola ogni scrittura all'ETag della versione mostrata all'operatore: il record così come letto dalla finestra di modifica o conferma eliminazione, oppure la zona così come mostrata dalla pagina (modifica SOA, nuovo record, attivazione, disattivazione, eliminazione zona). Non invia mai un ETag più recente letto altrove e risponde a `412` o `428` rileggendo la zona e mostrando i valori correnti accanto alla bozza, oppure il record o la zona corrente nella conferma, affinché l'operatore possa applicare o scartare. Le eliminazioni distruttive su singolo target da UI, CLI e MCP inviano il parametro di query `confirm` con il target esatto, verificato dal server. La CLI legge il target (nome zona con numero di record, oppure owner, tipo, TTL e RDATA del record) e ne blocca l'ETag prima di chiedere conferma all'operatore (o prima di applicare quando viene fornito `--yes`), e supporta `--if-match <etag>` per vincolare una revisione esplicita. MCP restituisce `etag` con gli oggetti zona e gli envelope degli elenchi di record; i chiamanti lo restituiscono come `if_match` per le scritture, e gli strumenti di eliminazione richiedono i parametri di conferma esatti inoltrati all'API REST. Entrambi usano le stesse precondizioni REST e le scritture obsolete falliscono con `412`. Una richiesta fallita riporta il messaggio del server con il suo codice stabile, campo e request ID: `rdns-admin` stampa `rdns-admin: API returned HTTP <status>: <message> (code: <code>, field: <field>, request_id: <id>)` su stderr ed esce con stato 1; l'adattatore MCP restituisce gli stessi dettagli come errore del tool. Entrambi inviano il bearer token solo su HTTPS, oppure su HTTP in chiaro verso un indirizzo loopback (`127.0.0.0/8`, `::1` o `localhost`); qualsiasi altro URL `http://` viene rifiutato prima di inviare la richiesta a meno che `RDNS_ALLOW_PLAIN_HTTP=1` non dichiari che la rete è fidata, e una richiesta HTTP in chiaro bypassa qualsiasi proxy HTTP dall'ambiente. Nessuno dei due segue i redirect: una risposta 3xx viene segnalata come richiesta fallita e il token non viene inviato alla nuova destinazione. Vedere [configurazione e strumenti MCP](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/mcp/README.md) e il README principale per gli esempi CLI.

## Statistiche globali e per zona (`MGMT-017`)

- `GET /api/v1/stats` (`readonly` o `admin`): restituisce `schema_version`, identità di avvio del processo (`boot_id`, `started_at_unix_ms`, `sampled_at_unix_ms`), riepilogo dell'inventario zone/record PostgreSQL (`zones`), suddivisione lock-free delle query (`queries.by_transport`, `by_rcode`, `by_path`), contatori della `cache` ricorsiva e contatori del budget `udp`.
- `GET /api/v1/zones/{zone}/stats` (`readonly` o `admin`): restituisce stato della zona, `revision`, `soa_serial`, `total_records`, `active_records`, `inactive_records`, `records_by_type` e contatori runtime limitati delle query autoritative (`total`, `noerror`, `nxdomain`, `nodata`, limitati a 4.096 origini di zona servite). Restituisce `404 zone_not_found` per zone sconosciute.
- `GET /api/v1/runtime/stats` rimane disponibile per retrocompatibilità. CLI: `rdns-admin stats [--zone <zone>] [--runtime]`. MCP: `dns_get_stats`, `dns_get_zone_stats`, `dns_runtime_stats`.

## Forward zone (`MGMT-018`)

Una forward zone invia ogni query per un dominio e i nomi sottostanti ai server scelti dall'operatore, come i server DNS di un dominio Active Directory. `PUT /api/v1/forward-zones/corp.example` accetta:

```json
{
  "transport": "dot",
  "forwarders": [{ "address": "10.0.0.10", "server_name": "dc1.corp.example" }],
  "dnssec": false
}
```

- `transport` è `plain`, `dot`, `doh` o `doq`, uno per zona.
- `forwarders` elenca da 1 a 16 server. `address` è un indirizzo IP, con porta opzionale (i valori predefiniti sono 53, 853 o 443); `dot` e `doq` non possono usare la porta 53. `server_name`, il nome presente nel certificato TLS del server, è obbligatorio per i trasporti cifrati e rifiutato per `plain`. `path` è solo per `doh` e il valore predefinito è `/dns-query`.
- `dnssec` è `true` per impostazione predefinita. Impostare `false` per una zona privata non firmata: le sue risposte vengono quindi servite senza validazione.

Le regole per la raccolta:

- **Precedenza.** Una zona salvata prevale sulla voce `[[resolver.forward_zones]]` con lo stesso nome (`overrides_config_file`). Eliminarla ripristina la voce del file. Una voce presente solo nel file non può essere eliminata qui: `409 forward_zone_from_config_file`.
- **Revisione.** Ogni risposta porta l'`ETag` dell'intera raccolta e ogni scrittura lo richiede in `If-Match`. Una `PUT` che non modifica nulla mantiene la revisione e non registra alcun evento di audit.
- **Effetto.** Il server che riceve la scrittura la applica prima di rispondere, senza riavvio, e svuota la propria cache, poiché le risposte memorizzate potrebbero provenire dal vecchio upstream. Gli altri server sullo stesso database si allineano entro circa 10 secondi. `applied_revision` è la revisione in vigore sul server che risponde; è inferiore a `revision` solo finché il server non applica la modifica.
- **Avvio.** Le zone salvate vengono caricate prima che il server risponda alla prima query. Se non possono essere lette, il server non si avvia, affinché i nomi di una zona privata non vengano mai inviati al DNS pubblico.
- **CA personalizzata.** Un forwarder che richiede un proprio file CA può essere configurato solo nel file di configurazione. `custom_ca` indica che ne è in uso uno; il percorso del file non viene mostrato.
- **Limiti.** Possono essere salvate al massimo 256 zone. La zona radice non è consentita: usare i forwarder globali per essa. Un server con `server.mode = "authoritative"` rifiuta una `PUT` con `409 resolver_disabled`.

CLI: `rdns-admin forward-zones list`, `set` e `delete`. MCP: `dns_list_forward_zones`, `dns_set_forward_zone`, `dns_delete_forward_zone`. Nell'interfaccia web: **Forward zones**.

## Accesso con un identity provider (`SEC-015`)

Le persone possono accedere all'interfaccia web tramite un provider OpenID Connect come Keycloak, Authelia o Microsoft Entra ID, con un ruolo ricavato dai loro gruppi. Autenticazione a due fattori, regole sulle password e blocco degli account rimangono in carico al provider. Per configurarlo, vedere [Accesso con un identity provider](/it/operations#sign-in-with-an-identity-provider). Gli script, `rdns-admin` e il server MCP continuano a utilizzare i token configurati.

Il flusso è l'authorization code flow con PKCE:

1. Il browser genera `state`, `nonce` e un PKCE verifier, li conserva e invia `state`, `nonce` e `code_challenge` (S256) a `/auth/oidc/start`. Apre poi l'`authorization_url` ottenuto.
2. Il provider rimanda il browser a `/login/callback` con un code. Il browser verifica `state`, quindi invia `code`, `code_verifier` e `nonce` a `/auth/oidc/complete`.
3. Il server riscatta il code con il proprio client secret e verifica l'ID token: firma, issuer, audience, scadenza e nonce. Se un gruppo dispone di un ruolo, risponde `201` con `token` e `session`.

Il token è un Bearer token come qualsiasi altro. Le regole:

- **Archiviazione.** Il server memorizza solo lo SHA-256 di un token, nella tabella PostgreSQL `api_sessions`, così ogni server collegato al database accetta la sessione.
- **Durata.** Una sessione termina dopo `session_minutes` (8 ore per impostazione predefinita), al logout o quando un amministratore la chiude. Non viene estesa dall'uso. Una persona può avere al massimo 16 sessioni aperte; la più vecchia termina per prima.
- **Ruoli.** `[[api.oidc.roles]]` viene letto ad ogni richiesta, quindi un ruolo rimosso dalla configurazione sparisce dopo il riavvio. I gruppi sono quelli al momento dell'accesso: una modifica sul provider ha effetto dal successivo.
- **Audit.** L'attore è `oidc:` seguito dal nome utente. Azioni: `session.create`, `session.end`, `session.revoke`.
- **Limiti.** Un body di accesso è al massimo 16 KiB e al massimo 8 accessi possono comunicare contemporaneamente con il provider; oltre tale limite la risposta è `503`.

Cosa raggiunge ciascun ruolo:

| Chiamante | Letture | Modifiche |
|---|---|---|
| `admin` sul server | Tutto | Tutto |
| `readonly` sul server | Tutto; può anche convertire e validare un'importazione ed eseguire una query diagnostica | Nulla |
| `admin` su una zona | Quella zona | Quella zona, inclusa l'eliminazione; non crea zone |
| `readonly` su una zona | Quella zona | Nulla |

Dove i ruoli si sovrappongono, prevale quello più elevato. Una zona corrisponde esattamente a quel nome: i sottodomini che costituiscono zone separate sono distinti. Un chiamante con ruoli solo su zone può anche leggere `/health`, `/capabilities`, `/openapi.json` e la propria sessione, e vede solo le proprie zone in `GET /api/v1/zones`. Tutto il resto restituisce `403 forbidden`, che esista oppure no. Le stesse regole valgono per una voce `[[api.tokens]]` con `zones`.

CLI: `rdns-admin auth whoami`, `auth sessions` e `auth revoke`. MCP: `dns_whoami`, `dns_list_sessions`, `dns_revoke_session`. Nell'interfaccia web: la pagina di accesso e **Settings**, *Open sessions*.

## Capacità e profilo di trust dei trasporti cifrati (`WIRE-003`, `WIRE-004`)

`GET /api/v1/capabilities` riporta ciascun trasporto in modo indipendente per i ruoli listener e upstream:

- **DoT (RFC 7858)**: listener `implemented` (multi-certificato TLS SNI `sni_certs` con corrispondenza esatta e wildcard a singola label secondo RFC 6125, fallback sul certificato predefinito, query in pipeline risposte non appena pronte, ripresa sessione, trasferimenti di zona, NOTIFY e aggiornamenti dinamici sotto `[authoritative.transfer]`) e upstream forwarding `implemented` (`[[resolver.dot_forwarders]]`, una connessione in pipeline per server, sostituita se chiusa, inattiva per 60 secondi o non più valida, verifica rigorosa PKIX CA + SNI/SAN, ALPN `"dot"`, `ca_file` opzionale, failover hedged, nessun fallback silenzioso in chiaro). Il listener impone TLS 1.2/1.3 tramite `rustls`, annuncia ALPN `"dot"`, valida `notBefore`/`notAfter` del certificato foglia all'avvio e al ricaricamento a caldo (rifiutando i certificati scaduti e preservando l'ultimo acceptor valido), applica limiti di connessione listener (256), processo e per sorgente oltre a timeout di handshake/idle/lettura/scrittura/query, ed esporta `rdns_dot_tls_handshakes_total{result}` e `rdns_dot_cert_not_after_timestamp_seconds`.
- **DoH (RFC 8484)**: listener `implemented` (auto-negoziazione HTTP/2 `h2` + HTTP/1.1 su TLS con multi-certificato TLS SNI `sni_certs`, `GET`/`POST` `application/dns-message` su percorso configurabile `/dns-query`, `Cache-Control: max-age=<min_ttl>` (`private` con cookie DNS), ricaricamento atomico a caldo del certificato, limiti condivisi per stream/sorgente) e upstream forwarding `implemented` (`[[resolver.doh_forwarders]]`, HTTP/2 + HTTP/1.1 POST `application/dns-message`, Message ID `0`, TTL ridotti in base all'header HTTP `Age`, `resolve()` IP:port fissato, `redirect::Policy::none()`, `no_proxy()`, limite 65535 byte, verifica rigorosa PKIX CA + SNI/SAN, failover hedged).
- **DoQ (RFC 9250)**: listener `implemented` (QUICv1 / TLS 1.3 con ALPN `"doq"`, 0-RTT disabilitato, multi-certificato TLS SNI `sni_certs`, uno stream bidirezionale per query DNS con prefisso di lunghezza big-endian a 2 byte e FIN, `DOQ_PROTOCOL_ERROR` su errore di protocollo, datagrammi riempiti alla MTU del percorso, trasferimenti di zona e NOTIFY sotto `[authoritative.transfer]`, validazione dell'indirizzo con pacchetti Retry mentre metà delle connessioni è in uso, ricaricamento atomico a caldo del certificato, limiti condivisi per stream/sorgente) e upstream forwarding `implemented` (`[[resolver.doq_forwarders]]`, TLS 1.3, ALPN `"doq"`, 0-RTT disabilitato, Message ID `0`, una connessione multiplexata per server, sostituita se chiusa, inattiva per 20 secondi o non più valida, datagrammi riempiti alla MTU del percorso, verifica rigorosa PKIX CA + SNI/SAN, failover hedged).

## Profilo dei nomi DNS IDNA (`RR-010`, RFC 5890 / RFC 5891)

- **Forma di input**: accetta label ASCII, U-label Unicode, A-label RFC 5891 (`xn--...`) e label DNS grezze non-IDNA (`_dmarc`, `_443._tcp`, wildcard `*`).
- **Forma di archiviazione e wire**: tutti i nomi vengono normalizzati secondo UTS #46 NonTransitional (`ß` diventa `xn--zca`, gli input NFC/NFD si normalizzano in modo identico) e persistiti/serviti come A-label ASCII canoniche minuscole con punto finale (`xn--mnchen-3ya.example.`).
- **Label grezze non-IDNA**: le label puramente ASCII fuori dal prefisso `xn--` possono contenere qualsiasi ottetto (RFC 2181 §11): `_dmarc`, `*`, `-a` oppure `0/25` di una zona inversa RFC 2317. Nel testo, un punto, un backslash, uno spazio, un carattere di controllo, un ottetto non-ASCII e `" ; ( ) @ $` sono scritti con un escape, `\X` o `\DDD`, e vengono salvati e restituiti come `\DDD`: `first\.last` diventa `first\046last`. In un URL, applicare la codifica percentuale al nome: `/api/v1/zones/0%2F25.2.0.192.in-addr.arpa`.
- **Label non valide**: A-label Punycode malformate o non canoniche, violazioni BiDi RFC 5893, separatori di punto non-ASCII (`U+3002`, `U+FF0E`, `U+FF61`), trattini iniziali/finali nelle label internazionalizzate, label vuote e label che superano i 63 ottetti dopo la codifica Punycode vengono rifiutate con `400` (`invalid_dns_label`, `dns_label_too_long`, `dns_label_hyphen`, `dns_name_empty_label`).
- **Visualizzazione U-label**: `protocol::idna_profile::display_unicode_dns_name` renderizza le A-label valide come U-label NFC preservando verbatim le label grezze e garantendo il round-trip senza perdite verso la A-label esatta.

## Garanzie architetturali e limite di propagazione del catalogo (`ARCH-001` - `ARCH-004`, `AUTH-007`)

- **Percorso di query in memoria (`ARCH-001`)**: i listener UDP, TCP e DoT rispondono esclusivamente da snapshot in memoria limitati (`ZoneCatalog` tramite `ArcSwap` e `CacheStore` con limiti di voci/byte configurati) e non eseguono mai query PostgreSQL sincrone sul percorso della richiesta DNS.
- **Limite di propagazione del catalogo (`ARCH-002`, parametro di rilascio)**: le modifiche e le importazioni di zone/record con commit si propagano dal `COMMIT` di PostgreSQL (tramite `LISTEN/NOTIFY` con riconciliazione periodica di fallback) alla visibilità DNS autoritativa wire entro **`<= 2.000 ms` max (`<= 1.000 ms` p95)** su deployment PostgreSQL locali/LAN.
- **Atomicità transazionale (`ARCH-003`)**: ogni modifica e importazione multi-record viene eseguita all'interno di una singola transazione PostgreSQL vincolata alla revisione di zona attesa (`If-Match` ETag). I writer concorrenti in gara sullo stesso ETag si serializzano in modo pulito (uno esegue il commit, uno riceve `412`); le transazioni fallite lasciano sia PostgreSQL sia il catalogo servito alla revisione con commit precedente.
- **Servizio last-known-good (`ARCH-004`)**: i ricaricamenti falliti di file di zona (errori di sintassi, `$INCLUDE` interrotti), gli snapshot PostgreSQL non validi che violano le invarianti di servizio e le importazioni rifiutate non scaricano né corrompono mai il catalogo attivo; lo snapshot valido precedente continua a rispondere fino alla riparazione.
- **Aggiornamenti dinamici (`AUTH-007`)**: disattivati per impostazione predefinita, nel qual caso i messaggi RFC 2136 UPDATE ricevono `NOTIMP` su UDP, TCP e DoT e non modificano nulla. Con `[authoritative.transfer]` abilitato, una zona accetta aggiornamenti solo dalle proprie reti `allow_update` e con una chiave TSIG consentita quando `require_tsig` o `allowed_tsig_keys` sono impostati; qualsiasi altro aggiornamento viene rifiutato. Gli aggiornamenti sono trasportati su UDP, TCP e DoT; su DoH e DoQ un UPDATE riceve sempre `NOTIMP` e non modifica nulla. `allow_update` richiede `source = "database"`. Gli aggiornamenti per una zona secondaria vengono rifiutati a meno che il client non rientri in `allow_update_forwarding` della zona; in tal caso decide il primario e questo server li registra nei log senza generare un evento di audit. Un aggiornamento accettato acquisisce lo stesso lock di zona di una scrittura API, avanza la revisione di zona e viene registrato nel log di audit con `actor_role` `ddns`, `actor` `tsig:<key name>` (o `ip:<client address>` senza TSIG) e azione `zone.dynamic_update`. I suoi record compaiono nell'elenco record come qualsiasi altro.

## Capacità di validazione DNSSEC del resolver e minimizzazione QNAME (`REC-005`, `REC-006`)

- **Validazione DNSSEC (`REC-005`)**: `GET /api/v1/capabilities` riporta `features.dnssec` come `enabled` quando resolver e validazione DNSSEC sono attivi, e `disabled` altrimenti. La rotazione automatica dei trust anchor per la root e per le zone configurate (RFC 5011, stato atomico durevole con fsync/locking), le prove di negazione autenticata NSEC/NSEC3/Opt-Out, il rifiuto fail-closed di risposte Bogus/Indeterminate (con disciplina di bypass `CD=1`) e i test di conformità fissati con BIND 9 + Unbound + Knot vengono eseguiti continuamente in CI.
- **Minimizzazione QNAME (`REC-006`, RFC 9156 / RFC 8020)**: `GET /api/v1/capabilities` riporta sia `features.qname_minimization` (`enabled` o `disabled`) sia un oggetto strutturato `qname_minimization` (`configured`, `effective`, `reason`). In modalità forwarding (`resolution_mode = "forwarder"`), il server emette un avviso all'avvio se è configurato `qname_minimization = true`, invia la domanda originale del client ai forwarder configurati e riporta `effective: false` con `reason: "forwarding_mode_sends_original_question"` e `features.qname_minimization: "disabled"`.
- **Trasferimenti di zona e ambito DNSSEC autoritativo (`AUTH-006`, `AUTH-008`)**: `GET /api/v1/capabilities` riporta `features.zone_transfers = "enabled"` quando la modalità autoritativa è attiva e `[authoritative.transfer].enabled = true` (supportando AXFR RFC 5936, IXFR RFC 1995, NOTIFY RFC 1996 e TSIG RFC 8945 opt-in su TCP/DoT/DoQ e UDP), e `"disabled"` per impostazione predefinita (fail-closed `NOTIMP`). `authoritative_dnssec` riporta `record_storage_and_serving = "enabled"` in modalità autoritativa/both, e `online_zone_signing = "enabled"` più `key_rollover = "enabled"` (con `authenticated_responses_require_pre_signed_records = false`) quando `[authoritative.dnssec].enabled = true` (`"disabled"` e `true` altrimenti).
