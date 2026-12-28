---
description: "I 43 tipi di record gestiti tramite UI, API, CLI e MCP, con i relativi codici IANA e come ciascuno viene verificato."
---

# Inventario del supporto ai tipi di record gestiti

**Scopo:** inventario degli editor di record gestiti dichiarati e delle evidenze cross-superficie attualmente registrate. La fonte del registro è fissata separatamente; questo file non è una dichiarazione di conformità RFC.

## Come leggere questo inventario

- **Editor UI** indica che il tipo è presente in `ui/src/lib/recordTypes.ts`; non dimostra che il server accetti qualsiasi input o che archiviazione e servizio funzionino per ogni valore.
- **Percorso API** indica che il server dispone di una mappatura mnemonica e di un percorso parser/validatore RDATA in `src/auth/database.rs` e `src/api/validation.rs`. La sola presenza nei sorgenti non costituisce verifica end-to-end.
- **Evidenza di parità** proviene dalla matrice isolata `tests/parity/run.sh`. L'ultima esecuzione verifica creazione/lettura/aggiornamento/disattivazione/eliminazione tramite UI autenticata, REST, CLI e MCP, oltre all'output wire DNS autoritativo per tutti i 43 tipi dichiarati nella UI. Questa è parità di interfaccia e persistenza per le fixture testate, non conformità completa al protocollo DNS o alle RFC.
- L'API nel repository accetta la classe gestita IN. SOA utilizza le impostazioni di zona e non è un editor di record ordinario. I dati numerici RFC 3597 `TYPE####` dispongono di un percorso generico. Ogni codice di tipo dati è accettato, compreso l'intervallo riservato da RFC 6895 per usi futuri e i codici per uso privato; i codici query/meta, 0 e 65535 sono rifiutati. Lo snapshot fissato classifica ogni assegnazione elencata e ogni intervallo non assegnato, ma la classificazione non implica un codec tipizzato o supporto di prodotto.

## Tipi gestiti dichiarati nella UI

| Tipo | Codice IANA | Editor UI | Percorso sorgente API/parser | Evidenza di parità registrata |
|---|---:|---|---|---|
| A | 1 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| AAAA | 28 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| NS | 2 | Sì | Sì | Creazione UI apex, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| CNAME | 5 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| PTR | 12 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| MX | 15 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| AFSDB | 18 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; wire autoritativo esatto; elaborazione addizionale A nella zona |
| X25 | 19 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; validazione indirizzo decimale RFC 1183, quotato o meno; wire autoritativo esatto |
| ISDN | 20 | Sì | Sì | CRUD autenticato UI/REST/CLI/MCP; indirizzo IA5 RFC 1183 e sottoindirizzo esadecimale opzionale; wire autoritativo esatto; elaborazione addizionale RT |
| RT | 21 | Sì | Sì | CRUD autenticato UI/REST/CLI/MCP; wire RFC 1183 preferenza/host-intermedio; decodifica legacy compressa; elaborazione addizionale A/X25/ISDN nella zona |
| TXT | 16 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| SRV | 33 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| CAA | 257 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI; applica flag/tag RFC 8659 §4.1 e validazione dei valori di proprietà `issue`/`issuewild`/`iodef` da §4.2 a §4.4 |
| DS | 43 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, riavvio del processo, wire autoritativo, eliminazione UI |
| DNSKEY | 48 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, riavvio del processo, wire autoritativo, eliminazione UI |
| RRSIG | 46 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, riavvio del processo, wire autoritativo, eliminazione UI |
| NSEC | 47 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| NSEC3 | 50 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| SVCB | 64 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI; interoperabilità RFC 9460 ancora aperta |
| HTTPS | 65 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI; interoperabilità RFC 9460 ancora aperta |
| NSEC3PARAM | 51 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| HINFO | 13 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| DNAME | 39 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo sull'owner, eliminazione UI. Un nome sotto l'owner riceve risposta secondo RFC 6672 §3.2 passo C: il DNAME, un CNAME sintetizzato con il TTL del DNAME, poi il riavvio della ricerca sul nome sostituito all'interno della stessa zona (limiti di hop e cicli condivisi con la catena CNAME); una sostituzione troppo lunga restituisce YXDOMAIN (§2.2); con DO=1 viene aggiunto il RRSIG memorizzato del DNAME e il CNAME sintetizzato non è firmato. I test del motore `auth::dname_tests::*` confrontano le sezioni di risposta byte per byte; riga di parità `AUTH-001 DNAME substitution on the wire`. L'API (409 `dname_conflict`), il controllo di importazione (400) e il loader dei file di zona rifiutano dati sotto un owner DNAME e un secondo DNAME sullo stesso owner (§2.4), DNAME accanto a un NS non-apex (§2.3) e owner DNAME wildcard (§3.3); un CNAME accanto a un DNAME genera `cname_conflict`. Un aggiornamento dinamico può aggiungere un DNAME sopra nomi esistenti, che restano nascosti finché non viene rimosso (§5.2). |
| NAPTR | 35 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| CERT | 37 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| SSHFP | 44 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| TLSA | 52 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| SMIMEA | 53 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| CDS | 59 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| CDNSKEY | 60 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| OPENPGPKEY | 61 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI; il parser verifica Base64 ma non la semantica dei pacchetti OpenPGP |
| ZONEMD | 63 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI; il digest viene memorizzato/servito, non calcolato o verificato |
| URI | 256 | Sì | Sì | Creazione UI, lettura REST/CLI/MCP, wire autoritativo, eliminazione UI |
| RP | 17 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; wire autoritativo esatto e `dig` di BIND |
| LOC | 29 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione UI/REST/CLI/MCP; RDATA esatto RFC 1876 e `dig` di BIND |
| CSYNC | 62 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione UI/REST/CLI/MCP; RDATA di esempio esatto RFC 7477 e `dig` di BIND; nessun workflow di sincronizzazione parental-agent |
| WKS | 11 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MD | 3 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MF | 4 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MB | 7 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MG | 8 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MR | 9 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
| MINFO | 14 | Sì | Sì | Creazione, lettura, aggiornamento, disattivazione, eliminazione autenticati UI/REST/CLI/MCP; parità wire autoritativa |
## Comportamento di gestione aggiuntivo

| Capacità | Stato osservato |
|---|---|
| SOA | Gestito tramite campi di creazione/aggiornamento della zona; omesso dal CRUD ordinario dei record. |
| Classe | L'API accetta solo IN per le zone gestite. Il parsing di CH e HS nel modello di protocollo non implica supporto per le zone gestite. |
| Codici di tipo numerici | RDATA generico RFC 3597 è accettato per i codici 1-127 e 256-65534: gli intervalli di tipo dati RFC 6895, l'intervallo riservato per uso futuro (61440-65279), che RFC 3597 §2 non esenta, e l'uso privato. I codici 0 e OPT/41, l'intervallo QTYPE/meta 128-255 e il codice 65535 sono rifiutati. Il checker fissato classifica ogni riga IANA per ruolo nello spazio dei codici e separatamente per flag di ciclo di vita, validando i sentinella per assegnazioni obsolete, deprecate, sperimentali, temporanee e sconsigliate. Le assegnazioni obsolete, deprecate, sperimentali e temporanee negli intervalli dati restano idonee per archiviazione/servizio opaco RFC 3597; questo non implica semantica RDATA tipizzata. SPF (TYPE 99) è contrassegnato come sconsigliato per SPF versione 1 da RFC 7208, mentre il suo stato generico di tipo dati DNS resta distinto. |
| Import/export | Importazione ed esportazione usano il documento JSON di questo progetto (`secure-dns-manager.zone-export` versione 1) tra REST, CLI, MCP e UI, con anteprima, applicazione atomica, job asincroni opzionali e avvisi di canonicalizzazione. Un file di zona BIND viene prima convertito in quel documento, secondo la [grammatica dichiarata](/it/api#bind-zone-file-import). |
| Inventario IANA | Snapshot XML fissato e generatore/checker deterministico offline sono presenti. Il checker verifica hash/data dello snapshot, output normalizzato del registro, categoria di spazio dei codici e sentinella di ciclo di vita, e che ogni mnemonico e codice numerico dichiarato nella UI sia mappato attraverso UI, API/PostgreSQL, mappe wire Rust, parser master-file, CLI e percorsi MCP. Non abilita tipi automaticamente. |

Il registro RR TYPE fissato contiene 110 voci al 2026-10-16. Include le assegnazioni temporanee `DELEGPARAM` (54) e `DELEG` (61440), nessuna delle quali è dichiarata nella UI. Entrambe possono essere archiviate e servite come dati opachi RFC 3597, senza la semantica di delega che `DELEG` è destinato ad avere. Il checker mantiene separata la categoria dello spazio dei codici dal ciclo di vita; semantica indipendente e interoperabilità restano esterne a questo inventario.

## Verifica del registro

La UI offre 43 tipi gestiti. `scripts/check_iana_dns_types.py` verifica ogni mnemonico e codice numerico rispetto al registro IANA fissato in `spec/iana/`, tra UI, API e mappatura PostgreSQL, mappe wire Rust, parser dei file di zona, CLI e adattatore MCP.
