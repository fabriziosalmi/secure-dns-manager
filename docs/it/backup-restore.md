---
description: "Eseguire backup e ripristino del database PostgreSQL con script verificati tramite checksum e controllare un ripristino."
---

# Backup e ripristino di PostgreSQL

Secure DNS Manager memorizza lo stato delle zone autoritative in PostgreSQL. Eseguire il backup del database con
gli strumenti nativi di dump consistente di PostgreSQL; non esportare credenziali del database,
token API, ambiente dei container o configurazioni host non correlate dentro un backup
di dati DNS. Trattare il contenuto delle zone come dati operativi sensibili e cifrare i file
di backup a riposo e durante il trasferimento secondo la policy di gestione delle chiavi
del proprio deploy.

## Consistenza e perimetro di ripristino

`pg_dump` esegue uno snapshot transazionalmente consistente di un singolo database. Le transazioni
di zone e record confermate sono rappresentate insieme; le scritture confermate dopo
l'avvio dello snapshot restano al di fuori di esso. I ruoli del database e le impostazioni
a livello di cluster non sono inclusi. Predisporre separatamente un database di destinazione vuoto e
ripristinare le estensioni PostgreSQL compatibili prima di avviare il servizio. Le migrazioni
dello schema e la relativa cronologia SQLx sono all'interno del dump del database. Il server non
esegue mai migrazioni: rifiuta di avviarsi quando lo schema ripristinato è precedente o successivo
al proprio binario, quindi applicare le migrazioni in sospeso con `rdns --migrate-only` e validare prima
la versione di destinazione in un ambiente temporaneo.

Il dump viene eseguito e ripristinato con `--no-owner --no-acl`, quindi gli oggetti ripristinati
appartengono al ruolo che ha eseguito `pg_restore` e non possiedono grant. Eseguire
`deploy/db-init.sql` come superuser di bootstrap dopo ogni ripristino: crea
i ruoli `rdns_migrate` e `rdns_app` se necessario, trasferisce la proprietà a
`rdns_migrate` e imposta i privilegi minimi descritti in
[Ruoli e migrazioni del database](/it/operations#ruoli-e-migrazioni-del-database).

Il servizio ricostruisce in memoria il catalogo autoritativo a partire da PostgreSQL
all'avvio. Un ripristino riuscito deve quindi essere verificato sia sul lato database
sia sul lato di erogazione DNS prima di indirizzarvi il traffico.

## Creare e verificare un backup

Usare lo script di backup hardened incluso [`deploy/scripts/backup-postgres.sh`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/scripts/backup-postgres.sh) (imposta `umask 077`, rifiuta URL di connessione negli argomenti CLI, scrive un file sidecar `.sha256` e verifica l'integrità dell'archivio con `pg_restore --list`):

```sh
PGHOST=127.0.0.1 PGUSER=rdns PGDATABASE=rdns \
  ./deploy/scripts/backup-postgres.sh /secure/backup/path
```

Oppure eseguire la sequenza manuale equivalente in una directory protetta con permessi restrittivi sui file. Mantenere i dettagli di connessione nel secret manager dell'operatore o in una configurazione protetta del servizio PostgreSQL; non inserire credenziali in un URL da riga di comando, in un argomento di script, in un backup o nella cronologia della shell.

```sh
umask 077
backup_dir=/secure/backup/path
backup_file="$backup_dir/rdns-rdns-$(date -u +%Y%m%dT%H%M%SZ).dump"

pg_dump --format=custom --no-owner --no-acl --file="$backup_file" rdns
sha256sum "$backup_file" > "$backup_file.sha256"
sha256sum --check "$backup_file.sha256"
pg_restore --list "$backup_file" >/dev/null
```

Backup e checksum devono essere copiati e conservati come un'unica unità. Archiviare il
checksum tramite un canale di integrità indipendente quando i backup attraversano un confine
di trust. Registrare l'identità del database sorgente, la versione di PostgreSQL, l'orario del dump,
la revisione dell'applicazione sorgente e il checksum del backup nell'inventario backup
dell'operatore. Un checksum rileva modifiche accidentali; non autentica
il backup se sia il dump sia il checksum vengono sostituiti.

## Ripristinare in una nuova istanza PostgreSQL

Predisporre un'istanza PostgreSQL pulita e un database vuoto, poi eseguire lo script di ripristino incluso [`deploy/scripts/restore-postgres.sh`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/deploy/scripts/restore-postgres.sh), che verifica il sidecar SHA-256 in modalità fail-closed prima di invocare `pg_restore --exit-on-error --no-owner --no-acl`:

```sh
createdb rdns_restore
PGHOST=127.0.0.1 PGUSER=rdns \
  ./deploy/scripts/restore-postgres.sh "$backup_file" rdns_restore
```

Oppure eseguire i comandi manuali equivalenti. Fornire le credenziali di connessione tramite ambiente protetto o un file passfile di PostgreSQL con permessi 0600, mai come argomenti letterali del comando.

```sh
sha256sum --check "$backup_file.sha256"
createdb rdns_restore
pg_restore --single-transaction --exit-on-error --no-owner --no-acl --dbname=rdns_restore "$backup_file"
```

Dopo il ripristino, eseguire `deploy/db-init.sql` sul database ripristinato e poi
`rdns --migrate-only` (vedere sopra). Verificare il livello di migrazione dello schema atteso e
metadati di zona e righe di record rappresentativi. Avviare la build di `rdns` prevista contro il database
ripristinato in una rete isolata. Confermare che l'API di gestione restituisca la zona
e i record attesi, poi interrogare il listener DNS autoritativo ripristinato e confrontare
le risposte con owner, tipo, classe, TTL e RDATA attesi. Confermare che i log non contengano
errori di migrazione, caricamento del catalogo o listener prima di instradare il traffico. Mantenere il
database precedente intatto finché il servizio ripristinato non ha superato questi controlli.

## Chiavi DNSSEC e stato delle trust anchor

PostgreSQL contiene zone e record, non il materiale DNSSEC. Con
`[authoritative.dnssec] enabled = true`, le chiavi di firma di ogni zona sono file
in `key_directory` (predefinita `/var/lib/rdns/keys`, un `*.keys.json` per zona).
Un server che non trova chiavi per una zona genera un nuovo KSK e un nuovo ZSK e
firma con quelli. Dopo un ripristino senza quella directory, la zona viene servita
firmata da chiavi che il record DS nella zona padre non riconosce, e i resolver
che validano ne rifiutano le risposte finché la zona padre non pubblica un nuovo DS.

- Eseguire il backup di `key_directory` insieme al dump del database, con la
  stessa protezione: contiene chiavi private.
- Se `RDNS_DNSSEC_KEY_ENCRYPTION_KEY` è impostata, i file sono cifrati
  (`rdns-encrypted-key-bundle-v1`) e non si leggono senza quella chiave. Tenere la
  chiave nel secret manager, mai nello stesso backup dei file.
- Ripristinare la directory prima del primo avvio. Il server rifiuta una
  directory delle chiavi che non appartiene al suo utente effettivo o è
  scrivibile da gruppo o da altri, e un file di chiave che è un symlink o non ha
  modo `0600`: ripristinare conservando i permessi (ad esempio
  `tar --preserve-permissions`) ed eseguire `chown -R` verso l'utente del servizio.

Con `dnssec_trust_anchor_state_file` impostato, il resolver conserva lo stato
RFC 5011 delle trust anchor in quel file, più un file accanto per ogni zona
tracciata sotto la radice. Eseguire il backup anche di questi file. Se mancano
all'avvio, il tracciamento riparte dalle trust anchor configurate o incluse nel
pacchetto; un file che non si decodifica viene rifiutato, non sostituito con
quelle trust anchor.

## Regressione automatica

`tests/parity/run.sh` verifica questo percorso di ripristino a ogni esecuzione completa di parità.
Crea una fixture confermata, esegue il dump del database isolato in formato custom
PostgreSQL, scrive e verifica un sidecar SHA-256, controlla che il dump non contenga
né il token API né la password del database, ripristina il dump in un
container PostgreSQL temporaneo inizializzato separatamente, esegue `deploy/db-init.sql`
su di esso, avvia la stessa immagine `rdns` collegandola come `rdns_app` e verifica la
fixture tramite REST autenticato e una risposta UDP autoritativa. Tutti i container, volumi,
file di backup, credenziali temporanee e porte host vengono ripuliti dal runner.
La stessa esecuzione crea uno schema intenzionalmente in conflitto, conferma che
`rdns --migrate-only` esca con codice diverso da zero quando la migrazione SQLx iniziale fallisce e controlla che un indice
creato in precedenza in quella transazione di migrazione sia stato sottoposto a rollback e che la migrazione
non sia stata registrata come riuscita.
