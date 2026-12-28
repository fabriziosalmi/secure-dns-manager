---
description: "Eseguire rdns insieme ad Active Directory: inoltrare le zone AD ai domain controller o mantenere una copia in sola lettura, con zone inverse e record SRV."
---

# Active Directory

Mantenere le zone Active Directory (AD) sui domain controller (DC) e lasciare che `rdns` risponda ai client per tutto il resto. `rdns` non può sostituire il DNS integrato in AD: non supporta GSS-TSIG, necessario agli aggiornamenti dinamici sicuri da parte di Windows.

Esistono due modi per risolvere i nomi AD tramite `rdns`.

| | Zona di forward | Zona secondaria |
| --- | --- | --- |
| Dove si trovano i dati | Solo sui DC | Copia in sola lettura in `rdns` |
| Tutti i DC irraggiungibili | Solo risposte in cache | Risposte fino al tempo di expire SOA |
| Modifiche visibili | Alla scadenza del TTL in cache | Al successivo refresh SOA, o su NOTIFY |
| Configurazione richiesta sui DC | Nessuna | Consentire i trasferimenti di zona |
| `server.mode` | `resolver` o `both` | `both` |

Iniziare con una zona di forward. Usare una zona secondaria quando i client devono continuare a risolvere i nomi AD anche mentre i DC non sono raggiungibili.

Gli esempi usano il dominio `corp.local`, la rete `10.0.0.0/24`, i DC su `10.0.0.10` e `10.0.0.11`, e `rdns` su `10.0.0.53`.

In entrambi i casi, consentire la ricorsione ai client. Per impostazione predefinita è consentita solo all'host stesso:

```toml
[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/24"]
```

## Inoltrare le zone

```toml
[[resolver.forward_zones]]
name = "corp.local"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false

[[resolver.forward_zones]]
name = "0.0.10.in-addr.arpa"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false
```

- La prima voce copre ogni nome sotto `corp.local`, inclusi i record SRV sotto `_msdcs.corp.local`.
- Aggiungere una voce per ciascuna zona inversa gestita dai DC.
- `dnssec = false` disattiva la validazione solo per quella zona. Senza questa impostazione, una zona AD non firmata risponde solitamente con `SERVFAIL`; vedere [Inoltrare una zona privata ai propri server](/it/use-cases#forward-a-private-zone-to-its-own-servers) per il motivo e il rischio.
- Con PostgreSQL e l'API di gestione, la pagina **Forward zones** della UI web esegue la stessa operazione senza riavvio; vedere [Zone di forward](/it/api#forward-zones-mgmt-018).

## Oppure mantenere una copia in sola lettura

```toml
[server]
mode = "both"

[[authoritative.secondary_zones]]
zone = "corp.local"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]

[[authoritative.secondary_zones]]
zone = "_msdcs.corp.local"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]

[[authoritative.secondary_zones]]
zone = "0.0.10.in-addr.arpa"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]
```

- Elencare `_msdcs.corp.local` separatamente quando i DC la gestiscono come zona autonoma, come avviene normalmente per il dominio radice della foresta. In caso contrario, una copia di `corp.local` conterrebbe solo la delega e i client non riuscirebbero a trovare i DC.
- Non creare le stesse zone in PostgreSQL o come file di zona.
- La copia viene mantenuta in memoria. Dopo un riavvio, `rdns` ha bisogno di un DC raggiungibile per ricaricarla.
- `rdns` aggiorna la zona all'intervallo indicato nel record SOA della zona. Per aggiornare invece su NOTIFY, impostare `[authoritative.transfer]` `enabled = true` e `allow_notify = ["10.0.0.10/32", "10.0.0.11/32"]`.

Su un DC, consentire il trasferimento esclusivamente verso `rdns`, per ciascuna zona:

```powershell
Set-DnsServerPrimaryZone -Name "corp.local" `
  -SecureSecondaries TransferToSecureServers -SecondaryServers 10.0.0.53 `
  -Notify NotifyServers -NotifyServers 10.0.0.53
```

Il trasferimento è limitato per indirizzo e non è né firmato né cifrato.

## Evitare un loop di inoltro

I DC possono usare `rdns` come forwarder per i nomi pubblici. In questo caso, inoltrare loro solo le zone che gestiscono realmente. Se `rdns` inoltra `0.0.10.in-addr.arpa` a un DC che non possiede quella zona, il DC rimanda la query a `rdns` e i due continuano a rimbalzarla fino al timeout.

Mantenere i DC stessi configurati per usare i DC come DNS, non `rdns`.

## Aggiornamenti dinamici

I membri del dominio inviano i propri aggiornamenti al server primario indicato nel record SOA della zona, che `rdns` restituisce invariato. Devono quindi poter raggiungere i DC sulla porta 53, UDP e TCP, anche quando `rdns` è l'unico resolver configurato. `rdns` rifiuta gli aggiornamenti destinati alla propria copia di una zona. Con `allow_update_forwarding` li inoltra ai DC, ma questo non aiuta i membri del dominio la cui zona accetta solo aggiornamenti sicuri: `rdns` non inoltra la negoziazione delle chiavi (GSS-TSIG) necessaria a questi ultimi.

## Verifica

Sostituire i nomi e gli indirizzi con i propri:

```sh
dig @10.0.0.53 dc1.corp.local A
dig @10.0.0.53 _ldap._tcp.dc._msdcs.corp.local SRV
dig @10.0.0.53 _kerberos._tcp.corp.local SRV
dig @10.0.0.53 -x 10.0.0.10
```

Ogni comando deve restituire `NOERROR` con una risposta. Poi testare un singolo client prima di modificare il DHCP per tutti gli altri:

```powershell
nltest /dsgetdc:corp.local /force
```

| Risultato | Causa probabile |
| --- | --- |
| `SERVFAIL` su ogni nome AD | Manca `dnssec = false`, oppure nessun DC risponde |
| `NXDOMAIN` su ogni nome AD | La zona non è configurata in `rdns`, quindi la query è stata inviata al DNS pubblico |
| I nomi host si risolvono, i nomi `_msdcs` no | `_msdcs.corp.local` manca dalle zone secondarie |
| `REFUSED` | La rete del client non è presente in `security.allow_recursion` |
