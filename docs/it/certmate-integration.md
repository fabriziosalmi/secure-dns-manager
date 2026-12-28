---
description: "Emetti, rinnova e distribuisci certificati TLS per i listener DoT, DoH e DoQ, ricaricandoli senza riavviare il server."
---

# Certificati TLS per DoT, DoH e DoQ

Usa [CertMate](https://github.com/fabriziosalmi/certmate) per emettere, rinnovare e distribuire i certificati TLS per i listener **DoT (RFC 7858)**, **DoH (RFC 8484)** e **DoQ (RFC 9250)**, ricaricandoli senza riavviare il server. CertMate è un gestore di certificati dello stesso autore; qualsiasi strumento che scriva file PEM funziona allo stesso modo.

## Come funziona il ricaricamento

- `rdns` supporta la selezione del certificato TLS SNI per nome host (`sni_certs`) su `[listeners.tls]`, `[listeners.doh]` e `[listeners.doq]` con nomi host esatti e wildcard a singola etichetta (`*.example.com`, RFC 6125).
- A `SIGHUP` (o `rdns-control reload-tls`), ogni listener (DoT, DoH, DoQ) rilegge in modo indipendente il proprio certificato predefinito e ogni voce `sni_certs` configurata, valida `notBefore` e `notAfter` su ciascun certificato foglia ed esegue uno swap atomico per listener. Se un qualsiasi certificato rinnovato per un listener manca, è corrotto o scaduto, quel listener applica fail-closed e continua a servire gli ultimi certificati validi noti.
- Le letture restano consentite sotto confinamento Linux Landlock (`[security].sandbox = true`), quindi i ricaricamenti dei certificati via `SIGHUP` continuano a funzionare senza riavviare `rdns`.

## 1. Configurazione SNI multi-certificato

Configura una coppia certificato/chiave predefinita più eventuali voci `sni_certs` che puntano ai percorsi PEM distribuiti da CertMate:

```toml
[listeners.tls]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"

[[listeners.tls.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"

[[listeners.tls.sni_certs]]
server_name = "*.resolver.example.com"
cert = "/etc/rdns/certs/resolver.example.com/fullchain.pem"
key = "/etc/rdns/certs/resolver.example.com/privkey.pem"

[listeners.doh]
addresses = ["0.0.0.0:443", "[::]:443"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"
path = "/dns-query"

[[listeners.doh.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"

[listeners.doq]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/certs/default/fullchain.pem"
key = "/etc/rdns/certs/default/privkey.pem"

[[listeners.doq.sni_certs]]
server_name = "dns.example.com"
cert = "/etc/rdns/certs/dns.example.com/fullchain.pem"
key = "/etc/rdns/certs/dns.example.com/privkey.pem"
```

Assicurati che le chiavi private siano leggibili solo da root e dal gruppo di servizio `rdns` (`0640 root:rdns`).

## 2. Hook di deploy atomico dopo il rinnovo CertMate

Scrivi i file rinnovati su un percorso temporaneo e rinominali in modo atomico nella destinazione finale così che `rdns` non osservi mai un file PEM scritto a metà, poi invia `SIGHUP`:

```bash
#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:?usage: deploy-rdns-cert.sh <domain> <fullchain.pem> <privkey.pem>}"
SRC_CERT="${2:?missing fullchain path}"
SRC_KEY="${3:?missing privkey path}"
DEST_DIR="/etc/rdns/certs/${DOMAIN}"

install -d -m 0750 -o root -g rdns "$DEST_DIR"
install -m 0644 -o root -g rdns "$SRC_CERT" "${DEST_DIR}/fullchain.pem.new"
install -m 0640 -o root -g rdns "$SRC_KEY" "${DEST_DIR}/privkey.pem.new"
mv -f "${DEST_DIR}/fullchain.pem.new" "${DEST_DIR}/fullchain.pem"
mv -f "${DEST_DIR}/privkey.pem.new" "${DEST_DIR}/privkey.pem"

# Trigger atomic validation and hot reload across DoT, DoH, and DoQ.
systemctl reload rdns || kill -HUP "$(cat /var/run/rdns/rdns.pid)"
```

## 3. Verifica

Conferma che il certificato foglia atteso venga servito per ogni nome host SNI senza interrompere le connessioni esistenti:

```bash
# Exact SNI match (DoT)
openssl s_client -connect 127.0.0.1:853 -servername dns.example.com -alpn dot </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -dates

# Prometheus earliest-expiry metric for the DoT listener (default and DoT sni_certs; needs [metrics] enabled = true)
curl -fsS http://127.0.0.1:9153/metrics | grep rdns_dot_cert_not_after_timestamp_seconds
```

Quando usi `[[resolver.dot_forwarders]]`, `[[resolver.doh_forwarders]]` o `[[resolver.doq_forwarders]]` verso una CA CertMate privata, fai puntare `ca_file` al bundle PEM della CA esportata.
