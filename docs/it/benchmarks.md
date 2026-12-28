---
description: "Misure di latenza e memoria, metodo e runner utilizzati, e come riprodurle."
---

# Benchmark

## Baseline a carico fisso, versione 1.18.0 (`6cd9eb4`, runner ospitato su GitHub, 18/18 senza perdite)

Misurato tramite `.github/workflows/benchmark.yml` (run `#49536193880`, `--reject-developer-host`, `--profile-set all`, `--duration 10`, `--repetitions 3`, 32 client, 2 thread mittenti, tetto offerto 3.000 QPS) su una rete Docker isolata RFC 2544 (`2 vCPU`, `1 GiB RAM` per container) in esecuzione su Linux `ubuntu-24.04` ospitato da GitHub (`x86_64`, kernel `7.0.0-1018-aws`):

- **Provenienza dei sorgenti:** commit pulito `6cd9eb43bf0bce9db6f6dac52b2fbec0201080c3` (`git_dirty: false`)
- **SHA-256 binario:** `0cb5cf7861d7f073262c029201ffe0283b61c954b93aa9e65d184e404d4333fa`
- **SHA-256 `Cargo.lock`:** `2d59556d2ac77def6b055b94784b1e95510821d7971109933359aaa5937ee7d8`
- **Stato:** `passed` (**18/18 campioni senza perdite**, 0 errori, 100% `NOERROR`)
- **Picchi di memoria (`VmHWM` / cgroup):** `authority` `16,192 KiB` (`15.8 MiB`, cgroup `12.9 MiB`); picco `resolver` `145,868 KiB` (`142.4 MiB`, cgroup `139.7 MiB`).

| Profilo / Target | QPS completati (mediana) | `qps_stdev` | p50 (ms) | p95 (ms) | p99 (ms) | Senza perdite |
|---|---:|---:|---:|---:|---:|:---:|
| `authoritative-udp` (`rdns`) | 2,999.99 | 0.0006 | 0.044 | 0.067 | 0.087 | 3 / 3 |
| `authoritative-tcp` (`rdns`) | 3,000.00 | 0.0296 | 0.043 | 0.069 | 0.077 | 3 / 3 |
| `recursive-cache-hit` (`rdns`) | 3,000.00 | 0.0008 | 0.038 | 0.058 | 0.075 | 3 / 3 |
| `recursive-cache-hit` (`Unbound`) | 2,999.99 | 0.0052 | 0.036 | 0.051 | 0.063 | 3 / 3 |
| `recursive-miss-fwd` (`rdns`) | 2,999.99 | 0.0100 | 0.131 | 0.195 | 0.303 | 3 / 3 |
| `recursive-miss-fwd` (`Unbound`) | 2,999.99 | 0.0014 | 0.089 | 0.143 | 0.255 | 3 / 3 |

## Framing DNS over TCP (`TCP_NODELAY` e scrittura singola)

Misurato con `bench/reproducible/run.py` su una rete Docker isolata (`authoritative-tcp`, tetto offerto 3.000 QPS, 3 x 10s ripetizioni, 32 client, 2 thread):

| Metrica (`authoritative-tcp`) | Prima (`1e79c2e`, laptop) | Dopo (`f2730fd`, stesso laptop) |
|---|---|---|
| Latenza p50 | 10.751 ms | 0.211 ms (-98.0%) |
| Latenza p95 | 12.031 ms | 2.367 ms |
| Latenza p99 | 12.799 ms | 2.367 ms (rep2) |
| Mediana QPS completati | 2,988.07 QPS | 2,999.88 QPS (`qps_stdev = 0.040`) |

Causa radice: `src/listener/mod.rs` (helper stream condiviso) in precedenza lasciava `TCP_NODELAY` disabilitato ed emetteva due scritture separate per ogni messaggio DNS RFC 7766 (prefisso di lunghezza di 2 byte, poi payload), innescando stalli Nagle + Delayed ACK (~10 ms/query). Unire prefisso e payload in una singola scrittura e abilitare `TCP_NODELAY` ha eliminato lo stallo.

Nota: le esecuzioni su macchine di sviluppo non sono SLO di rilascio; vedi `PERF-004` e `PERF-005` in `SPECS.md`.

## Benchmark riproducibile in container

L'harness versionato in `bench/reproducible` compila l'esatto commit sorgente, avvia `rdns` autoritativo, `rdns` ricorsivo e Unbound su una rete Docker isolata, valida i flag di risposta e i dati A, poi esegue profili accoppiati cache-hit e forwarded-miss con `dnsperf`. La fixture non ha rotte DNS esterne. Qualsiasi perdita di risposta o risposta diversa da NOERROR rifiuta il campione. L'esecuzione predefinita usa tre ripetizioni da 10 secondi e scrive output grezzo, campioni di risorse, un riepilogo e un manifest di provenienza nella directory ignorata `bench/results/runs/`.

Esegui una baseline completa da un checkout pulito:

```sh
python3 bench/reproducible/run.py \
  --duration 10 --repetitions 3 --clients 32 --threads 2 \
  --qps-cap 3000 --miss-count 120000
```

Il tetto QPS è un limite di carico offerto, non un massimo misurato. Aumentalo solo come passo di carico separato e conserva le esecuzioni fallite: una perdita diversa da zero significa che il campione è rifiutato.

### Curva di saturazione riproducibile

Passa `--saturation-qps-caps` per aggiungere una curva di carico al gate a carico fisso. Ogni ripetizione misura tutti e sei i profili (UDP/TCP autoritativo, cache hit di `rdns` e Unbound, forwarded miss di `rdns` e Unbound) a ogni livello di carico offerto. I livelli QPS sono ordinati, poi ruotati/invertiti tra le ripetizioni; l'ordine di misurazione `rdns`/Unbound si alterna. I peer forwarded-miss ricevono lo stesso corpus di QNAME univoci a ogni livello. Il runner richiede il 10% di nomi univoci in più rispetto a `max(qps caps) × duration`, impedendo che un campione miss si trasformi silenziosamente in cache hit dopo il wrap del corpus.

I campioni a carico fisso continuano a fallire in caso di perdita o risposte diverse da NOERROR. I campioni di saturazione preservano tali esiti nel manifest invece di scartare dati utili di sovraccarico: registrano tetto offerto, QPS completati, conteggi inviati/completati/persi, tasso di perdita, conteggi dei codici di risposta, istogramma delle latenze per le query completate e campioni CPU/memoria ogni secondo. Entrambe le modalità impostano esplicitamente il timeout di risposta di `dnsperf` a 5 secondi e la profondità della coda per client a 10.000; questi valori sono inclusi nel manifest. Un output non parsabile, con conteggi incoerenti o con stato di uscita `dnsperf` diverso da zero viene comunque rifiutato. L'assenza di risposte viene conservata come zero QPS completati senza percentili di latenza inventati. Un'esecuzione di saturazione può quindi terminare con un manifest accettato i cui campioni sono marcati `overloaded_or_error`; questo significa che il sovraccarico è stato misurato, non che il server abbia raggiunto un obiettivo a zero perdite.

Registra una previsione prima di eseguire la curva. Esempio per questo host/carico:

> Previsione (prima della misura): i profili UDP autoritativo e cache-hit ricorsivo rimarranno senza perdite fino a 6.000 QPS offerti. Almeno uno tra i profili TCP autoritativo o forwarded-miss mostrerà perdite o una risposta diversa da NOERROR entro 24.000 QPS offerti. Se nessun profilo raggiunge questa condizione, riportare la saturazione come superiore a 24.000 QPS per questo test, senza estrapolare.

Esempio di curva completa (campioni da cinque secondi, tre ripetizioni, 150.000 nomi miss univoci per peer/ripetizione):

```sh
python3 bench/reproducible/run.py \
  --duration 5 --repetitions 3 --clients 32 --threads 2 \
  --qps-cap 3000 --saturation-qps-caps 3000,6000,12000,18000,24000 \
  --miss-count 150000 \
  --prediction 'Prediction (before measurement): authoritative UDP and recursive cache-hit profiles will remain lossless through 6000 offered QPS; at least one of authoritative TCP or forwarded-miss profiles will show loss or a non-NOERROR response by 24000 offered QPS. Otherwise saturation is above the tested range and is not extrapolated.'
```

Il generatore di carico e ogni servizio restano limitati a due CPU e 1 GiB su una rete Docker isolata senza rotte DNS esterne. Questa curva misura una singola build su un singolo host. Non sostituisce esecuzioni cross-build accoppiate e alternate e non stabilisce uno SLO.

La prima curva di saturazione registrata è stata eseguita sul commit pulito `5f02659fb0223666c435ff3ab4a83453d6001bf6` con 32 client, due thread, campioni da cinque secondi, tre ripetizioni e cinque livelli di carico offerto (3k, 6k, 12k, 18k, 24k QPS). Ha misurato tutti e sei i profili per 90 campioni di saturazione; sono stati completati anche i 20 campioni a carico fisso/warm-up. Tutti i 150 artefatti del manifest sono stati verificati in modo indipendente per dimensione del file e SHA-256, senza artefatti mancanti o non corrispondenti. I profili forwarded-miss di `rdns` e Unbound hanno utilizzato lo stesso hash del carico QNAME all'interno di ciascuna ripetizione e livello di carico.

A 3k, 12k e 18k QPS tutti e sei i profili sono stati senza perdite. A 6k, una ripetizione forwarded-miss di `rdns` ha perso 237 query su 89.992 (0,790% per quel campione; 0,263% sulle tre ripetizioni); tutti gli altri profili sono stati senza perdite. A 24k, UDP/TCP autoritativo e cache-hit di `rdns` sono rimasti senza perdite. Il cache-hit di Unbound ha perso 972/359.986 query (0,270%), il forwarded miss di `rdns` ha perso 4.067/359.917 (1,130%) e il forwarded miss di Unbound ha perso 231/359.907 (0,064%). Tutte le risposte completate erano NOERROR. Le perdite isolate a 6k e 24k, con campioni senza perdite a 12k e 18k, rendono la curva osservata non monotona; questi campioni brevi non identificano un ginocchio di saturazione stabile. Questa è una sola build su un solo host Apple M4, non una dichiarazione di capacità, uno SLO o un confronto cross-build. La cattura delle risorse riporta inoltre il container `rdns` al limite di memoria configurato di 1 GiB durante la saturazione ricorsiva: 3/9 osservazioni cache-hit a 3k e 10/11 osservazioni forwarded-miss a 24k hanno raggiunto il tetto. I campioni CPU hanno raggiunto il 157,29% dell'allocazione container di due CPU. La prossima esecuzione deve validare il comportamento del campionamento cgroup/risorse e usare campioni più lunghi per caratterizzare questa pressione prima di trattare questi punti di perdita come un limite stabile del server.

Manifest: `bench/results/runs/20261029T050518Z-5f02659fb022/manifest.json`, SHA-256 `cc5f8472db26262115772790db8b8dbab81f66ab846047b1695301f99a9195b9`; SHA-256 binario `9665608582cab045c6f1e2bab1229ea3612fc71d62d9f90ef941610ba5516191`. Saturazione, misure cross-build accoppiate e una policy di benchmark di rilascio non sono caratterizzate qui.

L'ultima esecuzione di gate su sorgente esatto è il commit pulito `8cce0317a3f8162315edf48de90b3186af6aaee4` a 10.000 QPS offerti. Tutti i 18 campioni misurati sono stati completati con zero perdite e sole risposte NOERROR (1.798.692 query inviate/completate). Lo SHA-256 del binario di rilascio è `3a2e177468c0cf9df24fca8d9e03a3fd5ee4b02637642984c7b807776711bab5`; lo SHA-256 del manifest è `929f494c854fa85e9ec1d8c91cd29e13bb434fb5378485cd7cd4532a36aa699f`. Il manifest e il bundle grezzo sono conservati localmente in `bench/results/runs/20261029T025622Z-8cce0317a3f8/`; tutti i 45 hash degli artefatti conservati sono stati verificati. Lo stesso harness, durata, ripetizioni, client, thread, QPS offerti, corpus miss, limiti CPU e memoria di servizi/generatore di carico, warmup, hash dei file di query e sequenza a sei profili sono stati usati per la precedente esecuzione fallita a 10.000 QPS. L'allocatore ha scelto una sottorete RFC 2544 isolata diversa e le configurazioni generate differiscono solo per quegli indirizzi.

Questa esecuzione superata segue una correzione verificata di un difetto RRL: il listener aveva trattato le sorgenti di test RFC 2544/6815 in `198.18.0.0/15` come pubbliche. Il traffico di benchmark con QNAME univoci riempiva quindi la tabella di response-rate-limit da 100.000 voci e le successive risposte legittime venivano scartate. Il listener ora esenta quell'intervallo riservato al laboratorio; i test di regressione verificano entrambi i limiti dell'intervallo, le richieste ripetute e il fatto che oltre 100.000 chiavi di benchmark distinte non popolino lo stato del limiter. Le esecuzioni fallite sono conservate e restano prova del guasto della vecchia build.

Questo risultato a carico fisso non caratterizza la saturazione, non dimostra capacità o SLO e non stabilisce un confronto tra prodotti.

La precedente baseline a 3.000 QPS è stata misurata sul commit pulito `8083aea117b557d6b831b7b01d177bd13e82374a`; tutti i 18 campioni sono passati (539.633 query inviate/completate). Lo SHA-256 del binario di rilascio è `a4ab0e1f0441a034d4e516db50ee5ff9049c02f1fd35bb8b3b7014c3ec2d5995`; lo SHA-256 del manifest è `223e5377a0b3c0bf25777993223c8e8cda4985b475d48c677e017cb1f9aaf7a1`. Il manifest e il bundle grezzo sono conservati localmente in `bench/results/runs/20261029T010650Z-8083aea117b5/`. Ciascuno dei sei profili ha tre campioni da 10 secondi. I QPS mediani variavano da 2.987,1 a 3.000,0; le latenze mediane p50/p95/p99 in millisecondi erano:

| Profilo | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| UDP autoritativo | 0.043 | 0.191 | 0.543 |
| TCP autoritativo | 10.751 | 12.031 | 13.055 |
| Cache hit ricorsivo `rdns` | 0.069 | 0.127 | 0.207 |
| Cache hit ricorsivo Unbound | 0.037 | 0.095 | 0.623 |
| Cache miss inoltrato `rdns` | 0.227 | 0.487 | 0.799 |
| Cache miss inoltrato Unbound | 0.105 | 0.351 | 0.799 |

Si tratta di misure locali sotto limiti container 2-CPU/1-GiB per servizi e generatore di carico su un laptop Apple M4/16-GiB, con Docker 29.8.2 ARM64, Rust 1.99.0, dnsperf 2.14.0-5 e Unbound 1.26.2. Il runner ha campionato il container `rdns` a un massimo del 24,09% di CPU e 288,3 MiB di memoria durante i profili forwarded-miss. Questa esecuzione a carico fisso non stabilisce né capacità né saturazione, uno SLO o un confronto tra prodotti. Questa tabella è evidenza storica di latenza a 3.000 QPS e non è un confronto accoppiato con l'esecuzione a 10.000 QPS sopra riportata. Le precedenti esecuzioni fallite a 5.000, 8.000 e 10.000 QPS sul commit `8e17fe2...` sono conservate nelle rispettive directory di esecuzione; il fallimento a 10.000 QPS ha esposto il problema RRL risolto da `e1e9df9`.

## Confronto storico e cattura una tantum

L'output storico riportato sotto non costituisce evidenza per la build corrente. Per ogni nuova misura, archivia l'output grezzo dello strumento insieme agli hash di sorgente, binario, configurazione, carico di lavoro e lockfile usando `bench/capture.py`. Lo strumento di cattura non esegue il benchmark, non valida le risposte DNS e non formula dichiarazioni prestazionali. Rifiuta un checkout sporco salvo indicare esplicitamente `--allow-dirty`; le catture sporche sono marcate nel manifest come non di livello release. Usa una directory di esecuzione nuova e dal nome univoco per ogni misura.

Esempio dopo aver eseguito un benchmark e salvato l'output completo in `/tmp/dnsperf-output.txt`:

```sh
python3 bench/capture.py \
  --binary target/release/rdns \
  --config bench/rdns-bench.toml \
  --workload bench/queryfile.txt \
  --output /tmp/dnsperf-output.txt \
  --run-dir bench/results/runs/2026-10-28T120000Z-rdns-50c-01 \
  --command 'dnsperf -s 127.0.0.1 -p 5553 -d bench/queryfile.txt -c 50 -l 30 -Q 1000000' \
  --environment clients=50 \
  --environment duration=30 \
  --environment qps_cap=1000000 \
  --environment repetitions=1
```

Ogni directory di esecuzione contiene `manifest.json` e una copia invariata dell'output grezzo. Il manifest registra l'esatto commit Git e lo stato dirty, lo SHA-256 per il binario testato, la configurazione, il carico di lavoro, Cargo.lock e l'output grezzo, oltre ai metadati di host e compilatore Rust. Solo le impostazioni di benchmark non segrete documentate sono accettate come campi ambiente aggiuntivi. Tieni gli artefatti di esecuzione fuori dal controllo di versione salvo revisione di dimensione e provenienza. Cattura ogni ripetizione nella propria directory di esecuzione; lo strumento di cattura non esegue misurazioni ripetute né verifica che il conteggio dichiarato corrisponda.

`bench/capture.py` resta disponibile per preservare un'esecuzione esterna una tantum. Non sostituisce l'harness isolato sopra descritto. Non usare la storica configurazione con forwarder pubblici come benchmark di rilascio riproducibile.

Esegui la suite di regressione dello strumento di cattura con:

```sh
python3 -m unittest bench/test_capture.py
```

## Confronto storico su query in cache (rDNS upstream v1.17.17)

I risultati archiviati confrontano rDNS v1.17.17 con Unbound 1.19 sullo stesso host Linux AMD64 a 24 core (esecuzioni da 10 secondi, mediane di 3, carico in cache). Poiché il digest del binario e il commit sorgente esatto non sono stati conservati, questi numeri rappresentano contesto storico e non dimostrano le prestazioni della build corrente.

### Throughput (QPS) e latenza media

| Client | QPS rDNS | QPS Unbound | Latenza media rDNS | Latenza media Unbound |
|---|---|---|---|---|
| 50 | 639,581 | 596,564 | 98 us | 76 us |
| 100 | 621,983 | 621,024 | 110 us | 70 us |
| 200 | 605,527 | 615,914 | 107 us | 74 us |
| 500 | 565,544 | 609,617 | 116 us | 79 us |

### Ambiente storico

- **CPU / RAM / OS**: 24 core (AMD64), 32 GB RAM, Linux 6.6.87 (WSL2)
- **rDNS**: v1.17.17, build di rilascio (`LTO fat`, `codegen-units=1`, `target-cpu=native`)
- **Unbound**: 1.19 (`num-threads: 24`, `so-reuseport: yes`, `module-config: iterator`)
- **Workload / Strumento**: 100 query uniche in cache (A, AAAA, MX, NS, TXT, NXDOMAIN); `dnsperf`, 12 thread mittenti, esecuzioni da 10s, mediane di 3

### Note storiche di ottimizzazione

- **v1 -> v2 (+216%)**: Task Tokio per query con socket UDP upstream multiplexed.
- **v2 -> v3**: Fast-path sincrono per cache hit, risposte autoritative e blocchi RPZ con codifica wire diretta e patching del TTL.
- **v3 -> v4 (+264%)**: Cache a 256 shard su `parking_lot::RwLock` (read lock solo sugli hit).
- **v4 -> v5 (+41%)**: Socket `SO_REUSEPORT` per worker con `SO_RCVBUF` da 4 MB.
- **v5 -> v6 (+22%, [issue upstream #86](https://github.com/ZerosAndOnesLLC/rDNS/issues/86))**: Probe di compressione dei nomi in prestito (borrowed), FxHash inline, voci di cache condivise con `Arc` e body wire memoizzati.
