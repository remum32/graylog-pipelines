# Graylog Pipelines

Processing-Pipelines und Pipeline-Rules aus meiner Graylog-Installation (Graylog 7). Die Rules
normalisieren Logs von Firewalls, Netzwerkgeräten und Applikationen und reichern sie mit
GeoIP-, DNS- und Threat-Intel-Daten an.

```
pipelines/   Pipeline-Definitionen (Stages und zugeordnete Rules)
rules/       eine Datei pro Pipeline-Rule
```

## Aufbau

Jeder Log-Typ hat einen eigenen Stream und eine eigene Pipeline. Zusätzlich hängt die Pipeline
`global` an allen Log-Streams. Graylog führt die Stages aller Pipelines eines Streams gemeinsam
nach Stage-Nummer aus. Daraus ergibt sich folgende Reihenfolge:

1. **Stage 0–1, `global`:** `source` vereinheitlichen (DNS-Lookup, Kurzname), MAC-Hersteller.
2. **Stage 0–9, quellspezifische Pipeline:** Die Rohzeile wird in Felder zerlegt (CSV, Key-Value,
   Regex, Grok, JSON, CEF).
3. **Stage 10, `global`:** gemeinsame Anreicherung für `src_ip`/`dst_ip` (GeoIP, DNS-Namen,
   Spamhaus), nachdem alle Parser gelaufen sind.

Die quellspezifischen Pipelines parsen damit nur noch. Die Anreicherung steht einmal zentral in
`global` statt in jeder Pipeline. Alle Stages von `global` stehen auf `match pass`, damit Stage 10
auch dann läuft, wenn in einer früheren Stage keine Rule greift.

Felder werden möglichst einheitlich benannt (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`,
`action`, `src_intf`, `dst_intf` …), damit Suchen und Dashboards über alle Quellen funktionieren.
Zahlenfelder (Ports, Längen, Bytes, TTL) werden als `long` gesetzt, damit Aggregationen
(sum/avg/max) möglich sind.

### Match-Modus der Stages

- `match either`: Die nächste Stage läuft nur, wenn mindestens eine Rule der Stage greift.
- `match pass`: Die nächste Stage läuft immer, auch wenn keine Rule greift. Wird genutzt, wenn
  die Rules einer Stage optional sind (z. B. Drop-Rules oder Lookups, die nur manchmal zutreffen).

### Voraussetzungen

Die Rules nutzen folgende Lookup-Tables bzw. Funktionen. Sie müssen in Graylog vorhanden sein
(Namen wie im Code):

| Lookup-Table / Funktion       | Zweck                                        | Verwendet in                        |
|-------------------------------|----------------------------------------------|-------------------------------------|
| `geoip-lookup-country`        | MaxMind GeoIP Country                        | `pr_geoip_*_country`                |
| `geoip-lookup-asn`            | MaxMind GeoIP ASN                            | `pr_geoip_*_org`                    |
| `dns-lookup-table`            | DNS-Adapter, Reverse-Lookup (PTR)            | `pr_dns_src_name`, `pr_dns_dst_name`|
| `dns-lookup-table-external`   | DNS-Adapter, Reverse-Lookup für `source`     | `pr_dns_source_lookup`              |
| `mac-vendor-lookup`           | CSV-Datenadapter OUI → Hersteller            | `pr_src_mac_vendor`                 |
| `librenms-lookup`             | HTTP-JSON-Adapter gegen die LibreNMS-API     | `pr_librenms_device`                |
| `spamhaus_lookup_ip()`        | Threat-Intel-Plugin (Spamhaus DROP)          | `pr_spamhaus_*`                     |
| `otx_lookup_ip()`             | Threat-Intel-Plugin (AlienVault OTX)         | `pr_otx_*`                          |

## Pipelines

### `global`

Streams: ios, netflow, opnsense, paloalto, sophos, synology, unifi, vyos, wlc, test

| Stage | Match | Rules |
|-------|-------|-------|
| 0     | pass  | `pr_dns_source_lookup`, `pr_src_mac_vendor` |
| 1     | pass  | `pr_dns_source_cleanup` |
| 10    | pass  | `pr_geoip_{src,dst}_country`, `pr_geoip_{src,dst}_org`, `pr_dns_{src,dst}_name`, `pr_spamhaus_{src,dst}_ip` |

- Stage 0–1: Sorgt für ein einheitliches `source`-Feld. Ist `source` eine IP, wird sie per DNS
  aufgelöst. Anschliessend wird jeder FQDN auf den Kurznamen gekürzt (`fw-01.example.com` → `fw-01`).
- Stage 10: Anreicherung aller Messages, die nach dem Parsen `src_ip`/`dst_ip` haben. Die Rules
  prüfen selbst mit `has_field`, ob das Feld vorhanden ist. Streams ohne IP-Felder sind also nicht
  betroffen.

Der Stream `sidecar` hängt nicht an `global`, `sidecar_traefik` reichert deshalb selbst an.

### `opnsense`

Stream: `opnsense` (OPNsense-Firewall: filterlog, unbound, Kea DHCP)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_opnsense_fwlog_{tcp,udp,icmp,other}v{4,6}`, `pr_opnsense_unbound_{query,reply,error,info}`, `pr_opnsense_kea` |

**filterlog:** Je IP-Version und Protokoll eine Rule, die die CSV-Zeile mit dem passenden Header
parst. Jede Zeile trifft genau eine Rule.

- IPv4: `…,tos,ecn,ttl,id,offset,flags,protocol-id,protocol,length,src_ip,dst_ip`
- IPv6: `…,class,flowlabel,hoplimit,protocol,protocol-id,length,src_ip,dst_ip`
- TCP: zusätzlich `src_port,dst_port,datalength,tcp-flags,sequence,ack,window,urg,tcp-options`
- UDP: zusätzlich `src_port,dst_port,datalength`
- ICMP: `datalength` kommt als `datalength=N` und wird zur Zahl gemacht
- `other`: alle übrigen Protokolle (IGMP, OSPF, CARP, GRE, ESP …), Felder bis `dst_ip`. Erkannt
  über die Position des Protokollfelds statt über den Namen.

**unbound (DNS-Resolver):**

| Rule                         | Zeilentyp              | Wichtige Felder |
|------------------------------|------------------------|-----------------|
| `pr_opnsense_unbound_query`  | `query: …`             | `dns_type=query`, `src_ip`, `dns_question_name/_type/_class` |
| `pr_opnsense_unbound_reply`  | `reply: …`             | zusätzlich `dns_response_code`, `dns_opt1` (Antwortzeit s), `dns_opt2` (aus Cache), `dns_opt3` (Bytes) |
| `pr_opnsense_unbound_error`  | `error: SERVFAIL …`    | `dns_type=error`, `dns_error_reason`, `dns_server_ip`, `dns_upstream_rcode` |
| `pr_opnsense_unbound_info`   | `info: …`              | `dns_type=local_zone` (+ `dns_local_zone`, `dns_local_zone_type`) oder `info` |

**`pr_opnsense_kea`:** Kea DHCPv4 und DHCP-DDNS. Parst Severity, Logger und Message-Code und
extrahiert je nach Meldung MAC, Transaction-ID, Lease-Adresse und -Dauer, Pakettyp, Quell-/Ziel-IP
und -Port, Interface sowie DDNS-Request-ID und DNS-Server.

### `sophos`

Stream: `sophos` (Sophos Firewall)

| Stage | Match  | Rules |
|-------|--------|-------|
| -1    | pass   | `pr_sophos_drop` |
| 0     | either | `pr_sophos_kv` |

- `pr_sophos_drop`: verwirft `ICMP ERROR MESSAGE`-Logs (Rauschen).
- `pr_sophos_kv`: parst das Key-Value-Format (`device_name=… log_type=…`). Sophos-eigene Felder
  werden auf die einheitlichen Namen umbenannt (`fw_rule_name` → `rule_name`,
  `in_display_interface` → `src_intf`, `log_subtype` → `action` …), `source` wird aus
  `device_name` gesetzt, Ports und Bytes als Zahl.

### `panos`

Stream: `paloalto` (Palo Alto PAN-OS, CSV-Syslog)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_panos_traffic`, `pr_panos_threat`, `pr_panos_url`, `pr_panos_wildfire`, `pr_panos_config`, `pr_panos_system` |

Je Log-Typ eine Rule mit dem vollständigen PAN-OS-Feldheader. Feldnamen orientieren sich am
Graylog Information Model. Nicht benötigte Spalten heissen `pan_fu` und werden entfernt. Die
Zeitstempel (`generated_time`, `receive_time`, `start_time`) werden als Datum geparst,
`event_created` = Erzeugungszeit am Gerät.

- `pr_panos_traffic`: Sessions mit Bytes, Paketen, Dauer, Session-End-Reason
- `pr_panos_threat`: Threats (ohne url/wildfire), `threat` wird in `threat_name` und `threat_id` zerlegt
- `pr_panos_url`: URL-Filtering, zusätzlich `url_domain`
- `pr_panos_wildfire`: WildFire-Verdicts
- `pr_panos_config`: Konfigurationsänderungen (Admin, Befehl, Pfad, vorher/nachher)
- `pr_panos_system`: Systemereignisse

### `vyos`

Stream: `vyos` (VyOS-Router)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_vyos_syslog` |
| 1     | either | `pr_vyos_fwlog` |

- `pr_vyos_syslog`: zerlegt die Zeile in `source`, `process`, `process_id`, `message`.
- `pr_vyos_fwlog`: Kernel-Firewall-Logs (`[ipv4-FWD-filter-10-A] IN=… SRC=…`). Präfix →
  `fw_family`, `fw_hook`, `fw_ruleset`, `fw_rule`, `action` (A/D/R/J → accept/drop/reject/jump).
  Die Key-Value-Felder werden auf die einheitlichen Namen gemappt, Protokollnummern in Namen
  übersetzt (89 → ospf, 112 → vrrp …), MAC-Feld in `src_mac`/`dst_mac` zerlegt, TCP-Flags extrahiert.

### `syslog`

Stream: `ios` (Cisco IOS Switches/Router)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | pass   | `pr_syslog_drop`, `pr_cisco_timestamp` |
| 1     | either | `pr_librenms_device` |

- `pr_syslog_drop`: verwirft SSH-Session-Meldungen (`%SSH-5-SSH2_CLOSE/SESSION/USERAUTH`).
- `pr_cisco_timestamp`: übernimmt den Gerätezeitstempel (`Aug  5 16:00:50.462`) als `timestamp`.
  Cisco liefert kein Jahr, es wird das aktuelle Jahr ergänzt (Zeitzone Europe/Zurich).
- `pr_librenms_device`: holt per Lookup aus LibreNMS Standort, Device-ID, Kontakt und Status
  des Geräts (`nms_*`-Felder).

### `wlc`

Stream: `wlc` (Cisco IOS-XE Wireless Controller)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_iosxe_syslog` |

`pr_iosxe_syslog`: entfernt den Doppelpunkt am Ende von `source`, extrahiert Gerätezeit
(`device_time`), Event-ID (`%SYS-6-USERLOG_INFO`) samt `cisco_facility`, `cisco_severity`,
`cisco_mnemonic` und setzt `message` auf den reinen Text. Der Graylog-`timestamp` bleibt
unverändert, da die Geräteuhr nicht zuverlässig ist.

### `unifi`

Stream: `unifi` (UniFi Access Points, Switches, Controller)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_unifi_device`, `pr_unifi_netconsole`, `pr_unifi_cef` |
| 1     | either | `pr_unifi_stahtd` |

- `pr_unifi_device`: Geräte-Syslog (`<host> <mac>,<model>-<fw>: <proc>[pid]: text`) →
  `source`, `device_mac`, `device_model`, `device_firmware`, `process`, `process_id`, `message`.
- `pr_unifi_netconsole`: Kernel-Netconsole-Meldungen (Level -1) → `source=unifi-netconsole`,
  `netconsole_id`, `process=kernel`.
- `pr_unifi_cef`: CEF-Events des Controllers (`parse_cef`). CEF-Severity 0–10 wird auf
  Syslog-Level gemappt, Produkt/Version/Event-Klasse in eigene Felder.
- `pr_unifi_stahtd`: JSON-Payload des Station-Health-Daemons (Client-Verbindungsereignisse)
  als `unifi_*`-Felder, `unifi_avg_rssi` als Zahl.

### `netflow`

Stream: `netflow`

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_netflow_normalize` |

`pr_netflow_normalize`: benennt die NetFlow-Felder (`nf_src_address`, `nf_dst_port` …) auf die
einheitlichen Namen um, damit die Anreicherung in `global` greift.

### `sidecar_traefik`

Stream: `sidecar` (Traefik-Access-Logs via Graylog Sidecar / Filebeat)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_sidecar_traefik`, `pr_sidecar_traefik_json` |
| 1     | either | `pr_geoip_src_country`, `pr_geoip_src_org`, `pr_drop_sidecar_polling` |

- `pr_sidecar_traefik`: Common-Log-Format von Traefik (Grok).
- `pr_sidecar_traefik_json`: JSON-Access-Log von Traefik (Client, Methode, Pfad, Host, Status,
  Router, Backend, Dauer in ms, User-Agent, Referer, X-Forwarded-For …).
- `pr_drop_sidecar_polling`: verwirft die erfolgreichen Polling-Requests der Sidecar-Collectors
  (Status 2xx/304).

### `sidecar_dhcp`

Stream: `sidecar` (Windows DHCP- und DNS-Server-Logs via Sidecar / Filebeat)

| Stage | Match  | Rules |
|-------|--------|-------|
| 0     | either | `pr_sidecar_dhcp`, `pr_sidecar_dns` |
| 1     | either | `pr_sidecar_dns_clean` |

- `pr_sidecar_dhcp`: CSV-Audit-Log des Windows-DHCP-Servers.
- `pr_sidecar_dns`: Debug-Log des Windows-DNS-Servers (Grok).
- `pr_sidecar_dns_clean`: wandelt den Query-Namen aus dem Windows-Format (`(3)www(7)example(3)com(0)`)
  in einen normalen FQDN um (`dns_query_name`).

## Gemeinsame Anreicherungs-Rules

Alle laufen zentral in `global` Stage 10, nur `pr_src_mac_vendor` und die `source`-Rules früher
(Stage 0–1).

| Rule                     | Bedingung   | Setzt |
|--------------------------|-------------|-------|
| `pr_geoip_src_country`   | `src_ip`    | `src_country`, `src_country_iso` |
| `pr_geoip_dst_country`   | `dst_ip`    | `dst_country`, `dst_country_iso` |
| `pr_geoip_src_org`       | `src_ip`    | `src_org`, `src_asn` |
| `pr_geoip_dst_org`       | `dst_ip`    | `dst_org`, `dst_asn` |
| `pr_dns_src_name`        | `src_ip`    | `src_name` (PTR, ohne Punkt am Ende) |
| `pr_dns_dst_name`        | `dst_ip`    | `dst_name` (PTR, ohne Punkt am Ende) |
| `pr_spamhaus_src_ip`     | öffentliche `src_ip` | `src_ip_spamhaus` |
| `pr_spamhaus_dst_ip`     | öffentliche `dst_ip` | `dst_ip_spamhaus` |
| `pr_src_mac_vendor`      | `src_mac`   | `src_mac_vendor` (OUI-Lookup) |
| `pr_dns_source_lookup`   | `source` ist IP | `source` = Kurzname aus DNS |
| `pr_dns_source_cleanup`  | `source` ist kein IP | `source` = Teil vor dem ersten Punkt |

Die Spamhaus-Rules überspringen private Adressen (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.1.0/24`).

## Nicht zugeordnete Rules

`pr_otx_src_ip` und `pr_otx_dst_ip` (AlienVault OTX, Felder `src_ip_threat`/`dst_ip_threat`) hängen
derzeit an keiner Pipeline. Getestet waren sie in `global` Stage 10, sie wurden aber wegen zu
vieler False Positives wieder entfernt (siehe unten). Wiedereinhängen bei Bedarf in `global`
Stage 10, gleiche Bedingung wie Spamhaus (nur öffentliche IPs).

**OTX:** `otx_lookup_ip()` nutzt die Lookup-Table `otx-api-ip`. Der API-Key gehört in deren
Data-Adapter, nicht in die Threat-Intel-Plugin-Konfiguration. Jede neue öffentliche IP löst
einen HTTP-Call an OTX aus. Den Cache der Lookup-Table deshalb grosszügig einstellen (hier 24 h,
50 000 Einträge). Mit dem Default von 60 s würde jede aktive IP etwa einmal pro Minute neu
abgefragt. `*_ip_threat` ist `true`, sobald
irgendein OTX-Pulse die IP erwähnt. Das trifft auch auf bekannte Dienste zu (öffentliche
DNS-Resolver, CDNs, NTP-Server). Das Feld eignet sich deshalb als Hinweis, aber nicht direkt
für Alarme.

## Import

Rules unter *System → Pipelines → Manage rules* anlegen (Inhalt der `.rule`-Datei einfügen), dann
die Pipeline unter *Manage pipelines* anlegen und mit dem Stream verbinden. Alternativ per REST:

```
POST /api/system/pipelines/rule      {"title": "...", "description": "", "source": "<rule>"}
POST /api/system/pipelines/pipeline  {"title": "...", "description": "", "source": "<pipeline>"}
```

Schreibende API-Calls brauchen den Header `X-Requested-By`.
