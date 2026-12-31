# IOCs y patrones de comportamiento — Incidente FleetSec (entregable 04)

**Escenario:** línea de tiempo de la ficha 04. Los tiempos `T+` son relativos al inicio del incidente y no constituyen horas UTC de reloj. La ficha no identifica al usuario de la consola de `T+00:00`, no aclara el contenido de los objetos descargados de `fleetpay-prod-drivers` (ni si había datos personales ni cuántos titulares), no da digest para `docker.io/attacker/exfil:latest` y usa `prod-data-key` tal como la da (sin alias ni ARN). Todo dato ausente se marca como **desconocido**.

## 1. Indicadores de la línea de tiempo

| Indicador | Tipo | Valor (según la ficha) | Evento / T+ | Clasificación | Notas |
|---|---|---|---|---|---|
| IP externa | IPv4 | `185.220.101.22` | GuardDuty `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` (T+00:00); destino de flujo `10.0.2.45:39201 → 185.220.101.22:443` (T+01:10) | Observada | Origen del hallazgo inicial y destino del flujo saliente. Enriquecida en §2. |
| IP interna | IPv4 (RFC 1918) | `10.0.2.45` | VPC Flow Logs: `10.0.2.45:39201 → 185.220.101.22:443`, 38 min, ~49 GB salientes (T+01:10) | Observada | Dirección privada; sin enriquecimiento externo por diseño. La ficha no declara a qué interfaz o instancia pertenece. |
| Usuario IAM de servicio | IAM user | `svc-monitoring` | `iam:CreateLoginProfile` (T+00:15); `iam:AttachUserPolicy` → `AdministratorAccess` (T+00:22) | Observada (objeto de las acciones) | No prueba por sí sola quién ejecutó las llamadas; la identidad inicial de la consola es desconocida. |
| Usuario IAM de consola inicial | IAM user / rol / identidad federada | **Desconocido** | `ConsoleLoginSuccess.B` con IP `185.220.101.22` (T+00:00) | Observada (hallazgo); identidad desconocida | La ficha no lo identifica. Debe obtenerse del evento original de CloudTrail antes de aplicar medidas (ver `playbook.md`). |
| Imagen de contenedor | Imagen Docker | `docker.io/attacker/exfil:latest` | `ecs:RegisterTaskDefinition` en producción (T+01:40) | Observada (registro de definición) | Etiqueta mutable sin digest; el registro de una task definition **no prueba** que se haya ejecutado. Despliegue: hipotético. |
| Clave KMS (CMK) | CMK | `prod-data-key` | `kms:Decrypt` × 12 (T+00:58) | Observada | Identificador tal como lo da la ficha; no se inventa alias ni ARN. |
| Bucket S3 | Bucket | `fleetpay-prod-drivers` | `s3:GetObject` × 387 en 8 min, 45,7 GB descargados (T+00:35) | Observada | Contenido de los objetos: desconocido. No se afirma que hubiera datos personales. |
| Instancia EC2 | EC2 instance | `i-0abc1234def56789` | GuardDuty `Trojan:EC2/DNSDataExfiltration` (T+01:50) | Observada (hallazgo) | La ficha no declara que `10.0.2.45` sea su IP; asociación desconocida. |
| Hallazgo GuardDuty 1 | Finding | `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` | GuardDuty, T+00:00, IP `185.220.101.22` | Observada | Login de consola anómalo. |
| Hallazgo GuardDuty 2 | Finding | `Trojan:EC2/DNSDataExfiltration` | GuardDuty, T+01:50, instancia `i-0abc1234def56789` | Observada | Exfiltración por DNS detectada por GuardDuty. |
| Intento anti-forense | Acción API | `cloudtrail:DeleteTrail` | CloudTrail, T+01:45 | **Intentada** (bloqueada por SCP) | La SCP impidió la acción; no hubo borrado observado del trail. |

### Clasificación de acciones de la línea de tiempo

- **Observadas:** login de consola con `185.220.101.22` (T+00:00), `CreateLoginProfile` sobre `svc-monitoring` (T+00:15), `AttachUserPolicy` con `AdministratorAccess` sobre `svc-monitoring` (T+00:22), `GetObject` × 387 / 45,7 GB desde `fleetpay-prod-drivers` (T+00:35), `kms:Decrypt` × 12 sobre `prod-data-key` (T+00:58), flujo saliente `10.0.2.45 → 185.220.101.22:443` de 38 min / ~49 GB (T+01:10), `ecs:RegisterTaskDefinition` con `docker.io/attacker/exfil:latest` (T+01:40), hallazgo `Trojan:EC2/DNSDataExfiltration` sobre `i-0abc1234def56789` (T+01:50).
- **Intentada:** `cloudtrail:DeleteTrail` (T+01:45), bloqueada por SCP.
- **Hipotéticas (no observadas):** ejecución de la task definition registrada (y por tanto un despliegue de contenedor), exfiltración por DNS atribuible a un proceso concreto, y cualquier afirmación sobre el contenido de los objetos descargados o sobre la identidad de la sesión inicial.

## 2. Patrones de comportamiento (con los números de la ficha)

| Patrón | Datos de la ficha | Velocidad derivada (promedio) | Horario relativo | Notas |
|---|---|---|---|---|
| Descarga masiva desde S3 | `s3:GetObject` × 387 en 8 min; 45,7 GB descargados, bucket `fleetpay-prod-drivers` | **Promedio derivado:** 387 / 8 min = **48,375 objetos/min** (≈ 0,81 objetos/s) y 45,7 GB / 8 min = **5,7125 GB/min** | T+00:35 a T+00:43 (8 min) | Promedios calculados sobre totales de la ficha, no mediciones instantáneas. |
| Flujo saliente sostenido | `10.0.2.45:39201 → 185.220.101.22:443`, 38 min, ~49 GB salientes (VPC Flow Logs) | **Promedio derivado:** ~49 GB / 38 min ≈ **1,29 GB/min** | T+01:10 a T+01:48 (38 min) | Medición **distinta** de los 45,7 GB de S3; la ficha no dice que sean los mismos datos. |
| Acceso a KMS | `kms:Decrypt` × 12 sobre `prod-data-key` | Frecuencia no dada; no se deriva | T+00:58 | — |
| Escalada de privilegios | `CreateLoginProfile` (T+00:15) y `AttachUserPolicy AdministratorAccess` sobre `svc-monitoring` (T+00:22) | 7 min entre ambos eventos | T+00:15 → T+00:22 | Escalada completada según la ficha. |
| Anti-forensics | `cloudtrail:DeleteTrail` | No aplica | T+01:45 | Bloqueado por SCP; intento registrado. |
| Registro de task definition | `ecs:RegisterTaskDefinition` con imagen `docker.io/attacker/exfil:latest` | No aplica | T+01:40 | Sin evidencia de ejecución ni de despliegue. |

**Secuencia relativa:** T+00:00 login anómalo → T+00:15 login profile → T+00:22 administrador → T+00:35 descarga S3 → T+00:58 descifrado KMS → T+01:10 flujo saliente → T+01:40 registro de task definition → T+01:45 intento de borrado de trail → T+01:50 hallazgo DNS → T+02:00 recepción de la alerta (el breach lleva 2 h activo).

## 3. Enriquecimiento real de `185.220.101.22`

Consultas ejecutadas el **2026-12-30** (marcas UTC en `evidence/block5-ir/enrichment/*.json`). Las respuestas originales **no se versionan** (quedan fuera de Git en `local/ir/raw/`); en `evidence/block5-ir/enrichment/` se versionan solo los campos usados, la URL sin tokens, la fecha/hora UTC y el **SHA-256 de la respuesta original**. Las API keys se cargaron únicamente dentro del script de consulta desde un archivo fuera del repo; no se imprimieron ni se escribieron en la evidencia.

| Fuente (consultada 2026-12-30) | Resultado observado | Campos usados | Evidencia |
|---|---|---|---|
| **RIPEstat** — `prefix-overview`, `routing-status`, `as-overview` ([API de datos](https://stat.ripe.net/docs/)) | Prefijo anunciado `185.220.101.0/24`; origen **AS60729** `TORSERVERS-NET Stiftung Erneuerbare Freiheit`; `is_less_specific: true`; último `last_seen` del origen 60729 a las `2026-12-30T16:00:00`; `AS213151` corresponde a `CHRISELSEN Christian Elsen` | `announced`, `is_less_specific`, `resource`, `asns`, `origins`, `last_seen`, `holder` | `ripestat-prefix-overview.json`, `ripestat-routing-status.json`, `ripestat-as-overview-AS60729.json`, `ripestat-as-overview-AS213151.json` |
| **RIPE IPmap** — `GET /v1/locate/185.220.101.22/best` ([API reference](https://ipmap.ripe.net/docs/02.api-reference/), [manual](https://ipmap.ripe.net/docs/01.manual/)) | **Estimación** a nivel de ciudad: Berlin, Berlin, Germany (`DE`), lat `52.52437`, lon `13.41053`; `score: 8`; contribuciones `reverse-dns` (2) y `worlds` (3); `geofeed` `185.220.101.22,DE,DE-BE,Berlin` | `cityName`, `stateName`, `countryName`, `countryCodeAlpha2`, `latitude`, `longitude`, `score`, `contributions`, `geofeed` | `ripe-ipmap-locate-best.json` |
| **AbuseIPDB** — `GET /api/v2/check?ipAddress=185.220.101.22&maxAgeInDays=30` ([API v2](https://www.abuseipdb.com/api)) | `abuseConfidenceScore: 100`; `totalReports: 131`; `numDistinctUsers: 74`; `isTor: true`; `isWhitelisted: false`; `lastReportedAt: 2026-12-30T17:06:01+00:00`; `isp: Artikel10 e.V.`; `domain: artikel10.org`; `hostnames: ["berlin01.tor-exit.artikel10.org"]`; país `DE` | `abuseConfidenceScore`, `totalReports`, `numDistinctUsers`, `isTor`, `isWhitelisted`, `lastReportedAt`, `countryCode`, `usageType`, `isp`, `domain`, `hostnames` | `abuseipdb-check.json` |
| **VirusTotal** — `GET /api/v3/ip_addresses/185.220.101.22` ([referencia](https://docs.virustotal.com/reference/ip-info)) | `last_analysis_stats`: malicious 7, suspicious 4, harmless 51, undetected 30; `reputation: -5`; `total_votes`: malicious 5, harmless 0; `network: 185.220.101.0/24`; `asn: 60729`; `as_owner: Stiftung Erneuerbare Freiheit`; país `DE`; `tags: tor, suspicious-udp, self-signed`; último análisis `2026-12-30T14:51:34Z` | `last_analysis_stats`, `last_analysis_date_utc`, `reputation`, `total_votes`, `network`, `asn`, `as_owner`, `country`, `regional_internet_registry`, `tags` | `virustotal-ip-address.json` |
| **AlienVault OTX** — `GET /api/v1/indicators/IPv4/185.220.101.22/general` ([API](https://otx.alienvault.com/assets/static/external_api.html)) | Presente en **50 pulses** (`pulse_count: 50`), `reputation: 0`; entre ellos “Webscanners 2018-02-09 thru 2026-11-27” (tags `webscanner, bruteforce, web app attack`, `probing`, `webscan`, `scanning`) y pulsos de `Anonymization_Network` | `pulse_count`, `reputation`, muestra de pulsos usados en el análisis | `otx-ipv4-general.json` |
| **Shodan** — `GET /shodan/host/185.220.101.22` ([API](https://developer.shodan.io/api)) | **HTTP 403** `Requires membership or higher to access`: el plan gratuito no permite la consulta de host; **no se obtuvo dato de Shodan** | `error_status`, `error_detail` | `shodan-host.json` |
| **Tor Project** — lista oficial de salidas `https://check.torproject.org/torbulkexitlist` ([servicio](https://check.torproject.org/torbulkexitlist)) | `185.220.101.22` **está listada como nodo de salida Tor**: `listed_as_tor_exit: true` | `listed_as_tor_exit` | `tor-bulk-exit-list.json` |

### Contradicción real con la ficha (se documentan ambos valores, sin cambiar el escenario)

- La ficha etiqueta `185.220.101.22` como **“Tor, AS 213151”**.
- La consulta real a RIPEstat el 2026-12-30 muestra que `185.220.101.22` cae en el prefijo anunciado `185.220.101.0/24` cuyo origen es **AS60729** (`TORSERVERS-NET Stiftung Erneuerbare Freiheit`), y que **AS213151** corresponde a `CHRISELSEN Christian Elsen`.
- **Decisión:** el escenario de la ficha se conserva sin cambios; el dato de enrutamiento real (AS60729) y la mención de la ficha (AS213151) se documentan ambos. Para el Threat Intel Set y el análisis se usa la evidencia real, dejando explícita la discrepancia. La condición de nodo de salida Tor sí coincide con la lista oficial del Tor Project.

### Notas de interpretación

- La geolocalización de RIPE IPmap es una **estimación** derivada de sus motores (`reverse-dns`, `worlds`) y no una ubicación física exacta; se reporta con ciudad/país y score.
- La reputación desfavorable está respaldada por **AbuseIPDB** (score 100, 131 reportes de 74 usuarios distintos) y **VirusTotal** (7 motores maliciosos, 4 sospechosos, reputación -5, 5 votos maliciosos). **AlienVault OTX** aporta contexto adicional de feeds (50 pulses, `reputation: 0`, no es reputación negativa), incluido un pulse de web scanners/brute force. **Tor** es una condición de nodo de salida, no evidencia automática de malicia. Shodan no aporta dato por restricción del plan gratuito.
- La descripción “Tor” de la ficha se confirma con la lista oficial de salidas del Tor Project y con `isTor: true` de AbuseIPDB; ser nodo de salida Tor por sí solo no se usa como evidencia automática de actividad maliciosa para el Threat Intel Set (ver `docs/incident-response/threat-intel/`). La consulta del 2026-12-30 no reconstruye el estado de la lista en el momento del incidente ni identifica al operador o usuario detrás del nodo.
