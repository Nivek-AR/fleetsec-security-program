# Threat Intel Set para GuardDuty — decisión y proceso de carga

## 1. Clasificación de los indicadores IP

| IP | Clasificación | Evidencia | ¿Entra al TXT? | Fuente / fecha | Nivel de confianza |
|---|---|---|---|---|---|
| `185.220.101.22` | **Respaldada por evidencia de actividad maliciosa** | Reputación desfavorable en AbuseIPDB (`abuseConfidenceScore: 100`, 131 reportes, 74 usuarios distintos, `isTor: true`, 2026-12-30) y VirusTotal (`malicious: 7`, `suspicious: 4`, `reputation: -5`, 5 votos maliciosos, tags `tor`, `suspicious-udp`, `self-signed`, 2026-12-30); AlienVault OTX aporta contexto adicional de feeds: 50 pulses, entre ellos “Webscanners 2018-02-09 thru 2026-11-27” (web scanner / brute force), con `reputation: 0` (no es reputación negativa); condición de nodo de salida Tor confirmada en la lista oficial del Tor Project (`listed_as_tor_exit: true`), que no es por sí sola evidencia automática de malicia; presencia en el incidente (T+00:00 y T+01:10) | **Sí** | `evidence/block5-ir/enrichment/abuseipdb-check.json`, `virustotal-ip-address.json`, `otx-ipv4-general.json`, `tor-bulk-exit-list.json`; consulta 2026-12-30 UTC | **Alta** — reputación desfavorable en AbuseIPDB y VirusTotal, contexto adicional de feeds en OTX y condición de nodo de salida Tor, junto con la presencia en el incidente |
| `10.0.2.45` | **Observada** (IP privada RFC 1918) | Origen del flujo saliente `10.0.2.45:39201 → 185.220.101.22:443` en VPC Flow Logs (T+01:10) | **No** | Ficha 04 y `docs/incident-response/iocs.md`; sin enriquecimiento externo por ser privada | No aplica al Threat Intel Set: GuardDuty solo acepta IPv4 públicos en listas de IP; una IP privada no aporta valor a esa lista (criterio técnico del documento) |

**Decisión:** ninguna IP queda en la categoría intermedia **sospechosa**; la única IP incluida en `guardduty-threat-intel-set.txt` es `185.220.101.22`. Criterio técnico del documento: se incluye una IP respaldada por evidencia de actividad maliciosa y presencia en el incidente; AbuseIPDB y VirusTotal aportan reputación desfavorable, OTX aporta contexto adicional de feeds (50 pulses, `reputation: 0`, no es reputación negativa) y Tor es una condición de nodo de salida, no evidencia automática de malicia. `10.0.2.45` queda excluida por ser privada y no aportar valor a una lista de IPs de GuardDuty. No se inventan entradas adicionales.

**Notas de la evidencia real:**
- La ficha menciona “AS 213151”; RIPEstat consultado el 2026-12-30 muestra que el prefijo `185.220.101.0/24` tiene origen **AS60729** (`TORSERVERS-NET Stiftung Erneuerbare Freiheit`, texto exacto en la evidencia) y que AS213151 es `CHRISELSEN Christian Elsen`. Se documentan ambos datos sin cambiar el escenario (ver `docs/incident-response/iocs.md` §3).
- Shodan respondió **HTTP 403** `Requires membership or higher to access` con la API key disponible; no se usó como fuente de decisión y se declara la limitación del plan gratuito.

## 2. Requisitos oficiales del formato (consultados 2026-12-30)

- La lista de IPs de GuardDuty en formato `TXT` usa **una entrada por línea**, máximo 35 MB por archivo; para listas de IPs solo se aceptan direcciones IPv4 ([GuardDuty User Guide — List formats](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html#prepare_list), consultado 2026-12-30).
- Las listas de IPs aplican a hallazgos de **CloudTrail y VPC Flow Logs**, no a Route53 Resolver DNS query logs; y las IPs privadas no son objeto de estas listas ([GuardDuty User Guide — Important considerations](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html#guardduty-lists-entity-sets-considerations), consultado 2026-12-30). Por eso `10.0.2.45` no se incluye.
- GuardDuty es regional: el threat intel set se crea y activa **por región**, con el `detector-id` de cada región; se pueden tener hasta seis threat lists por cuenta y región ([GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html#guardduty-lists-entity-sets-considerations), consultado 2026-12-30). El módulo Terraform de este repo tiene detectores en las 17 regiones comerciales definidas en `modules/security-baseline/guardduty.tf` y `variables.tf`; no se modificó Terraform.
- Al agregar o actualizar una entrada en el objeto S3 de la lista, hay que **activar la lista nuevamente**; el estado puede tardar hasta 15 minutos (en algunos casos hasta 40) en reflejar `ACTIVE`/`INACTIVE` ([GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_upload-lists.html#guardduty-lists-entity-sets-considerations), consultado 2026-12-30).
- La API/CLI de GuardDuty denomina a esta función **ThreatIntelSet**; se usan exactamente los comandos oficiales `create-threat-intel-set` y `update-threat-intel-set` ([AWS CLI v2 — create-threat-intel-set](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/guardduty/create-threat-intel-set.html) y [update-threat-intel-set](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/guardduty/update-threat-intel-set.html), consultados 2026-12-30).

## 3. Proceso de carga con AWS CLI v2 (sin ejecutar contra AWS)

Los comandos siguientes son documentación operativa: **no se ejecutaron** contra una cuenta AWS (sin credenciales ni cuenta en este entorno). Los marcadores solo cubren lo que la ficha no da: `THREAT_INTEL_BUCKET` (bucket legible por GuardDuty; no se asume que sea `fleetpay-prod-drivers`), `REGION` y `THREAT_INTEL_SET_ID` (devuelto por `create-threat-intel-set`). El archivo versionado es `docs/incident-response/threat-intel/guardduty-threat-intel-set.txt`.

### 3.1 Subida del TXT a S3

```bash
aws s3 cp docs/incident-response/threat-intel/guardduty-threat-intel-set.txt \
  "s3://$THREAT_INTEL_BUCKET/guardduty/guardduty-threat-intel-set.txt" \
  --region "$REGION"
```

El bucket y el objeto deben permitir la lectura al servicio GuardDuty (requisito de acceso documentado en [GuardDuty prerequisites](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-lists-prerequisites.html), consultado 2026-12-30). Verificar que el objeto quedó en la ruta usada en `--location`.

### 3.2 Creación y activación por región

```bash
DETECTOR_ID="$(aws guardduty list-detectors --region "$REGION" --query 'DetectorIds[0]' --output text)"

aws guardduty create-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --name "fleetsec-block5-incident-iocs" \
  --format TXT \
  --location "s3://$THREAT_INTEL_BUCKET/guardduty/guardduty-threat-intel-set.txt" \
  --activate \
  --region "$REGION"
```

Guardar el `ThreatIntelSetId` devuelto (salida JSON, campo `ThreatIntelSetId`). `--format TXT` y `--activate` son obligatorios/parte de la sintaxis oficial de `create-threat-intel-set`; `--activate` equivale a `--activate` en la CLI v2 y su opuesto es `--no-activate` (referencia de la AWS CLI v2 citada arriba).

Verificación del estado (la activación puede tardar; consultar hasta `ACTIVE`):

```bash
aws guardduty get-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --threat-intel-set-id "$THREAT_INTEL_SET_ID" \
  --region "$REGION"
```

### 3.3 Actualización de la lista

```bash
# 1) Subir la versión actualizada del TXT al mismo objeto S3
aws s3 cp docs/incident-response/threat-intel/guardduty-threat-intel-set.txt \
  "s3://$THREAT_INTEL_BUCKET/guardduty/guardduty-threat-intel-set.txt" \
  --region "$REGION"

# 2) Apuntar el ThreatIntelSet a la ubicación actualizada y reactivarlo
aws guardduty update-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --threat-intel-set-id "$THREAT_INTEL_SET_ID" \
  --location "s3://$THREAT_INTEL_BUCKET/guardduty/guardduty-threat-intel-set.txt" \
  --activate \
  --region "$REGION"
```

Según la documentación oficial, tras actualizar las entradas en S3 hay que activar la lista de nuevo; el comando `update-threat-intel-set` acepta `--location`, `--name`, `--activate`/`--no-activate` opcionales.

### 3.4 Desactivación

```bash
aws guardduty update-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --threat-intel-set-id "$THREAT_INTEL_SET_ID" \
  --no-activate \
  --region "$REGION"
```

Verificar con `get-threat-intel-set` que el estado pasa a `INACTIVE`. No se borra el recurso; la desactivación conserva la lista para futuras activaciones. Repetir los pasos 3.2 a 3.4 por cada `REGION` con detector de GuardDuty.

### 3.5 Validación estática de los comandos

La referencia oficial de la AWS CLI v2 para `create-threat-intel-set` y `update-threat-intel-set` (URLs arriba) se consultó el 2026-12-30; los skeletons y la validación del modelo de botocore se registran en `evidence/block5-ir/threat-intel-cli-validation.txt`. Sin cuenta AWS no se valida la ejecución real, permisos, existencia del bucket ni el paso a estado `ACTIVE`.
