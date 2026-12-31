# fleetsec-security-program

Programa de seguridad para **FleetSec S.A.S.** (prueba técnica de Ingeniería de Ciberseguridad).
Todos los datos, usuarios y credenciales del repositorio son **ficticios**.

Estado: **entrega final con el video de sustentación pendiente de enlace** (entregables 01–04,
informe VAPT en PDF, pipeline DevSecOps, módulo Terraform `modules/security-baseline`, detección
Sigma, respuesta a incidentes, documentación y bonus completados; el enlace del video se publica
después del merge). Todos los controles y pruebas se ejecutaron en local y en CI; el detalle de
verificación y trazabilidad está en `docs/traceability-matrix.md` y en la
[matriz de cumplimiento de la ficha (§1.1)](#11-matriz-de-cumplimiento-de-la-ficha).

Son **N/A operativos** (no medibles ni ejecutables sin cuenta AWS real y no exigidos por la ficha;
decisión vigente ADR-0003: no se despliega): `apply`/plan con cuenta real, preflight de AWS,
emisión real de certificados ACM y registros DNS, creación real de ALB/CloudFront/WAF/ECS/RDS/S3/
KMS/Config/GuardDuty/Security Hub/SNS, confirmación de la suscripción email, evaluación real de
reglas y alertas, ejecución del playbook contra AWS, carga real del Threat Intel Set y la medición
del puntaje de Security Hub ≥ 80 % (no medible sin cuenta AWS; método documentado en
`docs/terraform-baseline.md`). El video de sustentación queda con su lugar reservado en la
[sección 12](#12-video-de-sustentación) y el enlace se publica después del merge.

## 1. Qué hay en este repositorio

| Ruta | Contenido |
|---|---|
| `src/FleetSec.Api.Vulnerable/` | API .NET 10 con las 13 debilidades del laboratorio (V-01..V-10 obligatorias, V-11..V-13 bonus) |
| `src/FleetSec.Api.Secure/` | La misma API con las 13 remediaciones y el flujo legítimo intacto |
| `docs/openapi/fleetsec-openapi-v1.yaml` | Contrato OpenAPI v1 versionado (lo sirven ambas APIs en `GET /api/v1/openapi.yaml`) |
| `docs/threat-model.md` | Modelo de amenazas (activos, STRIDE, controles) |
| `docs/adr/` | ADRs 0001–0017: stack .NET 10, OIDC, cuenta única sin Organizations, endpoints privados sin NAT, buckets separados, break-glass, entrega de imagen, rate limiting/IP, aislamiento del lab/broker, pipeline DevSecOps (0010–0015) y baseline/gate Terraform (0016–0017); lista con decisión en §8 |
| `.github/workflows/`, `.github/security/` | Pipeline DevSecOps del bloque 3: escaneos SAST/SCA/SBOM/IaC/secretos/imagen/DAST, publicadores confiables, CODEOWNERS, reglas y supresiones; ver `docs/security-pipeline.md` |
| `docs/secrets-policy.md` | Política de secretos y la única excepción de Gitleaks |
| `docs/findings.md` | Fichas V-01..V-13: CVSS v3.1 **independiente**, PoC, remediación y doble prueba |
| `docs/traceability-matrix.md` | Matriz de trazabilidad por requisito y registro de PRs/evidencia |
| `modules/security-baseline/` | Módulo Terraform de seguridad (KMS, IAM, S3, VPC, NACL, Flow Logs, CloudTrail, RDS, Secrets Manager, ECR, DynamoDB, endpoints privados, ECS, ALB, CloudFront, WAF, Config, GuardDuty, Security Hub, SNS) y pruebas `terraform test` |
| `infra/staging/` | Raíz Terraform de staging que invoca el módulo (plan offline sin cuenta AWS); pruebas de regiones GuardDuty |
| `detections/sigma/` | Reglas Sigma 1–3 y base/correlación de la regla 4 bonus |
| `docs/incident-response/` | IOCs enriquecidos, Threat Intel Set, mapeo MITRE ATT&CK v14, RCA, playbook de contención y preservación, resumen ejecutivo CEO, plan de remediación P1/P2/P3 y script de reconstrucción de cadena de roles |
| `docs/vapt/` | Informe VAPT fuente `vapt-report.md`, PDF versionado `FleetSec-VAPT-Report.pdf` y generación reproducible con `scripts/build-vapt-pdf.sh`; evidencia en `evidence/closing/` |
| `docs/terraform-baseline.md` | Controles Terraform por bloque, matriz CMK, gate del plan, Checkov, N/A operativo y mejoras fuera de la ficha |
| `docs/security-pipeline.md` | Pipeline DevSecOps, mediciones reales, riesgos aceptados y backlog B3/B4 |
| `poc/` | Suite PoC en Python (stdlib), calculadora CVSS v3.1, pruebas de flujo legítimo y pruebas de regresión |
| `tests/FleetSec.Api.Secure.Tests/` | Pruebas unitarias/integración (xunit) de JWT, contraseñas, redirecciones, rate limit, logging y hardening |
| `lab/FleetSec.Sims/` | Servicios internos simulados (`diag-sim`, `fleetpay-sim`, `metadata-sim`); una instancia por zona con credenciales independientes |
| `lab/FleetSec.Secrets/` | Broker de secretos en memoria de la zona segura: CA efímera, mTLS con cadena cliente validada, enrolamiento por CSR, identidad por consumidor, mapa explícito y denegación por defecto (sin archivos, volúmenes ni env con valores) |
| `lab/FleetSec.Protocol/` | Protocolo compartido de identidad de consumidor y cliente mTLS del broker (CSR + certificado firmado por la CA) |
| `lab/FleetSec.EdgeProxy/` | Proxy de borde de mapa fijo que publica solo los puertos mínimos en `127.0.0.1` hacia las redes internas |
| `compose.yaml`, `docker/` | Entorno local completo (imágenes base pinneadas por digest) |
| `scripts/run-evidence.sh` | Corrida de evidencia completa: escribe salidas limpias en `evidence/` |
| `evidence/` | Evidencia revisable por el evaluador: fecha, commit, comando y código de salida de cada prueba; subcarpetas `block4a-pr/`, `block4b1-pr/`, `block4b2a-pr/`, `block4b2b-pr/`, `block4c-pr/`, `block5-ir/`, `pr6-b4-22/`, `pr7-evidence-regressions/` y `runs/` |

No se versiona: `local/` (plan de trabajo, logs y resultados) y `Prueba/` (enunciado de la prueba).
Ver `.gitignore`.

### 1.1 Matriz de cumplimiento de la ficha

Cada requisito de los entregables 01 a 04, Reporte de IA, criterio 05, bonus y Forma de entrega se
mapea a su ubicación en el repositorio, su evidencia y su estado. Los estados son **PASS** o
**N/A operativo** con la razón (por ejemplo, el puntaje de Security Hub ≥ 80 % no es medible sin
cuenta AWS).

| Requisito de la ficha | Dónde está en el repo | Evidencia | Estado |
|---|---|---|---|
| 01.A — SAST + SCA + SBOM (Semgrep 0 HIGH/CRITICAL con ≥ 2 reglas propias, Trivy filesystem con umbrales directa ≥ 8.0 / indirecta ≥ 9.0, SBOM CycloneDX JSON) | `.github/workflows/security-scan.yml`, `.github/security/` (reglas Semgrep, `parse_trivy_fs.py`, `validate_sbom.py`), `docs/security-pipeline.md` | `docs/security-pipeline.md` (runs reales), [run-metadata.txt](evidence/block4c-pr/run-metadata.txt) (Security Scan 13/13 jobs) | PASS |
| 01.B — DAST autenticado (ZAP Automation Framework con Bearer JWT, cobertura ≥ 80 % del OpenAPI, HIGH/CRITICAL bloquea, MEDIUM crea Issue `security/medium`) | `.github/security/dast_stage.py`, `.github/ci/zap-plan.yaml`, `.github/workflows/security-scan.yml`, `.github/workflows/security-medium-issues.yml` | `docs/security-pipeline.md` (cobertura 9/9, Issues MEDIUM reales), [run-metadata.txt](evidence/block4c-pr/run-metadata.txt) | PASS |
| 01.C — Contenedor, IaC y secretos (Trivy image bloquea CRITICAL, tag/digest fijado, Checkov bloquea SG abiertos 22/3389 y cubre Terraform real, Gitleaks pre-commit + pipeline) | `.github/security/`, `.gitleaks.toml`, `.pre-commit-config.yaml`, `docker/` | `docs/security-pipeline.md`, `docs/terraform-baseline.md`, [checkov-summary.txt](evidence/block4c-pr/checkov-summary.txt), `evidence/gitleaks-*.txt` | PASS |
| 01.D — Break-glass (2 aprobaciones CODEOWNERS + Issue CRITICAL + registro auditado) y pipeline ≤ 15 min con optimizaciones | `.github/workflows/security-policy.yml`, `break-glass-watchdog.yml`, `break-glass-watchdog-supervisor.yml`, `.github/security/`, ADR-0006/0012 | `docs/security-pipeline.md` (BG-1..BG-6, watchdog), [pipeline-duration.json](evidence/final-review/pipeline-duration.json) (392 s / 6,53 min, commit de implementación `7a5648e`) | PASS (limitación del supervisor de watchdog documentada en §10) |
| 02 — Vulnerabilidades V-01..V-10 obligatorias y bonus V-11..V-13, PoC reales y CVSS v3.1 independiente | `src/FleetSec.Api.Vulnerable/`, `src/FleetSec.Api.Secure/`, `poc/`, `docs/findings.md` | `evidence/poc-matrix.txt` (13/13), `evidence/legit-flows.txt` (23/23), `evidence/cvss-validation.txt` (13/13) | PASS |
| 02 — Remediación ≥ 8/10 con doble prueba (payload malicioso rechazado y flujo legítimo OK), V-10 por gestor/entorno y V-08 con sanitizador probado | `src/FleetSec.Api.Secure/`, `tests/FleetSec.Api.Secure.Tests/`, `poc/tests/`, `docs/findings.md` | `evidence/poc-matrix.txt`, `evidence/legit-flows.txt`, `evidence/regression-logging-v08.txt`, `evidence/secret-leak-check.txt` | PASS |
| 02 — Informe VAPT en PDF con estructura obligatoria (resumen ejecutivo ≤ 1 pág., ficha por hallazgo, mapa de superficie de ataque, remediación detallada) y generación reproducible | `docs/vapt/vapt-report.md`, `docs/vapt/FleetSec-VAPT-Report.pdf`, `scripts/build-vapt-pdf.sh` | `evidence/closing/` (digest de pandoc, versión, SHA-256 de fuente y PDF, páginas y verificación de página 1) | PASS |
| 03.A — Controles de infraestructura (IAM, S3, VPC, RDS, KMS, Secrets Manager) | `modules/security-baseline/`, `infra/staging/`, `docs/terraform-baseline.md` | [terraform-validate.txt](evidence/final-review/terraform-validate.txt), [terraform-test.txt](evidence/final-review/terraform-test.txt), [plan-summary.json](evidence/final-review/plan-summary.json), [checkov-summary.txt](evidence/final-review/checkov-summary.txt), [gate-report.json](evidence/final-review/gate-report.json); evidencia histórica en `evidence/block4c-pr/` | PASS en IaC y verificación sin cuenta AWS; N/A operativo: `apply`, cuenta real y recursos reales |
| 03.B — Monitoreo y cumplimiento (CloudTrail, AWS Config, GuardDuty, Security Hub, filtros/alarmas; tabla CIS AWS v1.4 / ISO/IEC 27001:2022 / Ley 1581) | `modules/security-baseline/{cloudtrail,config,guardduty,securityhub,monitoring}.tf`, [tabla de cumplimiento §11](#11-cumplimiento-técnico--bloque-4c) | [terraform-validate.txt](evidence/final-review/terraform-validate.txt), [plan-summary.json](evidence/final-review/plan-summary.json), [checkov-summary.txt](evidence/final-review/checkov-summary.txt), [tabla §11](#11-cumplimiento-técnico--bloque-4c) | PASS en IaC; N/A operativo: confirmación SNS, evaluación real y puntaje Security Hub ≥ 80 % no medible sin cuenta AWS. En §11 la fila Config queda FAIL frente a CIS 3.5 hasta Config multirregión (§10) |
| 03.C — WAF v2 en CloudFront + ALB (SQLi/KnownBadInputs en BLOCK, Common Rule Set justificado, rate limit 1.000 req/5 min por IP en login, geo CO/PE/US e impacto VPN/excepciones) | `modules/security-baseline/{cloudfront,waf,alb}.tf`, `docs/terraform-baseline.md` | [terraform-validate.txt](evidence/block4c-pr/terraform-validate.txt), [terraform-test.txt](evidence/block4c-pr/terraform-test.txt), [plan-summary.json](evidence/block4c-pr/plan-summary.json), [checkov-summary.txt](evidence/block4c-pr/checkov-summary.txt); tabla §11 (CIS/ISO/Ley 1581) | PASS en IaC; N/A operativo: evaluación real de WAF, geo, rate limit y logs en AWS |
| 04.A — IOCs y patrones de comportamiento; enriquecimiento real; Threat Intel Set de GuardDuty documentado con proceso AWS CLI/Terraform | `docs/incident-response/iocs.md`, `docs/incident-response/threat-intel/`, `evidence/block5-ir/enrichment/`, `evidence/block5-ir/threat-intel-cli-validation.txt` | `evidence/block5-ir/enrichment/*.json` (10 fuentes, Shodan 403 documentado), `evidence/block5-ir/threat-intel-cli-validation.txt` | PASS documentado y enriquecido; N/A operativo: carga/activación real del Threat Intel Set sin cuenta AWS |
| 04.B — Reglas Sigma 1–3 y bonus 4 con title/status/logsource/detection/falsepositives/level | `detections/sigma/`, `.github/security/tests/test_sigma_rules.py` | `evidence/block5-ir/sigma-check.txt` (sigma-cli 4.2.0, 0 errores/0 issues, fecha y SHA-256 de los 5 YAML) | PASS (regla 4 válida; telemetría de datos S3 modelada y validada en IaC, no recibida en AWS; GAP actualizado en `rca.md` y `remediation-plan.md`) |
| 04.C.4 — Playbook de contención con CLI AWS exacto, rollback compensatorio, preservación de evidencia sin destruirla y reconstrucción de cadenas de roles | `docs/incident-response/playbook.md`, `docs/incident-response/reconstruct_role_chain.py` | `evidence/block5-ir/aws-cli-validation.txt` (47 comandos), `evidence/block5-ir/playbook-bash-validation.txt` (38 bloques Bash), `evidence/block5-ir/s3-key-transport-validation.txt` | PASS documentado y validado estáticamente; N/A operativo: ejecución contra AWS requiere cuenta real |
| 04.C.5 — Mapeo MITRE ATT&CK v14 (≥ 6 técnicas con ID, nombre, manifestación y mitigación) | `docs/incident-response/mitre-attack.md` | `evidence/block5-ir/mitre-attack-verification.txt` (7 IDs, 6 técnicas padre; STIX v14.1 y ATT&CK 20.2) | PASS |
| 04.C.6 — RCA con vector inicial, attack path y por qué fallaron los controles | `docs/incident-response/rca.md` | RCA revisado contra la línea de tiempo y los controles IaC; diagrama Mermaid del attack path y sección de verificación documental en `evidence/final-review/document-validation.txt` | PASS |
| 04.C.7 — Resumen ejecutivo para CEO ≤ 1 página, sin tecnicismos, impacto Ley 1581 y 3 acciones | `docs/incident-response/ceo-summary.md`, `docs/incident-response/FleetSec-CEO-Summary.pdf`, `scripts/build-ceo-summary-pdf.sh` | `evidence/block5-ir/ceo-summary-pdf-build.txt` (pandoc 3.6.4 fijado por digest, `--network none`, hashes), `evidence/block5-ir/ceo-summary-render-check.txt` (1 página, legibilidad, contenido y citas) | PASS |
| 04.C.8 — Plan de remediación post-incidente P1/P2/P3 con esfuerzo y área responsable | `docs/incident-response/remediation-plan.md` | Plan revisado contra controles IaC (bucket forense y telemetría S3 modelados; no recibidos en AWS) y verificación documental en `evidence/final-review/document-validation.txt` | PASS |
| Reporte de IA — 9 (herramientas y tareas específicas donde se aplicaron) | `README.md` §7.1 | Forma de trabajo exacta y tareas concretas de los bloques 01–04 y documentación | PASS |
| Reporte de IA — 10 (error real de IA detectado y corregido) | `README.md` §7.2 | Errores reales de bloques 1–5 con detección, corrección, PR y commit verificables en el historial | PASS |
| Reporte de IA — 11 (tareas de ciberseguridad no delegadas sin supervisión; máx. 150 palabras) | `README.md` §7.3 | Respuesta con tareas no delegadas y justificación, ≤ 150 palabras | PASS |
| Criterio 05 — Documentación: README completo, Conventional Commits, ADRs de decisiones y diagrama de arquitectura de seguridad | `README.md` (§1–§12), `docs/adr/`, historial Git | §8 con diagramas estado actual vs. objetivo y arquitectura de seguridad + tabla de 17 ADRs; `docs/traceability-matrix.md`; auditoría real en `evidence/final-review/git-history-audit.txt`: al head final 266 commits = 247 commits de trabajo Conventional Commits + 18 merges automáticos de GitHub + 1 commit de trabajo no convencional preservado (`b70d9c7`), sin reescribir historial | PASS |
| Bonus — docker-compose funcional (un comando levanta el escenario) | `compose.yaml`, `scripts/run-evidence.sh` | `evidence/lab-setup-check.txt` (26/26), `evidence/isolation-zones.txt` (30/30), `evidence/exposure-check.txt` | PASS |
| Bonus — Hallazgos adicionales con evidencia reproducible (V-11 CORS, V-12 cabeceras, V-13 open redirect) | `src/FleetSec.Api.Vulnerable/`, `src/FleetSec.Api.Secure/`, `poc/v11..v13`, `docs/findings.md` | `evidence/poc-matrix.txt`, `evidence/legit-flows.txt`, `evidence/cvss-validation.txt`, `evidence/regression-redirects-v13.txt` | PASS |
| Forma de entrega — Repositorio Git público con pipeline, Terraform, reglas Sigma, playbook, informe VAPT PDF y commits atómicos Conventional Commits | `.github/`, `modules/security-baseline/`, `detections/sigma/`, `docs/incident-response/`, `docs/vapt/FleetSec-VAPT-Report.pdf`; historial Git | `docs/traceability-matrix.md`; auditoría de historial en `evidence/final-review/git-history-audit.txt` (247 convencionales de trabajo + 18 merges automáticos de GitHub + 1 excepción preservada = 266) | PASS |
| Forma de entrega — Video YouTube no listado ≤ 10 min con cámara activa (arquitectura, demo del pipeline, 2 vulnerabilidades, respuesta al breach) | `README.md` [sección 12 Video de sustentación](#12-video-de-sustentación) | Lugar del enlace marcado como pendiente de publicación; el enlace se agrega después del merge | Pendiente (falta el enlace del video; no se declara completo) |
| Forma de entrega — README con setup, diagrama estado actual vs. objetivo, ADRs, video, Reporte de IA y Desafíos y Próximos Pasos | `README.md` (§1–§12) | Documento completo: setup en §2, diagramas y ADRs en §8, Reporte de IA en §7, mejoras consolidadas en §10 y sección de video en §12 con enlace pendiente | Parcial (README completo; video pendiente de enlace) |

## 2. Setup local — un comando

Requisitos:

- **Docker Desktop** (Windows/macOS) o **Docker Engine con el plugin `compose`** (Linux): único
  requisito para levantar el laboratorio.
- **Python 3.11+** (solo biblioteca estándar) para los PoC y `scripts/run-evidence.sh`.
- **.NET SDK 10.0.401** (fijado en `global.json`) para `dotnet restore --locked-mode` y `dotnet test`
  de la corrida de evidencia.
- **Gitleaks 8.30.1** en `local/tools/gitleaks.exe` (herramienta local fuera de Git) para los pasos
  `gitleaks-*` de la evidencia; ver `evidence/README.md`.

```bash
docker compose up --build
```

No hay que exportar ninguna variable antes. El laboratorio tiene **dos zonas aisladas** que no
comparten ninguna red y no tienen dependencias de arranque entre sí:

```mermaid
flowchart LR
  subgraph VZ["Zona vulnerable — vulnerable-zone (203.0.113.0/26) + vulnerable-ingress (203.0.113.64/26), ambas internal"]
    V["FleetSec.Api.Vulnerable<br/>203.0.113.10"]
    SV["sims-vulnerable<br/>diag-sim / fleetpay-sim / metadata-sim<br/>203.0.113.11"]
    V --- SV
  end
  subgraph SZ["Zona segura — secure-zone (203.0.113.128/26) + secure-ingress (203.0.113.192/26), ambas internal"]
    S["FleetSec.Api.Secure<br/>203.0.113.131"]
    B["secrets-broker<br/>mTLS 8443 / CA 8090<br/>203.0.113.130"]
    SS["sims-secure<br/>diag-sim / fleetpay-sim / metadata-sim<br/>203.0.113.132"]
    D["dynamodb-local<br/>203.0.113.133"]
    S -- "mTLS + CSR + secret autorizado" --> B
    SS -- "mTLS + CSR + solo fleetpay" --> B
    S --> SS
    S -- "rate limit (tabla inicializada)" --> D
  end
  VP["vulnerable-edge-proxy (mapa fijo, borde no interno)<br/>publica 127.0.0.1:18001 y 18081"]
  SP["secure-edge-proxy (mapa fijo, borde no interno)<br/>publica 127.0.0.1:18002 y 18000"]
  VZ -- "ingreso interno" --> VP
  SZ -- "ingreso interno" --> SP
```

- **Aislamiento total y sin ruta al anfitrión:** las cargas de aplicación viven solo en redes
  `internal: true` de su zona y de ingreso (`vulnerable-zone`+`vulnerable-ingress`,
  `secure-zone`+`secure-ingress`), sin ruta por defecto ni acceso a `host.docker.internal`, gateways
  o puertos publicados del anfitrión. Cada zona tiene un proxy de borde de mapa fijo
  (`vulnerable-edge-proxy` / `secure-edge-proxy`) conectado a su ingreso interno y a una red de
  borde no interna propia; es la única pieza que publica puertos, y solo reenvía un mapa fijo (sin
  destino elegido por el cliente). Ningún contenedor se conecta a ambas zonas ni comparte red con
  ellas. `vulnerable` solo depende de `sims-vulnerable`; dentro de la zona segura `secure` depende
  de `secrets-broker`, `sims-secure`, `dynamodb-local` sano y `dynamodb-init` terminado con éxito; no
  hay `depends_on` entre zonas. Detalle y limitaciones en ADR-0009 y ADR-0008.
- **Simulados independientes:** `sims-vulnerable` deriva en runtime la credencial sintética que está
  escrita en `FleetSec.Api.Vulnerable/FleetPay.cs`; `sims-secure` recibe del broker una credencial
  FleetPay aleatoria e independiente. `secrets-broker` ya no contiene ni el código fuente vulnerable
  ni su literal.
- **Broker autenticado con CA en memoria (la red no es autorización):** el broker solo habla secretos
  por HTTPS/mTLS (8443) y publica su certificado CA por HTTP interno (8090, solo `/ca` y `/health`).
  La CA y su clave privada se generan al arrancar en memoria; la clave privada de la CA nunca se
  exporta ni se sirve. Cada consumidor genera localmente su clave privada y envía solo un CSR (clave
  pública) a `/enroll` desde su IP estática de la zona segura; el broker valida la IP contra
  `BROKER_IDENTITY_MAP` (no secreto), firma el certificado con sujeto
  `CN=fleetsec-consumer-<identidad>` y lo registra. En cada `/secrets/{name}` exige certificado
  cliente con cadena válida contra la CA del broker (CustomRootTrust + EKU `clientAuth`), huella
  registrada, sujeto de identidad, IP coincidente y permiso explícito (`secure` → JWT + HMAC +
  FleetPay; `sims-secure` → solo FleetPay); todo lo demás se deniega por defecto. La clave privada de
  cada consumidor nunca viaja ni se escribe en disco/compose/imágenes; los probes usan `/dev/shm` y
  limpian al salir. Limitaciones del laboratorio (CA efímera confiada en la red interna, identidad
  de enrolamiento ligada a IP estática; en AWS la identidad son los roles IAM de tareas ECS y los
  secretos Secrets Manager): ADR-0009 y `docs/secrets-policy.md` §6.
- `secrets-broker` genera en memoria JWT (48 bytes), HMAC de cuenta (48 bytes) y la credencial
  FleetPay segura aleatoria; no escribe archivos, volúmenes ni variables de entorno con valores.
  `compose.yaml` solo declara URLs no secretas (`*_URL` y `SECRETS_BROKER_CA_URL`).
- `docker compose down` elimina contenedores, redes y secretos en memoria sin dejar volumen ni archivo.
- `FleetSec.Api.Secure` se niega a arrancar si faltan la clave JWT o la clave HMAC de cuenta, si
  tienen menos de 256 bits de material (medidos en bytes), si son conocidas/de baja entropía o si
  son la misma clave (`JWT_SIGNING_KEY(_FILE/_URL)`, `AUTH_ACCOUNT_HMAC_KEY(_FILE/_URL)`).
- **Privilegios mínimos:** ningún contenedor es `privileged`, ninguno usa red del host ni monta el
  socket de Docker, todos usan `cap_drop: [ALL]` sin `cap_add`, `no-new-privileges:true` y usuario no
  root de la imagen (o `dynamodblocal` en DynamoDB Local). `lab_setup_check.py` lo verifica con
  `docker inspect` y dentro de cada contenedor (`uid != 0`, `CapEff` vacío, `NoNewPrivs=1`).
- **Rate limit tolerante a fallas de DynamoDB (V-07):** `DegradingRateLimitStore` decora
  `IRateLimitStore`; el login solo conoce la interfaz. Las fallas transitorias (red, timeout,
  throttling tras reintentos, 5xx) abren un circuito por réplica con timeouts cortos
  (`AUTH_DYNAMO_TIMEOUT_MS` por defecto 3000 ms, `AUTH_DYNAMO_MAX_RETRIES` 1,
  `AUTH_DYNAMO_BREAKER_SECONDS` 30 s) y usan una memoria local acotada con las mismas capas IP,
  IP+cuenta y cuenta; mientras está abierto no se consulta DynamoDB en cada login y un único probe
  controlado comprueba la recuperación. Un error de permisos o configuración es siempre permanente
  aunque envuelva una falla de red/E-S/timeout o venga dentro de un `AggregateException`, y el
  presupuesto de timeout cancela el token entregado al almacén compartido. La memoria barre vencidos, nunca expulsa contadores activos
  ni no vencidos y, si se llena, rechaza claves nuevas con 429 temporal (1–5 s) y un evento
  `auth.rate_limit.memory_saturated` (sin 500 y sin quedar abierto). Los contadores degradados se
  conservan al recuperarse (superposición hasta expirar o resetear). Los errores permanentes de
  configuración/permisos se registran como `auth.rate_limit.store_error ... action=fail_closed` y
  responden 500 genérico visible; no se confunden con una caída. Eventos de degradación/recuperación
  solo al cambiar de estado, estructurados, de baja cardinalidad y sin PII; el límite global sigue
  siendo solo detección/alerta. Detalle y riesgo residual (límites por réplica durante la
  degradación, sin garantía distribuida) en ADR-0008 y `docs/findings.md` V-07.
- **Mínimo privilegio y arranque ordenado de DynamoDB (revisión PR #2):** Secure no crea ni modifica
  tablas ni TTL; solo ejecuta `GetItem`, `PutItem` y `DeleteItem` sobre la tabla configurada (en AWS
  `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:DeleteItem` sobre su ARN, sin `dynamodb:*` ni
  administración; el módulo `modules/security-baseline` modela la tabla DynamoDB, el rol IAM de mínimo
  privilegio y el ALB en IaC, validado sin cuenta AWS). El
  inicializador one-shot idempotente `lab/FleetSec.DynamoInit` crea la tabla (`pk` string) y el TTL
  `ttl` dentro del laboratorio; la expiración lógica decide por ventana/bloqueo/strikes y no depende
  del borrado asíncrono del TTL. `dynamodb-local` tiene healthcheck por API real (`ListTables`),
  `dynamodb-init` espera `service_healthy`, y `secure` espera `service_completed_successfully` antes
  de arrancar; su healthcheck de compose usa `/api/v1/health/ready`. `/api/v1/health/live` (y
  `/api/v1/health`) siempre responde `200` sin consultar DynamoDB; `/api/v1/health/ready` responde
  `200` en estado `ready` o `degraded` y `503 not_ready` ante fallo permanente o comprobación inicial
  incompleta, sin revelar infraestructura. El listo se modela de forma atómica e independiente por
  operación (`read`/`write`/`delete`) con tickets contra resultados obsoletos: una lectura exitosa no
  rehabilita escritura ni borrado; cada comprobación llama directamente a su operación DynamoDB con
  una clave reservada única por réplica/instancia, condiciones de propietario para no tocar elementos
  ajenos, acumulación acotada a un ítem por instancia, limpieza explícita y TTL de 300 s de respaldo;
  nunca toca contadores reales. Mientras hay un permanente se recompueban solo las operaciones
  afectadas, una a la vez, con timeout, intervalo configurable `AUTH_DYNAMO_READINESS_INTERVAL_MS`
  (2000 ms por defecto, rango validado 500–30000 ms), backoff exponencial acotado a 30 s y jitter
  50–100 %, y cesan al recuperarse. Solo se registran cambios de estado por operación con motivo
  normalizado, sin claves de prueba, tabla, PII ni excepciones completas.
- La red del lab usa `203.0.113.0/24` (**TEST-NET-3 / RFC 5737, reservado para documentación, NO es
  internet público**), dividida en cuatro `/26` internos (zona e ingreso de cada zona); las redes de
  borde de los proxies usan subredes asignadas por Docker. Se mantiene como **red sintética del
  laboratorio**; no representa un host público. En producción la allowlist SSRF debe resolver a un
  destino público real y la política de rangos no públicos puede ampliarse; aquí se conserva
  TEST-NET-3 solo como sustrato local de prueba.

Servicios y puertos en el host (todos en **127.0.0.1**, nunca en la interfaz de red; los publica
únicamente el proxy de borde de su zona; ningún servicio interno innecesario se publica):

| Servicio | URL host | Uso |
|---|---|---|
| `vulnerable` (vía `vulnerable-edge-proxy`) | http://127.0.0.1:18001 | `FleetSec.Api.Vulnerable` |
| `secure` (vía `secure-edge-proxy`) | http://127.0.0.1:18002 | `FleetSec.Api.Secure` |
| `sims-vulnerable` (vía `vulnerable-edge-proxy`) | 18081 (`fleetpay-sim`) | simulado de la zona vulnerable (credencial sintética de V-10); `diag-sim`/`metadata-sim` quedan solo internos |
| `dynamodb-local` (vía `secure-edge-proxy`) | http://127.0.0.1:18000 | DynamoDB Local (zona segura) para `secure`, réplicas del rate limiter y pruebas del host |
| `dynamodb-init` | one-shot interno | Inicializador idempotente de tabla y TTL antes de Secure; no publicado |
| `sims-secure` | interno `fleetpay-sim:8081`, `diag-sim:8080`, `metadata-sim:8082` | simulados de la zona segura (credencial FleetPay del broker); no publicado al host |
| `secrets-broker` | interno `https://secrets-broker:8443` (mTLS) y CA `http://secrets-broker:8090/ca` | Broker de secretos en memoria; no publicado al host |

Usuarios semilla ficticios (contraseña `FleetSec!Demo2026`):

| Usuario | Rol | Uso |
|---|---|---|
| `conductor.demo` | `driver` | flujos de conductor (driver 1) |
| `supervisor.demo` | `supervisor` | alta de usuarios (driver 2) |
| `admin.demo` | `admin` | listado de usuarios (driver 3) |
| `probe.lockout` | `driver` | solo para el PoC de V-07 (evita bloquear a los demás) |

### Cómo levantar, verificar, correr la evidencia y apagar

```bash
# 1) Levantar el laboratorio con un solo comando (sin exportar variables)
docker compose up --build

# 2) Verificar servicios y salud (en otra terminal)
docker compose ps
curl -fsS http://127.0.0.1:18001/api/v1/health
curl -fsS http://127.0.0.1:18002/api/v1/health/ready

# 3) Ejecutar la evidencia completa
bash scripts/run-evidence.sh

# 4) Apagar y limpiar contenedores y redes
docker compose down
```

- **Verificación:** `docker compose ps` muestra 8 servicios activos y `dynamodb-init` terminado con
  `ExitCode=0`; `/api/v1/health` responde 200 y `/api/v1/health/ready` responde 200 (`ready` o
  `degraded`, nunca revela infraestructura). `python poc/run_pocs.py` ejecuta la matriz ofensiva
  contra el lab levantado.
- **Evidencia:** `bash scripts/run-evidence.sh` levanta el compose en limpio, ejecuta todos los pasos
  y termina con `Evidence run PASS...` (código de salida 0); actualiza `evidence/` y ejecuta
  `docker compose down` al final. Detalle de pasos en §3 y `evidence/README.md`.
- **Apagado:** `docker compose down` elimina contenedores, redes y secretos en memoria sin dejar
  volúmenes, archivos ni contenedores. Para volver a levantar: `docker compose up --build`.

## 3. Reproducir la evidencia

```bash
bash scripts/run-evidence.sh
```

Levanta el compose con un entorno limpio, genera tráfico, reinicia las APIs para tener estado limpio,
vuelca los logs reales (que quedan en `local/logs/`, fuera de git) y ejecuta todas las pruebas. Cada
salida queda en `evidence/<paso>.txt` con `# command`, `# date_utc`, `# commit` y `# exit_code`.
Índice en `evidence/README.md`. Pasos:

| Paso | Qué prueba |
|---|---|
| `poc-matrix` | Matriz V-01..V-13: Vulnerable explota, Secure bloquea |
| `legit-flows` | 23 flujos legítimos contra Secure |
| `cvss-validation` | 13 vectores CVSS v3.1 independientes contra su puntuación declarada |
| `password-cost` | Costo medido de un login (PBKDF2-HMAC-SHA256, 600.000 iteraciones) |
| `regression-redirects-v13` | 19 variantes de bypass de open redirect rechazadas + 5 rutas legítimas |
| `regression-ssrf-redirects-v03` | Redirecciones hacia metadata/loopback/IP privada/externos rechazadas; redirección permitida seguida; 502 sin internos; rebinding y bloqueo de todos los A/AAAA y rangos en `DiagnosticsClientTests` |
| `regression-logging-v08` | Logs reales: Secure solo registra `driver_id`; Vulnerable sigue filtrando PII |
| `secure-hardening-check` | Chequeo estático + sondas de runtime de la familia de fallas de Secure |
| `secure-startup-jwt-key` | Secure no arranca sin clave / con clave débil o conocida; arranca y valida JWT con clave válida |
| `regression-rate-limit-v07` | Capas por IP, IP+cuenta y cuenta (HMAC) con bloqueo progresivo, expiración, sin enumeración; global solo detección/alerta que no bloquea; muchas IPs contra una cuenta; **dos réplicas con DynamoDB Local** y tablas creadas por el inicializador; el escenario F falla explícitamente si alguna réplica degrada; degradación controlada con Dynamo detenido/inalcanzable (login legítimo 200, 429 por IP y por cuenta), dos réplicas con límites locales separados, eventos únicos sin PII, retorno a DynamoDB conservando contadores, error permanente visible 500 y saturación de memoria acotada (42/42) |
| `regression-startup-readiness` | Orden real de Compose (DynamoDB Local sano por API real -> inicializador exitoso -> Secure listo), inicializador idempotente, Secure sin operaciones de administración de tablas, arranque con DynamoDB caído vivo y listo degradado, tabla inexistente viva pero no lista (503) y regreso a lista sin reinicio (6/6) |
| `regression-client-ip` | XFF falsificado/rotado desde conexión no confiable no cambia la IP; con proxy confiable el prefijo falsificado no prevalece sobre la IP agregada; sin proxy confiable se usa la IP de la conexión |
| `isolation-zones` | 30/30: dos zonas en redes `internal` separadas (cargas solo zona+ingreso, proxies solo ingreso+borde), sin red compartida ni dependencias cruzadas; Vulnerable no resuelve ni conecta a broker/Secure; SSRF de Vulnerable falla por red (502) y sigue llegando a su metadata-sim; contenedor no autorizado que se presenta como `CN=secure` (CSR o autofirmado) no obtiene secretos; cadena cliente validada contra la CA y `/ca` solo expone el certificado público; Secure obtiene sus 3 secretos y sims-secure solo FleetPay; SSRF de Secure rechaza broker/secure con 400 |
| `host-isolation` | 11/11: Vulnerable y sims-vulnerable sin ruta por defecto; no alcanzan `host.docker.internal` ni los gateways en puertos de fleetsec; el SSRF de Vulnerable a esos destinos falla (502) sin consultar puertos de otros proyectos; demo y PoC siguen respondiendo en `127.0.0.1`; solo los dos proxies publican exactamente 18001/18081 y 18002/18000 |
| `v10-zones` | Literal sintético sigue en Vulnerable, se extrae y acepta en el simulado de su zona; Secure y broker no lo contienen; credencial FleetPay segura es independiente; sims-secure rechaza la sintética y acepta la del broker |
| `exposure-check` | Puertos solo en loopback: no responden en la IP de la LAN |
| `gitleaks-*` | Detecta la credencial sintética sin config, la ignora con `.gitleaks.toml` solo en valor+archivo exactos (`condition=AND`), detecta otro secreto y detecta el mismo valor copiado a otra ruta; `gitleaks-aws-key`, `gitleaks-jwt` y `gitleaks-db-password` generan valores sintéticos en la corrida y sus salidas redactadas no contienen el secreto |
| `secret-leak-check` | Verifica que ningún valor secreto actual (JWT/HMAC/FleetPay del broker y literal sintético) aparezca en `evidence/`, `local/results/`, `local/logs/` ni en logs de contenedores |
| `dotnet-restore-locked` | `dotnet restore --locked-mode` en los 7 proyectos (incluye `FleetSec.EdgeProxy` y `FleetSec.DynamoInit`) |
| `dotnet-test-secure` | Pruebas xunit (256: JWT, contraseñas, redirecciones, SSRF/rebinding, `ForwardedHeaders`, HMAC de cuenta, política del broker, degradación controlada/clasificador con errores envueltos y fail-closed/circuito/memoria acotada, cancelación del token por timeout, recuperación concurrente determinista, inicializador idempotente, expiración lógica sin TTL, solo operaciones de datos, readiness atómico por operación con cliente simulado e integración DynamoDB Local, claves reservadas y backoff configurable, global detect-only, logging con timeout por patrón en `PiiRedactor`, hardening) |
| `lab-setup-check` | 26/26: compose sin variables exportadas, sin `.env`, sin secretos en entorno/mounts/archivos, broker en memoria; 8 contenedores activos más el inicializador one-shot completado; privilegios mínimos (sin privileged, sin host network ni Docker socket, `CapDrop=ALL`, sin `CapAdd`, `no-new-privileges`, usuario no root, y en runtime `uid != 0`, `CapEff` vacío, `NoNewPrivs=1`); tras `docker compose down` sin contenedores, volúmenes, redes ni archivos con secretos; nuevo `up` regenera claves y deja el stack para el escaneo de secretos |

El script ejecuta `docker compose down` al terminar; para levantarlo y apagarlo manualmente: `docker compose up --build` y `docker compose down` (ver §2).

## 4. Superficie de la API

| Método y ruta | Auth | V-ID |
|---|---|---|
| `GET /api/v1/health` | anónimo | vivo (compatibilidad) |
| `GET /api/v1/health/live` | anónimo | vivo, no depende de DynamoDB |
| `GET /api/v1/health/ready` | anónimo | listo (200 ready/degraded, 503 not_ready) |
| `GET /api/v1/openapi.yaml` | anónimo | — |
| `POST /api/v1/auth/login` | anónimo | V-07 (throttling), V-08 (logs) |
| `GET /api/v1/auth/me` | JWT | V-02 (alg:none) |
| `GET /api/v1/auth/redirect?next=` | anónimo | V-13 (open redirect) |
| `GET /api/v1/vehicles?plate=` | JWT | V-01 (SQLi) |
| `GET /api/v1/drivers/{id}` | JWT | V-09 (IDOR), V-08 (PII en logs) |
| `GET /api/v1/reports/download?file=` | JWT | V-06 (path traversal) |
| `GET /api/v1/diagnostics/fetch?url=` | JWT | V-03 (SSRF) |
| `POST /api/v1/telemetry/import` | JWT | V-04 (XXE) |
| `POST /api/v1/users` | supervisor/admin | V-05 (mass assignment) |
| `GET /api/v1/admin/users` | admin | prueba de escalada de V-05 |
| `GET /api/v1/fleet/payments` | JWT | V-10 (credencial embebida) |
| Cualquier respuesta | — | V-11 (CORS), V-12 (cabeceras) |

## 5. Resultados

Matriz reproducida con `bash scripts/run-evidence.sh` (evidencia en `evidence/poc-matrix.txt`):

| ID | Vulnerabilidad | Vulnerable | Secure |
|---|---|---|---|
| V-01 | SQL Injection | EXPLOTADO | BLOQUEADO |
| V-02 | Broken Auth / JWT alg:none | EXPLOTADO | BLOQUEADO |
| V-03 | SSRF | EXPLOTADO | BLOQUEADO |
| V-04 | XXE | EXPLOTADO | BLOQUEADO |
| V-05 | Mass Assignment | EXPLOTADO | BLOQUEADO |
| V-06 | Path Traversal | EXPLOTADO | BLOQUEADO |
| V-07 | Missing Rate Limiting | EXPLOTADO | BLOQUEADO |
| V-08 | Logging de PII | EXPLOTADO | BLOQUEADO |
| V-09 | IDOR | EXPLOTADO | BLOQUEADO |
| V-10 | Hardcoded Credentials | EXPLOTADO | BLOQUEADO |
| V-11 | CORS mal configurado (bonus) | EXPLOTADO | BLOQUEADO |
| V-12 | Cabeceras ausentes (bonus) | EXPLOTADO | BLOQUEADO |
| V-13 | Open Redirect (bonus) | EXPLOTADO | BLOQUEADO |

### CVSS v3.1 independiente

Cada hallazgo se puntúa solo con su vector real según el código (sin encadenar con V-02). La
cadena `V-02 → endpoints autenticados` se documenta aparte en `docs/findings.md` y no cambia los
puntajes. Resultado (`evidence/cvss-validation.txt`):

| ID | Vector | Score | PDF ref |
|---|---|---|---|
| V-01 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 | 9.8 |
| V-02 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | 9.1 |
| V-03 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 | 8.8 |
| V-04 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | 8.6 |
| V-05 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 | 8.1 |
| V-06 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | 7.5 |
| V-07 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | 7.5 |
| V-08 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | 7.5 |
| V-09 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 | 6.5 |
| V-10 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | 8.6 | 9.0 |
| V-11 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 | bonus |
| V-12 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 | bonus |
| V-13 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | bonus |

Las diferencias con el PDF (V-01, V-04, V-06, V-08, V-10) se explican ficha por ficha en
`docs/findings.md`: en V-01/V-04/V-06/V-08 el PDF asume `PR:N` mientras el endpoint real exige sesión
(`PR:L`); en V-04 además el archivo leído pertenece a la propia app (`S:U`); en V-10 el `S:C` se
sostiene por la frontera con el proveedor externo FleetPay y su servicio simulado solo permite lectura.

### Mapa herramienta → V-ID (versión de los bloques 1-2)

| V-ID | PoC Python (bloque 2) | Regresión / unitarias | Gitleaks | Semgrep / ZAP / Trivy (bloque 3) |
|---|---|---|---|---|
| V-01 | sí | — | no | Semgrep (regla propia de SQL concatenado); ZAP no cubre en profundidad |
| V-02 | sí | `JwtKeyTests` + `secure-startup-jwt-key` | no | Semgrep (validación JWT); **ZAP no cubre** |
| V-03 | sí | `DiagnosticsClientTests` + `regression-ssrf-redirects-v03` | no | Semgrep (URL sin allowlist) |
| V-04 | sí | `secure-hardening-check` | no | Semgrep (XmlResolver activo) |
| V-05 | sí | — | no | Semgrep (binding con `role`) |
| V-06 | sí | — | no | Semgrep (Path.Combine sin validación) |
| V-07 | sí | `RateLimitTests` + `DynamoDbRateLimitStoreTests` + `regression-rate-limit-v07` + `regression-client-ip` | no | ZAP no detecta lockout; **ZAP no cubre** |
| V-08 | sí (logs reales) | `PiiLoggingTests` + `regression-logging-v08` | no | Semgrep (interpolación de PII en log); **ZAP no cubre**; `driver_id` documentado como pseudonimizado Ley 1581 |
| V-09 | sí | — | no | Semgrep (falta de verificación de propiedad) |
| V-10 | sí | `lab-setup-check` | **sí** + excepción | **ZAP no cubre**; Semgrep complementa |
| V-11 | sí | `secure-hardening-check` | no | Semgrep (CORS con `*`/reflejo) |
| V-12 | sí | `secure-hardening-check` | no | Semgrep (middleware de cabeceras ausente) |
| V-13 | sí | `RedirectGuardTests` + `regression-redirects-v13` | no | Semgrep (redirect sin allowlist) |

## 6. Secretos

Ver `docs/secrets-policy.md` (limitaciones del laboratorio en §6 y ADR-0009). Resumen: el
repositorio es público y no contiene secretos reales. La credencial de V-10 es **sintética**, solo la
acepta el `fleetpay-sim` **de la zona vulnerable**, y tiene **una única excepción** en
`.gitleaks.toml` (razón, fecha 2026-12-24, responsable Kevin Avilez) limitada al valor exacto **y**
al archivo `src/FleetSec.Api.Vulnerable/FleetPay.cs` (`condition = "AND"`). El broker seguro ya no
contiene ese literal: genera una credencial FleetPay aleatoria e independiente. `compose.yaml` no
contiene secretos ni volúmenes; `secrets-broker` los sirve solo por mTLS con certificado cliente
firmado por su CA en memoria (enrolamiento por CSR, cadena validada en cada pedido, clave privada
del consumidor solo en el consumidor y clave privada de la CA nunca expuesta). La CA se crea al
arrancar y se confía en ella dentro de la red interna; la identidad de enrolamiento está ligada a IP
estática; en AWS la identidad de cada servicio la dan los roles IAM de las tareas ECS y los secretos
Secrets Manager. Tras `docker compose down` no quedan archivos, volúmenes, redes ni contenedores con
secretos (demostrado en `evidence/lab-setup-check.txt`), y `evidence/secret-leak-check.txt` verifica
que ningún secreto quede en evidencias o logs.

**Push protection (solo lo verificado):** el repositorio tiene `secret_scanning_push_protection`
`enabled` (consultado por API) y el push de la rama fue aceptado. No se afirma nada más: no se
verificó si GitHub inspeccionó o no el valor sintético.

## 7. Reporte de IA

### 7.1 Herramientas y tareas concretas donde se usaron

Forma de trabajo: Pi, harnesses, orquestadores, subagentes, skills propias, loop y otras herramientas de trabajo con IA.

| Bloque / tarea concreta | Resultado verificable |
|---|---|
| Bloque 01 — Pipeline DevSecOps | `.github/workflows/`, `.github/security/`, pruebas del pipeline y `docs/security-pipeline.md`: SAST, SCA, SBOM, secretos, imagen, IaC, DAST, publicadores, break-glass y medición ≤ 15 min |
| Bloque 02 — Aplicación, PoC, VAPT y remediación | `src/`, `poc/`, `tests/`, `docs/findings.md` y `docs/vapt/`: 13/13 PoC, 13/13 remediaciones, 23/23 flujos legítimos, CVSS v3.1 13/13 y PDF |
| Bloque 03 — Terraform e IaC | `modules/security-baseline/`, `infra/staging/`, `docs/terraform-baseline.md`: controles 4a–4c, `terraform test`, gate del plan, Checkov y validación sin cuenta AWS |
| Bloque 04 — Detección y respuesta a incidentes | `detections/sigma/`, `docs/incident-response/`, `evidence/block5-ir/`: IOCs enriquecidos, Threat Intel Set, reglas Sigma, MITRE ATT&CK, RCA, playbook, resumen CEO y plan P1/P2/P3 |
| Documentación y cierre | `README.md`, `docs/adr/`, `docs/traceability-matrix.md`, `docs/security-pipeline.md`, `docs/terraform-baseline.md` y evidencia versionada |

### 7.2 Errores reales de la IA y cómo se detectaron y corrigieron

**Ronda inicial (bloques 1-2):**

1. **Dependencia vulnerable silenciosa.** `dotnet build` falló con `NU1903`:
   `Microsoft.Data.Sqlite 10.0.0` arrastra `SQLitePCLRaw.lib.e_sqlite3 2.1.11` (GHSA-2m69-gcr7-jv3q,
   HIGH). Corregido subiendo a `Microsoft.Data.Sqlite 10.0.16` y, en Secure, `JwtBearer 10.0.16` +
   `Microsoft.Bcl.Cryptography 10.0.16`.
2. **Una función tapaba un módulo.** `poc/common.py` definía `http()` sobre `import http.client`; la
   suite explotó con `AttributeError`. Corregido con `import http.client as http_client`.
3. **PoC dependiente del sistema de archivos.** V-06 daba `404` en Windows (no existe `/etc/passwd`);
   la evidencia oficial corre siempre en el contenedor Linux.
4. **Puertos del host ocupados.** 8080/8081/8082 estaban tomados; se movieron a 18001/18002/18080-18082.
5. **Imagen Python que no descargaba.** Los simulados se reescribieron en .NET reutilizando las
   imágenes `dotnet` pinneadas.
6. **PoC V-10 resolviendo un hostname del compose desde el host.** Corregido con
   `http://127.0.0.1:18081` como destino por defecto.
7. **V-08 sin logs (dos pasadas).** El warm-up excluía V-08 y el lockout ensuciaba el conteo;
   corregido con warm-up completo + `docker compose restart` + volcado de logs.
8. **Gitleaks devolviendo 1 y abortando el script.** El exit 1 "con hallazgo" es lo esperado sin
   config; el script ahora captura y valida códigos (`1/0/1`).

**Ronda de revisión de bloques 1 y 2 (defectos reales en Secure detectados por la revisión):**

9. **Clave de firma JWT de respaldo en el código.** `Jwt.cs` de Secure usaba
   `JWT_SIGNING_KEY ?? "fleetsec-local-dev-signing-key-0123456789abcdef"`. Detectado en la revisión
   de código; corregido con `JwtKey.cs` (clave obligatoria y externa, >= 256 bits medidos en bytes,
   rechazo de claves conocidas y de baja entropía, negativa a arrancar) y pruebas de arranque.
10. **Hash de contraseña con salt fijo derivado del usuario.** `Passwords.Hash` usaba
    `"fleetsec-local-salt:" + username` con 100.000 iteraciones. Corregido a PBKDF2-HMAC-SHA256
    600.000 con salt aleatorio por contraseña y parámetros guardados junto al hash
    (`pbkdf2-sha256$600000$salt$hash`), rehash tras login si los parámetros quedaron viejos, y hash
    dummy para no filtrar existencia por tiempo.
11. **Open redirect se saltaba con `/\evil.example`.** La validación solo miraba `/`, `//` y `:`.
    Detectado por la revisión (los navegadores normalizan `\` a `/`); corregido con
    `RedirectGuard.IsSafeLocal` (decodifica hasta dos niveles, rechaza backslash, `//`, `%2f/%5c/%09`,
    `..`, `:` y esquemas) y 19 casos de regresión.
12. **SSRF seguía redirecciones automáticamente.** `HttpClient` por defecto sigue 302; una
    redirección desde el host permitido saltaba la allowlist, y además el error devolvía
    `ex.Message`. Detectado en la revisión; corregido con `DiagnosticsClient` +
    `AllowAutoRedirect = false` + validación por salto + errores genéricos (`502 fetch_failed`).
13. **Rate limiting solo por usuario y en memoria.** No frenaba credential stuffing por IP, permitía
    bloquear cuentas ajenas y no compartía estado entre réplicas. Detectado en la revisión;
    rediseñado con tres capas progresivas y temporales (`RateLimiter`), interfaz `IRateLimitStore`,
    memoria acotada y DynamoDB con TTL, sin enumeración de usuarios.
14. **Secure construía mensajes de log con PII.** `LogDriverAccess` armaba un payload JSON con
    nombre/documento/correo/teléfono y lo logueaba en los cinco niveles. Detectado en la revisión;
    corregido para registrar solo `driver_id`, con la redacción como respaldo (ampliada a scopes) y
    pruebas en niveles, excepciones y scopes.
15. **Commit con pruebas en rojo.** En esta ronda se creó el commit `5818e5b` con 5 pruebas de
    `DiagnosticsClientTests` fallando porque la salida pasaba por `| tail` y el código de salida del
    pipeline enmascaraba el fallo de `dotnet test`. Detectado al revisar el log de la prueba y
    corregido con `git commit --amend` tras arreglar el test; a partir de ahí la evidencia valida
    códigos de salida de forma explícita.
16. **Bug en el stub de la prueba de redirecciones.** `Query["to=".Length..]` se comía el `?` y
    generaba `Location: =http://evil...`; detectado porque la prueba falló y corregido con un
    `QueryValue` explícito.
17. **Bug en el arnés del rate limit en Python.** `self.json()` devuelve 3 valores y el bucle de
    health los desempaquetaba en 2 dentro de `try/except`, tragándose el `ValueError` durante 60 s.
    Detectado al ver el timeout del contenedor y corregido desempaquetando los 3 valores.
18. **Falso positivo del chequeo de hardening.** Marcaba `ex.Message` del mensaje de arranque por
    stderr (`FATAL:`) como fuga en respuesta HTTP; refinado para mirar solo líneas que no son
    `Console.Error`.
19. **Endpoint de DynamoDB ignorado por orden de configuración.** En la prueba de integración,
    `new AmazonDynamoDBConfig { ServiceURL = url, RegionEndpoint = ... }` reseteaba el `ServiceURL`
    al fijar la región y la petición se iba al endpoint público de AWS (error "The security token
    included in the request is invalid"). Detectado por la corrida de evidencia (`dotnet test` en
    rojo); corregido centralizando la construcción del cliente (`CreateClient`: región primero,
    `ServiceURL` después) y usado por la app y las pruebas.

**Ronda de revisión final (puntos 1-7):**

20. **Ambigüedad de `IPNetwork` en .NET 10.** Al referenciar `Microsoft.AspNetCore.App` en el
    proyecto de pruebas y agregar `ForwardedHeadersConfig` con `KnownIPNetworks`, el compilador
    reportó `CS0104` entre `System.Net.IPNetwork` y el obsoleto
    `Microsoft.AspNetCore.HttpOverrides.IPNetwork`. Detectado por la compilación del subagente;
    corregido calificando explícitamente `System.Net.IPNetwork`.
21. **Orden de argumentos de `ForwardedHeadersMiddleware`.** La prueba nueva construyó el middleware
    como `(next, Options.Create(options), NullLoggerFactory.Instance)`; `dotnet build` falló con
    `CS1503` porque en .NET 10 el orden es `(next, ILoggerFactory, IOptions)`. Corregido y verificado
    con la suite completa (`155/155`).
22. **Casos de SSRF no agregados por error de reemplazo.** El primer script de edición no insertó las
    variantes directas IPv6/metadatos/mapped/CGNAT en `DIRECT_REJECTED` (sí las de redirección); se
    detectó al ver `25/25` en lugar de `34/34` y la ausencia de esos casos en la salida. Corregido y
    re-ejecutado (`34/34`).

**Ronda de revisión de aislamiento de zonas y broker (puntos finales):**

23. **`X509Certificate2` obsoleto en .NET 10.** Con `TreatWarningsAsErrors`, la carga de PFX en memoria
    para el CA/servidor/cliente falló con `SYSLIB0057`; detectado al compilar y corregido con
    `X509CertificateLoader.LoadPkcs12(...)` en las tres rutas.
24. **Aislamiento insuficiente con bridges normales.** Con dos redes `bridge` no internas, una prueba
    real mostró que desde Vulnerable el SSRF alcanzaba `203.0.113.131:8080` (Secure) con HTTP 200.
    Detectado por la sonda de aislamiento; corregido marcando las redes de zona `internal: true` y
    añadiendo una red de borde separada por zona solo para publicación loopback. Verificado de nuevo:
    DNS/TCP/SSRF entre zonas fallan (timeouts/502) y el SSRF propio de Vulnerable sigue funcionando.
25. **`internal: true` bloqueó los puertos publicados.** Al marcar las zonas como internas, el host
    dejó de ver 18001/18002 (los puertos no se publicaban). Detectado al fallar el `wait_healthy`;
    corregido separando las redes de borde por zona (`vulnerable-edge` / `secure-edge`) sin compartir
    red entre zonas; los puertos siguen en `127.0.0.1`.
26. **Arnés Python de sondeo mTLS con CRLF en Windows.** `subprocess.run(..., text=True, input=...)`
    convirtió el script bash a CRLF y falló con `$'\r': command not found`; detectado al ver `rc=2`
    en el primer probe; corregido enviando bytes UTF-8 y parseando la salida como bytes/UTF-8.
    Además el parser de respuesta HTTP no toleraba el `\n` inicial de `openssl s_client`; corregido
    con `lstrip`/primera línea no vacía.
27. **Contenedores temporales del rate limit en red interna.** Al pasar la red de prueba a
    `fleetsec-secure-zone` (interna) los contenedores ad-hoc con puerto publicado no quedaban
    accesibles desde el host; detectado al ejecutar la regresión; corregido usando `fleetsec-secure-edge`
    para esos contenedores (siguen resolviendo `dynamodb-local` y publicando solo en 127.0.0.1).
28. **Allowlist de Gitleaks con semántica OR.** Añadir `paths` con `regexTarget = "secret"` no
    restringía el archivo: el probe del mismo valor en otra ruta seguía dando exit 0. Detectado con
    `evidence/gitleaks-same-value-other-path`; corregido agregando `condition = "AND"` en la única
    allowlist y verificado (src → 0; mismo valor en otra ruta → 1).
29. **Conteo de longitud del literal V-10.** El test de V-10 exigía 40 caracteres para
    `fpk_live_` + 32 hex (41); detectado al fallar la primera corrida y corregido a 41.
30. **Descripción de TEST-NET-3 y dirección de metadata.** Se corrigieron las descripciones que
    llamaban público/allowlisted a `203.0.113.0/24` (es TEST-NET-3 de documentación, red sintética
    del lab, no internet público) y el comentario de `metadata-sim`, que tenía un octeto incorrecto
    en la dirección de metadatos de AWS (la dirección correcta es `169.254.169.254`).
31. **Claves de DataProtection persistidas en el contenedor.** `lab_setup_check.py` falló al detectar
    archivos en `/home/app/.aspnet/DataProtection-Keys` (el framework inicializa el key manager al
    usar `AddAuthentication` aunque se registre `EphemeralDataProtectionProvider`). Detectado por
    `docker diff` en la corrida de evidencia; corregido con `InMemoryXmlRepository` como repositorio
    de claves en memoria (`KeyManagementOptions.XmlRepository`) y verificado sin archivos en la capa
    del contenedor.

**Cierre de revisión del PR #1 (anfitrión, cadena del broker y privilegios):**

32. **Salida al anfitrión desde la zona vulnerable.** En la revisión se detectó que `vulnerable` y
    `sims-vulnerable` estaban conectados a la red de borde no interna: desde dentro y con el SSRF se
    alcanzaba `host.docker.internal` en los puertos de fleetsec (DynamoDB Local respondía con
    `MissingAuthenticationToken`, Secure con `200` y `fleetpay-sim` con `401`). Corregido con
    ingreso interno y proxies de borde de mapa fijo; verificado en `evidence/host-isolation.txt`.
33. **El broker aceptaba cualquier certificado cliente.** La validación mTLS confiaba en la IP y el
    registro de huellas; un certificado autofirmado con `CN=secure` no se contrastaba con la CA. Se
    corrigió con CA efímera en memoria, enrolamiento por CSR y validación de cadena + EKU + sujeto
    emitido por el broker; se prueba con CSR y certificado autofirmado que se presentan como
    `secure` sin obtener secretos (`evidence/isolation-zones.txt`).
34. **Servicios internos publicados de más.** `sims-vulnerable` publicaba 18080/18081/18082 y cada
    servicio publicaba directo desde su red de borde. Se redujo a los cuatro puertos necesarios
    (18001/18081 y 18002/18000) publicados solo por los proxies fijos y en `127.0.0.1`; `exposure-check`
    y `host-isolation` verifican el mapa exacto.
35. **Error de compilación al firmar el CSR en .NET 10.** El primer intento usó
    `new CertificateRequest(string, PublicKey, ...)` (la sobrecarga con `PublicKey` exige
    `X500DistinguishedName`) y un `using` sobre `CertificateRequest` que no implementa `IDisposable`;
    detectado por `dotnet build` y corregido antes de la prueba de integración. Además el sujeto del
    certificado se comparaba como DN completo contra el nombre simple, corregido separando
    `ClientCommonName` del DN.
36. **Chequeos que listaban recursos Docker globales.** `lab_setup_check.py` usaba `docker ps -a`,
    `docker volume ls` y `docker network ls` sin acotar, lo que podía listar contenedores/volúmenes/
    redes de otros proyectos del mismo Docker. Se cambió a `docker compose ps -a -q`/`docker inspect`
    de los IDs del proyecto y `--filter name=fleetsec`/`name=lab-secrets` para respetar el límite de
    no inspeccionar nada fuera de fleetsec.

**Corrección V-07 (degradación controlada del rate limiter):**

37. **Timeout demasiado corto durante el primer uso de una tabla DynamoDB Local.** Con el presupuesto
    de 2 s por operación, la primera petición de una tabla nueva (Describe + Create + UpdateTTL +
    lectura/escritura) podía exceder el presupuesto en un arranque en frío; la réplica degradaba a
    memoria local aunque DynamoDB estuviera sano, y la prueba de dos réplicas compartidas falló
    (`replica2=401`, log `reason=timeout`). Detectado al ejecutar la regresión específica; se ajustó
    el valor por defecto a 3000 ms (rango 100–5000 ms, siempre corto) y se mantienen 500 ms en los
    escenarios de indisponibilidad de las pruebas. Verificado con la regresión completa.
38. **IP estática robada al detener DynamoDB Local antes de crear la réplica.** En la prueba de
    recuperación se detuvo `fleetsec-dynamodb-local` y luego se creó el contenedor de la réplica;
    Docker reasignó su IP estática `203.0.113.133` al contenedor nuevo y `docker start` falló con
    `Address already in use`, dejando el escenario sin recuperación. Detectado por el fallo
    `DynamoDB Local restarts for the recovery test`; se movió la creación de la réplica antes de la
    caída y se restaura el servicio en `finally`.
39. **Tabla in-memory perdida tras reiniciar el contenedor de DynamoDB Local.** Al corregir el orden,
    detener y arrancar el contenedor reiniciaba DynamoDB Local en memoria sin la tabla ya
    inicializada; la réplica conservaba `_tableInitialized=true` y el `ResourceNotFoundException`
    se clasificó (correctamente) como permanente, devolviendo `500` en el intento de recuperación en
    lugar de usar el contador local. Detectado por `degraded local counter survives recovery...
    HTTP 500`; el escenario de prueba pasó a `docker pause`/`unpause` (proceso congelado, misma IP y
    misma tabla en memoria) con calentamiento previo, y se verifica que sólo el escenario de prueba
    cambió. En AWS la tabla es persistente y un `ResourceNotFoundException` real sigue siendo
    permanente y visible.
40. **Permisos o configuración clasificados como transitorios por una causa envuelta.** En
    `RateLimitFailureClassifier`, la búsqueda de red/E-S/timeout en `InnerException` se hacía antes
    de revisar 401/403 y los códigos de acceso denegado; un error de permisos con una falla de red o
    timeout adentro abría la degradación. Detectado en revisión del PR #2; corregido dando prioridad
    a permisos/configuración (también dentro de `AggregateException`) y cubierto con pruebas de
    regresión de clasificador y de `DegradingRateLimitStore` fail-closed sin memoria local.
41. **Tabla y TTL creados en runtime dentro del presupuesto del primer login (causa del fallo del
    escenario F).** La primera corrida de evidencia falló el escenario F de forma intermitente:
    `replica1=401,401 replica2=401` porque la réplica 1 degradó durante la creación de la tabla y el
    TTL dentro de los 3 s del primer login (`auth.rate_limit.degraded reason=timeout`), y la réplica 2
    ya no vio el contador compartido. Reproducido en frío con los logs de la réplica; los logs de la
    corrida fallida original ya no existían (fueron sobrescritos por la corrida siguiente y los
    contenedores temporales se eliminan). Se movió la provisión a un inicializador one-shot
    idempotente (`FleetSec.DynamoInit`), Secure solo hace operaciones de datos (GetItem/PutItem/
    DeleteItem) y Compose ordena DynamoDB Local sano -> inicializador -> Secure; en el escenario F
    toda degradación se reporta como fallo explícito.
42. **Un único endpoint de salud sin distinguir vivo de listo.** `/api/v1/health` respondía 200
    siempre, incluso con tabla inexistente o permisos denegados, y no había reevaluación automática
    ni orden de arranque en compose. Se separaron `/api/v1/health/live` y `/api/v1/health/ready`
    (503 solo por error permanente), se agregó `RateLimitReadinessMonitor` con sonda de lectura en
    segundo plano y presupuesto acotado, y healthchecks oficiales de Compose (API real de DynamoDB
    Local y estado ready de Secure). Queda documentado en ADR-0008 y se anotó entonces como
    pendiente de los bloques 4b y 5 (DynamoDB/IAM de la aplicación y ALB), ya modelados en IaC y
    validados sin cuenta AWS.

43. **Ventana demasiado corta frente al costo real de PBKDF2 en la regresión V-07.** El escenario E
    de `regression_rate_limit.py` usaba ventana de 2 s con logins de ~1 s (600.000 iteraciones); en
    corridas frías el cuarto intento podía cruzar la ventana antes de contar y devolver `401` en vez
    del `429` progresivo (`next_block=0s`). Detectado en las corridas frías de evidencia; se amplió la
    ventana del escenario a 6 s y la espera de expiración a 6.3 s sin reintentos, sin ocultar
    eventos y sin tocar el presupuesto de timeout de producción; el detalle ahora reporta cada
    estado observado.

44. **Estado de listo único que oscilaba entre permanente y listo.** El primer modelo de readiness
    tenía un solo valor global: `MarkReady()`/`CompleteProbe()` lo limpiaban ante el éxito de
    cualquier operación y el monitor solo comprobaba lectura. Con `GetItem` permitido pero `PutItem`
    o `DeleteItem` denegados por IAM, cada login marcaba `not_ready` y la siguiente lectura exitosa
    volvía a `ready` aunque todos los logins fallaran con 500; `HitAsync` además mezclaba lectura y
    escritura sin saber cuál falló. Corregido en revisión del PR #2 con estado atómico independiente
    por `read`/`write`/`delete`, tickets contra resultados obsoletos, sondas directas a cada
    operación con clave reservada única/acotada y condiciones de propietario, recuperación selectiva
    con backoff/jitter y evento de transición por operación sin PII ni infraestructura.

**Rondas de bloques 3 a 5 (errores verificables en el historial del repositorio):**

45. **Prueba de watchdog atada al reloj real (PR #47).** `RealWatchdogRunFixtureTests` usaba la
    ventana de inventario de 53,5 h con un fixture de `created_at` `2026-12-27T18:21:37Z`; al pasar
    esa fecha (2026-12-29) 46 aserciones fallaron en CI y en local porque la prueba llamaba al reloj
    real. Detectado por el fallo de la prueba en el PR #47 (y en el PR #46) y corregido fijando
    todas las lecturas de reloj de esa clase a `fixed_now = 2026-12-27T19:00:00Z` con patchers
    restaurados, sin tocar producción, la ventana ni el fixture (`d03e68c`).
46. **Permiso de eventos sin condición sobre la CMK de logs (PR #48).** La primera versión de 4c
    añadió `AllowEventBridgeSnsPublish` para `events.amazonaws.com` (`kms:GenerateDataKey*` y
    `kms:Decrypt`, sin condición) a `aws_kms_key.logs`, la CMK que cifra CloudTrail, Flow Logs y WAF.
    Detectado en la revisión del PR #48 al revisar la matriz CMK/condiciones y el alcance de las
    declaraciones de servicio; corregido creando una CMK dedicada `alerts` con exactamente tres
    declaraciones (administración, CloudWatch alarms con condiciones y EventBridge sin condiciones
    de origen), cifrando el topic SNS con ella y actualizando excepción del gate y pruebas
    (`c5d4cf7`).
47. **Mensaje de log renderizado desde el estado original (PR #49).** `PiiRedactingLogger` construía
    `message = PiiRedactor.Redact(formatter(state, exception))`: el mensaje se formateaba con el
    estado original antes de sanear y un estado estructurado con campos sensibles podía filtrarse
    fuera de los patrones de texto. Detectado en la revisión del PR #49 al probar el logger con
    `ILoggerFactory` y formatter JSON real; corregido renderizando solo valores saneados con
    semántica posicional de plantilla, `IEnumerable` saneado, scopes externos sanitizados y
    excepción reenviada sin `InnerException` (`5e8a7e7`), con pruebas nuevas.
48. **T1041 asignado sin evidencia de C2 (PR #49).** El mapeo ATT&CK inicial asignaba
    `T1041 Exfiltration Over C2 Channel` al flujo `10.0.2.45 → 185.220.101.22:443` aunque la ficha
    no demuestra un canal C2. Detectado en la revisión del PR #49; corregido retirando T1041 del
    conteo (hipótesis de exfiltración con canal/protocolo no determinado), agregando `T1090.003` y
    manteniendo `T1048.003` atribuida al hallazgo GuardDuty sin afirmar tráfico DNS forense
    (`06046b2`), con verificación en STIX v14.1 y ATT&CK 20.2.
49. **Copia S3 de la versión actual en lugar de la versión registrada (PR #49).** El playbook
    inicial usaba `aws s3 cp --recursive` y hasheaba la versión actual del destino, sin garantizar
    qué versión se preservó. Detectado en la revisión del PR #49; corregido con inventario paginado
    de versiones, `get-object --version-id`, clave única por versión, SHA-256 origen/destino,
    verificación de retención `COMPLIANCE`, manifiesto append-only JSONL y rechazo de claves no
    soportadas por el transporte TSV (`846a1f0`, `bc49ddb`, `816b966`).
50. **Alta de usuario duplicado devolvía 500 (PR #50).** `POST /api/v1/users` con username duplicado
    dejaba escapar la violación `UNIQUE` de SQLite como 500. Detectado en la revisión del backlog
    B4-22 y corregido mapeando solo los códigos SQLite 19/2067 a `409 {"error":"username_taken"}` con
    log fijo, `409` en OpenAPI y pruebas de conflicto y creación concurrente (`0de746e`, `29892d2`,
    `c8d2bac`).
51. **Evidencia de log y aislamiento de pruebas (PR #51).** `count_log_events` contaba líneas
    físicas en vez de eventos JSON por línea y podía contar `State`/`OriginalFormat`; además Secure
    dejaba volúmenes anónimos por `VOLUME` y las pruebas de base temporal compartían estado.
    Detectado al ejecutar `scripts/run-evidence.sh` y la suite .NET del PR #51; corregido con
    conteo por `Message` de una línea JSON, `tmpfs` con uid/gid/mode sin volúmenes anónimos,
    colección xUnit no paralela con `ClearPool` y restauración de ruta, y SHA completo en la
    evidencia (`ae3defe`, `5f6d5ff`, `51fe21f`, `dae7eff`).

### 7.3 Tareas de ciberseguridad que no delegaría a IA sin supervisión

La respuesta a incidentes en producción (aislamiento, erradicación, comunicación a la SIC y a los
titulares), la aprobación de excepciones de seguridad, la rotación y manejo de secretos reales y la
aceptación de riesgo residual. Un modelo puede proponer comandos y análisis, pero la ejecución
destructiva o irreversible, el juicio sobre evidencia y la responsabilidad legal exigen un humano que
firme la decisión. Tampoco delegaría la validación de que una remediación realmente bloquea el ataque:
eso se prueba ejecutando, no leyendo la salida del modelo.

## 8. Arquitectura de seguridad y ADRs

### 8.1 Diagrama estado actual vs. objetivo de seguridad

Estado **actual**: escenario FleetSec de la ficha 04 y controles que fallaron según
`docs/incident-response/rca.md`. Estado **objetivo**: pipeline DevSecOps, módulo
`modules/security-baseline`, detección y respuesta a incidentes.

```mermaid
flowchart TB
  subgraph ACTUAL["Estado actual — escenario FleetSec de la ficha (breach T+00:00 a T+02:00)"]
    A0["Credenciales AWS comprometidas<br/>identidad inicial desconocida"]
    A1["T+00:00 GuardDuty<br/>ConsoleLoginSuccess.B<br/>185.220.101.22 (Tor)"]
    A2["T+00:15 y T+00:22 CloudTrail<br/>CreateLoginProfile + AttachUserPolicy<br/>AdministratorAccess sobre svc-monitoring"]
    A3["T+00:35 S3 GetObject x387 en 8 min<br/>fleetpay-prod-drivers · 45,7 GB"]
    A4["T+00:58 KMS Decrypt x12<br/>prod-data-key"]
    A5["T+01:10 VPC Flow Logs<br/>10.0.2.45:39201 a 185.220.101.22:443<br/>38 min · ~49 GB salientes"]
    A6["T+01:40 CloudTrail<br/>RegisterTaskDefinition<br/>docker.io/attacker/exfil:latest"]
    A7["T+01:45 CloudTrail<br/>DeleteTrail bloqueado por SCP<br/>intento anti-forense"]
    A8["T+01:50 GuardDuty<br/>Trojan:EC2/DNSDataExfiltration<br/>i-0abc1234def56789"]
    F1["Falló: política de contraseñas sin MFA obligatorio<br/>para usuarios IAM ni rotación preventiva"]
    F2["Falló: alerta GuardDuty atendida a T+02:00<br/>sin playbook ni contención automatizada"]
    F3["Falló: filtro IAM sin CreateLoginProfile<br/>sin SCP ni permissions boundary"]
    F4["Falló: S3 Protection y BPA no restringen<br/>GetObject; sin data events en CloudTrail"]
    F5["Falló: prod-data-key no modelada<br/>sin restricción de kms:Decrypt ni alarma"]
    F6["Falló: Flow Logs sin alarma de egreso<br/>instancia EC2 no modelada"]
    F7["Falló: registro ECS no impedido<br/>sin admisión de imágenes firmadas"]
    F8["Falló: SCP fuera del módulo<br/>sin filtro ni alarma DeleteTrail"]
    F9["Falló: DNS no filtrado por SG/NACL<br/>detección al final de la ventana"]
    A0 -- "inicio" --> A1
    A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7 --> A8
    A0 -.-> F1
    A1 -.-> F2
    A2 -.-> F3
    A3 -.-> F4
    A4 -.-> F5
    A5 -.-> F6
    A6 -.-> F7
    A7 -.-> F8
    A8 -.-> F9
  end

  subgraph OBJETIVO["Estado objetivo — pipeline, modules/security-baseline, detección y respuesta"]
    T1["Pipeline DevSecOps GitHub Actions<br/>SAST · SCA · SBOM · IaC y gate Terraform · secretos · imagen · DAST"]
    T2["modules/security-baseline + infra/staging<br/>VPC de 3 capas sin NAT · ALB/CloudFront/WAF · ECS/RDS/DynamoDB/S3/KMS/Secrets"]
    T3["Detección<br/>CloudTrail · Config · GuardDuty · Flow Logs · Security Hub · SNS/EventBridge"]
    T4["Respuesta<br/>Sigma · telemetría SQLi · playbook CLI · cadenas de roles · RCA/MITRE/CEO/P1-P3"]
    T5["Evidencia y cumplimiento<br/>Object Lock COMPLIANCE · tabla CIS v1.4 / ISO 27001:2022 / Ley 1581"]
    T6["Aplicación Secure V-01 a V-13<br/>payload malicioso rechazado · flujo legítimo OK"]
    T1 --> T2 --> T3 --> T4 --> T5
    T1 --> T6
  end
  ACTUAL -- "controles objetivo para cerrar la brecha" --> OBJETIVO
```

### 8.2 Diagrama arquitectura de seguridad

```mermaid
flowchart TB
  subgraph BORDE["Borde público"]
    USER["Usuario / cliente"] --> CF["CloudFront<br/>TLS 1.2+ · alias A"]
    CF --> WAFCF["WAF v2 CloudFront<br/>geo CO/PE/US · rate limit login<br/>SQLi · KnownBadInputs · Common<br/>data protection en logs y muestras"]
  end

  subgraph AWS["AWS objetivo — modules/security-baseline e infra/staging (us-east-1, sin NAT)"]
    WAFCF --> ALB["ALB interno HTTPS 443<br/>WAF regional · entrada solo de CloudFront"]
    ALB --> ECS["ECS Fargate — FleetSec.Api.Secure<br/>readonlyRootFilesystem · sin acceso público<br/>TRUSTED_PROXY_NETWORKS y ForwardedHeaders"]
    subgraph DATA["Subredes data en 2 AZ"]
      RDS["RDS PostgreSQL Multi-AZ<br/>CMK · backups 7 días · sin endpoint público"]
      DDB["DynamoDB rate limits<br/>CMK · PITR · TTL"]
    end
    subgraph PRIV["Endpoints privados sin NAT"]
      EP["ECR API/DKR · CloudWatch Logs · Secrets Manager<br/>gateway S3 · gateway DynamoDB"]
    end
    KMS["KMS CMKs por servicio<br/>rotación anual · key policies con condiciones"]
    SM["Secrets Manager<br/>JWT/HMAC/RDS · rotación administrada 30 días"]
    ECS --> EP
    ECS --> RDS
    ECS --> DDB
    ECS --> SM
    SM --> KMS
    RDS --> KMS
    DDB --> KMS
  end

  subgraph PIPE["Pipeline DevSecOps — GitHub Actions"]
    PR["Pull request / push a main"] --> SCAN["Security Scan<br/>build-and-test · Semgrep · Trivy FS/imagen · SBOM<br/>Checkov · Terraform gate · Gitleaks · ZAP · python-static"]
    SCAN --> POLICY["security-policy<br/>evaluador confiable y 2 checks obligatorios"]
    POLICY --> BG["Break-glass<br/>2 aprobaciones · Issue CRITICAL · watchdog 24 h"]
    POLICY -.-> OIDC["OIDC GitHub Actions a AWS<br/>N/A operativo sin cuenta AWS"]
  end

  subgraph OBS["Monitoreo, detección y respuesta"]
    CT["CloudTrail multi-región + validación de integridad"] --> S3LOG["S3 logs con Object Lock COMPLIANCE<br/>y CloudWatch Logs cifrado"]
    FL["VPC Flow Logs"] --> S3LOG
    CFG["AWS Config + 7 reglas administradas"]
    GD["GuardDuty 17 regiones<br/>S3 Protection y Malware Protection EC2"]
    SH["Security Hub<br/>FSBP v1.0.0 y CIS v1.4.0"]
    SNS["SNS alertas cifrado CMK alerts<br/>EventBridge HIGH+"]
    SIGMA["Reglas Sigma 1 a 3 + bonus 4<br/>y telemetría SQLi de la app"]
    IR["Playbook IR y evidencia forense<br/>RCA · MITRE ATT&CK · CEO · plan P1/P2/P3"]
    SIEM["SIEM / SOC<br/>mejora fuera de la ficha en §10"]
    CT --> SH
    CFG --> SH
    GD --> SNS
    FL --> SNS
    SH --> SIEM
    SIGMA --> SIEM
    SNS --> IR
  end
  AWS -- "telemetría y logs" --> OBS
```

### 8.3 ADRs de decisiones clave

| ADR | Decisión en una línea |
|---|---|
| [ADR-0001 — Stack .NET 10 LTS, dos proyectos y PoC Python](docs/adr/0001-dotnet-10-lts.md) | .NET 10 LTS con `FleetSec.Api.Vulnerable` y `FleetSec.Api.Secure` independientes, OpenAPI versionado, PoC Python, imágenes por digest y lockfiles. |
| [ADR-0002 — Acceso de GitHub Actions a AWS por OIDC](docs/adr/0002-github-oidc-aws.md) | OIDC con credenciales temporales y sin access keys de larga duración; N/A operativo y Próximos Pasos porque no se conecta cuenta AWS. |
| [ADR-0003 — Cuenta AWS única, sin Organizations](docs/adr/0003-single-account-no-organizations.md) | Una sola cuenta en `us-east-1` sin Organizations/SCP; decisión vigente: no se despliega porque la ficha no exige cuenta AWS. |
| [ADR-0004 — Endpoints privados sin NAT](docs/adr/0004-private-endpoints-no-nat.md) | VPC de 3 capas sin NAT con endpoints privados de ECR, S3, DynamoDB, Logs y Secrets Manager, y CloudFront VPC Origins hacia el ALB interno. |
| [ADR-0005 — Tres buckets separados](docs/adr/0005-separate-buckets.md) | Buckets separados para state de Terraform, evidencia WORM con Object Lock COMPLIANCE y artefactos del laboratorio, con CMK y policies propias. |
| [ADR-0006 — Break-glass por PR con 2 aprobaciones](docs/adr/0006-break-glass-approvals.md) | Break-glass con 2 aprobaciones CODEOWNERS, Issue CRITICAL y registro auditado; las dos cuentas son de la misma persona (se declara). |
| [ADR-0007 — Entrega de imagen Vulnerable por S3 y SHA-256](docs/adr/0007-lab-image-delivery.md) | Imagen empaquetada en S3 privado con versión fijada, SHA-256 verificado antes de `docker load` e IMDSv2 obligatorio. |
| [ADR-0008 — Rate limiting por capas e IP del cliente](docs/adr/0008-rate-limiting-and-client-ip.md) | Límites por IP, IP+cuenta y cuenta HMAC, global solo detección, `UseForwardedHeaders` con proxies explícitos, degradación controlada y WAF del borde. |
| [ADR-0009 — Aislamiento del lab y CA del broker en memoria](docs/adr/0009-lab-network-isolation-and-broker-ca.md) | Redes internas aisladas, proxies de borde de mapa fijo y broker mTLS con CA efímera en memoria y enrolamiento por CSR. |
| [ADR-0010 — Alcance del gate SAST/SCA y Vulnerable](docs/adr/0010-security-gate-scope-and-vulnerable.md) | Vulnerable se escanea con supresiones exactas en código y ruta; `expected-detection` exige las 4 detecciones en Vulnerable y 0 en Secure. |
| [ADR-0011 — Staging efímero del DAST y ZAP autenticado](docs/adr/0011-dast-ephemeral-staging-and-active-scan.md) | Staging efímero por corrida con credenciales en memoria, Bearer verificado, cobertura ≥ 80 %, escaneo activo y reportes saneados. |
| [ADR-0012 — Política, publicadores confiables y break-glass](docs/adr/0012-security-policy-publishers-and-break-glass.md) | `security-policy` y publicadores privilegiados separados; break-glass exacto de 24 h con 2 aprobaciones, Issue CRITICAL y watchdog/finalize/supervisor. |
| [ADR-0013 — Umbrales Trivy y selección de CVSS](docs/adr/0013-trivy-thresholds-and-cvss-selection.md) | Trivy filesystem bloquea directa ≥ 8.0 e indirecta ≥ 9.0 con relación NuGet real y mayor CVSS v3; Trivy image bloquea CRITICAL. |
| [ADR-0014 — Tiempo del pipeline, paralelismo y cachés](docs/adr/0014-pipeline-timing-and-caches.md) | Jobs paralelos, cachés por lockfile/versión y Semgrep diferencial con medición extremo a extremo ≤ 15 min. |
| [ADR-0015 — Forks, permisos mínimos y bootstrap](docs/adr/0015-forks-permissions-and-bootstrap.md) | Permisos mínimos por job, acciones fijadas por SHA con Node 24, imágenes por digest, forks sin escritura/secretos y bootstrap de workflows privilegiados. |
| [ADR-0016 — Base Terraform del módulo de seguridad](docs/adr/0016-terraform-security-baseline-4a.md) | Terraform 1.17.3 y provider AWS 6.75.0 fijados, plan sin cuenta ni red, región y AZ validadas, CMK con condiciones y N/A operativo sin AWS. |
| [ADR-0017 — Gate de Terraform en CI y zona de confianza](docs/adr/0017-terraform-plan-gate-and-trust-zone.md) | Gate propio sobre `plan.json` con fixtures y checkov bloqueante sobre Terraform real; autoridad en la rama base e invariante de SG inline siempre activa. |

## 9. Pipeline DevSecOps (bloque 3)

Implementado en `.github/workflows/` y documentado en `docs/security-pipeline.md` y ADR-0010 a
ADR-0015. En `main` ya están aplicados el ruleset `30632274` y los workflows privilegiados; el
detalle de verificaciones post-merge y evidencia real está en `docs/security-pipeline.md`.

### Triggers y estructura

- `security-scan.yml`: `pull_request` a `main`, `push` a `main` (escaneo completo) y `schedule`
  semanal (lunes 03:00 UTC). Conserva el trigger manual `workflow_dispatch` para diagnóstico, pero
  `workflow_dispatch` no está en `trusted_workflow.allowed_events` de `policy.json`: una corrida
  manual de Security Scan no es autoridad del gate ni publica estado; la reevaluación manual es
  `workflow_dispatch` de `security-policy.yml` con `pr_number` (B3-M09). Jobs visibles e
  independientes con `permissions: contents: read`: `build-and-test`, `python-static`, `semgrep`,
  `trivy-fs`, `sbom`, `image-pin-check`, `trivy-image`, `checkov`, `terraform`, `gitleaks`,
  `expected-detection`, `dast-zap` y el evaluador interno no requerido `policy-evaluator`.
  `python-static` corre Ruff 0.17.8 + PyYAML 6.0.3 sobre `.github/security`, `scripts/` y `poc/`
  (`F401,F821,F822,F823,F841`: imports, nombres no definidos, sintaxis, variables sin uso e
  importación real de los módulos de seguridad) y es bloqueante.
- `security-policy.yml`: `workflow_run` de Security Scan, `pull_request_review`
  (submitted/edited/dismissed), `schedule` cada 15 minutos como respaldo best-effort y
  `workflow_dispatch`. Corre en tres jobs con mínimos privilegios: `evaluate` (solo lectura) arma el
  plan por PR; `dispatch-watchdog` (`contents: read` + `actions: write`, sin `statuses`) despacha y
  **confirma** una corrida nueva del vigilante (ID ausente en la captura previa al POST) por
  `workflow_id`/`path`/evento/rama y `display_title` con correlación exacta PR/SHA/clave/chunk,
  nunca por `run["name"]`, y solo con estado activo o `completed`/`success` (no basta HTTP 204 ni
  una corrida previa fallida/cancelada); el `workflow_id` se resuelve por API desde el `path` y
  falla cerrado si no se puede resolver. `publish-status` (`statuses: write`, sin `actions: write`)
  publica solo después de esa confirmación y re-verifica la corrida activa por identidad antes del
  verde. Sin confirmación publica `failure` (`blocked: break-glass watchdog not confirmed`); un
  error en un PR no impide el vigilante de otro. La exclusión entre corridas de la misma clave y
  tramo depende exclusivamente de los grupos de concurrencia de GitHub: publicador global con
  `queue: max` y vigilante `break-glass-watchdog-<key>-<chunk>`, sin bloqueo propio. Respuesta de
  API dañada/incompleta falla cerrado (incluye `head_branch` ausente, `completed` con `conclusion`
  nula, no completada con `conclusion` no nula, o `status`/`conclusion` fuera de los valores reales de
  la API; `action_required` es solo conclusión con `status=completed`, nunca status); corrida
  completa ajena (otra rama/workflow/título) se ignora. El inventario usa dos consultas acotadas:
  ventana de 53.5 h (`max_lifetime_hours` 24 h + cadena máxima 27.5 h + `inventory_margin_hours` 2 h)
  filtrada por `created` y una consulta por cada status activo real; pagina contra `total_count` con
  tope realista de 200 resultados / 2 páginas y 2 intentos completos por consulta: cada intento exige
  el mismo `total_count`, IDs únicos iguales al total y cero respuestas parciales; ante
  inconsistencia real de paginación descarta lo leído, reinicia desde página 1 sin mezclar intentos y
  si persiste falla cerrado explícito (`list_watchdog_runs` siempre lanza error, nunca `[]`
  silencioso); errores de transporte/API/rate limit conservan su clasificación y no repiten el
  inventario. Dedupe por
  `id`; conserva corridas activas antiguas. El sondeo de confirmación post-POST usa solo la consulta
  `created` de la ventana. El tramo que cubre el vencimiento espera hasta `expires_at` + 30 s,
  verifica después del margen y publica `failure` en la misma corrida sin encadenar. El presupuesto
  HTTP real con los 13 jobs requeridos actuales (sondeo 12, despacho inicial 219, chain 222, tramo
  531, máximo individual 531, picos 60 min `peak_chain_tail=753` y `peak_initial=799` contra 800
  disponibles; cadena 4.350/27.5 h) y el manejo de 403/429 están en `docs/security-pipeline.md`;
  `peak_initial=799` deja un margen de **1** frente a 800, `test_watchdog` lo hace cumplir y ningún
  job requerido nuevo puede agregarse sin revisar ese presupuesto y sus tests. Ante rate limit se
  hace como máximo un reintento si la espera cabe en 60 s, y si no falla cerrado.
- `break-glass-watchdog.yml`: `workflow_dispatch` disparado por el publicador `security-policy` y
  encadenado por el propio watchdog; espera el vencimiento en chunks de hasta 330 min (máximo 5),
  revalida PR, HEAD, excepción, Issue, hallazgos y reviews en cada chunk con reintentos acotados,
  publica `failure` al vencer, invalidarse o llegar a `chain_limit`, encadena el siguiente chunk
  verificando la identidad del tramo actual y creando una sola corrida del siguiente con despacho
  confirmado (`contents: read` + `actions: write`) y cierra con `finalize` (`if: always()`,
  `statuses: write`) cualquier error, timeout o fallo de cadena; nunca escribe sobre el SHA viejo.
- `break-glass-watchdog-supervisor.yml`: `workflow_run` `completed` sobre `Break-glass Watchdog`,
  código y política solo de `main`, permisos de lectura + `statuses: write` (sin `actions: write`);
  verifica la identidad de la corrida (`workflow_id`/`path`/evento/rama/`display_title`), que esté
  completada y su correlación exacta con el evento `workflow_run` y con PR/SHA/clave/chunk vía API,
  y publica `failure` ante `failure`, `cancelled`, `timed_out` o `startup_failure` si el PR sigue
  abierto en el mismo HEAD,
  sin duplicar ni contradecir ante eventos repetidos. Prueba real BG-5 (PR #37): el supervisor solo
  se disparó con corridas manuales (`52182910911`, `52222372225`), no con los tramos del pipeline
  creados por `GITHUB_TOKEN` (`52182654258`, `52222282343`), porque los eventos generados por
  `GITHUB_TOKEN` no disparan `workflow_run`; la segunda capa real es `finalize` más la reevaluación
  del publicador. Queda como R-06/B3-M08 (ver `docs/security-pipeline.md`).
- `security-medium-issues.yml` y `security-critical-issues.yml`: `workflow_run` de Security Scan y
  reconciliación programada cada 15 min, código solo de `main`, `issues: write` acotado,
  concurrencia serializada; publican/reabren los Issues `security/medium` (id estable) y el Issue
  CRITICAL automático recuperando corridas completadas del HEAD vigente.
- Concurrencia: por PR cancelando corridas viejas del mismo PR; push/esquema con grupos únicos que
  nunca se cancelan; publicadores con grupo global por publicador, `queue: max` y
  `cancel-in-progress: false`; se mantienen chequeos de SHA vigente/obsoleto y reconciliación
  periódica porque la cola tiene límite de 100 pendientes y el orden FIFO por espera no garantiza
  orden de inicio.
- Runtime de Actions: todas las `uses:` se fijan por SHA completo con tag en comentario a releases
  oficiales `runs.using: node24`: `actions/checkout` v5.1.0, `actions/setup-python` v6.3.0,
  `actions/setup-dotnet` v5.4.0, `actions/cache/restore`/`save` v5.1.0, `actions/upload-artifact`
  v6.0.0 y `actions/download-artifact` v7.0.0. No cambian las versiones de Node, .NET, Python ni las
  imágenes de la aplicación; un test de workflows falla ante un pin node20 o un SHA incompleto.

### Controles

- **SAST:** Semgrep 1.190.0 con 4 reglas C# propias ligadas a fallas reales (V-10 credencial, V-02
  `alg:none`, V-01 SQL concatenado, V-04 XML con entidades externas), gate 0 HIGH/CRITICAL y
  supresiones exactas por regla+ruta en `.github/security/suppressions.json` (razón, fecha,
  responsable, referencia). Vulnerable permanece escaneado; el job `expected-detection` exige las 4
  detecciones en Vulnerable y 0 en Secure. Semgrep diferencial en PR con `--baseline-commit` salvo
  cambios de reglas/supresiones/configuración.
- **SCA:** Trivy 0.77.0 filesystem con umbrales directa >= 8.0 / indirecta >= 9.0, mayor CVSS v3
  entre fuentes con Roundup exacto de CVSS 3.1 sin flotantes, vectores malformados/métricas ausentes
  o versión no soportada fallan cerrado, relación desconocida o sin CVSS v3 bloquea; la salida real
  de NuGet confirma `Relationship: direct`/`indirect`. Se registra el código de salida original de
  Trivy filesystem, Trivy image y la generación del SBOM: un fallo de herramienta bloquea siempre y
  un archivo parcial o viejo no se acepta. SBOM CycloneDX JSON en el artefacto `sbom` solo si la
  generación salió 0 y su inventario corresponde a los `packages.lock.json` con grafo de
  dependencias íntegro. La única excepción de Gitleaks sigue siendo V-10 exacta.
- **Contenedores/IaC/secretos:** Trivy image bloquea CRITICAL (un fallo de la herramienta bloquea
  siempre); `image-pin-check` recorre el inventario versionado de Git (Dockerfiles, Containerfiles,
  variantes compose y YAML con parser estructurado), resuelve FROM multilínea, `--platform`, etapas
  internas y `ARG`, y rechaza `:latest`, imágenes externas sin digest o sin resolver y acciones sin
  SHA de 40 hex; Checkov 3.4.17 sobre fixtures Terraform
  bloquea SG 0.0.0.0/0 o ::/0 en 22/3389 (IPv4 e IPv6) y deja pasar el SG restringido, y sobre el
  Terraform real (`modules/security-baseline` e `infra/staging`) corre con todos los checks de AWS,
  clasifica cada ejecución (hallazgos / sin hallazgos / error, un error nunca da verde) y ya no
  admite `DEFERRED`; el job requerido `terraform` agrega `fmt -check`, `init` con lock readonly,
  `validate`, `terraform test` con `mock_provider`, plan offline sin red (namespace sin interfaces) y
  el gate propio sobre `plan.json` con resolución de direcciones count/for_each, guardia de acciones
  create, asociaciones de capa, rutas privadas, NACL de data, SG por defecto, controles base por
  instancia y excepciones exactas contra los valores del plan (en key policies el `Resource: "*"`
  exacto es semántica de KMS y no wildcard; en IAM/S3/trust sigue requiriendo excepción; `Principal:
  "*"` bloqueado en todas), con al menos un fixture negativo por cada regla definida y test de
  cobertura; contexto exacto de los dos patrones de ARN, elementos `Not*` en todas las políticas y
  validación de `Statement`; fixtures positivos y negativos (104 variantes, incluidas las invariantes
  `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED` en las cuatro formas de regla y
  `SG_INLINE_WITH_SEPARATE_RULES` para reglas inline junto a reglas separadas, más la raíz HCL
  `port-variable`, incluido el puerto por variable que Checkov no detecta) y validación del resultado de Checkov sobre `port-variable` con código de salida real,
  JSON completo y `resource_count > 0` (`docs/terraform-baseline.md`, ADR-0016 y ADR-0017); Checkov
  bloqueante sobre el Terraform real; Gitleaks 8.30.1
  en pre-commit local (`.pre-commit-config.yaml`, configuración solo del repo) y como gate del
  pipeline con `.gitleaks.toml`.
- **DAST:** ZAP 2.17.1 (imagen fijada por digest) contra staging efímero en el runner con Secure del
  mismo commit, DynamoDB Local, inicializador, simulador FleetPay (`fleetpay-sim`, clave generada por
  corrida, sin puertos publicados) y JWT generado por corrida verificado contra `/api/v1/auth/me`;
  `/api/v1/fleet/payments` debe responder 2xx válido antes de ZAP; Bearer en el entorno del proceso
  ZAP como `ZAP_AUTH_HEADER_VALUE` (nunca en `env` del plan); OpenAPI import, spider, requestor
  autenticado y activeScan; cobertura >= 80% (esperada 9/9) contando solo mensajes con Bearer válido
  y respuesta 2xx o 4xx esperada autorizada/justificada por operación en la política (nunca
  401/404/5xx), con reporte aparte de solicitudes autenticadas no contadas y códigos por operación;
  exclusiones explícitas para login/health/docs/redirect; operación nueva sin clasificar falla;
  reportes saneados sin usuarios, JWT ni cabeceras. Mapeo ZAP: riskcode 3 High -> HIGH bloquea; 2
  Medium -> MEDIUM crea/actualiza/reabre Issue `security/medium`; 1 -> LOW; 0 -> INFORMATIONAL. El
  staging no prueba ALB, WAF, TLS público ni perímetro AWS (N/A operativo sin cuenta AWS; ver §10).
- **Política y break-glass:** el ruleset vigente de `main` (id `30632274`) exige **dos checks
  obligatorios**: `security-policy`, publicado solo desde `main`, y `build-and-test`; el publicador
  consulta jobs y reportes reales, recalcula blocking con la política de `main` y bloquea ante
  failure/cancelled/timed_out/skipped/informe ausente; `build-and-test` en rojo nunca se salta. Los
  5 jobs no exceptuables de `policy.json` son `build-and-test`, `python-static`, `sbom`,
  `expected-detection` y `policy-evaluator` (evaluador interno no requerido por el ruleset pero no
  exceptuable); exceptuable no perdona un job fallido ni un reporte ausente. Excepción
  `.security/break-glass.json` (esquema `fleetsec.break-glass.v1`, ejemplo en
  ADR-0012), vida máxima 24 h, hallazgos exactos, Issue CRITICAL abierto que los referencia, dos
  aprobaciones vigentes sobre el `pull_request.head.sha` de `jeralingfree-alt` (id 373279215) y
  `jeralingpro-alt` (id 373278785), cuentas distintas con escritura, no autoras, dueñas CODEOWNERS;
  una review `COMMENTED` no cambia el estado de la última revisión; forks sin break-glass; un PR de
  fork se identifica por repositorio/rama de origen, SHA, repositorio destino y base `main` con un
  único PR abierto (cero o varias coincidencias fallan cerrado) y un run viejo no publica sobre un
  HEAD nuevo. Los publicadores MEDIUM/CRITICAL reabren y comentan Issues cerrados con hallazgo
  recurrente activo, actualizan evidencia y serializan búsqueda/creación/actualización/reapertura.
  Vencimiento vigilado por `break-glass-watchdog.yml`: el publicador en etapas confirma la corrida
  visible del vigilante por identidad de workflow y `display_title` (nunca `run["name"]`) antes de
  publicar el verde; el watchdog espera en chunks de hasta 330 min (máximo 5),
  revalida con reintentos acotados, publica `failure` al vencer/invalidarse o en `chain_limit` y
  cierra con `finalize`; el supervisor `break-glass-watchdog-supervisor.yml` cubre `failure`,
  `cancelled` y `timed_out` verificando la correlación contra la API e idempotencia. El `schedule`
  cada 15 minutos es solo respaldo best-effort. BG-5 repetido (PR #37) aprobó el vencimiento, la
  cadena y la concurrencia (chunk1 `52182654258`, duplicado `52182964610` sin encadenar ni publicar
  éxito, chunk2 `52222282343`, failure post-vencimiento 08:34:11Z status `62686414869`, sin tercera
  corrida); PR #34 quedó como evidencia inválida por el defecto de identificación. Limitación real:
  el supervisor `workflow_run` no se dispara con vigilantes lanzados por el pipeline vía
  `GITHUB_TOKEN` (solo con corridas manuales); la segunda capa real es `finalize` más la
  reevaluación del publicador (R-06/B3-M08). Riesgos residuales de plataforma: latencia de la cola
  entre tramos encadenados (R-01), transición de estado de una corrida activa antigua entre consultas
  por status (R-02; nunca `success` sin vigilante confirmado ni escritura sobre SHA viejo) y
  disponibilidad de GitHub (R-03).
- **Cuentas:** `jeralingfree-alt` y `jeralingpro-alt` son dos identidades de una misma persona;
  demuestran el mecanismo técnico, no una separación real de funciones. Las aprobaciones las hace
  Kevin con esas cuentas; no se usan sus credenciales.
- **Procedencia del código y de los reportes:** los scanners ejecutan código del PR con la política
  de la rama base; el publicador re-evalúa los reportes con código y política de `main`. El reporte
  de un scanner no demuestra por sí mismo la procedencia del código que lo ejecutó (riesgo residual
  R-07 para todo el pipeline): las mitigaciones actuales son CODEOWNERS sobre `.github/` y la
  aprobación posterior al último push, que no son una garantía técnica; queda en backlog con alcance
  de todo el pipeline.
- **Ruleset aplicado y sincronizado (R-05 cerrado):** id `30632274` (`main-security`), exportado por
  API con fecha de consulta `2026-12-28T15:58:02Z` en `evidence/ruleset-30632274.json` y sincronizado
  en `.github/security/ruleset-main.json`: PR obligatorio, **1 aprobación de CODEOWNERS** para un PR
  normal, descarte de aprobaciones viejas, aprobación posterior al último push, resolución de
  threads, dos checks obligatorios `security-policy` y `build-and-test` desde GitHub Actions
  (`integration_id: 15368`), `allowed_merge_methods: ["merge"]`,
  `require_extra_approval_for_unattributed_changes: true` (aprobación adicional solo para PRs de
  Copilot no atribuidos a una persona según la documentación oficial de rulesets), sin force push,
  sin borrado y sin bypass administrativo. Las 2 aprobaciones del break-glass se validan solo a
  través de `security-policy`.
- **Fase B y post-merge:** reglas de PR/CODEOWNERS, estado `security-policy`, Issues MEDIUM/CRITICAL,
  concurrencia, fork y BG-1..BG-6 verificados en PR temporales y en `main`; Node 24 completado en
  PR #39 (merge `54ffcfb`) con Security Scan y publicadores post-merge sin advertencias Node 20. La
  evidencia y las limitaciones/deuda restantes están en `docs/security-pipeline.md`.

### Tiempos y cachés

Cachés fijadas por SHA con claves por lockfile, versión de herramienta y plataforma; la base de
vulnerabilidades de Trivy no se cachea. `measure_duration.py` exige correlación estricta entre
Security Scan, corrida del publicador y estado `security-policy` del mismo SHA (run IDs explícitos) y
falla si no puede correlacionarlos. Medición real con publicación incluida (inicio del scan →
`security-policy`) en el commit de implementación `7a5648eb2cccdd7c409f1c596a2bf276e863cd0d` de este
PR #53: Security Scan `52990404763` (inicio `2026-12-31T15:26:18Z`) → Publisher `52991302405`
(`publish-status` `164074484062`) → estado `security-policy` `62952711162` publicado
`2026-12-31T15:32:50Z`: **392 s (6,53 min)**, dentro del objetivo de 15 minutos. El run del head final
y su estado se registran en la descripción del PR y en `evidence/final-review/run-metadata.txt`;
detalle de caché, paralelización y Semgrep diferencial en `docs/security-pipeline.md`.

### Limitaciones conocidas, riesgos aceptados y deuda técnica

El listado consolidado de mejoras no exigidas por la ficha, con su razón, está en la sección
[Desafíos y Próximos Pasos](#10-desafíos-y-próximos-pasos); el detalle con evidencia, impacto,
prioridad y condición de cierre está en
`docs/security-pipeline.md#limitaciones-conocidas-riesgos-aceptados-y-deuda-técnica`.
Riesgos abiertos: R-01 latencia de cola, R-02 transición de estado entre consultas, R-03
disponibilidad de GitHub, R-04 cuentas de una misma persona, R-06 doble falla vigilante+finalize
sin supervisor para corridas del pipeline y R-07 procedencia del código de los scanners en todo el
pipeline (R-05 cerrado por exportación/sincronización). Deuda abierta: B3-M08 supervisor para
corridas del pipeline, B4-04 contratos recurso a recurso en el gate, B4-05 procedencia técnica del
código, B4-09 pgAudit, B4-10 rotación automática de secretos y PostgreSQL, B4-13 access logs
ALB/CloudFront, B4-14 prueba de dos usuarios en CloudFront, B4-18 matriz OpenAPI vs CloudFront y
B4-21 próximos pasos fuera de la ficha. Los cerrados (B3-M01, B3-M02, B3-M04, B3-M05, B3-M06,
B3-M09, B4-01, B4-02, B4-03, B4-08, B4-11, B4-12, B4-15, B4-16, B4-17, B4-19, B4-20 y B4-22) y el
timeout por patrón de `PiiRedactor` no están pendientes.


## 10. Desafíos y Próximos Pasos

Desafíos encontrados en la revisión: las capas de rate limit necesitan estado compartido y expirar
siempre (se resolvió con expiración lógica por marcas de tiempo, TTL solo como limpieza asíncrona y
escrituras condicionales, con fallback conservador ante contención); una caída de DynamoDB no puede tumbar el login ni quedar abierta (se resolvió con
circuito por réplica, clasificación transitoria/permanente, memoria local acotada que no expulsa
bloqueos activos y conserva contadores degradados, ADR-0008); el límite global debía ser solo
detección/métrica/alerta y no un punto caliente (se resolvió con un contador local por réplica y log
estructurado sin rechazo); el ataque distribuido a
una cuenta exigió una capa por cuenta con HMAC-SHA256 y clave separada; la IP del cliente requiere
`UseForwardedHeaders` con proxies explícitos y `ForwardLimit` acotado (ADR-0008); el SSRF exige fijar
la IP validada para cerrar DNS rebinding y bloquear todos los A/AAAA no públicos; los secretos del lab
pasaron a un broker en memoria sin volumen; la redirección de la V-13 exige decodificar antes de
validar para no dejar pasar `%5c`; el aislamiento entre zonas exigió redes `internal` separadas más
redes de borde por zona; el cierre del PR #1 las reemplazó por ingreso interno más dos proxies de
borde de mapa fijo (las cargas no tienen ruta al anfitrión y solo 18001/18081/18002/18000 quedan
publicados en `127.0.0.1`), y el broker pasó a mTLS con CA en memoria, enrolamiento por CSR y
validación de cadena del certificado cliente más credencial FleetPay segura independiente. El
laboratorio local no puede usar `169.254.169.254`, por lo que el recurso interno se representa con
`metadata-sim`, y la red del lab usa `203.0.113.0/24` (TEST-NET-3 de documentación, red sintética, no
internet público).

### Mejoras no exigidas por la ficha

Esta es la lista consolidada de mejoras que la ficha no pide, con su razón; el detalle técnico,
la evidencia y la condición de cierre están en `docs/terraform-baseline.md`,
`docs/security-pipeline.md` (backlog B3/B4) y `docs/incident-response/`.

| Mejora | Razón / estado |
|---|---|
| **Despliegue real en AWS** (cuenta, preflight, `apply`, emisión ACM/CNAME, creación real de ALB/CloudFront/WAF/ECS/RDS/DynamoDB/S3/KMS/Secrets/Config/GuardDuty/Security Hub/SNS, digest definitivo de la imagen, confirmación de suscripción SNS y entrega real de logs/eventos) | La ficha no exige cuenta AWS ni despliegue real; ADR-0003 fija la decisión vigente de no desplegar y validar todo en local con `terraform validate`, `terraform test`, plan offline y Checkov. Es **N/A operativo**. |
| **Access logs de ALB y CloudFront** (`B4-13`, `B4-21`) | La ficha no los exige; los URI pueden contener datos personales (Ley 1581) y los skips `CKV_AWS_91`/`CKV_AWS_86` se aceptaron como riesgo residual. El logging de WAF es telemetría de seguridad y no reemplaza los access logs; pendiente resolverlos con filtrado/redacción de datos personales y prueba. |
| **Matriz OpenAPI contra CloudFront, paridad OpenAPI-código, prueba con dos usuarios/tokens en CloudFront real y subredes dedicadas para el ALB** (`B4-14`, `B4-18`, `B4-21`) | Controles extra no pedidos por la ficha para detectar desalineación de rutas/métodos/autenticación/query strings y reutilización de respuestas autenticadas; pendientes fuera del alcance de la entrega. |
| **Filtro y alarma CIS 4.7** (`DisableKey`/`ScheduleKeyDeletion`) | La ficha solo pide `DisableKeyRotation`; el patrón completo del control CloudWatch.7 de Security Hub incluye `ScheduleKeyDeletion` y términos adicionales fuera de la ficha. |
| **Notificación SNS de entrega de CloudTrail** (`CKV_AWS_252`) | La ficha no pide notificaciones SNS de entrega de CloudTrail; las alarmas de CloudWatch dan la señal de seguridad. Skip aceptado y notificación por archivo pendiente. |
| **AWS Config multirregión** | La ficha no exige AWS Config en todas las regiones; el módulo lo habilita solo en `us-east-1` por decisión de alcance y costo. Por eso CIS 3.5 queda **FAIL** en la tabla §11; Config multirregión agrega configuration items y costo. |
| **Malware Protection for S3** | La ficha pide S3 Protection y Malware Protection for EC2 (`EBS_MALWARE_PROTECTION`); Malware Protection for S3 es una feature distinta con costo y activación propios. |
| **Route 53 Resolver DNS Firewall** | La ficha no lo exige; la exfiltración por DNS del escenario 04 se detecta con GuardDuty `Trojan:EC2/DNSDataExfiltration`. Mejora registrada en ADR-0004 y en el playbook; no desplegada. |
| **Regiones opt-in de GuardDuty en la cuenta real** | La ficha no exige regiones opt-in; el módulo mantiene las 17 regiones por defecto y acepta una lista explícita `guardduty_opt_in_regions` validada contra la lista oficial de regiones opt-in comerciales. El estado real de regiones habilitadas en la cuenta no se consulta ni se despliega; la lista debe reflejar esas regiones antes del `apply`. |
| **Medición del puntaje de Security Hub ≥ 80 %** | Los estándares FSBP v1.0.0 y CIS v1.4.0 están suscritos en IaC, pero el puntaje real y su medición requieren cuenta AWS y `apply`. Es **N/A operativo** sin cuenta AWS; el método de medición está documentado en `docs/terraform-baseline.md`. |
| **sigma-cli en CI** | La validación local ejecutó `sigma-cli 4.2.0` con 0 errores/0 issues y CI valida las reglas con la prueba Python `test_sigma_rules.py` sin dependencias nuevas; la ficha pide reglas Sigma, no instalar `sigma-cli` en el pipeline. Pendiente fijarlo en CI si se autoriza una dependencia nueva. |
| **Procedencia técnica del código del pipeline** (`R-07`, `B4-05`) | El publicador re-evalúa los reportes con código y política de `main`, pero los scanners, el workflow, la selección de configuración y el gate se ejecutan desde el PR; CODEOWNERS y la aprobación posterior al último push son mitigación humana, no garantía técnica. Abierto con alcance de todo el pipeline. |
| **Ventana de vencimiento del break-glass** (watchdog/finalize/supervisor, vida máxima 24 h) | La ficha pide 2 aprobaciones, Issue CRITICAL y registro auditado, no vencimiento automático. Se añadió vida máxima de 24 h, vigilante encadenado y supervisor; queda pendiente el supervisor para corridas lanzadas por `GITHUB_TOKEN` (`B3-M08`/`R-06`) y los riesgos de plataforma `R-01`/`R-02`/`R-03` de la ventana. |
| **Auditoría PostgreSQL con pgAudit** (`B4-09`) | La ficha no la pide; RDS usa `log_statement=ddl` como registro mínimo y las sentencias DDL pueden contener datos sensibles. Pendiente habilitar `pgAudit` y evaluar la redacción y retención de logs. |
| **Rotación automática de secretos de la app y migración de la app a PostgreSQL** (`B4-10`) | La ficha pide credencial RDS con rotación 30 días (implementada con `manage_master_user_password`), no la rotación automática de `JWT_SIGNING_KEY`/`AUTH_ACCOUNT_HMAC_KEY` ni migrar la app de SQLite a RDS. Los secretos de la app no tienen versión y su rotación es manual; la app sigue en SQLite efímero en una tarea. Pendiente soporte de versiones de clave y migración; retirar `CKV2_AWS_57`. |
| **Contratos recurso a recurso en el gate de Terraform** (`B4-04`) | La ficha no exige el gate propio del plan; hoy cubre invariantes genéricas y `terraform test` cubre los contratos de recursos. Pendiente llevar contratos recurso a recurso (bucket→CMK, Flow Logs→destino/rol, CloudTrail→bucket, lifecycle/deny TLS y matriz CMK→consumidor) al gate con fixtures negativos. |
| **Filtros y alarmas adicionales y alarma de egreso** (`P2-03`, `P2-05`) | La ficha pide filtros/alarmas de login root, cambios IAM, cambios SG y `DisableKeyRotation`; no exige `CreateLoginProfile`, `AttachUserPolicy` con `AdministratorAccess`, `DeleteTrail`, `kms:Decrypt` anómalo, volumen de egreso en Flow Logs ni restricción de egress de cargas EC2/ECS. |
| **Revisión de `prod-data-key` y clasificación de datos de `fleetpay-prod-drivers`** (`P2-07`, `P1-07`) | La ficha no exige clasificar el contenido descargado ni modelar `prod-data-key`; el bucket forense dedicado ya está modelado en Terraform y el playbook obtiene nombre y retención de sus outputs. El contenido de los objetos y `prod-data-key` siguen fuera del alcance del repo; GAP documentado en `remediation-plan.md`. |
| **MFA obligatorio para usuarios IAM, permissions boundaries, credenciales temporales sin access keys y Organizaciones/SCP** (`P2-01`, `P2-02`, `P3-01`) | La ficha pide política de contraseñas y reglas Config de root; no exige MFA para usuarios IAM, boundaries, eliminar access keys de servicio ni Organizations/SCP. ADR-0003 mantiene cuenta única sin Organizations; bloqueo de `DeleteTrail`/`AttachUserPolicy`/`CreateLoginProfile` por SCP queda como GAP estructural. |
| **Mínimo privilegio de buckets sensibles y Access Analyzer** (`P3-03`) | La ficha pide Block Public Access, cifrado y lifecycle; no exige políticas de mínimo privilegio por bucket de negocio ni Access Analyzer. `fleetpay-prod-drivers` y otros buckets de negocio no están modelados. |
| **Integración SIEM, tabletop de IR, MTTD/MTTR y ejercicios periódicos** (`P2-04`, `P2-08`, `P3-04`, `P3-05`) | La ficha pide reglas Sigma y playbook documentado, no un SIEM desplegado ni un programa de ejercicios; las reglas y la telemetría SQLi existen sin backend SIEM. |
| **Automatizar la carga y actualización del Threat Intel Set por región desde IaC** (`P1-05`, `P3-06`) | La ficha pide crear el Threat Intel Set y documentar el proceso CLI/Terraform; el proceso CLI está documentado y validado estáticamente, pero la carga real y su automatización en Terraform quedan pendientes. |

## 11. Cumplimiento técnico — bloque 4c

Esta tabla es una **relación de cobertura técnica**, no una equivalencia, certificación ni dictamen
legal. Los controles son reales del módulo `modules/security-baseline`; cada fila relaciona un
control de seguridad implementado con su control CIS AWS Foundations Benchmark v1.4, su control
ISO/IEC 27001:2022 (Anexo A) y su relación técnica con la Ley 1581 de 2012 (artículo 4 literales g
y h, y deberes de los artículos 17 y 18).

Criterios de estado:

- **PASS:** configuración IaC implementada y verificada por `terraform test`, gate o Checkov,
  revisando su política, condiciones, asociación y configuración, no solo que el recurso exista
  (no significa que la cuenta desplegada sea compliant).
- **N/A operativo:** requiere cuenta real, con la razón indicada.
- **FAIL:** se incumple.

La tabla tiene **18 filas** y **20 identificadores de control** de Security Hub/CIS AWS Foundations
Benchmark v1.4, contados por separado: una fila puede agrupar más de un identificador (`IAM.15` e
`IAM.16`; `S3.1` y `S3.8`). Las filas no equivalen a la cantidad de controles cubiertos.

| Control del módulo | Implementación (archivo) | CIS AWS Foundations Benchmark v1.4 | ISO/IEC 27001:2022 Anexo A | Relación técnica con Ley 1581 de 2012 | Estado |
|---|---|---|---|---|---|
| CloudTrail multi-región con eventos de administración de lectura y escritura (selector `Management` sin `readOnly`), datos S3 `GetObject` excluyendo el bucket del trail (`NotStartsWith`) e incluidos servicios globales | `modules/security-baseline/cloudtrail.tf` | CloudTrail.1 — CIS 3.1 | A.8.15 Logging | Art. 4 lit. g) y h): medidas técnicas de seguridad y confidencialidad; art. 17 lit. d) y art. 18 lit. b): conservar la información bajo condiciones de seguridad para impedir adulteración, pérdida, consulta, uso o acceso no autorizado o fraudulento | PASS |
| Validación de integridad de archivos de CloudTrail (`enable_log_file_validation`) | `modules/security-baseline/cloudtrail.tf` | CloudTrail.4 — CIS 3.2 | A.8.15 Logging; A.5.33 Protection of records | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) (protección de registros contra adulteración o pérdida) | PASS |
| CloudTrail cifrado en reposo con CMK | `modules/security-baseline/cloudtrail.tf`, `kms.tf` | CloudTrail.2 — CIS 3.7 | A.8.24 Use of cryptography | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| CloudTrail integrado a CloudWatch Logs con log group cifrado, retención 365 días y rol acotado | `modules/security-baseline/cloudtrail.tf`, `kms.tf` | CloudTrail.5 — CIS 3.4 | A.8.15 Logging; A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Metric filter y alarma de login root | `modules/security-baseline/monitoring.tf` | CloudWatch.1 — CIS 4.3 | A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) (detección de acceso no autorizado como medida de seguridad) | PASS |
| Metric filter y alarma de cambios IAM (patrón AWS, documentado como distinto de la guía CIS) | `modules/security-baseline/monitoring.tf` | CloudWatch.4 — CIS 4.4 | A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Metric filter y alarma de cambios de security groups | `modules/security-baseline/monitoring.tf` | CloudWatch.10 — CIS 4.10 | A.8.16 Monitoring activities; A.8.22 Segregation of networks | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| AWS Config habilitado con service-linked role, todos los tipos soportados incluidos globales y delivery channel cifrado (solo us-east-1) | `modules/security-baseline/config.tf` | Config.1 — CIS 3.5 | A.8.9 Configuration management; A.8.15 Logging | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | FAIL: CIS 3.5 exige AWS Config en todas las regiones y el módulo lo habilita solo en us-east-1 por decisión de alcance (Config en todas las regiones está en §10 Desafíos y Próximos Pasos). Config.1 de Security Hub exige AWS Config en las regiones donde se usa Security Hub CSPM; en este módulo Security Hub CSPM se usa solo en us-east-1, donde Config sí está (`https://docs.aws.amazon.com/securityhub/latest/userguide/config-controls.html`) |
| Política de contraseñas IAM de 14 caracteres y reutilización 24 (más rotación 90 días y requisitos de caracteres) | `modules/security-baseline/iam.tf`, `config.tf` | IAM.15 — CIS 1.8; IAM.16 — CIS 1.9 | A.5.17 Authentication information; A.8.5 Secure authentication | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) (acceso solo a personas autorizadas) | PASS |
| Ausencia de claves de acceso de root activas verificada por la regla Config `IAM_ROOT_ACCESS_KEY_CHECK` | `modules/security-baseline/config.tf` | IAM.4 — CIS 1.4 | A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | N/A operativo: requiere cuenta AWS real; la regla IaC está implementada y verificada por `terraform test` |
| MFA del usuario root verificada por la regla Config `ROOT_ACCOUNT_MFA_ENABLED` | `modules/security-baseline/config.tf` | IAM.9 — CIS 1.5 | A.8.5 Secure authentication; A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | N/A operativo: requiere cuenta AWS real; la regla IaC está implementada y verificada por `terraform test` |
| Roles IAM de mínimo privilegio sin `AdministratorAccess` ni comodines administrativos | `modules/security-baseline/iam.tf`, `cloudtrail.tf`, `guardduty.tf` | IAM.1 — CIS 1.16 | A.5.15 Access control; A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | PASS |
| S3 Block Public Access de cuenta (`aws_s3_account_public_access_block`) y de los buckets de logs y forense (`aws_s3_bucket_public_access_block` de cada bucket) | `modules/security-baseline/s3.tf` | S3.1 (cuenta) y S3.8 (bucket) — ambos CIS 2.1.5 | A.5.15 Access control | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| S3 rechaza solicitudes sin TLS (`DenyInsecureTransport`) | `modules/security-baseline/s3.tf` | S3.5 — CIS 2.1.2 | A.8.24 Use of cryptography | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Rotación anual habilitada en las CMK del módulo | `modules/security-baseline/kms.tf` | KMS.4 — CIS 3.8 | A.8.24 Use of cryptography | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| RDS PostgreSQL cifrado en reposo con CMK | `modules/security-baseline/rds.tf` | RDS.3 — CIS 2.3.1 | A.8.24 Use of cryptography | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Security group por defecto de la VPC sin reglas de entrada ni salida | `modules/security-baseline/vpc.tf` | EC2.2 — CIS 5.3 | A.8.22 Segregation of networks | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| VPC Flow Logs hacia S3 y CloudWatch Logs | `modules/security-baseline/flow_logs.tf` | EC2.6 — CIS 3.9 | A.8.15 Logging; A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |

**Fuentes citadas:** mapeo de controles de Security Hub a CIS AWS Foundations Benchmark v1.4 y ARN
(`https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html`);
controles de Security Hub por servicio
(`https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html`,
`cloudwatch-controls.html`, `iam-controls.html`, `s3-controls.html`, `kms-controls.html`,
`rds-controls.html`, `ec2-controls.html`, `config-controls.html` bajo
`https://docs.aws.amazon.com/securityhub/latest/userguide/`); controles S3 de Security Hub
(`https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html`: S3.1 cuenta y S3.8
bucket, ambos CIS 2.1.5); control Config.1 de Security Hub
(`https://docs.aws.amazon.com/securityhub/latest/userguide/config-controls.html`: AWS Config en
las regiones donde se usa Security Hub CSPM, aquí solo us-east-1); patrones exactos de CloudWatch
(`https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html`);
ISO/IEC 27001:2022, Anexo A (`https://www.iso.org/standard/27001`); Ley 1581 de 2012, texto
oficial (`https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981`).

## 12. Video de sustentación

**Enlace al video:** pendiente de publicación; se agrega en esta sección después del merge.

El video será de YouTube no listado, de máximo 10 minutos y con cámara activa durante toda la
grabación. Contenido previsto: arquitectura de seguridad (sección 8), demo del pipeline en
ejecución, walkthrough de dos vulnerabilidades explotadas y parcheadas (V-01 a V-13) y respuesta al
breach de la línea de tiempo (entregable 04).
