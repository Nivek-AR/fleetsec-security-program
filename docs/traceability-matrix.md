# Matriz de trazabilidad — FleetSec Security Program

Estado al cierre de los bloques 1 y 2 (2026-12-24). Evidencia reproducible con
`bash scripts/run-evidence.sh`; salidas en `local/results/` (fuera de git).

Estados: **PASS** (implementado y probado con evidencia real) · **Parcial** · **Pendiente** · **N/A**.
La columna "Validación Kevin" queda **Pendiente** en todas las filas: se marca cuando Kevin vio ejecutar
el ataque, reprodujo la prueba correctiva y puede explicar el CVSS y la remediación en 2 minutos.

## A. Bloque 1 — Base documental

| ID | Requisito | Implementación | Prueba ofensiva | Prueba correctiva | Flujo legítimo | Herramienta | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|---|---|---|
| B1-01 | Estructura del repo | `src/` (2 APIs), `lab/`, `poc/`, `docs/`, `docker/`, `compose.yaml`, `scripts/` | — | — | — | git | árbol del repo; `git log` | PASS | Pendiente |
| B1-02 | Modelo de amenazas | `docs/threat-model.md` (activos, actores, STRIDE, 13 V-IDs, supuestos) | — | — | — | revisión | `docs/threat-model.md` | PASS | Pendiente |
| B1-03 | ADRs (7) | `docs/adr/0001..0007` (.NET 10, OIDC, cuenta única, endpoints sin NAT, buckets separados, break-glass, entrega de imagen al lab) | — | — | — | revisión | `docs/adr/` | PASS | Pendiente |
| B1-04 | Política de secretos | `docs/secrets-policy.md` + `.gitleaks.toml` | Gitleaks sobre `src/` | Excepción anclada al valor exacto | Otro secreto sigue detectado | Gitleaks 8.30.1 | `local/results/gitleaks-without-config.txt`, `gitleaks-with-config.txt`, `gitleaks-other-secret.txt` | PASS | Pendiente |
| B1-05 | Matriz de trazabilidad | este documento | — | — | — | — | `docs/traceability-matrix.md` | PASS | Pendiente |
| B1-06 | Preflight AWS (estado de cuenta, crédito, servicios, AZ por ID) | — | — | — | — | AWS CLI | — | Pendiente (cuenta AWS no conectada; se hace antes del bloque 4) | Pendiente |

## B. Bloque 2 — Aplicación, PoC y remediación

| ID | Requisito | Implementación | Prueba ofensiva (Vulnerable) | Prueba correctiva (Secure) | Flujo legítimo | Herramienta | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|---|---|---|
| B2-01 | V-01 SQL Injection (CWE-89, 9.8) | `Vehicles` en ambas APIs | `poc/v01_sqli.py`: UNION extrae `users` | Consulta parametrizada + regex de placa → `400 invalid_plate` | `plate=FLT001` devuelve 1 vehículo | PoC Python | `poc-matrix.txt` V-01; `legit-flows.txt` filas 6-7 | PASS | Pendiente |
| B2-02 | V-02 JWT `alg:none` (CWE-345, 9.1) | `Jwt.Validate` (Vulnerable) / `AddJwtBearer` HS256 (Secure) | `poc/v02_jwt_alg_none.py`: sesión admin forjada | `401 unauthenticated` | Login semilla + `/auth/me` | PoC Python | `poc-matrix.txt` V-02; `legit-flows.txt` filas 3-5 | PASS | Pendiente |
| B2-03 | V-03 SSRF (CWE-918, 8.8) | `/api/v1/diagnostics/fetch` | `poc/v03_ssrf.py`: alcanza `metadata-sim` (equivalente a 169.254.169.254) | Allowlist de host + rechazo de IP/localhost → `400 url_not_allowed` | `http://diag-sim:8080/status` → `200 ok` | PoC Python | `poc-matrix.txt` V-03; `legit-flows.txt` fila 11 | PASS | Pendiente |
| B2-04 | V-04 XXE (CWE-611, 8.6) | `/api/v1/telemetry/import` | `poc/v04_xxe.py`: entidad externa lee `canary.txt` | `DtdProcessing.Prohibit` + `XmlResolver = null` → `400 invalid_xml` | XML sin DTD importa `speed=88` | PoC Python | `poc-matrix.txt` V-04; `legit-flows.txt` fila 12 | PASS | Pendiente |
| B2-05 | V-05 Mass Assignment (CWE-915, 8.1) | `POST /api/v1/users` | `poc/v05_mass_assignment.py`: `role=admin` + acceso a `/admin/users` | Rechazo de `role` → `400 role_not_assignable` | Alta sin `role` → `201 role=driver` y login OK | PoC Python | `poc-matrix.txt` V-05; `legit-flows.txt` filas 13-16 | PASS | Pendiente |
| B2-06 | V-06 Path Traversal (CWE-22, 7.5) | `/api/v1/reports/download` | `poc/v06_path_traversal.py`: lee `/etc/passwd` | Regex de nombre + contención canónica → `400 invalid_file` | Descarga de CSV legítimo | PoC Python | `poc-matrix.txt` V-06; `legit-flows.txt` fila 10 | PASS | Pendiente |
| B2-07 | V-07 Missing Rate Limiting (CWE-307, 7.5) | `POST /api/v1/auth/login` | `poc/v07_rate_limit.py`: 8/8 intentos sin throttle | Lockout 5 intentos → `429` + `Retry-After` | Contraseña correcta bloqueada en ventana; `supervisor.demo` → `200` | PoC Python | `poc-matrix.txt` V-07; `legit-flows.txt` fila 3 | PASS | Pendiente |
| B2-08 | V-08 Logging de PII (CWE-359 / Ley 1581, 7.5) | `LogDriverAccess` + `PiiLogging.cs` | `poc/v08_pii_logging.py`: PII en TRACE..ERROR (incluye excepción) | `PiiRedactingLoggerProvider` redacta mensaje y excepción en los 5 niveles | Respuesta de la API conserva los datos del propio conductor | PoC Python sobre logs reales (`docker compose logs`) | `poc-matrix.txt` V-08; `local/logs/vulnerable.log`, `secure.log` | PASS | Pendiente |
| B2-09 | V-09 IDOR (CWE-639, 6.5) | `GET /api/v1/drivers/{id}` | `poc/v09_idor.py`: driver 1 lee driver 2 | Verificación de propiedad → `403 forbidden` | Conductor lee su propia ficha; admin lista usuarios | PoC Python | `poc-matrix.txt` V-09; `legit-flows.txt` filas 8-9, 15 | PASS | Pendiente |
| B2-10 | V-10 Hardcoded Credentials (CWE-798, 9.0) | `FleetPay.cs` + excepción única | `poc/v10_hardcoded_credentials.py`: extrae la key y `fleetpay-sim` la acepta | `FLEETPAY_API_KEY` por entorno; sin literal en Secure | `/api/v1/fleet/payments` → `200` con la key del entorno | PoC + Gitleaks | `poc-matrix.txt` V-10; `gitleaks-*.txt`; `legit-flows.txt` fila 17 | PASS | Pendiente |
| B2-11 | V-07 doble prueba (bloqueo + login legítimo) | ver B2-07 | — | — | — | PoC | `poc-matrix.txt` V-07 (evidencia Secure) | PASS | Pendiente |
| B2-12 | V-08 sobre logs reales en todos los niveles y excepciones | ver B2-08 | — | — | — | PoC + Docker logs | `poc-matrix.txt` V-08 | PASS | Pendiente |
| B2-13 | OpenAPI versionado | `docs/openapi/fleetsec-openapi-v1.yaml` servido por ambas APIs | — | Contrato idéntico en ambas builds | `GET /api/v1/openapi.yaml` → `200` | contrato + PoC | `legit-flows.txt` fila 2 | PASS | Pendiente |
| B2-14 | Login JWT con usuario semilla ficticio | `POST /api/v1/auth/login` (4 usuarios semilla) | — | — | Login `conductor.demo` / `FleetSec!Demo2026` → `200` | PoC | `legit-flows.txt` filas 3-5 | PASS | Pendiente |
| B2-15 | V-10: credencial sintética detectable + única excepción Gitleaks + push protection activa | `.gitleaks.toml` + `docs/secrets-policy.md` | Gitleaks detecta sin config (exit 1) | Un valor distinto sigue detectándose con config (exit 1) | Push de la rama aceptado con `secret_scanning_push_protection: enabled` (API del repo) | Gitleaks + GitHub | `local/results/gitleaks-without-config.txt`, `gitleaks-with-config.txt`, `gitleaks-other-secret.txt`; rama `feat/block1-block2-lab` publicada | PASS | Pendiente |
| B2-16 | V-11 CORS mal configurado (bonus, 5.3) | Middleware CORS | `poc/v11_cors.py`: refleja `https://evil.example` con credenciales | Solo allowlist; `200` sin cabeceras CORS para origen desconocido | Origen permitido recibe ACAO + credenciales | PoC | `poc-matrix.txt` V-11; `legit-flows.txt` filas 20-21 | PASS | Pendiente |
| B2-17 | V-12 cabeceras ausentes (bonus, 4.3) | Middleware de cabeceras + Kestrel sin `Server` | `poc/v12_security_headers.py`: faltan 6 cabeceras y `Server: Kestrel` | Las 6 presentes, sin `Server` | Endpoints sin cambios | PoC | `poc-matrix.txt` V-12; `legit-flows.txt` fila 22 | PASS | Pendiente |
| B2-18 | V-13 Open Redirect (bonus, 6.1) | `/api/v1/auth/redirect` | `poc/v13_open_redirect.py`: `302` a `evil.example` | Solo rutas relativas → `400 invalid_redirect` | `next=/api/v1/health` → `302` interno | PoC | `poc-matrix.txt` V-13; `legit-flows.txt` filas 18-19 | PASS | Pendiente |
| B2-19 | CVSS v3.1 validado contra la puntuación | `poc/cvss31.py` + `poc/vectors.json` | — | 13/13 vectores coinciden con la referencia | — | `poc/verify_cvss.py` | `local/results/cvss-validation.txt` | PASS | Pendiente |
| B2-20 | docker compose levanta todo con un comando | `compose.yaml` + 3 imágenes por digest | — | — | `docker compose up --build` (con `FLEETPAY_API_KEY` derivada del código vulnerable) | Docker Compose | `local/logs/evidence-run.log` | PASS | Pendiente |
| B2-21 | Doble prueba por fix (ataque rechazado + flujo legítimo) | 13 fixes | 13/13 explotados en Vulnerable | 13/13 bloqueados en Secure | 23/23 flujos legítimos | PoC + tests | `poc-matrix.txt`, `legit-flows.txt` | PASS | Pendiente |

## C. Requisitos del PDF aún sin ejecutar (bloques 3-9)

| ID | Requisito (PDF) | Implementación | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|
| PDF-01 | Pipeline DevSecOps: Semgrep (2+ reglas propias), Trivy SCA/imagen, SBOM CycloneDX, Checkov (22/3389), Gitleaks pre-commit + CI, ZAP autenticado con cobertura OpenAPI >= 80%, MEDIUM → issue, break-glass 2 aprobaciones + CODEOWNERS, canary, <= 15 min | — | — | Pendiente (bloque 3) | Pendiente |
| PDF-03 | Módulo Terraform `modules/security-baseline` + `terraform validate` + Checkov + tabla CIS/ISO/Ley 1581 | — | — | Pendiente (bloque 4) | Pendiente |
| PDF-02 | Informe VAPT en PDF (pandoc) con estructura obligatoria | Fichas base en `docs/findings.md` | — | Parcial (fichas listas; PDF pendiente, bloque 6) | Pendiente |
| PDF-03/04 | Despliegue AWS por fases, seguridad gestionada (GuardDuty, Security Hub, Config, WAF, KMS, CloudTrail) | ADRs 0002-0005 | — | Pendiente (bloques 4-5) | Pendiente |
| PDF-04 | IOCs enriquecidos, Threat Intel Set, reglas Sigma, playbook IR, MITRE ATT&CK, RCA, resumen CEO, plan P1/P2/P3 | — | — | Pendiente (bloque 6) | Pendiente |
| PDF-README | README con diagramas actual vs objetivo, mapa herramienta-V-ID completo, tabla de costos, Reporte de IA, video <= 10 min | README base (bloques 1-2), mapa herramienta-V-ID inicial, Reporte de IA con 5 errores reales | `README.md` | Parcial (bloque 7 y 9) | Pendiente |
| PDF-BONUS | docker-compose funcional (+5%) | `compose.yaml`, 3 servicios + 3 simulados | `local/logs/evidence-run.log` | PASS | Pendiente |
| PDF-BONUS | Vulnerabilidades más allá de los 10 tipos (+5%) | V-11, V-12, V-13 | `docs/findings.md` V-11..V-13; `poc-matrix.txt` | PASS | Pendiente |
