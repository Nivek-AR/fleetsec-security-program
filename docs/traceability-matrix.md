# Matriz de trazabilidad — FleetSec Security Program

Estado al cierre de los bloques 1 y 2 **con la ronda de correcciones de la revisión** (2026-12-24).
Evidencia reproducible con `bash scripts/run-evidence.sh`; salidas limpias en `evidence/` (versionadas,
con fecha, commit, comando y código de salida) y resultados crudos en `local/results/` (fuera de git).

Estados: **PASS** (implementado y probado con evidencia real) · **Parcial** · **Pendiente** · **N/A**.
La columna "Validación Kevin" queda **Pendiente** en todas las filas: se marca cuando Kevin vio ejecutar
el ataque, reprodujo la prueba correctiva y puede explicar el CVSS y la remediación en 2 minutos.

## A. Bloque 1 — Base documental

| ID | Requisito | Implementación | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|
| B1-01 | Estructura del repo | `src/` (2 APIs), `lab/` (sims + secrets), `poc/`, `tests/`, `docs/`, `docker/`, `compose.yaml`, `scripts/`, `evidence/` | árbol del repo; `git log` | PASS | Pendiente |
| B1-02 | Modelo de amenazas | `docs/threat-model.md` | `docs/threat-model.md` | PASS | Pendiente |
| B1-03 | ADRs (7) | `docs/adr/0001..0007` | `docs/adr/` | PASS | Pendiente |
| B1-04 | Política de secretos | `docs/secrets-policy.md` + `.gitleaks.toml` | `evidence/gitleaks-*.txt` | PASS | Pendiente |
| B1-05 | Matriz de trazabilidad | este documento | `docs/traceability-matrix.md` | PASS | Pendiente |
| B1-06 | Preflight AWS | — | — | Pendiente (cuenta AWS no conectada) | Pendiente |

## B. Bloque 2 — Aplicación, PoC y remediación

| ID | Requisito | Implementación | Prueba ofensiva (Vulnerable) | Prueba correctiva (Secure) | Flujo legítimo | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|---|---|
| B2-01 | V-01 SQLi (9.8 ref) | `Vehicles` | UNION extrae `users` | parametrizada + regex → `400` | `plate=FLT001` → 1 vehículo | `evidence/poc-matrix.txt`, `legit-flows.txt` | PASS | Pendiente |
| B2-02 | V-02 JWT `alg:none` (9.1) | `Jwt.Validate` / `AddJwtBearer` HS256 | sesión admin forjada | `401 unauthenticated`; clave externa obligatoria (>= 256 bits) | login semilla + `/auth/me` | `poc-matrix`, `evidence/secure-startup-jwt-key.txt` | PASS | Pendiente |
| B2-03 | V-03 SSRF (8.8) | `DiagnosticsClient` | alcanza `metadata-sim` | allowlist + sin auto-redirect + validación por salto → `400`; 502 genérico | `diag-sim/status` → `200`; redirección permitida seguida | `poc-matrix`, `evidence/regression-ssrf-redirects-v03.txt` | PASS | Pendiente |
| B2-04 | V-04 XXE (8.6 ref) | import XML | lee `canary.txt` | `DtdProcessing.Prohibit` + `XmlResolver = null` → `400` | XML válido importa | `poc-matrix`, `secure-hardening-check` | PASS | Pendiente |
| B2-05 | V-05 Mass Assignment (8.1) | `POST /users` | `role=admin` + `/admin/users` | `400 role_not_assignable` | alta sin `role` → `driver` | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-06 | V-06 Path Traversal (7.5 ref) | `/reports/download` | lee `/etc/passwd` | regex + contención → `400` | CSV legítimo | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-07 | V-07 Rate Limiting (7.5) | `RateLimiting/` (3 capas progresivas) | 8/8 intentos sin throttle | `429` + `Retry-After`, temporal y progresivo, sin enumeración | login legítimo OK; vuelve tras expirar | `poc-matrix`, `evidence/regression-rate-limit-v07.txt` | PASS | Pendiente |
| B2-08 | V-08 Logging PII (7.5 ref) | `LogDriverAccess` + `PiiLogging` | PII en TRACE..ERROR | solo `driver_id`; redacción como respaldo (niveles, excepción, scopes) | API sigue devolviendo los datos propios | `poc-matrix`, `evidence/regression-logging-v08.txt`, `dotnet-test-secure` | PASS | Pendiente |
| B2-09 | V-09 IDOR (6.5) | `/drivers/{id}` | driver 1 lee driver 2 | `403 forbidden` | conductor lee su ficha | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-10 | V-10 Hardcoded Credentials (9.0 ref) | `FleetPay.cs` | key extraída aceptada por `fleetpay-sim` | `FLEETPAY_API_KEY(_FILE)`; sin literal en Secure | pagos `200` con key del entorno | `poc-matrix`, `legit-flows`, `lab-setup-check` | PASS | Pendiente |
| B2-11 | V-07 doble prueba (bloqueo + login legítimo) | ver B2-07 | — | — | — | `evidence/regression-rate-limit-v07.txt` | PASS | Pendiente |
| B2-12 | V-08 sobre logs reales en todos los niveles y excepciones | ver B2-08 | — | — | — | `evidence/regression-logging-v08.txt` | PASS | Pendiente |
| B2-13 | OpenAPI versionado | `docs/openapi/fleetsec-openapi-v1.yaml` | — | — | `GET /api/v1/openapi.yaml` → `200` | `legit-flows` | PASS | Pendiente |
| B2-14 | Login JWT con usuario semilla ficticio | `POST /auth/login` | — | — | login `conductor.demo` → `200` | `legit-flows`, `password-cost` | PASS | Pendiente |
| B2-15 | V-10 credencial sintética + única excepción Gitleaks + push protection | `.gitleaks.toml` | Gitleaks sin config: exit 1 | con config: exit 0; otro secreto: exit 1 | push protection `enabled` (API) y push aceptado (solo eso verificado) | `evidence/gitleaks-*.txt`, README §6 | PASS | Pendiente |
| B2-16 | V-11 CORS (bonus, 3.1) | middleware CORS | refleja `evil.example` con credenciales | allowlist `CORS_ALLOWED_ORIGINS` | origen permitido con ACAO | `poc-matrix`, `legit-flows`, `secure-hardening-check` | PASS | Pendiente |
| B2-17 | V-12 cabeceras (bonus, 4.3) | middleware + Kestrel sin `Server` | faltan 6 cabeceras | 6 presentes, sin `Server` | endpoints sin cambios | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-18 | V-13 Open Redirect (bonus, 6.1) | `RedirectGuard` | `302` a `evil.example` | 19 variantes rechazadas (`/\`, `\\`, `//`, `%5c`, `%2f`, `%09`, `javascript:`, etc.) | 5 rutas internas legítimas con `302` | `poc-matrix`, `evidence/regression-redirects-v13.txt` | PASS | Pendiente |
| B2-19 | CVSS v3.1 independiente validado | `poc/cvss31.py`, `poc/vectors.json` | — | 13/13 vectores = puntaje declarado; 5 diferencias con el PDF explicadas | — | `evidence/cvss-validation.txt`, `docs/findings.md` | PASS | Pendiente |
| B2-20 | compose con un comando | `compose.yaml` + 5 servicios + secretos efímeros | — | — | `docker compose up --build` sin exports | `evidence/lab-setup-check.txt` | PASS | Pendiente |
| B2-21 | Doble prueba por fix | 13 fixes | 13/13 explotados | 13/13 bloqueados | 23/23 flujos legítimos | `evidence/poc-matrix.txt`, `legit-flows.txt` | PASS | Pendiente |
| B2-22 | Restore en locked-mode | `packages.lock.json` por proyecto | — | — | 5 proyectos | `evidence/dotnet-restore-locked.txt` | PASS | Pendiente |
| B2-23 | Pruebas unitarias/integración .NET | `tests/FleetSec.Api.Secure.Tests` (77) | — | — | incluye DynamoDB Local | `evidence/dotnet-test-secure.txt` | PASS | Pendiente |

## C. Ronda de correcciones de la revisión (puntos 1-13)

| ID | Punto de la revisión | Qué se hizo | Prueba nueva | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|
| R1 | JWT: sin clave por defecto; negarse a arrancar sin clave válida | `JwtKey.cs`: clave externa, >= 256 bits en bytes, sin claves conocidas/de desarrollo, algoritmo HS256 explícito; `Jwt.Configure` al arranque; compose sin clave | `JwtKeyTests` (8) + `secure_startup.py` (7) | `evidence/secure-startup-jwt-key.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R2 | Contraseñas: PBKDF2 600k, salt aleatorio, parámetros guardados | `PasswordHasher.cs` (`pbkdf2-sha256$600000$salt$hash`), rehash tras login, hash dummy sin enumeración | `PasswordHasherTests` (9) + `password_cost.py` (costo medido por login) | `evidence/password-cost.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R3 | V-13: `/\evil.example` y variantes | `RedirectGuard.IsSafeLocal` | `RedirectGuardTests` (22) + `regression_redirects.py` (24) | `evidence/regression-redirects-v13.txt` | PASS | Pendiente |
| R4 | V-03: redirecciones y mensajes internos | `DiagnosticsClient` + `OutboundHttp` (`AllowAutoRedirect = false`), validación por salto, 502 genérico | `DiagnosticsClientTests` (17) + `regression_ssrf_redirects.py` (23) | `evidence/regression-ssrf-redirects-v03.txt` | PASS | Pendiente |
| R5 | V-07: capas IP / IP+cuenta / global, progresivo, interfaz con 2 implementaciones, DynamoDB compartido | `IRateLimitStore`, `InMemoryRateLimitStore`, `DynamoDbRateLimitStore`, `RateLimiter`; compose con `dynamodb-local` | `RateLimitTests` (9), `DynamoDbRateLimitStoreTests` (3, DynamoDB Local), `regression_rate_limit.py` (13, incluye 2 réplicas) | `evidence/regression-rate-limit-v07.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R6 | V-08: Secure no arma mensajes con PII; redacción como respaldo en niveles, excepciones y scopes | `LogDriverAccess` solo `driver_id`; `PiiRedactingLogger.BeginScope` redacta scopes | `PiiLoggingTests` (13) + `regression_logging.py` (12) | `evidence/regression-logging-v08.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R7 | compose solo en 127.0.0.1 | `ports` con `127.0.0.1:` en todos los servicios | `exposure_check.py` (11) | `evidence/exposure-check.txt` | PASS | Pendiente |
| R8 | Un comando sin exports, sin secretos en el repo, Secure sigue exigiendo clave | `lab/FleetSec.Secrets` + volumen `lab-secrets` + `*_FILE`; compose sin `${VAR:?}` | `lab_setup_check.py` (9) | `evidence/lab-setup-check.txt` | PASS | Pendiente |
| R9 | CVSS independiente, sin encadenar V-02, diferencias explicadas | `poc/vectors.json` + `verify_cvss.py` + `docs/findings.md` (tabla, diferencias, cadena aparte) | `cvss-validation` (13) | `evidence/cvss-validation.txt` | PASS | Pendiente |
| R10 | Evidencia revisable en el repo | `evidence/` con `# command`, `# date_utc`, `# commit`, `# exit_code`; logs crudos fuera de git | `scripts/run-evidence.sh` | `evidence/README.md` | PASS | Pendiente |
| R11 | Push protection: documentar solo lo verificado | `docs/findings.md` V-10 y README §6 reformulados | — | `docs/findings.md`, README §6 | PASS | Pendiente |
| R12 | Chequeo automatizado de la familia de fallas | `secure_hardening_check.py` (19: 11 estáticas + 8 sondas) | `secure_hardening_check.py` | `evidence/secure-hardening-check.txt` | PASS | Pendiente |
| R13 | Reporte de IA solo con errores reales | README §7.2 con 19 errores reales (ronda inicial + revisión) | — | README §7.2 | PASS | Pendiente |

## D. Requisitos del PDF aún sin ejecutar (bloques 3-9)

| ID | Requisito (PDF) | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|
| PDF-01 | Pipeline DevSecOps (Semgrep, Trivy SCA/imagen, SBOM, Checkov, Gitleaks, ZAP >= 80%, break-glass, canary, <= 15 min) | — | Pendiente (bloque 3) | Pendiente |
| PDF-03 | Módulo Terraform `modules/security-baseline` + validate + Checkov + tabla CIS/ISO/Ley 1581 | — | Pendiente (bloque 4) | Pendiente |
| PDF-02 | Informe VAPT en PDF (pandoc) | fichas base en `docs/findings.md` | Parcial (bloque 6) | Pendiente |
| PDF-03/04 | Despliegue AWS por fases y seguridad gestionada | ADRs 0002-0005 | Pendiente (bloques 4-5) | Pendiente |
| PDF-04 | IOCs, Threat Intel Set, Sigma, playbook IR, MITRE ATT&CK, RCA, resumen CEO, P1/P2/P3 | — | Pendiente (bloque 6) | Pendiente |
| PDF-README | Diagramas, mapa herramienta-V-ID completo, tabla de costos, video <= 10 min | README (bloques 1-2), mapa herramienta-V-ID | Parcial (bloques 7 y 9) | Pendiente |
| PDF-BONUS | docker-compose funcional / vulnerabilidades extra | `evidence/lab-setup-check.txt`, V-11..V-13 | PASS | Pendiente |
