# Matriz de trazabilidad — FleetSec Security Program

Estado al cierre de los bloques 1 y 2 **con las rondas de correcciones de la revisión (incluida la revisión final de los puntos 1-7)** (2026-12-24).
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
| B2-03 | V-03 SSRF (8.8) | `DiagnosticsClient` + aislamiento de zonas | alcanza `metadata-sim` de su zona; no alcanza broker/Secure por red | allowlist + resolución de todos los A/AAAA + bloqueo de rangos/metadatos/mapped + conexión fijada a la IP validada (sin re-resolver DNS) + redirects revalidados por salto → `400`; 502 genérico; Vulnerable aislado de zona segura | `diag-sim/status` → `200`; redirección permitida seguida | `poc-matrix`, `evidence/regression-ssrf-redirects-v03.txt`, `evidence/isolation-zones.txt`, `dotnet-test-secure` (rebinding) | PASS | Pendiente |
| B2-04 | V-04 XXE (8.6 ref → 6.5 independiente, `S:U` por archivo de la propia app) | import XML | lee `Fixtures/canary.txt` (app-owned) | `DtdProcessing.Prohibit` + `XmlResolver = null` → `400` | XML válido importa | `poc-matrix`, `secure-hardening-check`, `evidence/cvss-validation.txt` | PASS | Pendiente |
| B2-05 | V-05 Mass Assignment (8.1) | `POST /users` | `role=admin` + `/admin/users` | `400 role_not_assignable` | alta sin `role` → `driver` | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-06 | V-06 Path Traversal (7.5 ref) | `/reports/download` | lee `/etc/passwd` | regex + contención → `400` | CSV legítimo | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-07 | V-07 Rate Limiting (7.5) | `RateLimiting/` (IP, IP+cuenta, cuenta HMAC; global solo detección/métrica/alerta) | 8/8 intentos sin throttle | `429` + `Retry-After`, temporal, progresivo, compartido, sin enumeración; global nunca rechaza | login legítimo OK; otro usuario entra tras umbral global; cuenta atacada se recupera | `poc-matrix`, `evidence/regression-rate-limit-v07.txt`, `evidence/regression-client-ip.txt` | PASS | Pendiente |
| B2-08 | V-08 Logging PII (7.5 ref → 6.5 independiente; `driver_id` pseudonimizado Ley 1581) | `LogDriverAccess` + `PiiLogging` | PII en TRACE..ERROR | solo `driver_id`; redacción como respaldo (niveles, excepción, scopes); finalidad, prohibición, acceso, protección, retención y eliminación documentadas | API sigue devolviendo los datos propios | `poc-matrix`, `evidence/regression-logging-v08.txt`, `dotnet-test-secure` | PASS | Pendiente |
| B2-09 | V-09 IDOR (6.5) | `/drivers/{id}` | driver 1 lee driver 2 | `403 forbidden` | conductor lee su ficha | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-10 | V-10 Hardcoded Credentials (9.0 ref → 8.6 independiente; `S:C` por proveedor externo FleetPay) | `FleetPay.cs` | key extraída aceptada por `fleetpay-sim` de la zona vulnerable | `FLEETPAY_API_KEY(_FILE/_URL)`; sin literal en Secure ni en el broker; FleetPay segura independiente del broker; frontera de confianza y recursos documentados | pagos `200` con key del broker en memoria | `poc-matrix`, `legit-flows`, `lab-setup-check`, `evidence/v10-zones.txt` | PASS | Pendiente |
| B2-11 | V-07 doble prueba (bloqueo + login legítimo) | ver B2-07 | — | — | — | `evidence/regression-rate-limit-v07.txt` | PASS | Pendiente |
| B2-12 | V-08 sobre logs reales en todos los niveles y excepciones | ver B2-08 | — | — | — | `evidence/regression-logging-v08.txt` | PASS | Pendiente |
| B2-13 | OpenAPI versionado | `docs/openapi/fleetsec-openapi-v1.yaml` | — | — | `GET /api/v1/openapi.yaml` → `200` | `legit-flows` | PASS | Pendiente |
| B2-14 | Login JWT con usuario semilla ficticio | `POST /auth/login` | — | — | login `conductor.demo` → `200` | `legit-flows`, `password-cost` | PASS | Pendiente |
| B2-15 | V-10 credencial sintética + única excepción Gitleaks (valor+archivo) + push protection | `.gitleaks.toml` (`condition=AND`) | Gitleaks sin config: exit 1 | con config: exit 0; otro secreto: exit 1; mismo valor en otra ruta: exit 1 | push protection `enabled` (API) y push aceptado (solo eso verificado) | `evidence/gitleaks-*.txt`, README §6 | PASS | Pendiente |
| B2-16 | V-11 CORS (bonus, 4.3 independiente: `AC:L`, `S:U` justificado aparte) | middleware CORS | refleja `evil.example` con credenciales | allowlist `CORS_ALLOWED_ORIGINS` | origen permitido con ACAO | `poc-matrix`, `legit-flows`, `secure-hardening-check`, `evidence/cvss-validation.txt` | PASS | Pendiente |
| B2-17 | V-12 cabeceras (bonus, 4.3) | middleware + Kestrel sin `Server` | faltan 6 cabeceras | 6 presentes, sin `Server` | endpoints sin cambios | `poc-matrix`, `legit-flows` | PASS | Pendiente |
| B2-18 | V-13 Open Redirect (bonus, 6.1) | `RedirectGuard` | `302` a `evil.example` | 19 variantes rechazadas (`/\`, `\\`, `//`, `%5c`, `%2f`, `%09`, `javascript:`, etc.) | 5 rutas internas legítimas con `302` | `poc-matrix`, `evidence/regression-redirects-v13.txt` | PASS | Pendiente |
| B2-19 | CVSS v3.1 independiente validado (Scope por autoridad; V-04 6.5 `S:U`, V-11 4.3 `AC:L/S:U`, V-10 8.6 `S:C` FleetPay externo) | `poc/cvss31.py`, `poc/vectors.json` | — | 13/13 vectores = puntaje declarado; 5 diferencias con el PDF explicadas | — | `evidence/cvss-validation.txt`, `docs/findings.md` | PASS | Pendiente |
| B2-20 | compose con un comando y dos zonas aisladas | `compose.yaml` (8 servicios, 2 zonas en redes internas sin red compartida, 2 proxies de borde fijos, broker mTLS con CA en memoria) | — | — | `docker compose up --build` sin exports | `evidence/lab-setup-check.txt`, `evidence/isolation-zones.txt`, `evidence/host-isolation.txt` | PASS | Pendiente |
| B2-21 | Doble prueba por fix | 13 fixes | 13/13 explotados | 13/13 bloqueados | 23/23 flujos legítimos | `evidence/poc-matrix.txt`, `legit-flows.txt` | PASS | Pendiente |
| B2-22 | Restore en locked-mode | `packages.lock.json` por proyecto | — | — | 6 proyectos (incluye `FleetSec.EdgeProxy`) | `evidence/dotnet-restore-locked.txt` | PASS | Pendiente |
| B2-23 | Pruebas unitarias/integración .NET | `tests/FleetSec.Api.Secure.Tests` (159) | — | — | incluye DynamoDB Local, SSRF/rebinding, ForwardedHeaders, HMAC de cuenta, política del broker, global detect-only | `evidence/dotnet-test-secure.txt` | PASS | Pendiente |

## C. Ronda de correcciones de la revisión (puntos 1-13)

| ID | Punto de la revisión | Qué se hizo | Prueba nueva | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|
| R1 | JWT: sin clave por defecto; negarse a arrancar sin clave válida | `JwtKey.cs`: clave externa, >= 256 bits en bytes, sin claves conocidas/de desarrollo, algoritmo HS256 explícito; `Jwt.Configure` al arranque; compose sin clave | `JwtKeyTests` (8) + `secure_startup.py` (7) | `evidence/secure-startup-jwt-key.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R2 | Contraseñas: PBKDF2 600k, salt aleatorio, parámetros guardados | `PasswordHasher.cs` (`pbkdf2-sha256$600000$salt$hash`), rehash tras login, hash dummy sin enumeración | `PasswordHasherTests` (9) + `password_cost.py` (costo medido por login) | `evidence/password-cost.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R3 | V-13: `/\evil.example` y variantes | `RedirectGuard.IsSafeLocal` | `RedirectGuardTests` (22) + `regression_redirects.py` (24) | `evidence/regression-redirects-v13.txt` | PASS | Pendiente |
| R4 | V-03: redirecciones y mensajes internos | `DiagnosticsClient` + `OutboundHttp` (`AllowAutoRedirect = false`), validación por salto, 502 genérico | `DiagnosticsClientTests` (83) + `regression_ssrf_redirects.py` (34) | `evidence/regression-ssrf-redirects-v03.txt` | PASS | Pendiente |
| R5 | V-07: capas IP / IP+cuenta / global, progresivo, interfaz con 2 implementaciones, DynamoDB compartido (ampliado en revisión final: cuenta HMAC + global solo detección) | `IRateLimitStore`, `InMemoryRateLimitStore`, `DynamoDbRateLimitStore`, `RateLimiter`, `GlobalAttemptMonitor`; compose con `dynamodb-local` | `RateLimitTests`, `DynamoDbRateLimitStoreTests`, `regression_rate_limit.py`, `regression_client_ip.py` | `evidence/regression-rate-limit-v07.txt`, `evidence/regression-client-ip.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R6 | V-08: Secure no arma mensajes con PII; redacción como respaldo en niveles, excepciones y scopes | `LogDriverAccess` solo `driver_id`; `PiiRedactingLogger.BeginScope` redacta scopes | `PiiLoggingTests` (13) + `regression_logging.py` (12) | `evidence/regression-logging-v08.txt`, `dotnet-test-secure` | PASS | Pendiente |
| R7 | compose solo en 127.0.0.1 | `ports` con `127.0.0.1:` en todos los servicios | `exposure_check.py` (11) | `evidence/exposure-check.txt` | PASS | Pendiente |
| R8 | Un comando sin exports, sin secretos en el repo, Secure sigue exigiendo clave (revisión final: broker mTLS en memoria sin volumen ni env de secretos) | `lab/FleetSec.Secrets` broker mTLS en memoria + `*_URL`/CA no secretas; compose sin volúmenes ni `${VAR:?}` | `lab_setup_check.py` (inspección Docker + apagado sin restos) | `evidence/lab-setup-check.txt` | PASS | Pendiente |
| R9 | CVSS independiente, sin encadenar V-02, diferencias explicadas | `poc/vectors.json` + `verify_cvss.py` + `docs/findings.md` (tabla, diferencias, cadena aparte) | `cvss-validation` (13) | `evidence/cvss-validation.txt` | PASS | Pendiente |
| R10 | Evidencia revisable en el repo | `evidence/` con `# command`, `# date_utc`, `# commit`, `# exit_code`; logs crudos fuera de git | `scripts/run-evidence.sh` | `evidence/README.md` | PASS | Pendiente |
| R11 | Push protection: documentar solo lo verificado | `docs/findings.md` V-10 y README §6 reformulados | — | `docs/findings.md`, README §6 | PASS | Pendiente |
| R12 | Chequeo automatizado de la familia de fallas | `secure_hardening_check.py` (21: 13 estáticas + 8 sondas) | `secure_hardening_check.py` | `evidence/secure-hardening-check.txt` | PASS | Pendiente |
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

## E. Revisión final de la ronda de revisión (puntos 1-7)

| ID | Punto | Qué se hizo | Prueba de regresión | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|
| F1 | IP del cliente tras proxy | `ForwardedHeadersConfig`: middleware estándar `UseForwardedHeaders`, proxies/redes explícitos, `ForwardedHeaders.XForwardedFor`, `ForwardLimit` 1..4, defaults de loopback limpiados, sin parseo manual; ADR-0008 documenta CloudFront→ALB(preserve XFF)→ECS, SG de ECS solo ALB y ALB público de respaldo | `ForwardedHeadersTests` + `regression_client_ip.py` (XFF no confiable, proxy confiable, sin proxy) | `evidence/regression-client-ip.txt`, `dotnet-test-secure` | PASS | Pendiente |
| F2 | Límite global solo detección | `GlobalAttemptMonitor` local por réplica, sin rechazo ni ítem compartido caliente; log estructurado `auth.global_volume threshold_exceeded ... action=detect_only` para métrica/alerta; WAF por IP no detiene ataque distribuido (ADR-0008) | `RateLimitTests` (umbral global no bloquea, alerta, reinicio de ventana) + `regression_rate_limit.py` escenario D (otro usuario legítimo 200) | `evidence/regression-rate-limit-v07.txt`, `dotnet-test-secure` | PASS | Pendiente |
| F3 | Ataque distribuido a una cuenta | Nueva capa por cuenta entre IPs con HMAC-SHA256 de username normalizado y clave separada `AUTH_ACCOUNT_HMAC_KEY`; compartida, atómica (DynamoDB condicional), progresiva, temporal con tope, decaimiento y expiración lógica; sin bloqueo permanente ni enumeración; riesgo residual de demoras documentado | `AccountKeyHasherTests` + `RateLimitTests` + `DynamoDbRateLimitStoreTests` + `regression_rate_limit.py` escenarios G (muchas IPs, 2 réplicas, otra cuenta, recuperación) | `evidence/regression-rate-limit-v07.txt`, `dotnet-test-secure` | PASS | Pendiente |
| F4 | Secretos del laboratorio (ampliado luego a broker mTLS y zonas aisladas) | Eliminado volumen `lab-secrets` y archivos/env de secretos; `secrets-broker` en memoria sirve solo por mTLS con identidad por consumidor; compose solo con URLs/CA no secretas; Secure/sims cargan por URL autenticada a memoria; apagado `docker compose down` sin restos | `lab_setup_check.py` (compose config, `docker inspect` sin secretos en Env/mounts, `docker diff`, apagado y re-arranque con nuevas claves) | `evidence/lab-setup-check.txt` | PASS | Pendiente |
| F5 | SSRF con IP fijada y DNS rebinding | `DiagnosticsClient` resuelve todos los A/AAAA, bloquea rangos privados/link-local/CGNAT/multicast/0/ULA/metadatos/mapped IPv4 en IPv6, conecta a la IP validada con `ConnectCallback` manteniendo Host/SNI/TLS y revalida cada redirección | `DiagnosticsClientTests` (rebinding público→privado nunca conecta a privado, rangos, todos los A/AAAA, Host original) + `regression_ssrf_redirects.py` | `evidence/regression-ssrf-redirects-v03.txt`, `dotnet-test-secure` | PASS | Pendiente |
| F6 | CVSS Scope y vectores | V-04 `S:U` (archivo `Fixtures/canary.txt` de la propia app) 6.5; V-11 `AC:L` y `S:U` justificado aparte 4.3; V-10 `S:C` por frontera de confianza con FleetPay externo y sus recursos; `vectors.json`, `verify_cvss.py` y `docs/findings.md` actualizados | `verify_cvss.py` (13/13) | `evidence/cvss-validation.txt` | PASS | Pendiente |
| F7 | V-08 Ley 1581 | `driver_id` documentado como dato personal **pseudonimizado, no anonimizado**, con finalidad, prohibición de nombres/documentos/contactos, acceso restringido, protección, retención y eliminación en `docs/findings.md` | `regression_logging.py` + `PiiLoggingTests` siguen demostrando solo `driver_id` en logs | `evidence/regression-logging-v08.txt`, `dotnet-test-secure` | PASS | Pendiente |

## F. Revisión de aislamiento de zonas y broker autenticado

| ID | Punto | Qué se hizo | Prueba de regresión | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|
| G1 | Aislamiento total vulnerable/segura | Dos zonas `internal` (zona+ingreso) sin red compartida ni dependencia de arranque; cargas sin ruta al anfitrión; proxies de borde de mapa fijo publican solo 18001/18081/18002/18000 en `127.0.0.1`; sims independientes por zona | `regression_isolation.py` + `host_isolation.py` (inspección Docker, DNS/TCP/SSRF desde Vulnerable, gateways/host.docker.internal) | `evidence/isolation-zones.txt`, `evidence/host-isolation.txt` | PASS | Pendiente |
| G2 | Broker con identidad individual y CA | mTLS con CA efímera en memoria; consumidor genera clave privada local y envía CSR; broker firma con sujeto `CN=fleetsec-consumer-<identidad>` y valida cadena contra la CA (CustomRootTrust + EKU), huella registrada, IP estática vía `BROKER_IDENTITY_MAP`, permiso explícito por secreto y denegación por defecto; clave privada de la CA nunca expuesta | `LabBrokerPolicyTests` + `regression_isolation.py` (CSR/autofirmado `CN=secure` sin secretos; scoping secure vs sims-secure; `/ca` solo público) | `evidence/isolation-zones.txt`, `evidence/lab-setup-check.txt`, `dotnet-test-secure` | PASS | Pendiente |
| G3 | V-10 por zonas | Sintética sigue en Vulnerable y solo la acepta su sim; Secure y broker sin literal; broker genera FleetPay segura independiente; sims-secure rechaza la sintética y acepta la del broker | `regression_v10_zones.py` | `evidence/v10-zones.txt` | PASS | Pendiente |
| G4 | TEST-NET-3 y metadata | `203.0.113.0/24` documentado como red sintética TEST-NET-3 de documentación (no host público), cuatro `/26` internos (zona+ingreso); comentario `metadata-sim` corregido a `169.254.169.254` | grep y revisión de docs; `metadata` solo como stand-in local | `README.md`, `docs/findings.md`, `docs/adr/0008`, `docs/adr/0009`, `lab/FleetSec.Sims/Program.cs` | PASS | Pendiente |
| G5 | Gitleaks excepción por valor+archivo | Única allowlist con `condition="AND"` valor exacto + `src/FleetSec.Api.Vulnerable/FleetPay.cs` | `gitleaks-without-config` (1), `with-config` (0), `other-secret` (1), `same-value-other-path` (1) | `evidence/gitleaks-*.txt` | PASS | Pendiente |
| G6 | Sin secretos en evidencias/logs | Escaneo de `evidence/`, `local/results`, `local/logs` y logs vivos contra los 4 valores actuales (JWT/HMAC/FleetPay segura y literal sintético) | `secret_leak_check.py` | `evidence/secret-leak-check.txt` | PASS | Pendiente |

## G. Cierre de revisión del PR #1 (anfitrión, cadena del broker y privilegios)

| ID | Punto | Qué se hizo | Prueba de regresión | Evidencia | Estado | Validación Kevin |
|---|---|---|---|---|---|---|
| H1 | Camino por el anfitrión | Cargas de aplicación solo en redes internas zona+ingreso sin ruta por defecto; dos proxies de borde fijos publican solo 18001/18081 y 18002/18000 en 127.0.0.1; 18080/18082 dejan de publicarse; bloqueo del anfitrión en general | `host_isolation.py` (TCP desde Vulnerable y sims-vulnerable a `host.docker.internal` y gateways en puertos de fleetsec; SSRF 502; demo/PoC 200/401/400; mapa de puertos) + `regression_isolation.py` (topología internal) | `evidence/host-isolation.txt`, `evidence/isolation-zones.txt`, `evidence/exposure-check.txt` | PASS | Pendiente |
| H2 | Broker: cadena del certificado cliente | CA efímera en memoria; enrolamiento por CSR con clave privada solo en el consumidor; certificado firmado con sujeto controlado por el broker; validación de cadena + EKU + registro + IP + permiso; clave privada de la CA nunca expuesta; prueba de suplantación `CN=secure` denegada | `regression_isolation.py` (CSR `CN=secure` 403/401; autofirmado rechazado; `/ca` sin `PRIVATE KEY`; consumidores legítimos 200) + `regression_v10_zones.py` + `dotnet-test-secure` | `evidence/isolation-zones.txt`, `evidence/v10-zones.txt`, `evidence/lab-setup-check.txt`, `evidence/dotnet-test-secure.txt` | PASS | Pendiente |
| H3 | Privilegios de contenedores | Ningún `privileged`, sin Docker socket ni red del host, `cap_drop: [ALL]` sin `cap_add` (sin NET_ADMIN/NET_RAW), `no-new-privileges:true`, usuario no root de la imagen/DynamoDB Local | `lab_setup_check.py` (inspect + runtime `uid != 0`, `CapEff` vacío, `NoNewPrivs=1`) | `evidence/lab-setup-check.txt` | PASS | Pendiente |
| H4 | Documentar limitaciones y pendiente bloque 4 | ADR-0009 y `docs/secrets-policy.md` §6: CA creada al arrancar y confiada en la red interna; identidad de enrolamiento ligada a IP estática; en AWS roles IAM de tareas ECS y Secrets Manager. Plan local registra pendiente bloque 4: verificar Data Protection y key ring compartido/protegido si hay réplicas ECS (no ejecutado ahora) | revisión documental + `evidence/lab-setup-check.txt`; grep de ADR/política/plan local | ADR-0009, `docs/secrets-policy.md`, `local/PLAN-v3.md` | PASS | Pendiente |
