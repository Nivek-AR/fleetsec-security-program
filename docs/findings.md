# Hallazgos V-01..V-13 — PoC, CVSS v3.1 y remediación

Evidencia del bloque 2. Cada ficha tiene: vector CVSS v3.1 validado contra su puntuación
(`python poc/verify_cvss.py`), PoC real ejecutado contra `FleetSec.Api.Vulnerable`, remediación en
`FleetSec.Api.Secure` y doble prueba (ataque rechazado + flujo legítimo OK). Los resultados de la
matriz se reproducen con `bash scripts/run-evidence.sh` (ver README).

Todos los datos, usuarios y credenciales son ficticios. La correspondencia con el PDF está en
`docs/traceability-matrix.md`.

| ID | Debilidad (CWE) | OWASP Top 10 2021 | Vector CVSS v3.1 | Score |
|---|---|---|---|---|
| V-01 | SQL Injection (CWE-89) | A03 Injection | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 CRITICAL |
| V-02 | Broken Auth / JWT `alg:none` (CWE-345) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 CRITICAL |
| V-03 | SSRF (CWE-918) | A10 SSRF | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 HIGH |
| V-04 | XXE (CWE-611) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | 8.6 HIGH |
| V-05 | Mass Assignment (CWE-915) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 HIGH |
| V-06 | Path Traversal (CWE-22) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 HIGH |
| V-07 | Missing Rate Limiting (CWE-307) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 HIGH |
| V-08 | Logging de PII (CWE-359 / Ley 1581) | A09 Logging Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 HIGH |
| V-09 | IDOR (CWE-639) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM |
| V-10 | Hardcoded Credentials (CWE-798) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` | 9.0 CRITICAL |
| V-11 | CORS mal configurado (CWE-942) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 MEDIUM |
| V-12 | Cabeceras de seguridad ausentes (CWE-693) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 MEDIUM |
| V-13 | Open Redirect (CWE-601) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 MEDIUM |

Supuestos de puntuación (detallados en `poc/vectors.json`):

- **Assumption A.** `FleetSec.Api.Vulnerable` acepta tokens `alg:none` (V-02), así que todo endpoint
  autenticado es alcanzable sin credenciales en la build vulnerable. Los vectores que usan `PR:N`
  sobre un endpoint autenticado (V-01, V-04, V-06, V-08) registran esa exposición encadenada.
- **Assumption B.** V-10: `AC:H` porque el atacante debe ubicar la credencial en el repositorio
  público, y `S:C` porque la credencial pivota al servicio separado FleetPay.
- V-01..V-10 toman la puntuación de referencia del PDF de la prueba; V-11..V-13 son bonus y su
  referencia es la puntuación calculada y declarada acá.

---

## V-01 — SQL Injection (CWE-89) · 9.8 CRITICAL

- **Superficie:** `GET /api/v1/vehicles?plate=<payload>` (autenticado, sesión `driver`).
- **PoC:** `python poc/v01_sqli.py` (dentro de `poc/run_pocs.py`). Payload:
  `' UNION SELECT id, username, role, 0, 'leak' FROM users -- ` en el parámetro GET `plate`.
- **Vulnerable:** `WHERE plate LIKE '%{plate}%'` concatenado; el UNION devuelve la tabla `users`
  (usuarios y roles en los campos `plate`/`model`). Evidencia: filas `conductor.demo/driver`,
  `supervisor.demo/supervisor`, `admin.demo/admin`.
- **Remediación (Secure):** validación de placa `^[A-Z0-9-]{3,10}$` (400 `invalid_plate`) y consulta
  parametrizada `WHERE plate LIKE @pattern` con `@pattern = '%' + plate + '%'`.
- **Doble prueba:** ataque → `400 invalid_plate`; flujo legítimo → `plate=FLT001` devuelve exactamente
  el vehículo `FLT001` (test `búsqueda de vehículo por placa legítima`).
- **Ley 1581:** lectura no autorizada de datos de conductores y usuarios: incidente de acceso.

## V-02 — Broken Authentication / JWT `alg:none` (CWE-345) · 9.1 CRITICAL

- **Superficie:** cualquier endpoint autenticado; demostrado en `GET /api/v1/auth/me`.
- **PoC:** `python poc/v02_jwt_alg_none.py`. Header `{"alg":"none","typ":"JWT"}`, payload
  `sub=3, username=admin.demo, role=admin`, firma vacía.
- **Vulnerable:** el validador propio acepta `alg:none` sin verificar firma; `/auth/me` responde `200`
  con la sesión de administrador forjada.
- **Remediación (Secure):** `AddJwtBearer` con `TokenValidationParameters`: issuer `fleetsec`,
  audience `fleetsec-api`, lifetime, `IssuerSigningKey` HS256, `ValidAlgorithms = ["HS256"]`,
  `ClockSkew = Zero`, `MapInboundClaims = false`; 401 JSON `unauthenticated`.
- **Doble prueba:** ataque → `401`; flujo legítimo → login semilla emite token y `/auth/me` devuelve
  la sesión propia (`login con usuario semilla ficticio`, `/auth/me devuelve la sesión`).
- **Ley 1581:** suplantación de cualquier titular o administrador: acceso y modificación no autorizada.

## V-03 — SSRF (CWE-918) · 8.8 HIGH

- **Superficie:** `GET /api/v1/diagnostics/fetch?url=<url>` (autenticado).
- **PoC:** `python poc/v03_ssrf.py`. Objetivo interno
  `http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role`
  (en AWS equivale a `http://169.254.169.254/latest/meta-data/...`).
- **Vulnerable:** el servidor consulta la URL interna y devuelve el cuerpo con credenciales ficticias
  del rol (`AccessKeyId: FLEETSEC-LAB-FAKE-ACCESS-KEY`).
- **Remediación (Secure):** validación de URL absoluta http/https, host en `DIAG_ALLOWED_HOSTS`
  (`diag-sim` por defecto), rechazo de IP literal, `localhost`/`*.localhost` y link-local; 400
  `url_not_allowed`.
- **Doble prueba:** ataque → `400 url_not_allowed`; flujo legítimo → `http://diag-sim:8080/status`
  responde `200` con `{"status":"ok"}` (`diagnóstico contra host permitido`).
- **Nota:** en el laboratorio local el recurso interno se representa con `metadata-sim`; la IP
  link-local `169.254.169.254` no es enrutable fuera de AWS.

## V-04 — XXE (CWE-611) · 8.6 HIGH

- **Superficie:** `POST /api/v1/telemetry/import` con cuerpo XML (autenticado).
- **PoC:** `python poc/v04_xxe.py`. XML con `<!ENTITY xxe SYSTEM "file:///app/Fixtures/canary.txt">`
  referenciada en `<plate>`.
- **Vulnerable:** `XmlDocument` con `XmlResolver = new XmlUrlResolver()` y DTD permitido; la entidad
  externa se expande y el contenido del archivo (`FLEETSEC-CANARY-7d41c9e0`) aparece en `plate`.
- **Remediación (Secure):** `XmlReader.Create` con `DtdProcessing.Prohibit` y `XmlResolver = null`;
  `XmlDocument { XmlResolver = null }`; 400 `invalid_xml`.
- **Doble prueba:** ataque → `400 invalid_xml`; flujo legítimo → XML sin DTD importa
  `imported=true, speed=88` (`importación XML válida`).

## V-05 — Mass Assignment (CWE-915) · 8.1 HIGH

- **Superficie:** `POST /api/v1/users` (supervisor o admin).
- **PoC:** `python poc/v05_mass_assignment.py`. Supervisor crea usuario con `"role":"admin"` en el body
  y luego consume `GET /api/v1/admin/users` con la sesión del usuario creado.
- **Vulnerable:** el binding acepta `role` del body; el usuario nace `admin` y accede a
  `/api/v1/admin/users`.
- **Remediación (Secure):** el body se inspecciona previamente (`JsonDocument`): si trae `role` → 400
  `role_not_assignable`; el rol se fuerza siempre a `driver`.
- **Doble prueba:** ataque → `400 role_not_assignable`; flujo legítimo → creación sin `role` devuelve
  `201` con `role=driver` y el usuario puede iniciar sesión (`supervisor crea usuario con rol forzado
  a driver`).
- **Ley 1581:** acceso de un supervisor a datos de todos los titulares.

## V-06 — Path Traversal (CWE-22) · 7.5 HIGH

- **Superficie:** `GET /api/v1/reports/download?file=<nombre>` (autenticado).
- **PoC:** `python poc/v06_path_traversal.py`. `file=../../../../etc/passwd`.
- **Vulnerable:** `Path.Combine(reportsDir, file)` sin sanitizar; responde `200` con `/etc/passwd`
  (`root:x:0:0:...`).
- **Remediación (Secure):** allowlist `^[a-z0-9][a-z0-9-]*\.csv$` y verificación de contención con
  `Path.GetFullPath` + prefijo del directorio de reportes; 400 `invalid_file`.
- **Doble prueba:** ataque → `400 invalid_file`; flujo legítimo → `file=fleet-summary-2026-12.csv`
  devuelve el CSV (`descarga de reporte legítimo`).

## V-07 — Missing Rate Limiting (CWE-307) · 7.5 HIGH

- **Superficie:** `POST /api/v1/auth/login` (anónimo).
- **PoC:** `python poc/v07_rate_limit.py`. 8 intentos fallidos contra el usuario semilla
  `probe.lockout` (contraseña incorrecta).
- **Vulnerable:** `8/8` intentos responden `401`; no hay throttling ni bloqueo.
- **Remediación (Secure):** contador en memoria por usuario; `AUTH_MAX_FAILED_ATTEMPTS` (5) y
  `AUTH_LOCKOUT_SECONDS` (60); al alcanzar el límite responde `429 too_many_attempts` con
  `Retry-After` y el bloqueo también aplica a la contraseña correcta mientras dura la ventana; un
  login exitoso reinicia el contador.
- **Doble prueba:** ataque → `401,401,401,401,429` y contraseña correcta bloqueada durante la ventana;
  flujo legítimo → login de `supervisor.demo` sigue respondiendo `200` (`login con usuario semilla
  ficticio` y evidencia del propio V-07).
- **Nota:** el PoC usa un usuario semilla dedicado (`probe.lockout`) para no bloquear a los usuarios
  usados por los demás flujos.

## V-08 — Logging de PII (CWE-359 / Ley 1581) · 7.5 HIGH

- **Superficie:** logs JSON de la aplicación (`LogLevel` TRACE..ERROR) en `GET /api/v1/drivers/{id}`.
- **PoC:** `python poc/v08_pii_logging.py --logs-vulnerable local/logs/vulnerable.log`. El PoC hace la
  lectura legítima de la ficha propia y luego inspecciona el log real del contenedor.
- **Vulnerable:** los cinco niveles (`TRACE, DEBUG, INFO, WARN, ERROR`) contienen `full_name`,
  `document`, `email` y `phone` en texto plano, incluida la excepción simulada del nivel ERROR
  (`LogDriverAccess`).
- **Remediación (Secure):** `PiiRedactingLoggerProvider` decora el logger JSON y redacta mensaje y
  excepción; reglas: campos JSON `full_name|document|email|phone|plate`, correo, teléfono
  `+57\d{10}` y documento de 10 dígitos; marca `[REDACTED]` manteniendo legible el evento y su nivel.
- **Doble prueba:** Secure no expone PII en ningún nivel (el log muestra `[REDACTED]` en los cinco);
  flujo legítimo → la respuesta de la API sigue trayendo los datos del propio conductor.
- **Ley 1581:** tratamiento de datos personales sin medidas de seguridad en registros; retención de
  PII en logs sin control.

## V-09 — IDOR (CWE-639) · 6.5 MEDIUM

- **Superficie:** `GET /api/v1/drivers/{id}` (autenticado).
- **PoC:** `python poc/v09_idor.py`. Sesión de `conductor.demo` (driver 1) pide `/drivers/2`.
- **Vulnerable:** devuelve `200` con la ficha de otro conductor (`carlos.mendoza@example.test`).
- **Remediación (Secure):** si el rol es `driver`, el `sub` debe coincidir con el `id` solicitado; si no,
  403 `forbidden`. Supervisor y admin conservan acceso.
- **Doble prueba:** ataque → `403`; flujo legítimo → conductor lee su propia ficha (`driver_own`) y el
  admin lista usuarios (`admin_list_admin`).
- **Ley 1581:** acceso a datos personales de otro titular.

## V-10 — Hardcoded Credentials (CWE-798) · 9.0 CRITICAL

- **Superficie:** código fuente público (`src/FleetSec.Api.Vulnerable/FleetPay.cs`) y servicio interno
  simulado `fleetpay-sim` (`GET /v1/payouts/summary` con `X-Api-Key`).
- **PoC:** `python poc/v10_hardcoded_credentials.py`. Extrae del repositorio la credencial sintética
  (`fpk_live_…`, formato detectable por Gitleaks) y la usa contra el servicio simulado.
- **Vulnerable:** la credencial está embebida en el código; la clave extraída del repo es aceptada por
  `fleetpay-sim` (`200`, `currency=COP`).
- **Remediación (Secure):** `FLEETPAY_API_KEY` por variable de entorno; si falta, el endpoint responde
  500 `fleetpay_not_configured`; no existe ningún literal en `src/FleetSec.Api.Secure` (el PoC escanea
  los `.cs` y no encuentra nada).
- **Doble prueba:** ataque → sin literal recuperable del código de Secure; flujo legítimo →
  `GET /api/v1/fleet/payments` responde `200` con la key del entorno (`resumen de pagos vía FleetPay
  con la key del entorno`).
- **Escáneres:** Gitleaks detecta el valor sin configuración (`generic-api-key`, entropía 4.12, exit 1)
  y la única excepción (`.gitleaks.toml`) está anclada al valor exacto con razón, fecha y responsable
  (con la excepción, exit 0; un valor distinto sigue detectándose, exit 1). La protección de push de
  GitHub está **enabled** en el repo (`secret_scanning_push_protection`) y el push de la rama con el
  valor sintético fue aceptado: no lo bloqueó y no se desactivó nada.
- **Ley 1581 / negocio:** acceso al servicio de pagos de la flota (integridad financiera y datos).

## V-11 — CORS mal configurado (CWE-942) · 5.3 MEDIUM (bonus)

- **PoC:** `python poc/v11_cors.py`. `Origin: https://evil.example`.
- **Vulnerable:** refleja el origen desconocido con `Access-Control-Allow-Credentials: true`.
- **Remediación (Secure):** allowlist `CORS_ALLOWED_ORIGINS` (por defecto
  `https://app.fleetsec.example.test`); solo el origen permitido recibe cabeceras CORS.
- **Doble prueba:** ataque → sin `Access-Control-Allow-Origin`; flujo legítimo → el origen permitido
  recibe `Access-Control-Allow-Origin` y `Access-Control-Allow-Credentials: true`.

## V-12 — Cabeceras de seguridad ausentes (CWE-693) · 4.3 MEDIUM (bonus)

- **PoC:** `python poc/v12_security_headers.py`. `GET /api/v1/health` sin cabeceras.
- **Vulnerable:** faltan HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy` y revela `Server: Kestrel`.
- **Remediación (Secure):** middleware que agrega las seis cabeceras en toda respuesta,
  `Cache-Control: no-store` y `AddServerHeader = false`.
- **Doble prueba:** ataque → todas presentes y sin `Server`; flujo legítimo → los endpoints siguen
  respondiendo igual.

## V-13 — Open Redirect (CWE-601) · 6.1 MEDIUM (bonus)

- **PoC:** `python poc/v13_open_redirect.py`. `GET /api/v1/auth/redirect?next=https://evil.example/phish`.
- **Vulnerable:** `302 Location: https://evil.example/phish`.
- **Remediación (Secure):** solo rutas relativas que empiezan con `/`, no `//` y sin `:`; si no, 400
  `invalid_redirect`.
- **Doble prueba:** ataque → `400 invalid_redirect`; flujo legítimo → `next=/api/v1/health` responde
  `302` a esa ruta (`redirect relativo permitido`).
