# Hallazgos V-01..V-13 — PoC, CVSS v3.1 independiente y remediación

Evidencia del bloque 2 (revisión). Cada ficha tiene: vector CVSS v3.1 calculado de forma
**independiente** sobre el código real de `FleetSec.Api.Vulnerable` (validado contra su puntuación
declarada con `python poc/verify_cvss.py`), PoC real ejecutado, remediación en `FleetSec.Api.Secure`
y doble prueba (ataque rechazado + flujo legítimo OK). La matriz se reproduce con
`bash scripts/run-evidence.sh` (ver README).

Todos los datos, usuarios y credenciales son ficticios. La correspondencia con el PDF está en
`docs/traceability-matrix.md`.

## Modelo de puntuación

Cada hallazgo se puntúa **solo** con su vector real según el código:

- `PR` refleja la sesión que el endpoint exige de verdad: `PR:L` cuando hay que autenticarse con un
  usuario semilla y `PR:N` cuando el endpoint es anónimo.
- Ningún hallazgo usa a otro para subir su puntuación. La cadena **V-02 (`alg:none`) → endpoints
  autenticados** existe en la build vulnerable, se documenta más abajo como cadena de ataque y **no**
  modifica la puntuación individual de V-01, V-04, V-06 ni V-08.
- V-01..V-10 muestran la puntuación de referencia del PDF de la prueba (`pdf ref`). Cuando el puntaje
  independiente difiere, la diferencia se explica en la ficha y en la sección "Diferencias con el PDF".
- V-11..V-13 son bonus sin referencia en el PDF: su puntuación es el resultado independiente.

| ID | Debilidad (CWE) | OWASP Top 10 2021 | Vector CVSS v3.1 (independiente) | Score | PDF ref |
|---|---|---|---|---|---|
| V-01 | SQL Injection (CWE-89) | A03 Injection | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 HIGH | 9.8 |
| V-02 | Broken Auth / JWT `alg:none` (CWE-345) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 CRITICAL | 9.1 |
| V-03 | SSRF (CWE-918) | A10 SSRF | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 HIGH | 8.8 |
| V-04 | XXE (CWE-611) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | 7.7 HIGH | 8.6 |
| V-05 | Mass Assignment (CWE-915) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 HIGH | 8.1 |
| V-06 | Path Traversal (CWE-22) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 7.5 |
| V-07 | Missing Rate Limiting (CWE-307) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 HIGH | 7.5 |
| V-08 | Logging de PII (CWE-359 / Ley 1581) | A09 Logging Failures | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 7.5 |
| V-09 | IDOR (CWE-639) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 6.5 |
| V-10 | Hardcoded Credentials (CWE-798) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | 8.6 HIGH | 9.0 |
| V-11 | CORS mal configurado (CWE-942) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 LOW | bonus |
| V-12 | Cabeceras de seguridad ausentes (CWE-693) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 MEDIUM | bonus |
| V-13 | Open Redirect (CWE-601) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 MEDIUM | bonus |

### Diferencias con la referencia del PDF

| ID | PDF | Independiente | Por qué difiere |
|---|---|---|---|
| V-01 | 9.8 | 8.8 | El PDF asume `PR:N`; en el código `GET /api/v1/vehicles` exige una sesión válida (cualquier rol semilla) → `PR:L` |
| V-04 | 8.6 | 7.7 | El PDF asume `PR:N`; la importación XML exige sesión → `PR:L`. Se mantiene `S:C` porque `XmlUrlResolver` permite además leer URLs internas (SSRF), y `C:H` por lectura de archivos |
| V-06 | 7.5 | 6.5 | El PDF asume `PR:N`; la descarga de reportes exige sesión → `PR:L` |
| V-08 | 7.5 | 6.5 | El PDF asume `PR:N`; la lectura de la ficha del conductor exige sesión → `PR:L` |
| V-10 | 9.0 | 8.6 | El PDF asume impacto de integridad/disponibilidad; el servicio FleetPay del laboratorio solo expone lectura del resumen de pagos (`C:H`, `I:N`, `A:N`), con `S:C` porque la credencial pertenece a otro servicio |

### Cadena de ataque (sin efecto en los puntajes individuales)

En `FleetSec.Api.Vulnerable`, V-02 permite forjar un token `alg:none` con el rol que se quiera. Encadenado
con V-02, cualquier endpoint autenticado queda alcanzable sin credenciales y la exposición conjunta sería:

`V-02 (forjar token admin) → V-01 (SQLi sin sesión real) / V-04 (XXE) / V-06 (path traversal) / V-08 (PII en logs) / V-05 (mass assignment como supervisor) / V-09 (IDOR de cualquier conductor)`

La cadena se documenta como escenario de explotación (y es la razón por la que V-02 es 9.1 CRITICAL),
pero cada hallazgo conserva su puntuación independiente. La remediación de V-02 (validación HS256 con
firma, issuer, audience, lifetime y algoritmo permitido) corta la cadena completa.

---

## V-01 — SQL Injection (CWE-89) · 8.8 HIGH (PDF ref 9.8)

- **Superficie:** `GET /api/v1/vehicles?plate=<payload>` (autenticado, sesión `driver`).
- **PoC:** `poc/v01_sqli.py`. Payload `' UNION SELECT id, username, role, 0, 'leak' FROM users -- ` en
  el parámetro GET `plate`.
- **Vulnerable:** `WHERE plate LIKE '%{plate}%'` concatenado; el UNION devuelve la tabla `users`
  (usuarios y roles en los campos `plate`/`model`).
- **Remediación (Secure):** validación de placa `^[A-Z0-9-]{3,10}$` (400 `invalid_plate`) y consulta
  parametrizada `WHERE plate LIKE @pattern`.
- **Doble prueba:** ataque → `400 invalid_plate`; flujo legítimo → `plate=FLT001` devuelve exactamente
  el vehículo `FLT001` (`legit-flows`).
- **Ley 1581:** lectura no autorizada de datos de conductores y usuarios.

## V-02 — Broken Authentication / JWT `alg:none` (CWE-345) · 9.1 CRITICAL (PDF ref 9.1)

- **Superficie:** cualquier endpoint autenticado; demostrado en `GET /api/v1/auth/me`.
- **PoC:** `poc/v02_jwt_alg_none.py`. Header `{"alg":"none","typ":"JWT"}`, payload
  `sub=3, username=admin.demo, role=admin`, firma vacía.
- **Vulnerable:** el validador propio acepta `alg:none` sin verificar firma; `/auth/me` responde `200`
  con la sesión de administrador forjada.
- **Remediación (Secure):** `AddJwtBearer` con issuer `fleetsec`, audience `fleetsec-api`, lifetime,
  `ValidAlgorithms = ["HS256"]`, `ClockSkew = Zero`, `MapInboundClaims = false`, 401 JSON
  `unauthenticated`. La clave de firma es **obligatoria y externa**: Secure rechaza arrancar sin
  `JWT_SIGNING_KEY(_FILE)`, con menos de 256 bits de material (medidos en bytes) o con una clave
  conocida/de desarrollo (`JwtKey.cs`; pruebas de arranque en `poc/tests/secure_startup.py`).
- **Doble prueba:** ataque → `401`; flujo legítimo → login semilla emite token y `/auth/me` devuelve la
  sesión propia.

## V-03 — SSRF (CWE-918) · 8.8 HIGH (PDF ref 8.8)

- **Superficie:** `GET /api/v1/diagnostics/fetch?url=<url>` (autenticado).
- **PoC:** `poc/v03_ssrf.py`. Objetivo interno
  `http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role`
  (en AWS equivale a `http://169.254.169.254/latest/meta-data/...`).
- **Vulnerable:** el servidor consulta la URL interna y devuelve credenciales ficticias del rol.
- **Remediación (Secure):** `DiagnosticsClient`: URL absoluta http/https, host en `DIAG_ALLOWED_HOSTS`
  (`diag-sim`), rechazo de IP literal/localhost/link-local y **sin seguir redirecciones de forma
  automática** (`AllowAutoRedirect = false`): cada `Location` se resuelve y se vuelve a validar contra
  la misma allowlist (máx. 2 saltos). Cualquier salto no permitido → `400 url_not_allowed`. Los fallos
  de transporte devuelven `502 {"error":"fetch_failed"}` sin mensajes internos.
- **Doble prueba:** ataque directo → `400`; redirección desde el host permitido hacia `metadata-sim`,
  loopback, IP privadas, link-local, host externo, `file://`, `gopher://` → `400` y nunca se sigue;
  redirección permitida (`diag-sim` → `/status`) → `200`; flujo legítimo → `200 {"status":"ok"}`.
  Pruebas: `poc/tests/regression_ssrf_redirects.py` + `DiagnosticsClientTests` (xunit).

## V-04 — XXE (CWE-611) · 7.7 HIGH (PDF ref 8.6)

- **Superficie:** `POST /api/v1/telemetry/import` con cuerpo XML (autenticado).
- **PoC:** `poc/v04_xxe.py`. `<!ENTITY xxe SYSTEM "file:///app/Fixtures/canary.txt">` en `<plate>`.
- **Vulnerable:** `XmlDocument` con `XmlResolver = new XmlUrlResolver()`; la entidad se expande y el
  contenido del archivo (`FLEETSEC-CANARY-7d41c9e0`) aparece en `plate`.
- **Remediación (Secure):** `XmlReader.Create` con `DtdProcessing.Prohibit` y `XmlResolver = null`;
  400 `invalid_xml`.
- **Doble prueba:** ataque → `400 invalid_xml`; flujo legítimo → XML sin DTD importa `speed=88`.

## V-05 — Mass Assignment (CWE-915) · 8.1 HIGH (PDF ref 8.1)

- **Superficie:** `POST /api/v1/users` (supervisor o admin).
- **PoC:** `poc/v05_mass_assignment.py`. `"role":"admin"` en el body + `GET /api/v1/admin/users`.
- **Vulnerable:** el binding acepta `role`; el usuario nace `admin` y accede a `/admin/users`.
- **Remediación (Secure):** si el body trae `role` → `400 role_not_assignable`; el rol se fuerza a
  `driver`.
- **Doble prueba:** ataque → `400`; flujo legítimo → `201` con `role=driver` y login OK.

## V-06 — Path Traversal (CWE-22) · 6.5 MEDIUM (PDF ref 7.5)

- **Superficie:** `GET /api/v1/reports/download?file=<nombre>` (autenticado).
- **PoC:** `poc/v06_path_traversal.py`. `file=../../../../etc/passwd`.
- **Vulnerable:** `Path.Combine(reportsDir, file)` sin sanitizar; responde `200` con `/etc/passwd`.
- **Remediación (Secure):** allowlist `^[a-z0-9][a-z0-9-]*\.csv$` y contención con `Path.GetFullPath`
  + prefijo del directorio de reportes; `400 invalid_file`.
- **Doble prueba:** ataque → `400`; flujo legítimo → `fleet-summary-2026-12.csv` devuelve el CSV.

## V-07 — Missing Rate Limiting (CWE-307) · 7.5 HIGH (PDF ref 7.5)

- **Superficie:** `POST /api/v1/auth/login` (anónimo).
- **PoC:** `poc/v07_rate_limit.py`. 8 intentos fallidos contra `probe.lockout`.
- **Vulnerable:** `8/8` intentos responden `401`; no hay throttling.
- **Remediación (Secure):** limitación progresiva en tres capas independientes sobre la interfaz
  `IRateLimitStore` (`RateLimiting/`): **volumen global**, **por IP** y **por IP + cuenta** (clave de
  cuenta = hash corto del usuario). Los bloqueos son temporales y crecen con los strikes
  (`AUTH_BLOCK_INITIAL_SECONDS * 2^(n-1)`, tope `AUTH_BLOCK_MAX_SECONDS`), los strikes decaen tras un
  periodo de calma y el estado expira (TTL). Dos implementaciones: `InMemoryRateLimitStore` (acotada por
  `AUTH_MEMORY_MAX_ENTRIES`, con barrido y desalojo de lo que expira primero) para el laboratorio y
  `DynamoDbRateLimitStore` (tabla con `pk`, atributo `ttl` y escrituras condicionales) para AWS.
  Respuesta idéntica para usuario existente e inexistente (`429 too_many_attempts` + `Retry-After`), y
  el login inválido verifica un hash dummy para no filtrar la existencia por tiempo. La regla de rate
  limit del WAF (bloque 4) es una capa complementaria en el borde, no un sustituto.
- **Doble prueba:** ataque → `401×5` y luego `429`; contraseña correcta bloqueada durante la ventana;
  flujo legítimo → login de `supervisor.demo` responde `200` y tras expirar la ventana el login
  legítimo vuelve a funcionar (`poc/tests/regression_rate_limit.py` + `RateLimitTests`).
- **Estado compartido:** dos réplicas de Secure contra DynamoDB Local comparten los contadores
  (probado en `poc/tests/regression_rate_limit.py` y `DynamoDbRateLimitStoreTests`).

## V-08 — Logging de PII (CWE-359 / Ley 1581) · 6.5 MEDIUM (PDF ref 7.5)

- **Superficie:** logs JSON (`LogLevel` TRACE..ERROR) en `GET /api/v1/drivers/{id}`.
- **PoC:** `poc/v08_pii_logging.py` sobre los logs reales del contenedor.
- **Vulnerable:** los cinco niveles (`TRACE, DEBUG, INFO, WARN, ERROR`) contienen nombre, documento,
  correo y teléfono en texto plano, incluida la excepción simulada del nivel ERROR.
- **Remediación (Secure):** `LogDriverAccess` registra **solo** el identificador no sensible
  `driver_id` en los cinco niveles (y la excepción simulada también solo lleva `driver_id`); nunca se
  arman mensajes con datos personales. La redacción (`PiiRedactingLoggerProvider`) queda como
  **respaldo**, ampliada para redactar también *scopes* (estructurados y de texto) además de mensajes y
  excepciones, con pruebas unitarias en `PiiLoggingTests` (5 niveles, excepción, scopes) y prueba de
  regresión sobre los logs reales (`poc/tests/regression_logging.py`).
- **Doble prueba:** Secure no expone PII en ningún nivel y registra `driver_id` en los 5; Vulnerable
  sigue filtrando PII en los 5 (contraste); flujo legítimo → la respuesta de la API conserva los datos
  del propio conductor.

## V-09 — IDOR (CWE-639) · 6.5 MEDIUM (PDF ref 6.5)

- **Superficie:** `GET /api/v1/drivers/{id}` (autenticado).
- **PoC:** `poc/v09_idor.py`. Sesión de `conductor.demo` (driver 1) pide `/drivers/2`.
- **Vulnerable:** devuelve `200` con la ficha de otro conductor.
- **Remediación (Secure):** si el rol es `driver`, el `sub` debe coincidir con el `id`; si no, `403`.
- **Doble prueba:** ataque → `403`; flujo legítimo → conductor lee su propia ficha; admin lista usuarios.

## V-10 — Hardcoded Credentials (CWE-798) · 8.6 HIGH (PDF ref 9.0)

- **Superficie:** código fuente público (`src/FleetSec.Api.Vulnerable/FleetPay.cs`) y `fleetpay-sim`.
- **PoC:** `poc/v10_hardcoded_credentials.py`: extrae la credencial sintética del repositorio y la usa
  contra el servicio simulado.
- **Vulnerable:** credencial embebida; la clave extraída del repo es aceptada por `fleetpay-sim`.
- **Remediación (Secure):** `FLEETPAY_API_KEY` o `FLEETPAY_API_KEY_FILE` por entorno; sin literal en
  `src/FleetSec.Api.Secure`; si falta → `500 fleetpay_not_configured`.
- **Doble prueba:** ataque → sin literal recuperable del código de Secure; flujo legítimo →
  `/api/v1/fleet/payments` responde `200` con la key del entorno.
- **Escáneres:** Gitleaks detecta el valor sin configuración (`generic-api-key`, entropía 4.12, exit 1);
  la **única** excepción (`.gitleaks.toml`) está anclada al valor exacto con razón, fecha 2026-12-24 y
  responsable Kevin Avilez (con la excepción: exit 0; un valor distinto sigue detectándose: exit 1).
  **Push protection (solo lo verificado):** el repositorio tiene
  `secret_scanning_push_protection: enabled` (consultado por API) y el push de la rama fue aceptado.
  No se afirma nada más allá de eso: no se verificó si GitHub inspeccionó o no el valor.
- **Laboratorio:** el compose no escribe el valor en ningún archivo del repo: el servicio
  `secrets-init` lo deriva en tiempo de ejecución del código vulnerable y lo guarda en un volumen
  Docker efímero.

## V-11 — CORS mal configurado (CWE-942) · 3.1 LOW (bonus)

- **PoC:** `poc/v11_cors.py`. `Origin: https://evil.example`.
- **Vulnerable:** refleja el origen desconocido con `Access-Control-Allow-Credentials: true`.
- **Remediación (Secure):** allowlist `CORS_ALLOWED_ORIGINS`; solo el origen permitido recibe
  cabeceras CORS.
- **Doble prueba:** ataque → sin `Access-Control-Allow-Origin`; flujo legítimo → origen permitido con
  `Access-Control-Allow-Origin` y credenciales.

## V-12 — Cabeceras de seguridad ausentes (CWE-693) · 4.3 MEDIUM (bonus)

- **PoC:** `poc/v12_security_headers.py`. `GET /api/v1/health` sin cabeceras.
- **Vulnerable:** faltan HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy` y revela `Server: Kestrel`.
- **Remediación (Secure):** middleware con las seis cabeceras en toda respuesta, `Cache-Control:
  no-store` y `AddServerHeader = false`.
- **Doble prueba:** ataque → todas presentes y sin `Server`; flujo legítimo → endpoints sin cambios.

## V-13 — Open Redirect (CWE-601) · 6.1 MEDIUM (bonus)

- **PoC:** `poc/v13_open_redirect.py`. `next=https://evil.example/phish`.
- **Vulnerable:** `302 Location: https://evil.example/phish`.
- **Remediación (Secure):** `RedirectGuard.IsSafeLocal`: decodifica hasta dos niveles, rechaza
  backslashes (`/\evil.example`), `//` y `///`, separadores/caracteres de control codificados
  (`%5c`, `%2f`, `%09`), segmentos `.`/`..`, cualquier `:` (esquemas como `javascript:`), URLs
  absolutas y variantes doblemente codificadas; solo acepta rutas locales que empiezan con `/`.
- **Doble prueba:** 19 variantes de bypass rechazadas (`poc/tests/regression_redirects.py`) y rutas
  internas legítimas con `302` (`/api/v1/health`, `/fleet/vehicles/FLT001`, query, default `/`).
