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
| V-04 | XXE (CWE-611) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 8.6 |
| V-05 | Mass Assignment (CWE-915) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 HIGH | 8.1 |
| V-06 | Path Traversal (CWE-22) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 7.5 |
| V-07 | Missing Rate Limiting (CWE-307) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 HIGH | 7.5 |
| V-08 | Logging de PII (CWE-359 / Ley 1581) | A09 Logging Failures | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 7.5 |
| V-09 | IDOR (CWE-639) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 MEDIUM | 6.5 |
| V-10 | Hardcoded Credentials (CWE-798) | A07 Auth Failures | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | 8.6 HIGH | 9.0 |
| V-11 | CORS mal configurado (CWE-942) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 MEDIUM | bonus |
| V-12 | Cabeceras de seguridad ausentes (CWE-693) | A05 Misconfiguration | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 MEDIUM | bonus |
| V-13 | Open Redirect (CWE-601) | A01 Broken Access Control | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 MEDIUM | bonus |

### Diferencias con la referencia del PDF

| ID | PDF | Independiente | Por qué difiere |
|---|---|---|---|
| V-01 | 9.8 | 8.8 | El PDF asume `PR:N`; en el código `GET /api/v1/vehicles` exige una sesión válida (cualquier rol semilla) → `PR:L` |
| V-04 | 8.6 | 6.5 | El PDF asume `PR:N` y `S:C`. La importación exige sesión → `PR:L`; el archivo demostrado por el PoC es `Fixtures/canary.txt`, que pertenece y es controlado por la propia app (`FleetSec.Api.Vulnerable`), así que el alcance es `S:U`, no `S:C`. `C:H` por lectura de archivo; sin impacto de integridad/disponibilidad |
| V-06 | 7.5 | 6.5 | El PDF asume `PR:N`; la descarga de reportes exige sesión → `PR:L` |
| V-08 | 7.5 | 6.5 | El PDF asume `PR:N`; la lectura de la ficha del conductor exige sesión → `PR:L` |
| V-10 | 9.0 | 8.6 | El PDF asume impacto de integridad/disponibilidad; el servicio FleetPay del laboratorio solo expone lectura del resumen de pagos (`C:H`, `I:N`, `A:N`). `S:C` se sostiene por la frontera de confianza con FleetPay como proveedor externo con autoridad propia sobre sus recursos de payout, no por cambiar de contenedor |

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
  (`diag-sim`) y rechazo de IP literal/localhost/allowlist laxa. En **cada salto** (máx. 2) se
  resuelven **todos** los registros A y AAAA y se rechaza el salto si cualquiera está en loopback,
  RFC1918, link-local, CGNAT (`100.64/10`), multicast, no especificada (`0/8`, `::`), ULA IPv6
  (`fc00::/7`, incluido `fd00:ec2::254`), metadatos (`169.254.169.254`) o es un IPv4 mapeado en IPv6
  equivalente a una de esas redes. La conexión usa **exactamente la IP validada** de ese salto
  mediante `SocketsHttpHandler.ConnectCallback` (sin volver a resolver DNS al conectar), manteniendo
  el hostname original para `Host`, SNI y TLS; `AllowAutoRedirect = false` y cada `Location` se
  resuelve contra la URL actual y se vuelve a validar con la misma política. Cualquier salto no
  permitido → `400 url_not_allowed`; fallos de transporte → `502 {"error":"fetch_failed"}` sin
  mensajes internos. En el laboratorio la red usa `203.0.113.0/24` (**TEST-NET-3 / RFC 5737, reservado
  para documentación, NO es internet público**) como red sintética de prueba; permite `diag-sim` sin
  tocar las redes bloqueadas por la política, pero no representa un host público real. Además, la
  zona vulnerable está aislada en su propia red: su SSRF ni siquiera alcanza al broker ni a Secure
  (falla en red/DNS; ver `evidence/isolation-zones.txt`), y no tiene ruta por defecto al anfitrión:
  `host.docker.internal` y los gateways fallan también en sus puertos publicados de fleetsec
  (`evidence/host-isolation.txt`), mientras que Secure rechaza el broker por la política SSRF de la
  app (`400`) además de estar aislado de la zona vulnerable.
- **Doble prueba:** ataque directo → `400`; redirección desde el host permitido hacia `metadata-sim`,
  loopback, IP privadas, link-local, host externo, `file://`, `gopher://` → `400` y nunca se sigue;
  redirección permitida (`diag-sim` → `/status`) → `200`; flujo legítimo → `200 {"status":"ok"}`.
  Pruebas: `poc/tests/regression_ssrf_redirects.py` + `DiagnosticsClientTests` (xunit, incluye
  rebinding: IP pública al validar y privada si se intentara una segunda resolución → nunca conecta a
  la privada) + `poc/tests/regression_ssrf_redirects.py`.

## V-04 — XXE (CWE-611) · 6.5 MEDIUM (PDF ref 8.6)

- **Superficie:** `POST /api/v1/telemetry/import` con cuerpo XML (autenticado).
- **PoC:** `poc/v04_xxe.py`. `<!ENTITY xxe SYSTEM "file:///app/Fixtures/canary.txt">` en `<plate>`.
- **Archivo leído y autoridad:** el PoC lee `/app/Fixtures/canary.txt` (`FLEETSEC-CANARY-7d41c9e0`),
  un fixture que se publica dentro de la imagen y **es controlado por la propia aplicación**
  (`FleetSec.Api.Vulnerable`). El recurso afectado está bajo la misma autoridad de seguridad de la
  app, por lo que el alcance es **`S:U`** (no `S:C`) y el puntaje independiente es **6.5** con `PR:L`
  (`C:H`, `I:N`, `A:N`).
- **Vulnerable:** `XmlDocument` con `XmlResolver = new XmlUrlResolver()`; la entidad se expande y el
  contenido del archivo aparece en `plate`.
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
- **Remediación (Secure):** limitación progresiva y temporal en capas independientes sobre
  `IRateLimitStore` (`RateLimiting/`): **por IP**, **por IP + cuenta** y **por cuenta entre todas las
  IPs** (capa agregada para ataques distribuidos contra una cuenta). La clave de cuenta es el nombre
  normalizado (trim + NFKC + minúscula invariante) protegido con **HMAC-SHA256** con una clave
  separada de la JWT (`AUTH_ACCOUNT_HMAC_KEY(_FILE/_URL)`, >= 256 bits); nunca se guarda ni registra
  el nombre en claro. Los bloqueos son temporales, crecen con los strikes (`AUTH_BLOCK_INITIAL_SECONDS
  * 2^(n-1)`) con tope `AUTH_BLOCK_MAX_SECONDS`, los strikes decaen tras un periodo de calma y la
  expiración lógica usa las marcas de tiempo del estado (independiente de que el TTL ya haya borrado
  el ítem). Dos implementaciones: `InMemoryRateLimitStore` (acotada por `AUTH_MEMORY_MAX_ENTRIES`) y
  `DynamoDbRateLimitStore` (tabla con `pk`, atributo `ttl` y escrituras condicionales atómicas) para
  AWS, compartida entre réplicas. La capa de **volumen global** es solo **detección, métrica y
  alerta** (`GlobalAttemptMonitor`): contador local acotado por réplica, sin escritura en un ítem
  compartido que se vuelva punto caliente y **nunca rechaza** un login; al superar el umbral emite una
  línea estructurada `auth.global_volume threshold_exceeded ... action=detect_only` para la métrica y
  alarma (CloudWatch), y otro usuario legítimo sigue pudiendo entrar. Respuesta idéntica para usuario
  existente e inexistente (`401 invalid_credentials` / `429 too_many_attempts` + `Retry-After`), con
  hash dummy para no filtrar existencia por tiempo. La regla de rate limit por IP del WAF (bloque 4)
  es complementaria en el borde y **no detiene un ataque distribuido** (muchas IPs contra una misma
  cuenta); para eso está la capa por cuenta.
- **Doble prueba:** ataque → `401` hasta el límite y luego `429`; contraseña correcta bloqueada
  durante la ventana; flujo legítimo → login de `supervisor.demo` responde `200`; superar el umbral
  global no impide el login de otro usuario legítimo; muchas IPs contra una cuenta se frenan por la
  capa de cuenta y otra cuenta sigue funcionando; tras expirar el bloqueo el usuario legítimo se
  recupera (`poc/tests/regression_rate_limit.py` + `RateLimitTests`).
- **Estado compartido:** dos réplicas contra DynamoDB Local comparten tanto IP+cuenta como cuenta
  (probado en `poc/tests/regression_rate_limit.py` y `DynamoDbRateLimitStoreTests`).
- **Degradación controlada ante falla de DynamoDB (corrección V-07):** antes una caída del almacén
  compartido subía como `500 internal_error` y bloqueaba todos los logins. Ahora
  `DegradingRateLimitStore` (decorador de `IRateLimitStore`; el login no conoce DynamoDB) clasifica
  fallas **transitorias** (red, timeout, throttling tras reintentos, 5xx) y **permanentes**
  (permisos/configuración). Las transitorias abren un circuito por réplica con timeouts cortos
  (`AUTH_DYNAMO_TIMEOUT_MS` por defecto 3000 ms, `AUTH_DYNAMO_MAX_RETRIES` 1,
  `AUTH_DYNAMO_BREAKER_SECONDS` 30 s) y usan `InMemoryRateLimitStore` acotada con las mismas capas
  IP, IP+cuenta y cuenta; mientras está abierto no se consulta DynamoDB por petición y un único
  probe controlado comprueba la recuperación. La memoria local barre vencidos, nunca expulsa
  contadores con bloqueos activos ni no vencidos, y ante capacidad llena rechaza claves nuevas con
  `429` temporal 1–5 s y evento `auth.rate_limit.memory_saturated` (sin 500 y sin quedar abierto).
  Los contadores generados en degradación se conservan al recuperarse (superposición sobre DynamoDB
  hasta expirar o resetear). Eventos estructurados solo al cambiar de estado:
  `auth.rate_limit.degraded` y `auth.rate_limit.recovered` (motivos de baja cardinalidad, sin
  usuarios/contraseñas/tokens/PII); las fallas permanentes se registran como
  `auth.rate_limit.store_error ... action=fail_closed` y quedan visibles como 500 genérico sin
  ocultarse como caída. Un error de permisos o configuración es siempre permanente aunque envuelva
  una falla de red/E-S/timeout o venga dentro de un `AggregateException`; solo los errores de
  servicio transitorios o de transporte abren la degradación. El presupuesto de timeout cancela el
  token entregado al almacén compartido y, tras el enfriamiento, un único probe controlado compite
  correctamente bajo operaciones concurrentes. **Responsabilidades y mínimo privilegio:** Secure no
  crea ni modifica tablas ni TTL; solo usa `GetItem`, `PutItem` y `DeleteItem` sobre la tabla
  configurada (`dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:DeleteItem` sobre su ARN en AWS,
  sin `dynamodb:*` ni administración; Terraform/IAM queda pendiente del bloque 4). El laboratorio
  crea la tabla y el TTL con el inicializador idempotente `FleetSec.DynamoInit` antes de iniciar
  Secure, y la expiración lógica no depende del barrido asíncrono del TTL. **Salud vivo/listo:** el
  proceso expone `/api/v1/health/live` (siempre 200, sin DynamoDB) y `/api/v1/health/ready` (200
  ready/degraded en falla transitoria; 503 not_ready en error permanente o comprobación inicial
  incompleta), sin revelar infraestructura. El listo es un estado atómico independiente por
  operación DynamoDB (`read`/`write`/`delete`) con tickets que impiden que un resultado obsoleto pise
  uno nuevo: el éxito de una operación nunca recupera otra, un permanente persiste hasta que esa
  misma operación demuestre éxito y un transitorio no se vuelve permanente. Las comprobaciones
  llaman directamente a `GetItem`, `PutItem` y `DeleteItem` (una condición no cumplida prueba el
  permiso) con una clave reservada única por réplica/instancia, condiciones de propietario para no
  sobrescribir ni borrar elementos ajenos, acumulación acotada, limpieza explícita y TTL de respaldo;
  nunca tocan contadores reales. Mientras hay un fallo permanente se recompueban solo las
  operaciones afectadas, una a la vez por operación y réplica, con timeout, intervalo configurable
  `AUTH_DYNAMO_READINESS_INTERVAL_MS` (2000 ms por defecto, rango 500–30000 ms), backoff exponencial
  acotado a 30 s y jitter 50–100 %; al recuperarse cesan las comprobaciones extra. Solo se registran
  cambios de estado por operación con motivo normalizado, sin claves de prueba, tabla, PII ni
  excepciones completas. Compose espera el healthcheck real de DynamoDB Local (`ListTables`) y la
  finalización exitosa del inicializador antes de Secure; el ALB de AWS queda documentado como
  pendiente del bloque 5. El límite global sigue siendo solo detección/alerta.
  Pruebas: `RateLimitResilienceTests` (clasificación y degradación), `RateLimitOperationReadinessTests`
  (cliente simulado que deniega GetItem/PutItem/DeleteItem por separado, estado por operación,
  recuperación selectiva, claves reservadas/acotadas, condiciones, concurrencia/obsolescencia y
  backoff; integración real contra DynamoDB Local), `DynamoInitTests`,
  `DynamoDbRateLimitStoreTests` (expiración lógica con TTL vencido aún presente),
  `poc/tests/regression_rate_limit.py` y `poc/tests/regression_startup_readiness.py` (arranque en
  frío, inicializador idempotente, arranque con Dynamo caído, tabla inexistente no lista y regreso
  a lista sin reinicio). ADR-0008 documenta el diseño, comparación enterprise, números elegidos y
  el riesgo residual.
- **Riesgo residual aceptado:** un tercero que conozca o enumere un nombre de cuenta puede causar
  demoras temporales bloqueando esa cuenta con intentos fallidos desde muchas IPs; el daño está
  acotado por el tope de espera (`AUTH_BLOCK_MAX_SECONDS`), el decaimiento y la expiración, nunca hay
  bloqueo permanente, y la detección/alerta permite responder. El compromiso se acepta frente a
  permitir fuerza bruta distribuida ilimitada. **Durante una degradación de DynamoDB los límites son
  por réplica y no existe garantía distribuida** (cada réplica mantiene su propia memoria acotada y
  el estado degradado no se comparte ni se reconcilia entre réplicas); la ventana está acotada por
  el circuito y es observable por los eventos de degradación/recuperación.
- **Configuración AWS y cliente IP:** el detalle de proxies confiables, `ForwardedHeaders` acotado y
  la topología CloudFront → ALB → ECS (incluido el ALB público de respaldo) está en
  `docs/adr/0008-rate-limiting-and-client-ip.md`.

## V-08 — Logging de PII (CWE-359 / Ley 1581) · 6.5 MEDIUM (PDF ref 7.5)

- **Superficie:** logs JSON (`LogLevel` TRACE..ERROR) en `GET /api/v1/drivers/{id}`.
- **PoC:** `poc/v08_pii_logging.py` sobre los logs reales del contenedor.
- **Vulnerable:** los cinco niveles (`TRACE, DEBUG, INFO, WARN, ERROR`) contienen nombre, documento,
  correo y teléfono en texto plano, incluida la excepción simulada del nivel ERROR.
- **Remediación (Secure):** `LogDriverAccess` registra **solo** `driver_id` en los cinco niveles (y la
  excepción simulada también solo lleva `driver_id`); nunca se arman mensajes con datos personales.
  La redacción (`PiiRedactingLoggerProvider`) queda como **respaldo**, ampliada para redactar también
  *scopes* (estructurados y de texto) además de mensajes y excepciones, con pruebas unitarias en
  `PiiLoggingTests` (5 niveles, excepción, scopes) y prueba de regresión sobre los logs reales
  (`poc/tests/regression_logging.py`).
- **Ley 1581 — `driver_id` es dato personal pseudonimizado, no anonimizado:** aunque el log no lleva
  nombre, documento, correo ni teléfono, `driver_id` sigue siendo **dato personal** porque es
  vinculable a una persona a través de la tabla de conductores de la aplicación. El tratamiento se
  documenta así:
  - **Finalidad:** auditoría y trazabilidad de accesos a la ficha del conductor (`driver.access`).
  - **Prohibición:** los logs no deben registrar nombres, documentos, correos, teléfonos ni otros
    contactos ni datos personales directos; la redacción es un respaldo, no la única defensa.
  - **Acceso restringido:** solo personal autorizado de seguridad/auditoría con acceso controlado a
    los logs; no se exponen en respuestas HTTP ni en el repositorio.
  - **Protección:** transporte/cifrado en tránsito y reposo del destino de logs, control de acceso y
    retención configurada; el identificador se trata como pseudónimo.
  - **Retención y eliminación:** los logs se conservan solo por el periodo necesario para la
    finalidad de auditoría (política de retención definida) y se eliminan al vencer; a solicitud o
    al terminar la finalidad se borran conforme al procedimiento de eliminación de datos.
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
- **Remediación (Secure):** `FLEETPAY_API_KEY`, `FLEETPAY_API_KEY_FILE` o `FLEETPAY_API_KEY_URL`;
  sin literal en `src/FleetSec.Api.Secure`; si falta → `500 fleetpay_not_configured`.
- **Doble prueba:** ataque → sin literal recuperable del código de Secure; flujo legítimo →
  `/api/v1/fleet/payments` responde `200` con la key del broker/entorno.
- **Frontera de confianza y recursos afectados (sostiene `S:C`):** FleetPay es un **proveedor de
  pagos externo** con su propia autoridad de seguridad sobre sus recursos de payout, separada de la
  autoridad de la aplicación FleetSec. La credencial pertenece a la cuenta de FleetPay y se usa desde
  FleetSec cruzando esa frontera; un compromiso de FleetSec afecta recursos que no están bajo su
  alcance de seguridad. En el laboratorio la credencial permite leer `/v1/payouts/summary`
  (`period`, `payout_total_cop`, `currency` — `C:H`); no hay operaciones de escritura, reembolso ni
  disponibilidad expuestas en `fleetpay-sim` (`I:N`, `A:N`). En un proveedor real el alcance de la
  credencial sería los recursos de la cuenta de payout que permita su política; el puntaje se sostiene
  por la frontera de autoridad externa, no por el contenedor donde corre la simulación.
- **Escáneres:** Gitleaks detecta el valor sin configuración (`generic-api-key`, entropía 4.12, exit 1);
  la **única** excepción (`.gitleaks.toml`) está anclada al valor exacto con razón, fecha 2026-12-24 y
  responsable Kevin Avilez (con la excepción: exit 0; un valor distinto sigue detectándose: exit 1).
  **Push protection (solo lo verificado):** el repositorio tiene
  `secret_scanning_push_protection: enabled` (consultado por API) y el push de la rama fue aceptado.
  No se afirma nada más allá de eso: no se verificó si GitHub inspeccionó o no el valor.
- **Laboratorio:** el compose no escribe el valor en ningún archivo, volumen Docker ni variable de
  entorno de contenedor. La credencial sintética de V-10 vive solo en `FleetSec.Api.Vulnerable/FleetPay.cs`
  y la usa el `fleetpay-sim` de la **zona vulnerable** (derivada en memoria de ese fuente); el
  `fleetpay-sim` de la **zona segura** recibe del `secrets-broker` una credencial aleatoria
  independiente (generada en el broker, que no contiene ni el fuente vulnerable ni su literal). Las
  zonas no comparten red y las cargas viven en redes internas sin ruta al anfitrión; solo proxies de
  borde de mapa fijo publican los puertos mínimos en `127.0.0.1` (`evidence/host-isolation.txt`). El
  broker exige certificado cliente con cadena válida contra su CA en memoria (enrolamiento por CSR
  desde IP estática, clave privada del consumidor solo en el consumidor y clave privada de la CA
  nunca expuesta), identidad por consumidor y mapa explícito denegado por defecto, por lo que un
  contenedor no autorizado que se presenta como `secure` no obtiene JWT ni HMAC; tras
  `docker compose down` no quedan contenedores, volúmenes ni archivos con secretos. Pruebas:
  `evidence/isolation-zones.txt`, `evidence/host-isolation.txt`, `evidence/v10-zones.txt` y
  `evidence/lab-setup-check.txt`.

## V-11 — CORS mal configurado (CWE-942) · 4.3 MEDIUM (bonus)

- **PoC:** `poc/v11_cors.py`. `Origin: https://evil.example`.
- **Vulnerable:** refleja el origen desconocido con `Access-Control-Allow-Credentials: true`.
- **Remediación (Secure):** allowlist `CORS_ALLOWED_ORIGINS`; solo el origen permitido recibe
  cabeceras CORS.
- **Vector y alcance:** la visita de la víctima a la página maliciosa ya está en `UI:R`; no se exige
  una condición adicional de ataque → `AC:L`. El alcance se justifica aparte: el recurso afectado es la
  respuesta de la víctima desde la API de FleetSec, que sigue bajo la autoridad de seguridad de
  FleetSec; que el origen atacante sea distinto no cambia el Scope por sí solo → `S:U`. Con
  `C:L/I:N/A:N` el puntaje independiente es **4.3** (antes 3.1 con `AC:H`).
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
