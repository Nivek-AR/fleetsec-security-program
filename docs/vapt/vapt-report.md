---
title: "Informe VAPT — FleetSec"
subtitle: "Evaluación de vulnerabilidades y pruebas de penetración de la API FleetSec (V-01 a V-13)"
date: "31 de diciembre de 2026"
lang: es
header-includes:
  - \setlength{\emergencystretch}{3em}
  - \setlength{\tabcolsep}{4pt}
  - \pdfinfoomitdate=1
  - \pdftrailerid{}
---

# 1. Resumen ejecutivo

**Riesgo global: CRÍTICO.** La API FleetSec evaluada en el laboratorio presenta una combinación de
debilidades que permite a un atacante acceder a información y capacidades administrativas que no le
corresponden. El riesgo es crítico porque una sola falla de autenticación permite fabricar una sesión
de administrador sin conocer ninguna contraseña, y esa sesión abre el resto de la superficie
autenticada de la aplicación. En la corrida de evidencia, las 13 debilidades fueron explotadas contra
la build Vulnerable y las 13 fueron bloqueadas por la build Secure; además, los 23 flujos legítimos
siguieron funcionando en Secure.

**Top 3 hallazgos:**

1. **V-02 — Autenticación rota / JWT `alg:none` (9.1, Crítico).** Un atacante puede crear un token
   que dice ser administrador sin firma válida y entrar como si hubiera iniciado sesión. Es la
   debilidad de mayor puntuación y la que encadena la exposición de los demás endpoints autenticados.
2. **V-01 — Inyección SQL (8.8, Alto).** A través del buscador de vehículos, un usuario autenticado
   puede forzar consultas que devuelven datos de la tabla de usuarios (incluidos usuarios y roles).
3. **V-03 — SSRF (8.8, Alto).** El servidor puede ser obligado a consultar direcciones internas y
   devolver contenido de un servicio de metadatos simulado con credenciales ficticias. En AWS
   equivaldría a consultar el servicio de metadatos de instancia.

**Acción inmediata recomendada:** retirar `FleetSec.Api.Vulnerable` de cualquier entorno y usar
únicamente `FleetSec.Api.Secure` con su configuración segura (clave de firma JWT externa y robusta,
validación HS256, consultas parametrizadas, allowlist de red y URL, rate limiting, redacción de logs
y credenciales fuera del código). En paralelo, rotar toda credencial que haya estado expuesta y
revisar los accesos administrativos. El detalle técnico y la evidencia reproducible están en las
secciones 2 y 3; la remediación de cada hallazgo está implementada y validada en Secure.

\newpage

# 2. Fichas de hallazgos V-01 a V-13

Todos los datos, usuarios y credenciales del laboratorio son **ficticios** (`example.test`,
documentos `100000000X`, placas `FLT00X`). Los vectores CVSS v3.1 y las puntuaciones de esta sección
se verificaron con `python poc/verify_cvss.py`; la salida está en `evidence/cvss-validation.txt` y
coincide con `docs/findings.md`. La puntuación es **independiente** de cada hallazgo y se calcula
sobre el código real de `FleetSec.Api.Vulnerable`; cuando difiere de la referencia del PDF, la
diferencia se explica en la ficha. La cadena V-02 → endpoints autenticados se documenta como
escenario de explotación y no modifica los puntajes individuales.

**Nota sobre Ley 1581 de 2012.** Las citas de artículos se tomaron de las referencias verificadas de
`README.md` (sección 11) y de `docs/incident-response/ceo-summary.md`, contrastadas contra el texto
oficial de la Ley 1581 de 2012 consultado el 2026-12-30 en
<https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981>. El impacto legal de cada
ficha está **condicionado a que los datos afectados sean datos personales**; no se afirma que los
datos ficticios del laboratorio lo sean. La Ley no fija el plazo de reporte. Las referencias a
"art. 17 lit. n" y "art. 18 lit. k" corresponden a los deberes de informar a la autoridad de
protección de datos (responsable) y a la Superintendencia de Industria y Comercio (encargado) cuando
se presenten violaciones a los códigos de seguridad y existan riesgos en la administración de la
información de los Titulares.

## Resumen de puntuaciones CVSS v3.1

| ID | Debilidad (CWE) | OWASP Top 10 2021 | Puntuación | Ref. PDF |
|:-----|:------------------------------------|:-----------------------------|:------------------|:----------------|
| V-01 | SQL Injection (CWE-89) | A03 Injection | 8.8 HIGH | 9.8 |
| V-02 | JWT `alg:none` (CWE-345) | A07 Auth Failures | 9.1 CRITICAL | 9.1 |
| V-03 | SSRF (CWE-918) | A10 SSRF | 8.8 HIGH | 8.8 |
| V-04 | XXE (CWE-611) | A05 Misconfiguration | 6.5 MEDIUM | 8.6 |
| V-05 | Mass Assignment (CWE-915) | A01 Broken Access Control | 8.1 HIGH | 8.1 |
| V-06 | Path Traversal (CWE-22) | A01 Broken Access Control | 6.5 MEDIUM | 7.5 |
| V-07 | Missing Rate Limiting (CWE-307) | A07 Auth Failures | 7.5 HIGH | 7.5 |
| V-08 | Logging de PII (CWE-359) | A09 Logging Failures | 6.5 MEDIUM | 7.5 |
| V-09 | IDOR (CWE-639) | A01 Broken Access Control | 6.5 MEDIUM | 6.5 |
| V-10 | Hardcoded Credentials (CWE-798) | A07 Auth Failures | 8.6 HIGH | 9.0 |
| V-11 | CORS mal configurado (CWE-942) | A05 Misconfiguration | 4.3 MEDIUM | n/a (bonus) |
| V-12 | Cabeceras ausentes (CWE-693) | A05 Misconfiguration | 4.3 MEDIUM | n/a (bonus) |
| V-13 | Open Redirect (CWE-601) | A01 Broken Access Control | 6.1 MEDIUM | n/a (bonus) |

Vectores CVSS v3.1 completos (coinciden con `evidence/cvss-validation.txt` y
`docs/findings.md`):

| ID | Vector CVSS v3.1 |
|:------|:----------------------------------------------------------------------------------------------|
| V-01 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| V-02 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| V-03 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| V-04 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| V-05 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| V-06 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| V-07 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| V-08 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| V-09 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| V-10 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` |
| V-11 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| V-12 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| V-13 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |

---

## V-01 — SQL Injection

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` — **8.8 HIGH**.
- **OWASP Top 10 2021:** A03 Injection.
- **CWE-ID:** CWE-89.
- **Superficie y autenticación:** `GET /api/v1/vehicles?plate=<payload>`; requiere una sesión JWT
  válida (cualquier usuario semilla).
- **Diferencia con la referencia PDF:** el PDF asume `PR:N` (9.8); el código exige autenticación,
  por lo que el vector independiente usa `PR:L` y puntúa 8.8.
- **PoC funcional:** script `poc/v01_sqli.py`; comando
  `python poc/run_pocs.py --only V-01` (la matriz completa se regenera con
  `bash scripts/run-evidence.sh`). Payload:
  `' UNION SELECT id, username, role, 0, 'leak' FROM users -- ` en el parámetro `plate`.
  Evidencia `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (el UNION extrae las filas de
  `users`: `conductor.demo/driver`, `supervisor.demo/supervisor`, `admin.demo/admin`); Secure
  `BLOQUEADO` con `HTTP 400 {"error":"invalid_plate"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** lectura no autorizada
  de la tabla `users` (usuarios y roles) mediante UNION. **Integridad Alta (I:H):** el vector puntúa
  la capacidad de modificar datos o estructura mediante SQL arbitrario; el PoC demuestra lectura.
  **Disponibilidad Alta (A:H):** el vector puntúa el potencial de SQL destructivo sobre la base;
  el PoC no ejecuta borrado. La coherencia con el vector es `C:H/I:H/A:H`.
- **Impacto Ley 1581 (condicionado a que los datos afectados sean datos personales):** la lectura no
  autorizada de usuarios/conductores puede exponer datos personales. Aplican los principios de
  seguridad y confidencialidad (art. 4, literales g y h), los deberes de conservar la información
  bajo condiciones de seguridad para impedir consulta o acceso no autorizado (art. 17 lit. d y
  art. 18 lit. b) y el acceso solo a personas autorizadas (art. 18 lit. j). Si se configura
  violación de códigos de seguridad con riesgos sobre la información de los Titulares, aplican los
  deberes de reporte del art. 17 lit. n y del art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` valida la placa contra
  `^[A-Z0-9-]{3,10}$` y devuelve `400 invalid_plate` si no cumple; luego usa una consulta
  parametrizada `SELECT ... FROM vehicles WHERE plate LIKE @pattern` con
  `cmd.Parameters.AddWithValue("@pattern", "%" + plate + "%")`. El endpoint queda protegido con
  `RequireAuthorization`. Además, `SqlInjectionTelemetry.cs` registra telemetría estructurada de
  indicadores SQLi en `/api/v1` sin bloquear ni modificar la respuesta; sus pruebas están en
  `tests/FleetSec.Api.Secure.Tests/SqlInjectionTelemetryTests.cs`.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v01_sqli.py` vía
  `python poc/run_pocs.py --only V-01` responde `400 invalid_plate` en Secure y la matriz marca
  `PASS` (`evidence/poc-matrix.txt`); (2) flujo legítimo → OK: `python poc/tests/legit_flows.py`
  confirma `búsqueda de vehículo por placa legítima` (`plate=FLT001`) con `HTTP 200` y un solo
  vehículo `FLT001`, y `placa con formato inválido -> 400` (`evidence/legit-flows.txt`, 23/23).
  La suite .NET (`evidence/dotnet-test-secure.txt`, 251 pruebas) incluye las pruebas de telemetría
  SQLi.

## V-02 — Broken Authentication / JWT `alg:none`

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` — **9.1 CRITICAL**.
- **OWASP Top 10 2021:** A07 Identification and Authentication Failures (Auth Failures).
- **CWE-ID:** CWE-345.
- **Superficie y autenticación:** cualquier endpoint autenticado; el PoC lo demuestra en
  `GET /api/v1/auth/me`. No requiere sesión previa: el token `alg:none` es el propio ataque.
- **Diferencia con la referencia PDF:** coincide con la referencia (9.1).
- **PoC funcional:** script `poc/v02_jwt_alg_none.py`; comando
  `python poc/run_pocs.py --only V-02`. Construye el header `{"alg":"none","typ":"JWT"}`, payload
  `sub=3, username=admin.demo, role=admin` y firma vacía; lo envía como
  `Authorization: Bearer <token>`. Evidencia `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO`
  (`unsigned alg:none token forged the admin session: {'id': 3, 'username': 'admin.demo',
  'role': 'admin'}`); Secure `BLOQUEADO` con `HTTP 401 {"error":"unauthenticated"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** suplantación de la
  sesión de administrador y acceso a información protegida. **Integridad Alta (I:H):** el atacante
  puede actuar con privilegios administrativos (crear usuarios, modificar estado). **Disponibilidad
  Ninguna (A:N):** el vector no atribuye impacto de disponibilidad.
- **Impacto Ley 1581 (condicionado a que los datos afectados sean datos personales):** la sesión
  forjada permite acceso no autorizado a datos personales y operaciones administrativas. Aplican
  art. 4 literales g y h, art. 17 lit. d y art. 18 lit. b, y art. 18 lit. j (acceso solo a personas
  autorizadas). Si hay violación de códigos de seguridad con riesgos sobre datos de los Titulares,
  aplican art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` usa `AddJwtBearer` con
  `ValidAlgorithms = ["HS256"]`, `ValidateIssuer`/`ValidateAudience`/`ValidateLifetime`,
  issuer `fleetsec`, audience `fleetsec-api`, `ClockSkew = Zero` y `MapInboundClaims = false`; el
  challenge devuelve `401 {"error":"unauthenticated"}`. La clave de firma es obligatoria y externa:
  `JwtKey.cs` la lee de `JWT_SIGNING_KEY(_FILE/_URL)` con `SecretSource`, exige al menos 256 bits
  de material medidos en bytes, rechaza claves conocidas/de baja entropía y `Jwt.Configure` no
  tiene valor por defecto. `AccountKeyHasher.cs` exige una clave HMAC separada para las cuentas.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v02_jwt_alg_none.py` vía
  `python poc/run_pocs.py --only V-02` devuelve `401` en Secure (`evidence/poc-matrix.txt`);
  `python poc/tests/secure_startup.py` confirma `alg_none=401` y que Secure se niega a arrancar sin
  clave válida o con clave débil/conocida o igual a la HMAC (`evidence/secure-startup-jwt-key.txt`,
  9/9); `JwtKeyTests` (8 pruebas) valida las mismas reglas. (2) flujo legítimo → OK:
  `python poc/tests/legit_flows.py` confirma `login con usuario semilla ficticio` (`200 role=driver`)
  y `/auth/me` con la sesión propia (`200`, `conductor.demo`) (`evidence/legit-flows.txt`);
  `secure_startup.py` confirma arranque con clave de 32 bytes y `login=200`, `me=200`.

## V-03 — SSRF

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` — **8.8 HIGH**.
- **OWASP Top 10 2021:** A10 Server-Side Request Forgery (SSRF).
- **CWE-ID:** CWE-918.
- **Superficie y autenticación:** `GET /api/v1/diagnostics/fetch?url=<url>`; requiere sesión JWT.
- **Diferencia con la referencia PDF:** coincide con la referencia (8.8).
- **PoC funcional:** script `poc/v03_ssrf.py`; comando
  `python poc/run_pocs.py --only V-03`. Objetivo interno
  `http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role` (en AWS
  equivale a `http://169.254.169.254/latest/meta-data/...`). Evidencia `evidence/poc-matrix.txt`:
  Vulnerable `EXPLOTADO` (devuelve el contenido de credenciales ficticias del rol); Secure
  `BLOQUEADO` con `HTTP 400 {"error":"url_not_allowed"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** acceso desde el servidor
  a metadatos/servicios internos con credenciales o información sensible. **Integridad Alta (I:H):**
  el vector puntúa la capacidad de provocar peticiones internas con efecto de estado; el PoC
  demuestra lectura. **Disponibilidad Alta (A:H):** el vector puntúa el potencial de afectar
  servicios internos; el PoC no lo demuestra. Coherencia con `C:H/I:H/A:H`.
- **Impacto Ley 1581 (condicionado a que los recursos internos alcanzados contengan datos
  personales):** la consulta no autorizada a servicios internos podría exponer datos personales.
  Aplican art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, ante
  violación de códigos de seguridad con riesgos sobre los Titulares, art. 17 lit. n y
  art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/DiagnosticsClient.cs` exige URL
  absoluta `http`/`https`, host en `DIAG_ALLOWED_HOSTS` (`diag-sim`) y rechaza localhost, IPs
  literales y hosts no permitidos. En cada salto (máximo 2) resuelve **todos** los registros A y
  AAAA y rechaza si alguna dirección es loopback, RFC1918, link-local, CGNAT (`100.64/10`),
  multicast, no especificada, ULA IPv6 (`fc00::/7`, incluido `fd00:ec2::254`), metadatos
  (`169.254.169.254`) o IPv4 mapeada en IPv6 equivalente. `OutboundHttp.cs` (`PinnedIpTransport`)
  usa `SocketsHttpHandler.ConnectCallback` para conectar a la IP validada sin volver a resolver DNS,
  manteniendo el hostname original para Host/SNI/TLS, con `AllowAutoRedirect = false`; cada
  `Location` se resuelve contra la URL actual y se revalida. Resultado: `400 url_not_allowed`; los
  fallos de transporte devuelven `502 {"error":"fetch_failed"}` sin mensajes internos. El
  laboratorio aísla además la zona vulnerable en redes internas sin ruta al anfitrión ni a la zona
  segura.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v03_ssrf.py` vía
  `python poc/run_pocs.py --only V-03` da `400` en Secure y `PASS` en la matriz; el PoC de
  regresión `python poc/tests/regression_ssrf_redirects.py --json-output
  local/results/regression-ssrf.json` pasa 34/34 casos: redirects a metadata-sim, loopback, IPs
  privadas, link-local, IPv6 ULA/mapped, fleetpay interno, externo, esquemas `file://` y
  `gopher://`, etc. → `400`, y `502` genérico; evidencia
  `evidence/regression-ssrf-redirects-v03.txt`. `DiagnosticsClientTests.cs` incluye casos de
  rebinding DNS, todos los A/AAAA, IP fijada, validación por salto y transporte
  (`evidence/dotnet-test-secure.txt`, 251 pruebas). (2) flujo legítimo → OK:
  `python poc/tests/legit_flows.py` confirma `diagnóstico contra host permitido` `HTTP 200`
  (`evidence/legit-flows.txt`, 23/23); la regresión confirma redirección permitida `diag-sim ->
  /status` seguida con `200` y host permitido directo `200`; `evidence/isolation-zones.txt`
  (30/30) confirma que Secure rechaza broker/secure por política (`400`) y que `diag-sim`
  permitido responde `200`.

## V-04 — XXE

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — **6.5 MEDIUM**.
- **OWASP Top 10 2021:** A05 Security Misconfiguration.
- **CWE-ID:** CWE-611.
- **Superficie y autenticación:** `POST /api/v1/telemetry/import` con cuerpo XML; requiere sesión
  JWT.
- **Diferencia con la referencia PDF:** el PDF asume `PR:N` y `S:C` (8.6). La importación exige
  sesión (`PR:L`) y el archivo demostrado por el PoC es `Fixtures/canary.txt`, que pertenece y es
  controlado por la propia aplicación (`FleetSec.Api.Vulnerable`), por lo que el alcance es `S:U`;
  el resultado independiente es 6.5 con `C:H/I:N/A:N`.
- **PoC funcional:** script `poc/v04_xxe.py`; comando
  `python poc/run_pocs.py --only V-04`. Payload con
  `<!ENTITY xxe SYSTEM "file:///app/Fixtures/canary.txt">` en `<plate>`. Evidencia
  `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (`plate='FLEETSEC-CANARY-7d41c9e0'` leído de
  `/app/Fixtures/canary.txt`); Secure `BLOQUEADO` con `HTTP 400 {"error":"invalid_xml"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** lectura no autorizada
  de archivos del servidor (el PoC lee un fixture de la app). **Integridad Ninguna (I:N)** y
  **Disponibilidad Ninguna (A:N):** no hay impacto demostrado de modificación ni de servicio.
- **Impacto Ley 1581 (condicionado a que el archivo leído o el contenido accesible sea dato
  personal):** la expansión de entidades externas puede exponer archivos con datos personales.
  Aplican art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay
  violación de códigos de seguridad con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` crea
  `XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }`, un
  `XmlDocument { XmlResolver = null }` y carga con `XmlReader.Create(new StringReader(xml),
  settings)`; cualquier DTD o error de XML devuelve `400 invalid_xml` sin mensajes internos.
  `ApiTransportLimits.cs` aplica además un límite de 8192 bytes a los cuerpos en Secure.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v04_xxe.py` vía
  `python poc/run_pocs.py --only V-04` da `400 invalid_xml` en Secure (`evidence/poc-matrix.txt`);
  `python poc/tests/secure_hardening_check.py` verifica estáticamente `DtdProcessing.Prohibit +
  XmlResolver = null` y en runtime que el payload XXE devuelve `400` genérico sin contenido ni
  stack (`evidence/secure-hardening-check.txt`, 21/21). (2) flujo legítimo → OK:
  `python poc/tests/legit_flows.py` confirma `importación XML válida` con `HTTP 200`
  (`imported=true`, `plate=FLT001`, `speed=88`, `odometer=120350`) (`evidence/legit-flows.txt`,
  23/23). La prueba `TransportLimitsTests` valida el límite de 8192 bytes y `Server` deshabilitado
  (`evidence/dotnet-test-secure.txt`).

## V-05 — Mass Assignment

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` — **8.1 HIGH**.
- **OWASP Top 10 2021:** A01 Broken Access Control.
- **CWE-ID:** CWE-915.
- **Superficie y autenticación:** `POST /api/v1/users`; requiere sesión `supervisor` o `admin`.
- **Diferencia con la referencia PDF:** coincide con la referencia (8.1).
- **PoC funcional:** script `poc/v05_mass_assignment.py`; comando
  `python poc/run_pocs.py --only V-05`. Envía `"role":"admin"` en el body de creación y luego
  consulta `GET /api/v1/admin/users`. Evidencia `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO`
  (crea un usuario con rol `admin` y accede a `/api/v1/admin/users`); Secure `BLOQUEADO` con
  `HTTP 400 {"error":"role_not_assignable"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** el nuevo admin accede a
  la lista de usuarios y recursos administrativos. **Integridad Alta (I:H):** creación de cuentas
  con privilegios elevados y modificación del estado de acceso. **Disponibilidad Ninguna (A:N):**
  sin impacto de disponibilidad en el vector.
- **Impacto Ley 1581 (condicionado a que la información accesible tras la escalada sea dato
  personal):** la escalada de privilegios permite acceso no autorizado a información de usuarios y
  conductores. Aplican art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y,
  si hay violación con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` analiza el JSON con
  `JsonDocument` y rechaza cualquier propiedad `role` (comparación sin distinguir mayúsculas) con
  `400 role_not_assignable`; solo acepta `username`, `password` y `display_name` con tipos
  correctos y fuerza siempre `role = "driver"`. La base de datos aplica la restricción `UNIQUE` y
  el endpoint devuelve `409 username_taken` ante duplicados mediante `SqliteErrors`. El endpoint
  está protegido con `RequireAuthorization` y verificación de rol.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v05_mass_assignment.py` vía
  `python poc/run_pocs.py --only V-05` devuelve `400 role_not_assignable` en Secure
  (`evidence/poc-matrix.txt`); `legit_flows.py` confirma además `campo role en el body -> 400
  role_not_assignable`; `python poc/tests/regression_users_duplicate.py` pasa 6/6 y verifica
  `alta legítima -> 201 role=driver`, duplicados `409` y concurrencia `201=1/409=9`
  (`evidence/regression-users-duplicate.txt`). (2) flujo legítimo → OK: `legit_flows.py` confirma
  `supervisor crea usuario con rol forzado a driver` (`HTTP 201 role=driver login=200`) y
  `admin lista usuarios` (`200`) (`evidence/legit-flows.txt`, 23/23). `DbUserConflictTests.cs`
  cubre el conflicto UNIQUE en la suite .NET (`evidence/dotnet-test-secure.txt`).

## V-06 — Path Traversal

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — **6.5 MEDIUM**.
- **OWASP Top 10 2021:** A01 Broken Access Control.
- **CWE-ID:** CWE-22.
- **Superficie y autenticación:** `GET /api/v1/reports/download?file=<nombre>`; requiere sesión JWT.
- **Diferencia con la referencia PDF:** el PDF asume `PR:N` (7.5); la descarga exige sesión
  (`PR:L`), por lo que el resultado independiente es 6.5.
- **PoC funcional:** script `poc/v06_path_traversal.py`; comando
  `python poc/run_pocs.py --only V-06`. Payload `file=../../../../etc/passwd`. Evidencia
  `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (`200` con la lectura de `/etc/passwd`, entrada
  `root` presente); Secure `BLOQUEADO` con `HTTP 400 {"error":"invalid_file"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** lectura de archivos
  arbitrarios fuera del directorio de reportes. **Integridad Ninguna (I:N)** y **Disponibilidad
  Ninguna (A:N):** sin modificación ni impacto de servicio en el vector.
- **Impacto Ley 1581 (condicionado a que el archivo leído sea dato personal):** la lectura
  arbitraria de archivos podría exponer datos personales almacenados en el servidor. Aplican
  art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay violación con
  riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` valida el nombre contra
  la allowlist `^[a-z0-9][a-z0-9-]*\.csv$` y verifica la contención canónica: calcula
  `Path.GetFullPath(Path.Combine(reportsDir, file))` y exige que comience con el prefijo del
  directorio de reportes; si no cumple devuelve `400 invalid_file`. El endpoint usa
  `RequireAuthorization` y devuelve `404 not_found` si el CSV no existe.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v06_path_traversal.py` vía
  `python poc/run_pocs.py --only V-06` devuelve `400 invalid_file` en Secure
  (`evidence/poc-matrix.txt`). (2) flujo legítimo → OK: `python poc/tests/legit_flows.py` confirma
  `descarga de reporte legítimo` con `HTTP 200` y `bytes=163` (`evidence/legit-flows.txt`, 23/23).
  La matriz completa y la suite .NET (`evidence/dotnet-test-secure.txt`, 251 pruebas) validan los
  endpoints y controles de transporte.

## V-07 — Missing Rate Limiting

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` — **7.5 HIGH**.
- **OWASP Top 10 2021:** A07 Identification and Authentication Failures (Auth Failures).
- **CWE-ID:** CWE-307.
- **Superficie y autenticación:** `POST /api/v1/auth/login`; anónimo.
- **Diferencia con la referencia PDF:** coincide con la referencia (7.5).
- **PoC funcional:** script `poc/v07_rate_limit.py`; comando
  `python poc/run_pocs.py --only V-07`. Realiza 8 intentos fallidos contra `probe.lockout`.
  Evidencia `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (`8/8` intentos responden `401`, sin
  throttling); Secure `BLOQUEADO` (`401` hasta el límite y luego `429`; contraseña correcta
  bloqueada durante la ventana; login legítimo `supervisor.demo` responde `200`).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** fuerza bruta o
  credential stuffing ilimitado puede derivar en toma de cuenta y acceso a información.
  **Integridad Ninguna (I:N)** y **Disponibilidad Ninguna (A:N):** el vector no puntúa impacto de
  integridad ni disponibilidad; el bloqueo temporal de la cuenta atacada es una medida de defensa,
  no un impacto del hallazgo.
- **Impacto Ley 1581 (condicionado a que las cuentas atacadas contengan datos personales):** el
  acceso no autorizado por credenciales adivinadas puede exponer datos personales. Aplican art. 4
  literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay violación de códigos
  de seguridad con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/RateLimiting/` implementa límites
  progresivos y temporales en capas independientes sobre `IRateLimitStore`: **por IP**, **por IP +
  cuenta** y **por cuenta entre todas las IPs** (para ataques distribuidos). La clave de cuenta es
  el nombre normalizado con HMAC-SHA256 usando una clave separada de la JWT
  (`AUTH_ACCOUNT_HMAC_KEY(_FILE/_URL)`, >= 256 bits), nunca se guarda ni registra el nombre en
  claro. La implementación incluye `InMemoryRateLimitStore` (acotada por
  `AUTH_MEMORY_MAX_ENTRIES`) y `DynamoDbRateLimitStore` (tabla con `pk`, `ttl` y escrituras
  condicionales atómicas) para AWS, compartida entre réplicas; `DegradingRateLimitStore` clasifica
  fallos transitorios/permanentes, abre un circuito con fallback local acotado y conserva contadores
  degradados; `GlobalAttemptMonitor` es solo detección/métrica/alerta (`action=detect_only`) y nunca
  rechaza un login. Los bloqueos crecen con los strikes (`AUTH_BLOCK_INITIAL_SECONDS * 2^(n-1)`) con
  tope `AUTH_BLOCK_MAX_SECONDS`, decaen tras calma y usan expiración lógica; las respuestas son
  idénticas para usuario existente e inexistente (`401 invalid_credentials` / `429
  too_many_attempts` + `Retry-After`, con hash dummy PBKDF2 600.000 iteraciones).
  `ForwardedHeadersConfig.cs` usa el middleware estándar con proxies/redes explícitos y
  `ForwardLimit` acotado. El inicializador `FleetSec.DynamoInit` y las sondas `/api/v1/health/live`
  y `/api/v1/health/ready` cubren el arranque ordenado y la degradación controlada.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v07_rate_limit.py` vía
  `python poc/run_pocs.py --only V-07` evidencia `429` tras intentos fallidos y bloqueo de la
  contraseña correcta durante la ventana (`evidence/poc-matrix.txt`); `python
  poc/tests/regression_rate_limit.py --json-output local/results/regression-rate-limit.json` pasa
  42/42 (`evidence/regression-rate-limit-v07.txt`), incluyendo capas IP/IP+cuenta/cuenta HMAC,
  global detect-only, progresión/tope/expiración, dos réplicas con DynamoDB Local, degradación y
  recuperación, error permanente visible `500` y saturación de memoria `429`.
  `RateLimitTests`, `RateLimitResilienceTests`, `RateLimitOperationReadinessTests`,
  `DynamoDbRateLimitStoreTests`, `DynamoInitTests`, `AccountKeyHasherTests` y
  `ForwardedHeadersTests` se ejecutan en la suite .NET (`evidence/dotnet-test-secure.txt`, 251
  pruebas); `regression_startup_readiness.py` (6/6, `evidence/regression-startup-readiness.txt`) y
  `regression_client_ip.py` (4/4, `evidence/regression-client-ip.txt`) refuerzan el contrato.
  (2) flujo legítimo → OK: la matriz y `evidence/regression-rate-limit-v07.txt` confirman login
  legítimo `200` (`supervisor.demo`), otro usuario sigue entrando tras el umbral global, la cuenta
  atacada se recupera tras expirar el bloqueo y el login funciona durante la degradación de
  DynamoDB; `legit_flows.py` confirma `login con usuario semilla ficticio` `200` y contraseña
  incorrecta `401` (`evidence/legit-flows.txt`, 23/23).

## V-08 — Logging de PII (Ley 1581)

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — **6.5 MEDIUM**.
- **OWASP Top 10 2021:** A09 Security Logging and Monitoring Failures (Logging Failures).
- **CWE-ID:** CWE-359.
- **Superficie y autenticación:** logs JSON (`LogLevel` TRACE..ERROR) generados por
  `GET /api/v1/drivers/{id}`; requiere sesión JWT.
- **Diferencia con la referencia PDF:** el PDF asume `PR:N` (7.5); la lectura de la ficha del
  conductor exige sesión (`PR:L`), por lo que el resultado independiente es 6.5.
- **PoC funcional:** script `poc/v08_pii_logging.py`; comando
  `python poc/run_pocs.py --only V-08 --logs-vulnerable local/logs/vulnerable.log
  --logs-secure local/logs/secure.log`. Evidencia `evidence/poc-matrix.txt`: Vulnerable
  `EXPLOTADO` (nombre, documento, correo y teléfono en texto plano en los cinco niveles, incluida
  la excepción simulada del nivel ERROR); Secure `BLOQUEADO` (sin PII en ningún nivel; solo el
  identificador `driver_id=1` en 5/5 niveles).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** exposición de datos
  personales en logs accesibles a lectores de logs. **Integridad Ninguna (I:N)** y **Disponibilidad
  Ninguna (A:N):** sin impacto de modificación ni de servicio en el vector.
- **Impacto Ley 1581 (condicionado a que los datos afectados sean datos personales):** este
  hallazgo trata datos personales de conductores (nombre, documento, correo, teléfono). Aun cuando
  Secure registre solo `driver_id`, se documenta que **`driver_id` es dato personal
  pseudonimizado, no anonimizado**, porque es vinculable a una persona a través de la tabla de
  conductores. Tratamiento documentado en `docs/findings.md`: **finalidad** de auditoría y
  trazabilidad de accesos (`driver.access`); **prohibición** de registrar nombres, documentos,
  correos, teléfonos u otros datos personales directos (la redacción es respaldo, no la única
  defensa); **acceso restringido** a personal autorizado de seguridad/auditoría con acceso
  controlado a logs, sin exponerlos en respuestas HTTP ni en el repositorio; **protección**
  mediante cifrado en tránsito y reposo del destino de logs, control de acceso y retención
  configurada; **retención y eliminación** solo por el periodo necesario para la finalidad de
  auditoría y borrado al vencer o a solicitud. Aplican art. 4 literales g y h; art. 17 lit. d y
  art. 18 lit. b; art. 18 lit. j; y, si se configura violación de códigos de seguridad con riesgos
  sobre los Titulares, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure (incluye sanitizador y su prueba):**
  `src/FleetSec.Api.Secure/Program.cs` (`LogDriverAccess`) registra **solo** `driver_id` en los
  cinco niveles y en la excepción simulada; nunca arma mensajes con datos personales. Como
  **respaldo**, `src/FleetSec.Api.Secure/PiiLogging.cs` implementa el sanitizador
  `PiiRedactingLoggerProvider`/`PiiRedactingLogger` registrado en `Program.cs`, con
  `PiiRedactor` (patrones de `full_name`/`document`/`email`/`phone`/`plate`, correos, teléfonos y
  documentos) y `PiiSanitizer` (normalización de claves sensibles, valores estructurados,
  colecciones, objetos con `ToString`, scopes estructurados y de texto, y fallo cerrado con
  `[REDACTION_FAILED]`). Redacta mensajes, excepciones (sin conservar la excepción original) y
  scopes antes de entregar al logger interno; `PiiRedactingLoggerProvider` decora el logger JSON de
  consola. Pruebas del sanitizador: `tests/FleetSec.Api.Secure.Tests/PiiLoggingTests.cs` cubre los
  cinco niveles, excepción, scopes estructurados y de texto, variantes de claves, idempotencia,
  entradas nulas, no sobre-redacción y campos no sensibles legibles (`driver_id`); y
  `PiiJsonLoggingTests.cs` cubre el logger JSON de extremo a extremo (estado, mensaje, scopes,
  excepción, `ToString` que lanza, fallo de renderizado y paridad de formato seguro). La prueba de
  regresión sobre logs reales es `poc/tests/regression_logging.py`.
- **Doble prueba y tests:** (1) payload malicioso/contraste → rechazo/bloqueo:
  `poc/v08_pii_logging.py` vía `python poc/run_pocs.py --only V-08` y
  `python poc/tests/regression_logging.py --json-output local/results/regression-logging.json`
  pasa 12/12 (`evidence/regression-logging-v08.txt`): Secure registra `driver_id` en TRACE, DEBUG,
  INFO, WARN y ERROR sin PII, no construye payloads con PII, y Vulnerable sigue filtrando PII en los
  cinco niveles (contraste). `PiiLoggingTests` y `PiiJsonLoggingTests` se ejecutan en la suite .NET
  (`evidence/dotnet-test-secure.txt`, 251 pruebas). (2) flujo legítimo → OK:
  `python poc/tests/legit_flows.py` confirma `conductor lee su propia ficha` con `HTTP 200` y los
  datos propios del conductor (`evidence/legit-flows.txt`, 23/23); las pruebas del sanitizador
  confirman que `driver_id` sigue legible y que el formato seguro conserva la paridad con el logger
  estándar.

## V-09 — IDOR

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — **6.5 MEDIUM**.
- **OWASP Top 10 2021:** A01 Broken Access Control.
- **CWE-ID:** CWE-639.
- **Superficie y autenticación:** `GET /api/v1/drivers/{id}`; requiere sesión JWT.
- **Diferencia con la referencia PDF:** coincide con la referencia (6.5).
- **PoC funcional:** script `poc/v09_idor.py`; comando
  `python poc/run_pocs.py --only V-09`. Sesión de `conductor.demo` (driver 1) solicita
  `/api/v1/drivers/2`. Evidencia `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (devuelve la
  ficha del conductor 2); Secure `BLOQUEADO` con `HTTP 403 {"error":"forbidden"}`.
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** lectura de la ficha de
  otro conductor (nombre, documento, correo, teléfono). **Integridad Ninguna (I:N)** y
  **Disponibilidad Ninguna (A:N):** sin impacto en el vector.
- **Impacto Ley 1581 (condicionado a que la ficha del conductor contenga datos personales):** el
  IDOR permite a un conductor autenticado acceder a datos personales de otro titular. Aplican
  art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay violación de
  códigos de seguridad con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` verifica que si el rol
  es `driver`, el `sub` del JWT coincida con el `id` solicitado; en caso contrario devuelve
  `403 forbidden`. Los roles `supervisor` y `admin` pueden consultar cualquier ficha; cualquier
  otro rol recibe `403`. El endpoint usa `RequireAuthorization` y devuelve `404 not_found` si el
  conductor no existe.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v09_idor.py` vía
  `python poc/run_pocs.py --only V-09` devuelve `403 forbidden` en Secure
  (`evidence/poc-matrix.txt`). (2) flujo legítimo → OK: `python poc/tests/legit_flows.py` confirma
  `conductor lee su propia ficha` (`HTTP 200`, correo propio) y `conductor no lee ficha ajena ->
  403` (`evidence/legit-flows.txt`, 23/23). La suite .NET (`evidence/dotnet-test-secure.txt`, 251
  pruebas) cubre la autenticación y los endpoints relacionados.

## V-10 — Hardcoded Credentials

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` — **8.6 HIGH**.
- **OWASP Top 10 2021:** A07 Identification and Authentication Failures (Auth Failures).
- **CWE-ID:** CWE-798.
- **Superficie y autenticación:** código fuente público
  (`src/FleetSec.Api.Vulnerable/FleetPay.cs`) y servicio `fleetpay-sim`; no requiere sesión en la
  API: la credencial se extrae del repositorio público.
- **Diferencia con la referencia PDF:** el PDF asume impacto de integridad/disponibilidad (9.0); el
  servicio FleetPay del laboratorio solo expone lectura del resumen de pagos (`C:H`, `I:N`, `A:N`).
  `S:C` se sostiene por la frontera de confianza con FleetPay como proveedor externo con autoridad
  propia sobre sus recursos de payout, no por cambiar de contenedor; el resultado independiente es
  8.6.
- **PoC funcional:** script `poc/v10_hardcoded_credentials.py`; comando
  `python poc/run_pocs.py --only V-10`. Extrae la credencial sintética del repositorio y la usa
  contra `fleetpay-sim` de la zona vulnerable. Evidencia `evidence/poc-matrix.txt`: Vulnerable
  `EXPLOTADO` (credencial extraída de `src/FleetSec.Api.Vulnerable/FleetPay.cs` y aceptada por el
  sim de su zona); Secure `BLOQUEADO` (`no synthetic credential literal in FleetSec.Api.Secure
  source (33 files scanned)`).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Alta (C:H):** lectura no autorizada
  del resumen de pagos del proveedor externo (`period`, `payout_total_cop`, `currency`) con la
  credencial filtrada; el alcance es el proveedor (S:C). **Integridad Ninguna (I:N):** el servicio
  simulado no expone escritura, reembolso ni modificación. **Disponibilidad Ninguna (A:N):** sin
  operación de disponibilidad expuesta.
- **Impacto Ley 1581 (condicionado a que la información de pagos o los recursos del proveedor
  contengan datos personales):** la credencial embebida permite acceso no autorizado a recursos de
  FleetPay que podrían contener datos personales. Aplican art. 4 literales g y h; art. 17 lit. d y
  art. 18 lit. b; art. 18 lit. j; y, si se configura violación de códigos de seguridad con riesgos
  sobre los Titulares, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/FleetPay.cs` lee la credencial solo
  de `FLEETPAY_API_KEY`, `FLEETPAY_API_KEY_FILE` o `FLEETPAY_API_KEY_URL` mediante
  `SecretSource.cs`; no hay ningún literal en `src/FleetSec.Api.Secure` ni en el broker. Si falta
  la credencial, `/api/v1/fleet/payments` responde `500 {"error":"fleetpay_not_configured"}`; si
  FleetPay no responde, `502 fleetpay_unavailable` sin mensajes internos, usando
  `OutboundHttp.CreateClient()` (sin redirecciones automáticas). El laboratorio usa un broker de
  secretos en memoria (`lab/FleetSec.Secrets`, mTLS con CA efímera en memoria, enrolamiento por
  CSR desde IP estática, identidad por consumidor y allowlist explícita con denegación por defecto)
  que genera una credencial FleetPay aleatoria e independiente de la sintética; el compose no
  escribe secretos en archivos, volúmenes ni variables de entorno de contenedores y las zonas
  vulnerable/segura no comparten red. **Migración a gestor de secretos (AWS):**
  `modules/security-baseline/secrets.tf` crea secretos en AWS Secrets Manager sin versión
  (`fleetsec-staging-jwt-signing-key` y `fleetsec-staging-auth-account-hmac-key`) cifrados con la
  CMK `secrets`; `modules/security-baseline/ecs.tf` los inyecta en la tarea ECS mediante
  `secrets = [{ name = "JWT_SIGNING_KEY", valueFrom = ... }, { name = "AUTH_ACCOUNT_HMAC_KEY",
  valueFrom = ... }]`, sin valores en la definición, plan, state ni Git; la política IAM
  `AllowReadAppSecrets` solo permite `secretsmanager:GetSecretValue` sobre esos ARN exactos con
  condiciones de KMS (`ViaService` y `EncryptionContext`) y existe el endpoint de interfaz
  `secretsmanager`; la rotación manual está documentada en `docs/secrets-policy.md` (la rotación
  automática queda pendiente). La credencial FleetPay sigue el mismo patrón: Terraform crea
  `aws_secretsmanager_secret.fleetpay_api_key` cifrado con la CMK `secrets`, sin `secret_string`
  ni versión, la task definition lo referencia como `FLEETPAY_API_KEY` y el task execution role
  tiene `secretsmanager:GetSecretValue` limitado a ese ARN exacto y `kms:Decrypt` sobre la CMK
  `secrets` con `kms:ViaService` y `kms:EncryptionContext:SecretARN` exactos. La carga del valor
  es un paso de aprovisionamiento fuera de Terraform y el laboratorio Secure lo consume por
  `FLEETPAY_API_KEY`/`_FILE`/`_URL`; no se declara que la tarea ECS en AWS consuma un servicio
  FleetPay, que no está modelado.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v10_hardcoded_credentials.py`
  vía `python poc/run_pocs.py --only V-10` confirma que Secure no tiene literal recuperable y no
  acepta la clave extraída (`evidence/poc-matrix.txt`); `python poc/tests/regression_v10_zones.py`
  pasa 10/10 (`evidence/v10-zones.txt`): literal solo en Vulnerable, Secure y broker sin literal,
  broker genera credencial independiente, sims-secure rechaza la sintética (`401`) y acepta la del
  broker (`200`), sims-vulnerable rechaza la del broker (`401`); `gitleaks` sin config detecta
  (`exit 1`), con config sale `0` por única excepción anclada a valor y archivo, y otro secreto o
  el mismo valor en otra ruta siguen detectándose (`exit 1`) (`evidence/gitleaks-*.txt`);
  `secret-leak-check` 3/3 (`evidence/secret-leak-check.txt`) y `lab-setup-check` 26/26
  (`evidence/lab-setup-check.txt`) confirman ausencia de secretos en contenedores, mounts, env y
  evidencias. (2) flujo legítimo → OK: `python poc/tests/legit_flows.py` confirma `resumen de pagos
  vía FleetPay con la key del entorno` con `HTTP 200 upstream_status=200` (`evidence/legit-flows.txt`,
  23/23); `evidence/v10-zones.txt` confirma `Secure payments flow uses the broker-generated
  credential (200)`.

## V-11 — CORS mal configurado

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` — **4.3 MEDIUM** (bonus).
- **OWASP Top 10 2021:** A05 Security Misconfiguration.
- **CWE-ID:** CWE-942.
- **Superficie y autenticación:** respuestas de la API con cabecera `Origin` (el PoC usa
  `GET /api/v1/health`, anónimo); el cruce con sesión autenticada depende del navegador de la
  víctima.
- **Diferencia con la referencia PDF:** sin referencia (hallazgo bonus). La visita de la víctima al
  origen malicioso ya está en `UI:R`; no se exige una condición adicional de ataque → `AC:L`. El
  recurso afectado es la respuesta de la víctima desde la API de FleetSec, bajo autoridad de
  FleetSec; que el origen atacante sea distinto no cambia el Scope por sí solo → `S:U`.
- **PoC funcional:** script `poc/v11_cors.py`; comando
  `python poc/run_pocs.py --only V-11`. Envía `Origin: https://evil.example`. Evidencia
  `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (refleja el origen con
  `Access-Control-Allow-Credentials: true`); Secure `BLOQUEADO` (origen no permitido:
  `Access-Control-Allow-Origin=''` y credenciales vacías).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Baja (C:L):** el origen malicioso
  puede recibir respuestas con credenciales si la víctima interactúa; el vector limita el impacto a
  bajo. **Integridad Ninguna (I:N)** y **Disponibilidad Ninguna (A:N):** sin impacto en el vector.
- **Impacto Ley 1581 (condicionado a que la respuesta leída por el origen no autorizado contenga
  datos personales):** la lectura entre orígenes podría exponer datos personales devueltos por la
  API. Aplican art. 4 literales g y h; art. 17 lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay
  violación con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` usa una allowlist de
  orígenes desde `CORS_ALLOWED_ORIGINS` (por defecto
  `https://app.fleetsec.example.test`); solo un origen permitido recibe
  `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials: true`, cabeceras permitidas y
  `Vary: Origin`. Un origen desconocido no recibe cabeceras CORS. El middleware de cabeceras de
  seguridad (V-12) se aplica a todas las respuestas.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v11_cors.py` vía
  `python poc/run_pocs.py --only V-11` confirma que Secure no refleja `https://evil.example`
  (`evidence/poc-matrix.txt`); `python poc/tests/secure_hardening_check.py` confirma que CORS usa
  allowlist, nunca wildcard, y no refleja origen desconocido (`evidence/secure-hardening-check.txt`,
  21/21). (2) flujo legítimo → OK: `python poc/tests/legit_flows.py` confirma `CORS permite el
  origen de la allowlist` (`ACAO=https://app.fleetsec.example.test`) y `CORS no refleja origen
  desconocido` (`ACAO=None`) (`evidence/legit-flows.txt`, 23/23).

## V-12 — Cabeceras de seguridad ausentes

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` — **4.3 MEDIUM** (bonus).
- **OWASP Top 10 2021:** A05 Security Misconfiguration.
- **CWE-ID:** CWE-693.
- **Superficie y autenticación:** respuestas HTTP de la API; el PoC usa `GET /api/v1/health`
  (anónimo), pero afecta a todas las respuestas.
- **Diferencia con la referencia PDF:** sin referencia (hallazgo bonus); coincidencia con
  `docs/findings.md` y `evidence/cvss-validation.txt` (4.3).
- **PoC funcional:** script `poc/v12_security_headers.py`; comando
  `python poc/run_pocs.py --only V-12`. Evidencia `evidence/poc-matrix.txt`: Vulnerable
  `EXPLOTADO` (faltan `strict-transport-security`, `content-security-policy`,
  `x-content-type-options`, `x-frame-options`, `referrer-policy`, `permissions-policy` y revela
  `Server: Kestrel`); Secure `BLOQUEADO` (las 6 cabeceras presentes y sin `Server`).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Baja (C:L):** ausencia de
  protecciones de navegador (clickjacking, sniffing, políticas CSP/referrer) facilita exposición
  limitada. **Integridad Ninguna (I:N)** y **Disponibilidad Ninguna (A:N):** sin impacto en el
  vector.
- **Impacto Ley 1581 (condicionado a que las respuestas o sesiones protegidas contengan datos
  personales):** cabeceras defensivas ausentes pueden facilitar la captura o exposición de
  información personal en el navegador de la víctima. Aplican art. 4 literales g y h; art. 17
  lit. d y art. 18 lit. b; art. 18 lit. j; y, si hay violación con riesgos, art. 17 lit. n y
  art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/Program.cs` instala un middleware
  que añade en todas las respuestas `Strict-Transport-Security: max-age=31536000; includeSubDomains`,
  `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy: geolocation=(), camera=(), microphone=()` y `Cache-Control: no-store`.
  `ApiTransportLimits.cs` configura Kestrel con `AddServerHeader = false` y límite de cuerpo de
  8192 bytes; `UseExceptionHandler` devuelve errores genéricos sin stack ni texto de excepción.
- **Doble prueba y tests:** (1) payload malicioso/inspección → rechazo: `poc/v12_security_headers.py`
  vía `python poc/run_pocs.py --only V-12` confirma todas las cabeceras y ausencia de `Server` en
  Secure (`evidence/poc-matrix.txt`); `python poc/tests/secure_hardening_check.py` verifica
  `no Server header and security headers present` y que errores/JSON malformado no filtran stack
  (`evidence/secure-hardening-check.txt`, 21/21); `TransportLimitsTests` valida
  `MaxRequestBodySize=8192` y `AddServerHeader=false` (`evidence/dotnet-test-secure.txt`).
  (2) flujo legítimo → OK: `python poc/tests/legit_flows.py` confirma `cabeceras de seguridad
  presentes` (`missing=[] server=None`) y que los endpoints siguen respondiendo normalmente
  (`evidence/legit-flows.txt`, 23/23).

## V-13 — Open Redirect

- **CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` — **6.1 MEDIUM** (bonus).
- **OWASP Top 10 2021:** A01 Broken Access Control.
- **CWE-ID:** CWE-601.
- **Superficie y autenticación:** `GET /api/v1/auth/redirect?next=<url>`; anónimo.
- **Diferencia con la referencia PDF:** sin referencia (hallazgo bonus). El endpoint no exige
  sesión; la víctima debe seguir el enlace (`UI:R`), la redirección aterriza en otro origen (`S:C`)
  con impacto bajo de confidencialidad e integridad.
- **PoC funcional:** script `poc/v13_open_redirect.py`; comando
  `python poc/run_pocs.py --only V-13`. Envía `next=https://evil.example/phish`. Evidencia
  `evidence/poc-matrix.txt`: Vulnerable `EXPLOTADO` (`HTTP 302` con
  `Location: https://evil.example/phish`); Secure `BLOQUEADO` (`HTTP 400 Location=''`).
- **Impacto C/I/D (coherente con C/I/A):** **Confidencialidad Baja (C:L):** la redirección puede
  usarse en phishing para llevar a la víctima a un sitio controlado por el atacante. **Integridad
  Baja (I:L):** puede alterar el destino de navegación/confianza del usuario. **Disponibilidad
  Ninguna (A:N):** sin impacto en el vector.
- **Impacto Ley 1581 (condicionado a que el flujo de redirección se use para capturar datos
  personales, por ejemplo en phishing):** la redirección confiable de FleetSec podría facilitar la
  entrega de datos personales a un tercero. Aplican art. 4 literales g y h; art. 17 lit. d y
  art. 18 lit. b; art. 18 lit. j; y, si hay violación con riesgos, art. 17 lit. n y art. 18 lit. k.
- **Remediación detallada en Secure:** `src/FleetSec.Api.Secure/RedirectGuard.cs`
  (`RedirectGuard.IsSafeLocal`) acepta solo rutas locales que empiezan con `/`; decodifica hasta
  dos niveles y rechaza si queda `%`, si hay `//`, backslashes (`/\evil.example`, `\\evil`),
  cualquier `:` (esquemas como `javascript:`), caracteres de control (`%09`, tabulador, etc.),
  segmentos `.` o `..`, URLs absolutas y variantes doblemente codificadas; devuelve `/` por defecto
  cuando `next` está vacío. `src/FleetSec.Api.Secure/Program.cs` responde
  `400 {"error":"invalid_redirect"}` cuando el destino no es seguro y `302` solo para rutas locales.
- **Doble prueba y tests:** (1) payload malicioso → rechazo: `poc/v13_open_redirect.py` vía
  `python poc/run_pocs.py --only V-13` confirma `400` en Secure (`evidence/poc-matrix.txt`); la
  regresión `python poc/tests/regression_redirects.py --json-output
  local/results/regression-redirects.json` pasa 24/24 (`evidence/regression-redirects-v13.txt`):
  19 variantes de bypass rechazadas (`/\evil.example`, `\\evil`, `//`, `///`, `%5c`, `%2f`,
  `%09`, `javascript:`, `data:`, `..` codificado, etc.) y 5 rutas legítimas permitidas;
  `RedirectGuardTests.cs` cubre los mismos casos en .NET (`evidence/dotnet-test-secure.txt`, 251
  pruebas). (2) flujo legítimo → OK: `legit_flows.py` confirma `redirect relativo permitido`
  (`302 /api/v1/health`) y `redirect externo -> 400` (`evidence/legit-flows.txt`, 23/23); la
  regresión confirma `/fleet/vehicles/FLT001`, `/dashboard?tab=1`, `/` y ausencia/vacío de `next`
  → `/` con `302`.

# 3. Mapa de superficie de ataque

El contrato `docs/openapi/fleetsec-openapi-v1.yaml` define **15 operaciones** (15 rutas con un
método cada una): 6 anónimas (`security: []`) y 9 que exigen JWT `Authorization: Bearer`. La tabla
siguiente se verificó contra `src/FleetSec.Api.Vulnerable/Program.cs`,
`src/FleetSec.Api.Secure/Program.cs` y la evidencia dinámica (`evidence/poc-matrix.txt`,
`evidence/legit-flows.txt`, `evidence/regression-*.txt`, `evidence/isolation-zones.txt`). En
Secure, todas las rutas protegidas usan `RequireAuthorization` o validación explícita y el límite
de transporte de 8192 bytes (`413`) aplica a los cuerpos de petición.

\begingroup
\footnotesize
\begin{longtable}{@{}>{\raggedright\arraybackslash}p{0.24\linewidth}>{\raggedright\arraybackslash}p{0.12\linewidth}>{\raggedright\arraybackslash}p{0.28\linewidth}>{\raggedright\arraybackslash}p{0.28\linewidth}@{}}
\hline
\textbf{Método y ruta} & \textbf{Autenticación requerida} & \textbf{Estado en Vulnerable} & \textbf{Estado en Secure} \\
\hline
\endfirsthead
\hline
\textbf{Método y ruta} & \textbf{Autenticación requerida} & \textbf{Estado en Vulnerable} & \textbf{Estado en Secure} \\
\hline
\endhead
\hline
\endfoot
GET /api/v1/health & Ninguna (anónima) & 200 JSON FleetSec.Api.Vulnerable; sin cabeceras de seguridad (V-12) y CORS refleja cualquier origen (V-11) & 200 JSON FleetSec.Api.Secure; cabeceras de seguridad, CORS por allowlist, Server ausente \\
\hline
GET /api/v1/health/live & Ninguna (anónima) & No implementado: 404 (no existe MapGet en Program.cs) & 200 \{status:ok\} sin dependencia de DynamoDB \\
\hline
GET /api/v1/health/ready & Ninguna (anónima) & No implementado: 404 (no existe MapGet en Program.cs) & 200 ready/degraded o 503 not\_ready según estado atómico por operación DynamoDB; sin revelar infraestructura \\
\hline
GET /api/v1/openapi.yaml & Ninguna (anónima) & 200 YAML (o 500 openapi\_spec\_missing si falta el archivo) & 200 YAML; cabeceras de seguridad \\
\hline
POST /api/v1/auth/login & Ninguna (anónima) & 200/401/400 invalid\_request; sin throttling (V-07); registra el username en logs & 200/401/400/429 + Retry-After; respuestas idénticas y hash dummy; capas IP, IP+cuenta y cuenta HMAC; degradación controlada \\
\hline
GET /api/v1/auth/me & JWT Bearer & 200/401; acepta token alg:none y permite suplantar admin (V-02) & 200/401 \{"error":"unauthenticated"\}; AddJwtBearer HS256 con firma, issuer, audience, lifetime y clave externa obligatoria \\
\hline
GET /api/v1/auth/redirect & Ninguna (anónima) & 302 a cualquier destino, incluidos URLs absolutas externas (V-13) & 302 solo rutas locales seguras; 400 invalid\_redirect en el resto; default / \\
\hline
GET /api/v1/vehicles & JWT Bearer & 200/401; SQLi por concatenación de plate (V-01) & 200/401/400 invalid\_plate; allowlist regex + consulta parametrizada; telemetría SQLi solo detección \\
\hline
GET /api/v1/drivers/\{id\} & JWT Bearer & 200/401/404; sin control de propiedad (V-09); logs con PII en los 5 niveles (V-08) & 200/401/403 forbidden/404 not\_found; driver solo su id, supervisor/admin cualquiera; log solo driver\_id y logger redactor \\
\hline
GET /api/v1/reports/download & JWT Bearer & 200/401/404; path traversal permite leer fuera del directorio (V-06) & 200/401/400 invalid\_file/404; allowlist CSV + contención con Path.GetFullPath \\
\hline
GET /api/v1/diagnostics/fetch & JWT Bearer & 200/400 invalid\_url/401/502 con message de excepción; SSRF a destinos internos (V-03) & 200/400 url\_not\_allowed/401/502 \{"error":"fetch\_failed"\}; allowlist, todos los A/AAAA, rangos bloqueados, IP fijada y redirects revalidados \\
\hline
POST /api/v1/telemetry/import & JWT Bearer & 200/400 invalid\_xml con message/401; XXE con XmlResolver activo (V-04); sin límite de cuerpo & 200/400 invalid\_xml/401/413 (>8192 bytes); DtdProcessing.Prohibit y XmlResolver=null \\
\hline
POST /api/v1/users & JWT supervisor/admin & 201/400/401/403; acepta role del body y permite escalar a admin (V-05) & 201/400 role\_not\_assignable/401/403/409 username\_taken/413; solo driver y parseo estricto de campos \\
\hline
GET /api/v1/admin/users & JWT admin & 200/401/403; alcanzable por la escalada de V-05 & 200/401/403; RequireAuthorization + comprobación de rol admin \\
\hline
GET /api/v1/fleet/payments & JWT Bearer & 200/401/502 con message; usa credencial hardcodeada FleetPay.ApiKey (V-10) & 200/401/500 fleetpay\_not\_configured/502 fleetpay\_unavailable; credencial externa FLEETPAY\_API\_KEY(\_FILE/\_URL), sin redirecciones \\
\hline
\end{longtable}
\endgroup

# 4. Alcance, metodología, entorno, fecha y limitaciones

**Alcance.** Evaluación de la API v1 de FleetSec en el laboratorio local: `FleetSec.Api.Vulnerable`
(13 debilidades intencionales V-01 a V-13) y `FleetSec.Api.Secure` (remediaciones), con los 15
endpoints de `docs/openapi/fleetsec-openapi-v1.yaml`, los datos ficticios semilla y los servicios
simulados de las dos zonas (`metadata-sim`, `diag-sim`, `fleetpay-sim`, DynamoDB Local y broker de
secretos). Se revisaron código, pruebas y evidencia del repositorio. Queda fuera de alcance el
despliegue real en AWS (no hay cuenta ni `apply`), la medición del puntaje de Security Hub, la
infraestructura de producción y el dictamen legal; la IaC de `modules/security-baseline` se cita
solo como diseño de migración cuando aporta contexto a V-10.

**Metodología.** Revisión estática del código real de ambas implementaciones; puntuación CVSS v3.1
independiente por hallazgo con `poc/cvss31.py` y validación de vectores con
`python poc/verify_cvss.py` (`evidence/cvss-validation.txt`, 13/13 PASS); explotación dinámica con
los PoC de `poc/` contra Vulnerable y Secure (`evidence/poc-matrix.txt`, 13/13 explotados en
Vulnerable y bloqueados en Secure); doble prueba de remediación con flujos legítimos
(`evidence/legit-flows.txt`, 23/23); regresiones específicas de SSRF/redirects, logging, rate
limit, duplicados, IP de cliente y arranque (`evidence/regression-*.txt`); verificación de
endurecimiento (`evidence/secure-hardening-check.txt`, 21/21), aislamiento de zonas
(`evidence/isolation-zones.txt`, 30/30), aislamiento del anfitrión (`evidence/host-isolation.txt`,
11/11), verificación de V-10 por zonas (`evidence/v10-zones.txt`, 10/10) y arranque del laboratorio
(`evidence/lab-setup-check.txt`, 26/26). La generación del PDF usa `scripts/build-vapt-pdf.sh` con
pandoc/latex 3.6.4 fijado por digest y verificación de render registrada en `evidence/closing/`.

**Entorno.** Docker Desktop sobre Windows con contenedores Linux; .NET 10.0.401; Python 3.13
(solo biblioteca estándar); Gitleaks 8.30.1 (`local/tools/gitleaks.exe`, fuera de git); DynamoDB
Local y los servicios del compose `fleetsec` (9 contenedores: 8 activos y un inicializador
one-shot); solo los dos proxies de borde de mapa fijo publican en `127.0.0.1` los puertos 18000,
18001, 18002 y 18081; las zonas vulnerable y segura están en redes internas sin red compartida ni
ruta al anfitrión. Datos, usuarios, documentos y credenciales son ficticios (`example.test`,
`100000000X`, `FLT00X`, `FLEETPAY_API_KEY` sintética). Para el PDF: imagen oficial
`pandoc/latex@sha256:505c16cb042a5cb2e7825da6ea7368278e8eb8fc3aff06062e80f790ca00dec8`
(pandoc 3.6.4), ejecutada con `docker run --rm --network none`, fuente montada en solo lectura y
salida en `docs/vapt/FleetSec-VAPT-Report.pdf`.

**Fecha.** Informe: **31 de diciembre de 2026 (UTC)**. La evidencia dinámica versionada en
`evidence/*.txt` registra fecha UTC 2026-12-31 y commit
`3c7cd3b3750be3067dd1ba4725d4feac9b50dd08` en sus cabeceras.

**Limitaciones.** (1) Los datos son ficticios y el entorno es local; las conclusiones describen la
build del laboratorio, no un despliegue productivo. (2) No se ejecutó `terraform apply` ni se
validó una cuenta AWS real; la migración a Secrets Manager de V-10 está modelada en Terraform para
los tres secretos (JWT, HMAC y FleetPay), sin valores en el código ni en el estado, con la carga
de los valores como paso de aprovisionamiento fuera de Terraform y sin afirmar que la tarea ECS en
AWS consuma un servicio FleetPay.
(3) En el laboratorio V-03 usa la red sintética `203.0.113.0/24` (TEST-NET-3, RFC 5737, reservada
para documentación, no es internet público) y `metadata-sim` como sustituto local de
`169.254.169.254`; no representa un host público real. (4) El alcance de V-04 es `S:U` porque el
archivo demostrado (`Fixtures/canary.txt`) es de la propia aplicación; el impacto de una lectura
arbitraria en producción dependería de los archivos accesibles. (5) Las diferencias de puntuación
con la referencia del PDF (V-01, V-04, V-06, V-08 y V-10) están explicadas en cada ficha y se
sostienen en los requisitos reales del código. (6) `driver_id` es dato personal pseudonimizado,
no anonimizado; la aplicación de la Ley 1581 está condicionada a que los datos afectados sean
personales y no constituye dictamen legal. (7) Se aceptan como riesgos residuales documentados el
bloqueo temporal de una cuenta por un tercero en V-07 y la ausencia de garantía distribuida
durante la degradación de DynamoDB; el detalle está en `docs/findings.md` y ADR-0008. (8) Las
pruebas de navegador de CORS/cabeceras no sustituyen una prueba en navegador real; el laboratorio
valida cabeceras y comportamiento HTTP con evidencia reproducible. (9) El PDF se verificó con
extracción de texto (`pdftotext`) para tildes, ñ, tablas y contención del resumen ejecutivo en la
página 1; la evidencia de render está en `evidence/closing/`.
