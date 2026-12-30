# fleetsec-security-program

Programa de seguridad para **FleetSec S.A.S.** (prueba técnica de Ingeniería de Ciberseguridad).
Todos los datos, usuarios y credenciales del repositorio son **ficticios**.

Estado de avance: **bloques 1 y 2 ejecutados en local** (base documental + aplicación con V-01..V-13,
PoC, remediación y rondas de revisión, incluido el cierre de revisión del PR #1: aislamiento del
anfitrión, cadena del certificado cliente contra la CA del broker, privilegios mínimos de
contenedores y corrección de V-07 para degradación controlada ante fallas de DynamoDB) y **bloque 3
(Pipeline DevSecOps) implementado y verificado en `main`** (ruleset aplicado, fase B, BG-5 y Node 24;
el cierre documental está en revisión; ver §10 y `docs/security-pipeline.md`). Bloques 4 a 9
pendientes (ver "Próximos pasos").

## 1. Qué hay en este repositorio

| Ruta | Contenido |
|---|---|
| `src/FleetSec.Api.Vulnerable/` | API .NET 10 con las 13 debilidades del laboratorio (V-01..V-10 obligatorias, V-11..V-13 bonus) |
| `src/FleetSec.Api.Secure/` | La misma API con las 13 remediaciones y el flujo legítimo intacto |
| `docs/openapi/fleetsec-openapi-v1.yaml` | Contrato OpenAPI v1 versionado (lo sirven ambas APIs en `GET /api/v1/openapi.yaml`) |
| `docs/threat-model.md` | Modelo de amenazas (activos, STRIDE, controles) |
| `docs/adr/` | ADRs de la arquitectura congelada: 0001 .NET 10, 0002 OIDC, 0003 cuenta única sin Organizations, 0004 endpoints sin NAT, 0005 buckets separados, 0006 break-glass, 0007 entrega de imagen al laboratorio, 0008 rate limiting y IP del cliente, 0009 aislamiento del laboratorio/proxies/CA del broker, 0010-0015 pipeline DevSecOps (alcance y Vulnerable, DAST efímero, política/publicadores/break-glass, Trivy/CVSS, tiempos/cachés, forks/bootstrap) |
| `.github/workflows/`, `.github/security/` | Pipeline DevSecOps del bloque 3: escaneos SAST/SCA/SBOM/IaC/secretos/imagen/DAST, publicadores confiables, CODEOWNERS, reglas y supresiones; ver `docs/security-pipeline.md` |
| `docs/secrets-policy.md` | Política de secretos y la única excepción de Gitleaks |
| `docs/findings.md` | Fichas V-01..V-13: CVSS v3.1 **independiente**, PoC, remediación y doble prueba |
| `docs/traceability-matrix.md` | Matriz de trazabilidad por requisito |
| `poc/` | Suite PoC en Python (stdlib), calculadora CVSS v3.1, pruebas de flujo legítimo y pruebas de regresión |
| `tests/FleetSec.Api.Secure.Tests/` | Pruebas unitarias/integración (xunit) de JWT, contraseñas, redirecciones, rate limit, logging y hardening |
| `lab/FleetSec.Sims/` | Servicios internos simulados (`diag-sim`, `fleetpay-sim`, `metadata-sim`); una instancia por zona con credenciales independientes |
| `lab/FleetSec.Secrets/` | Broker de secretos en memoria de la zona segura: CA efímera, mTLS con cadena cliente validada, enrolamiento por CSR, identidad por consumidor, mapa explícito y denegación por defecto (sin archivos, volúmenes ni env con valores) |
| `lab/FleetSec.Protocol/` | Protocolo compartido de identidad de consumidor y cliente mTLS del broker (CSR + certificado firmado por la CA) |
| `lab/FleetSec.EdgeProxy/` | Proxy de borde de mapa fijo que publica solo los puertos mínimos en `127.0.0.1` hacia las redes internas |
| `compose.yaml`, `docker/` | Entorno local completo (imágenes base pinneadas por digest) |
| `scripts/run-evidence.sh` | Corrida de evidencia completa: escribe salidas limpias en `evidence/` |
| `evidence/` | Evidencia revisable por el evaluador: fecha, commit, comando y código de salida de cada prueba |

No se versiona: `.atl/` (carpeta de la herramienta), `local/` (plan de trabajo, logs y resultados) y
`Prueba/` (enunciado de la prueba). Ver `.gitignore`.

## 2. Setup local — un comando

Requisito: **solo Docker** (Docker Desktop en Windows/macOS o Docker Engine con el plugin `compose`
en Linux) y Python 3.11+ solo para ejecutar los PoC.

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
  administración; el módulo Terraform base y el gate de planes entran en el bloque 4a, y la tabla/IAM
  de la aplicación y el ALB quedan en 4b y 5). El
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
| `gitleaks-*` | Detecta la credencial sintética sin config, la ignora con `.gitleaks.toml` solo en valor+archivo exactos (`condition=AND`), detecta otro secreto y detecta el mismo valor copiado a otra ruta |
| `secret-leak-check` | Verifica que ningún valor secreto actual (JWT/HMAC/FleetPay del broker y literal sintético) aparezca en `evidence/`, `local/results/`, `local/logs/` ni en logs de contenedores |
| `dotnet-restore-locked` | `dotnet restore --locked-mode` en los 7 proyectos (incluye `FleetSec.EdgeProxy` y `FleetSec.DynamoInit`) |
| `dotnet-test-secure` | Pruebas xunit (198: JWT, contraseñas, redirecciones, SSRF/rebinding, `ForwardedHeaders`, HMAC de cuenta, política del broker, degradación controlada/clasificador con errores envueltos y fail-closed/circuito/memoria acotada, cancelación del token por timeout, recuperación concurrente determinista, inicializador idempotente, expiración lógica sin TTL, solo operaciones de datos, readiness atómico por operación con cliente simulado e integración DynamoDB Local, claves reservadas y backoff configurable, global detect-only, logging, hardening) |
| `lab-setup-check` | 24/24: compose sin variables exportadas, sin `.env`, sin secretos en entorno/mounts/archivos, broker en memoria; 8 contenedores activos más el inicializador one-shot completado; privilegios mínimos (sin privileged, sin host network ni Docker socket, `CapDrop=ALL`, sin `CapAdd`, `no-new-privileges`, usuario no root, y en runtime `uid != 0`, `CapEff` vacío, `NoNewPrivs=1`); tras `docker compose down` sin contenedores, volúmenes, redes ni archivos con secretos; nuevo `up` regenera claves y deja el stack para el escaneo de secretos |

Para bajar el entorno: `docker compose down`.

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

| Herramienta | Tarea | Resultado |
|---|---|---|
| Pi (orquestador) | Estructura del repo, contrato OpenAPI, `FleetSec.Api.Vulnerable`, suite PoC, compose, documentación, correcciones de la revisión | Código y evidencia de los bloques 1-2 |
| Subagente `gentle-ai-worker` | `FleetSec.Api.Secure` inicial con las 13 remediaciones a partir de la API vulnerable | Base que luego fue corregida en la revisión |
| Pi | Validación de vectores CVSS v3.1 con calculadora propia | 13/13 coinciden con la puntuación declarada |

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
    Local y estado ready de Secure). Queda documentado en ADR-0008 y anotado como pendiente de los
    bloques 4b y 5 (DynamoDB/IAM de la aplicación y ALB) en el plan local.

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

### 7.3 Tareas de ciberseguridad que no delegaría a IA sin supervisión

La respuesta a incidentes en producción (aislamiento, erradicación, comunicación a la SIC y a los
titulares), la aprobación de excepciones de seguridad, la rotación y manejo de secretos reales y la
aceptación de riesgo residual. Un modelo puede proponer comandos y análisis, pero la ejecución
destructiva o irreversible, el juicio sobre evidencia y la responsabilidad legal exigen un humano que
firme la decisión. Tampoco delegaría la validación de que una remediación realmente bloquea el ataque:
eso se prueba ejecutando, no leyendo la salida del modelo.

## 8. Decisiones de arquitectura

Ver `docs/adr/`. La arquitectura está congelada; cualquier cambio requiere evidencia de que algo no
funciona o no está permitido y queda registrado en el archivo local del plan.

## 10. Pipeline DevSecOps (bloque 3)

Implementado en `.github/workflows/` y documentado en `docs/security-pipeline.md` y ADR-0010 a
ADR-0015. En `main` ya están aplicados el ruleset `30632274` y los workflows privilegiados; el
detalle de verificaciones post-merge y evidencia real está en `docs/security-pipeline.md`.

### Triggers y estructura

- `security-scan.yml`: `pull_request` a `main`, `push` a `main` (escaneo completo), `schedule` semanal
  (lunes 03:00 UTC) y `workflow_dispatch` (medición). Jobs visibles e independientes con
  `permissions: contents: read`: `build-and-test`, `python-static`, `semgrep`, `trivy-fs`, `sbom`,
  `image-pin-check`, `trivy-image`, `checkov`, `terraform`, `gitleaks`, `expected-detection`,
  `dast-zap` y el evaluador interno no requerido `policy-evaluator`. `python-static` corre Ruff 0.17.8 + PyYAML
  6.0.3 sobre `.github/security`, `scripts/` y `poc/` (nombres no definidos, imports, sintaxis e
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
  staging no prueba ALB, WAF, TLS público ni perímetro AWS (bloque 5).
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
`security-policy`): PR #39 run `52325069551`/publisher `52325454827` 177 s (2.95 min); PR #36
`52180272637`/`52180506261` 152 s (2.53 min); PR #33 `52149452336`/`52149776971` 170 s (2.83 min);
PR #40 `52331395064`/`52331729703` 152 s (2.53 min). Todas ≤ 15 minutos; detalle de caché,
paralelización y Semgrep diferencial en `docs/security-pipeline.md`.

### Limitaciones conocidas, riesgos aceptados y deuda técnica

El detalle con evidencia, impacto, prioridad y condición de cierre está en
`docs/security-pipeline.md#limitaciones-conocidas-riesgos-aceptados-y-deuda-técnica`:
riesgos R-01 latencia de cola, R-02 transición de estado entre consultas, R-03 disponibilidad de
GitHub, R-04 cuentas de una misma persona, R-05 ruleset (cerrado por exportación/sincronización),
R-06 doble falla vigilante+finalize sin supervisor para corridas del pipeline y R-07 procedencia del
código de los scanners en todo el pipeline; deuda B3-M01 IDs
únicos en el lector, B3-M02 `available_for_other_workflows`, B3-M04 caché pip de `build-and-test`,
B3-M05 límite propio de Issues (2.000, distinto del límite 1.000 de la API de búsqueda), B3-M06
variables sin uso (`F841` ausente), B3-M08 supervisor para corridas del pipeline, B3-M09
`workflow_dispatch` permitido en `policy.json` pero rechazado por el publicador y B4-01..B4-05 del
bloque 4a (retiro de la compatibilidad transitoria de `run_checkov.py` en 4b, rechazo del reporte
`terraform` con `policy_source=head-candidate` cuando la base ya tiene `terraform_gate`, retiro de
los skips de 4c (`CKV2_AWS_10` retirado; `CKV_AWS_252` aceptado con notificación por archivo en
 Próximos Pasos; `CKV2_AWS_3` autorizado como no aplicable en cuenta única sin Organizations,
 ADR-0003), contratos recurso a recurso en el gate y procedencia técnica del código de scanners).


## 9. Desafíos y próximos pasos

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

Próximos pasos (bloques 4-9):

1. Bloque 4a (PR 4a): base de `modules/security-baseline` (KMS s3/logs, contraseñas IAM, bucket de
   logs con Object Lock, VPC de 3 capas, NACL de data, Flow Logs, CloudTrail) y gate de Terraform en
   CI con Checkov bloqueante sobre el Terraform real. Bloque 4b: RDS, Secrets Manager, ECS,
   endpoints, ALB, CloudFront, WAF y DynamoDB. Bloque 4c: metric filters/alarmas, Config, GuardDuty,
   Security Hub y tabla de cumplimiento. Sigue pendiente el preflight de AWS (conectar la cuenta) y
   la deuda/riesgos abiertos del bloque 3 (B3-M08 supervisor, B3-M09 `workflow_dispatch`, B3-M04
   caché pip, B3-M01/M02/M05/M06).
2. Bloque 5: despliegue por fases y staging AWS para el mismo plan ZAP; el bloque 3 no prueba ALB,
   WAF, TLS público ni perímetro AWS.
3. Bloques 6-9: VAPT en PDF con pandoc, reglas Sigma, playbook IR, MITRE ATT&CK, resumen CEO, video de
   sustentación.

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
| CloudTrail multi-región con eventos de administración de lectura y escritura, incluidos servicios globales | `modules/security-baseline/cloudtrail.tf` | CloudTrail.1 — CIS 3.1 | A.8.15 Logging | Art. 4 lit. g) y h): medidas técnicas de seguridad y confidencialidad; art. 17 lit. d) y art. 18 lit. b): conservar la información bajo condiciones de seguridad para impedir adulteración, pérdida, consulta, uso o acceso no autorizado o fraudulento | PASS |
| Validación de integridad de archivos de CloudTrail (`enable_log_file_validation`) | `modules/security-baseline/cloudtrail.tf` | CloudTrail.4 — CIS 3.2 | A.8.15 Logging; A.5.33 Protection of records | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) (protección de registros contra adulteración o pérdida) | PASS |
| CloudTrail cifrado en reposo con CMK | `modules/security-baseline/cloudtrail.tf`, `kms.tf` | CloudTrail.2 — CIS 3.7 | A.8.24 Use of cryptography | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| CloudTrail integrado a CloudWatch Logs con log group cifrado, retención 365 días y rol acotado | `modules/security-baseline/cloudtrail.tf`, `kms.tf` | CloudTrail.5 — CIS 3.4 | A.8.15 Logging; A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Metric filter y alarma de login root | `modules/security-baseline/monitoring.tf` | CloudWatch.1 — CIS 4.3 | A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) (detección de acceso no autorizado como medida de seguridad) | PASS |
| Metric filter y alarma de cambios IAM (patrón AWS, documentado como distinto de la guía CIS) | `modules/security-baseline/monitoring.tf` | CloudWatch.4 — CIS 4.4 | A.8.16 Monitoring activities | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| Metric filter y alarma de cambios de security groups | `modules/security-baseline/monitoring.tf` | CloudWatch.10 — CIS 4.10 | A.8.16 Monitoring activities; A.8.22 Segregation of networks | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
| AWS Config habilitado con service-linked role, todos los tipos soportados incluidos globales y delivery channel cifrado (solo us-east-1) | `modules/security-baseline/config.tf` | Config.1 — CIS 3.5 | A.8.9 Configuration management; A.8.15 Logging | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | FAIL: CIS 3.5 exige AWS Config en todas las regiones y el módulo lo habilita solo en us-east-1 por decisión de alcance (Config en todas las regiones está en Próximos Pasos). Config.1 de Security Hub exige AWS Config en las regiones donde se usa Security Hub CSPM; en este módulo Security Hub CSPM se usa solo en us-east-1, donde Config sí está (`https://docs.aws.amazon.com/securityhub/latest/userguide/config-controls.html`) |
| Política de contraseñas IAM de 14 caracteres y reutilización 24 (más rotación 90 días y requisitos de caracteres) | `modules/security-baseline/iam.tf`, `config.tf` | IAM.15 — CIS 1.8; IAM.16 — CIS 1.9 | A.5.17 Authentication information; A.8.5 Secure authentication | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) (acceso solo a personas autorizadas) | PASS |
| Ausencia de claves de acceso de root activas verificada por la regla Config `IAM_ROOT_ACCESS_KEY_CHECK` | `modules/security-baseline/config.tf` | IAM.4 — CIS 1.4 | A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | N/A operativo: requiere cuenta AWS real; la regla IaC está implementada y verificada por `terraform test` |
| MFA del usuario root verificada por la regla Config `ROOT_ACCOUNT_MFA_ENABLED` | `modules/security-baseline/config.tf` | IAM.9 — CIS 1.5 | A.8.5 Secure authentication; A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | N/A operativo: requiere cuenta AWS real; la regla IaC está implementada y verificada por `terraform test` |
| Roles IAM de mínimo privilegio sin `AdministratorAccess` ni comodines administrativos | `modules/security-baseline/iam.tf`, `cloudtrail.tf`, `guardduty.tf` | IAM.1 — CIS 1.16 | A.5.15 Access control; A.8.2 Privileged access rights | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b); art. 18 lit. j) | PASS |
| S3 Block Public Access de cuenta (`aws_s3_account_public_access_block`) y del bucket de logs (`aws_s3_bucket_public_access_block` del bucket de logs) | `modules/security-baseline/s3.tf` | S3.1 (cuenta) y S3.8 (bucket) — ambos CIS 2.1.5 | A.5.15 Access control | Art. 4 lit. g) y h); art. 17 lit. d) y art. 18 lit. b) | PASS |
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
