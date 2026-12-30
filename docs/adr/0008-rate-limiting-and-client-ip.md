# ADR-0008 — Rate limiting por capas y resolución de IP del cliente detrás de proxies

- **Estado:** aceptado (ronda de revisión de bloques 1-2); topología AWS del ALB implementada en 4b-2a
  y WAF del borde (dos web ACL, geo, rate limit y logging) implementado en 4b-2b
- **Fecha:** 2026-12-24 (actualizado 2026-12-29 en 4b-2a y 4b-2b)
- **Decisores:** Kevin Avilez (candidato)

## Contexto

La primera versión de `FleetSec.Api.Secure` tomaba a mano el primer valor de `X-Forwarded-For`
cuando `TRUST_PROXY=true`. Ese valor lo controla el cliente: rotando IPs falsas se evade el límite
por IP. Además, el límite global bloqueaba el login de todos con 300 intentos/minuto, un contador
compartido por cada intento podía convertirse en punto caliente y un atacante distribuido con
muchas IPs contra una misma cuenta no era frenado por la regla por IP del WAF.

## Decisión — IP del cliente

1. **Middleware estándar de ASP.NET Core (`UseForwardedHeaders` / `ForwardedHeadersOptions`)**, sin
   extraer ni parsear `X-Forwarded-For` a mano. La app lee únicamente
   `HttpContext.Connection.RemoteIpAddress` después del middleware.
2. **Solo proxies/redes explícitos:** `TRUSTED_PROXIES` (IPs del proxy inmediato) y/o
   `TRUSTED_PROXY_NETWORKS` (CIDR de la red del balanceador). Al aplicar la configuración se limpian
   los proxies por defecto del framework (loopback); si no hay ninguno configurado, el middleware no
   se registra y todo encabezado reenviado se ignora. Configuración inválida falla cerrado al
   arrancar.
3. **`ForwardLimit` acotado con rechazo:** por defecto 1 y rango válido `[1, 4]`. Un
   `FORWARDED_HEADERS_LIMIT` fuera de rango (0, 5, -1) o no entero se rechaza con error en la
   lectura del entorno y en `ApplyTo`; no se recorta con `Math.Clamp` ni se admite `null`. Se procesa
   solo `X-Forwarded-For` (no `Proto`/`Host`).
4. **Sin confianza ilimitada:** `TRUST_PROXY=true` deja de existir como interruptor; un despliegue
   sin proxies explícitos usa la IP de la conexión.

### Configuración AWS (CloudFront → ALB → ECS), implementada en 4b-2a

Orden: **CloudFront → ALB interno → ECS Fargate**. El ALB es el proxy inmediato de la aplicación.

- **CloudFront** envía el encabezado `X-Forwarded-For` con la IP del visor; si el cliente envía un
  `X-Forwarded-For` falsificado, CloudFront agrega la IP real del visor al final. En 4b-2a el borde
  (CloudFront y WAF) todavía no se crea; el ALB es interno y su SG acepta solo la prefix list
  gestionada de CloudFront por TCP/443, con VPC Origins previsto para 4b-2b.
- **ALB** preserva el `X-Forwarded-For` que recibe de CloudFront:
  `xff_header_processing_mode = "preserve"` (no `append`, que agregaría la IP del borde de
  CloudFront y desplazaría la IP real). La app confía **solo en los CIDR de las subredes `app` del
  ALB** como proxy inmediato: `TRUSTED_PROXY_NETWORKS = CIDR de las subredes app` (calculado desde
  `vpc_cidr` y `az_ids`, sin data sources) y `FORWARDED_HEADERS_LIMIT = 1` en la task definition.
  Así el middleware toma el valor derecho agregado por el proxy de confianza e ignora cualquier
  prefijo falsificado por el cliente.
- **Security Group de ECS (frontera):** acepta tráfico de la aplicación **solo desde el Security
  Group del ALB** por TCP/8080 (no desde internet ni desde otros rangos); es la frontera que
  garantiza que ningún otro origen llega a la tarea. El SG del ALB acepta solo la prefix list de
  CloudFront por TCP/443 (ID por variable obligatoria `cloudfront_prefix_list_id` con formato
  validado) y tiene una única salida al SG de tareas por TCP/8080. No hay reglas CIDR en ninguno
  de los dos SGs.
- **Respaldo declarado (ALB público detrás de CloudFront):** no se implementa en 4b-2a; queda como
  alternativa documentada si VPC Origins no está disponible en la cuenta/plan (ADR-0004).
- **WAF:** la regla de rate limit por IP (1000 req/5 min en login) es complementaria en el borde;
  **no detiene un ataque distribuido** con muchas IPs contra una misma cuenta. Por eso existe la
  capa por cuenta en la aplicación. El WAF y su logging se implementaron en 4b-2b (ver sección
  "WAF en el borde").

### WAF en el borde (implementado en 4b-2b)

- **Dos web ACL en us-east-1:** `fleetsec-staging-cloudfront` (scope `CLOUDFRONT`, asociada a la
  distribución por `web_acl_id`) y `fleetsec-staging-alb` (scope `REGIONAL`, asociada al ALB con
  `aws_wafv2_web_acl_association`). Reglas inline dentro de `aws_wafv2_web_acl` (no
  `aws_wafv2_web_acl_rule`), con prioridades explícitas y probadas.
- **Web ACL de CloudFront, en orden:** (1) geo: bloquea si la petición no viene de CO, PE o US y su
  IP no está en el IP set de excepciones temporales; (2) rate limit: 1.000 peticiones por 300 s
  agregado por IP, scope-down a `POST` con URI exacta `/api/v1/auth/login`, acción BLOCK;
  (3) `AWSManagedRulesSQLiRuleSet Version_2.7`; (4) `AWSManagedRulesKnownBadInputsRuleSet
  Version_1.30`; (5) `AWSManagedRulesCommonRuleSet Version_1.24`. Las reglas `Count` de SQLi 2.7
  (cuatro `SQLiMultibyteEscapeBypass_*`) y de KnownBadInputs 1.30 (ocho) se sobreescriben a BLOCK
  regla por regla, sin override global; CommonRuleSet queda sin overrides (todas en Block; ver
  tabla por regla en `docs/terraform-baseline.md`).
- **Web ACL del ALB:** solo los tres managed rule groups con los mismos overrides. **Sin geo ni
  rate limit**: ese WAF ve la IP de CloudFront, no la del usuario, y el ALB solo recibe tráfico de
  CloudFront por su security group (la geo y el rate limit por IP de usuario viven en la web ACL
  de CloudFront).
- **Geo y VPN:** la geolocalización usa la IP de salida de la VPN; un usuario con VPN cuya salida
  esté fuera de CO/PE/US queda bloqueado salvo que su IP esté en la lista de excepciones
  temporales (`geo_exceptions`: CIDR IPv4 de /24 a /32 —la excepción es por IP y un rango más
  amplio como /0 o /16 desactivaría la geo-restricción para todos—, expira RFC 3339, motivo,
  responsable). El vencimiento se controla en cada plan (`timecmp(expira, plantimestamp()) > 0`),
  pero no retira la IP del WAF desplegado por sí solo: la retirada requiere un cambio aplicado.
  `AnonymousIpList` no se usa porque puede bloquear a usuarios legítimos que salen por VPN, proxies
  o proveedores de alojamiento.
- **Datos personales:** `data_protection_config` con `SUBSTITUTION` para los headers `authorization`
  y `cookie` y los query args `plate`, `file`, `url` y `next`. Solo enmascara las salidas del WAF
  (logs y sampled requests); los valores siguen llegando al origen y no es una sanitización de
  otros logs.
- **Logging:** log groups `aws-waf-logs-<prefijo>-cloudfront` y `aws-waf-logs-<prefijo>-alb`
  cifrados con la CMK de logs del módulo (contexto de cifrado de cada ARN exacto), retención 365
  días, `aws_wafv2_web_acl_logging_configuration` sin `logging_filter` (registra todas las
  peticiones inspeccionadas) y `aws_cloudwatch_log_resource_policy` explícita para
  `delivery.logs.amazonaws.com` con `aws:SourceAccount` y `aws:SourceArn`. Es telemetría de
  seguridad y **no reemplaza los access logs del ALB ni de CloudFront** (Próximos Pasos).

## Decisión — capas de rate limiting

1. **Por IP** (`AUTH_IP_LIMIT`): frena credential stuffing desde una conexión.
2. **Por IP + cuenta** (`AUTH_IP_ACCOUNT_LIMIT`): frena intentos contra una cuenta desde una IP.
3. **Por cuenta entre todas las IPs** (`AUTH_ACCOUNT_LIMIT`, capa agregada para ataque
   distribuido): clave = `HMAC-SHA256(clave_separada, username normalizado)` con
   `AUTH_ACCOUNT_HMAC_KEY(_FILE/_URL)`, >= 256 bits y distinta de la clave JWT; el nombre normalizado
   (trim + NFKC + minúscula invariante) nunca se almacena ni se registra en claro. Es atómica y
   compartida entre réplicas (`DynamoDbRateLimitStore` con escrituras condicionales y TTL; en local
   `InMemoryRateLimitStore` acotada). Progresiva (`InitialBlock * 2^(strikes-1)`), temporal con tope
   `AUTH_BLOCK_MAX_SECONDS`, decaimiento de strikes tras calma y expiración lógica por marcas de
   tiempo independiente del TTL. Sin bloqueos permanentes y con respuestas idénticas para cuentas
   existentes e inexistentes.
4. **Volumen global: solo detección, métrica y alerta.** `GlobalAttemptMonitor` es un contador local
   acotado por réplica (sin escritura en un ítem compartido que se vuelva punto caliente), **nunca
   rechaza** un intento. Al superar `AUTH_GLOBAL_LIMIT` en la ventana emite una línea estructurada
   `auth.global_volume threshold_exceeded ... action=detect_only` una vez por ventana; en AWS se
   convierte en métrica/alog (CloudWatch Logs metric filter + alarma) y no bloquea el login de otros
   usuarios.
5. **Riesgo residual aceptado:** un tercero puede causar demoras temporales a una cuenta enviando
   fallos desde muchas IPs; el impacto está acotado por el tope de espera, decaimiento y expiración
   (nunca permanente) y es observable mediante la alerta.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Leer el primer valor de `X-Forwarded-For` con un booleano `TRUST_PROXY` | El cliente controla el primer valor; rotación de IPs ficticias evade el límite |
| Confiar en cualquier `X-Forwarded-For` / `ForwardLimit=null` | Confianza ilimitada; cualquiera falsifica su IP |
| Confiar en loopback por defecto del framework | En un contenedor o sidecar local un cliente podría llegar por loopback y falsificar el encabezado |
| Bloquear con el contador global | Un atacante bloquea el login de todos los usuarios legítimos (DoS global) |
| Contador global único en DynamoDB | Punto caliente de escritura por cada intento de login |
| Solo regla WAF por IP | No frena un ataque distribuido con muchas IPs contra una cuenta |

## Consecuencias

- `compose.yaml` local no configura proxies confiables: usa la IP de la conexión. Los entornos con
  proxy deben declarar `TRUSTED_PROXIES`/`TRUSTED_PROXY_NETWORKS` y un `FORWARDED_HEADERS_LIMIT`
  entero en `[1, 4]`; un valor fuera de rango o no entero falla cerrado al arrancar (sin recorte).
- La configuración Terraform de 4b-2a crea el ALB interno con
  `xff_header_processing_mode=preserve`, `drop_invalid_header_fields=true`,
  `enable_deletion_protection=true`, listener HTTPS 443, el SG de tareas aceptando solo el SG del
  ALB por 8080, `TRUSTED_PROXY_NETWORKS` con los CIDR de las subredes app y
  `FORWARDED_HEADERS_LIMIT=1`; la alarma de CloudWatch sobre el log
  `auth.global_volume threshold_exceeded` sigue pendiente para 4c. El laboratorio local usa
  `203.0.113.0/24` como red sintética **TEST-NET-3 / RFC 5737 de documentación, no internet
  público** (dividida en redes internas y de borde por zona), no como representación de un host
  público productivo.
- Pruebas: `ForwardedHeadersTests` (incluye rechazo de 0, 5, -1 y no entero en lectura del entorno
  y en `ApplyTo`), `AccountKeyHasherTests`, `RateLimitTests`, `DynamoDbRateLimitStoreTests`,
  `poc/tests/regression_client_ip.py` y `poc/tests/regression_rate_limit.py`.

## Decisión — degradación controlada ante falla del almacén compartido (corrección V-07)

### Contexto del hallazgo

Si DynamoDB no respondía, la excepción de `DynamoDbRateLimitStore` subía hasta el manejador global
y `POST /api/v1/auth/login` devolvía `500 internal_error`: nadie podía iniciar sesión durante la
caída. Tampoco se acepta fallar abiertamente (sin límite): la decisión es degradación controlada por
réplica con un almacén local acotado y las mismas capas, volviendo a DynamoDB al recuperarse.

### Responsabilidades y mínimo privilegio de la tabla DynamoDB (revisión PR #2)

- **La aplicación no administra la tabla ni su TTL.** `DynamoDbRateLimitStore` dejó de llamar a
  `DescribeTable`, `CreateTable` y `UpdateTimeToLive` en runtime. La tabla debe existir antes de
  recibir tráfico; si falta o los permisos son insuficientes, el error se clasifica como permanente,
  se registra `auth.rate_limit.store_error ... action=fail_closed` y `/api/v1/health/ready` responde
  `503 not_ready` (la vista de proceso `/api/v1/health/live` sigue `200`).
- **Operaciones reales usadas y permiso IAM derivado:** `GetItem` (lectura del contador, `Peek` y
  sonda de readiness), `PutItem` (escritura condicional del contador con el atributo `ttl`) y
  `DeleteItem` (`Reset` tras login exitoso). El rol de tarea de AWS solo necesita
  `dynamodb:GetItem`, `dynamodb:PutItem` y `dynamodb:DeleteItem` sobre el ARN exacto de la tabla, sin
  `dynamodb:*`, sin índices, sin comodines y sin permisos de administración de tabla/TTL. Terraform
  crea la tabla y la política mínima en el bloque 4; queda anotado como pendiente en el plan local
  sin desarrollarlo en este bloque.
- **Expiración lógica independiente del TTL asíncrono:** DynamoDB TTL borra ítems de forma asíncrona
  y puede demorar horas; `RateLimitMath` decide siempre por ventana, bloqueo y strikes usando las
  marcas de tiempo guardadas. Un ítem vencido que todavía existe se resetea lógicamente al leerlo
  (`DynamoDbRateLimitStoreTests.Expired_item_kept_past_ttl_is_reset_logically_using_only_data_operations`).
- **Inicializador local idempotente:** `lab/FleetSec.DynamoInit` crea la tabla (`pk` string, modo
  `PAY_PER_REQUEST`) y habilita TTL sobre `ttl` cuando falta, tolera `ResourceInUse` de otro
  inicializador y en corridas siguientes no cambia nada; es un job one-shot separado de la aplicación
  (`docker/Dockerfile.dynamo-init`). En AWS la misma responsabilidad será de Terraform (bloque 4).

### Arranque ordenado y salud vivo/listo (revisión PR #2 y corrección por operación)

- **Orden oficial de Docker Compose:** `dynamodb-local` tiene healthcheck que ejecuta una operación
  real de su API (`DynamoDB_20120810.ListTables`), no un simple puerto abierto; `dynamodb-init`
  depende de `dynamodb-local` con `condition: service_healthy`; `secure` depende de
  `dynamodb-local` `service_healthy` y de `dynamodb-init` `service_completed_successfully`. Compose
  no arranca Secure antes de que el inicializador termine, y el healthcheck de Secure usa
  `/api/v1/health/ready`. El arnés de evidencia espera con límite de tiempo y error explícito (logs
  de los servicios) sin `sleep` fijo de arranque.
- **Vivo (`/api/v1/health/live`, y compatibilidad `/api/v1/health`):** solo indica que el proceso
  responde; nunca consulta DynamoDB y responde `200` aunque el almacén esté caído o mal configurado.
- **Listo (`/api/v1/health/ready`):** responde `200` con `status=ready` o `status=degraded`;
  `503` con `status=not_ready` mientras haya un fallo permanente o la comprobación inicial esté
  incompleta (`starting`). La respuesta es solo estado cacheado (`status`, `ready`, `service`,
  `version`): no hace una consulta a DynamoDB por petición y no revela tabla, claves, operaciones,
  motivos ni excepciones.
- **Estado independiente por operación de datos:** `DegradingRateLimitStore` mantiene un estado
  atómico para `read` (`GetItem`), `write` (`PutItem`) y `delete` (`DeleteItem`). Cada llamada exacta
  de `DynamoDbRateLimitStore` notifica su resultado con un ticket tomado antes de la llamada; un
  resultado viejo no pisa uno más reciente de la misma operación. El éxito de una operación nunca
  recupera a otra. Un fallo permanente se mantiene hasta que esa misma operación demuestre éxito; un
  fallo transitorio no se transforma en permanente y no rebaja un permanente ya registrado. El
  estado global es `not_ready` hasta completar la comprobación inicial de las tres operaciones,
  `ready` si las tres están sanas, `degraded` (listo) si alguna falla de forma transitoria y
  `not_ready` mientras alguna esté en fallo permanente. `HitAsync` compuesto atribuye lectura y
  escritura a sus llamadas exactas; no hay un estado global único que una lectura exitosa pueda
  limpiar.
- **Comprobaciones directas y claves de prueba reservadas:** `RateLimitReadinessMonitor` ejecuta
  primero una comprobación directa de `GetItem`, `PutItem` y `DeleteItem` en ese orden, sin pasar
  por `HitAsync`/`PeekAsync`/`ResetAsync` compuestos. Distingue autorización (`access_denied`),
  configuración (`configuration`), condición no cumplida (`ConditionalCheckFailedException`, que
  demuestra que el permiso existe) y fallo transitorio (`unavailable|timeout|throttled`). La clave
  de prueba vive en el espacio reservado `__fleetsec_probe__:<instanceId>`, que los generadores de
  claves del rate limiter (`ip:...`, `ip:...:acct:...`, `acct:...`) no pueden producir; es única por
  réplica e instancia. `PutItem` condiciona a `attribute_not_exists(pk) OR #probeOwner = :owner` y
  `DeleteItem` a `attribute_exists(pk) AND #probeOwner = :owner`, así que nunca sobrescribe ni borra
  elementos ajenos. La escritura reutiliza la misma clave por instancia aunque el borrado esté
  denegado (acumulación acotada a un ítem por instancia) y lleva `ttl` como respaldo; la sonda de
  borrado limpia explícitamente el ítem con la condición de propietario. Nunca toca contadores
  reales.
- **Recuperación selectiva en segundo plano:** mientras exista un fallo permanente, el monitor
  recompueba solo las operaciones afectadas, una a la vez por operación y réplica, usando
  `AUTH_DYNAMO_TIMEOUT_MS` como timeout. El intervalo base es
  `AUTH_DYNAMO_READINESS_INTERVAL_MS` (por defecto **2000 ms**, rango validado **500–30000 ms**),
  con backoff exponencial acotado a **30 s** y jitter igual (`50–100 %` del retardo: primer reintento
  ~1–2 s, luego ~2–4, 4–8, 8–16 y tope ~15–30 s). Al recuperarse todas, cesan las comprobaciones
  extra y el monitor espera una nueva transición. Trade-off: costo bajo (una lectura/escritura/borrado
  puntual por operación afectada y réplica, sin tráfico de login) frente a detección de corrección
  acotada entre ~1 s y ~30 s según la antigüedad del fallo y el jitter; la comprobación inicial de
  arranque es inmediata para no retrasar la entrada en servicio. El arranque con DynamoDB caído
  queda `degraded` listo; con error permanente queda vivo pero `not_ready`; los eventos existentes
  de degradación/recuperación/error permanente se conservan visibles.
- **Eventos de readiness:** solo se registran cambios de estado por operación con
  `auth.rate_limit.readiness operation=<read|write|delete> state=<healthy|transient|permanent>
  reason=<none|unavailable|timeout|throttled|access_denied|configuration|unexpected>`, sin claves de
  prueba, nombres de tabla, datos personales ni excepciones completas. Las sondas no abren el
  circuito; la degradación y sus eventos siguen disparándose por las operaciones reales de login.
- **Conexión al balanceador AWS (implementada en 4b-2a):** el target group del ALB usa health check
  HTTP `GET /api/v1/health/ready` (matcher `200`). Ese endpoint responde `503` cuando el proceso
  está vivo pero no listo (comprobación inicial incompleta o fallo permanente de una operación de
  DynamoDB); el ALB mantiene la tarea fuera de rotación mientras no devuelva `200`. `/api/v1/health/live`
  sigue siendo la sonda de vida del proceso.

### Comparación con práctica de empresas grandes

| Aspecto | Práctica habitual (p. ej. Flyway/Liquibase/Alembic, Terraform/CloudFormation, Kubernetes/ECS/ALB) | Implementación en este repo |
|---|---|---|
| Propiedad del esquema/tabla | La aplicación solo hace DML; un job de migración/inicialización o IaC crea y versiona los recursos | Inicializador one-shot local `FleetSec.DynamoInit`; Terraform en bloque 4; Secure solo GetItem/PutItem/DeleteItem |
| Mínimo privilegio IAM | Políticas por acción y ARN de tabla, sin `dynamodb:*` ni administración de tabla/TTL en el rol de la app | Lista exacta de tres acciones sobre el ARN de la tabla, documentada y pendiente de Terraform bloque 4 |
| Arranque ordenado | `initContainers`/migraciones antes de réplicas, `depends_on` con healthchecks o orquestador con condiciones | Compose `service_healthy` (API real) -> `service_completed_successfully` del inicializador -> Secure |
| Liveness vs readiness | `/live` independiente de dependencias y `/ready` que falla solo por causas permanentes por operación, no por un estado global; el ALB retira tareas no listas | `/api/v1/health/live` y `/api/v1/health/ready` con estado atómico por operación, sondas directas y recuperación selectiva en segundo plano; target group del ALB con health check `GET /api/v1/health/ready` matcher 200 (4b-2a) |
| TTL como recolección de basura | La lógica de negocio expira por marcas de tiempo; el TTL solo limpia almacenamiento asíncrono | `RateLimitMath` Decide por ventana/bloque/strikes; prueba con ítem vencido aún presente |

### Clasificación de fallas (transitoria vs permanente)

`RateLimitFailureClassifier` separa:

- **Transitoria** (`RateLimitFailureKind.Transient`): errores de red/socket/`IOException`,
  `HttpRequestException`, timeouts (`TimeoutException`, `TaskCanceledException`,
  `OperationCanceledException` de nuestro presupuesto, no la cancelación del cliente), HTTP 429/5xx
  del servicio y códigos de DynamoDB de throttling o indisponibilidad **después de los reintentos
  acotados del SDK** (`ProvisionedThroughputExceededException`, `ThrottlingException`,
  `RequestLimitExceeded`, `LimitExceededException`, `ServiceUnavailable`, `InternalServerError`,
  `RequestTimeout`, etc.). Motivos estructurados de baja cardinalidad: `unavailable`, `timeout`,
  `throttled`.
- **Permanente** (`RateLimitFailureKind.Permanent`): configuración o permisos, p. ej.
  `AccessDeniedException`/HTTP 401/403, `ValidationException`/HTTP 400, tabla inexistente no
  recuperable, `ArgumentException`/`InvalidOperationException` de configuración y errores
  inesperados. Motivos: `access_denied`, `configuration`, `unexpected`. Un error de permisos o
  configuración es siempre permanente: los 401/403 y los códigos de acceso denegado o de
  configuración se evalúan antes de buscar fallas de red/E-S/timeout envueltas, y un permanente
  dentro de un `AggregateException` prevalece sobre cualquier error transitorio agregado. Un
  error de servicio de AWS sin código/estado de servicio explícito con una falla de red o timeout
  adentro sí se clasifica como transitorio.

Las fallas **permanentes no se degradan ni se ocultan como una caída**: se registra
`auth.rate_limit.store_error store=dynamodb kind=permanent reason=<motivo> action=fail_closed` y la
excepción sigue al manejador global, que responde `500 {"error":"internal_error"}` sin detalles
técnicos. Es un fallo cerrado visible para el operador hasta corregir configuración/permisos; no se
usa el fallback local ni se abre el circuito.

### Timeouts cortos y circuit breaker

- Presupuesto por operación: `AUTH_DYNAMO_TIMEOUT_MS` (por defecto **3000 ms**, rango 100–5000 ms),
  aplicado con `CancellationTokenSource` enlazado al token del cliente y también como `Timeout` del
  cliente AWS; al vencer, el token entregado a la operación del almacén compartido queda cancelado.
  Reintentos del SDK: `AUTH_DYNAMO_MAX_RETRIES` (por defecto **1**, rango 0–3).
- Circuito por réplica: cerrado → ante una falla transitoria se abre una vez y se registra un solo
  evento de degradación. Mientras está abierto **no se consulta DynamoDB en cada login**; todas las
  capas usan el almacén local. Tras `AUTH_DYNAMO_BREAKER_SECONDS` (por defecto **30 s**, rango
  1–300 s) se permite **un único probe controlado** (un lock impide probes concurrentes; las demás
  peticiones siguen en local). Si el probe tiene éxito el circuito se cierra y se registra un solo
  evento de recuperación; si falla transitoriamente se mantiene abierto y renueva el enfriamiento
  sin duplicar el evento de degradación; si falla permanentemente se registra el error y se propaga.
  Con operaciones concurrentes sincronizadas, el lock garantiza que solo una llegue al almacén
  compartido como probe mientras las demás usan la memoria local; al éxito se emite un solo evento
  de recuperación y las operaciones siguientes vuelven al almacén compartido.
- `DegradingRateLimitStore` es un decorador sobre `IRateLimitStore`: `RateLimiter` y el endpoint de
  login no conocen DynamoDB ni el circuito, y las implementaciones (`InMemoryRateLimitStore`,
  `DynamoDbRateLimitStore`) siguen separadas detrás de la interfaz.

### Memoria local acotada en degradación

- El fallback es `InMemoryRateLimitStore` con el mismo `AUTH_MEMORY_MAX_ENTRIES` (por defecto 10 000)
  y las mismas capas y transiciones (`RateLimitMath`), con expiración lógica y barrido de vencidos en
  cada operación.
- **Nunca se expulsa un contador con bloqueo activo ni ningún contador no vencido.** Cuando la
  capacidad se alcanza con entradas no vencidas, las claves nuevas se rechazan temporalmente con
  `429 too_many_attempts` y `Retry-After` acotado a 1–5 s; no se responde 500 y no se permite pasar
  sin límite. Las claves ya presentes siguen contando y pueden bloquearse normalmente; al expirar
  entradas se recupera capacidad. Expulsar contadores no bloqueados permitiría rotar claves para
  reiniciar el conteo (quedar abierto), por eso no se hace.
- La saturación se observa una sola vez por episodio con
  `auth.rate_limit.memory_saturated store=local_memory capacity=<n> action=reject_new_keys`.

### Conservación de contadores degradados al recuperarse

Los contadores creados en la memoria local durante la degradación **no se descartan al volver
DynamoDB**. Tras cerrar el circuito, si la clave todavía tiene estado local no vencido, la operación
se aplica también al almacén local y se combina la decisión más estricta (bloqueo y mayor
`Retry-After`) con la de DynamoDB; `Peek` y `Reset` siguen la misma superposición. El estado local
permanece hasta que expira lógicamente o un login exitoso lo resetea. Así un bloqueo generado
durante la caída sigue vigente en esa réplica después de recuperarse y no se pierde antes de tiempo.

### Eventos estructurados (solo transiciones, sin datos personales)

| Evento | Cuándo | Campos |
|---|---|---|
| `auth.rate_limit.degraded` (Warning) | solo `Closed → Open` | `store=dynamodb fallback=local_memory reason=<unavailable|timeout|throttled> action=degrade` |
| `auth.rate_limit.recovered` (Information) | solo `Open → Closed` | `store=dynamodb fallback=local_memory action=recover` |
| `auth.rate_limit.store_error` (Error) | falla permanente, visible | `store=dynamodb kind=permanent reason=<access_denied|configuration|unexpected> action=fail_closed` |
| `auth.rate_limit.readiness` (Information/Warning/Error) | solo al cambiar el estado de una operación | `operation=<read|write|delete> state=<healthy|transient|permanent> reason=<none|unavailable|timeout|throttled|access_denied|configuration|unexpected>` |
| `auth.rate_limit.memory_saturated` (Warning) | solo al entrar en saturación | `store=local_memory capacity=<n> action=reject_new_keys` |

Nunca se emite un evento de degradación/recuperación por petición ni en probes fallidos repetidos.
Los campos son de baja cardinalidad (estado/motivo/acción/capacidad fija) y no incluyen usuarios,
contraseñas, tokens, cuentas HMAC, IPs ni datos personales; son sumables para métricas y alarmas.

### Riesgo residual aceptado durante la degradación

- Mientras el circuito está abierto, los límites son **por réplica**: no existe garantía distribuida
  entre réplicas (cada una mantiene su propia memoria acotada) y el estado degradado no se comparte.
  Un atacante puede obtener hasta el límite local de cada réplica activa; al recuperarse DynamoDB,
  los contadores degradados se conservan localmente hasta expirar pero no se reconcilian entre
  réplicas. La métrica de degradación permite alertar y acotar la ventana.
- La memoria local se pierde si el proceso se reinicia durante la degradación (estado acotado y
  temporal; el reinicio de réplica también reinicia su ventana local).
- Con la memoria llena de entradas no vencidas, las claves nuevas reciben 429 temporal (1–5 s por
  respuesta); es un rechazo acotado y observable, no un fallo abierto ni un 500.
- Los errores permanentes de configuración/permisos fallan cerrados con 500 genérico y log de error
  hasta corregirlos; no se confunden con una caída transitoria.

### Pruebas y configuración

- Unitarias: `RateLimitResilienceTests` (clasificación transitoria/permanente con errores
  envueltos de AWS y `AggregateException`, permisos/configuración siempre permanentes y fail-closed
  sin memoria local, circuito abierto sin llamadas por petición, probe único controlado, timeout
  con cancelación del token entregado al almacén compartido, recuperación concurrente determinista
  con reloj controlado, conservación de contadores degradados, saturación sin expulsión de
  bloqueos, eventos únicos, readiness lista/degradada/no lista y recuperación sin reinicio),
  `RateLimitOperationReadinessTests` (cliente simulado que deniega GetItem/PutItem/DeleteItem por
  separado, estado independiente y persistente por operación, recuperación selectiva y limpieza,
  claves reservadas únicas y acotadas, condiciones contra elementos ajenos, transiciones sin PII ni
  infraestructura, resultados concurrentes/obsoletos, arranque en degradado y backoff/intervalo
  validados; integración real contra DynamoDB Local para operaciones directas, aislamiento y
  limpieza), `DynamoInitTests` (inicializador idempotente y carrera de creación),
  `DynamoDbRateLimitStoreTests` (expiración lógica con ítem vencido aún presente y solo operaciones
  de datos) y `RateLimitTests`.
- Integración Docker: `poc/tests/regression_rate_limit.py` (normal con DynamoDB, login legítimo con
  Dynamo detenido o inalcanzable, fuerza bruta por IP y muchas IPs contra una cuenta con 429 durante
  degradación, dos réplicas con límites locales separados, eventos de degradación/recuperación sin
  duplicados ni PII, retorno al estado compartido y conservación de contadores, error permanente
  visible y saturación de memoria; el escenario F falla explícitamente si alguna réplica degrada) y
  `poc/tests/regression_startup_readiness.py` (orden de compose, inicializador idempotente, fuente
  sin operaciones de administración, arranque con Dynamo caído listo degradado, tabla inexistente
  viva/no lista, payload de listo sin infraestructura y recuperación sin reinicio).
- El límite global sigue siendo solo detección/métrica/alerta (`GlobalAttemptMonitor`); nunca
  rechaza un login.

## Referencias

- `src/FleetSec.Api.Secure/ForwardedHeadersConfig.cs`, `AccountKeyHasher.cs`,
  `RateLimiting/GlobalAttemptMonitor.cs`, `RateLimiting/RateLimiter.cs`
- `docs/adr/0004-private-endpoints-no-nat.md`
- `docs/findings.md` V-07
