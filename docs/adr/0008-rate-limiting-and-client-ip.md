# ADR-0008 — Rate limiting por capas y resolución de IP del cliente detrás de proxies

- **Estado:** aceptado (ronda de revisión de bloques 1-2); implementación local y guía para bloques 4-5
- **Fecha:** 2026-12-24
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
3. **`ForwardLimit` acotado:** por defecto 1, máximo duro 4 (se recorta a `[1, 4]`; nunca `null`).
   Se procesa solo `X-Forwarded-For` (no `Proto`/`Host`).
4. **Sin confianza ilimitada:** `TRUST_PROXY=true` deja de existir como interruptor; un despliegue
   sin proxies explícitos usa la IP de la conexión.

### Configuración AWS (CloudFront → ALB → ECS)

Orden: **CloudFront → ALB → ECS Fargate**. El ALB es el proxy inmediato de la aplicación.

- **CloudFront** envía el encabezado `X-Forwarded-For` con la IP del visor; si el cliente envía un
  `X-Forwarded-For` falsificado, CloudFront agrega la IP real del visor al final.
- **ALB** debe **preservar** el `X-Forwarded-For` que recibe de CloudFront:
  `xff_header_processing_mode = "preserve"` (no `append`, que agregaría la IP del borde de
  CloudFront y desplazaría la IP real). La app confía **solo en la red/subredes privadas del ALB**
  como proxy inmediato (`TRUSTED_PROXY_NETWORKS`, por ejemplo los CIDR de las subredes `app` de las
  dos AZ, o `TRUSTED_PROXIES` con las IPs del ALB si están fijadas), con `FORWARDED_HEADERS_LIMIT=1`.
  Así el middleware toma el valor derecho agregado por el proxy de confianza e ignora cualquier
  prefijo falsificado por el cliente.
- **Security Group de ECS:** acepta tráfico de la aplicación **solo desde el Security Group del
  ALB** (no desde internet ni desde otros rangos). El SG del ALB acepta solo el SG administrado de
  CloudFront VPC Origins (o el prefix list de CloudFront en el respaldo).
- **Respaldo declarado (ALB público detrás de CloudFront):** si VPC Origins no está disponible en la
  cuenta/plan, se usa un ALB público con WAF regional y SG restringido al **prefix list de
  CloudFront** como origen de CloudFront (ADR-0004). El ALB sigue siendo el único proxy inmediato de
  ECS y conserva `xff_header_processing_mode = "preserve"`; la app mantiene la misma confianza
  explícita en la red del ALB y `ForwardLimit=1`. El SG de ECS sigue aceptando solo al ALB.
- **WAF:** la regla de rate limit por IP (1000 req/5 min en login) es complementaria en el borde;
  **no detiene un ataque distribuido** con muchas IPs contra una misma cuenta. Por eso existe la
  capa por cuenta en la aplicación.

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
  proxy deben declarar `TRUSTED_PROXIES`/`TRUSTED_PROXY_NETWORKS` y `FORWARDED_HEADERS_LIMIT<=4`.
- La configuración de Terraform del bloque 4-5 debe crear el ALB con
  `xff_header_processing_mode=preserve`, el SG de ECS aceptando solo el SG del ALB y la alarma de
  CloudWatch sobre el log `auth.global_volume threshold_exceeded`; el laboratorio local usa
  `203.0.113.0/24` como red sintética **TEST-NET-3 / RFC 5737 de documentación, no internet
  público** (dividida en redes internas y de borde por zona), no como representación de un host
  público productivo.
- Pruebas: `ForwardedHeadersTests`, `AccountKeyHasherTests`, `RateLimitTests`,
  `DynamoDbRateLimitStoreTests`, `poc/tests/regression_client_ip.py` y
  `poc/tests/regression_rate_limit.py`.

## Referencias

- `src/FleetSec.Api.Secure/ForwardedHeadersConfig.cs`, `AccountKeyHasher.cs`,
  `RateLimiting/GlobalAttemptMonitor.cs`, `RateLimiting/RateLimiter.cs`
- `docs/adr/0004-private-endpoints-no-nat.md`
- `docs/findings.md` V-07
