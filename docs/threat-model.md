# Modelo de amenazas — FleetSec Security Program

Estado: vigente (bloque 1). Contexto: prueba técnica de Ingeniería de Ciberseguridad.
Todos los datos, usuarios, credenciales y registros de este repositorio son **ficticios** (dominios
`example.test`, documentos `100000000X`, placas `FLT00X`).

## 1. Alcance y contexto

FleetSec S.A.S. opera telemetría de flotas de más de 60.000 vehículos y trata datos personales bajo la
Ley 1581 de 2012 (Colombia) con ISO 27001:2022 en proceso de implementación. No existe un programa de
seguridad maduro: el Ingeniero de Ciberseguridad es el primer rol dedicado.

Este modelo cubre dos superficies:

1. **La API de laboratorio** (`FleetSec.Api.Vulnerable` / `FleetSec.Api.Secure`): misma superficie
   funcional, una con las 13 debilidades del bloque 2 y otra con su remediación. Corre 100% local con
   `docker compose`.
2. **La plataforma objetivo en AWS** (bloque 4 en adelante): cuenta única del plan gratuito, sin
   Organizations, región `us-east-1`.

## 2. Activos

| Activo | Descripción | Clasificación |
|---|---|---|
| Datos de conductores | nombre, documento, correo, teléfono (Ley 1581) | PII — confidencial |
| Telemetría de vehículos | placa, velocidad, odómetro, estado | interno |
| Sesiones (JWT) | tokens de acceso a la API | confidencial |
| Credenciales de servicio | API keys de servicios internos (p. ej. `fleetpay-sim`) | secreto |
| Evidencia del laboratorio | logs, capturas de PoC, reportes | interno |
| Infraestructura AWS | VPC, ECS Fargate, RDS, S3, KMS, WAF, CloudTrail | crítico |
| Pipeline CI/CD | GitHub Actions con OIDC hacia AWS | crítico |
| Datos de producción del escenario | `fleetpay-prod-drivers` (45.7 GB exfiltrados en el breach) | PII — crítico |

## 3. Actores y fronteras de confianza

| Actor | Confianza | Nota |
|---|---|---|
| Cliente anónimo de internet | nula | solo `/health`, `/openapi.yaml`, login |
| Conductor autenticado (`driver`) | baja | solo sus propios datos |
| Supervisor (`supervisor`) | media | crea usuarios (rol forzado a `driver`) |
| Administrador (`admin`) | alta | gestión de usuarios |
| Servicios internos simulados | alta pero no expuestos | `fleetpay-sim`, `diag-sim`, `metadata-sim` — en redes internas del compose; solo los proxies de borde de mapa fijo publican los puertos mínimos en `127.0.0.1` |
| Atacante externo | nula | escenario del breach (credenciales AWS comprometidas, IP Tor) |
| Atacante con acceso a internet público | nula | lee el repo público: por eso no puede haber secretos reales |
| GitHub Actions | confianza condicionada | OIDC con trust policy restringida a repo + environment |

Fronteras: (F1) internet → CloudFront/WAF → ALB; (F2) ALB → ECS Fargate en subred privada;
(F3) ECS → RDS/KMS/Secrets Manager por endpoints privados; (F4) runner de GitHub → AWS por OIDC;
(F5) contenedor Vulnerable → servicios simulados internos del compose (es la frontera que rompen SSRF
y la credencial filtrada).

## 4. Amenazas y controles

STRIDE por superficie, con el requisito del PDF que lo cubre.

| # | Amenaza (STRIDE) | Escenario concreto | Control / requisito |
|---|---|---|---|
| T1 | Spoofing | Suplantar sesión de otro usuario con un JWT `alg:none` | **V-02**: validación estricta de algoritmo HS256 + firma + issuer/audience/lifetime |
| T2 | Spoofing | Fuerza bruta o credential stuffing contra `/auth/login` | **V-07**: capas progresivas y temporales por IP, IP+cuenta y cuenta (HMAC-SHA256 con clave separada, compartida entre réplicas); volumen global solo detección/alerta; cliente IP por `UseForwardedHeaders` estándar con proxies explícitos y `ForwardLimit<=4` (ADR-0008) |
| T3 | Tampering | Inyección SQL en el buscador de vehículos | **V-01**: consulta parametrizada + validación de formato de placa |
| T4 | Tampering | Escalada de privilegios enviando `role=admin` al crear usuario | **V-05**: DTO sin campos de privilegio; `role` siempre `driver` |
| T5 | Repudiation | Acciones sin rastro | Logs JSON estructurados + CloudTrail (bloque 4) + Object Lock en evidencia |
| T6 | Information disclosure | Lectura de archivos arbitrarios en `/reports/download` | **V-06**: allowlist de nombre + verificación de contención canónica |
| T7 | Information disclosure | XXE en la importación de telemetría XML | **V-04**: `DtdProcessing.Prohibit`, `XmlResolver = null` |
| T8 | Information disclosure | PII en texto plano en logs de la app | **V-08**: solo `driver_id` (pseudonimizado, Ley 1581) en los 5 niveles; redacción como respaldo en mensajes, excepciones y scopes; prohibición de nombres/documentos/contactos; retención y eliminación documentadas |
| T9 | Information disclosure | IDOR en `/drivers/{id}` | **V-09**: verificación de propiedad (`sub` == `user_id`) y `403` |
| T10 | Information disclosure | Secreto embebido o broker accesible por SSRF | **V-10**: entorno/archivo/URL de broker en memoria; Secrets Manager en AWS; nunca otro archivo del repo. Aislamiento de zonas: Vulnerable no comparte red ni depende del broker/Secure; el broker exige certificado cliente con cadena válida contra su CA en memoria (enrolamiento por CSR con clave privada local), identidad por consumidor ligada a IP estática, mapa explícito y denegación por defecto; en AWS roles IAM de tareas ECS + Secrets Manager |
| T11 | Information disclosure | SSRF hacia recurso interno o metadatos | **V-03**: allowlist + resolución de todos los A/AAAA, bloqueo de loopback/privadas/link-local/CGNAT/multicast/0/ULA/metadatos y mapeados IPv6; conexión fijada a la IP validada (sin re-resolver DNS), redirects revalidados por salto. Aislamiento: cargas vulnerables en redes internas sin ruta por defecto al anfitrión; no alcanzan `host.docker.internal`, gateways ni puertos publicados de fleetsec aunque el SSRF lo intente |
| T12 | Information disclosure | CORS con origen reflejado y credenciales | **V-11**: allowlist de orígenes, sin `*` con credenciales |
| T13 | Tampering | Cabeceras de seguridad ausentes (clickjacking, sniffing, CSP) | **V-12**: HSTS, CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` |
| T14 | Spoofing | Open redirect usado en phishing | **V-13**: solo rutas relativas internas |
| T15 | Elevation of privilege | Credenciales AWS de larga duración o root con claves | ADR-0002 (OIDC), ADR-0003, política de secretos, regla Config `iam-root-access-key-check` |
| T16 | Elevation of privilege | Rol ECS con `AdministratorAccess` o wildcards | Módulo `security-baseline`: roles por servicio con permisos mínimos |
| T17 | Exfiltration | Descarga masiva de un bucket de datos | CloudTrail S3 data events (toggle por defecto apagado), Sigma regla 4, GuardDuty/Security Hub |
| T18 | Anti-forensics | `cloudtrail:DeleteTrail` durante el incidente | CloudTrail multi-región con validación de archivos, alarma por metric filter, Sigma regla 2 (CRITICAL) |
| T19 | Denial of service | Aplicación alcanzada por internet sin filtro | WAF v2 (SQLi, KnownBadInputs en BLOCK, rate limit 1000 req/5 min por IP en login, geo CO/PE/US) como capa complementaria; no detiene un ataque distribuido por sí solo: la capa por cuenta y la detección global están en la app (ADR-0008) |
| T20 | Supply chain | Dependencia o imagen comprometida | Pipeline DevSecOps (bloque 3): Semgrep, Trivy SCA/imagen, SBOM CycloneDX, Checkov, Gitleaks, imágenes por digest |

## 5. Las 13 vulnerabilidades del laboratorio

| ID | Debilidad (CWE) | CVSSv3 ref. | Dónde vive en Vulnerable | Remediación en Secure |
|---|---|---|---|---|
| V-01 | SQL Injection (CWE-89) | 9.8 | `GET /api/v1/vehicles?plate=` concatena SQL | consulta parametrizada `@plate` + regex de placa |
| V-02 | Broken Auth / JWT `alg:none` (CWE-345) | 9.1 | validador propio acepta `alg:none` | `JwtBearer` con HS256, firma, issuer, audience y lifetime |
| V-03 | SSRF (CWE-918) | 8.8 | `GET /api/v1/diagnostics/fetch?url=` | allowlist de host y esquema, validación de todos los A/AAAA, bloqueo de rangos no públicos/metadatos/mapped y conexión fijada a la IP validada; redirects revalidados |
| V-04 | XXE (CWE-611) | 6.5 independiente (PDF 8.6) | `POST /api/v1/telemetry/import` con `XmlResolver` activo; lee `Fixtures/canary.txt` de la app (`S:U`) | `DtdProcessing.Prohibit` y `XmlResolver = null` |
| V-05 | Mass Assignment (CWE-915) | 8.1 | binding directo de la entidad `User` | DTO sin `role`; rechazo con `400` si viene `role` |
| V-06 | Path Traversal (CWE-22) | 7.5 | `GET /api/v1/reports/download?file=` | regex de nombre + verificación de ruta canónica |
| V-07 | Missing Rate Limiting (CWE-307) | 7.5 | login sin límite de intentos | capas IP / IP+cuenta / cuenta (HMAC-SHA256) progresivas, temporales y compartidas; global solo detección/métrica/alerta sin rechazo |
| V-08 | Logging de PII (CWE-359 / Ley 1581) | 6.5 independiente (PDF 7.5) | PII en logs TRACE..ERROR, incluso en excepciones | solo `driver_id` (dato personal pseudonimizado) + redacción de respaldo en mensajes, excepciones y scopes |
| V-09 | IDOR (CWE-639) | 6.5 | `GET /api/v1/drivers/{id}` sin verificar dueño | `driver` solo lee su registro; `403` en otro caso |
| V-10 | Hardcoded Credentials (CWE-798) | 8.6 independiente (PDF 9.0) | `FleetPayApiKey` en el código | `FLEETPAY_API_KEY(_FILE/_URL)`; ningún literal en Secure; FleetPay externo sostiene `S:C` |
| V-11 | CORS mal configurado (CWE-942) | 4.3 independiente (bonus) | origen reflejado + `Allow-Credentials: true` | allowlist `CORS_ALLOWED_ORIGINS` |
| V-12 | Cabeceras de seguridad ausentes (CWE-693) | 5.3 | sin cabeceras defensivas | middleware de cabeceras (HSTS, CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) |
| V-13 | Open Redirect (CWE-601) | 6.1 | `GET /api/v1/auth/redirect?next=` | solo rutas relativas (`/` inicial, sin `//` ni esquema) |

## 6. Supuestos

- El laboratorio corre en local (`docker compose`), con datos ficticios y sin exposure a internet.
- Los servicios simulados (`fleetpay-sim`, `diag-sim`, `metadata-sim`) representan servicios internos que
  en producción estarían en subred privada; en el laboratorio viven en redes internas sin ruta al
  anfitrión y solo dos proxies de borde de mapa fijo publican los puertos mínimos en `127.0.0.1`
  (18001/18081 y 18002/18000). El contenedor Vulnerable no puede alcanzar el anfitrión ni otros
  proyectos del mismo Docker.
- La cuenta AWS del plan gratuito no permite Organizations, por lo que el bloqueo por SCP del escenario
  del breach se documenta como parte del escenario y no se reproduce (ADR-0003).
- Las dos cuentas aprobadoras del break-glass son de la misma persona (ADR-0006): no es segregación de
  funciones real.
- El PDF pide mínimo 8/10 remediaciones; este repositorio entrega las 10 obligatorias y las 3 bonus.

## 7. Fuera de alcance (decisión vigente para la entrega)

- **Sin despliegue real en AWS ni conexión de cuenta AWS:** la ficha no exige cuenta AWS ni despliegue
  real; la decisión vigente es no desplegar (ADR-0003). La IaC de `modules/security-baseline` e
  `infra/staging` se valida localmente con `terraform validate`, `terraform test`, plan offline y
  Checkov; el apply real, el preflight de cuenta y la medición del puntaje de Security Hub son
  N/A operativo sin cuenta AWS.
- **Entregables de la ficha completos:** el pipeline DevSecOps, el módulo Terraform, el informe VAPT
  en PDF, las reglas Sigma, el playbook IR, el mapeo MITRE ATT&CK, el RCA, el resumen CEO y el plan de
  remediación P1/P2/P3 están versionados y verificados localmente.
- **Video de sustentación:** queda reservado el lugar del enlace en el README; se publica después del
  merge.
- **Mejoras fuera de la ficha:** se consolidan en la sección «Desafíos y Próximos Pasos» del README.
