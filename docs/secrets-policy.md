# Política de secretos — FleetSec Security Program

Estado: vigente (bloque 1). Aplica al repositorio `fleetsec-security-program`, al entorno local de
`docker compose` y a la cuenta AWS del plan gratuito (bloques 4-5).

## 1. Clasificación

| Clase | Definición | Ejemplo en este repo |
|---|---|---|
| **Secreto real** | Permite acceso a un sistema real. **Prohibido en el repo**, en cualquier forma | credenciales AWS, tokens de GitHub, claves privadas, contraseñas productivas |
| **Valor sintético** | No abre ningún sistema real; solo funciona contra un servicio simulado local | `FLEETPAY_API_KEY` del lab (V-10), `JWT_SIGNING_KEY` de desarrollo, contraseñas semilla `FleetSec!Demo2026` |
| **Dato ficticio** | PII inventada, sin persona real detrás | dominios `example.test`, documentos `100000000X`, placas `FLT00X` |

Regla base: si un valor permite abrir un sistema real, no entra al repositorio; si es sintético, se
declara con el prefijo `SYNTHETIC` en la documentación y solo sirve contra el servicio simulado del
compose.

## 2. Prácticas prohibidas

- Access keys de AWS de larga duración (de usuario IAM o de root). CI/CD entra por **OIDC** (ADR-0002).
- Secretos en código, en `appsettings*.json`, en `compose.yaml` con valor real, en variables de CI
  versionadas o en el historial de git.
- "Mover" un secreto a otro archivo del repositorio (regla explícita del PDF para V-10).
- Claves privadas SSH de larga duración para desplegar.
- Desactivar la protección de push de GitHub o el escaneo de secretos del repositorio.
- Desactivar un escáner de secretos sin excepción documentada.

## 3. Prácticas aprobadas

| Contexto | Mecanismo |
|---|---|
| AWS desde GitHub Actions | OIDC con trust policy restringida a repo + environment, `id-token: write` solo en el job de AWS |
| AWS desde la sesión de ejecución | credenciales temporales con MFA (propuesta de Pi en la anotación de acceso a AWS); nunca root, nunca access key |
| API en ejecución | variables de entorno, archivo montado o URL interna de un broker en memoria (`FLEETPAY_API_KEY(_FILE/_URL)`, `JWT_SIGNING_KEY(_FILE/_URL)`, `AUTH_ACCOUNT_HMAC_KEY(_FILE/_URL)`, `FLEETPAY_URL`, `DIAG_ALLOWED_HOSTS`, `CORS_ALLOWED_ORIGINS`). Secure se niega a arrancar si la clave JWT o la clave HMAC de cuenta faltan, tienen menos de 256 bits de material (medidos en bytes), son conocidas/de baja entropía o si ambas son la misma clave |
| API en AWS | Secrets Manager entregado a la tarea ECS por su IAM role (no en la definición desplegada): Terraform crea `fleetsec-staging-jwt-signing-key` y `fleetsec-staging-auth-account-hmac-key` **sin versión** y cifrados con la CMK `secrets`; los valores se cargan fuera de banda antes del primer arranque real, nunca en el repositorio |
| Credencial de RDS | Secreto maestro administrado de RDS (`manage_master_user_password`) cifrado con la CMK `rds`, con `aws_secretsmanager_secret_rotation` a 30 días y **sin `rotation_lambda_arn`**: RDS rota el secreto sin Lambda (`docs/adr/0016-terraform-security-baseline-4a.md`, `docs/terraform-baseline.md` 4b-1). El SG de RDS no tiene reglas y ninguna tarea ECS lee este secreto |
| Estado de Terraform | bucket dedicado con SSE-KMS, versionado y `use_lockfile` (ADR-0005) |
| Evidencia | bucket dedicado con SSE-KMS, versionado y Object Lock COMPLIANCE |

## 4. Rotación

- Credencial de RDS: secreto maestro administrado por RDS con rotación de **30 días sin Lambda**
  (`aws_secretsmanager_secret_rotation` sin `rotation_lambda_arn`), cifrado con la CMK `rds`.
- CMK por servicio (`rds`, `s3`, `ecs`, `secrets`, `ecr`, `dynamodb`) con rotación anual y key policy
  sin `Principal "*"` (bloque 4a/4b-1).
- `JWT_SIGNING_KEY` y `AUTH_ACCOUNT_HMAC_KEY` del lab: claves aleatorias generadas por
  `secrets-broker` en memoria en cada `docker compose up` y servidas solo por mTLS en la zona segura;
  no se escriben en archivos, volúmenes ni variables de entorno de contenedores. En AWS se sirven
  desde Secrets Manager (claves separadas) y la rotación de la clave JWT invalidaría las sesiones
  activas.
- **Rotación de los secretos de la app en AWS (procedimiento manual).** Terraform crea los secretos sin
  versión; antes del primer arranque real un operador autorizado carga cada valor fuera de banda (por
  ejemplo con `aws secretsmanager put-secret-value`, canal controlado, sin pegarlo en el repositorio,
  en logs ni en la definición de la tarea) y reinicia el servicio para que la tarea reciba la versión
  nueva. Rotación manual: (1) generar el valor nuevo fuera del repo; (2) crear la versión nueva con
  `AWSCURRENT` en el secreto correspondiente; (3) reiniciar las tareas para que tomen el valor;
  (4) confirmar que las sesiones nuevas funcionan. Rotar `JWT_SIGNING_KEY` invalida las sesiones
  activas; rotar `AUTH_ACCOUNT_HMAC_KEY` cambia los hashes de cuenta existentes (los contadores por
  cuenta viejos dejan de corresponder). **Riesgo aceptado:** no hay rotación automática porque requiere
  soporte de versiones de clave en la aplicación; queda pendiente en backlog con el skip `CKV2_AWS_57`
  documentado.
- La credencial FleetPay de la zona segura también la genera `secrets-broker` en memoria con
  entropía propia y es distinta de la sintética de V-10. El valor sintético de V-10 no se rota: no
  abre nada real y solo lo usa el `fleetpay-sim` de la zona vulnerable (derivado del fuente).

## 5. Excepciones de escáneres

Regla: cada exclusión lleva **razón, fecha y responsable**, queda en el archivo que la aplica y se
prueba que no oculta fallas de `FleetSec.Api.Secure`. Sin esa justificación, el gate falla.

| Escáner | Exclusión | Valor | Razón | Fecha | Responsable |
|---|---|---|---|---|---|
| Gitleaks | `.gitleaks.toml` → allowlist `condition = "AND"` de un único valor exacto **y** un único archivo (`src/FleetSec.Api.Vulnerable/FleetPay.cs`) | literal sintético en `src/FleetSec.Api.Vulnerable/FleetPay.cs` (no se imprime aquí) | Credencial sintética del PoC V-10: solo la acepta el `fleetpay-sim` de la zona vulnerable, no abre ningún sistema real; el repo es público y el PoC necesita demostrar la explotación | 2026-12-24 | Kevin Avilez |

Detalles de esa única excepción:

- Es **una sola** entrada, anclada al valor exacto (`regex` = el valor completo, `^...$`) y a la ruta
  exacta `src/FleetSec.Api.Vulnerable/FleetPay.cs` con `condition = "AND"`; no es una regla genérica
  que silencie `generic-api-key`.
- El valor solo aparece en: el código de `FleetSec.Api.Vulnerable` (la vulnerabilidad), el propio
  `.gitleaks.toml` y la documentación que lo cita. En `FleetSec.Api.Secure` y en el broker seguro no
  hay ningún literal.
- Prueba de que no oculta una falla de Secure: Gitleaks con la excepción activa no reporta nada en
  todo `src/` (`evidence/gitleaks-with-config.txt`), un secreto distinto en el mismo árbol se sigue
  detectando (`evidence/gitleaks-other-secret.txt`) y el mismo valor copiado a otra ruta también se
  detecta (`evidence/gitleaks-same-value-other-path.txt`).

## 6. Remediación de V-10 (referencia)

- Vulnerable: la API key de FleetPay está en el código fuente y se usa con el servicio simulado.
- Secure: la key se lee de `FLEETPAY_API_KEY`, `FLEETPAY_API_KEY_FILE` o `FLEETPAY_API_KEY_URL`; no
  existe ningún literal en el repo (ni en código, ni en config, ni en tests). La prueba doble es:
  (1) el extractor de la clave sobre el código de Secure no encuentra nada y el PoC no puede
  autenticarse con una clave recuperada del repo; (2) el endpoint `/api/v1/fleet/payments` sigue
  funcionando con la key entregada por el broker en memoria.
- Laboratorio (revisión de aislamiento y broker mTLS, ADR-0009): dos zonas sin red compartida ni
  dependencia de arranque: `fleetsec-vulnerable-zone` (Vulnerable + `sims-vulnerable`) y
  `fleetsec-secure-zone` (Secure + `secrets-broker` + `sims-secure` + DynamoDB Local + inicializador one-shot `dynamodb-init`, sin secretos). Las redes de
  zona e ingreso son `internal: true` y las cargas de aplicación no tienen ruta al anfitrión; solo
  dos proxies de borde de mapa fijo (`vulnerable-edge-proxy` y `secure-edge-proxy`) publican los
  puertos mínimos en `127.0.0.1` (18001/18081 y 18002/18000), sin exponer `sims-secure` ni el broker
  y sin publicar 18080/18082. El viejo volumen `lab-secrets` ya no existe. `secrets-broker` guarda
  los secretos solo en memoria: crea al arrancar una CA efímera en memoria, cada consumidor genera
  su clave privada localmente y envía solo un CSR (clave pública) a `/enroll` desde su IP estática
  de la zona segura; el broker valida esa IP contra `BROKER_IDENTITY_MAP` (no secreto), firma el
  certificado cliente con la CA y lo registra. En cada `/secrets/{name}` exige certificado cliente
  con cadena válida contra la CA del broker (CustomRootTrust + EKU `clientAuth`), huella registrada,
  sujeto de identidad emitido por el broker, IP coincidente y autorización explícita por nombre de
  secreto, denegando por defecto (`secure`: JWT+HMAC+FleetPay; `sims-secure`: solo FleetPay). La
  clave privada de cada consumidor nunca viaja; la clave privada de la CA nunca se expone: `GET /ca`
  (HTTP 8090) publica solo el certificado público y `/health`; los endpoints de secretos y
  enrolamiento no responden por ese puerto. Nada de esto deja secretos en `compose.yaml`, imágenes o
  variables visibles con `docker inspect`. El broker no contiene el fuente vulnerable ni su literal;
  genera la credencial FleetPay segura aleatoria e independiente. `compose.yaml` solo declara URLs y
  la CA no secretas. `docker compose down` elimina contenedores, redes de zona/borde y secretos en
  memoria; `lab_setup_check.py` verifica `docker inspect`/`docker diff`, ausencia de
  volúmenes/redes/archivos, privilegios mínimos de contenedores y regeneración de claves;
  `secret_leak_check.py` verifica que ningún secreto quede en evidencias, resultados ni logs.
  Las claves internas del framework de DataProtection también se mantienen en memoria
  (`InMemoryXmlRepository`), sin archivos `DataProtection-Keys` en la capa del contenedor.

### Limitaciones del laboratorio (no son el mecanismo de producción)

- **La CA se crea al arrancar y se confía en ella dentro de la red interna.** La CA del broker es
  efímera: vive solo en la memoria del proceso `secrets-broker`, se regenera en cada
  `docker compose up` y los consumidores obtienen su certificado público por HTTP dentro de la red
  interna `secure-zone`. No hay persistencia, revocación en línea, HSM/KMS ni una PKI de producción.
- **La identidad de enrolamiento está ligada a IP estática.** El enrolamiento asigna identidad según
  la IP estática de Docker en `secure-zone` definida en `BROKER_IDENTITY_MAP` (no hay atestación de
  carga de trabajo); el aislamiento de red y el compose del laboratorio mantienen esa correspondencia.
- **En AWS la identidad de cada servicio la dan los roles IAM de las tareas ECS y los secretos
  Secrets Manager.** No se usa la CA efímera ni el mapa de IPs estáticas; cada tarea ECS recibe su
  rol IAM acotado y los secretos desde Secrets Manager con KMS y rotación (bloques 4-5).
