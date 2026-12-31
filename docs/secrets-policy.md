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
| API en AWS | Secrets Manager entregado a la tarea ECS por su IAM role (no en la definición desplegada): Terraform crea `fleetsec-staging-jwt-signing-key`, `fleetsec-staging-auth-account-hmac-key` y `fleetsec-staging-fleetpay-api-key` **sin valor ni versión** y cifrados con la CMK `secrets`; la task definition referencia `JWT_SIGNING_KEY`, `AUTH_ACCOUNT_HMAC_KEY` y `FLEETPAY_API_KEY` por ARN y el rol de ejecución tiene `GetSecretValue` solo sobre esos ARN exactos y `kms:Decrypt` sobre la CMK `secrets` con `kms:ViaService` y `kms:EncryptionContext:SecretARN` exactos. La carga de valores es un paso de aprovisionamiento fuera de Terraform antes del primer arranque real, nunca en el repositorio; la app no consume FleetPay en AWS en este baseline |
| Credencial de RDS | Secreto maestro administrado de RDS (`manage_master_user_password`) cifrado con la CMK `rds`, con `aws_secretsmanager_secret_rotation` a 30 días y **sin `rotation_lambda_arn`**: RDS rota el secreto sin Lambda (`docs/adr/0016-terraform-security-baseline-4a.md`, `docs/terraform-baseline.md` 4b-1). La task definition referencia el ARN exacto (`aws_db_instance.main.master_user_secret[0].secret_arn`) como `FLEETSEC_DB_CREDENTIALS`; el rol de ejecución tiene `GetSecretValue` solo sobre ese ARN y `kms:Decrypt` sobre la CMK `rds` con `kms:ViaService = secretsmanager.us-east-1.amazonaws.com` y `kms:EncryptionContext:SecretARN` exacto, sin cambio de key policy (docs oficiales RDS: permisos IAM al principal creador/rotador, la key policy raíz `kms:*` delega en IAM). La app hoy usa SQLite y no consume esa credencial; el SG de RDS no tiene reglas |
| Estado de Terraform | bucket dedicado con SSE-KMS, versionado y `use_lockfile` (ADR-0005) |
| Evidencia | bucket dedicado con SSE-KMS, versionado y Object Lock COMPLIANCE |

## 4. Rotación

- Credencial de RDS: secreto maestro administrado por RDS con rotación de **30 días sin Lambda**
  (`aws_secretsmanager_secret_rotation` sin `rotation_lambda_arn`), cifrado con la CMK `rds`.
  La key policy `rds` no requiere cambios: la guía oficial de RDS exige permisos IAM
  (`kms:DescribeKey`, `kms:Decrypt`, `kms:GenerateDataKey`, `kms:CreateGrant`,
  `secretsmanager:CreateSecret`, `secretsmanager:TagResource`) al principal que crea/modifica/restaura,
  y la key policy raíz con `kms:*` delega en IAM; la restricción de lectura está en la política IAM
  del rol de ejecución ECS con `ViaService` y `SecretARN` exactos.
- CMK por servicio (`rds`, `s3`, `ecs`, `secrets`, `ecr`, `dynamodb`) con rotación anual y key policy
  sin `Principal "*"` (bloque 4a/4b-1).
- `JWT_SIGNING_KEY` y `AUTH_ACCOUNT_HMAC_KEY` del lab: claves aleatorias generadas por
  `secrets-broker` en memoria en cada `docker compose up` y servidas solo por mTLS en la zona segura;
  no se escriben en archivos, volúmenes ni variables de entorno de contenedores. En AWS se sirven
  desde Secrets Manager (claves separadas) y la rotación de la clave JWT invalidaría las sesiones
  activas.
- **Rotación de los secretos de la app en AWS (procedimiento manual).** Terraform crea los secretos
  (JWT, HMAC y FleetPay) sin valor ni versión; antes del primer arranque real un operador autorizado
  carga cada valor fuera de banda como paso de aprovisionamiento fuera de Terraform (por ejemplo con
  `aws secretsmanager put-secret-value`, canal controlado, sin pegarlo en el repositorio, en logs ni
  en la definición de la tarea) y reinicia el servicio para que la tarea reciba la versión nueva.
  Rotación manual: (1) generar el valor nuevo fuera del repo; (2) crear la versión nueva con
  `AWSCURRENT` en el secreto correspondiente; (3) reiniciar las tareas para que tomen el valor;
  (4) confirmar que las sesiones nuevas funcionan. Rotar `JWT_SIGNING_KEY` invalida las sesiones
  activas; rotar `AUTH_ACCOUNT_HMAC_KEY` cambia los hashes de cuenta existentes (los contadores por
  cuenta viejos dejan de corresponder). La rotación de `FLEETPAY_API_KEY` es manual y no se declara que
  la tarea ECS en AWS consuma FleetPay (la app usa SQLite y no está integrada a FleetPay en AWS en
  este baseline). **Riesgo aceptado:** no hay rotación automática porque requiere soporte de versiones
  de clave en la aplicación; queda pendiente en backlog con el skip `CKV2_AWS_57` documentado.
- La credencial FleetPay de la zona segura también la genera `secrets-broker` en memoria con
  entropía propia y es distinta de la sintética de V-10. El valor sintético de V-10 no se rota: no
  abre nada real y solo lo usa el `fleetpay-sim` de la zona vulnerable (derivado del fuente).

## 7. Controles relacionados de la corrección final (A1–A5)

- **Bucket forense dedicado A3:** `fleetsec-staging-forensic` con versionado, Block Public Access,
  SSE-KMS con CMK `s3`, bucket policy que deniega transporte no TLS y eliminación de versiones/delete
  markers (`s3:DeleteObject` y `s3:DeleteObjectVersion`), Object Lock `COMPLIANCE` con retención
  `forensic_bucket_retention_days` (entero 1..36500; máximo AWS 36500 días/100 años) y lifecycle solo
  de transición a Glacier 180 días más abort de multipart incompleto a 7 días, sin expiración ni
  `noncurrent_version_expiration`. La retención es una configuración operativa por defecto,
  configurable, **no un periodo legal**. Outputs exactos en módulo y `infra/staging`:
  `forensic_bucket_name` y `forensic_bucket_retention_days`.
- **GuardDuty A4:** las 17 regiones por defecto siguen siendo obligatorias; `guardduty_opt_in_regions`
  (default `[]`) admite solo la lista oficial de regiones opt-in comerciales, rechaza duplicados,
  regiones inválidas, `cn-*`/`us-gov-*` y solape con las 17. El estado real de la cuenta no se
  consulta; la lista debe reflejar las regiones opt-in habilitadas antes de desplegar.
- **CloudTrail A5:** dos `advanced_event_selector` (gestión read+write con `eventCategory = Management`
  sin `readOnly`, y datos S3 `GetObject` de `AWS::S3::Object` excluyendo el bucket del trail con
  `resources.ARN NotStartsWith arn:aws:s3:::<logs_bucket>/`). La telemetría está modelada y validada
  en IaC; no se afirma que se esté recibiendo en AWS.
- **Gate y Checkov:** tolerancias nuevas estrictas para `aws_secretsmanager_secret.fleetpay_api_key.kms_key_id`
  y `aws_s3_bucket_server_side_encryption_configuration.forensic.rule`; excepciones de wildcard
  `s3-forensic-deny-insecure-transport` y `s3-forensic-deny-version-deletion`; skips justificados en
  `docs/terraform-baseline.md` (`CKV2_AWS_57` en FleetPay y `CKV_AWS_18`/`CKV_AWS_144`/`CKV2_AWS_62`
  en el bucket forense). Gate limpio (0 findings) y Checkov 3.4.17 con 0 failed en ambas raíces.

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
