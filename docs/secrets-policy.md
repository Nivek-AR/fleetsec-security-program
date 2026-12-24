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
| API en AWS | Secrets Manager entregado a la tarea ECS por su IAM role (no en la definición desplegada) |
| Credencial de RDS | Secrets Manager con rotación de 30 días mediante Lambda dentro de la VPC (acceso a RDS y al endpoint de Secrets Manager, permisos solo sobre ese secreto y su clave KMS, SG y logs propios) |
| Estado de Terraform | bucket dedicado con SSE-KMS, versionado y `use_lockfile` (ADR-0005) |
| Evidencia | bucket dedicado con SSE-KMS, versionado y Object Lock COMPLIANCE |

## 4. Rotación

- Credencial de RDS en Secrets Manager: **30 días**, por Lambda en la VPC, con permisos solo sobre ese
  secreto y su clave.
- CMK por servicio (`rds`, `s3`, `ecs`) con rotación anual y key policy sin `Principal "*"` (bloque 4).
- `JWT_SIGNING_KEY` y `AUTH_ACCOUNT_HMAC_KEY` del lab: claves aleatorias generadas por
  `secrets-broker` en memoria en cada `docker compose up` y servidas solo por la red interna; no
  se escriben en archivos, volúmenes ni variables de entorno de contenedores. En AWS se sirven desde
  Secrets Manager (claves separadas) y la rotación de la clave JWT invalidaría las sesiones activas.
- El valor sintético de V-10 no se rota: no abre nada real y está fijado al `fleetpay-sim` local.

## 5. Excepciones de escáneres

Regla: cada exclusión lleva **razón, fecha y responsable**, queda en el archivo que la aplica y se
prueba que no oculta fallas de `FleetSec.Api.Secure`. Sin esa justificación, el gate falla.

| Escáner | Exclusión | Valor | Razón | Fecha | Responsable |
|---|---|---|---|---|---|
| Gitleaks | `.gitleaks.toml` → allowlist de un único valor exacto | `fpk_live_5d41402abc4b2a76b9719d911017c592` | Credencial sintética del PoC V-10: solo la acepta el servicio simulado `fleetpay-sim` del compose local, no abre ningún sistema real; el repo es público y el PoC necesita demostrar la explotación | 2026-12-24 | Kevin Avilez |

Detalles de esa única excepción:

- Es **una sola** entrada, anclada al valor exacto (`regex` = el valor completo, `^...$`), no una regla
  genérica que silencie `generic-api-key`.
- El valor solo aparece en: el código de `FleetSec.Api.Vulnerable` (la vulnerabilidad), el propio
  `.gitleaks.toml` y la documentación que lo cita. En `FleetSec.Api.Secure` no hay ningún literal.
- Prueba de que no oculta una falla de Secure: la excepción está anclada al valor exacto, así que
  Gitleaks con la excepción activa no reporta nada en todo `src/` (`evidence/gitleaks-with-config.txt`),
  y un secreto distinto en el mismo árbol sí se sigue detectando (`evidence/gitleaks-other-secret.txt`).

## 6. Remediación de V-10 (referencia)

- Vulnerable: la API key de FleetPay está en el código fuente y se usa con el servicio simulado.
- Secure: la key se lee de `FLEETPAY_API_KEY`, `FLEETPAY_API_KEY_FILE` o `FLEETPAY_API_KEY_URL`; no
  existe ningún literal en el repo (ni en código, ni en config, ni en tests). La prueba doble es:
  (1) el extractor de la clave sobre el código de Secure no encuentra nada y el PoC no puede
  autenticarse con una clave recuperada del repo; (2) el endpoint `/api/v1/fleet/payments` sigue
  funcionando con la key entregada por el broker en memoria.
- Laboratorio (punto 4 de la revisión): se eliminó el volumen nombrado `lab-secrets` y cualquier
  archivo/entorno con el valor. `secrets-broker` mantiene los secretos solo en memoria y los sirve
  por la red interna `fleetsec-lab` (no publica puerto); `compose.yaml` solo declara URLs no
  secretas (`*_URL`). `docker compose down` elimina contenedores y red, sin volúmenes ni archivos
  con secretos; `lab_setup_check.py` lo verifica inspeccionando `docker inspect` (sin valores en
  `Config.Env`, sin mounts ni archivos en capas), `docker diff`, y tras el apagado no quedan
  contenedores, volúmenes ni red de FleetSec. Solo se llama efímero porque esa prueba se ejecuta.
