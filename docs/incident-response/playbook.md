# Playbook de contención — incidente FleetSec (entregable 04, bloque 5)

> Escenario: breach activo de la ficha de la prueba técnica (T+00:00 a T+02:00). Este documento es un procedimiento operativo de contención y preservación de evidencia. **No se ejecutó contra AWS**: los comandos son plantillas para el equipo de respuesta con autorización expresa. La validación estática sin credenciales está en `evidence/block5-ir/aws-cli-validation.txt`.
>
> **Fecha de consulta de todas las fuentes oficiales citadas: 2026-12-30 UTC.** Cada afirmación técnica incluye la URL oficial y la fecha de consulta. Las referencias de comandos son la *AWS CLI v2 Command Reference* oficial (https://awscli.amazonaws.com/v2/documentation/api/latest/reference/, consultada 2026-12-30 UTC) y se detallan por comando al final del documento.

## Alcance, identidades y reglas

- **Solo se actúa sobre las identidades del incidente**: `svc-monitoring` y, si se identifica como usuario IAM, `INITIAL_CONSOLE_IAM_USER`. Nunca se ejecutan acciones masivas sobre todos los usuarios de la cuenta (listar y modificar en bloque a todos los usuarios está prohibido en este playbook).
- Si `INITIAL_CONSOLE_IAM_USER` es un rol, una identidad federada o de IAM Identity Center, **no se aplican comandos de usuario IAM** sobre esa identidad: se sigue el procedimiento correspondiente documentado en el Paso 0 y en el Paso 3.
- Si `INITIAL_CONSOLE_IAM_USER` no puede identificarse, se marca `UNKNOWN` y las medidas de usuario se aplican **solo a `svc-monitoring`** hasta identificarlo.
- No se modifica ni se consulta con comandos de escritura el bucket `fleetpay-prod-drivers`. No se asume que los logs de origen (`SOURCE_LOG_URI`) estén en ese bucket.
- No se usan credenciales de cuenta en la validación de este documento; las llamadas reales solo las haría el operador autorizado durante un incidente real.

### Datos de la ficha usados literalmente

| Dato | Valor de la ficha |
|---|---|
| Usuario de servicio | `svc-monitoring` |
| Instancia EC2 | `i-0abc1234def56789` |
| CMK | `prod-data-key` |
| Bucket de datos | `fleetpay-prod-drivers` |
| IP externa del incidente | `185.220.101.22` (Tor, AS 213151) |
| IP interna del flujo de salida | `10.0.2.45` |
| Imagen maliciosa | `docker.io/attacker/exfil:latest` |
| Hallazgo inicial | GuardDuty `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` (T+00:00) |
| Hallazgo de exfiltración DNS | GuardDuty `Trojan:EC2/DNSDataExfiltration` sobre `i-0abc1234def56789` (T+01:50) |

**Mejora fuera de la ficha — Route 53 Resolver DNS Firewall:** la ficha no exige DNS Firewall y este playbook no lo ejecuta; la exfiltración por DNS del escenario se detecta con GuardDuty `Trojan:EC2/DNSDataExfiltration` (T+01:50). DNS Firewall queda registrado como mejora en el ADR-0004 y en la sección «Desafíos y Próximos Pasos» del README, sin cambiar el procedimiento de contención ni afirmar que esté desplegado.

### Marcadores y datos desconocidos (no inventar)

La ficha es relativa (`T+...`) y no entrega región, fechas absolutas, nombres de recursos forenses ni ubicación de logs de origen. Los siguientes marcadores son **solo** para datos que la ficha no proporciona:

| Variable / marcador | Significado y origen | Fuente del valor |
|---|---|---|
| `<REGION>` | Región AWS de los recursos del incidente (`svc-monitoring`, instancia, bucket, log groups). | La ficha no la da. Obtenerla del hallazgo de GuardDuty / evento original de CloudTrail; no asumir. |
| `<INITIAL_CONSOLE_IAM_USER>` | Identidad del `ConsoleLogin` exitoso de T+00:00. | Se identifica en el **Paso 0** desde el evento original de CloudTrail. Si no se puede, usar `UNKNOWN` y aplicar medidas de usuario solo a `svc-monitoring`. |
| `<INCIDENT_START_UTC>` / `<INCIDENT_END_UTC>` | Instantes UTC reales correspondientes a T+00:00 y T+02:00 (o ventana de investigación del incidente). | La ficha no da fecha/hora absoluta; obtenerlos del hallazgo original y de la recepción de la alerta. No inventar fechas. |
| `<SOURCE_LOG_URI>` | Ubicación real de los logs de origen a copiar. | La ficha no la da. **No asumir que es `fleetpay-prod-drivers`**. Si no es un URI S3, usar el mecanismo de origen que corresponda y documentarlo. Si es S3: `s3://bucket/clave` (sin `/` final) es un objeto; `s3://bucket/prefijo/` (prefijo no vacío terminado en `/`) es un prefijo; `s3://bucket` sin `/` final es URI incompleta y detiene el paso; `s3://bucket/` solo se permite con la autorización de bucket completo. |
| `ALLOW_FULL_BUCKET_INVENTORY` / `FULL_BUCKET_INVENTORY_AUTHORIZATION_REF` / `FULL_BUCKET_INVENTORY_RESPONSIBLE` | Autorización explícita para inventariar y copiar el bucket completo cuando `SOURCE_LOG_URI` es `s3://bucket/`. | `ALLOW_FULL_BUCKET_INVENTORY` debe ser `yes`, `FULL_BUCKET_INVENTORY_AUTHORIZATION_REF` no debe estar vacío y `FULL_BUCKET_INVENTORY_RESPONSIBLE` debe identificar al responsable que autoriza. Se registran responsable, fecha UTC, alcance y referencia en `evidencia-autorizacion-bucket-completo.jsonl`; sin `ALLOW=yes` y la referencia no vacía (o sin responsable que registrar) se detiene antes de inventariar o copiar. |
| `<LOG_GROUP_NAME>` | Log group de CloudWatch Logs a exportar (uno por elemento de `LOG_GROUP_NAMES`). | La ficha no da log groups. |
| `<EXPORT_WINDOW_START_UTC>` / `<EXPORT_WINDOW_END_UTC>` | Ventana de exportación en UTC ISO-8601 para `create-export-task`. | La ficha no la da. Se convierte a milisegundos desde epoch para la CLI. |
| `ACCESS_KEY_ID` | ID de cada access key de las identidades IAM del incidente. | Se obtiene con `aws iam list-access-keys` en el Paso 1; no se escribe a mano. |
| `ROLE_NAME` / rol asumido | Nombre/ARN de los roles locales asumidos por las identidades del incidente durante la ventana, incluidos los saltos encadenados y el cambio de rol en consola. | Se obtiene con `docs/incident-response/reconstruct_role_chain.py` en el Paso 3.2; los roles de otra cuenta solo se inventarían y escalan. |
| IDs de ENI, SG, subred, NACL, volumen y snapshot | Recursos derivados de `i-0abc1234def56789`. | Se obtienen con comandos de solo lectura del Paso 4 y Paso 5; no se inventan. |
| `REVOKE_BEFORE_UTC` | Marca temporal UTC de corte para `aws:TokenIssueTime`. | Se genera con `date -u` en el momento del Paso 3. |
| `NEW_PASSWORD` | Contraseña nueva de rollback del Paso 2. | Se obtiene de un canal aprobado de secretos; nunca se registra ni se versiona. |

**Variables forenses derivadas de Terraform (no son marcadores de la ficha):** el bucket forense y su retención por defecto están modelados en `modules/security-baseline` y expuestos también en `infra/staging` con los outputs `forensic_bucket_name` y `forensic_bucket_retention_days`. El Paso 5.2 obtiene `FORENSIC_BUCKET` con `terraform -chdir=infra/staging output -raw forensic_bucket_name` y `FORENSIC_BUCKET_RETENTION_DAYS` con `terraform -chdir=infra/staging output -raw forensic_bucket_retention_days` (o toma los valores observados de esos outputs y los registra); si el output falta, está vacío, no es un entero positivo o no coincide exactamente con el versionado, Object Lock y retención `COMPLIANCE` observados en AWS, se detiene sin copiar.

Convenciones: ejecutar en Bash 5 (por ejemplo, AWS CloudShell o Linux con AWS CLI v2), con `jq`, `sha256sum`, `awk`, `sed` y `date` GNU disponibles. Trabajar en un directorio local de evidencia fuera del repositorio Git, por ejemplo `~/ir-evidencia`, con `umask 077`. Los comandos de servicios regionales llevan `--region "$REGION"`; los de IAM son globales. Registrar en el expediente la versión exacta de AWS CLI (`aws --version`) y la hora UTC de inicio.

---

## Paso 0 — Identificar `INITIAL_CONSOLE_IAM_USER` antes de aplicar medidas

El hallazgo de T+00:00 es `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` desde `185.220.101.22`. Antes de tocar usuarios IAM hay que identificar la identidad del evento original de CloudTrail y su tipo. Los eventos de inicio de sesión de la consola (`ConsoleLogin`, `eventSource: signin.amazonaws.com`) registran usuarios IAM, root y usuarios federados; la región donde se registra un `ConsoleLogin` puede variar (`us-east-1`, `us-east-2`, `eu-north-1` o `ap-southeast-2` según el endpoint y la cookie de alias de cuenta), por lo que hay que verificarla en el hallazgo/evento y repetir la búsqueda en la región correcta si hace falta ([AWS CloudTrail — AWS Management Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html), consultado 2026-12-30 UTC; [AWS CLI v2 — cloudtrail lookup-events](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/cloudtrail/lookup-events.html), consultado 2026-12-30 UTC).

```bash
# Variables de contexto (marcadores de la ficha; ver tabla anterior)
REGION="<REGION>"
INCIDENT_START_UTC="<INCIDENT_START_UTC>"
INCIDENT_END_UTC="<INCIDENT_END_UTC>"
INITIAL_CONSOLE_IAM_USER="<INITIAL_CONSOLE_IAM_USER>"
SOURCE_LOG_URI="<SOURCE_LOG_URI>"
# FORENSIC_BUCKET y FORENSIC_BUCKET_RETENTION_DAYS se obtienen de los outputs de Terraform en el Paso 5.2.
LOG_GROUP_NAMES=("<LOG_GROUP_NAME>")
EXPORT_WINDOW_START_UTC="<EXPORT_WINDOW_START_UTC>"
EXPORT_WINDOW_END_UTC="<EXPORT_WINDOW_END_UTC>"
```

Buscar el evento `ConsoleLogin` exitoso desde `185.220.101.22` en la ventana del incidente y extraer la identidad:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin \
  --start-time "$INCIDENT_START_UTC" --end-time "$INCIDENT_END_UTC" \
  --region "$REGION" --output json > console-login-events.json

jq -r '
  .Events[].CloudTrailEvent | fromjson
  | select((.eventSource // "") == "signin.amazonaws.com"
           and (.eventName // "") == "ConsoleLogin"
           and (.sourceIPAddress // "") == "185.220.101.22"
           and (.responseElements.ConsoleLogin // "") == "Success")
  | [.eventTime, (.awsRegion // ""), (.userIdentity.type // ""),
     (.userIdentity.arn // ""), (.userIdentity.userName // ""),
     (.userIdentity.sessionContext.sessionIssuer.userName // ""),
     (.userIdentity.sessionContext.sessionIssuer.arn // ""),
     (.userIdentity.onBehalfOf.identityStoreArn // ""),
     (.userIdentity.onBehalfOf.userId // "")]
  | @tsv
' console-login-events.json | tee console-login-candidatos.tsv
```

- La CLI v2 pagina `lookup-events` automáticamente por defecto; si se ejecuta con `--no-paginate` y quedan páginas, reanudar con `--starting-token` (no usar `--next-token`: no es una opción de la CLI v2 para este comando). Si el evento no está en la región consultada, comprobar la región documentada para `ConsoleLogin` en el hallazgo original ([AWS CloudTrail — sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html), consultado 2026-12-30 UTC). La estructura de `userIdentity` para usuario IAM, rol asumido, usuario de IAM Identity Center y usuarios federados está documentada en [AWS CloudTrail — CloudTrail user identity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) (consultado 2026-12-30 UTC).

### Decisión sobre la identidad inicial

| Resultado observado en `userIdentity` / evento | Procedimiento a seguir |
|---|---|
| `type == "IAMUser"` con `userName` (no root) | Fijar `INITIAL_CONSOLE_IAM_USER` a ese `userName`; añadirlo a `INCIDENT_IAM_USERS` si es distinto de `svc-monitoring`. Aplicar Pasos 1–3 de usuario IAM solo a esas identidades. |
| `type == "Root"` | No es un usuario IAM: **no** ejecutar comandos de usuario IAM sobre root. Escalar al procedimiento de credenciales root de la organización y documentar; las medidas de usuario se limitan a `svc-monitoring`. |
| `type == "AssumedRole"` con rol `AWSReservedSSO_...`, o `type == "IdentityCenterUser"`, o `onBehalfOf.identityStoreArn` presente | Es una identidad de **IAM Identity Center**. **No** usar comandos de usuario IAM ni `put-role-policy` sobre roles creados por permission sets (IAM no permite editar esos roles; ver [IAM — Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), consultado 2026-12-30 UTC). Guardar `userId`, `identityStoreArn` y el ARN del rol; seguir el procedimiento de IAM Identity Center del Paso 3. |
| `type == "AssumedRole"` (rol no gestionado por IAM Identity Center) o `type == "FederatedUser"` | Es una identidad federada/rol asumido: **no** usar comandos de usuario IAM. Guardar el rol (`sessionContext.sessionIssuer.userName` / ARN) y el proveedor federado; deshabilitar el acceso en el IdP y revocar sesiones del rol conforme al Paso 3. |
| No se encuentra el evento o hay ambigüedad | Marcar `INITIAL_CONSOLE_IAM_USER="UNKNOWN"`. **No adivinar**. Aplicar medidas de usuario **solo a `svc-monitoring`** y registrar el GAP de identificación para completarlo cuando se acceda a CloudTrail/GuardDuty ([AWS CLI v2 — cloudtrail lookup-events](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/cloudtrail/lookup-events.html), consultado 2026-12-30 UTC). |

```bash
# Lista cerrada de usuarios IAM del incidente. Solo añadir INITIAL_CONSOLE_IAM_USER
# si el Paso 0 confirmó type == "IAMUser" (nunca roles, federados ni Identity Center).
INCIDENT_IAM_USERS=("svc-monitoring")
if [ "$INITIAL_CONSOLE_IAM_USER" != "UNKNOWN" ] \
   && [ -n "$INITIAL_CONSOLE_IAM_USER" ] \
   && [ "$INITIAL_CONSOLE_IAM_USER" != "svc-monitoring" ]; then
  INCIDENT_IAM_USERS+=("$INITIAL_CONSOLE_IAM_USER")
fi
```

---

## Paso 1 — Revocar credenciales: listar y desactivar todas las access keys

Objetivo: localizar **todas** las access keys de cada usuario IAM del incidente y pasarlas a `Inactive` con `update-access-key`, sin eliminarlas hasta preservar la evidencia. La desactivación impide el uso de la clave para firmar solicitudes a AWS; las claves deben conservarse para el análisis forense ([AWS CLI v2 — iam list-access-keys](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-access-keys.html), [AWS CLI v2 — iam update-access-key](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/update-access-key.html) y [IAM — Update access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html), consultados 2026-12-30 UTC).

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam list-access-keys --user-name "$IAM_USER" --output json \
    > "evidencia-${IAM_USER}-access-keys.json"

  jq -r '.AccessKeyMetadata[] | select(.Status == "Active") | .AccessKeyId' \
    "evidencia-${IAM_USER}-access-keys.json" > "access-keys-activas-${IAM_USER}.txt"

  while read -r ACCESS_KEY_ID; do
    [ -n "$ACCESS_KEY_ID" ] || continue
    aws iam update-access-key \
      --user-name "$IAM_USER" \
      --access-key-id "$ACCESS_KEY_ID" \
      --status Inactive
  done < "access-keys-activas-${IAM_USER}.txt"
done
```

Verificar que no quedan claves `Active` y conservar la salida como evidencia:

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam list-access-keys --user-name "$IAM_USER" --output json \
    > "evidencia-${IAM_USER}-access-keys-post.json"
  jq -e '[.AccessKeyMetadata[] | select(.Status == "Active")] | length == 0' \
    "evidencia-${IAM_USER}-access-keys-post.json"
done
```

**No borrar** las claves en este paso. `aws iam delete-access-key` solo puede ejecutarse después de completar el Paso 5 (evidencia preservada), con aprobación del responsable de incidente y dejando registro; la referencia del comando es [AWS CLI v2 — iam delete-access-key](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-access-key.html) (consultado 2026-12-30 UTC). Si en el futuro se aprueba:

```bash
# NO ejecutar durante la contención ni antes del Paso 5:
# aws iam delete-access-key --user-name "$IAM_USER" --access-key-id "$ACCESS_KEY_ID"
```

### Rollback del Paso 1

**Nunca reactivar una clave comprometida** (`--status Active` está prohibido como rollback). Tras la remediación y con aprobación, emitir credenciales nuevas para el usuario y entregarlas por un canal seguro; la clave secreta solo se puede recuperar en el momento de creación ([AWS CLI v2 — iam create-access-key](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/create-access-key.html) e [IAM — Update access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html), consultados 2026-12-30 UTC):

```bash
# Definir el usuario IAM a rotar tras la remediación y con aprobación:
IAM_USER="<IAM_USER_A_ROTAR>"
aws iam create-access-key --user-name "$IAM_USER"
```

Registrar la fecha/hora UTC y el aprobador; no guardar la clave secreta en el repositorio, en la evidencia ni en logs de consola.

---

## Paso 2 — Desactivar el usuario IAM

IAM no tiene un interruptor único de "usuario desactivado". La desactivación se compone de: (a) eliminar el login profile para impedir el inicio de sesión en la consola, (b) mantener todas las access keys en `Inactive` (Paso 1), y (c) adjuntar una política inline de denegación total al usuario. **Eliminar el login profile no desactiva las access keys**: si el usuario tiene claves activas, estas siguen funcionando para AWS CLI/API ([IAM — Manage passwords for IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_admin-change-user.html) y [AWS CLI v2 — iam delete-login-profile](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-login-profile.html), consultados 2026-12-30 UTC).

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  if aws iam get-login-profile --user-name "$IAM_USER" >/dev/null 2>&1; then
    aws iam delete-login-profile --user-name "$IAM_USER"
  else
    echo "Sin login profile para $IAM_USER"
  fi
done
```

Verificar que las access keys siguen inactivas (si alguna apareciera `Active`, volver al Paso 1 y desactivarla antes de continuar):

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam list-access-keys --user-name "$IAM_USER" --output json \
    | jq -e '[.AccessKeyMetadata[] | select(.Status == "Active")] | length == 0'
done
```

Adjuntar la política inline de denegación total (se registra el nombre exacto para el rollback):

```bash
DENY_ALL_POLICY_NAME="FleetSec-Containment-DenyAll-$(date -u +%Y%m%dT%H%M%SZ)"
printf '%s\n' "$DENY_ALL_POLICY_NAME" > deny-all-policy-name.txt

cat > /tmp/deny-all.json <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
JSON

for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam list-user-policies --user-name "$IAM_USER" --output json \
    > "evidencia-${IAM_USER}-inline-politicas-antes.json"
  aws iam put-user-policy \
    --user-name "$IAM_USER" \
    --policy-name "$DENY_ALL_POLICY_NAME" \
    --policy-document file:///tmp/deny-all.json
done
```

La política inline `Deny` sobre el usuario bloquea las acciones del usuario IAM (un `Deny` explícito prevalece en la evaluación de políticas; ver [IAM — Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) y [IAM — Effect element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html), consultados 2026-12-30 UTC); no sustituye la revocación de sesiones de roles asumidos, que se trata en el Paso 3. Referencias CLI: [aws iam get-login-profile](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-login-profile.html), [aws iam delete-login-profile](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-login-profile.html), [aws iam list-user-policies](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-user-policies.html) y [aws iam put-user-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/put-user-policy.html) (consultados 2026-12-30 UTC).

### Rollback del Paso 2

Solo para un falso positivo confirmado o después de la remediación y con aprobación; nunca restaurar credenciales comprometidas. Retirar la política de denegación total y, si se necesita acceso a la consola, crear un login profile **nuevo** con contraseña nueva y cambio obligatorio; las access keys antiguas permanecen inactivas y cualquier credencial nueva se emite por el rollback del Paso 1 ([AWS CLI v2 — iam delete-user-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-user-policy.html), [AWS CLI v2 — iam create-login-profile](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/create-login-profile.html), consultados 2026-12-30 UTC).

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam delete-user-policy \
    --user-name "$IAM_USER" \
    --policy-name "$DENY_ALL_POLICY_NAME"
done

# Solo si se aprueba restablecer acceso a la consola para UN usuario IAM concreto
# (repetir por usuario solo con aprobación); no registrar la contraseña:
IAM_USER="<IAM_USER_A_RESTABLECER>"
read -r -s -p "Nueva contraseña para ${IAM_USER}: " NEW_PASSWORD; echo
aws iam create-login-profile \
  --user-name "$IAM_USER" \
  --password "$NEW_PASSWORD" \
  --password-reset-required
unset NEW_PASSWORD
```

---

## Paso 3 — Revocar sesiones

### 3.1 Política inline con `aws:TokenIssueTime` sobre los usuarios IAM del incidente

Se genera una política de denegación total para sesiones emitidas antes del corte. `aws:TokenIssueTime` solo está presente en solicitudes firmadas con credenciales temporales; la denegación con `DateLessThan` **no afecta a las access keys de larga duración** (esas ya se desactivaron en el Paso 1). La documentación de IAM también publica este mecanismo para revocar sesiones activas de consola de un usuario IAM antes de una hora dada ([IAM — Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), [IAM — Manage passwords for IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_admin-change-user.html) y [IAM — AWS global condition context keys (`aws:TokenIssueTime`)](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html), consultados 2026-12-30 UTC).

```bash
REVOKE_BEFORE_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
REVOKE_POLICY_NAME="FleetSec-RevokeSessions-$(date -u +%Y%m%dT%H%M%SZ)"
printf 'REVOKE_BEFORE_UTC=%s\nREVOKE_POLICY_NAME=%s\n' \
  "$REVOKE_BEFORE_UTC" "$REVOKE_POLICY_NAME" > revoke-sessions-parametros.txt

cat > /tmp/deny-sessions-before-cutoff.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {
          "aws:TokenIssueTime": "${REVOKE_BEFORE_UTC}"
        }
      }
    }
  ]
}
JSON

for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam list-user-policies --user-name "$IAM_USER" --output json \
    > "evidencia-${IAM_USER}-inline-politicas-sesiones-antes.json"
  aws iam put-user-policy \
    --user-name "$IAM_USER" \
    --policy-name "$REVOKE_POLICY_NAME" \
    --policy-document file:///tmp/deny-sessions-before-cutoff.json
done
```

Referencias CLI: [aws iam put-user-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/put-user-policy.html), [aws iam list-user-policies](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-user-policies.html) (consultadas 2026-12-30 UTC). La política se propaga con la consistencia eventual de IAM; no declarar revocación efectiva sin verificar después de la propagación ([IAM — Troubleshooting IAM: Changes that I make are not always immediately visible](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html), consultado 2026-12-30 UTC).

### 3.2 Buscar roles asumidos por las identidades del incidente y revocar sus sesiones

**Hechos verificados (fuentes oficiales consultadas el 2026-12-31 UTC):**

- En CloudTrail, un `sts:AssumeRole` exitoso registra en `responseElements.credentials` los campos `accessKeyId`, `sessionToken` y `expiration` (sin `secretAccessKey`) y en `responseElements.assumedRoleUser` el ARN `assumed-role/<rol>/<sesión>`; las llamadas posteriores firmadas con esas credenciales muestran `userIdentity.accessKeyId` (`ASIA…`) y `userIdentity.arn` con la forma `assumed-role/<rol>/<sesión>` ([IAM — Logging IAM and AWS STS API calls with AWS CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), consultado 2026-12-31 UTC). Por eso, desde el segundo salto de una cadena, el `userIdentity.arn` ya no es el usuario original y hay que encadenar `accessKeyId` y `assumedRoleUser.arn`, no buscar el nombre del usuario en cada evento.
- El cambio de rol en la consola de IAM autoriza **cada** cambio con las credenciales originales del usuario, también al pasar de `RoleA` a `RoleB`; no equivale a encadenar credenciales de `RoleA` ([IAM — Switch to an IAM role (console)](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-console.html), consultado 2026-12-31 UTC). Por eso los `AssumeRole` de un cambio de rol en consola quedan firmados con la identidad original del usuario y entran en la cadena si esa identidad es una semilla del incidente.
- `lookup-events` admite 2 solicitudes por segundo por cuenta y región, devuelve hasta 50 resultados por página y conserva 90 días de historial; la AWS CLI v2 pagina automáticamente por defecto ([AWS CLI v2 — cloudtrail lookup-events](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/cloudtrail/lookup-events.html) y [CloudTrail API — LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html), consultados 2026-12-31 UTC). El modo de reintentos `standard` reintenta errores de throttling; se fija explícitamente con `AWS_RETRY_MODE=standard` y `AWS_MAX_ATTEMPTS` ([AWS CLI — Retry mode](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-retries.html), consultado 2026-12-31 UTC).
- Los `AssumeRole` invocados por un endpoint regional de STS se registran en la región de ese endpoint; los del endpoint global se registran en `us-east-1`. La lista de regiones se obtiene con `aws ec2 describe-regions --all-regions --filters Name=opt-in-status,Values=opt-in-not-required,opted-in` y se agrega siempre `us-east-1` ([AWS CLI v2 — ec2 describe-regions](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-regions.html), consultado 2026-12-31 UTC).

La reconstrucción usa un único script Python 3 de biblioteca estándar versionado junto a este playbook: [`docs/incident-response/reconstruct_role_chain.py`](reconstruct_role_chain.py). **No se usa `jq` para esta lógica.** El script decodifica cada `Events[].CloudTrailEvent` (que CloudTrail entrega como texto JSON serializado), hace un cierre transitivo iterativo hasta punto fijo independiente del orden de los eventos y separa tres conjuntos: `principal_arns` (semilla: ARN exacto de cada usuario IAM del incidente obtenido con `aws iam get-user`, incluida la ruta del usuario; se agregan los `assumedRoleUser.arn` de los saltos), `access_key_ids` (`credentials.accessKeyId` emitidos en la cadena) y `role_arns` (`requestParameters.roleArn` de los saltos exitosos, solo inventario y alcance de revocación, nunca criterio de propagación). Un `AssumeRole` entra en la cadena solo si `userIdentity.arn` está exactamente en `principal_arns` o `userIdentity.accessKeyId` está en `access_key_ids`. Solo un `AssumeRole` exitoso (sin `errorCode` y con `credentials.accessKeyId` y `assumedRoleUser.arn`) propaga la cadena y agrega el rol al inventario; los fallidos de identidades de la cadena se registran aparte en `attempts` (no son sesiones emitidas ni roles a revocar). Un evento malformado o sin los campos necesarios se registra en `limitations` y nunca se descarta en silencio. Los roles de otra cuenta quedan en el inventario y en `escalations` para escalamiento, sin aplicarles políticas locales. El script lee solo los campos necesarios y **nunca escribe ni imprime `sessionToken` ni secretos**.

**Seguridad de los datos crudos:** las respuestas de `lookup-events` y los resultados del incidente se procesan **fuera de Git**, en un directorio local restringido (`umask 077`, permisos `700`). No se versionan en el repositorio. Si `INITIAL_CONSOLE_IAM_USER` es `UNKNOWN` o vacío, las semillas son solo los usuarios IAM confirmados (por ejemplo `svc-monitoring`) y no se amplía el alcance a otros usuarios.

Recolectar los eventos `AssumeRole` por región (CLI v2 con paginación automática; no usar `--no-paginate` salvo que se reanude manualmente con `--starting-token` y se acumulen los `Events`):

```bash
umask 077
IR_ASSUME_DIR="$HOME/ir-evidencia/assume-role"
mkdir -p "$IR_ASSUME_DIR"
chmod 700 "$IR_ASSUME_DIR"

# Reintentos estándar para throttling con máximo explícito de intentos.
export AWS_RETRY_MODE=standard
export AWS_MAX_ATTEMPTS=10

# Regiones comerciales opt-in-not-required/opted-in más us-east-1 (endpoint global de STS).
REGIONS_LIST="$IR_ASSUME_DIR/regiones-consulta.txt"
aws ec2 describe-regions --all-regions \
  --filters Name=opt-in-status,Values=opt-in-not-required,opted-in \
  --query 'Regions[].RegionName' --output text \
  | tr '\t' '\n' | awk 'NF' > "$REGIONS_LIST"
printf 'us-east-1\n' >> "$REGIONS_LIST"
sort -u -o "$REGIONS_LIST" "$REGIONS_LIST"

# Semillas: ARN exacto (con ruta) de cada usuario IAM del incidente.
SEED_ARGS=()
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  USER_ARN="$(aws iam get-user --user-name "$IAM_USER" --query 'User.Arn' --output text)"
  if [ -z "$USER_ARN" ] || [ "$USER_ARN" = "None" ]; then
    echo "No se pudo obtener el ARN de $IAM_USER; detenerse" >&2
    exit 1
  fi
  SEED_ARGS+=(--seed-arn "$USER_ARN")
done

EVENT_ARGS=()
FAILED_ARGS=()
EXPECTED_ARGS=()
: > "$IR_ASSUME_DIR/regiones-fallidas.txt"
while read -r REGION_IR; do
  [ -n "$REGION_IR" ] || continue
  EXPECTED_ARGS+=(--expected-region "$REGION_IR")
  OUT_FILE="$IR_ASSUME_DIR/assume-role-${REGION_IR}.json"
  if aws cloudtrail lookup-events \
      --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
      --start-time "$INCIDENT_START_UTC" --end-time "$INCIDENT_END_UTC" \
      --region "$REGION_IR" --output json > "$OUT_FILE" \
      2> "$IR_ASSUME_DIR/assume-role-${REGION_IR}.err"; then
    EVENT_ARGS+=(--events "${REGION_IR}=${OUT_FILE}")
  else
    printf '%s\n' "$REGION_IR" | tee -a "$IR_ASSUME_DIR/regiones-fallidas.txt" >&2
    FAILED_ARGS+=(--failed-region "$REGION_IR")
  fi
done < "$REGIONS_LIST"

ROLE_CHAIN_JSON="$IR_ASSUME_DIR/role-chain.json"
python3 docs/incident-response/reconstruct_role_chain.py \
  "${SEED_ARGS[@]}" "${EVENT_ARGS[@]}" "${FAILED_ARGS[@]}" "${EXPECTED_ARGS[@]}" \
  > "$ROLE_CHAIN_JSON"
```

La salida del script es JSON. Si falta alguna región consultada, falló o no hubo permiso, la salida declara `reconstruction_status: "incomplete"` y `reconstruction_message: "reconstrucción incompleta"`; se registra el GAP con `regions_failed`, `regions_missing` y `limitations`, se reintenta la recolección de las regiones faltantes antes de cerrar el alcance y se deja constancia en el expediente. Si hay `limitations` (eventos malformados, con campos faltantes o con anomalías de identidad de evento) también se registra la limitación; nunca se asume que la cadena está completa sin revisar `reconstruction_status`.

**Identidad de evento y duplicados.** La identidad de cada evento es el campo `eventID` interno del objeto `CloudTrailEvent` decodificado (no el `EventId` del wrapper de `lookup-events`). El script aplica estas reglas y deja constancia en `limitations` y en el expediente:

- Falta el `eventID` interno (ausente, no es cadena o está vacío): se registra una limitación y el registro se excluye.
- El `EventId` del wrapper difiere del `eventID` interno: se registra una limitación con ambos valores y el registro se excluye.
- Duplicados idénticos (mismo `eventID` interno y mismo contenido): se procesan una sola vez, sin duplicar saltos, intentos ni `source_event_ids`; no marcan la reconstrucción como incompleta.
- Mismo `eventID` interno con contenido distinto: anomalía de identidad registrada como limitación; ambos registros en conflicto se excluyen de la propagación.

Cualquiera de estos casos (salvo los duplicados idénticos) marca la reconstrucción como incompleta (`reconstruction_status: "incomplete"`).

Extraer los roles locales y los de otra cuenta sin `jq` (solo Python 3):

```bash
python3 - "$ROLE_CHAIN_JSON" "$IR_ASSUME_DIR" <<'PY'
import json, pathlib, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
out = pathlib.Path(sys.argv[2])
(out / "reconstruction-status.txt").write_text(
    "\n".join([
        data["reconstruction_message"],
        "status=" + data["reconstruction_status"],
        "regions_queried=" + ",".join(data["regions_queried"]),
        "regions_processed=" + ",".join(data["regions_processed"]),
        "regions_failed=" + ",".join(data["regions_failed"]),
        "regions_missing=" + ",".join(data["regions_missing"]),
        "limitations=" + str(len(data["limitations"])),
        "attempts=" + str(len(data["attempts"])),
    ]) + "\n",
    encoding="utf-8",
)
(out / "roles-locales-nombre.txt").write_text(
    "\n".join(data["local_role_names"]) + ("\n" if data["local_role_names"] else ""),
    encoding="utf-8",
)
(out / "roles-otra-cuenta-arn.txt").write_text(
    "\n".join(data["cross_account_role_arns"]) + ("\n" if data["cross_account_role_arns"] else ""),
    encoding="utf-8",
)
print((out / "reconstruction-status.txt").read_text(encoding="utf-8"), end="")
PY
```

**Qué invalida cada política y alcance de la revocación:**

| Política / acción | Qué invalida | Qué no invalida |
|---|---|---|
| Política inline `Deny` total del Paso 2 sobre el usuario IAM | Todas las acciones del usuario, incluidas sus access keys de larga duración y sesiones de consola | Sesiones ya emitidas de roles asumidos (`assumed-role/...`), que se rigen por la política de cada rol |
| Política `aws:TokenIssueTime` del Paso 3.1 sobre el usuario IAM | Credenciales temporales y sesiones de consola del usuario emitidas antes de `REVOKE_BEFORE_UTC` | Access keys de larga duración (quedaron `Inactive` en el Paso 1 y cubiertas por el `Deny` del Paso 2) |
| Política `aws:TokenIssueTime` del Paso 3.2 sobre **cada rol local** de `roles-locales-nombre.txt` | Todas las sesiones de ese rol emitidas antes de `REVOKE_BEFORE_UTC`, tanto las del atacante como las de usuarios legítimos del rol; cada salto de la cadena emite credenciales propias y necesita su propia política | Sesiones ya emitidas de roles distintos asumidos después (por ejemplo `RoleB` emitido con `RoleA` no se revoca con la política de `RoleA`; por eso se aplica a todos los roles de la cadena); credenciales de larga duración ajenas al rol |
| Roles de otra cuenta en `roles-otra-cuenta-arn.txt` | Nada desde esta cuenta: se documenta el ARN y se escala a respuesta a incidentes de la cuenta propietaria | No se ejecuta `get-role`/`put-role-policy` sobre roles de otra cuenta |

**Impacto en usuarios legítimos (conservar la advertencia):** la política `aws:TokenIssueTime` adjunta a un rol deniega a **todos** los usuarios de ese rol con sesiones emitidas antes del corte, no solo al atacante; los usuarios legítimos deberán reautenticarse y obtener credenciales nuevas, y la CLI puede conservar credenciales en caché hasta que expiren ([IAM — Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), consultado 2026-12-31 UTC). **Documentar el impacto antes de aplicar políticas a los roles.** Para cada rol local en `roles-locales-nombre.txt`, revisar su política de confianza (quiénes pueden asumirlo, por ejemplo otros usuarios legítimos, workloads o un IdP) y sus políticas inline existentes; no tocar roles que no aparezcan en esa lista. Si el rol es un service-linked role, no se puede revocar por este mecanismo; si es un rol creado por IAM Identity Center (`AWSReservedSSO_...` o ruta `aws-reserved/sso.amazonaws.com`), no intentar editarlo con `put-role-policy`: seguir 3.3.

```bash
while read -r ROLE_NAME; do
  [ -n "$ROLE_NAME" ] || continue
  aws iam get-role --role-name "$ROLE_NAME" --output json \
    > "evidencia-rol-${ROLE_NAME}.json"
  aws iam list-role-policies --role-name "$ROLE_NAME" --output json \
    > "evidencia-rol-${ROLE_NAME}-inline-antes.json"
done < "$IR_ASSUME_DIR/roles-locales-nombre.txt"
```

Con aprobación del responsable de incidente y el impacto documentado, adjuntar la política de corte a cada rol local asumido identificado (no a roles ajenos ni de otra cuenta):

```bash
while read -r ROLE_NAME; do
  [ -n "$ROLE_NAME" ] || continue
  aws iam put-role-policy \
    --role-name "$ROLE_NAME" \
    --policy-name "$REVOKE_POLICY_NAME" \
    --policy-document file:///tmp/deny-sessions-before-cutoff.json
done < "$IR_ASSUME_DIR/roles-locales-nombre.txt"
```

Referencias CLI: [aws iam get-role](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-role.html), [aws iam list-role-policies](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-role-policies.html), [aws iam put-role-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/put-role-policy.html), [aws iam get-user](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-user.html) (consultadas 2026-12-31 UTC). Si un rol asumido pertenece a otra cuenta, `get-role`/`put-role-policy` en esta cuenta no lo gestionan: se usa `roles-otra-cuenta-arn.txt` y `escalations` para documentar el ARN, los eventos de origen y escalar a respuesta a incidentes de esa cuenta; no se asume que la política local lo revoca ni se toca ese rol.

**Casos no reconstruibles (declararlos en el expediente):**
- Identidad inicial de consola desconocida (`INITIAL_CONSOLE_IAM_USER="UNKNOWN"`): los roles asumidos por esa identidad no son descubribles con las semillas disponibles, salvo que coincidan por otra identidad de la cadena; registrar el GAP.
- Sesiones creadas sin un `AssumeRole` registrado en CloudTrail dentro de la ventana del incidente: credenciales de larga duración, root, `AssumeRoleWithSAML`/`AssumeRoleWithWebIdentity`, sesiones federadas o de IAM Identity Center no cubiertas por el filtro `EventName=AssumeRole`, o eventos anteriores a la ventana o a los 90 días de historial de CloudTrail.
- Regiones fallidas, sin permiso o faltantes, o eventos malformados/limitaciones reportados por el script, incluidas las anomalías de identidad de evento (`eventID` interno ausente, desajuste con el `EventId` del wrapper o mismo `eventID` con contenido distinto): reconstrucción incompleta; los duplicados idénticos se procesan una sola vez y no la marcan como incompleta.
- Roles y sesiones de otra cuenta: solo inventario y escalamiento; las sesiones de esos roles y sus recursos se revocan en la cuenta propietaria.
- Rol de servicio o rol gestionado por IAM Identity Center detectado entre los saltos: seguir 3.3; no se edita con `put-role-policy`.

### 3.3 Identidades federadas e IAM Identity Center

- **IAM Identity Center** (el evento inicial es `IdentityCenterUser` o un `AssumedRole` con `onBehalfOf.identityStoreArn` / rol `AWSReservedSSO_...`): no usar comandos de usuario IAM. El procedimiento oficial de revocación es: obtener el `userId` del usuario en Identity Store; añadir el `userId` a la política `Deny` del SCP de AWS Organizations aplicable; retirar todas las asignaciones de permission sets y membresías de grupo del usuario; en la consola de IAM Identity Center, en el detalle del usuario, eliminar su sesión activa en la pestaña **Active sessions**; luego **Disable user access**; mantener la política `Deny` del SCP al menos 12 horas, porque las sesiones de rol de IAM existentes continúan hasta la duración configurada del permission set (máximo 12 horas). Si se deshabilita al usuario antes de borrar la sesión activa, la consola ya no permite borrar la sesión: re-habilitar, borrar la sesión y deshabilitar de nuevo ([IAM Identity Center — Revoke user access](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html), [IAM Identity Center — Disable user access](https://docs.aws.amazon.com/singlesignon/latest/userguide/disableuser.html) y [IAM Identity Center — Understanding authentication sessions](https://docs.aws.amazon.com/singlesignon/latest/userguide/authconcept.html), consultados 2026-12-30 UTC; [IAM — Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), consultado 2026-12-30 UTC, que remite a IAM Identity Center y prohíbe editar roles de permission sets desde IAM).
- **Federación externa (SAML/OIDC/IdP)**: deshabilitar la cuenta/identidad del usuario en el IdP conforme al procedimiento del proveedor para impedir nuevas sesiones; identificar el rol asumido en el evento de CloudTrail (`sessionContext.sessionIssuer`) y, si no es un rol gestionado por IAM Identity Center, aplicar la política `aws:TokenIssueTime` de 3.2 a ese rol tras documentar el impacto. La deshabilitación en el IdP no es un comando AWS CLI y debe registrarse como acción externa; las sesiones temporales ya emitidas se tratan con la política de rol cuando aplique ([AWS CloudTrail — CloudTrail user identity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) e [IAM — Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), consultados 2026-12-30 UTC).
- **Identidad desconocida**: mantener `INITIAL_CONSOLE_IAM_USER="UNKNOWN"` y limitar las acciones de usuario a `svc-monitoring`; registrar el GAP.

### Rollback del Paso 3

**No retirar las políticas de `aws:TokenIssueTime` mientras puedan existir sesiones emitidas antes del corte.** Esperar a que expiren todas las sesiones previas (verificar la duración máxima de sesión configurada en cada rol con `get-role`, `MaxSessionDuration`; en IAM Identity Center el máximo documentado es 12 horas y el SCP `Deny` debe permanecer al menos ese plazo), confirmar con evidencia/CloudTrail y aprobación, y recién entonces eliminar las políticas inline. Para usuarios y roles, respectivamente ([AWS CLI v2 — iam delete-user-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-user-policy.html), [AWS CLI v2 — iam delete-role-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-role-policy.html) y [IAM Identity Center — Understanding authentication sessions](https://docs.aws.amazon.com/singlesignon/latest/userguide/authconcept.html), consultados 2026-12-30 UTC):

```bash
for IAM_USER in "${INCIDENT_IAM_USERS[@]}"; do
  aws iam delete-user-policy \
    --user-name "$IAM_USER" \
    --policy-name "$REVOKE_POLICY_NAME"
done

while read -r ROLE_NAME; do
  [ -n "$ROLE_NAME" ] || continue
  aws iam delete-role-policy \
    --role-name "$ROLE_NAME" \
    --policy-name "$REVOKE_POLICY_NAME"
done < "$IR_ASSUME_DIR/roles-locales-nombre.txt"
```

Si la política de rol se adjuntó dos veces con el mismo nombre, no borrar hasta que el responsable de incidente confirme la ventana; registrar nombres y horas de corte.

---

## Paso 4 — Aislar la instancia `i-0abc1234def56789`

El aislamiento se hace a nivel de **cada interfaz de red** de la instancia, no solo de la interfaz primaria, y empieza por guardar el estado original para poder hacer rollback. `modify-network-interface-attribute --groups` reemplaza el conjunto de security groups de la interfaz; los cambios de reglas de SG no interrumpen de inmediato las conexiones ya rastreadas ([AWS CLI v2 — ec2 modify-network-interface-attribute](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/modify-network-interface-attribute.html) y [Amazon EC2 — Security group connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html), consultados 2026-12-30 UTC).

### 4.1 Enumerar todas las ENI y guardar los SG originales de cada una

```bash
INSTANCE_ID="i-0abc1234def56789"

aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --region "$REGION" --output json \
  > "evidencia-${INSTANCE_ID}-instancia.json"
aws ec2 describe-network-interfaces \
  --filters Name=attachment.instance-id,Values="$INSTANCE_ID" \
  --region "$REGION" --output json > "evidencia-${INSTANCE_ID}-enis.json"

jq -e '(.NetworkInterfaces | length) > 0' "evidencia-${INSTANCE_ID}-enis.json"
jq -r '.NetworkInterfaces[].NetworkInterfaceId' "evidencia-${INSTANCE_ID}-enis.json" \
  | sort -u > "enis-${INSTANCE_ID}.txt"

# Comprobar que la vista de la instancia y la de ENIs coincide; si no, detenerse e investigar.
diff -u \
  <(jq -r '.Reservations[].Instances[].NetworkInterfaces[].NetworkInterfaceId' "evidencia-${INSTANCE_ID}-instancia.json" | sort -u) \
  <(cat "enis-${INSTANCE_ID}.txt")

while read -r ENI; do
  [ -n "$ENI" ] || continue
  aws ec2 describe-network-interfaces --network-interface-ids "$ENI" --region "$REGION" --output json \
    > "evidencia-eni-${ENI}.json"
  jq -r '.NetworkInterfaces[0].Groups[].GroupId' "evidencia-eni-${ENI}.json" \
    | sort -u > "sgs-originales-${ENI}.txt"
  while read -r SG; do
    [ -n "$SG" ] || continue
    aws ec2 describe-security-groups --group-ids "$SG" --region "$REGION" --output json \
      > "evidencia-sg-original-${SG}.json"
  done < "sgs-originales-${ENI}.txt"
done < "enis-${INSTANCE_ID}.txt"
```

Referencias CLI: [aws ec2 describe-instances](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-instances.html), [aws ec2 describe-network-interfaces](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-network-interfaces.html), [aws ec2 describe-security-groups](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-security-groups.html) (consultadas 2026-12-30 UTC).

### 4.2 Crear el SG de cuarentena y dejarlo sin reglas de entrada ni de salida

Un SG nuevo tiene una regla de salida predeterminada que permite todo el tráfico saliente; si un SG no tiene reglas de salida, no se permite tráfico saliente. Hay que revocar explícitamente las reglas predeterminadas de salida IPv4 (`0.0.0.0/0`) e IPv6 (`::/0`) que existan, y verificar que ambas listas queden vacías ([Amazon VPC — Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html), consultado 2026-12-30 UTC; [AWS CLI v2 — ec2 create-security-group](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-security-group.html) y [aws ec2 revoke-security-group-egress](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/revoke-security-group-egress.html), consultados 2026-12-30 UTC).

```bash
VPC_ID="$(jq -r '.NetworkInterfaces[0].VpcId' "evidencia-${INSTANCE_ID}-enis.json")"
# Verificar que todas las ENI están en la misma VPC antes de continuar.

QUARANTINE_SG_NAME="fleetsec-quarantine-${INSTANCE_ID}-$(date -u +%Y%m%dT%H%M%SZ)"
QUARANTINE_SG_ID="$(aws ec2 create-security-group \
  --group-name "$QUARANTINE_SG_NAME" \
  --description "FleetSec IR quarantine for ${INSTANCE_ID}" \
  --vpc-id "$VPC_ID" --region "$REGION" \
  --query 'GroupId' --output text)"
printf 'QUARANTINE_SG_ID=%s\n' "$QUARANTINE_SG_ID" > quarantine-sg-id.txt

aws ec2 describe-security-groups --group-ids "$QUARANTINE_SG_ID" --region "$REGION" --output json \
  > "evidencia-sg-cuarentena-antes.json"

# Revocar la regla predeterminada de salida IPv4 si está presente.
if jq -e '.SecurityGroups[0].IpPermissionsEgress[]? | select(((.IpRanges // [])[]?.CidrIp // "") == "0.0.0.0/0")' \
     "evidencia-sg-cuarentena-antes.json" >/dev/null; then
  aws ec2 revoke-security-group-egress \
    --group-id "$QUARANTINE_SG_ID" --region "$REGION" \
    --ip-permissions '[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'
fi

# Revocar la regla predeterminada de salida IPv6 si está presente.
if jq -e '.SecurityGroups[0].IpPermissionsEgress[]? | select(((.Ipv6Ranges // [])[]?.CidrIpv6 // "") == "::/0")' \
     "evidencia-sg-cuarentena-antes.json" >/dev/null; then
  aws ec2 revoke-security-group-egress \
    --group-id "$QUARANTINE_SG_ID" --region "$REGION" \
    --ip-permissions '[{"IpProtocol":"-1","Ipv6Ranges":[{"CidrIpv6":"::/0"}]}]'
fi

aws ec2 describe-security-groups --group-ids "$QUARANTINE_SG_ID" --region "$REGION" --output json \
  > "evidencia-sg-cuarentena-final.json"
jq -e '.SecurityGroups[0].IpPermissions == []
       and .SecurityGroups[0].IpPermissionsEgress == []' \
  "evidencia-sg-cuarentena-final.json"
```

Si la aserción final falla, **no aplicar** el SG a ninguna ENI: investigar y corregir las reglas primero. Una familia de direcciones ausente en la salida significa que esa regla no existe; se registra la verificación de lista vacía.

### 4.3 Aplicar el SG de cuarentena a cada ENI y verificar

```bash
while read -r ENI; do
  [ -n "$ENI" ] || continue
  aws ec2 modify-network-interface-attribute \
    --network-interface-id "$ENI" \
    --groups "$QUARANTINE_SG_ID" \
    --region "$REGION"
  aws ec2 describe-network-interfaces --network-interface-ids "$ENI" --region "$REGION" \
    --query 'NetworkInterfaces[0].Groups[].GroupId' --output text \
    | tee "verificacion-sg-${ENI}.txt"
done < "enis-${INSTANCE_ID}.txt"
```

La salida de cada ENI debe contener únicamente `$QUARANTINE_SG_ID` (o exactamente el conjunto de cuarentena, sin los SG originales). Referencia CLI: [aws ec2 modify-network-interface-attribute](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/modify-network-interface-attribute.html) (consultado 2026-12-30 UTC).

> **No declarar aislamiento inmediato solo por el cambio de SG.** AWS documenta que, al cambiar una regla de security group, sus conexiones rastreadas no se interrumpen de inmediato: el SG sigue permitiendo paquetes hasta que las conexiones existentes expiran. Para forzar la interrupción inmediata o someter todo el tráfico a las reglas sin importar el estado de seguimiento, AWS indica usar una network ACL para la subred; las NACL son stateless y bloquear tráfico en cualquier dirección rompe conexiones existentes ([Amazon EC2 — Security group connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html), consultado 2026-12-30 UTC). Verificar la ausencia de tráfico en VPC Flow Logs/telemetría y aplicar una medida adicional.

### 4.4 Medida adicional para corte inmediato

**Opción A — NACL de subred (evaluando alcance).** Una NACL personalizada nueva bloquea todo el tráfico entrante y saliente inicialmente; al asociarla a la subred afecta a **todas** las instancias de esa subred, no solo a `i-0abc1234def56789`. Antes de asociar, enumerar las instancias de la subred y decidir con el responsable de incidente si el alcance es aceptable; si hay instancias ajenas que no pueden aislarse, no aplicar esta opción sin aprobación o usar la Opción B ([Amazon VPC — Create a network ACL for your VPC](https://docs.aws.amazon.com/vpc/latest/userguide/create-network-acl.html), [Amazon VPC — Network ACL associations](https://docs.aws.amazon.com/vpc/latest/userguide/network-acl-associations.html) y [Amazon VPC — Control subnet traffic with network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html), consultados 2026-12-30 UTC).

```bash
jq -r '.NetworkInterfaces[].SubnetId' "evidencia-${INSTANCE_ID}-enis.json" \
  | sort -u > "subredes-${INSTANCE_ID}.txt"

while read -r SUBNET_ID; do
  [ -n "$SUBNET_ID" ] || continue
  aws ec2 describe-instances \
    --filters Name=subnet-id,Values="$SUBNET_ID" --region "$REGION" --output json \
    > "evidencia-instancias-subred-${SUBNET_ID}.json"
  jq -r '.Reservations[].Instances[]
         | [.InstanceId, .State.Name,
            ([.Tags[]? | select(.Key == "Name") | .Value] | first // "")] | @tsv' \
    "evidencia-instancias-subred-${SUBNET_ID}.json" \
    | tee "evidencia-alcance-subred-${SUBNET_ID}.txt"

  aws ec2 describe-network-acls \
    --filters Name=association.subnet-id,Values="$SUBNET_ID" \
    --region "$REGION" --output json > "evidencia-nacl-${SUBNET_ID}.json"
  ORIGINAL_NACL_ID="$(jq -r --arg SN "$SUBNET_ID" \
    '.NetworkAcls[] | select(any(.Associations[]?; .SubnetId == $SN)) | .NetworkAclId' \
    "evidencia-nacl-${SUBNET_ID}.json")"
  ORIGINAL_ASSOC_ID="$(jq -r --arg SN "$SUBNET_ID" \
    '.NetworkAcls[] | .Associations[]? | select(.SubnetId == $SN) | .NetworkAclAssociationId' \
    "evidencia-nacl-${SUBNET_ID}.json")"
  printf 'SUBNET=%s ORIGINAL_NACL=%s ORIGINAL_ASSOC=%s\n' \
    "$SUBNET_ID" "$ORIGINAL_NACL_ID" "$ORIGINAL_ASSOC_ID" \
    >> nacl-originales.txt
done < "subredes-${INSTANCE_ID}.txt"

# Solo con alcance evaluado y aprobado, por cada SUBNET_ID (repetir secuencialmente):
# QUARANTINE_NACL_ID="$(aws ec2 create-network-acl --vpc-id "$VPC_ID" --region "$REGION" \
#   --query 'NetworkAcl.NetworkAclId' --output text)"
# aws ec2 replace-network-acl-association \
#   --association-id "$ORIGINAL_ASSOC_ID" \
#   --network-acl-id "$QUARANTINE_NACL_ID" --region "$REGION"
```

La NACL nueva bloquea todo el tráfico inicialmente; la asociación se aplica después de un período corto, por lo que hay que verificar la configuración y el corte efectivo antes de declarar aislamiento ([Amazon VPC — Manage network ACL associations](https://docs.aws.amazon.com/vpc/latest/userguide/network-acl-associations.html), consultado 2026-12-30 UTC; [AWS CLI v2 — ec2 create-network-acl](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-network-acl.html) y [aws ec2 replace-network-acl-association](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/replace-network-acl-association.html), consultados 2026-12-30 UTC).

**Opción B — Detener la instancia tras preservar memoria.** Detener la instancia es una alternativa cuando la NACL afectaría a otras instancias o no se aprueba. Solo debe ejecutarse **después de preservar la evidencia de memoria volátil** con el procedimiento forense aprobado (si no existe un procedimiento aplicable, registrar "memoria no preservada / desconocido" y no asumir que se preservó). Al detener una instancia, los datos de los volúmenes instance store se borran y la memoria RAM no se conserva automáticamente; la instancia no se elimina y los volúmenes EBS persisten ([Amazon EC2 — Stop and start Amazon EC2 instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Stop_Start.html), consultado 2026-12-30 UTC; [AWS CLI v2 — ec2 stop-instances](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/stop-instances.html), consultado 2026-12-30 UTC).

```bash
# Requisito previo: memoria volátil preservada por procedimiento forense aprobado.
aws ec2 stop-instances --instance-ids "$INSTANCE_ID" --region "$REGION"

aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --region "$REGION" \
  --query 'Reservations[0].Instances[0].State.Name' --output text
```

Confirmar que el estado sea `stopped`; no asumir que detener la instancia sustituye los pasos de aislamiento de red o de evidencia.

### Rollback del Paso 4

Restaurar los SG originales **solo después de comprobar que las reglas originales no cambiaron** durante la contención. Se comparan las reglas (`IpPermissions` e `IpPermissionsEgress`) guardadas en el Paso 4.1 con las actuales; si alguna cambió, detenerse y revisar antes de restaurar. Luego se restaura el conjunto original de cada ENI y se verifica ([AWS CLI v2 — ec2 modify-network-interface-attribute](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/modify-network-interface-attribute.html), consultado 2026-12-30 UTC).

```bash
while read -r ENI; do
  [ -n "$ENI" ] || continue
  while read -r SG; do
    [ -n "$SG" ] || continue
    ORIG="$(jq -S -c '.SecurityGroups[0] | {IpPermissions, IpPermissionsEgress}' \
      "evidencia-sg-original-${SG}.json" | sha256sum | awk '{print $1}')"
    CUR="$(aws ec2 describe-security-groups --group-ids "$SG" --region "$REGION" --output json \
      | jq -S -c '.SecurityGroups[0] | {IpPermissions, IpPermissionsEgress}' \
      | sha256sum | awk '{print $1}')"
    if [ "$ORIG" != "$CUR" ]; then
      echo "Las reglas originales del SG ${SG} cambiaron; no restaurar sin revisión" >&2
      exit 1
    fi
  done < "sgs-originales-${ENI}.txt"

  aws ec2 modify-network-interface-attribute \
    --network-interface-id "$ENI" \
    --groups $(cat "sgs-originales-${ENI}.txt") \
    --region "$REGION"
done < "enis-${INSTANCE_ID}.txt"
```

Si se aplicó la NACL de la Opción A, restaurar la asociación original tras verificar que la NACL original no cambió; el cambio de asociación también tarda un período corto en aplicarse ([Amazon VPC — Manage network ACL associations](https://docs.aws.amazon.com/vpc/latest/userguide/network-acl-associations.html), consultado 2026-12-30 UTC):

```bash
# Por cada SUBNET_ID, usar ORIGINAL_NACL_ID guardado en nacl-originales.txt:
CURRENT_ASSOC_ID="$(aws ec2 describe-network-acls \
  --filters Name=association.subnet-id,Values="$SUBNET_ID" \
  --region "$REGION" --query 'NetworkAcls[0].Associations[0].NetworkAclAssociationId' --output text)"
aws ec2 replace-network-acl-association \
  --association-id "$CURRENT_ASSOC_ID" \
  --network-acl-id "$ORIGINAL_NACL_ID" --region "$REGION"
```

Si se detuvo la instancia, el rollback es `start-instances` solo tras preservar la evidencia, corregir la causa y con aprobación; mantener el SG/NACL de cuarentena o controles equivalentes hasta que el equipo valide que no hay reexposición ([AWS CLI v2 — ec2 start-instances](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/start-instances.html), consultado 2026-12-30 UTC):

```bash
aws ec2 start-instances --instance-ids "$INSTANCE_ID" --region "$REGION"
```

---

## Paso 5 — Preservar la evidencia

La evidencia ya depositada —las versiones de objetos en el bucket forense con retención `COMPLIANCE`, los snapshots EBS y los manifiestos— **nunca se elimina ni se modifica**; no existe rollback destructivo sobre ella. El Paso 5 sí tiene un **rollback compensatorio** de sus operaciones auxiliares (cancelar export tasks iniciadas por el paso, revocar accesos temporales concedidos para la preservación y limpiar temporales locales ya verificados/registrados en el manifiesto) y un procedimiento de recuperación idempotente ante interrupciones, documentados en «Rollback compensatorio y recuperación del Paso 5». El bucket forense obtiene su nombre y retención de los outputs de Terraform `forensic_bucket_name` y `forensic_bucket_retention_days` y se verifica antes de copiar; en modo `COMPLIANCE` un objeto no puede sobrescribirse ni eliminarse antes de su fecha de retención (la única forma de eliminarlo antes es eliminar la cuenta de AWS) ([Amazon S3 — Locking objects with Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) y [Amazon S3 — Configuring Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html), consultados 2026-12-30 UTC).

### 5.1 Snapshots EBS de todos los volúmenes de la instancia, con etiquetas

Los EBS snapshots son copias puntuales e incrementales de los volúmenes; no capturan la memoria RAM ni los volúmenes instance store ([Amazon EBS — Amazon EBS snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-snapshots.html), [Amazon EC2 — Stop and start Amazon EC2 instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Stop_Start.html) y [AWS CLI v2 — ec2 create-snapshot](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-snapshot.html), consultados 2026-12-30 UTC).

```bash
jq -r '.Reservations[].Instances[].BlockDeviceMappings[]?.Ebs.VolumeId' \
  "evidencia-${INSTANCE_ID}-instancia.json" | sort -u > "volumenes-${INSTANCE_ID}.txt"

SNAPSHOTS_TSV="snapshots-${INSTANCE_ID}.tsv"
# Manifiesto de solo agregar: nunca truncar ni reescribir; un reintento conserva las líneas previas.
[ -f "$SNAPSHOTS_TSV" ] || : > "$SNAPSHOTS_TSV"
python3 - "$SNAPSHOTS_TSV" <<'PY' || { echo "GAP: snapshots TSV inválido; detenerse sin crear snapshots" >&2; exit 1; }
import pathlib, sys
path = pathlib.Path(sys.argv[1])
for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
    if not line.strip():
        continue
    parts = line.split("\t")
    if len(parts) != 2 or not parts[0] or not parts[1].startswith("snap-"):
        raise SystemExit(f"línea {n} inválida en {path}")
PY
while read -r VOLUME_ID; do
  [ -n "$VOLUME_ID" ] || continue
  if awk -F'\t' -v v="$VOLUME_ID" '$1 == v {found=1} END {exit !found}' "$SNAPSHOTS_TSV"; then
    echo "Volumen $VOLUME_ID ya registrado en $SNAPSHOTS_TSV; no se crea otro snapshot"
    continue
  fi
  SNAPSHOT_ID="$(aws ec2 create-snapshot \
    --volume-id "$VOLUME_ID" \
    --description "FleetSec IR evidence ${INSTANCE_ID} volume ${VOLUME_ID} $(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --tag-specifications "ResourceType=snapshot,Tags=[{Key=Name,Value=fleetsec-ir-${INSTANCE_ID}-${VOLUME_ID}},{Key=InstanceId,Value=${INSTANCE_ID}},{Key=VolumeId,Value=${VOLUME_ID}},{Key=Evidence,Value=block5-ir}]" \
    --region "$REGION" --query 'SnapshotId' --output text)"
  printf '%s\t%s\n' "$VOLUME_ID" "$SNAPSHOT_ID" >> "$SNAPSHOTS_TSV"
done < "volumenes-${INSTANCE_ID}.txt"

while IFS=$'\t' read -r VOLUME_ID SNAPSHOT_ID; do
  [ -n "$VOLUME_ID" ] || continue
  aws ec2 wait snapshot-completed --snapshot-ids "$SNAPSHOT_ID" --region "$REGION"
  aws ec2 describe-snapshots --snapshot-ids "$SNAPSHOT_ID" --region "$REGION" --output json \
    > "evidencia-snapshot-${SNAPSHOT_ID}.json"
  jq -e '.Snapshots[0].State == "completed"' "evidencia-snapshot-${SNAPSHOT_ID}.json"
done < "$SNAPSHOTS_TSV"
```

Recuperación del 5.1: si una ejecución se interrumpió después de `create-snapshot` y antes de agregar la línea a `$SNAPSHOTS_TSV`, localizar el snapshot existente con las etiquetas de esta ejecución (`describe-snapshots`), verificar que corresponde al volumen y agregar su línea al manifiesto de solo agregar; nunca crear un duplicado ni eliminar snapshots. Los snapshots ya creados no se recrean ni se modifican.

El waiter `snapshot-completed` sondea cada 15 segundos y devuelve código 255 tras 40 comprobaciones fallidas; si expira, seguir consultando `describe-snapshots` hasta verificar `completed`, sin asumir que el snapshot terminó ([AWS CLI v2 — ec2 wait snapshot-completed](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/wait/snapshot-completed.html), consultada 2026-12-30 UTC; [AWS CLI v2 — ec2 describe-snapshots](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-snapshots.html), consultada 2026-12-30 UTC). Guardar en el manifiesto `SnapshotId`, `VolumeId`, estado, tamaño, cifrado, `StartTime`, `KmsKeyId` (si existe) y `Tags`.

### 5.2 Verificar versionado, Object Lock y retención por defecto del bucket forense antes de copiar

No copiar nada hasta confirmar: versionado `Enabled`, Object Lock `Enabled`, retención por defecto en modo `COMPLIANCE` y que `DefaultRetention.Days` sea exactamente el valor del output de Terraform `forensic_bucket_retention_days`. El nombre del bucket y la retención se obtienen de los outputs de Terraform (`FORENSIC_BUCKET` desde `forensic_bucket_name` y `FORENSIC_BUCKET_RETENTION_DAYS` desde `forensic_bucket_retention_days`, ambos expuestos en `modules/security-baseline` e `infra/staging`); si el output falta, está vacío, no es un entero positivo o no coincide con la configuración observada, **detenerse** sin copiar. S3 Object Lock solo funciona en buckets con versionado habilitado; la retención por defecto de un bucket protege cada versión de objeto colocada en él ([Amazon S3 — Locking objects with Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) y [Amazon S3 — Configuring Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html), consultados 2026-12-30 UTC; [AWS CLI v2 — s3api get-bucket-versioning](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-bucket-versioning.html) y [aws s3api get-object-lock-configuration](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object-lock-configuration.html), consultados 2026-12-30 UTC).

```bash
# Obtener nombre y retención desde los outputs de Terraform (módulo e infra/staging).
# No son marcadores manuales; si falta el output o no es válido se detiene sin copiar.
FORENSIC_BUCKET="$(terraform -chdir=infra/staging output -raw forensic_bucket_name)" || {
  echo "GAP: falta o falla el output forensic_bucket_name de Terraform; detenerse sin copiar" >&2; exit 1;
}
FORENSIC_BUCKET_RETENTION_DAYS="$(terraform -chdir=infra/staging output -raw forensic_bucket_retention_days)" || {
  echo "GAP: falta o falla el output forensic_bucket_retention_days de Terraform; detenerse sin copiar" >&2; exit 1;
}
[ -n "$FORENSIC_BUCKET" ] || { echo "GAP: output forensic_bucket_name vacío; detenerse sin copiar" >&2; exit 1; }
case "$FORENSIC_BUCKET_RETENTION_DAYS" in
  ''|*[!0-9]*) echo "GAP: output forensic_bucket_retention_days no es un entero positivo; detenerse sin copiar" >&2; exit 1 ;;
esac
[ "$FORENSIC_BUCKET_RETENTION_DAYS" -gt 0 ] || { echo "GAP: output forensic_bucket_retention_days <= 0; detenerse sin copiar" >&2; exit 1; }
# En una reanudación, los outputs deben coincidir con los de la ejecución en curso; nunca cambiar de bucket/retensión a mitad del Paso 5.
if [ -f "paso5-run-state.env" ]; then
  CURRENT_FORENSIC_BUCKET="$FORENSIC_BUCKET"
  CURRENT_FORENSIC_BUCKET_RETENTION_DAYS="$FORENSIC_BUCKET_RETENTION_DAYS"
  . ./paso5-run-state.env
  if [ "${FORENSIC_BUCKET:-}" != "$CURRENT_FORENSIC_BUCKET" ] \
     || [ "${FORENSIC_BUCKET_RETENTION_DAYS:-}" != "$CURRENT_FORENSIC_BUCKET_RETENTION_DAYS" ]; then
    echo "GAP: los outputs de Terraform cambiaron respecto a la ejecución en curso (paso5-run-state.env); detenerse sin copiar" >&2; exit 1;
  fi
  FORENSIC_BUCKET="$CURRENT_FORENSIC_BUCKET"
  FORENSIC_BUCKET_RETENTION_DAYS="$CURRENT_FORENSIC_BUCKET_RETENTION_DAYS"
fi
printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  "$FORENSIC_BUCKET" "$FORENSIC_BUCKET_RETENTION_DAYS" >> paso5-outputs-terraform.tsv

aws s3api get-bucket-versioning --bucket "$FORENSIC_BUCKET" --region "$REGION" --output json \
  > "evidencia-bucket-versioning.json"
jq -e '.Status == "Enabled"' "evidencia-bucket-versioning.json" || {
  echo "GAP: bucket forense observado sin versionado Enabled (o inexistente); detenerse sin copiar" >&2; exit 1;
}

aws s3api get-object-lock-configuration --bucket "$FORENSIC_BUCKET" --region "$REGION" --output json \
  > "evidencia-bucket-object-lock.json"
jq -e --argjson retention_days "$FORENSIC_BUCKET_RETENTION_DAYS" '
  .ObjectLockConfiguration.ObjectLockEnabled == "Enabled"
  and .ObjectLockConfiguration.Rule.DefaultRetention.Mode == "COMPLIANCE"
  and (.ObjectLockConfiguration.Rule.DefaultRetention.Days // -1) == $retention_days
  and ((.ObjectLockConfiguration.Rule.DefaultRetention.Years // 0) == 0)
' "evidencia-bucket-object-lock.json" || {
  echo "GAP: configuración observada del bucket forense no coincide con forensic_bucket_retention_days=${FORENSIC_BUCKET_RETENTION_DAYS} (o falta Object Lock/COMPLIANCE); detenerse sin copiar" >&2; exit 1;
}
```

Registrar en el expediente el nombre y la retención obtenidos de los outputs (`paso5-outputs-terraform.tsv`) y la duración observada (`DefaultRetention.Days`); si no coinciden exactamente o falta la retención por defecto `COMPLIANCE`, **detenerse** sin copiar y escalar.

### 5.3 Copiar logs desde `SOURCE_LOG_URI` y verificar la retención de lo copiado

`SOURCE_LOG_URI` es un marcador: la ficha no da la ubicación real de los logs de origen y **no se debe asumir `fleetpay-prod-drivers`**. Si el origen real es un URI S3 (`s3://...`), se usan los procedimientos S3 de esta sección; si no lo es, se registra la limitación y se usa el mecanismo de copia del origen real, dejando constancia de que este procedimiento S3 no aplica y sin afirmar cadena de custodia de versiones S3.

**Por qué no se usa `aws s3 cp` recursivo ni `CopyObject` como método:** `aws s3 cp` no tiene opción para copiar una versión específica de un objeto (copia la versión actual), `--recursive` mezcla versiones y el hash calculado sobre la versión actual del destino no prueba qué versión se copió; no hay cadena de custodia por versión. `CopyObject` se limita a 5 GB por operación y no devuelve el SHA-256. Por eso el método único para cualquier tamaño descarga cada versión exacta con `get-object --version-id` a un directorio temporal restringido fuera del repositorio, calcula SHA-256 local, sube ese archivo local con `aws s3 cp` a una clave única por versión y verifica descargando la versión exacta del destino ([AWS CLI v2 — s3api get-object](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object.html), [AWS CLI v2 — s3 cp](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3/cp.html), [AWS CLI v2 — s3api list-object-versions](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/list-object-versions.html), [AWS CLI v2 — s3api head-object](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/head-object.html), [AWS CLI v2 — s3api get-object-retention](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object-retention.html), consultadas 2026-12-31 UTC; `aws s3 cp` no admite `--generate-cli-skeleton` y se valida contra su referencia y ayuda propias). `aws s3 cp` no fija Object Lock/retención por objeto; los objetos nuevos en un bucket con Object Lock y retención por defecto reciben la retención del bucket y se verifican versión por versión después de copiar.

#### 5.3.1 Precondiciones que detienen el paso si fallan

Antes de copiar se verifican las tres precondiciones; si alguna falla se registra el GAP en el expediente/manifiesto y **no se continúa parcialmente**:

1. El bucket forense cumple la verificación del 5.2 (`Status == "Enabled"` en `evidencia-bucket-versioning.json`; `ObjectLockEnabled == "Enabled"`, retención por defecto `COMPLIANCE` con `Days` exactamente igual al output `forensic_bucket_retention_days` y sin `Years` en `evidencia-bucket-object-lock.json`).
2. Hay espacio temporal suficiente en el directorio temporal restringido fuera del repositorio (`df -Pk`) para **la versión más grande del inventario** (tamaño máximo de una sola versión) **más un margen fijo del 10 %**; la comprobación se ejecuta en 5.3.2, después del inventario y antes de la primera copia. No se usa la suma de todas las versiones: en el orden de 5.3.3 el temporal de origen se elimina antes de descargar el de destino, por lo que como máximo coexiste un temporal a la vez.
3. La clave de destino única por versión no existe todavía; si existe, **detenerse**: no mezclar versiones de ejecuciones distintas ni sobrescribir. El chequeo se repite para cada versión antes de subir.

```bash
umask 077
: "${FORENSIC_BUCKET:?Falta FORENSIC_BUCKET desde el output forensic_bucket_name (ver Paso 5.2)}"
: "${FORENSIC_BUCKET_RETENTION_DAYS:?Falta FORENSIC_BUCKET_RETENTION_DAYS desde el output forensic_bucket_retention_days (ver Paso 5.2)}"
jq -e '.Status == "Enabled"' evidencia-bucket-versioning.json >/dev/null || {
  echo "GAP: bucket forense sin versionado Enabled; no copiar" >&2; exit 1;
}
jq -e --argjson retention_days "$FORENSIC_BUCKET_RETENTION_DAYS" '
  .ObjectLockConfiguration.ObjectLockEnabled == "Enabled"
  and .ObjectLockConfiguration.Rule.DefaultRetention.Mode == "COMPLIANCE"
  and (.ObjectLockConfiguration.Rule.DefaultRetention.Days // -1) == $retention_days
  and ((.ObjectLockConfiguration.Rule.DefaultRetention.Years // 0) == 0)
' evidencia-bucket-object-lock.json >/dev/null || {
  echo "GAP: bucket forense sin Object Lock COMPLIANCE por defecto con retención igual a forensic_bucket_retention_days; no copiar" >&2; exit 1;
}

# Estado de ejecución de solo crear (nunca sobrescribir): una reanudación reutiliza el mismo prefijo,
# el mismo manifiesto y los mismos outputs, sin mezclar ejecuciones ni recopiar versiones PASS.
RUN_STATE_FILE="paso5-run-state.env"
if [ -f "$RUN_STATE_FILE" ]; then
  # shellcheck disable=SC1090
  . ./$RUN_STATE_FILE
else
  EVIDENCE_PREFIX="incident-evidence/$(date -u +%Y%m%dT%H%M%SZ)"
  EVIDENCE_WORK_DIR="$(mktemp -d "${TMPDIR:-$HOME}/fleetsec-evidence-XXXXXX")"
  chmod 700 "$EVIDENCE_WORK_DIR"
  if ! ( set -C; printf 'EVIDENCE_PREFIX=%q\nEVIDENCE_WORK_DIR=%q\nFORENSIC_BUCKET=%q\nFORENSIC_BUCKET_RETENTION_DAYS=%q\n' \
      "$EVIDENCE_PREFIX" "$EVIDENCE_WORK_DIR" "$FORENSIC_BUCKET" "$FORENSIC_BUCKET_RETENTION_DAYS" \
      > "$RUN_STATE_FILE" ) 2>/dev/null; then
    echo "GAP: no se pudo crear $RUN_STATE_FILE en exclusiva (¿ejecución concurrente?); detenerse" >&2; exit 1
  fi
fi
[ -n "${EVIDENCE_PREFIX:-}" ] || { echo "GAP: EVIDENCE_PREFIX vacío en $RUN_STATE_FILE; detenerse" >&2; exit 1; }
case "${EVIDENCE_WORK_DIR:-}" in
  */fleetsec-evidence-*) ;;
  *) echo "GAP: EVIDENCE_WORK_DIR fuera del patrón restringido fleetsec-evidence-*; detenerse" >&2; exit 1 ;;
esac
if [ ! -d "$EVIDENCE_WORK_DIR" ]; then
  mkdir -p "$EVIDENCE_WORK_DIR" && chmod 700 "$EVIDENCE_WORK_DIR" || {
    echo "GAP: no se pudo recrear EVIDENCE_WORK_DIR restringido; detenerse" >&2; exit 1;
  }
fi
chmod 700 "$EVIDENCE_WORK_DIR"
MANIFIESTO_VERSIONES="manifiesto-versiones.jsonl"
# JSONL de solo agregar: crear si no existe, nunca truncar; un reintento conserva las líneas previas.
[ -f "$MANIFIESTO_VERSIONES" ] || : > "$MANIFIESTO_VERSIONES"

append_manifest() {
  python3 -c '
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
obj = json.load(sys.stdin)
if not isinstance(obj, dict):
    raise SystemExit("manifest line must be a JSON object")
with path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
    fh.flush()
' "$MANIFIESTO_VERSIONES" <<<"$1"
}
```

Si `SOURCE_LOG_URI` no empieza por `s3://`, registrar en el expediente (`evidencia-source-uri-limitacion.json`) la limitación `source_uri_no_s3` y usar el mecanismo del origen real; los bloques siguientes solo aplican a S3.

#### 5.3.2 Selección del procedimiento e inventario de origen antes de copiar (versiones y delete markers)

Se ejecuta antes de cualquier copia: primero se selecciona el procedimiento según `SOURCE_LOG_URI` y se validan los límites de alcance; después se consulta el estado de versionado del bucket de origen y **todas** las versiones con `list-object-versions` y paginación completa (clave, `VersionId`, tamaño, fecha). Los **delete markers** se guardan en un registro aparte y **nunca se tratan como contenido**: no se descargan ni se copian. La función pagina explícitamente con `--no-paginate` y `--key-marker`/`--version-id-marker` hasta que no queden marcadores; si se prefiere la paginación automática de la CLI v2, no usar `--no-paginate` y verificar que la salida no conserve `NextKeyMarker`/`NextVersionIdMarker`.

**Selección explícita de objeto, prefijo o bucket completo (solo `SOURCE_LOG_URI` S3).** Un prefijo S3 es **coincidencia de texto**, no de directorio: `logs/2026` también abarca `logs/2026-old`. Por eso el prefijo lógico debe ser no vacío y terminar en `/` (por ejemplo `s3://bucket/logs/2026/`) y el filtro de inventario usa el prefijo completo (`--prefix` y `startswith($P)`). Un URI que no termina en `/` se interpreta como objeto individual, nunca como prefijo: `s3://bucket/clave` sin `/` final identifica un objeto individual; `s3://bucket` sin `/` tras el bucket es una **URI incompleta** y se detiene con código distinto de cero; `s3://bucket/` (prefijo vacío) solo se permite para inventariar y copiar el bucket completo si `ALLOW_FULL_BUCKET_INVENTORY=yes` y `FULL_BUCKET_INVENTORY_AUTHORIZATION_REF` no está vacío, y se registran en el expediente responsable (`FULL_BUCKET_INVENTORY_RESPONSIBLE`, obligatorio para poder registrarlo), fecha UTC, alcance y referencia de autorización en `evidencia-autorizacion-bucket-completo.jsonl`. Sin `ALLOW_FULL_BUCKET_INVENTORY=yes` y `FULL_BUCKET_INVENTORY_AUTHORIZATION_REF` no vacío (o sin responsable) se detiene **antes** de inventariar o copiar. Ejecutar este bloque solo si `SOURCE_LOG_URI` empieza por `s3://`:

```bash
ALLOW_FULL_BUCKET_INVENTORY="${ALLOW_FULL_BUCKET_INVENTORY:-no}"
FULL_BUCKET_INVENTORY_AUTHORIZATION_REF="${FULL_BUCKET_INVENTORY_AUTHORIZATION_REF:-}"
FULL_BUCKET_INVENTORY_RESPONSIBLE="${FULL_BUCKET_INVENTORY_RESPONSIBLE:-}"
MODO_S3=""
SOURCE_BUCKET=""
SOURCE_KEY=""
SOURCE_PREFIX=""

case "$SOURCE_LOG_URI" in
  s3://*)
    S3_REST="${SOURCE_LOG_URI#s3://}"
    case "$S3_REST" in
      */*)
        SOURCE_BUCKET="${S3_REST%%/*}"
        S3_PATH="${S3_REST#*/}"
        ;;
      *)
        echo "GAP: SOURCE_LOG_URI='${SOURCE_LOG_URI}' es una URI S3 incompleta (falta '/' tras el bucket); detenerse sin inventariar ni copiar" >&2
        exit 1
        ;;
    esac
    if [ -z "$SOURCE_BUCKET" ]; then
      echo "GAP: SOURCE_LOG_URI S3 sin bucket; detenerse sin inventariar ni copiar" >&2
      exit 1
    fi
    case "$S3_PATH" in
      "")
        if [ "$ALLOW_FULL_BUCKET_INVENTORY" != "yes" ] \
           || [ -z "$FULL_BUCKET_INVENTORY_AUTHORIZATION_REF" ] \
           || [ -z "$FULL_BUCKET_INVENTORY_RESPONSIBLE" ]; then
          echo "GAP: inventario del bucket completo (${SOURCE_LOG_URI}) requiere ALLOW_FULL_BUCKET_INVENTORY=yes, FULL_BUCKET_INVENTORY_AUTHORIZATION_REF no vacío y FULL_BUCKET_INVENTORY_RESPONSIBLE no vacío; detenerse antes de inventariar o copiar" >&2
          exit 1
        fi
        MODO_S3="bucket_completo"
        SOURCE_PREFIX=""
        AUTORIZACION_BUCKET_COMPLETO="evidencia-autorizacion-bucket-completo.jsonl"
        RESPONSABLE_REGISTRO="$FULL_BUCKET_INVENTORY_RESPONSIBLE"
        if ! python3 - "$AUTORIZACION_BUCKET_COMPLETO" "$RESPONSABLE_REGISTRO" \
          "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "s3://${SOURCE_BUCKET}/" \
          "$FULL_BUCKET_INVENTORY_AUTHORIZATION_REF" <<'PY'
import json, pathlib, sys
path, responsable, fecha_utc, alcance, referencia = sys.argv[1:6]
registro = {
    "tipo": "autorizacion_inventario_bucket_completo",
    "responsable": responsable,
    "fecha_utc": fecha_utc,
    "alcance": alcance,
    "referencia_autorizacion": referencia,
}
with pathlib.Path(path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(registro, ensure_ascii=False, sort_keys=True) + "\n")
PY
        then
          echo "GAP: no se pudo registrar la autorización del bucket completo en ${AUTORIZACION_BUCKET_COMPLETO}; detenerse antes de inventariar o copiar" >&2
          exit 1
        fi
        ;;
      */)
        MODO_S3="prefijo"
        SOURCE_PREFIX="$S3_PATH"
        if [ -z "$SOURCE_PREFIX" ] || [[ "$SOURCE_PREFIX" != */ ]]; then
          echo "GAP: prefijo lógico vacío o sin '/' final; detenerse sin inventariar ni copiar" >&2
          exit 1
        fi
        ;;
      *)
        MODO_S3="objeto"
        SOURCE_KEY="$S3_PATH"
        ;;
    esac
    ;;
  *)
    echo "SOURCE_LOG_URI no empieza por s3://; no aplicar este procedimiento S3 y registrar la limitación source_uri_no_s3 en el expediente" >&2
    exit 1
    ;;
esac

list_all_versions() {
  local bucket="$1" prefix="$2" out="$3"
  local key_marker="" version_marker="" page=0
  : > "${out}.pages.jsonl"
  while :; do
    page=$((page + 1))
    if [ "$page" -gt 100000 ]; then
      echo "Demasiadas páginas en list-object-versions; detenerse" >&2; return 1
    fi
    local page_file="${out}.page-${page}.json"
    local args=(s3api list-object-versions --bucket "$bucket" \
      --region "$REGION" --output json --no-paginate)
    [ -n "$prefix" ] && args+=(--prefix "$prefix")
    [ -n "$key_marker" ] && args+=(--key-marker "$key_marker")
    [ -n "$version_marker" ] && args+=(--version-id-marker "$version_marker")
    if ! aws "${args[@]}" > "$page_file"; then
      echo "Fallo list-object-versions en $bucket/$prefix; detenerse" >&2
      rm -f "$page_file"; return 1
    fi
    jq -c '{Versions: (.Versions // []), DeleteMarkers: (.DeleteMarkers // [])}' \
      "$page_file" >> "${out}.pages.jsonl"
    local next_key next_version
    next_key="$(jq -r '.NextKeyMarker // empty' "$page_file")"
    next_version="$(jq -r '.NextVersionIdMarker // empty' "$page_file")"
    rm -f "$page_file"
    if [ -z "$next_key" ] && [ -z "$next_version" ]; then
      break
    fi
    key_marker="$next_key"
    version_marker="$next_version"
  done
  jq -s '{Versions: ((map(.Versions) | add) // []),
          DeleteMarkers: ((map(.DeleteMarkers) | add) // [])}' \
    "${out}.pages.jsonl" > "$out"
  rm -f "${out}.pages.jsonl"
}

aws s3api get-bucket-versioning --bucket "$SOURCE_BUCKET" --region "$REGION" --output json \
  > "evidencia-source-bucket-versioning.json"
if ! jq -e '.Status == "Enabled"' "evidencia-source-bucket-versioning.json" >/dev/null; then
  echo "GAP: el bucket de origen no tiene versionado Enabled; no se afirma preservación histórica y se detiene la copia por versión" >&2
  exit 1
fi
```

**Procedimiento A — objeto S3 individual (`MODO_S3=objeto`).** Se usa cuando `SOURCE_LOG_URI` identifica un único objeto (`s3://bucket/clave` sin `/` final; la clave no puede terminar en `/`). El inventario filtra exactamente esa clave y guarda los delete markers de esa clave en un registro aparte:

```bash
if [ "$MODO_S3" != "objeto" ]; then
  echo "GAP: el Procedimiento A solo aplica a SOURCE_LOG_URI=s3://bucket/clave (sin '/' final); detenerse" >&2
  exit 1
fi
SOURCE_INVENTORY_RAW="evidencia-versiones-origen-raw.json"
SOURCE_INVENTORY="evidencia-versiones-origen.json"
SOURCE_DELETE_MARKERS="evidencia-versiones-origen-delete-markers.json"
SOURCE_VERSIONS_TSV="source-versions.tsv"

list_all_versions "$SOURCE_BUCKET" "$SOURCE_KEY" "$SOURCE_INVENTORY_RAW"
jq --arg K "$SOURCE_KEY" '
  {Versions: ((.Versions // []) | map(select(.Key == $K))),
   DeleteMarkers: ((.DeleteMarkers // []) | map(select(.Key == $K)))}' \
  "$SOURCE_INVENTORY_RAW" > "$SOURCE_INVENTORY"
jq '{DeleteMarkers: (.DeleteMarkers // [])}' "$SOURCE_INVENTORY" > "$SOURCE_DELETE_MARKERS"
```

**Procedimiento B — prefijo S3 (`MODO_S3=prefijo` o `MODO_S3=bucket_completo`).** Se usa cuando `SOURCE_LOG_URI` termina en `/`: `s3://bucket/prefijo/` con prefijo lógico no vacío terminado en `/`, o `s3://bucket/` únicamente con la autorización registrada en la selección. El inventario incluye todas las versiones bajo el prefijo (coincidencia textual del prefijo completo, incluido el `/` final) y guarda todos los delete markers en un registro aparte:

```bash
if [ "$MODO_S3" != "prefijo" ] && [ "$MODO_S3" != "bucket_completo" ]; then
  echo "GAP: el Procedimiento B solo aplica a prefijo terminado en '/' o bucket completo autorizado; detenerse" >&2
  exit 1
fi
if [ "$MODO_S3" = "prefijo" ] && { [ -z "$SOURCE_PREFIX" ] || [[ "$SOURCE_PREFIX" != */ ]]; }; then
  echo "GAP: prefijo lógico vacío o sin '/' final; detenerse sin inventariar ni copiar" >&2
  exit 1
fi
SOURCE_INVENTORY_RAW="evidencia-versiones-origen-raw.json"
SOURCE_INVENTORY="evidencia-versiones-origen.json"
SOURCE_DELETE_MARKERS="evidencia-versiones-origen-delete-markers.json"
SOURCE_VERSIONS_TSV="source-versions.tsv"

list_all_versions "$SOURCE_BUCKET" "$SOURCE_PREFIX" "$SOURCE_INVENTORY_RAW"
jq --arg P "$SOURCE_PREFIX" '
  {Versions: ((.Versions // []) | map(select(.Key | startswith($P)))),
   DeleteMarkers: ((.DeleteMarkers // []) | map(select(.Key | startswith($P))))}' \
  "$SOURCE_INVENTORY_RAW" > "$SOURCE_INVENTORY"
jq '{DeleteMarkers: (.DeleteMarkers // [])}' "$SOURCE_INVENTORY" > "$SOURCE_DELETE_MARKERS"
```

En ambos procedimientos, si el inventario de versiones está vacío o alguna versión carece de `VersionId` válido (`null`), detenerse y registrar el GAP; los delete markers quedan solo en `$SOURCE_DELETE_MARKERS` (clave, `VersionId`, fecha, `IsLatest`) y no entran a `$SOURCE_VERSIONS_TSV`.

**Limitación del transporte TSV (claves no soportadas).** `jq @tsv` escapa tabulación (`\t`), salto de línea (`\n`), retorno de carro (`\r`) y barra invertida (`\\`), y `read -r` no revierte esos escapes: una clave que contenga cualquiera de esos caracteres se leería distinta y `get-object` usaría una clave diferente de la inventariada. Por eso, antes de generar `$SOURCE_VERSIONS_TSV` y antes de cualquier copia, se valida directamente `$SOURCE_INVENTORY` (JSON original). Cada versión cuya clave contenga tabulación, LF, CR o barra invertida se registra en el manifiesto JSONL como `FAIL` con motivo `"clave no soportada por el transporte"` y su identidad completa (`source_bucket`, `source_key` original serializada en JSON y `source_version_id`), sin usar TSV para registrarla. Si hay al menos una, el procedimiento se detiene con código distinto de cero antes de generar el TSV y antes de iniciar cualquier copia (`get-object` y `s3 cp` no se invocan), y la cadena de custodia no puede declararse completa. La función `append_manifest` se define en 5.3.1 para que esta validación y la copia compartan la misma lógica append-only; tras pasar la validación se genera `$SOURCE_VERSIONS_TSV` y se comprueba el espacio temporal.

```bash
if ! python3 - "$SOURCE_BUCKET" "$SOURCE_INVENTORY" "$EVIDENCE_WORK_DIR/claves-no-soportadas.jsonl" <<'PY'
import datetime, json, pathlib, sys
bucket, inventory_path, out_path = sys.argv[1:4]
data = json.loads(pathlib.Path(inventory_path).read_text(encoding="utf-8"))
lines = []
for version in data.get("Versions") or []:
    key = version.get("Key")
    if isinstance(key, str) and any(ch in key for ch in "\t\n\r\\"):
        lines.append({
            "manifest_version": 1,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "FAIL",
            "reason": "clave no soportada por el transporte",
            "source_bucket": bucket,
            "source_key": key,
            "source_version_id": version.get("VersionId"),
            "source_size_bytes": version.get("Size"),
            "source_sha256": None,
            "dest_bucket": None,
            "dest_key": None,
            "dest_version_id": None,
            "dest_size_bytes": None,
            "dest_sha256": None,
            "dest_retention_mode": None,
            "dest_retain_until": None,
            "upload_performed": False,
            "source_temp_cleanup": "not_created",
            "destination_temp_cleanup": "not_created",
            "existing_dest_version_ids": [],
        })
pathlib.Path(out_path).write_text(
    "".join(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n" for obj in lines),
    encoding="utf-8",
)
PY
then
  echo "GAP: no se pudo ejecutar la validación de claves no soportadas; detenerse antes de copiar" >&2
  exit 1
fi
UNSUPPORTED_KEYS_FILE="$EVIDENCE_WORK_DIR/claves-no-soportadas.jsonl"
[ -f "$UNSUPPORTED_KEYS_FILE" ] || {
  echo "GAP: falta el resultado de validación de claves no soportadas; detenerse antes de copiar" >&2; exit 1;
}
UNSUPPORTED_COUNT=0
while IFS= read -r LINEA_MANIFIESTO; do
  [ -n "$LINEA_MANIFIESTO" ] || continue
  if ! append_manifest "$LINEA_MANIFIESTO"; then
    echo "GAP: no se pudo registrar FAIL de clave no soportada en el manifiesto; detenerse" >&2
    exit 1
  fi
  UNSUPPORTED_COUNT=$((UNSUPPORTED_COUNT + 1))
done < "$UNSUPPORTED_KEYS_FILE"
if [ "$UNSUPPORTED_COUNT" -gt 0 ]; then
  echo "FAIL: ${UNSUPPORTED_COUNT} versión(es) con clave no soportada por el transporte; detenerse antes de generar TSV o copiar" >&2
  exit 1
fi

jq -e '(.Versions // []) | length > 0 and all(.[]; ((.VersionId // "") != "" and .VersionId != "null"))' \
  "$SOURCE_INVENTORY" >/dev/null || {
  echo "GAP: inventario de versiones vacío o con VersionId inválido; detenerse" >&2; exit 1;
}
jq -r '.Versions[]? | [.Key, .VersionId, (.Size | tostring), (.LastModified // "")] | @tsv' \
  "$SOURCE_INVENTORY" > "$SOURCE_VERSIONS_TSV"
MAX_VERSION_BYTES="$(awk -F'\t' 'BEGIN {m = 0} {if ($3 + 0 > m) m = $3 + 0} END {print m}' "$SOURCE_VERSIONS_TSV")"
NEEDED_BYTES="$(( MAX_VERSION_BYTES + (MAX_VERSION_BYTES + 9) / 10 ))"
AVAILABLE_BYTES="$(df -Pk "$EVIDENCE_WORK_DIR" | awk 'NR == 2 {print $4 * 1024}')"
if ! awk -v need="$NEEDED_BYTES" -v avail="$AVAILABLE_BYTES" 'BEGIN {exit !(avail >= need)}'; then
  echo "GAP: espacio temporal insuficiente ($AVAILABLE_BYTES < $NEEDED_BYTES bytes: versión más grande $MAX_VERSION_BYTES + 10 %); detenerse" >&2
  exit 1
fi
```

#### 5.3.3 Copia por versión, verificación de retención y manifiesto

Para cada fila de `$SOURCE_VERSIONS_TSV` (clave, `VersionId`, tamaño, fecha) se ejecuta exactamente este método, sirva para objeto individual o prefijo y para cualquier tamaño:

1. Calcular el SHA-256 de los **bytes UTF-8 exactos del `VersionId` de origen** y construir la clave de destino única por versión: `<EVIDENCE_PREFIX>/source-logs/<clave de origen>/<sha256 hex del VersionId de origen>`. Verificar que la clave resultante no supere 1024 bytes en UTF-8; si los supera, registrar `FAIL` con el motivo y los datos de destino conocidos sin subir.
2. Verificar que la clave de destino no existe todavía (`list-object-versions` sobre el prefijo y comparación exacta de `Key`); si existe, registrar `FAIL` sin sobrescribir ni mezclar ejecuciones.
3. Agregar al manifiesto JSONL una línea `IN_PROGRESS` con la identidad de la versión (bucket de origen, clave de origen y `VersionId` de origen); al terminar se agregará una única línea final `PASS` o `FAIL`. Ningún camino de retorno deja la versión sin línea final.
4. Descargar la **versión exacta** de origen con `aws s3api get-object --version-id` a un archivo temporal dentro de `$EVIDENCE_WORK_DIR` (directorio restringido fuera del repositorio) y calcular el SHA-256 y el tamaño locales; el tamaño debe coincidir con el inventario.
5. Subir ese archivo local (no stream) con `aws s3 cp` a la clave de destino única por versión; no usar `--recursive`. Inmediatamente después, **eliminar el temporal de origen** con el procedimiento de custodia (`shred -u` si está disponible; si no `rm -f`) y registrar el método y la eliminación verificada en la línea final; el temporal de origen ya no existe antes de descargar el destino.
6. Obtener el `VersionId` de destino con `head-object` sobre la clave única; descargar **esa versión exacta** de destino con `get-object --version-id` a un temporal y calcular su SHA-256 y tamaño; deben coincidir con el tamaño del inventario y el SHA-256 de origen. El `ETag` no se usa como hash.
7. **Eliminar el temporal de destino** con el procedimiento de custodia y registrar el método y la eliminación verificada. Como el temporal de origen se eliminó en el paso 5, nunca coexisten ambas copias temporales.
8. Verificar la retención `COMPLIANCE` de la versión de destino (`get-object-retention` con `--version-id`), incluido `RetainUntilDate`, como en el procedimiento existente.
9. Agregar al manifiesto la línea final `PASS` solo después de verificar SHA-256, tamaño, retención `COMPLIANCE` y eliminación verificada de ambos temporales. Si cualquier paso falla, agregar la línea final `FAIL` con el motivo y todos los datos de destino conocidos (incluida una subida ya realizada pero no verificada), limpiar los temporales existentes y registrarlo, y **detenerse sin continuar parcialmente**; no declarar evidencia completa. El manifiesto `manifiesto-versiones.jsonl` es de solo agregar: cada línea es un objeto JSON escapado (con `jq` o Python 3 de biblioteca estándar); la identidad de cada versión es bucket de origen + clave de origen + `VersionId` de origen; el estado de cada versión es su última línea (`IN_PROGRESS` = proceso interrumpido/incompleto); un reintento agrega líneas nuevas y nunca borra ni modifica las anteriores, omite las versiones cuya última línea ya es `PASS` (no las recopia) y agrega `IN_PROGRESS` más línea final nueva para las que terminan en `FAIL`, `IN_PROGRESS` o sin registro; la cadena de custodia solo se declara completa si todas las versiones del inventario terminan en `PASS`.

```bash
secure_delete_temp() {
  local file="$1" method="rm -f"
  if [ ! -e "$file" ]; then
    printf 'not_created'
    return 0
  fi
  if command -v shred >/dev/null 2>&1; then
    if shred -u "$file" 2>/dev/null; then
      method="shred -u"
    elif rm -f "$file"; then
      method="shred_failed_rm_f"
    else
      printf 'cleanup_incomplete'
      return 1
    fi
  else
    if ! rm -f "$file"; then
      printf 'cleanup_incomplete'
      return 1
    fi
  fi
  if [ -e "$file" ]; then
    printf 'cleanup_incomplete'
    return 1
  fi
  printf '%s;verified_removed' "$method"
}

version_last_status() {
  local src_bucket="$1" src_key="$2" src_version_id="$3"
  [ -s "$MANIFIESTO_VERSIONES" ] || { printf ''; return 0; }
  python3 -c '
import json, sys
path, bucket, key, version_id = sys.argv[1:5]
last = ""
with open(path, encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if (
            obj.get("source_bucket") == bucket
            and obj.get("source_key") == key
            and obj.get("source_version_id") == version_id
        ):
            last = str(obj.get("status", ""))
print(last)
' "$MANIFIESTO_VERSIONES" "$src_bucket" "$src_key" "$src_version_id"
}

preserve_version() {
  local src_bucket="$1" src_key="$2" src_version_id="$3" src_size="$4"
  local version_id_hash="" dest_key="" dest_key_bytes="" existing=""
  local src_sha="" src_size_local="" dest_version_id="" dst_size_local="" dst_sha=""
  local retention_mode="" retain_until=""
  local src_tmp="" dst_tmp=""
  local src_tmp_cleanup="not_created" dst_tmp_cleanup="not_created"
  local upload_performed="false"
  local existing_dest_version_ids="[]"
  local dest_head="" retention_file=""

  emit_manifest_line() {
    local status="$1" reason="${2:-}"
    append_manifest "$(jq -cn \
      --arg timestamp_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --arg status "$status" \
      --arg reason "$reason" \
      --arg source_bucket "$src_bucket" \
      --arg source_key "$src_key" \
      --arg source_version_id "$src_version_id" \
      --arg source_size "$src_size" \
      --arg source_sha256 "$src_sha" \
      --arg dest_bucket "$FORENSIC_BUCKET" \
      --arg dest_key "$dest_key" \
      --arg dest_version_id "$dest_version_id" \
      --arg dest_size "$dst_size_local" \
      --arg dest_sha256 "$dst_sha" \
      --arg dest_retention_mode "$retention_mode" \
      --arg dest_retain_until "$retain_until" \
      --arg upload_performed "$upload_performed" \
      --arg source_temp_cleanup "$src_tmp_cleanup" \
      --arg destination_temp_cleanup "$dst_tmp_cleanup" \
      --argjson existing_dest_version_ids "$existing_dest_version_ids" \
      '{
        manifest_version: 1,
        timestamp_utc: $timestamp_utc,
        status: $status,
        reason: (if $status == "FAIL" then $reason else null end),
        source_bucket: $source_bucket,
        source_key: $source_key,
        source_version_id: $source_version_id,
        source_size_bytes: ($source_size | if test("^[0-9]+$") then tonumber else null end),
        source_sha256: (if $source_sha256 == "" then null else $source_sha256 end),
        dest_bucket: $dest_bucket,
        dest_key: (if $dest_key == "" then null else $dest_key end),
        dest_version_id: (if $dest_version_id == "" then null else $dest_version_id end),
        dest_size_bytes: ($dest_size | if test("^[0-9]+$") then tonumber else null end),
        dest_sha256: (if $dest_sha256 == "" then null else $dest_sha256 end),
        dest_retention_mode: (if $dest_retention_mode == "" then null else $dest_retention_mode end),
        dest_retain_until: (if $dest_retain_until == "" then null else $dest_retain_until end),
        upload_performed: ($upload_performed == "true"),
        source_temp_cleanup: $source_temp_cleanup,
        destination_temp_cleanup: $destination_temp_cleanup,
        existing_dest_version_ids: $existing_dest_version_ids
      }')"
  }

  fail_version() {
    local reason="$1" method=""
    if [ -n "$src_tmp" ] && [ -e "$src_tmp" ]; then
      if method="$(secure_delete_temp "$src_tmp")"; then
        src_tmp_cleanup="$method"
      else
        src_tmp_cleanup="${method:-cleanup_incomplete}"
      fi
    fi
    if [ -n "$dst_tmp" ] && [ -e "$dst_tmp" ]; then
      if method="$(secure_delete_temp "$dst_tmp")"; then
        dst_tmp_cleanup="$method"
      else
        dst_tmp_cleanup="${method:-cleanup_incomplete}"
      fi
    fi
    if { [ -n "$src_tmp" ] && [ -e "$src_tmp" ]; } \
       || { [ -n "$dst_tmp" ] && [ -e "$dst_tmp" ]; }; then
      reason="${reason}; limpieza de temporales incompleta"
    fi
    if ! emit_manifest_line "FAIL" "$reason"; then
      echo "GAP: no se pudo registrar FAIL en el manifiesto para ${src_key}@${src_version_id}: ${reason}" >&2
    fi
    echo "FAIL: ${reason} (${src_key}@${src_version_id}); registrado en el manifiesto" >&2
    return 1
  }

  if ! emit_manifest_line "IN_PROGRESS" ""; then
    fail_version "no se pudo registrar IN_PROGRESS en el manifiesto; se registra FAIL para no dejar la versión sin línea final"
    return 1
  fi

  if ! version_id_hash="$(printf '%s' "$src_version_id" | sha256sum | awk '{print $1}')" \
     || [ -z "$version_id_hash" ]; then
    fail_version "no se pudo calcular el SHA-256 del VersionId de origen"
    return 1
  fi
  dest_key="${EVIDENCE_PREFIX}/source-logs/${src_key}/${version_id_hash}"
  if ! dest_key_bytes="$(python3 -c 'import sys; print(len(sys.argv[1].encode("utf-8")))' "$dest_key")"; then
    fail_version "no se pudo calcular la longitud UTF-8 de la clave de destino"
    return 1
  fi
  if [ "$dest_key_bytes" -gt 1024 ]; then
    fail_version "clave destino de ${dest_key_bytes} bytes (>1024 UTF-8) para ${src_key}@${src_version_id}"
    return 1
  fi

  if ! existing="$(aws s3api list-object-versions --bucket "$FORENSIC_BUCKET" \
        --prefix "$dest_key" --region "$REGION" --output json)"; then
    fail_version "no se pudo comprobar la existencia de la clave destino ${dest_key}"
    return 1
  fi
  if jq -e --arg K "$dest_key" \
      '((.Versions // []) + (.DeleteMarkers // [])) | any(.Key == $K)' \
      <<<"$existing" >/dev/null; then
    existing_dest_version_ids="$(jq -c --arg K "$dest_key" \
      '[((.Versions // []) + (.DeleteMarkers // []))[] | select(.Key == $K) | .VersionId]' \
      <<<"$existing")" || existing_dest_version_ids="[]"
    fail_version "la clave destino ${dest_key} ya existe; no se sobrescribe ni se mezclan ejecuciones"
    return 1
  fi

  src_tmp="${EVIDENCE_WORK_DIR}/source-${version_id_hash}.bin"
  dst_tmp="${EVIDENCE_WORK_DIR}/dest-${version_id_hash}.bin"

  if ! aws s3api get-object --bucket "$src_bucket" --key "$src_key" \
        --version-id "$src_version_id" --region "$REGION" "$src_tmp" \
        > "${EVIDENCE_WORK_DIR}/get-object-source-${version_id_hash}.json"; then
    fail_version "fallo get-object de origen ${src_key}@${src_version_id}"
    return 1
  fi
  if ! src_sha="$(sha256sum "$src_tmp" | awk '{print $1}')" || [ -z "$src_sha" ]; then
    fail_version "no se pudo calcular SHA-256 del temporal de origen de ${src_key}@${src_version_id}"
    return 1
  fi
  if ! src_size_local="$(wc -c < "$src_tmp" | tr -d ' ')"; then
    fail_version "no se pudo medir el tamaño del temporal de origen de ${src_key}@${src_version_id}"
    return 1
  fi
  if [ "$src_size_local" != "$src_size" ]; then
    fail_version "tamaño de origen descargado (${src_size_local}) no coincide con inventario (${src_size})"
    return 1
  fi

  if ! aws s3 cp "$src_tmp" "s3://${FORENSIC_BUCKET}/${dest_key}" --region "$REGION"; then
    fail_version "fallo aws s3 cp de ${src_key}@${src_version_id}"
    return 1
  fi
  upload_performed="true"

  if [ ! -e "$src_tmp" ]; then
    fail_version "temporal de origen ausente antes de eliminar (${src_key}@${src_version_id})"
    return 1
  fi
  if ! src_tmp_cleanup="$(secure_delete_temp "$src_tmp")"; then
    src_tmp_cleanup="${src_tmp_cleanup:-cleanup_incomplete}"
    fail_version "no se pudo eliminar el temporal de origen de ${src_key}@${src_version_id}"
    return 1
  fi
  if [ -e "$src_tmp" ] || [[ "$src_tmp_cleanup" != *verified_removed* ]]; then
    fail_version "eliminación del temporal de origen no verificada para ${src_key}@${src_version_id}"
    return 1
  fi

  dest_head="${EVIDENCE_WORK_DIR}/head-dest-${version_id_hash}.json"
  if ! aws s3api head-object --bucket "$FORENSIC_BUCKET" --key "$dest_key" \
        --region "$REGION" --output json > "$dest_head"; then
    fail_version "fallo head-object de destino ${dest_key} (subida realizada, versión de destino sin verificar)"
    return 1
  fi
  if ! dest_version_id="$(jq -r '.VersionId // empty' "$dest_head")" || [ -z "$dest_version_id" ]; then
    dest_version_id=""
    fail_version "destino sin VersionId tras la subida de ${dest_key}"
    return 1
  fi

  if ! aws s3api get-object --bucket "$FORENSIC_BUCKET" --key "$dest_key" \
        --version-id "$dest_version_id" --region "$REGION" "$dst_tmp" \
        > "${EVIDENCE_WORK_DIR}/get-object-dest-${version_id_hash}.json"; then
    fail_version "fallo get-object de destino ${dest_key}@${dest_version_id} (subida realizada, versión de destino sin verificar)"
    return 1
  fi
  if ! dst_sha="$(sha256sum "$dst_tmp" | awk '{print $1}')" || [ -z "$dst_sha" ]; then
    fail_version "no se pudo calcular SHA-256 del temporal de destino ${dest_key}@${dest_version_id}"
    return 1
  fi
  if ! dst_size_local="$(wc -c < "$dst_tmp" | tr -d ' ')"; then
    fail_version "no se pudo medir el tamaño del temporal de destino ${dest_key}@${dest_version_id}"
    return 1
  fi
  if [ "$dst_size_local" != "$src_size" ] || [ "$dst_size_local" != "$src_size_local" ]; then
    fail_version "tamaño de destino (${dst_size_local}) no coincide con origen/inventario (${src_size}) para ${dest_key}@${dest_version_id}"
    return 1
  fi
  if [ "$src_sha" != "$dst_sha" ]; then
    fail_version "SHA-256 origen (${src_sha}) distinto de destino (${dst_sha}) para ${dest_key}@${dest_version_id}"
    return 1
  fi

  if [ ! -e "$dst_tmp" ]; then
    fail_version "temporal de destino ausente antes de eliminar (${dest_key}@${dest_version_id})"
    return 1
  fi
  if ! dst_tmp_cleanup="$(secure_delete_temp "$dst_tmp")"; then
    dst_tmp_cleanup="${dst_tmp_cleanup:-cleanup_incomplete}"
    fail_version "no se pudo eliminar el temporal de destino ${dest_key}@${dest_version_id}"
    return 1
  fi
  if [ -e "$dst_tmp" ] || [[ "$dst_tmp_cleanup" != *verified_removed* ]]; then
    fail_version "eliminación del temporal de destino no verificada para ${dest_key}@${dest_version_id}"
    return 1
  fi

  retention_file="${EVIDENCE_WORK_DIR}/retention-dest-${version_id_hash}.json"
  if ! aws s3api get-object-retention --bucket "$FORENSIC_BUCKET" --key "$dest_key" \
        --version-id "$dest_version_id" --region "$REGION" --output json > "$retention_file"; then
    fail_version "fallo get-object-retention de destino ${dest_key}@${dest_version_id} (temporales eliminados; retención sin verificar)"
    return 1
  fi
  retention_mode="$(jq -r '.Retention.Mode // empty' "$retention_file")" || retention_mode=""
  retain_until="$(jq -r '.Retention.RetainUntilDate // empty' "$retention_file")" || retain_until=""
  if ! jq -e '.Retention.Mode == "COMPLIANCE" and (.Retention.RetainUntilDate != null) and (.Retention.RetainUntilDate != "")' \
        "$retention_file" >/dev/null; then
    fail_version "retención de destino ${dest_key}@${dest_version_id} no es COMPLIANCE con RetainUntilDate"
    return 1
  fi

  if [ -e "$src_tmp" ] || [ -e "$dst_tmp" ] \
     || [[ "$src_tmp_cleanup" != *verified_removed* ]] \
     || [[ "$dst_tmp_cleanup" != *verified_removed* ]]; then
    fail_version "temporales no eliminados o no verificados para ${dest_key}@${dest_version_id}"
    return 1
  fi

  if ! emit_manifest_line "PASS" ""; then
    fail_version "no se pudo registrar PASS en el manifiesto; se registra FAIL para no dejar la versión sin línea final"
    return 1
  fi
  return 0
}

python3 -c '
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    for n, line in enumerate(fh, 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"manifiesto JSONL inválido en línea {n}: {exc}")
        if not isinstance(obj, dict):
            raise SystemExit(f"manifiesto JSONL inválido en línea {n}: no es objeto")
' "$MANIFIESTO_VERSIONES" || {
  echo "GAP: manifiesto JSONL inválido; detenerse antes de copiar (no se modifica el manifiesto)" >&2
  exit 1
}

while IFS=$'\t' read -r SRC_KEY SRC_VERSION_ID SRC_SIZE SRC_LAST_MODIFIED; do
  [ -n "$SRC_KEY" ] || continue
  if ! LAST_STATUS="$(version_last_status "$SOURCE_BUCKET" "$SRC_KEY" "$SRC_VERSION_ID")"; then
    echo "GAP: manifiesto JSONL ilegible o inválido; detenerse antes de procesar ${SRC_KEY}@${SRC_VERSION_ID}" >&2
    exit 1
  fi
  if [ "$LAST_STATUS" = "PASS" ]; then
    echo "Versión ${SRC_KEY}@${SRC_VERSION_ID} ya verificada (última línea PASS); no se recopia"
    continue
  fi
  if ! preserve_version "$SOURCE_BUCKET" "$SRC_KEY" "$SRC_VERSION_ID" "$SRC_SIZE"; then
    exit 1
  fi
done < "$SOURCE_VERSIONS_TSV"

# La cadena de custodia solo se declara completa si TODAS las versiones del inventario terminan en PASS.
while IFS=$'\t' read -r SRC_KEY SRC_VERSION_ID SRC_SIZE SRC_LAST_MODIFIED; do
  [ -n "$SRC_KEY" ] || continue
  if ! LAST_STATUS="$(version_last_status "$SOURCE_BUCKET" "$SRC_KEY" "$SRC_VERSION_ID")"; then
    echo "GAP: manifiesto JSONL ilegible o inválido; no se declara cadena de custodia completa" >&2
    exit 1
  fi
  if [ "$LAST_STATUS" != "PASS" ]; then
    echo "Cadena de custodia INCOMPLETA: ${SRC_KEY}@${SRC_VERSION_ID} termina en ${LAST_STATUS:-SIN_REGISTRO}; no se declara evidencia completa" >&2
    exit 1
  fi
done < "$SOURCE_VERSIONS_TSV"
echo "Cadena de custodia completa: todas las versiones del inventario terminan en PASS"
```

Si `SOURCE_LOG_URI` no es S3, sustituir el bloque de copia por el mecanismo del origen real y registrar en el expediente (`evidencia-source-uri-limitacion.json`) la limitación `source_uri_no_s3` y que `list-object-versions`/`get-object --version-id` no aplican. Si el origen S3 no tiene versionado habilitado, el GAP queda registrado en 5.3.2 y no se afirma preservación histórica ni cadena de custodia por versión. Referencias de las operaciones de destino (retención `COMPLIANCE` y `head-object` con `VersionId`): [Amazon S3 — Managing Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html), [AWS CLI v2 — s3api head-object](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/head-object.html) y [AWS CLI v2 — s3api get-object-retention](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object-retention.html) (consultadas 2026-12-31 UTC).

### 5.4 Exportar los log groups de CloudWatch Logs con `create-export-task`

Solo puede haber **una** tarea de exportación activa (`RUNNING` o `PENDING`) por cuenta y región; la cuota de CloudWatch Logs es 1 tarea activa por región y cuenta, no ajustable. Por eso se exporta **un log group a la vez** y se consulta el estado hasta que termine antes de iniciar el siguiente. Los datos pueden tardar hasta 12 horas en estar disponibles para exportar y las tareas expiran a las 24 horas; el bucket de destino debe estar en la misma región y el llamador debe tener permiso de escritura sobre el bucket; la exportación a buckets con Object Lock y retención está soportada ([Amazon CloudWatch Logs — CreateExportTask](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateExportTask.html), [Amazon CloudWatch Logs — Exporting log data to Amazon S3](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3Export.html) y [Amazon CloudWatch Logs — CloudWatch Logs quotas](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html), consultados 2026-12-30 UTC; [AWS CLI v2 — logs create-export-task](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/create-export-task.html) y [aws logs describe-export-tasks](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/describe-export-tasks.html), consultados 2026-12-30 UTC).

`create-export-task` recibe `--from` y `--to` en milisegundos desde 1970-01-01T00:00:00Z; convertir las marcas ISO UTC de la ventana con `date`:

```bash
EXPORT_FROM_MS=$(( $(date -u -d "$EXPORT_WINDOW_START_UTC" +%s) * 1000 ))
EXPORT_TO_MS=$(( $(date -u -d "$EXPORT_WINDOW_END_UTC" +%s) * 1000 ))

# Preflight: no debe existir otra tarea activa en la cuenta/región.
for STATUS in RUNNING PENDING; do
  aws logs describe-export-tasks --status-code "$STATUS" --region "$REGION" --output json \
    > "export-tasks-${STATUS}.json"
  jq -e '.exportTasks == []' "export-tasks-${STATUS}.json" \
    || { echo "Hay una export task ${STATUS} activa; esperar antes de crear otra"; exit 1; }
done

TASK_INDEX=0
for LOG_GROUP_NAME in "${LOG_GROUP_NAMES[@]}"; do
  [ -n "$LOG_GROUP_NAME" ] || continue
  TASK_INDEX=$((TASK_INDEX + 1))
  TASK_HASH="$(printf '%s' "$LOG_GROUP_NAME" | sha256sum | cut -c1-12)"
  TASK_NAME="fleetsec-$(date -u +%Y%m%dT%H%M%SZ)-${TASK_HASH}"
  DEST_PREFIX="${EVIDENCE_PREFIX}/cloudwatch-exports/${LOG_GROUP_NAME//\//_}"

  TASK_ID="$(aws logs create-export-task \
    --task-name "$TASK_NAME" \
    --log-group-name "$LOG_GROUP_NAME" \
    --from "$EXPORT_FROM_MS" \
    --to "$EXPORT_TO_MS" \
    --destination "$FORENSIC_BUCKET" \
    --destination-prefix "$DEST_PREFIX" \
    --region "$REGION" --query 'taskId' --output text)"
  printf '%s\t%s\t%s\t%s\n' "$TASK_ID" "$LOG_GROUP_NAME" "$DEST_PREFIX" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >> export-tasks-registro.tsv

  while :; do
    aws logs describe-export-tasks --task-id "$TASK_ID" --region "$REGION" --output json \
      > "export-task-${TASK_INDEX}.json"
    STATUS="$(jq -r '.exportTasks[0].status.code // "DESCONOCIDO"' "export-task-${TASK_INDEX}.json")"
    printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$TASK_ID" "$STATUS" \
      >> export-tasks-estado.tsv
    case "$STATUS" in
      COMPLETED) break ;;
      FAILED|CANCELLED)
        jq '.exportTasks[0]' "export-task-${TASK_INDEX}.json"
        echo "Export task $TASK_ID terminó con $STATUS" >&2
        exit 1
        ;;
      *) sleep 15 ;;
    esac
  done
done
```

`describe-export-tasks` devuelve el estado en `exportTasks[].status.code`; los estados incluyen `RUNNING`, `PENDING`, `COMPLETED`, `FAILED`, `CANCELLED` y `PENDING_CANCEL` ([Amazon CloudWatch Logs API — DescribeExportTasks](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html), consultada 2026-12-31 UTC). Guardar el registro de cada tarea y, al terminar, listar los objetos exportados y verificar su retención con el mismo procedimiento de 5.3 (`list-object-versions`, `get-object-retention`). En una reanudación, consultar primero `export-tasks-registro.tsv` y `describe-export-tasks`: reutilizar y continuar sondeando la tarea registrada de cada log group si está `PENDING`/`RUNNING`/`PENDING_CANCEL`, omitir el log group si su tarea terminó `COMPLETED`, y crear una tarea nueva solo para un log group sin tarea registrada o con tarea `FAILED`/`CANCELLED` y sin otra tarea activa en la cuenta/región; agregar la nueva línea al registro, nunca borrar tareas, objetos exportados ni el registro. La cancelación de tareas iniciadas por el paso se documenta en 5.R.1.

### 5.5 Manifiesto forense

El manifiesto debe registrar, como mínimo, los campos exigidos. Se construye en UTC y se conserva junto a la evidencia; si se sube al bucket forense, se verifica su retención igual que la de los demás objetos. No inventar valores ausentes: si no se pudo capturar un origen/versión, registrar `desconocido` o `no disponible` y explicar por qué.

| Campo del manifiesto | Contenido / cómo se obtiene |
|---|---|
| Fecha y hora UTC | `date -u +%Y-%m-%dT%H:%M:%SZ` al generar el manifiesto. |
| Origen | `SOURCE_LOG_URI` real (marcador; no asumir `fleetpay-prod-drivers`), más los log groups exportados. |
| Bucket forense (outputs de Terraform) | Nombre desde el output `forensic_bucket_name` (`$FORENSIC_BUCKET`) y retención por defecto desde `forensic_bucket_retention_days` (`$FORENSIC_BUCKET_RETENTION_DAYS`), expuestos en `modules/security-baseline` e `infra/staging`; valores registrados en `paso5-outputs-terraform.tsv` y verificados contra AWS en 5.2. |
| Destino | `s3://$FORENSIC_BUCKET/$EVIDENCE_PREFIX/...` y snapshots EBS con sus IDs. |
| Objetos | Cada versión de `manifiesto-versiones.jsonl` (JSONL de solo agregar: una línea JSON escapada por evento, con identidad de versión = bucket de origen + clave de origen + `VersionId` de origen; línea `IN_PROGRESS` al iniciar y `PASS`/`FAIL` al terminar; el estado de cada versión es su última línea; los reintentos agregan líneas sin borrar ni modificar las anteriores), con origen y destino (bucket, clave, `VersionId`, tamaño, SHA-256), los delete markers de `evidencia-versiones-origen-delete-markers.json` en registro aparte (nunca tratados como contenido) y los objetos exportados de CloudWatch Logs; tamaño (`Size`/`ContentLength`). |
| Versiones de origen (si existen) | `VersionId` de origen obtenidos con el inventario paginado `aws s3api list-object-versions` (`evidencia-versiones-origen.json`) si `SOURCE_LOG_URI` es S3 y el bucket tiene versionado; si no hay versionado, `no disponible/desconocido` y GAP registrado sin afirmar preservación histórica; si no aplica, `no aplica`. |
| Cantidad | Número total de versiones de contenido (`jq '[.Versions[]?] | length'` sobre el inventario de origen) y desglose por estado de la última línea de `manifiesto-versiones.jsonl`: versiones con `PASS`, versiones con `FAIL` y versiones en `IN_PROGRESS` (proceso interrumpido) o sin línea final (incompletas); número total de líneas del manifiesto (solo agregar), número de delete markers en su registro aparte y número de snapshots. La cadena de custodia solo se declara completa si todas las versiones del inventario terminan en `PASS`. |
| SHA-256 de cada archivo | SHA-256 local de la versión exacta de origen (`source_sha256`) y de la versión exacta descargada del destino (`dest_sha256`, `get-object --version-id`) registrados en cada línea final `PASS`/`FAIL` de `manifiesto-versiones.jsonl`, con la clave única por versión; el `ETag` no se usa como hash; para snapshots no hay archivo descargable: registrar `SnapshotId`, `VolumeId`, estado, tamaño, cifrado y etiquetas, y explicar que el hash de archivo no aplica al snapshot EBS. |
| Snapshots | `VolumeId`, `SnapshotId`, `State`, `StartTime`, `VolumeSize`, `Encrypted`, `KmsKeyId` y `Tags` de `evidencia-snapshot-*.json`. |
| Autorización de bucket completo | Solo si `SOURCE_LOG_URI` es `s3://bucket/`: `evidencia-autorizacion-bucket-completo.jsonl` con `responsable`, `fecha_utc`, `alcance` y `referencia_autorizacion`; requiere `ALLOW_FULL_BUCKET_INVENTORY=yes`, `FULL_BUCKET_INVENTORY_AUTHORIZATION_REF` no vacío y `FULL_BUCKET_INVENTORY_RESPONSIBLE` no vacío antes de inventariar o copiar. |
| Resultado de verificaciones | Versionado `Enabled`, Object Lock `Enabled`, retención por defecto `COMPLIANCE` y `DefaultRetention.Days` exactamente igual al output `forensic_bucket_retention_days` (`$FORENSIC_BUCKET_RETENTION_DAYS`), retención `COMPLIANCE` + `RetainUntilDate` de cada versión de destino, comparación de tamaños y SHA-256 origen/destino, limpieza de ambos temporales registrada y verificada, precondiciones de 5.3.1 (incluido espacio para la versión más grande + 10 %), validación de claves no soportadas por el transporte TSV sobre el inventario JSON original (cada clave con tabulación, LF, CR o barra invertida queda como `FAIL` con motivo `clave no soportada por el transporte` y detiene el procedimiento antes de copiar), delete markers separados, limitaciones de eventos/regiones del Paso 3 y estado `completed` de cada snapshot, estados finales de cada export task y resultado `PASS/FAIL`; `PASS` solo tras verificar SHA-256, tamaño, retención `COMPLIANCE` y eliminación de ambos temporales, y `FAIL` con motivo y todos los datos de destino conocidos, incluida una subida ya hecha y no verificada; si alguna versión no termina en `PASS` (`FAIL`, `IN_PROGRESS` o sin línea final) o hay algún GAP, no declarar evidencia completa. |

### Rollback compensatorio y recuperación del Paso 5

**Principio de no destrucción de evidencia.** El rollback del Paso 5 es compensatorio y nunca destructivo: las versiones de objetos ya depositadas en el bucket forense con retención `COMPLIANCE`, los snapshots EBS y los manifiestos (`snapshots-${INSTANCE_ID}.tsv`, `manifiesto-versiones.jsonl`, `export-tasks-registro.tsv`, salidas de verificación) **nunca se eliminan, sobrescriben ni modifican**. Tampoco se eliminan objetos exportados ni se deshabilitan o eliminan claves KMS que protejan evidencia. En modo `COMPLIANCE` un objeto bloqueado no puede sobrescribirse ni eliminarse antes de su fecha de retención (la única forma de eliminarlo antes es eliminar la cuenta de AWS); el versionado y la retención por defecto se aplican a cada versión nueva ([Amazon S3 — Configuring Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html) y [Amazon S3 — Locking objects with Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), consultados 2026-12-30 UTC). Solo se compensan operaciones auxiliares del Paso 5: export tasks iniciadas por el paso, accesos temporales concedidos explícitamente para la preservación y temporales locales del directorio restringido ya verificados/registrados. El manifiesto JSONL de versiones es de solo agregar: la recuperación agrega líneas nuevas y nunca borra ni edita líneas previas; el rollback compensatorio no toca el manifiesto. Cualquier liberación posterior de retención o lifecycle requiere aprobación legal y forense y que la retención lo permita.

#### 5.R.1 Cancelar las export tasks iniciadas por el Paso 5

Solo se cancelan las tareas registradas en `export-tasks-registro.tsv` (creadas por este Paso 5), nunca tareas ajenas. `CancelExportTask` solo cancela tareas en estado `PENDING` o `RUNNING`; la cancelación es asíncrona y `DescribeExportTasks` reporta los estados `PENDING`, `RUNNING`, `PENDING_CANCEL`, `CANCELLED`, `COMPLETED` y `FAILED` ([Amazon CloudWatch Logs API — CancelExportTask](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CancelExportTask.html), [DescribeExportTasks](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html), [AWS CLI v2 — logs cancel-export-task](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/cancel-export-task.html) y [logs describe-export-tasks](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/describe-export-tasks.html), consultados 2026-12-31 UTC). Si una tarea ya está `COMPLETED` o `FAILED`, no se puede cancelar y sus objetos exportados permanecen como evidencia: no se borran. Si se solicita la cancelación y la tarea termina `COMPLETED` por carrera, se registra el estado final sin borrar nada.

```bash
# Cancelar solo export tasks registradas por este Paso 5 y verificar su estado final.
if [ -f export-tasks-registro.tsv ]; then
  while IFS=$'\t' read -r TASK_ID TASK_LOG_GROUP TASK_DEST_PREFIX TASK_CREATED_UTC; do
    [ -n "$TASK_ID" ] || continue
    aws logs describe-export-tasks --task-id "$TASK_ID" --region "$REGION" --output json \
      > "rollback-export-task-${TASK_ID}.json"
    if ! jq -e --arg LG "$TASK_LOG_GROUP" --arg DP "$TASK_DEST_PREFIX" '
      (.exportTasks | length) == 1
      and .exportTasks[0].logGroupName == $LG
      and .exportTasks[0].destinationPrefix == $DP
    ' "rollback-export-task-${TASK_ID}.json" >/dev/null; then
      echo "GAP: la export task ${TASK_ID} no coincide con el registro del Paso 5; no cancelar y detenerse" >&2; exit 1
    fi
    CANCEL_REQUESTED="no"
    while :; do
      aws logs describe-export-tasks --task-id "$TASK_ID" --region "$REGION" --output json \
        > "rollback-export-task-${TASK_ID}.json"
      STATUS="$(jq -r '.exportTasks[0].status.code // "DESCONOCIDO"' "rollback-export-task-${TASK_ID}.json")"
      printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$TASK_ID" "$STATUS" \
        >> rollback-export-tasks-estado.tsv
      case "$STATUS" in
        PENDING|RUNNING)
          if [ "$CANCEL_REQUESTED" = "no" ]; then
            aws logs cancel-export-task --task-id "$TASK_ID" --region "$REGION"
            CANCEL_REQUESTED="yes"
          fi
          sleep 15
          ;;
        PENDING_CANCEL) sleep 15 ;;
        CANCELLED|COMPLETED|FAILED) break ;;
        *) echo "GAP: estado desconocido de export task ${TASK_ID}: ${STATUS}; detenerse" >&2; exit 1 ;;
      esac
    done
  done < export-tasks-registro.tsv
else
  echo "Sin export-tasks-registro.tsv: no hay export tasks iniciadas por el Paso 5 que cancelar"
fi
```

`rollback-export-tasks-estado.tsv` es un registro append-only. Si la tarea estaba activa y se pidió cancelación, se verifica el paso por `PENDING_CANCEL` hasta `CANCELLED` (o el estado terminal real); los objetos ya escritos antes de la cancelación no se eliminan ni se modifican.

#### 5.R.2 Revocar accesos temporales concedidos para la preservación

Si durante la preservación se creó algún acceso temporal (política inline IAM en usuario o rol, política gestionada adjunta a un rol temporal, rol IAM temporal, access key temporal, regla de ingress de SG para el operador o grant de KMS), se registra **antes de usarlo** en `accesos-temporales-registro.tsv` (TSV append-only) con columnas `tipo`, `objetivo`, `identificador`, `detalle_json`, `fecha_utc`, usando nombres con prefijo `FleetSec-Preservation-` para políticas y roles. Al terminar o cancelar las export tasks se revocan **solo** los accesos registrados; nunca se tocan las políticas o roles de contención de los Pasos 2–3, el bucket forense, su política de bucket u Object Lock, las reglas de cuarentena del Paso 4 ni claves KMS que protejan evidencia. Para KMS, `revoke-grant` elimina los permisos del grant con consistencia eventual; una clave KMS creada para preservación **no se elimina, deshabilita ni programa para borrado**, porque eso haría irrecuperable la evidencia cifrada bajo ella ([AWS KMS — Grants in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/grant-manage.html), [AWS KMS — Delete an AWS KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html), [AWS CLI v2 — kms revoke-grant](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/kms/revoke-grant.html) y [kms list-grants](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/kms/list-grants.html), consultados 2026-12-31 UTC). Para IAM, `delete-role` exige quitar antes las políticas inline y gestionadas adjuntas ([AWS CLI v2 — iam delete-role](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-role.html), [iam detach-role-policy](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/detach-role-policy.html) y [iam list-attached-role-policies](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-attached-role-policies.html), consultados 2026-12-31 UTC). Para SG, se revoca la regla exacta registrada tras comprobar el SG ([AWS CLI v2 — ec2 revoke-security-group-ingress](https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/revoke-security-group-ingress.html), consultado 2026-12-31 UTC).

```bash
REGISTRO_ACCESOS_TEMPORALES="accesos-temporales-registro.tsv"
if [ -f "$REGISTRO_ACCESOS_TEMPORALES" ]; then
  while IFS=$'\t' read -r TIPO OBJETIVO IDENTIFICADOR DETALLE_JSON FECHA_UTC; do
    [ -n "$TIPO" ] || continue
    case "$TIPO" in
      iam_user_policy)
        case "$IDENTIFICADOR" in FleetSec-Preservation-*) ;; *) echo "GAP: política inline de usuario no identificada como preservación: $IDENTIFICADOR; no borrar" >&2; exit 1 ;; esac
        if aws iam list-user-policies --user-name "$OBJETIVO" --output json \
            | jq -e --arg P "$IDENTIFICADOR" '.PolicyNames | index($P) != null' >/dev/null; then
          aws iam delete-user-policy --user-name "$OBJETIVO" --policy-name "$IDENTIFICADOR"
        else
          echo "Política inline ${IDENTIFICADOR} ya ausente en ${OBJETIVO}; no se repite"
        fi
        ;;
      iam_role_policy)
        case "$IDENTIFICADOR" in FleetSec-Preservation-*) ;; *) echo "GAP: política inline de rol no identificada como preservación: $IDENTIFICADOR; no borrar" >&2; exit 1 ;; esac
        if aws iam list-role-policies --role-name "$OBJETIVO" --output json \
            | jq -e --arg P "$IDENTIFICADOR" '.PolicyNames | index($P) != null' >/dev/null; then
          aws iam delete-role-policy --role-name "$OBJETIVO" --policy-name "$IDENTIFICADOR"
        else
          echo "Política inline ${IDENTIFICADOR} ya ausente en rol ${OBJETIVO}; no se repite"
        fi
        ;;
      iam_role_managed_policy)
        if aws iam list-attached-role-policies --role-name "$OBJETIVO" --output json \
            | jq -e --arg A "$IDENTIFICADOR" '.AttachedPolicies | any(.PolicyArn == $A)' >/dev/null; then
          aws iam detach-role-policy --role-name "$OBJETIVO" --policy-arn "$IDENTIFICADOR"
        else
          echo "Política gestionada ${IDENTIFICADOR} ya ausente en rol ${OBJETIVO}; no se repite"
        fi
        ;;
      iam_role)
        case "$OBJETIVO" in FleetSec-Preservation-*) ;; *) echo "GAP: rol no identificado como preservación: $OBJETIVO; no borrar" >&2; exit 1 ;; esac
        if aws iam get-role --role-name "$OBJETIVO" >/dev/null 2>&1; then
          aws iam list-role-policies --role-name "$OBJETIVO" --output json > "rollback-role-${OBJETIVO}-inline.json"
          aws iam list-attached-role-policies --role-name "$OBJETIVO" --output json > "rollback-role-${OBJETIVO}-attached.json"
          jq -e '.PolicyNames == []' "rollback-role-${OBJETIVO}-inline.json" >/dev/null \
            && jq -e '.AttachedPolicies == []' "rollback-role-${OBJETIVO}-attached.json" >/dev/null || {
              echo "GAP: rol temporal ${OBJETIVO} aún tiene políticas; revocar solo las registradas antes de delete-role y detenerse" >&2; exit 1;
            }
          aws iam delete-role --role-name "$OBJETIVO"
        else
          echo "Rol temporal ${OBJETIVO} ya ausente; no se repite"
        fi
        ;;
      iam_access_key)
        if aws iam list-access-keys --user-name "$OBJETIVO" --output json \
            | jq -e --arg K "$IDENTIFICADOR" '.AccessKeyMetadata | any(.AccessKeyId == $K)' >/dev/null; then
          aws iam update-access-key --user-name "$OBJETIVO" --access-key-id "$IDENTIFICADOR" --status Inactive
          aws iam list-access-keys --user-name "$OBJETIVO" --output json \
            | jq -e --arg K "$IDENTIFICADOR" '.AccessKeyMetadata[] | select(.AccessKeyId == $K) | .Status == "Inactive"' >/dev/null
          aws iam delete-access-key --user-name "$OBJETIVO" --access-key-id "$IDENTIFICADOR"
        else
          echo "Access key temporal ${IDENTIFICADOR} ya ausente en ${OBJETIVO}; no se repite"
        fi
        ;;
      ec2_sg_ingress)
        [ "$OBJETIVO" != "${QUARANTINE_SG_ID:-}" ] || { echo "GAP: no revocar reglas del SG de cuarentena; detenerse" >&2; exit 1; }
        case "$OBJETIVO" in sg-*) ;; *) echo "GAP: SG ID inválido: $OBJETIVO; detenerse" >&2; exit 1 ;; esac
        jq -e . <<<"$DETALLE_JSON" >/dev/null || { echo "GAP: detalle_json inválido para regla SG ${OBJETIVO}; detenerse" >&2; exit 1; }
        aws ec2 revoke-security-group-ingress --group-id "$OBJETIVO" --region "$REGION" --ip-permissions "$DETALLE_JSON"
        ;;
      kms_grant)
        if aws kms list-grants --key-id "$OBJETIVO" --region "$REGION" --output json \
            | jq -e --arg G "$IDENTIFICADOR" '.Grants | any(.GrantId == $G)' >/dev/null; then
          aws kms revoke-grant --key-id "$OBJETIVO" --grant-id "$IDENTIFICADOR" --region "$REGION"
        else
          echo "Grant ${IDENTIFICADOR} no listado en ${OBJETIVO} (ya revocado o consistencia eventual); no se repite"
        fi
        ;;
      kms_key)
        echo "KMS key ${OBJETIVO} conservada: no se elimina, deshabilita ni programa para borrado mientras proteja evidencia; solo se revocan grants temporales registrados"
        ;;
      *)
        echo "GAP: tipo de acceso temporal desconocido: $TIPO; detenerse sin cambios" >&2; exit 1
        ;;
    esac
  done < "$REGISTRO_ACCESOS_TEMPORALES"
else
  echo "Sin accesos temporales registrados para el Paso 5"
fi
```

#### 5.R.3 Limpiar temporales locales ya verificados y registrados en el manifiesto

Solo se eliminan archivos temporales locales dentro de `$EVIDENCE_WORK_DIR` con nombre `source-<sha256>.bin` o `dest-<sha256>.bin` cuya versión ya tenga una línea final `PASS` o `FAIL` registrada en `manifiesto-versiones.jsonl` (identidad por `dest_key` terminada en `/<sha256>`). Nunca se borran ni modifican el manifiesto `manifiesto-versiones.jsonl`, `snapshots-${INSTANCE_ID}.tsv`, `export-tasks-registro.tsv`, `paso5-run-state.env` ni las salidas JSON; nunca se tocan versiones del bucket forense, objetos exportados ni snapshots EBS. Si un temporal no corresponde a una versión ya registrada, se conserva para la recuperación.

```bash
if [ -n "${EVIDENCE_WORK_DIR:-}" ] && [ -d "$EVIDENCE_WORK_DIR" ] && [ ! -L "$EVIDENCE_WORK_DIR" ] \
   && [ -n "${MANIFIESTO_VERSIONES:-}" ] && [ -f "$MANIFIESTO_VERSIONES" ]; then
  case "$EVIDENCE_WORK_DIR" in
    */fleetsec-evidence-*) ;;
    *) echo "GAP: EVIDENCE_WORK_DIR fuera del patrón restringido; no limpiar" >&2; exit 1 ;;
  esac
  for TEMP_FILE in "$EVIDENCE_WORK_DIR"/source-*.bin "$EVIDENCE_WORK_DIR"/dest-*.bin; do
    [ -e "$TEMP_FILE" ] || continue
    [ -f "$TEMP_FILE" ] && [ ! -L "$TEMP_FILE" ] || { echo "GAP: temporal no regular o symlink: $TEMP_FILE; no limpiar" >&2; exit 1; }
    HASH_TMP="$(basename "$TEMP_FILE" | sed -E 's/^(source|dest)-([0-9a-f]{64})\.bin$/\2/')"
    case "$HASH_TMP" in
      ''|*[!0-9a-f]*) echo "GAP: nombre de temporal inesperado: $TEMP_FILE; no limpiar" >&2; exit 1 ;;
    esac
    if python3 - "$MANIFIESTO_VERSIONES" "$HASH_TMP" <<'PY'
import json, sys
path, h = sys.argv[1], sys.argv[2]
found = False
with open(path, encoding="utf-8") as fh:
    for line in fh:
        if not line.strip():
            continue
        obj = json.loads(line)
        dest_key = obj.get("dest_key") or ""
        if obj.get("status") in ("PASS", "FAIL") and dest_key.endswith("/" + h):
            found = True
            break
raise SystemExit(0 if found else 1)
PY
    then
      if command -v shred >/dev/null 2>&1 && shred -u "$TEMP_FILE" 2>/dev/null; then
        METODO_LIMPIEZA="shred -u"
      elif rm -f "$TEMP_FILE"; then
        METODO_LIMPIEZA="rm -f"
      else
        echo "GAP: no se pudo eliminar el temporal local $TEMP_FILE; detenerse" >&2; exit 1
      fi
      [ ! -e "$TEMP_FILE" ] || { echo "GAP: temporal local sigue existiendo: $TEMP_FILE" >&2; exit 1; }
      printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$TEMP_FILE" "$METODO_LIMPIEZA;verified_removed" \
        >> rollback-limpieza-temporales.tsv
    else
      echo "Temporal local $TEMP_FILE no corresponde a una versión PASS/FAIL registrada; se conserva"
    fi
  done
else
  echo "Sin EVIDENCE_WORK_DIR o manifiesto activo: no hay temporales locales que limpiar"
fi
```

#### 5.R.4 Recuperación ante interrupción o fallo a mitad del Paso 5

La recuperación es idempotente y se apoya en el estado local y los manifiestos de solo agregar: nunca se inicia un prefijo nuevo ni se sobrescribe evidencia o manifiesto. Pasos:

1. Si existe `paso5-run-state.env`, reejecutar 5.2 (comprueba que los outputs de Terraform no cambiaron y que la configuración observada del bucket sigue coincidiendo) y luego 5.3.1; el estado reutiliza el mismo `EVIDENCE_PREFIX`, `EVIDENCE_WORK_DIR`, `FORENSIC_BUCKET`, `FORENSIC_BUCKET_RETENTION_DAYS` y `manifiesto-versiones.jsonl`. Si los outputs o la configuración cambiaron, se detiene sin copiar. En 5.1, los volúmenes ya presentes en `snapshots-${INSTANCE_ID}.tsv` no se vuelven a fotografiar; si la interrupción ocurrió entre `create-snapshot` y el registro, localizar el snapshot existente por etiquetas y agregar su línea sin crear duplicados ni borrar snapshots.
2. En 5.3.3, el estado de cada versión es su última línea en `manifiesto-versiones.jsonl`: las versiones con última línea `PASS` se omiten (no se recopian); las que terminan en `FAIL`, `IN_PROGRESS` o sin línea se reintentan agregando nuevas líneas `IN_PROGRESS` y final `PASS`/`FAIL` al manifiesto, sin editar ni borrar líneas anteriores. Si la clave destino ya existe, `preserve_version` registra `FAIL` con `existing_dest_version_ids` y se detiene sin sobrescribir ni mezclar ejecuciones; la conciliación manual se hace sin borrar ni sobrescribir versiones de destino.
3. Conciliación de una versión con clave destino ya existente (por ejemplo, interrupción después de subir y antes de registrar `PASS`): obtener `SRC_BUCKET`, `SRC_KEY`, `SRC_VERSION_ID`, `SRC_SIZE` y `DEST_KEY` de la última línea del manifiesto para esa identidad; enumerar todas las versiones existentes con `list-object-versions` sobre `DEST_KEY`; si hay exactamente una versión de datos, descargar esa versión exacta con `get-object --version-id` y la versión exacta de origen a temporales del directorio restringido, comparar tamaño y SHA-256, verificar `get-object-retention --version-id` en modo `COMPLIANCE` con `RetainUntilDate`, eliminar y verificar ambos temporales, y solo entonces agregar con `append_manifest` una nueva línea final `PASS` (append-only, con `existing_dest_version_ids`) o `FAIL` si algo no cuadra; si hay varias versiones o hay ambigüedad, registrar `FAIL` y escalar sin eliminar ni sobrescribir ninguna versión.

```bash
# Conciliación manual de una versión cuyo destino ya existe (no borrar ni sobrescribir).
# SRC_BUCKET, SRC_KEY, SRC_VERSION_ID, SRC_SIZE y DEST_KEY se toman de la última línea
# del manifiesto para la identidad a conciliar; si la última línea es PASS, no se recopia.
HASH_RECONCILIACION="$(printf '%s' "$SRC_VERSION_ID" | sha256sum | awk '{print $1}')"
aws s3api list-object-versions --bucket "$FORENSIC_BUCKET" --prefix "$DEST_KEY" --region "$REGION" --output json \
  > "conciliacion-destino-${HASH_RECONCILIACION}.json"
jq -e --arg K "$DEST_KEY" '[(.Versions // [])[]? | select(.Key == $K)] | length == 1' \
  "conciliacion-destino-${HASH_RECONCILIACION}.json"
EXISTING_VERSION_ID="$(jq -r --arg K "$DEST_KEY" '.Versions[] | select(.Key == $K) | .VersionId' "conciliacion-destino-${HASH_RECONCILIACION}.json")"
SRC_REC_TMP="$EVIDENCE_WORK_DIR/source-reconcile-${HASH_RECONCILIACION}.bin"
DST_REC_TMP="$EVIDENCE_WORK_DIR/dest-reconcile-${HASH_RECONCILIACION}.bin"
aws s3api get-object --bucket "$SRC_BUCKET" --key "$SRC_KEY" --version-id "$SRC_VERSION_ID" \
  --region "$REGION" "$SRC_REC_TMP" > "conciliacion-src-${HASH_RECONCILIACION}.json"
aws s3api get-object --bucket "$FORENSIC_BUCKET" --key "$DEST_KEY" --version-id "$EXISTING_VERSION_ID" \
  --region "$REGION" "$DST_REC_TMP" > "conciliacion-dst-${HASH_RECONCILIACION}.json"
SRC_REC_SHA="$(sha256sum "$SRC_REC_TMP" | awk '{print $1}')"
DST_REC_SHA="$(sha256sum "$DST_REC_TMP" | awk '{print $1}')"
[ "$SRC_REC_SHA" = "$DST_REC_SHA" ] || { echo "GAP: hash de conciliación no coincide; no modificar destino" >&2; exit 1; }
[ "$(wc -c < "$SRC_REC_TMP" | tr -d ' ')" = "$SRC_SIZE" ] || { echo "GAP: tamaño de origen no coincide con inventario; no modificar destino" >&2; exit 1; }
aws s3api get-object-retention --bucket "$FORENSIC_BUCKET" --key "$DEST_KEY" \
  --version-id "$EXISTING_VERSION_ID" --region "$REGION" --output json \
  > "conciliacion-retention-${HASH_RECONCILIACION}.json"
jq -e '.Retention.Mode == "COMPLIANCE" and (.Retention.RetainUntilDate // "") != ""' \
  "conciliacion-retention-${HASH_RECONCILIACION}.json"
# Solo si todo lo anterior pasa: eliminar y verificar ambos temporales con secure_delete_temp,
# y agregar una línea final PASS nueva con append_manifest (sin editar ni borrar líneas previas);
# si algo falla, agregar FAIL y detenerse sin tocar las versiones de destino.
```

4. En 5.4, si la interrupción ocurrió entre fases de exportación, no reejecutar el bloque desde cero sin revisar `export-tasks-registro.tsv`: reanudar el sondeo de tareas registradas `PENDING`/`RUNNING`/`PENDING_CANCEL`, omitir log groups con tarea `COMPLETED`, y crear tareas nuevas solo para log groups sin tarea o con tarea `FAILED`/`CANCELLED` cuando no haya otra tarea activa; agregar las nuevas tareas al registro append-only. Los objetos ya exportados no se borran ni se sobrescriben.

---

## Resumen de comandos AWS CLI v2 y referencias

La validación estática sin credenciales (versión exacta de AWS CLI v2, `--generate-cli-skeleton input`, ayuda de cada comando, modelo de botocore y verificación de `aws s3` contra su referencia) está en `evidence/block5-ir/aws-cli-validation.txt`. Todas las URLs de referencia fueron consultadas el 2026-12-30 UTC; las añadidas para el rollback compensatorio del Paso 5 y la cancelación de export tasks se consultaron el 2026-12-31 UTC.

| Servicio / comando | Referencia oficial |
|---|---|
| cloudtrail lookup-events | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/cloudtrail/lookup-events.html |
| iam list-access-keys | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-access-keys.html |
| iam update-access-key | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/update-access-key.html |
| iam create-access-key | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/create-access-key.html |
| iam delete-access-key | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-access-key.html |
| iam get-login-profile | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-login-profile.html |
| iam delete-login-profile | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-login-profile.html |
| iam create-login-profile | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/create-login-profile.html |
| iam list-user-policies | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-user-policies.html |
| iam put-user-policy | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/put-user-policy.html |
| iam delete-user-policy | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-user-policy.html |
| iam get-user | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-user.html |
| iam get-role | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/get-role.html |
| iam list-role-policies | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-role-policies.html |
| iam list-attached-role-policies | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/list-attached-role-policies.html |
| iam put-role-policy | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/put-role-policy.html |
| iam delete-role-policy | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-role-policy.html |
| iam detach-role-policy | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/detach-role-policy.html |
| iam delete-role | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/iam/delete-role.html |
| ec2 describe-regions | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-regions.html |
| ec2 describe-instances | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-instances.html |
| ec2 describe-network-interfaces | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-network-interfaces.html |
| ec2 describe-security-groups | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-security-groups.html |
| ec2 create-security-group | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-security-group.html |
| ec2 revoke-security-group-egress | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/revoke-security-group-egress.html |
| ec2 revoke-security-group-ingress | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/revoke-security-group-ingress.html |
| ec2 modify-network-interface-attribute | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/modify-network-interface-attribute.html |
| ec2 describe-network-acls | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-network-acls.html |
| ec2 create-network-acl | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-network-acl.html |
| ec2 replace-network-acl-association | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/replace-network-acl-association.html |
| ec2 stop-instances | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/stop-instances.html |
| ec2 start-instances | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/start-instances.html |
| ec2 create-snapshot | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/create-snapshot.html |
| ec2 describe-snapshots | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/describe-snapshots.html |
| ec2 wait snapshot-completed | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/ec2/wait/snapshot-completed.html |
| s3 cp | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3/cp.html |
| s3api get-bucket-versioning | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-bucket-versioning.html |
| s3api get-object-lock-configuration | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object-lock-configuration.html |
| s3api get-object | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object.html |
| s3api list-object-versions | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/list-object-versions.html |
| s3api head-object | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/head-object.html |
| s3api get-object-retention | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/s3api/get-object-retention.html |
| kms list-grants | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/kms/list-grants.html |
| kms revoke-grant | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/kms/revoke-grant.html |
| logs cancel-export-task | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/cancel-export-task.html |
| logs create-export-task | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/create-export-task.html |
| logs describe-export-tasks | https://awscli.amazonaws.com/v2/documentation/api/latest/reference/logs/describe-export-tasks.html |

Fuentes no-CLI consultadas el 2026-12-30 y 2026-12-31 UTC: [IAM CloudTrail integration](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [IAM switch role console](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-console.html), [CloudTrail LookupEvents API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html), [AWS CLI retry mode](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-retries.html), [CloudTrail sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html), [CloudTrail user identity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html), [IAM role session revocation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), [IAM condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html), [IAM policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html), [IAM effect element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html), [IAM eventual consistency](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html), [IAM password management](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_admin-change-user.html), [IAM access key updates](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html), [IAM Identity Center revoke access](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html), [IAM Identity Center disable user](https://docs.aws.amazon.com/singlesignon/latest/userguide/disableuser.html), [IAM Identity Center sessions](https://docs.aws.amazon.com/singlesignon/latest/userguide/authconcept.html), [EC2 connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html), [VPC security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html), [VPC network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html), [VPC create NACL](https://docs.aws.amazon.com/vpc/latest/userguide/create-network-acl.html), [VPC NACL associations](https://docs.aws.amazon.com/vpc/latest/userguide/network-acl-associations.html), [EC2 stop/start](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Stop_Start.html), [EBS snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-snapshots.html), [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [S3 Object Lock configuration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html), [S3 Object Lock management](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html), [CloudWatch Logs S3 export](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3Export.html), [CloudWatch Logs quotas](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html), [CloudWatch Logs CreateExportTask](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateExportTask.html), [CloudWatch Logs CancelExportTask](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CancelExportTask.html), [CloudWatch Logs DescribeExportTasks](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html), [KMS Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grant-manage.html), [KMS Delete a key](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html) (consultadas el 2026-12-31 UTC).
