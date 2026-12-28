# Base Terraform del bloque 4a — `modules/security-baseline`

Estado: implementado en la rama del PR 4a (entregable 03, primera parte). **Sin cuenta ni credenciales
AWS**: nada de este bloque se aplicó en AWS; todo lo que se verifica sin cuenta está listado al final.

## Alcance

4a: KMS para los consumidores del 4a, política de contraseñas IAM, S3, VPC de 3 capas, NACL de data,
Flow Logs, CloudTrail y el gate de CI. RDS, Secrets Manager, ECS, endpoints, ALB, CloudFront, WAF y
DynamoDB son del 4b; metric filters/alarmas, Config, GuardDuty, Security Hub y tabla de cumplimiento
son del 4c.

## Versiones y fijado

| Elemento | Valor | Evidencia |
|---|---|---|
| Terraform CLI | `= 1.17.3` | `modules/security-baseline/versions.tf`, `infra/staging/versions.tf`, `install_tool.py` (zip linux_amd64 con SHA-256 `c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510`) |
| Provider `hashicorp/aws` | `= 6.75.0` | `required_providers` + `.terraform.lock.hcl` versionado (hashes linux_amd64 y windows_amd64) en `modules/security-baseline`, `infra/staging` y el fixture HCL del gate |
| Checkov | `3.4.17` | job `checkov` y job `terraform` del pipeline |
| Región de la raíz | `us-east-1` fija y explícita | `infra/staging/providers.tf`, validación de `aws_region` en módulo y raíz |
| Plan sin cuenta | 4 `skip_*`, credenciales ficticias por entorno, `account_id` ficticio por variable validada, sin backend ni data source que consulte AWS | `infra/staging/providers.tf`, `infra/staging/variables.tf` |
| AZ por variable (IDs) | mínimo 2, sin duplicados, `use1-az3` rechazada | validaciones de `az_ids` en módulo y raíz |

Fijado: `required_version = "= 1.17.3"`, `version = "= 6.75.0"`, lockfiles commiteados y
`terraform init -backend=false -input=false -lockfile=readonly` en CI.

## Recursos del módulo

| Archivo | Recursos |
|---|---|
| `modules/security-baseline/kms.tf` | `aws_kms_key.s3` + alias, `aws_kms_key.logs` + alias; rotación anual (`enable_key_rotation = true`); key policies con `jsonencode` |
| `modules/security-baseline/iam.tf` | `aws_iam_account_password_policy.main` (14/90/24), `aws_iam_role.flow_logs` + `aws_iam_role_policy.flow_logs` |
| `modules/security-baseline/s3.tf` | `aws_s3_account_public_access_block.main` (4 flags), bucket de logs (`object_lock_enabled`), versionado, BPA del bucket, ownership `BucketOwnerEnforced`, SSE-KMS, lifecycle a Glacier 180 días, Object Lock `COMPLIANCE`, bucket policy |
| `modules/security-baseline/cloudtrail.tf` | `aws_cloudtrail.main` multi-región, validación de integridad, CMK, bucket de logs |
| `modules/security-baseline/vpc.tf` | VPC, IGW, subredes public/app/data en las AZ de `az_ids`, route tables (sólo la pública tiene ruta a IGW), `aws_default_security_group.default` sin reglas, `aws_network_acl.data` sin reglas (deny all) |
| `modules/security-baseline/flow_logs.tf` | `aws_cloudwatch_log_group.flow_logs` (CMK, retención), `aws_flow_log.cloudwatch` (rol), `aws_flow_log.s3` (sin rol) |
| `modules/security-baseline/locals.tf` | ARNs determinísticos desde `account_id`, `aws_region` y `name_prefix` para que las policies queden conocidas en el plan |
| `modules/security-baseline/tests/security_baseline.tftest.hcl` | 21 pruebas con `mock_provider "aws"` (sin credenciales): cada control y cada validación variable |
| `infra/staging/` | raíz de staging que llama al módulo; sin backend ni data sources |

## Matriz CMK → consumidores → condiciones

Las CMK de `rds` y `ecs` no se crean en 4a (se crean en 4b con sus consumidores). Cada CMK de 4a tiene
consumidor en este mismo PR.

| CMK | Consumidor | Condición en la key policy | Fuente oficial |
|---|---|---|---|
| `s3` | `aws_s3_bucket_server_side_encryption_configuration.logs` (bucket de logs, `kms_master_key_id` por ARN completo, `bucket_key_enabled = false`) | Uso por S3 con la identidad que escribe; sin `Principal "*"` | AWS CloudWatch Logs, *Logs sent to Amazon S3 → Amazon S3 bucket server-side encryption* (`https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-and-resource-policy.html#AWS-logs-SSE-KMS-S3`) |
| `s3` | Entrega de Flow Logs a S3 (`delivery.logs.amazonaws.com`) | `StringEquals aws:SourceAccount`, `ArnLike aws:SourceArn = arn:aws:logs:<region>:<cuenta>:*` | `flow-logs-s3-cmk-policy.md` → misma sección anterior; `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-and-resource-policy.html#AWS-logs-SSE-KMS-S3` |
| `s3` | CloudTrail (cifrado de log y digest) | `StringEquals aws:SourceArn = arn:aws:cloudtrail:<region>:<cuenta>:trail/<trail>`, `StringLike kms:EncryptionContext:aws:cloudtrail:arn = arn:aws:cloudtrail:*:<cuenta>:trail/*`; acciones `kms:GenerateDataKey`, `kms:GenerateDataKeyWithoutPlaintext` y `kms:Decrypt` separadas | `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html#create-kms-key-policy-for-cloudtrail-encrypt` y `#create-kms-key-policy-for-cloudtrail-decrypt` |
| `logs` | `aws_cloudwatch_log_group.flow_logs` (servicio CloudWatch Logs) | `ArnEquals kms:EncryptionContext:aws:logs:arn = <ARN del log group>` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html#cmk-permissions-lg` |
| `logs` | `aws_iam_role.flow_logs` (principal que llama `PutLogEvents`) | `StringEquals kms:ViaService = logs.<region>.amazonaws.com`, `ArnEquals kms:EncryptionContext:aws:logs:arn = <ARN del log group>` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html#cmk-permissions-caller` |
| `s3` y `logs` | Administración de la propia clave (raíz de la cuenta) | `Principal: arn:aws:iam::<cuenta>:root`, `Action: kms:*`, `Resource: "*"` (la propia clave) | ejemplo de key policy de `encrypt-log-data-kms.html#cmk-permissions-lg` |

Acciones KMS enumeradas sin comodines (`kms:Encrypt`, `kms:Decrypt`, `kms:ReEncryptFrom`,
`kms:ReEncryptTo`, `kms:GenerateDataKey`, `kms:GenerateDataKeyWithoutPlaintext`, `kms:DescribeKey`)
equivalentes a `kms:ReEncrypt*`, `kms:GenerateDataKey*`, `kms:Describe*` de la documentación.

Decisiones asociadas:

- **Bucket Keys deshabilitadas** en el bucket de logs (`bucket_key_enabled = false`): la documentación
  de AWS advierte que con SSE-KMS y una Bucket Key la key policy de entrega de logs vendedores deja
  de funcionar como se espera para todas las solicitudes (`AWS-logs-infrastructure-S3.md`).
- **Bucket único de logs** con Object Lock `COMPLIANCE` (retención por defecto 365 días, variable
  validada) compartido por Flow Logs (destino S3) y CloudTrail; ambos con prefijo `AWSLogs/<cuenta>/*`.
- **ARNs de policy construidos desde variables validadas**: los valores de las políticas quedan
  conocidos en el plan; los únicos ARNs que el provider calcula son los de las CMK (tolerados con
  referencia explícita, ver abajo).

## Flow Logs: entrega documentada

| Destino | Mecanismo | ARN / condiciones documentadas |
|---|---|---|
| CloudWatch Logs | Rol IAM `fleetsec-staging-vpc-flow-logs`, principal `vpc-flow-logs.amazonaws.com` | Trust policy con `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn = arn:aws:ec2:<region>:<cuenta>:vpc-flow-log/*` (documentado con wildcard en el ID porque el rol se crea antes del flow log: *"If you don't know the flow log ID, you can replace that portion of the ARN with a wildcard (*)"* — `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html`). No afirma limitarse a un Flow Log individual. Permisos: `logs:CreateLogGroup` sobre el log group exacto; `logs:CreateLogStream`, `logs:PutLogEvents`, `logs:DescribeLogStreams` sobre el log group y `:log-stream:*`; `logs:DescribeLogGroups` sobre `*` (la API no admite permisos por recurso) |
| S3 | Sin rol IAM: bucket policy para `delivery.logs.amazonaws.com` | `AWSLogDeliveryAclCheck`: `s3:GetBucketAcl` + `s3:ListBucket` sobre el bucket; `AWSLogDeliveryWrite`: `s3:PutObject` sobre `arn:aws:s3:::<bucket>/AWSLogs/<cuenta>/*`; condiciones `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn = arn:aws:logs:<region>:<cuenta>:*` (el ARN de origen que documenta AWS para logs vendedores). Fuente: `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html` y `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-and-resource-policy.html#AWS-logs-infrastructure-S3` |

## CloudTrail

- Multi-región (`is_multi_region_trail = true`), validación de integridad (`enable_log_file_validation = true`),
  cifrado con la CMK `s3`, entrega al bucket con Object Lock.
- Bucket policy con `aws:SourceArn = arn:aws:cloudtrail:<region>:<cuenta>:trail/<trail>` en
  `AWSCloudTrailAclCheck` y `AWSCloudTrailWrite` (con `s3:x-amz-acl = bucket-owner-full-control`),
  según `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html`.

## Excepciones a wildcards (lista explícita en `.github/security/policy.json` → `terraform_gate.wildcard_exceptions`)

Toda `Action` o `Resource` con `*`/`?` en una policy del plan debe coincidir exactamente con una
entrada (tipo de recurso, `policy_kind`, `Sid`, `Effect`, acciones, recursos y condiciones con
patrones), y cada entrada declara `expected_uses`. Una excepción no usada o usada de más falla.

| Id | Dónde | Wildcard | Condiciones | Fuente |
|---|---|---|---|---|
| `kms-key-administration` | key policy, `Sid: KeyAdministration` | `kms:*` / `Resource "*"` | ninguna (Principal raíz de cuenta) | `encrypt-log-data-kms.html#cmk-permissions-lg` |
| `kms-cloudtrail-encrypt` | key policy `s3`, `AllowCloudTrailEncryptLogs` | `Resource "*"` | `aws:SourceArn`, `kms:EncryptionContext:aws:cloudtrail:arn` | `create-kms-key-policy-for-cloudtrail.html#create-kms-key-policy-for-cloudtrail-encrypt` |
| `kms-cloudtrail-decrypt` | key policy `s3`, `AllowCloudTrailDecryptLogs` | `Resource "*"` | idem | `…#create-kms-key-policy-for-cloudtrail-decrypt` |
| `kms-vended-logs-delivery-s3` | key policy `s3`, `AllowVendedLogsDeliveryToS3` | `Resource "*"` | `aws:SourceAccount`, `ArnLike aws:SourceArn` | `AWS-logs-and-resource-policy.html#AWS-logs-SSE-KMS-S3` |
| `kms-logs-service-encryption-context` | key policy `logs`, `AllowCloudWatchLogsService` | `Resource "*"` | `ArnEquals kms:EncryptionContext:aws:logs:arn` | `encrypt-log-data-kms.html#cmk-permissions-lg` |
| `kms-logs-flow-logs-role` | key policy `logs`, `AllowFlowLogsRole` | `Resource "*"` | `kms:ViaService`, `kms:EncryptionContext:aws:logs:arn` | `encrypt-log-data-kms.html#cmk-permissions-caller` |
| `s3-deny-insecure-transport` | bucket policy, `DenyInsecureTransport` (`Effect: Deny`) | `s3:*`, recursos `bucket` y `bucket/*` | `Bool aws:SecureTransport = false` | `example-bucket-policies.html#example-bucket-policies-use-case-HTTP-HTTPS-1` |
| `s3-cloudtrail-write` | bucket policy, `AWSCloudTrailWrite` | `arn:aws:s3:::*/AWSLogs/*/*` | `s3:x-amz-acl`, `aws:SourceArn` | `create-s3-bucket-policy-for-cloudtrail.html` |
| `s3-vended-logs-delivery-write` | bucket policy, `AWSLogDeliveryWrite` | `arn:aws:s3:::*/AWSLogs/*/*` | `s3:x-amz-acl`, `aws:SourceAccount`, `ArnLike aws:SourceArn` | `flow-logs-s3-permissions.html` |
| `iam-flow-logs-log-streams` | rol de Flow Logs, `AllowLogStreamWrites` | `log-group:/fleetsec-staging/vpc-flow-logs:*` | ninguna | `flow-logs-iam-role.html` |
| `iam-flow-logs-describe-groups` | rol de Flow Logs, `AllowDescribeLogGroups` | `Resource "*"` | ninguna (`logs:DescribeLogGroups` no admite recurso) | `flow-logs-iam-role.html` |

En las key policies, `Resource "*"` significa la propia clave (AWS KMS no admite otro recurso para
sus propias declaraciones). El `Deny` de TLS usa `Principal "*"`, permitido por el gate sólo en
declaraciones `Deny`; en un `Allow` un principal wildcard falla (`WILDCARD_PRINCIPAL`).

## Valores desconocidos tolerados (lista explícita en `terraform_gate.tolerated_unknowns`)

| Dirección | Campos | Predicado que exige el gate | Razón |
|---|---|---|---|
| `module.security_baseline.aws_cloudtrail.main` | `kms_key_id` | referencia `aws_kms_key.s3.arn` | ARN de CMK calculado; creado en el mismo plan |
| `module.security_baseline.aws_cloudwatch_log_group.flow_logs` | `kms_key_id` | referencia `aws_kms_key.logs.arn` | idem |
| `module.security_baseline.aws_s3_bucket_server_side_encryption_configuration.logs` | `rule` | referencia `aws_kms_key.s3.arn` | `kms_master_key_id` calculado; regla ligada a la CMK del módulo |
| `module.security_baseline.aws_default_security_group.default` | `ingress`, `egress` | `ingress`/`egress` ausentes de la configuración | el provider calcula las reglas; Terraform las elimina todas cuando no se declara bloque |
| `module.security_baseline.aws_network_acl.data` | `ingress`, `egress` | `ingress`/`egress` ausentes de la configuración | NACL de data sin reglas (deny all) |
| `module.security_baseline.aws_iam_role.flow_logs` | `managed_policy_arns` | `managed_policy_arns` ausente de la configuración | sin políticas administradas adjuntas |

Cualquier otro valor de seguridad desconocido (`after_unknown`) falla con `UNKNOWN_SECURITY_VALUE`.

## Reglas del gate sobre `plan.json` (`terraform_gate.py`)

`SG_OPEN_WORLD` (0.0.0.0/0 o ::/0 en cualquier SG, incluido el default, y en recursos de regla
suelta), `DEFAULT_SG_HAS_RULES`, `NACL_DATA_HAS_RULES`, `WILDCARD_NOT_ALLOWED`,
`WILDCARD_EXCEPTION_MISMATCH`, `WILDCARD_PRINCIPAL`, `KEY_POLICY_WILDCARD_PRINCIPAL`,
`ADMINISTRATOR_ACCESS`, `UNKNOWN_SECURITY_VALUE`, `POLICY_UNPARSEABLE`, `PASSWORD_POLICY_WEAK`,
`PUBLIC_ACCESS_BLOCK_INCOMPLETE`, `KMS_ROTATION_DISABLED`, `S3_VERSIONING_MISSING`, `S3_SSE_MISSING`,
`S3_OBJECT_LOCK_MISSING`, `S3_LIFECYCLE_MISSING`, `S3_TLS_DENY_MISSING`, `CLOUDTRAIL_HARDENING`,
`FLOW_LOGS_MISSING`, `SUBNET_TIER_COVERAGE`, `IGW_ROUTE_NOT_PUBLIC`.

Fixtures propios (`.github/security/fixtures/terraform-gate/manifest.json` +
`.github/security/terraform_gate_fixtures.py`): un plan positivo y 17 variantes negativas, una por
regla, más la raíz HCL `port-variable` que el CI planea offline: Checkov 3.4.17 **no** la detecta
(0 hallazgos) y el gate la marca `SG_OPEN_WORLD` (el puerto se resuelve a 22 en el plan).

## Checkov sobre el Terraform real

- El runner ejecuta Checkov con todos los checks de AWS (sin `--check`) sobre las raíces declaradas
  (`modules/security-baseline` e `infra/staging`), clasifica cada ejecución en hallazgos / sin
  hallazgos / error, y nunca convierte un error en verde (código de salida inesperado, JSON ausente
  o incompleto, errores de parseo, timeout).
- Se eliminó `allow_deferred_real_terraform`: falla si la raíz no existe, no tiene `.tf` o Checkov
  evaluó 0 recursos; `evaluate_core` rechaza `DEFERRED` y exige `real_terraform.status`, recursos > 0,
  fixtures ok e inventario de skips inline.
- Fixtures de control (5, sin cambios): `safe.tf` produce cero hallazgos; cada inseguro produce
  exactamente el conjunto esperado (`unsafe-22.tf`/`unsafe-22-ipv6.tf` → `CKV_AWS_24`;
  `unsafe-3389.tf`/`unsafe-3389-ipv6.tf` → `CKV_AWS_25`); cualquier hallazgo extra falla.

### Skips inline justificados (en el código, con `#checkov:skip=...` dentro del bloque)

| Check | Recurso | Razón | Fase |
|---|---|---|---|
| `CKV_AWS_18` | `aws_s3_bucket.logs` | bucket dedicado de logs; el access logging de S3 exigiría otro bucket con entrega recursiva, fuera del alcance 4a | 4c/4b si aplica |
| `CKV_AWS_144` | `aws_s3_bucket.logs` | arquitectura de cuenta única y región única (us-east-1); replicación cross-region no es parte de 4a | fuera de 4a |
| `CKV2_AWS_62` | `aws_s3_bucket.logs` | el bucket recibe entrega de CloudTrail y Flow Logs; las notificaciones de eventos S3 no son parte de 4a | fuera de 4a |
| `CKV_AWS_252` | `aws_cloudtrail.main` | el topic SNS de CloudTrail es parte de las alarmas del 4c | 4c |
| `CKV2_AWS_10` | `aws_cloudtrail.main` | integración CloudTrail → CloudWatch Logs y metric filters son del 4c | 4c |

Nota de comportamiento verificado con Checkov 3.4.17: los comentarios `#checkov:skip` en Terraform
sólo aplican cuando están **dentro** del bloque del recurso (antes del primer atributo); colocados
antes o al final de la línea `resource` no se aplican.

## Método del plan sin cuenta ni red

- Provider: `region = "us-east-1"`, `skip_credentials_validation`, `skip_metadata_api_check`,
  `skip_region_validation`, `skip_requesting_account_id` en `true`; credenciales ficticias
  (`AWS_ACCESS_KEY_ID=offline-plan`, `AWS_SECRET_ACCESS_KEY=offline-plan`) sólo en el entorno del job;
  sin backend y sin data sources (`jsonencode` en lugar de `aws_iam_policy_document`).
- En CI el `terraform plan` (raíz de staging y fixture `port-variable`) corre dentro de
  `sudo -n unshare -n -- bash -c ...` (namespace de red sin interfaces): cualquier intento de llamada
  a AWS falla por falta de ruta y el job falla. Si `unshare -n` no está disponible, el job falla en
  lugar de correr un plan con red.
- Verificación local del mismo efecto: plan con `HTTPS_PROXY=http://127.0.0.1:9` y credenciales
  ficticias → exit 0 (ninguna llamada de red).

## N/A operativo (no demostrable sin cuenta AWS)

- "Sin claves de root activas": trazado a su verificación en 4c (regla Config
  `iam-root-access-key-check`), no demostrable en 4a.
- Existencia/validez real de la CMK, del bucket, del trail y de los Flow Logs; que AWS acepte las
  key policies y la entrega de logs; rotación efectiva de claves; retención/transición real de S3.
- El ID real de un prefix list, ALB, CloudFront, WAF, RDS, Secrets Manager, ECS y DynamoDB: 4b.
