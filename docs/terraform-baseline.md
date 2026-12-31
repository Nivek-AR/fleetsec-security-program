# Base Terraform del bloque 4a–4c — `modules/security-baseline`

Estado: 4a implementado en el PR 4a, 4b-1 en el PR 4b-1, 4b-2a en el PR 4b-2a (entregable 03, borde parte 1: ALB, servicio ECS, proxies y certificados), 4b-2b en el PR 4b-2b (entregable 03.C, borde parte 2: CloudFront y los dos web ACL de WAF con su logging; ADR-0002 al día) y 4c en el PR 4c (entregable 03.B, monitoreo y cumplimiento: SNS de alertas, CloudTrail → CloudWatch Logs + metric filters/alarmas, AWS Config, GuardDuty, EventBridge HIGH+, Security Hub y tabla de cumplimiento).
**Sin cuenta ni credenciales AWS**: nada de este bloque se aplicó en AWS; todo lo que se verifica sin cuenta
está listado al final.

## Alcance

4a: KMS para los consumidores del 4a, política de contraseñas IAM, S3, VPC de 3 capas, NACL de data,
Flow Logs, CloudTrail y el gate de CI. 4b-1 (PR 4b-1): RDS PostgreSQL con secreto maestro administrado
y Database Insights Standard, secretos de la app, ECR, DynamoDB, endpoints privados, SG de endpoints y
de tareas, IAM de ejecución y de tarea, clúster y task definition ECS sin servicio. 4b-2a (este PR):
rechazo de FORWARDED_HEADERS_LIMIT fuera de rango, límite de cuerpo 8192 bytes en Kestrel para
FleetSec.Api.Secure, certificados ACM con validación DNS, ALB interno con HTTPS y SGs acotados,
servicio ECS Fargate con TRUSTED_PROXY_NETWORKS/FORWARDED_HEADERS_LIMIT, invariantes del plan gate
(prefix list de CloudFront y conflicto de reglas inline con reglas separadas en security groups),
rechazo de gate_policy_source distinto de base en el evaluador y skip CKV_AWS_91 del ALB. 4b-2b
(este PR): CloudFront con VPC origin hacia el ALB interno, web ACL de CloudFront y web ACL regional
del ALB con sus reglas, data protection, logging y excepciones geográficas temporales, seis skips
nuevos de Checkov, retiro del interruptor de la invariante de SG inline del gate, documentación
(ADR-0002, ADR-0008, `docs/security-pipeline.md`, matriz de trazabilidad). Los access logs de ALB y
CloudFront, la prueba de paridad OpenAPI-código, la prueba con dos usuarios a través de CloudFront
real y las subredes dedicadas para el ALB son Próximos Pasos, no 4b-2b. 4c (este PR): topic SNS
de alertas cifrado con su CMK dedicada `alerts`, CloudTrail hacia CloudWatch Logs con log group/rol/CMK,
cuatro metric filters y cuatro alarmas (root login, cambios IAM, cambios de security groups y
DisableKeyRotation), AWS Config en us-east-1 con service-linked role, delivery channel y siete
reglas administradas, GuardDuty en las 17 regiones comerciales habilitadas por defecto con S3
Protection y Malware Protection for EC2, EventBridge para hallazgos HIGH+ (16 reglas regionales de
reenvío a us-east-1, un rol compartido y una regla central que publica al SNS), Security Hub con
FSBP v1.0.0 y CIS v1.4.0 y la tabla de cumplimiento del README. La tabla de cumplimiento de
`README.md` §11 tiene **18 filas** y **20 identificadores de control** contados por separado: la
fila de AWS Config queda en **FAIL** frente a CIS 3.5 (solo us-east-1 por decisión de alcance;
detalle en la sección AWS Config) y la fila de S3 Block Public Access cubre S3.1 (cuenta) y S3.8
(bucket), ambos CIS 2.1.5. Los filtros/alarmas CIS 4.7 y otros pendientes fuera de la ficha quedan
en Próximos Pasos.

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
| `modules/security-baseline/kms.tf` | `aws_kms_key.s3`, `aws_kms_key.logs` y `aws_kms_key.alerts` + sus alias; una sola key policy inline en cada `aws_kms_key` (con `Resource: "*"` en todas las declaraciones, semántica de KMS), rotación anual (`enable_key_rotation = true`) y policies con `jsonencode`; la CMK dedicada `alerts` tiene exactamente tres declaraciones (administración y los dos servicios de SNS) y la CMK `logs` conserva sus declaraciones de CloudWatch Logs, roles, CloudTrail, RDS, ECS y WAF sin `cloudwatch.amazonaws.com` ni `events.amazonaws.com` |
| `modules/security-baseline/iam.tf` | `aws_iam_account_password_policy.main` (14/90/24), `aws_iam_role.flow_logs` + `aws_iam_role_policy.flow_logs`; rol de ejecución ECS con `GetSecretValue` sobre los tres secretos de app y el secreto maestro administrado de RDS, y `kms:Decrypt` sobre `secrets`/`rds` con `ViaService` y `SecretARN` exactos |
| `modules/security-baseline/s3.tf` | `aws_s3_account_public_access_block.main` (S3.1, CIS 2.1.5; 4 flags), bucket de logs (`object_lock_enabled`), versionado, `aws_s3_bucket_public_access_block.logs` (S3.8, CIS 2.1.5; 4 flags), ownership `BucketOwnerEnforced`, SSE-KMS, lifecycle a Glacier 180 días, Object Lock `COMPLIANCE`, bucket policy; ademas bucket forense dedicado `aws_s3_bucket.forensic` (`${name_prefix}-forensic`) con versionado, PAB, ownership, SSE-KMS con CMK `s3`, lifecycle solo transicion 180d + abort de multipart incompleto a 7d (sin expiracion ni noncurrent), Object Lock `COMPLIANCE` con `forensic_bucket_retention_days` (1..36500) y bucket policy que deniega transporte no TLS y eliminacion de versiones/delete markers (`s3:DeleteObject` y `s3:DeleteObjectVersion`) |
| `modules/security-baseline/cloudtrail.tf` | `aws_cloudwatch_log_group.cloudtrail` (CMK `logs`, retencion 365 dias), `aws_iam_role.cloudtrail_logs` + `aws_iam_role_policy.cloudtrail_logs` y `aws_cloudtrail.main` multi-region con validacion de integridad, CMK `s3`, bucket de logs, entrega a CloudWatch Logs y dos `advanced_event_selector`: gestion read+write (`eventCategory = Management`, sin `readOnly`) y datos S3 `GetObject` (`AWS::S3::Object`) excluyendo el bucket propio del trail con `resources.ARN NotStartsWith arn:aws:s3:::<logs_bucket>/`; sin `event_selector` ni `exclude_management_event_sources`, con `include_global_service_events = true` |
| `modules/security-baseline/monitoring.tf` | `aws_sns_topic.security_alerts` cifrado con la CMK dedicada `alerts`, `aws_sns_topic_policy.security_alerts` (administración de la cuenta propietaria; `sns:Publish` solo para `cloudwatch.amazonaws.com` y `events.amazonaws.com`, limitados por `aws:SourceAccount` y `aws:SourceArn`), `aws_sns_topic_subscription.security_alerts_email` (endpoint en `security_alert_email`) y exactamente cuatro `aws_cloudwatch_log_metric_filter` + cuatro `aws_cloudwatch_metric_alarm` con namespace `LogMetrics`, valor `"1"`/default `0`, Sum/300 s/umbral 1/`GreaterThanOrEqualToThreshold`/`notBreaching` y acción al topic de alertas |
| `modules/security-baseline/config.tf` | `aws_iam_service_linked_role.config` (`config.amazonaws.com`), `aws_config_configuration_recorder.main` (service-linked role `AWSServiceRoleForConfig`; `all_supported = true` e `include_global_resource_types = true`), `aws_config_delivery_channel.main` (bucket de logs, prefijo `config`, CMK `s3`), `aws_config_configuration_recorder_status.main` (`is_enabled = true`) y siete `aws_config_config_rule`: `CLOUD_TRAIL_ENABLED`, `ENCRYPTED_VOLUMES`, `GUARDDUTY_ENABLED_CENTRALIZED`, `S3_BUCKET_PUBLIC_READ_PROHIBITED`, `IAM_PASSWORD_POLICY` (14/90/24 y requisitos de caracteres), `ROOT_ACCOUNT_MFA_ENABLED` e `IAM_ROOT_ACCESS_KEY_CHECK` |
| `modules/security-baseline/guardduty.tf` | Variables `guardduty_regions` (17 regiones comerciales por defecto) y `guardduty_opt_in_regions` (opt-in comerciales, default `[]`, validada contra la lista oficial, sin duplicados ni particiones no comerciales ni solape con las 17; sin data sources); `aws_guardduty_detector.main` por region del conjunto combinado (`region = each.key`, `enable = true`, `finding_publishing_frequency = "FIFTEEN_MINUTES"`, sin bloque `datasources`) y `aws_guardduty_detector_feature` `S3_DATA_EVENTS` y `EBS_MALWARE_PROTECTION` en `ENABLED` por region; `aws_cloudwatch_event_rule.guardduty_forward` + `aws_cloudwatch_event_target.guardduty_forward` fuera de us-east-1 (16 con el preset por defecto, mas las opt-in configuradas) hacia el bus por defecto de us-east-1 con un rol compartido `aws_iam_role.guardduty_forward` + `aws_iam_role_policy.guardduty_forward` (trust limitado por `aws:SourceAccount` y los ARN exactos de reglas; permiso solo `events:PutEvents` sobre el ARN exacto del bus por defecto), regla central en us-east-1 + target al topic de alertas; sin `aws_cloudwatch_event_bus_policy` |
| `modules/security-baseline/securityhub.tf` | `aws_securityhub_account.main` (`enable_default_standards = false`) y `aws_securityhub_standards_subscription` para AWS Foundational Security Best Practices v1.0.0 y CIS AWS Foundations Benchmark v1.4.0 por ARN oficial |
| `modules/security-baseline/vpc.tf` | VPC, IGW, subredes public/app/data en las AZ de `az_ids`, route tables (sólo la pública tiene ruta a IGW), `aws_default_security_group.default` sin reglas, `aws_network_acl.data` sin reglas (deny all) |
| `modules/security-baseline/certificates.tf` | Dos `aws_acm_certificate` públicos (visor y origen) con `validation_method = "DNS"` en us-east-1, `aws_route53_record` CNAME de validación en `hosted_zone_id`, `aws_acm_certificate_validation` y `create_before_destroy`; sin comodines, sin data sources y sin registros DNS hacia el ALB |
| `modules/security-baseline/alb.tf` | `aws_lb` interno en subredes app (`enable_deletion_protection`, `drop_invalid_header_fields`, `xff_header_processing_mode = "preserve"`), listener HTTPS 443 con `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` y certificado del origen (sin listener HTTP), target group IP/HTTP/8080 con health check `GET /api/v1/health/ready` matcher 200, SG del ALB (entrada solo prefix list de CloudFront 443, salida solo SG de tareas 8080) y regla de entrada del SG de tareas solo desde el SG del ALB 8080 |
| `modules/security-baseline/ecs.tf` | `aws_ecs_service` FARGATE, `desired_count = 1`, `platform_version = "LATEST"`, `enable_execute_command = false`, deployment 100/0, subredes app con `assign_public_ip = false`, SG de tareas, load balancer al target group 8080 y `health_check_grace_period_seconds = 60`; la task definition agrega `TRUSTED_PROXY_NETWORKS`, `FORWARDED_HEADERS_LIMIT = 1` y los secretos `FLEETPAY_API_KEY` (ARN del secreto FleetPay) y `FLEETSEC_DB_CREDENTIALS` (ARN exacto `aws_db_instance.main.master_user_secret[0].secret_arn`); la app sigue en SQLite y no consume la credencial de RDS ni FleetPay en AWS |
| `modules/security-baseline/flow_logs.tf` | `aws_cloudwatch_log_group.flow_logs` (CMK, retención), `aws_flow_log.cloudwatch` (rol), `aws_flow_log.s3` (sin rol) |
| `modules/security-baseline/locals.tf` | ARNs determinísticos desde `account_id`, `aws_region` y `name_prefix` para que las policies queden conocidas en el plan |
| `modules/security-baseline/tests/security_baseline.tftest.hcl` | 109 pruebas con `mock_provider "aws"` (sin credenciales): cada control de 4a–4c mas A1–A5 (secretos RDS/FleetPay en task definition e IAM con condiciones exactas, forensic bucket con Object Lock/politica/lifecycle sin expiracion, salidas exactas, selectores avanzados de CloudTrail con cobertura de gestion y exclusion del bucket del trail, GuardDuty con region opt-in incluida, y rechazos de variables forenses/opt-in) |
| `infra/staging/` | raíz de staging que llama al módulo; sin backend ni data sources; `infra/staging/tests/guardduty_regions.tftest.hcl` tiene 15 pruebas: 5 de `guardduty_regions`, aceptacion de una region opt-in y de los outputs forenses, y rechazos de retencion forense invalida, opt-in duplicado/invalido/particion/no comercial/solape |

## Matriz CMK → consumidores → condiciones

Las CMK de `rds` y `ecs` no se crean en 4a (se crean en 4b con sus consumidores). Cada CMK de 4a tiene
consumidor en este mismo PR.

| CMK | Consumidor | Condición en la key policy | Fuente oficial |
|---|---|---|---|
| `s3` | `aws_s3_bucket_server_side_encryption_configuration.logs` (bucket de logs, `kms_master_key_id` por ARN completo, `bucket_key_enabled = false`) | Uso por S3 con la identidad que escribe; sin `Principal "*"` | AWS CloudWatch Logs, *Logs sent to Amazon S3 → Amazon S3 bucket server-side encryption* (`https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html#AWS-logs-SSE-KMS-S3`) |
| `s3` | Entrega de Flow Logs a S3 (`delivery.logs.amazonaws.com`) | `StringEquals aws:SourceAccount`, `ArnLike aws:SourceArn = arn:aws:logs:<region>:<cuenta>:*` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html#AWS-logs-SSE-KMS-S3` |
| `s3` | CloudTrail (cifrado de log y digest y descifrado) | `StringEquals aws:SourceArn = arn:aws:cloudtrail:<region>:<cuenta>:trail/<trail>`, `StringLike kms:EncryptionContext:aws:cloudtrail:arn = <trail ARN exacto>`; acciones `kms:GenerateDataKey`, `kms:GenerateDataKeyWithoutPlaintext` y `kms:Decrypt` separadas | `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html#create-kms-key-policy-for-cloudtrail-encrypt` y `#create-kms-key-policy-for-cloudtrail-decrypt` |
| `s3` | CloudTrail (describir la clave; declaración requerida por la guía oficial) | `Principal Service cloudtrail.amazonaws.com`, `Action kms:DescribeKey`, `Resource: "*"` y `StringEquals aws:SourceArn = <trail ARN>`. En una key policy `Resource: "*"` significa esta KMS key (AWS KMS Developer Guide, *Creating a key policy → Elements in a key policy*, `https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`: *"In a key policy, the value of the Resource element is \"*\", which means \"this KMS key.\" The asterisk (\"*\") identifies the KMS key to which the key policy is attached."*) | `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html#create-kms-key-policy-for-cloudtrail-describe` (*Enable CloudTrail to describe KMS key properties*) |
| `logs` | `aws_cloudwatch_log_group.flow_logs` (servicio CloudWatch Logs) | `ArnEquals kms:EncryptionContext:aws:logs:arn = <ARN del log group>` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html#cmk-permissions-lg` |
| `logs` | `aws_iam_role.flow_logs` (principal que llama `PutLogEvents`) | `StringEquals kms:ViaService = logs.<region>.amazonaws.com`, `ArnEquals kms:EncryptionContext:aws:logs:arn = <ARN del log group>` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html#cmk-permissions-caller` |
| `s3`, `logs` y `alerts` | Administración de la propia clave (raíz de la cuenta) | `Principal: arn:aws:iam::<cuenta>:root`, `Action: kms:*`, `Resource: "*"` (la propia clave según AWS KMS Developer Guide, *Creating a key policy → Elements in a key policy*, `https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`); en `alerts` la declaración es `KeyAdministration4c`, equivalente a la de las demás CMK del módulo | ejemplo de key policy de `encrypt-log-data-kms.html#cmk-permissions-lg` |
| `logs` | `aws_cloudwatch_log_group.cloudtrail` (servicio CloudWatch Logs) | `Principal Service logs.us-east-1.amazonaws.com`, acciones KMS sin comodines (`local.kms_service_actions`) y `ArnEquals kms:EncryptionContext:aws:logs:arn = <ARN exacto del log group de CloudTrail>` | `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html` (*Encrypt log data in CloudWatch Logs using AWS KMS*) |
| `alerts` | `aws_sns_topic.security_alerts` (cifrado del topic, `kms_master_key_id = aws_kms_key.alerts.arn`) | Key policy dedicada con exactamente tres declaraciones: administración (`KeyAdministration4c`), `cloudwatch.amazonaws.com` con `aws:SourceAccount` y los cuatro ARN de alarma, y `events.amazonaws.com` sin condiciones; separa estas declaraciones de la CMK `logs` que cifra CloudTrail, Flow Logs y WAF | `https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html` |
| `alerts` | `aws_sns_topic.security_alerts` (publicación de alarmas de CloudWatch) | `Principal Service cloudwatch.amazonaws.com`, `kms:GenerateDataKey*` y `kms:Decrypt`, con `StringEquals aws:SourceAccount` y `ArnEquals aws:SourceArn = <ARN exacto de las cuatro alarmas>` | `https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html` (*Enable compatibility between event sources from AWS services and encrypted topics*); `https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html` (*aws:SourceArn must be the ARN of the alarm that is sending notifications*) |
| `alerts` | `aws_sns_topic.security_alerts` (publicación de la regla central de EventBridge) | `Principal Service events.amazonaws.com`, `kms:GenerateDataKey*` y `kms:Decrypt`, **sin** `aws:SourceAccount`, `aws:SourceArn` ni `aws:SourceOrgID` (SNS documenta que esas condiciones no son compatibles con EventBridge hacia topics cifrados) | `https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html` (*Enable compatibility between event sources from AWS services and encrypted topics*, nota *Important*) |
| `s3` | Entrega del delivery channel de AWS Config (`config.amazonaws.com`) | `Principal Service config.amazonaws.com`, `kms:Decrypt` y `kms:GenerateDataKey`, con `StringEquals aws:SourceAccount = <cuenta>` | `https://docs.aws.amazon.com/config/latest/developerguide/s3-kms-key-policy.html` (*Granting AWS Config access to the AWS KMS Key*) |

Acciones KMS enumeradas sin comodines (`kms:Encrypt`, `kms:Decrypt`, `kms:ReEncryptFrom`,
`kms:ReEncryptTo`, `kms:GenerateDataKey`, `kms:GenerateDataKeyWithoutPlaintext`, `kms:DescribeKey`)
equivalentes a `kms:ReEncrypt*`, `kms:GenerateDataKey*`, `kms:Describe*` de la documentación.

Verificación contra la guía oficial de CloudTrail (*Configure AWS KMS key policies for CloudTrail*):
para trails las secciones requeridas son (1) permiso de cifrado `kms:GenerateDataKey*` con
`aws:SourceArn` y `kms:EncryptionContext:aws:cloudtrail:arn`, (2) permiso de descifrado
`kms:Decrypt` y (3) habilitar a CloudTrail a describir la clave con la declaración
`AllowCloudTrailAccess`/`AllowCloudTrailDescribeKey` (`kms:DescribeKey`,
`Principal Service cloudtrail.amazonaws.com`, `StringEquals aws:SourceArn` del trail y
`Resource: "*"`). Las tres están presentes en la única key policy inline de `aws_kms_key.s3`.
`Resource: "*"` no es un wildcard en una key policy: la AWS KMS Developer Guide
(*Creating a key policy → Elements in a key policy*,
`https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`)
dice que en una key policy el valor de `Resource` es `"*"`, que significa `"this KMS key"`, y el
asterisco identifica la KMS key a la que está adjunta la policy. No hay política espejo ni
`aws_kms_key_policy` separado: el gate inspecciona directamente el `policy` de `aws_kms_key.s3` y
`terraform test` aserta `Resource == "*"` en `AllowCloudTrailDescribeKey`.

Decisiones asociadas:

- **Bucket Keys deshabilitadas** en el bucket de logs (`bucket_key_enabled = false`): la documentación
  de AWS advierte que con SSE-KMS y una Bucket Key la key policy de entrega de logs vendedores deja
  de funcionar como se espera para todas las solicitudes (`AWS-logs-infrastructure-S3.md`).
- **Bucket único de logs** con Object Lock `COMPLIANCE` (retención por defecto 365 días, variable
  validada) compartido por Flow Logs (destino S3) y CloudTrail; ambos con prefijo `AWSLogs/<cuenta>/*`.
- **ARNs de policy construidos desde variables validadas**: los valores de las políticas quedan
  conocidos en el plan; los únicos ARNs que el provider calcula son los de las CMK (tolerados con
  referencia explícita, ver abajo). Las key policies viven inline en `aws_kms_key.s3`,
  `aws_kms_key.logs` y `aws_kms_key.alerts` y el gate las inspecciona directamente.
- **Condition ARNs y wildcards admitidos**: la condición `kms:EncryptionContext:aws:cloudtrail:arn`
  usa el ARN exacto del trail (sin wildcard de región ni de nombre). Los dos únicos patrones de ARN
  con wildcard legítimos, cada uno ligado a su declaración, principal, acciones y
  `aws:SourceAccount` exactos, son: (1) el sufijo `vpc-flow-log/*` en la trust policy de Flow Logs
  (`VpcFlowLogsAssumeRole`, `Principal Service vpc-flow-logs.amazonaws.com`, `Action
  sts:AssumeRole`, `StringEquals aws:SourceAccount = <cuenta>`, `ArnLike aws:SourceArn =
  arn:aws:ec2:<región>:<cuenta>:vpc-flow-log/*`; fuente:
  `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html`); y (2) el alcance
  `arn:aws:logs:<región>:<cuenta>:*` en la condición `ArnLike` de la entrega vía
  `delivery.logs.amazonaws.com`, presente en la key policy `s3` (`AllowVendedLogsDeliveryToS3`:
  `Principal Service delivery.logs.amazonaws.com`, acciones KMS de la lista sin comodines,
  `StringEquals aws:SourceAccount = <cuenta>`, `ArnLike aws:SourceArn =
  arn:aws:logs:<región>:<cuenta>:*`; fuente:
  `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html#AWS-logs-SSE-KMS-S3`)
  y en la bucket policy (`AWSLogDeliveryAclCheck`: `Principal Service
  delivery.logs.amazonaws.com`, acciones `s3:GetBucketAcl` y `s3:ListBucket`; y
  `AWSLogDeliveryWrite`: mismo principal, acción `s3:PutObject` con `s3:x-amz-acl =
  bucket-owner-full-control`; ambas con `StringEquals aws:SourceAccount = <cuenta>` y el mismo
  `ArnLike aws:SourceArn = arn:aws:logs:<región>:<cuenta>:*`; fuentes:
  `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html` y
  `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html`).
  Los wildcards de recurso documentados por AWS (`AWSLogs/<cuenta>/*` y `log-group:*`) se comparan
  como cadenas exactas construidas por el módulo. El `Resource: "*"` de las key policies se
  documenta aparte como semántica de KMS y no como patrón de ARN.

## Flow Logs: entrega documentada

| Destino | Mecanismo | ARN / condiciones documentadas |
|---|---|---|
| CloudWatch Logs | Rol IAM `fleetsec-staging-vpc-flow-logs`, principal `vpc-flow-logs.amazonaws.com` | Trust policy con `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn = arn:aws:ec2:<region>:<cuenta>:vpc-flow-log/*` (documentado con wildcard en el ID porque el rol se crea antes del flow log: *"If you don't know the flow log ID, you can replace that portion of the ARN with a wildcard (*)"* — `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html`). No afirma limitarse a un Flow Log individual. Permisos: `logs:CreateLogGroup` sobre el log group exacto; `logs:CreateLogStream`, `logs:PutLogEvents`, `logs:DescribeLogStreams` sobre el log group y `:log-stream:*`; `logs:DescribeLogGroups` sobre `*` (la API no admite permisos por recurso) |
| S3 | Sin rol IAM: bucket policy para `delivery.logs.amazonaws.com` | `AWSLogDeliveryAclCheck`: `s3:GetBucketAcl` + `s3:ListBucket` sobre el bucket; `AWSLogDeliveryWrite`: `s3:PutObject` sobre `arn:aws:s3:::<bucket>/AWSLogs/<cuenta>/*`; condiciones `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn = arn:aws:logs:<region>:<cuenta>:*` (el ARN de origen que documenta AWS para logs vendedores). Fuente: `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html` y `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html` |

## CloudTrail

- Multi-región (`is_multi_region_trail = true`), validación de integridad (`enable_log_file_validation = true`),
  cifrado con la CMK `s3`, entrega al bucket con Object Lock.
- Bucket policy con `aws:SourceArn = arn:aws:cloudtrail:<region>:<cuenta>:trail/<trail>` en
  `AWSCloudTrailAclCheck` y `AWSCloudTrailWrite` (con `s3:x-amz-acl = bucket-owner-full-control`),
  según `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html`.
- Key policy `s3` con las tres secciones requeridas por
  `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html`:
  cifrado, descifrado y `kms:DescribeKey` para `cloudtrail.amazonaws.com` con `Resource: "*"`
  (AWS KMS Developer Guide, *Creating a key policy → Elements in a key policy*:
  `https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`)
  y `StringEquals aws:SourceArn` del trail; `terraform test` aserta la declaración describir y las
  secciones requeridas.
- **4c — CloudTrail hacia CloudWatch Logs:** log group `/fleetsec-staging/cloudtrail` cifrado con la
  CMK `logs` (declaración nueva `AllowCloudWatchLogsCloudTrail` en la key policy, sin modificar las
  existentes, con `kms:EncryptionContext:aws:logs:arn` igual al ARN exacto del log group) y retención
  de 365 días. `aws_cloudtrail.main` agrega `cloud_watch_logs_group_arn = "<ARN del log group>:*"`
  y `cloud_watch_logs_role_arn` al rol `fleetsec-staging-cloudtrail-logs`. El rol confía en
  `cloudtrail.amazonaws.com` con `sts:AssumeRole` limitado por `StringEquals aws:SourceAccount` y
  `ArnEquals aws:SourceArn = <ARN del trail>`, y su política permite solo `logs:CreateLogStream` y
  `logs:PutLogEvents` sobre el ARN exacto del log group y `:log-stream:*` de ese mismo log group
  (fuente: `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html`
  y `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-required-policy-for-cloudwatch-logs.html`).
  El trail conserva `include_global_service_events = true` (todos los eventos de administración,
  incluidos servicios globales), declara dos `advanced_event_selector` y no declara
  `event_selector` ni `exclude_management_event_sources`: (1) gestión read+write con
  `eventCategory = Management` y sin selector `readOnly` (la guía oficial de CloudTrail documenta que
  omitir `readOnly` captura lectura y escritura); (2) datos S3 `eventCategory = Data`,
  `resources.type = AWS::S3::Object`, `eventName = GetObject` y `resources.ARN NotStartsWith`
  `arn:aws:s3:::<logs_bucket>/` (ARN exacto del bucket del trail con barra final), que excluye el
  bucket propio del trail. Fuente: *Logging data events with CloudTrail* y *Logging management
  events* (`https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html`,
  `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html`,
  consultadas el 2026-12-31). La telemetría de CloudTrail está modelada y validada en IaC; no se
  afirma que se esté recibiendo en AWS (sin cuenta ni apply). `terraform test` aserta ambos
  selectores y la exclusión del bucket; la key policy existente sigue intacta.

## Bucket forense dedicado (A3)

- `aws_s3_bucket.forensic` (`fleetsec-staging-forensic`): versionado `Enabled`, Object Lock
  `COMPLIANCE` con retención por defecto `forensic_bucket_retention_days` (variable validada: entero
  entre 1 y 36500 días; máximo documentado de AWS Object Lock de 100 años/36500 días:
  `https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html` y
  `https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html#object-lock-managing-retention-limits`),
  SSE-KMS con la CMK `s3` (`bucket_key_enabled = false`), Block Public Access (4 flags),
  ownership `BucketOwnerEnforced`. El valor por defecto 365 días es una **configuración operativa
  configurable, no un periodo legal**.
- Bucket policy: `DenyForensicInsecureTransport` deniega `s3:*` cuando
  `aws:SecureTransport = false`; `DenyForensicVersionDeletion` deniega `s3:DeleteObject` y
  `s3:DeleteObjectVersion` sobre el bucket y sus objetos, bloqueando delete markers y eliminación
  de versiones (fuentes: ejemplo HTTPS-only de S3 y `object-lock-managing.html` sección
  *Managing delete markers with Object Lock*). Sin lifecycle de expiración ni
  `noncurrent_version_expiration`: solo transición a `GLACIER` a 180 días y
  `abort_incomplete_multipart_upload` a 7 días (no elimina versiones completas/bloqueadas).
- Salidas exactas en módulo y `infra/staging`: `forensic_bucket_name` y
  `forensic_bucket_retention_days`. El playbook debe obtenerlas de estos outputs y verificar la
  configuración antes de copiar evidencia.

## RDS PostgreSQL (4b-1)

RDS se crea porque la ficha lo exige; **la aplicación hoy usa SQLite y no consume la credencial de
RDS**. La task definition referencia el ARN del secreto maestro administrado
(`aws_db_instance.main.master_user_secret[0].secret_arn` como `FLEETSEC_DB_CREDENTIALS`) y el rol de
ejecución ECS puede leerlo con condiciones exactas, pero ninguna ruta de aplicación lo usa: la NACL
de data sigue sin reglas (deny all) y el SG de RDS (`aws_security_group.rds`) no tiene reglas de
entrada ni de salida.

- Motor `postgres`, versión `18.7`, grupo de parámetros `postgres18` con `rds.force_ssl=1`,
  `log_connections=1` y `log_statement=ddl`. `log_statement=ddl` es registro mínimo de sentencias, **no**
  auditoría de operaciones: la auditoría completa (`pgAudit`) y el hecho de que las sentencias DDL pueden
  contener datos sensibles quedan como limitación en backlog.
- Clase de instancia `db.m9g.large`: la tabla oficial *Supported DB engines for DB instance classes*
  (`https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.DBInstanceClass.Support.html`)
  lista `db.m9g.large` con *PostgreSQL 13.18 and higher, 14.17 and higher, 15.10 and higher, 16.6 and
  higher, 17.2 and higher, 18.1 and higher* (18.7 incluida), y *Amazon RDS for PostgreSQL updates*
  (`https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-versions.html`)
  confirma *PostgreSQL version 18.7 on Amazon RDS*. Multi-AZ: *Multi-AZ DB instance deployments for
  Amazon RDS* (`https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html`)
  documenta PostgreSQL con la tecnología de failover de Amazon y no restringe la clase de instancia para
  despliegues Multi-AZ DB instance (la restricción por clase documentada es para Multi-AZ DB clusters).
- `multi_az = true`, `publicly_accessible = false`, `storage_encrypted = true` con la CMK `rds`,
  `backup_retention_period = 7`, `deletion_protection = true`, `skip_final_snapshot = false` con snapshot
  final `fleetsec-staging-pg-final`, grupo de subredes solo con las subredes data, `db_subnet_group_name`
  y `parameter_group_name` referenciados por recurso.
- Secreto maestro administrado: `manage_master_user_password = true` y
  `master_user_secret_kms_key_id = aws_kms_key.rds.arn`; `aws_secretsmanager_secret_rotation.rds_master`
  sobre `aws_db_instance.main.master_user_secret[0].secret_arn` con `automatically_after_days = 30` y sin
  `rotation_lambda_arn`. La task definition referencia el ARN exacto
  (`aws_db_instance.main.master_user_secret[0].secret_arn`) en `FLEETSEC_DB_CREDENTIALS`; el rol de
  ejecución recibe `secretsmanager:GetSecretValue` solo sobre ese ARN y `kms:Decrypt` sobre la CMK
  `rds` con `kms:ViaService = secretsmanager.us-east-1.amazonaws.com` y
  `kms:EncryptionContext:SecretARN` igual al ARN exacto del secreto; el rol de tarea no cambia.
- Database Insights en modo Standard: `database_insights_mode = "standard"`,
  `performance_insights_enabled = true`, `performance_insights_kms_key_id = aws_kms_key.rds.arn` y
  retención por defecto de 7 días (`performance_insights_retention_period = 7`). Fuente: *Turning on the
  Standard mode of Database Insights for Amazon RDS*
  (`https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DatabaseInsights.TurningOnStandard.html`):
  `--database-insights-mode standard` + Performance Insights con retención de al menos 7 días y KMS key
  para cifrar los datos de Performance Insights. Verificado contra `hashicorp/aws = 6.75.0` (esquema del
  provider) y con CKV_AWS_353 y CKV_AWS_354 pasando sin skip.
- Resto de atributos que Checkov exige, corregidos sin skip: IAM database authentication
  (`CKV_AWS_161`), exportación de logs `postgresql` (`CKV_AWS_129`), monitoreo mejorado con intervalo de
  60 s y rol `fleetsec-staging-rds-monitoring` con `AmazonRDSEnhancedMonitoringRole` (`CKV_AWS_118`),
  upgrades menores automáticos (`CKV_AWS_226`), CA `rds-ca-rsa2048-g1` (`CKV_AWS_211`), snapshot con tags
  (`copy_tags_to_snapshot`). Log group `/aws/rds/instance/fleetsec-staging-pg/postgresql` con retención de
  365 días y cifrado con la CMK `logs`.
- Rol de monitoreo mejorado (`aws_iam_role.rds_monitoring`): trust policy con `Principal Service`
  exactamente `monitoring.rds.amazonaws.com` (no `rds.amazonaws.com`), `Action sts:AssumeRole`,
  `StringEquals aws:SourceAccount = <cuenta>` y `ArnEquals aws:SourceArn =
  arn:aws:rds:us-east-1:<cuenta>:db:fleetsec-staging-pg` (ARN completo de la instancia, misma
  cuenta). Fuente: *Amazon RDS User Guide — Setting up and enabling Enhanced Monitoring → Protecting
  against the confused deputy problem*
  (`https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.Enabling.html#USER_Monitoring.OS.confused-deputy`):
  documenta el principal confiable `monitoring.rds.amazonaws.com` y recomienda `aws:SourceArn` con el
  ARN completo del recurso (`arn:aws:rds:<region>:<cuenta>:db:<dbname>`) y `aws:SourceAccount` con
  la misma cuenta. `rds_log_group_and_monitoring_role` en `security_baseline.tftest.hcl` aserta el
  principal, los operadores `StringEquals`/`ArnEquals` y los valores exactos de ambas condiciones.
- CMK `rds`: rotación anual y key policy con una sola declaración `KeyAdministration4b`
  (`Principal` raíz de la cuenta, `Action kms:*`, `Resource "*"`, sin `Principal AWS "*"`).
  **No requiere cambio de key policy para el secreto maestro gestionado por RDS:** la guía oficial
  *Password management with Amazon RDS and AWS Secrets Manager* (consultada el 2026-12-31,
  `https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html`) exige al
  principal que crea/modifica/restaura `kms:DescribeKey`, `secretsmanager:CreateSecret`,
  `secretsmanager:TagResource` y, para la CMK, `kms:Decrypt`, `kms:GenerateDataKey` y
  `kms:CreateGrant` en sus políticas IAM; no exige una declaración del principal de servicio
  `rds.amazonaws.com` en la key policy. La key policy raíz con `kms:*` delega en IAM (AWS KMS
  Developer Guide, *Default key policy*,
  `https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html`), por lo que se
  mantiene sin cambios. La restricción efectiva de lectura del secreto por la tarea está en la
  política IAM del rol de ejecución ECS (`AllowReadRdsMasterSecret` y
  `AllowDecryptRdsMasterSecretCmk`), con las condiciones exactas de Secrets Manager
  (`https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html#security-encryption-authz`).
- Key policy de la CMK `logs`: declaración `AllowCloudWatchLogsRds` propia para el log group de RDS con
  `ArnEquals kms:EncryptionContext:aws:logs:arn` exacto de ese log group (una declaración por log group).
  Fuente: `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html#cmk-permissions-lg`.

## Secretos de la aplicación (4b-1)

Terraform crea `aws_secretsmanager_secret.jwt_signing_key`,
`aws_secretsmanager_secret.auth_account_hmac_key` y `aws_secretsmanager_secret.fleetpay_api_key`
(`fleetsec-staging-jwt-signing-key`, `fleetsec-staging-auth-account-hmac-key` y
`fleetsec-staging-fleetpay-api-key`) cifrados con la CMK `secrets`, **sin valor ni
`aws_secretsmanager_secret_version`**: ningún valor existe en Terraform, en el plan, en el state ni en
Git. Sin versión los secretos no son utilizables; antes de un primer arranque real los valores de
`JWT_SIGNING_KEY`, `AUTH_ACCOUNT_HMAC_KEY` y `FLEETPAY_API_KEY` se cargan fuera de banda con un
procedimiento controlado (paso de aprovisionamiento fuera de Terraform, `docs/secrets-policy.md`) y
nunca entran al repositorio. La task definition referencia `FLEETPAY_API_KEY` al ARN de
`aws_secretsmanager_secret.fleetpay_api_key` y **no se declara que la app consuma FleetPay en AWS**
(la app usa SQLite y no tiene cliente FleetPay desplegado en este baseline).

- CMK `secrets` (creada en el commit de los secretos, su primer consumidor): rotación anual y key
  policy con una sola declaración `KeyAdministration4b` (`Principal` raíz, `Action kms:*`,
  `Resource "*"`, sin `Principal AWS "*"`): política por defecto documentada por AWS KMS que delega
  la administración en IAM y no restringe por sí sola el uso. La restricción efectiva está en la
  política IAM del rol de ejecución ECS (`AllowDecryptAppSecretsCmk`): `kms:Decrypt` con
  `StringEquals kms:ViaService = secretsmanager.us-east-1.amazonaws.com` y
  `kms:EncryptionContext:SecretARN` exactamente los tres secretos de la app (JWT, HMAC y FleetPay;
  el secreto maestro de RDS usa la CMK `rds` con su propia declaración). Fuentes: *AWS KMS Developer Guide — Default key policy*
  (`https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html`) y *Secret
  encryption and decryption in AWS Secrets Manager → Permissions for the KMS key*
  (`https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html#security-encryption-authz`).
  No se mantiene una declaración raíz con `kms:ViaService`: duplicaba `kms:*` y no aplicaba una
  restricción real.
- **Sin rotación automática (aceptación de riesgo documentada, no falso positivo):** rotar
  `AUTH_ACCOUNT_HMAC_KEY` cambia los hashes de cuenta y rotar `JWT_SIGNING_KEY` invalida las sesiones
  activas; la rotación automática requiere soporte de versiones de clave en la aplicación (pendiente en
  backlog). Mientras tanto la rotación es manual, con el procedimiento de `docs/secrets-policy.md`.
  El secreto FleetPay sigue el mismo patrón sin valor/versión y con rotación manual; su carga es un
  paso fuera de Terraform.
- Skip inline `CKV2_AWS_57` en los tres secretos de la app (JWT, HMAC y FleetPay), con razón, fecha,
  responsable y referencia (ver tabla de skips).

## ECR (4b-1)

`aws_ecr_repository.api` (`fleetsec-staging-api`): privado, `image_tag_mutability = "IMMUTABLE"`,
`image_scanning_configuration.scan_on_push = true`, `encryption_configuration` con
`encryption_type = "KMS"` y `kms_key = aws_kms_key.ecr.arn`, `force_delete = false`. Sin tag mutable
`latest`: la task definition usa una etiqueta inmutable (`var.image_tag`, validada distinta de `latest`).

- CMK `ecr` (creada en el commit de ECR, su primer consumidor): rotación anual y key policy con una
  sola declaración `KeyAdministration4b` (`Principal` raíz, `Action kms:*`, `Resource "*"`, sin
  `Principal AWS "*"`): política por defecto documentada por AWS KMS que delega la administración en
  IAM y no restringe por sí sola el uso de la clave. La restricción efectiva (`kms:ViaService
  ecr.<region>.amazonaws.com` y las acciones necesarias) pertenece a las políticas IAM de los
  principales que publican o descargan imágenes; este PR no crea ese principal. Fuentes: *AWS KMS
  Developer Guide — Default key policy*
  (`https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html`) y *Amazon ECR
  User Guide — Encryption at rest → Required IAM permissions when using a customer managed key*
  (`https://docs.aws.amazon.com/AmazonECR/latest/userguide/encryption-at-rest.html#encryption-customer-managed-key`).
  No se mantiene una declaración raíz con `kms:ViaService`: duplicaba `kms:*` y no aplicaba una
  restricción real.

## DynamoDB (4b-1)

`aws_dynamodb_table.rate_limits` (`fleetsec-staging-rate-limits`), tabla del rate limiter compartido de
la API: `billing_mode = "PAY_PER_REQUEST"`, `hash_key = "pk"` con un único atributo `pk` tipo `S`,
TTL en el atributo `ttl`, `point_in_time_recovery.enabled = true`,
`deletion_protection_enabled = true` y `server_side_encryption` con `enabled = true` y
`kms_key_arn = aws_kms_key.dynamodb.arn`. El código (`DynamoDbRateLimitStore`) sólo usa `GetItem`,
`PutItem` y `DeleteItem`, incluidas las escrituras condicionales (`ConditionExpression`).

- CMK `dynamodb` (creada en el commit de DynamoDB, su primer consumidor): rotación anual y key policy
  con dos declaraciones, sin declaración raíz con `kms:ViaService` (habría duplicado `kms:*` sin
  restricción efectiva):
  - `KeyAdministration4b`: `Principal` raíz de la cuenta con `Action kms:*` y `Resource "*"`
    (política por defecto de AWS KMS que delega la administración en IAM).
  - `AllowTaskRoleTableUse`: `Principal` exclusivamente el rol de tarea
    `arn:aws:iam::<cuenta>:role/fleetsec-staging-ecs-task`, `Action` únicamente `kms:Decrypt` (la
    operación criptográfica que DynamoDB usa en nombre del principal que accede a la tabla; sin
    `kms:*` ni permisos de aprovisionamiento o administración para el rol de tarea) y
    `Condition.StringEquals` con `kms:ViaService = dynamodb.us-east-1.amazonaws.com`,
    `kms:EncryptionContext:aws:dynamodb:tableName = fleetsec-staging-rate-limits` y
    `kms:EncryptionContext:aws:dynamodb:subscriberId = <cuenta>`. Fuentes: *Amazon DynamoDB Developer
    Guide — DynamoDB encryption at rest usage notes → Key policy for a customer managed key* y
    *DynamoDB encryption context*
    (`https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html#dynamodb-customer-cmk-policy`
    y `https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html#dynamodb-encryption-context`:
    los dos campos oficiales son `aws:dynamodb:tableName` con el nombre de la tabla y
    `aws:dynamodb:subscriberId` con el ID de la cuenta; el evento `Decrypt` identifica al principal
    que accede a la tabla), y *AWS KMS Developer Guide — Default key policy* y `kms:ViaService`
    (`https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html`,
    `https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-via-service`).

## Endpoints privados y grupos de seguridad (4b-1)

Sin NAT: los endpoints privados cubren la funcionalidad. La NACL de data sigue sin reglas (deny all)
y las subredes app y public mantienen la NACL por defecto de la VPC; el control de acceso lo hacen
los security groups (documentado, no se presenta la NACL por defecto como control).

- **Endpoints de interfaz:** `ecr.api`, `ecr.dkr`, `logs` y `secretsmanager` (`com.amazonaws.us-east-1.*`),
  `vpc_endpoint_type = "Interface"`, `private_dns_enabled = true`, `subnet_ids = aws_subnet.app[*].id`
  y `security_group_ids = [aws_security_group.endpoints.id]`.
- **Endpoints gateway:** `s3` y `dynamodb`, `vpc_endpoint_type = "Gateway"`, asociados **solo** a
  `aws_route_table.app.id` (no a la tabla public ni a la data); sus prefix lists son los únicos
  destinos de salida de prefijos admitidos en el SG de tareas.
- **SG de endpoints (`fleetsec-staging-endpoints`):** sin reglas inline; única regla
  `aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks`: TCP 443 con
  `referenced_security_group_id = aws_security_group.tasks.id`. Sin salida.
- **SG de tareas (`fleetsec-staging-tasks`):** sin reglas de entrada en este PR (la entrada desde el
  ALB nace en el 4b-2). Salida **solo** a referencias a SG (`aws_vpc_security_group_egress_rule.tasks_to_endpoints_https`:
  TCP 443 al SG de endpoints) y a los prefix lists de los gateway endpoints aprobados
  (`tasks_to_s3_gateway` y `tasks_to_dynamodb_gateway`, `prefix_list_id = aws_vpc_endpoint.<s3|dynamodb>.prefix_list_id`,
  TCP 443). Sin `0.0.0.0/0`, sin `::/0` y **sin regla de DNS**: AWS documenta que el tráfico hacia el
  resolver de la VPC (Route 53 Resolver) *no* se puede filtrar con security groups ni network ACLs
  (*Understanding Amazon DNS → Rules and considerations*,
  `https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html`: *"You cannot filter
  traffic to or from the Amazon DNS server using network ACLs or security groups."*). Por eso la
  ausencia de regla de DNS no es un control contra exfiltración y así se documenta.
- **SG de RDS (`fleetsec-staging-rds`):** sin reglas de entrada ni de salida (ver sección RDS).
- **Skip temporal `CKV2_AWS_5` (aprobado, no falso positivo, por secuenciación 4b-1/4b-2):** inline
  exclusivamente dentro de `aws_security_group.tasks`, con el texto exacto aprobado:
  `#checkov:skip=CKV2_AWS_5: Temporary staged IaC exception. The task security group is intentionally unattached in PR 4b-1 because the ECS service is out of scope. PR 4b-2 must attach it through the ECS service network_configuration and remove this exception. Owner: Kevin Avilez. Approved: 2026-12-28.`
  El SG no se adjunta artificialmente a ninguna ENI ni endpoint. **Condición de salida en 4b-2:**
  asociar el SG a `aws_ecs_service` (`network_configuration`), eliminar el skip, `CKV2_AWS_5` pasando
  sin skip y los mismos controles de entrada y salida. **Cumplido en 4b-2a** (ver sección 4b-2a: el
  skip se retiró y Checkov 3.4.17 pasa sin él).

## IAM de ECS (4b-1)

Roles separados `fleetsec-staging-ecs-execution` y `fleetsec-staging-ecs-task`. Ambos confían en
`ecs-tasks.amazonaws.com` con `sts:AssumeRole` y prevención de confused deputy documentada por AWS
(*Amazon ECS task IAM role* → trust policy:
`https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html`):
`StringEquals aws:SourceAccount = <cuenta>` y `ArnLike aws:SourceArn = arn:aws:ecs:us-east-1:<cuenta>:*`
(AWS documenta que no se puede especificar un clúster concreto y se usa el comodín de todos los
clústeres de la cuenta).

- **Rol de ejecución** (`fleetsec-staging-ecs-execution`):
  - `AllowEcrAuthorizationToken`: `ecr:GetAuthorizationToken` con `Resource "*"` como **única
    excepción declarada** de wildcard de recurso en una política IAM de este rol (el permiso no admite
    nivel de recurso; fuente:
    `https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html`,
    *Amazon ECR permissions*). Declarada en `wildcard_exceptions` con `expected_uses = 1`.
  - `AllowEcrRepositoryPull`: `ecr:BatchCheckLayerAvailability`, `ecr:BatchGetImage`,
    `ecr:GetDownloadUrlForLayer` sobre el ARN del repositorio `fleetsec-staging-api`.
  - `AllowEcsTaskLogWrites`: `logs:CreateLogStream`, `logs:PutLogEvents` sobre el log group de la tarea
    y su sufijo de streams (`{ecs_task_log_group_arn}` y `{ecs_task_log_group_arn}:*`, excepción
    `iam-ecs-log-streams` con `expected_uses = 1`).
  - `AllowReadAppSecrets`: `secretsmanager:GetSecretValue` solo sobre los ARN de los tres secretos de
    la app (JWT, HMAC y FleetPay, por referencia a `aws_secretsmanager_secret.*.arn`).
  - `AllowDecryptAppSecretsCmk`: `kms:Decrypt` sobre la CMK `secrets` con `StringEquals
    kms:ViaService = secretsmanager.us-east-1.amazonaws.com` y
    `kms:EncryptionContext:SecretARN` exactamente los ARN de los tres secretos de la app (fuente:
    *Secret encryption and decryption in AWS Secrets Manager → Secrets Manager encryption context*,
    `https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html#security-encryption-encryption-context`).
  - `AllowReadRdsMasterSecret`: `secretsmanager:GetSecretValue` solo sobre el ARN exacto del secreto
    maestro gestionado por RDS (`aws_secretsmanager_secret_rotation.rds_master` usa el mismo ARN).
  - `AllowDecryptRdsMasterSecretCmk`: `kms:Decrypt` sobre la CMK `rds` con `StringEquals
    kms:ViaService = secretsmanager.us-east-1.amazonaws.com` y
    `kms:EncryptionContext:SecretARN` igual al ARN exacto del secreto maestro de RDS.
    El rol de ejecución no tiene permisos sobre otras CMK ni otros secretos; el **rol de tarea
    permanece sin cambios** (solo DynamoDB).
- **Rol de tarea** (`fleetsec-staging-ecs-task`): una sola declaración con `dynamodb:GetItem`,
  `dynamodb:PutItem` y `dynamodb:DeleteItem` sobre el ARN de la tabla (las escrituras condicionales de
  `DynamoDbRateLimitStore` usan `PutItem`/`DeleteItem` con `ConditionExpression`). Nada más: el uso de
  la CMK `dynamodb` desde la tarea se concede en la key policy (`AllowTaskRoleTableUse`) solo al rol
  de tarea, con `Action` exactamente `kms:Decrypt` y `StringEquals` con
  `kms:ViaService = dynamodb.us-east-1.amazonaws.com`,
  `kms:EncryptionContext:aws:dynamodb:tableName = fleetsec-staging-rate-limits` y
  `kms:EncryptionContext:aws:dynamodb:subscriberId = <cuenta>`; sin `kms:*` ni permisos de
  aprovisionamiento o administración para el rol de tarea. Fuente: DynamoDB Developer Guide,
  *DynamoDB encryption at rest usage notes* → *Key policy for a customer managed key* y *DynamoDB
  encryption context*
  (`https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html#dynamodb-customer-cmk-policy`,
  `#dynamodb-encryption-context`).

## ECS: clúster, task definition e imagen (4b-1, sin servicio)

Sin servicio ECS en este PR: el servicio, su `platform_version`, el target group, la entrada desde el ALB,
`TRUSTED_PROXY_NETWORKS`/`FORWARDED_HEADERS_LIMIT` en la task definition y los logs de borde son del 4b-2.

- **Clúster** `fleetsec-staging-cluster`: Container Insights `enabled` (`CKV_AWS_65`),
  `managed_storage_configuration` con `fargate_ephemeral_storage_kms_key_id = aws_kms_key.ecs.arn` y
  bloque `execute_command_configuration` (`logging = "OVERRIDE"`, `kms_key_id = aws_kms_key.ecs.arn`,
  log group `/fleetsec-staging/ecs/exec` cifrado con la CMK `logs`) que existe únicamente porque
  Checkov `CKV_AWS_223`/`CKV_AWS_224` lo exigen sin skip. **ECS Exec queda deshabilitado** (no hay
  servicio en 4b-1; 4b-2 debe crear el servicio con `enable_execute_command = false`, fila B4-12) y
  no es compatible con `readonlyRootFilesystem`: AWS documenta que el agente SSM necesita un sistema
  de archivos de contenedor escribible y que hacer el root filesystem de solo lectura con
  `readonlyRootFilesystem` “isn't supported” (*Amazon ECS Developer Guide — Monitor Amazon ECS
  containers with ECS Exec → Considerations*,
  `https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-exec.html`).
- **CMK `ecs`** (creada en este commit, primer consumidor el clúster/task definition): rotación anual y
  key policy con `KeyAdministration4b` para la raíz de la cuenta y las dos declaraciones oficiales de
  Fargate ephemeral storage (`fargate.amazonaws.com`, `kms:GenerateDataKeyWithoutPlaintext` y
  `kms:CreateGrant` con `StringEquals kms:EncryptionContext:aws:ecs:clusterAccount = <cuenta>` y
  `StringEquals kms:EncryptionContext:aws:ecs:clusterName = fleetsec-staging-cluster`, y
  `ForAllValues:StringEquals kms:GrantOperations = ["Decrypt"]`), sin `Principal AWS "*"`. Fuente:
  *Create an encryption key for Fargate ephemeral storage for Amazon ECS*
  (`https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-create-storage-key.html`).
- **Log groups** `/{prefix}/ecs/app` y `/{prefix}/ecs/exec` cifrados con la CMK `logs` y retención de
  365 días. La key policy de `logs` agrega una declaración por log group con el contexto exacto
  (`AllowCloudWatchLogsEcsApp`, `AllowCloudWatchLogsEcsExec`) y la declaración del rol de ejecución
  (`AllowEcsExecutionRoleLogs`, `kms:ViaService = logs.us-east-1.amazonaws.com` + contexto exacto del
  log group de la tarea).
- **Task definition** `fleetsec-staging-api`: `requires_compatibilities = ["FARGATE"]`,
  `network_mode = "awsvpc"`, `cpu = "512"`, `memory = "1024"`, `runtime_platform` LINUX/X86_64 (la
  imagen que construye `docker/Dockerfile.secure` es linux/amd64), `execution_role_arn` y
  `task_role_arn` separados, volúmenes efímeros Fargate `app-data` y `tmp`, y un contenedor `app`:
  - `readonlyRootFilesystem = true`, `privileged = false`, sin `pidMode` host, puerto 8080;
  - imagen `111122223333.dkr.ecr.us-east-1.amazonaws.com/fleetsec-staging-api:<var.image_tag>` con
    `image_tag` validada distinta de `latest`;
  - `environment`: solo variables reales del código para activar el rate limiter compartido
    (`RATE_LIMIT_STORE=dynamodb`, `DYNAMODB_TABLE=fleetsec-staging-rate-limits`, `AWS_REGION=us-east-1`,
    `FLEETSEC_DB=/app/data/fleetsec.db`); **ninguna** variable del laboratorio local
    (`DYNAMODB_SERVICE_URL`, `*_URL`, `DIAG_ALLOWED_HOSTS`, hosts `*-sim`, etc.);
  - `secrets`: `JWT_SIGNING_KEY`, `AUTH_ACCOUNT_HMAC_KEY` y `FLEETPAY_API_KEY` con `valueFrom` al
    ARN de `aws_secretsmanager_secret.*.arn`, y `FLEETSEC_DB_CREDENTIALS` con `valueFrom` exacto a
    `aws_db_instance.main.master_user_secret[0].secret_arn` (sin valores); la app hoy usa SQLite y
    no consume la credencial de RDS ni FleetPay en AWS;
  - `mountPoints`: `app-data` en `/app/data` (SQLite) y `tmp` en `/tmp` (temporales de .NET), ambos
    escribibles;
  - `logConfiguration` `awslogs` al log group cifrado `/{prefix}/ecs/app`.
- **Dependencia del 4b-2:** el servicio ECS debe usar una plataforma Fargate compatible con la CMK de
  almacenamiento efímero del clúster (Fargate ephemeral storage con customer managed key requiere
  `platform_version` 1.4.0 o posterior; fuente:
  `https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-storage.html` y
  `fargate-create-storage-key.html`). El SG de tareas se adjunta ahí al `aws_ecs_service` y se retira el
  skip `CKV2_AWS_5`. **Cumplido en 4b-2a.**
- **Imagen no root con volúmenes escribibles:** `docker/Dockerfile.secure` crea `/app/data` y `/tmp`
  con `chown "$APP_UID"` y declara `VOLUME ["/app/data", "/tmp"]`. Sin un `VOLUME` que coincida con el
  `containerPath`, ECS/Docker monta el volumen efímero como root 0755 y el usuario de la app no puede
  escribir. La prueba `poc/tests/ecs_task_ephemeral_storage.py` ejecuta la imagen con las mismas
  restricciones de la task definition (raíz de solo lectura, montajes en `/app/data` y `/tmp`, mismo
  usuario no root): verifica `GET /api/v1/health/ready` 200, que SQLite crea la base, que una escritura
  real por la API la reescribe, que el usuario crea/reescribe/borra los archivos auxiliares de SQLite
  (`-journal`, `-wal`, `-shm`) y temporales de `/tmp`, que un reinicio borra y recrea la base, y que la
  raíz es de solo lectura y la base se puede borrar. Evidencia: `evidence/ecs-task-ephemeral-storage.txt`.
- **Limitación de SQLite:** una sola tarea prevista, sin persistencia compartida, datos de la app
  efímeros (se pierden al reiniciar la tarea). La migración de la app a PostgreSQL (RDS ya creado sin
  consumidor) queda en backlog junto con pgAudit y la rotación automática de secretos.

## 4b-2a — Proxies, límite de cuerpo, certificados, ALB y servicio ECS

### Proxies y ADR-0008

- `ForwardedHeadersConfig` mantiene el middleware estándar (`UseForwardedHeaders`), confía solo en
  proxies/redes explícitos y procesa solo `X-Forwarded-For`. `FORWARDED_HEADERS_LIMIT` tiene rango
  válido `[1, 4]` (por defecto 1): un valor 0, 5, -1 o no entero se **rechaza con error** en la
  lectura del entorno y en `ApplyTo` (`InvalidOperationException`), sin `Math.Clamp`. Las pruebas que
  esperaban el recorte se reemplazaron por pruebas de rechazo en ambos puntos y de aceptación de 1 y 4.
- Topología AWS implementada: **CloudFront (4b-2b) → ALB interno → ECS Fargate**. El ALB preserva
  `X-Forwarded-For` (`xff_header_processing_mode = "preserve"`), el SG del ALB acepta solo la prefix
  list gestionada de CloudFront por TCP/443 y el SG de tareas acepta solo el SG del ALB por TCP/8080
  (la frontera la garantiza el SG de tareas; ningún CIDR en reglas). La task definition define
  `TRUSTED_PROXY_NETWORKS` con los CIDR de las subredes `app` y `FORWARDED_HEADERS_LIMIT = 1`, en
  coherencia con ADR-0008. Fuente de la prefix list administrada de CloudFront:
  `https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/locations-of-managed-prefix-lists.html`.

### Límite de cuerpo de 8192 bytes

- `ApiTransportLimits.Configure` fija `KestrelServerOptions.Limits.MaxRequestBodySize = 8192` para
  `FleetSec.Api.Secure` (y mantiene `AddServerHeader = false`). Es una **política propia de Secure**
  (no de `FleetSec.Api.Vulnerable`), alineada con el **valor por defecto de 8 KB de inspección del
  WAF del ALB** (configurable por AWS hasta 64 KB, **no un máximo fijo**), y un **cambio de
  compatibilidad: antes no había límite de tamaño de cuerpo**. No se afirma que el WAF bloquee por
  sí solo cuerpos mayores; el límite de transporte es la política propia de la aplicación. Ningún
  endpoint lo amplía.
- `UseExceptionHandler` conserva el `StatusCode` de `BadHttpRequestException`, de modo que una
  petición mayor al límite recibe `413` sin prometer un cuerpo JSON. La OpenAPI declara el límite
  de 8192 bytes y las respuestas `413` **solo para `FleetSec.Api.Secure`** (igual que el `429`), en
  los endpoints POST (`/api/v1/auth/login`, `/api/v1/telemetry/import`, `/api/v1/users`) y en la
  descripción, sin cambiar la app vulnerable ni los esquemas de seguridad del contrato.
- Prueba en docker compose (`poc/tests/regression_body_limit.py`, imagen `fleetsec-lab-secure`):
  login normal → `200`; cuerpo de 8193 bytes → `413` (el script solo verifica el código de estado).
  Prueba unitaria C# `TransportLimitsTests` verifica el valor 8192 y la ausencia de cabecera `Server`.

### Certificados ACM (sin emisión real)

- Variables obligatorias en módulo y raíz, sin data sources: `hosted_zone_id`
  (`^Z[0-9A-Z]{12,32}$`), `viewer_domain_name` y `origin_domain_name` (DNS en minúsculas, sin
  comodines) y `cloudfront_prefix_list_id` (`^pl-[0-9a-f]{8,32}$`). La raíz no tiene defaults para
  estas variables: el plan offline de CI pasa valores placeholder documentados
  (`Z0123456789ABCDEFGHIJ`, `app.fleetsec.example.test`, `origin.fleetsec.example.test`,
  `pl-0a1b2c3d4e5f67890`); el apply real exige los valores reales.
- `aws_acm_certificate.viewer` y `aws_acm_certificate.origin` son certificados públicos con
  `validation_method = "DNS"` en us-east-1 (región del módulo; CloudFront exige su certificado de
  visor en us-east-1). Cada uno tiene su `aws_route53_record` CNAME de validación en el
  `hosted_zone_id` y su `aws_acm_certificate_validation`; ambos certificados y validaciones usan
  `create_before_destroy = true`. Sin comodines y sin ningún registro DNS hacia el ALB.
- **Emisión real: N/A operativo** (sin cuenta ni credenciales AWS en este PR). Fuentes:
  `https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html` (validación DNS y CNAME).

### ALB y security groups

- `aws_lb.main`: interno, `load_balancer_type = "application"`, en las subredes app,
  `security_groups = [aws_security_group.alb.id]`, `enable_deletion_protection = true`,
  `drop_invalid_header_fields = true`, `xff_header_processing_mode = "preserve"`. Sin access logs
  (ver skip `CKV_AWS_91`).
- `aws_lb_listener.https`: único listener, puerto 443, protocolo HTTPS, `ssl_policy =
  "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`, certificado de origen
  (`aws_acm_certificate_validation.origin.certificate_arn`) y acción forward al target group. No hay
  listener HTTP.
- `aws_lb_target_group.app`: `target_type = "ip"`, `protocol = "HTTP"`, puerto 8080, health check
  `GET /api/v1/health/ready` con matcher `200`. Ese endpoint devuelve **503** cuando el proceso está
  vivo pero no listo (comprobación inicial de readiness incompleta o fallo permanente de una
  operación de DynamoDB), y el ALB retira la tarea de rotación mientras no devuelva 200.
- SG del ALB (`fleetsec-staging-alb`): sin reglas inline; entrada única
  `alb_https_from_cloudfront` TCP/443 con `prefix_list_id = var.cloudfront_prefix_list_id` (sin
  CIDRs); salida única `alb_to_tasks_http` TCP/8080 hacia el SG de tareas. Asociado solo al ALB.
- SG de tareas (`fleetsec-staging-tasks`): sin reglas inline; entrada única `tasks_http_from_alb`
  TCP/8080 desde el SG del ALB. Sus tres salidas existentes (443 al SG de endpoints, 443 a las
  prefix lists de los gateway endpoints S3 y DynamoDB) se conservan. `terraform test` aserta la
  entrada y salida exactas de ambos SGs; la prueba existente que esperaba el SG de tareas sin
  entrada se modificó para asertar la regla nueva (no se borró).
- **Corrección de reglas inline vacías en los SGs (defecto heredado del 4b-1):** la documentación
  del provider `hashicorp/aws` 6.75.0 para `aws_security_group`
  (`https://registry.terraform.io/providers/hashicorp/aws/6.75.0/docs/resources/security_group`)
  prohíbe combinar reglas inline (`ingress`/`egress`) con los recursos separados
  `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` y
  `aws_vpc_security_group_egress_rule`: *"rule conflicts, perpetual differences, and result in
  rules being overwritten"*. Los SGs `alb`, `tasks` y `endpoints` declaraban `ingress = []` y
  `egress = []` además de reglas separadas; en un apply real Terraform eliminaría esas reglas. El
  SG de tareas y el de endpoints arrastraban el defecto desde el 4b-1, y el 4b-2a replicó el mismo
  patrón en el SG del ALB. Se quitaron `ingress = []` y `egress = []` de los tres SGs; la misma
  documentación indica que Terraform elimina la regla de salida por defecto de AWS al crear el SG.
  `aws_security_group.rds` y `aws_default_security_group` no cambian. Los asserts de
  `terraform test` que dependían de esas listas vacías se modificaron (no se borraron) para asertar
  las reglas separadas exactas. El plan real expone `ingress`/`egress` como desconocidos en los
  tres SGs corregidos y el gate los tolera con `require_unset_arguments` (3 tolerancias nuevas).
  Se agregó la invariante genérica `SG_INLINE_WITH_SEPARATE_RULES`: un `aws_security_group` que es
  el `security_group_id` de alguna regla separada no puede configurar `ingress` ni `egress` en
  línea, ni siquiera vacíos; la relación se resuelve por la referencia de cada regla a su SG, no
  por la mera presencia de ambos tipos en el plan. En 4b-2a la invariante estaba detrás del
  interruptor `sg_inline_invariant_enabled` (sólo se aplicaba con la política corregida, para no
  romper fixtures base anteriores a la corrección). **El interruptor se retiró en 4b-2b:** los
  fixtures de `main` ya están corregidos y `SG_INLINE_WITH_SEPARATE_RULES` queda siempre activa; los
  cinco negativos siguen fallando con esa regla exacta.

### Servicio ECS y task definition

- `aws_ecs_service.app`: `launch_type = "FARGATE"`, `desired_count = 1`,
  `platform_version = "LATEST"` (compatible con la CMK de almacenamiento efímero de Fargate, B4-11),
  `enable_execute_command = false` (ECS Exec deshabilitado, B4-12),
  `deployment_maximum_percent = 100`, `deployment_minimum_healthy_percent = 0`,
  `health_check_grace_period_seconds = 60` (presupuesto de arranque para secretos, SQLite y la
  comprobación inicial de readiness), subredes app, `security_groups = [aws_security_group.tasks.id]`,
  `assign_public_ip = false`, `load_balancer` al target group 8080 con `container_name = "app"` y
  `container_port = 8080`.
- La task definition agrega **solo** `TRUSTED_PROXY_NETWORKS` (CIDR de las subredes app calculados
  desde `vpc_cidr`/`az_ids`) y `FORWARDED_HEADERS_LIMIT = 1` al entorno existente. La imagen sigue
  usando `var.image_tag` inmutable (`1.0.0` por defecto, nunca `latest`); el digest definitivo de la
  imagen es **N/A operativo** (no se publica ni despliega en AWS en este PR, B4-19).
- Se **retiró el skip `CKV2_AWS_5`** de `aws_security_group.tasks`: el SG queda adjunto por
  `network_configuration` del servicio y Checkov 3.4.17 pasa sin ese skip. B4-08 cerrado.

### Gate: prefix list de CloudFront

- Nueva regla genérica `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED`: la prefix list de CloudFront
  (`var.cloudfront_prefix_list_id`) **solo** se admite como entrada TCP/443 en el SG del ALB. El
  gate identifica el SG del ALB resolviendo por referencia `aws_lb.security_groups`; admite la
  variable por referencia (`var.cloudfront_prefix_list_id`) o por valor, y rechaza cualquier otro SG,
  dirección (egress), puerto o protocolo.
- Cubre las cuatro formas de declarar reglas con fixtures positivos y negativos:
  `aws_security_group` inline, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` y
  `aws_vpc_security_group_egress_rule` (`cloudfront-prefix-inline-allowed`,
  `cloudfront-prefix-sg-rule-allowed`, `cloudfront-prefix-ingress-rule-allowed`,
  `cloudfront-prefix-egress-rule-non-cloudfront-allowed`; y sus cuatro `*-misuse` negativos con
  `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED`). Los demás contratos de ALB, certificados y servicio ECS se
  asertan en `terraform test`, no en el gate.
- El plan offline real de 4b-2a tenía 97 recursos y el gate quedaba limpio con las tolerancias nuevas de abajo.
- Fixtures propios: **104 variantes** (10 positivas + 94 negativas) más la raíz HCL `port-variable`
  (total 105 casos). Un test falla si alguna regla definida en `terraform_gate.py` no tiene fixture
  negativo que la dispare. Las variantes nuevas de la corrección de SGs cubren PASS para un SG solo
  con reglas separadas, un SG sin reglas y un SG con inline vacío cuyas reglas separadas pertenecen
  a otro SG; y FAIL con `SG_INLINE_WITH_SEPARATE_RULES` para regla separada con `ingress = []`, con
  `egress = []`, con `ingress` en línea poblado, con `egress` en línea poblado y con
  `aws_security_group_rule` e inline vacío.
- Se amplió `SECURITY_FIELDS` con los campos de seguridad de `aws_acm_certificate`,
  `aws_route53_record`, `aws_acm_certificate_validation`, `aws_lb`, `aws_lb_listener`,
  `aws_lb_target_group` y `aws_ecs_service`; cada valor desconocido en el plan se tolera con
  referencia exacta, razón y fuente (24 tolerancias nuevas en `policy.json`, incluidas las tres de
  `ingress`/`egress` desconocidos de los SGs corregidos):

| Dirección (módulo `security_baseline`) | Campos | Referencia exacta | Razón | Fuente |
|---|---|---|---|---|
| `aws_route53_record.viewer_validation` / `origin_validation` | `name`, `type`, `records` | `aws_acm_certificate.<viewer|origin>.domain_validation_options` | valores calculados por ACM al aplicar; el CNAME referencia el certificado del mismo plan | `acm/.../dns-validation.html` (DNS validation) |
| `aws_acm_certificate_validation.viewer` / `origin` | `certificate_arn` | `aws_acm_certificate.<viewer|origin>.arn` | ARN del certificado calculado al aplicar | `acm/.../dns-validation.html` (DNS validation) |
| `aws_acm_certificate_validation.viewer` / `origin` | `validation_record_fqdns` | `aws_route53_record.<viewer|origin>_validation.fqdn` | FQDN calculado del registro CNAME del mismo plan | `acm/.../dns-validation.html` (DNS validation) |
| `aws_lb.main` | `security_groups` | `aws_security_group.alb.id` | ID del SG calculado al aplicar | `application-load-balancers.html` (Security groups) |
| `aws_lb.main` | `subnets` | `aws_subnet.app` | IDs de subred app calculados al aplicar | `application-load-balancers.html` (Load balancer attributes) |
| `aws_lb_listener.https` | `load_balancer_arn` | `aws_lb.main.arn` | ARN del ALB calculado al aplicar | `load-balancer-listeners.html` (HTTPS listeners) |
| `aws_lb_listener.https` | `certificate_arn` | `aws_acm_certificate_validation.origin.certificate_arn` | ARN del certificado validado calculado al aplicar | `load-balancer-listeners.html` (HTTPS listeners) |
| `aws_lb_listener.https` | `default_action` | `aws_lb_target_group.app.arn` | ARN del target group calculado al aplicar | `load-balancer-listeners.html` (HTTPS listeners) |
| `aws_lb_target_group.app` | `vpc_id` | `aws_vpc.main.id` | ID de VPC calculado al aplicar | `load-balancer-target-groups.html` (Target group basics) |
| `aws_ecs_service.app` | `cluster` | `aws_ecs_cluster.main.id` | ID del clúster calculado al aplicar | `AmazonECS/.../service_definition_parameters.html` (Service definition parameters) |
| `aws_ecs_service.app` | `task_definition` | `aws_ecs_task_definition.app.arn` | ARN de la task definition calculado al aplicar | idem |
| `aws_ecs_service.app` | `network_configuration` | `aws_subnet.app`, `aws_security_group.tasks.id` | IDs de subred y SG calculados al aplicar | idem |
| `aws_ecs_service.app` | `load_balancer` | `aws_lb_target_group.app.arn` | ARN del target group calculado al aplicar | idem |
| `aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront` | `security_group_id` | `aws_security_group.alb.id` | ID del SG calculado al aplicar | `vpc/.../security-group-rules.html` (Referencing security groups) |
| `aws_vpc_security_group_egress_rule.alb_to_tasks_http` | `security_group_id`, `referenced_security_group_id` | `aws_security_group.alb.id`, `aws_security_group.tasks.id` | IDs de SG calculados al aplicar | idem |
| `aws_vpc_security_group_ingress_rule.tasks_http_from_alb` | `security_group_id`, `referenced_security_group_id` | `aws_security_group.tasks.id`, `aws_security_group.alb.id` | IDs de SG calculados al aplicar | idem |
| `aws_security_group.alb`, `aws_security_group.endpoints`, `aws_security_group.tasks` | `ingress`, `egress` | argumentos ausentes (`require_unset_arguments`) | el SG omite reglas inline para no chocar con las reglas separadas; el provider calcula las listas vacías | `hashicorp/aws` 6.75.0 `aws_security_group` (`docs/resources/security_group`) |

Las URLs completas de cada fuente están en `policy.json` (`tolerated_unknowns[].source`).
`policy_source` del reporte pasa a `base-trusted-with-candidate-additions` porque estas 24
tolerancias son adiciones estrictas del candidato; no se modifica ni elimina ninguna entrada base.

### Evaluador y procedencia del gate

- En CI la base (main) ya contiene `.github/security/gate_policy.py`, por lo que el job `terraform`
  ejecuta la copia base (`.security-config/.github/security/gate_policy.py`) y registra
  `gate_policy_source=base`; `head-bootstrap` queda solo para un bootstrap sin `gate_policy.py` en la
  base.
- El evaluador confiable (`evaluate_core.validate_trusted_report`, usado por
  `policy_evaluator.py`, `publish_policy.py`, `publish_critical_issues.py` y
  `publish_medium_issues.py`) recibe el árbol de seguridad confiable como `security_dir`
  obligatorio sin valor por defecto; si no es un directorio existente, rechaza el reporte (falla
  cerrada). Todos los llamadores pasan el directorio de seguridad confiable. Además, si ese árbol
  contiene `gate_policy.py`, rechaza cualquier reporte `terraform-gate` cuyo `gate_policy_source` no
  sea `base`. La condición se evalúa contra el árbol, no contra la metadata del reporte. Pruebas:
  negativas `base-trusted` con `gate_policy_source=head-bootstrap` y `head-candidate`, positiva con
  `gate_policy_source=base`, y negativa de directorio inexistente.
- **R-07/B4-05 sigue abierto:** `gate_policy_source` y `policy_source` son metadata del reporte;
  `terraform_gate.py`, `trusted_config.py`, el workflow (`pull_request`) y la selección de código
  siguen ejecutándose desde el PR. La verificación técnica de procedencia de todo el pipeline no se
  cierra en este PR.

## Excepciones a wildcards (lista explícita en `.github/security/policy.json` → `terraform_gate.wildcard_exceptions`)

Toda `Action` o `Resource` con `*`/`?` en una policy del plan debe coincidir con una entrada
(tipo de recurso, `policy_kind`, `Sid`, `Effect`, acciones, recursos y condiciones), y cada entrada
declara `expected_uses`. Una excepción no usada o usada de más falla. Desde la ronda de corrección,
los valores de recursos y condiciones son plantillas que el gate expande con los valores del propio
plan (`account_id`, región, partición, `name_prefix` y ARNs que construye el módulo); partición,
servicio, región, cuenta y tipo de recurso se comparan exactamente y la correspondencia entre
recursos y patrones es uno a uno e independiente del orden. En las key policies el valor exacto
`Resource: "*"` no se trata como wildcard porque identifica exclusivamente la KMS key a la que está
adjunta la policy (AWS KMS Developer Guide, *Creating a key policy → Elements in a key policy*,
`https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`);
sí se tratan como wildcard los `Resource` con `*`/`?` que no sean `"*"` exacto y todas las
`Action` con `*`/`?` (incluidos `kms:*` y `GenerateDataKey*`). En políticas IAM, de S3 y de confianza,
`Resource: "*"` sigue requiriendo una excepción documentada. `Principal: "*"` sigue bloqueado en
todas las policies en declaraciones `Allow` (y en cualquier declaración de key policy). Por eso se
eliminaron las excepciones que existían sólo por `Resource: "*"` en key policies; quedan las
siguientes, todas por `Action` o `Resource` con wildcard real o por `Resource: "*"` de una política
IAM:

| Id | Dónde | Wildcard admitido | Condiciones | Fuente |
|---|---|---|---|---|
| `kms-key-administration` | key policy, `Sid: KeyAdministration` (CMK `s3` y `logs` del 4a) | `Action: kms:*` (el `Resource: "*"` es semántica de key policy, no wildcard) | ninguna (Principal raíz de cuenta) | `encrypt-log-data-kms.html#cmk-permissions-lg` |
| `kms-key-administration-4b` | key policy, `Sid: KeyAdministration4b` (CMK `rds`, `secrets`, `ecr`, `dynamodb`, `ecs` del 4b-1) | `Action: kms:*`, `expected_uses = 5` (el `Resource: "*"` es semántica de key policy, no wildcard) | ninguna (Principal raíz de cuenta) | `key-policy-overview.html#key-policy-elements` |
| `kms-key-administration-4c` | key policy, `Sid: KeyAdministration4c` (CMK `alerts` del 4c) | `Action: kms:*`, `expected_uses = 1` (el `Resource: "*"` es semántica de key policy, no wildcard) | ninguna (Principal raíz de cuenta) | `key-policy-overview.html#key-policy-elements` |
| `s3-deny-insecure-transport` | bucket policy, `DenyInsecureTransport` (`Effect: Deny`) | `Action: s3:*` y recursos `bucket`/`bucket/*` | `Bool aws:SecureTransport = false` | `example-bucket-policies.html#example-bucket-policies-use-case-HTTP-HTTPS-1` |
| `s3-cloudtrail-write` | bucket policy, `AWSCloudTrailWrite` | `Resource: arn:aws:s3:::<bucket>/AWSLogs/<cuenta>/*` | `s3:x-amz-acl`, `aws:SourceArn` | `create-s3-bucket-policy-for-cloudtrail.html` |
| `s3-vended-logs-delivery-write` | bucket policy, `AWSLogDeliveryWrite` | `Resource: arn:aws:s3:::<bucket>/AWSLogs/<cuenta>/*` | `s3:x-amz-acl`, `aws:SourceAccount`, `ArnLike aws:SourceArn` | `flow-logs-s3-permissions.html` |
| `iam-flow-logs-log-streams` | rol de Flow Logs, `AllowLogStreamWrites` | `Resource: <log-group>:*` | ninguna | `flow-logs-iam-role.html` |
| `iam-flow-logs-describe-groups` | rol de Flow Logs, `AllowDescribeLogGroups` | `Resource: "*"` en política IAM | ninguna (`logs:DescribeLogGroups` no admite recurso) | `flow-logs-iam-role.html` |
| `iam-ecs-ecr-authorization-token` | rol de ejecución ECS, `AllowEcrAuthorizationToken` | `Resource: "*"` en política IAM para `ecr:GetAuthorizationToken` | ninguna (`ecr:GetAuthorizationToken` no admite recurso) | `task_execution_IAM_role.html` |
| `iam-ecs-log-streams` | rol de ejecución ECS, `AllowEcsTaskLogWrites` | `Resource: <log-group-ecs-app>:*` en política IAM | ninguna (streams del log group de la tarea) | `task_execution_IAM_role.html` |

Además de `Resource: "*"` en key policies (semántica de KMS, documentada aparte y no un patrón de
ARN), los únicos patrones de ARN con wildcard admitidos en condiciones son tres, y solo se aceptan si
la **declaración completa** coincide con su contexto oficial (Effect, Principal, Action, Resource y
Condition; el `Sid` es una etiqueta y no se valida). Las condiciones deben ser exactamente las
documentadas: mismos operadores y claves, sin claves extra y con un solo valor en
`aws:SourceAccount`, igual a la cuenta del plan:

1. **`vpc-flow-log/*`** (región y cuenta del plan), solo en la trust policy de `aws_iam_role`, con
   `Effect: Allow`, `Principal Service` exactamente `vpc-flow-logs.amazonaws.com`, `Action`
   exactamente `sts:AssumeRole`, sin `Resource`, el patrón en `ArnLike aws:SourceArn` y
   `StringEquals aws:SourceAccount` = cuenta del plan. Fuente:
   `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html`.
2. **`arn:aws:ecs:<región>:<cuenta>:*`** (región y cuenta del plan), solo en la trust policy de un
   rol ECS (`aws_iam_role`, `policy_kind = trust_policy`), con `Effect: Allow`, `Principal Service`
   exactamente `ecs-tasks.amazonaws.com`, `Action` exactamente `sts:AssumeRole`, sin `Resource`,
   `StringEquals aws:SourceAccount` = cuenta del plan y `ArnLike aws:SourceArn` = ese patrón; se
   valida en `validate_condition_arns` y cualquier principal, acción, cuenta o ARN distinto en la
   trust policy de ECS falla con `ECS_TRUST_POLICY`. AWS documenta que no se puede usar un clúster
   específico y se usa el comodín de todos los clústeres de la cuenta. Fuente:
   `https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html`.
3. **`arn:aws:logs:<región>:<cuenta>:*`** (región y cuenta del plan), solo en `ArnLike
   aws:SourceArn` de declaraciones `Allow` con `Principal Service` exactamente
   `delivery.logs.amazonaws.com` y `StringEquals aws:SourceAccount` = cuenta del plan, en dos
   contextos:
   - **Key policy:** acciones dentro del conjunto publicado por AWS para la entrega de CloudWatch
     Logs a S3 cifrado (`kms:Encrypt`, `kms:Decrypt`, `kms:ReEncrypt*`, `kms:GenerateDataKey*`,
     `kms:DescribeKey`), aceptando su forma explícita (`kms:ReEncryptFrom`, `kms:ReEncryptTo`,
     `kms:GenerateDataKey`, `kms:GenerateDataKeyWithoutPlaintext` y las variantes `GenerateDataKeyPair*`),
     y `Resource: "*"` solo por ser key policy. Fuente por acción: Amazon CloudWatch Logs User Guide,
     *Logs sent to Amazon S3 → Amazon S3 bucket server-side encryption*,
     `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html#AWS-logs-SSE-KMS-S3`
     (`kms:Encrypt`, `kms:Decrypt`, `kms:ReEncrypt*`, `kms:GenerateDataKey*`, `kms:DescribeKey`; las
     formas explícitas son la expansión de esos dos wildcards).
   - **Bucket policy:** `s3:GetBucketAcl` y `s3:ListBucket` sobre el ARN exacto del bucket, o
     `s3:PutObject` sobre `<bucket>/AWSLogs/<cuenta del plan>/*` con
     `StringEquals s3:x-amz-acl = bucket-owner-full-control`; en ambos casos sin condiciones extra.
     Fuentes por acción: Amazon VPC User Guide, *Amazon S3 bucket permissions for flow logs*,
     `https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html`
     (`s3:GetBucketAcl`, `s3:PutObject`), y Amazon CloudWatch Logs User Guide, *Logs sent to Amazon
     S3* (`AWSLogDeliveryAclCheck`, `AWSLogDeliveryWrite` y la nota que documenta `s3:ListBucket`:
     *"you must grant the `s3:ListBucket` permission to `delivery.logs.amazonaws.com` ... update the
     `AWSLogDeliveryAclCheck` to be `"Action": ["s3:GetBucketAcl", "s3:ListBucket"]`"*),
     `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-S3.html`.

Todas las acciones que usa el módulo aparecen en esas fuentes; `s3:ListBucket` está en la nota de
CloudWatch Logs (*Logs sent to Amazon S3*) y no en la página de permisos de bucket de VPC, por lo que
se conserva con esa fuente. Cualquier acción, principal, recurso o condición distinta, y fuera de
esos contextos cualquiera de los dos patrones, es un hallazgo (`FLOW_LOGS_TRUST_POLICY` para
`vpc-flow-log/*`; `ARN_WILDCARD_NOT_ALLOWED` para `arn:aws:logs:<región>:<cuenta>:*` o cualquier otro
wildcard en condiciones).

### Elementos `Not*` y forma de `Statement`

El analizador revisa todas las políticas del plan (IAM de identidad, trust, bucket y key policy)
con estas reglas:

- `Allow` con `NotAction` falla con `NOT_ACTION_NOT_ALLOWED`; `Allow` con `NotResource` falla con
  `NOT_RESOURCE_NOT_ALLOWED`.
- `Allow` con `NotPrincipal` se rechaza como política no válida (`POLICY_UNPARSEABLE`): AWS solo
  admite `NotPrincipal` con `Effect: Deny` (IAM User Guide, *AWS JSON policy elements: NotPrincipal*,
  `https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html`).
- `Deny` con `NotAction` o `NotResource` se admite.
- `Deny` con `NotPrincipal` se admite solo en `bucket_policy` (política de recursos de S3 documentada
  como compatible); en políticas IAM de identidad, trust policies de rol y key policies de KMS falla
  con `NOT_PRINCIPAL_NOT_ALLOWED`. La guía de IAM documenta que `NotPrincipal` no se usa en políticas
  de identidad ni en trust policies de rol y solo está soportado en políticas de recursos de algunos
  servicios (`https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html`).
- `Action` junto con `NotAction`, `Resource` junto con `NotResource`, o `Principal` junto con
  `NotPrincipal` en la misma declaración falla con `POLICY_UNPARSEABLE` (elementos mutuamente
  excluyentes, IAM User Guide, *IAM JSON policy element reference*,
  `https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html`).
- `Statement` debe ser un objeto o una lista no vacía de objetos. Una lista vacía, un `Statement` que
  no sea objeto/lista, o cualquier elemento que no sea objeto dentro de la lista produce
  `POLICY_UNPARSEABLE`; el elemento inválido nunca se omite aunque las demás declaraciones sean
  válidas.

El `Deny` de TLS usa `Principal "*"` (no `NotPrincipal`), permitido por el gate solo en declaraciones
`Deny`; en un `Allow` un principal wildcard falla con `WILDCARD_PRINCIPAL` y en una key policy con
`KEY_POLICY_WILDCARD_PRINCIPAL`.

## Valores desconocidos tolerados (lista explícita en `terraform_gate.tolerated_unknowns`)

| Dirección | Campos | Predicado que exige el gate | Razón |
|---|---|---|---|
| `module.security_baseline.aws_cloudtrail.main` | `kms_key_id` | referencia `aws_kms_key.s3.arn` | ARN de CMK calculado; creado en el mismo plan |
| `module.security_baseline.aws_cloudwatch_log_group.flow_logs` | `kms_key_id` | referencia `aws_kms_key.logs.arn` | idem |
| `module.security_baseline.aws_s3_bucket_server_side_encryption_configuration.logs` | `rule` | referencia `aws_kms_key.s3.arn` | `kms_master_key_id` calculado; regla ligada a la CMK del módulo |
| `module.security_baseline.aws_default_security_group.default` | `ingress`, `egress` | `ingress`/`egress` ausentes de la configuración | el provider calcula las reglas; Terraform las elimina todas cuando no se declara bloque |
| `module.security_baseline.aws_network_acl.data` | `ingress`, `egress` | `ingress`/`egress` ausentes de la configuración | NACL de data sin reglas (deny all) |
| `module.security_baseline.aws_iam_role.flow_logs` | `managed_policy_arns` | `managed_policy_arns` ausente de la configuración | sin políticas administradas adjuntas |

Además de las tolerancias del 4a, el 4b-1 agrega solo valores desconocidos con referencia exacta al
recurso que los produce (sin referencias abiertas): CMK `rds`/`secrets`/`ecr`/`dynamodb`/`logs` en RDS,
sus secretos, log groups, repositorio ECR y tabla DynamoDB; `vpc_security_group_ids`,
`monitoring_role_arn` y `subnet_ids` de RDS/db subnet group hacia sus recursos del mismo plan;
`secret_id` de la rotación hacia `aws_db_instance.main.master_user_secret[0].secret_arn`; y, en las
reglas de SG sueltas, `security_group_id`, `referenced_security_group_id` y `prefix_list_id` hacia el SG
o el `prefix_list_id` exactos del gateway endpoint. `managed_policy_arns` ausente en los roles de
monitoreo de RDS y de ECS (políticas adjuntas o inline por recursos propios). La política
`ecs_execution_secrets` es desconocida en el plan porque contiene los ARN calculados de los
secretos y de las CMK `secrets`/`rds`, y se tolera con la referencia exacta base a
`aws_secretsmanager_secret.jwt_signing_key.arn`, `aws_secretsmanager_secret.auth_account_hmac_key.arn`
y `aws_kms_key.secrets.arn` (la política incluye además `fleetpay_api_key` y el secreto maestro de
RDS con su CMK, asertados por `terraform test`). En la task definition, `execution_role_arn`,
`task_role_arn` y `container_definitions` se toleran con la referencia exacta a
`aws_iam_role.ecs_execution.arn`, `aws_iam_role.ecs_task.arn` y los secretos de la app; los log
groups de ECS con `aws_kms_key.logs.arn`. La corrección final agrega dos tolerancias estrictas
nuevas (`aws_secretsmanager_secret.fleetpay_api_key.kms_key_id` y
`aws_s3_bucket_server_side_encryption_configuration.forensic.rule`) y dos excepciones de wildcard
del bucket forense (`s3-forensic-deny-insecure-transport` y `s3-forensic-deny-version-deletion`).

El 4b-2b agrega solo dos tolerancias nuevas, ambas de `kms_key_id` en los log groups de WAF
(`aws_cloudwatch_log_group.waf_cloudfront` y `aws_cloudwatch_log_group.waf_alb`) con referencia
exacta a `aws_kms_key.logs.arn`, razón y fuente (tabla en la sección 4b-2b); el plan real queda
limpio con 109 recursos.

Cualquier otro valor de seguridad desconocido (`after_unknown`) falla con `UNKNOWN_SECURITY_VALUE`.

## 4b-2b — CloudFront y WAF del borde

Todo en us-east-1 (región fija del módulo): el ALB, ambos web ACL, el certificado del visor y los
dos log groups de WAF. Sin cuenta AWS ni apply: lo verificable sin cuenta está en esta sección y al
final.

### CloudFront hacia el ALB interno (VPC origin)

- **`aws_cloudfront_vpc_origin.alb`** apunta al ALB interno (`arn = aws_lb.main.arn`),
  `origin_protocol_policy = "https-only"`, `https_port = 443` y `origin_ssl_protocols`
  `["TLSv1.2"]`. El recurso del provider exige `http_port` (registro del provider
  `aws_cloudfront_vpc_origin`, `vpc_origin_endpoint_config`: `http_port` *Required*,
  `https://registry.terraform.io/providers/hashicorp/aws/6.75.0/docs/resources/cloudfront_vpc_origin`);
  se declara `http_port = 80` para satisfacer el esquema y **no abre el puerto 80**: la política de
  protocolo es `https-only`, el ALB no tiene listener HTTP y su SG solo acepta TCP/443 desde la
  prefix list de CloudFront.
- **`aws_cloudfront_distribution.main`**:
  - `aliases = [var.viewer_domain_name]`; `enabled = true`; `is_ipv6_enabled = false` (el IP set de
    excepciones geográficas es IPv4; documentado); `web_acl_id = aws_wafv2_web_acl.cloudfront.arn`.
  - Un solo `origin` (`origin_id = "alb"`), `domain_name = var.origin_domain_name` (cubierto por el
    certificado del listener HTTPS del ALB) y `vpc_origin_config.vpc_origin_id =
    aws_cloudfront_vpc_origin.alb.id`.
  - `viewer_certificate` con `acm_certificate_arn = aws_acm_certificate_validation.viewer.certificate_arn`,
    `ssl_support_method = "sni-only"` y `minimum_protocol_version = "TLSv1.2_2025"`
    (`https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html`).
  - `default_cache_behavior`: `viewer_protocol_policy = "redirect-to-https"`; `allowed_methods` los
    siete métodos (`DELETE`, `GET`, `HEAD`, `OPTIONS`, `PATCH`, `POST`, `PUT`; incluye `OPTIONS`
    para el preflight) y `cached_methods = ["GET", "HEAD"]`; `cache_policy_id =
    "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"` (CachingDisabled) y `origin_request_policy_id =
    "b689b0a8-53d0-40ab-baf2-68738e2966ac"` (AllViewerExceptHostHeader), por ID constante y sin data
    sources. Fuentes oficiales de los IDs: *Use managed cache policies*
    (`https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html`,
    CachingDisabled) y *Use managed origin request policies*
    (`https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html`,
    AllViewerExceptHostHeader).
  - **Con la caché desactivada, AllViewerExceptHostHeader reenvía `Authorization`, `Origin` y los
    encabezados de preflight** (`Access-Control-Request-Method` / `Access-Control-Request-Headers`
    y demás headers del visor): la política incluye todos los headers del visor **excepto** `Host`,
    todas las cookies y todas las query strings, y añade los headers de CloudFront de protocolo,
    versión HTTP, TLS y ubicación del visor. **CloudFront envía como `Host` el nombre del origen**:
    la misma fuente oficial indica que al quitar el `Host` del visor CloudFront agrega un nuevo
    `Host` con el dominio del origen. **Esa política es amplia**: reenvía todos los headers, cookies
    y query strings del visor, y **el WAF no impide que lleguen al origen**. Es una **decisión de
    diseño** de esta pareja de políticas administradas (no una limitación de AWS), documentada en
    B4-20 de `docs/security-pipeline.md`.
  - `restrictions.geo_restriction` declarada explícitamente con `restriction_type = "none"`: la
    geolocalización se aplica en la web ACL de CloudFront para poder admitir excepciones temporales
    por IP.
- **`aws_route53_record.viewer_alias`**: único registro de la distribución, alias `A` (sin `AAAA`)
  de `viewer_domain_name` hacia la distribución en `hosted_zone_id`, con
  `evaluate_target_health = false`. **Ningún registro DNS hacia el ALB ni para `origin_domain_name`**
  (los únicos otros registros son los CNAME de validación ACM).

### Web ACL de CloudFront (scope `CLOUDFRONT`)

`aws_wafv2_web_acl.cloudfront`, `default_action` allow, `visibility_config` por web ACL y por regla
con métricas y sampled requests habilitados. **Todas las reglas van inline dentro de
`aws_wafv2_web_acl`** (no `aws_wafv2_web_acl_rule`): se acepta la limitación conocida del provider
con reglas en línea y las prioridades son explícitas y probadas en `terraform test`. En orden:

- **a) Geo (prioridad 1, `geo-block`, acción BLOCK):** `and_statement` de
  `not_statement(geo_match_statement country_codes = ["CO", "PE", "US"])` y
  `not_statement(ip_set_reference_statement arn = aws_wafv2_ip_set.geo_exceptions.arn)`. Bloquea si
  la petición no viene de CO, PE o US **y** su IP no está en el IP set de excepciones.
- **b) Rate limit (prioridad 2, `login-rate-limit`, acción BLOCK):** `rate_based_statement` con
  `limit = 1000`, `evaluation_window_sec = 300` y `aggregate_key_type = "IP"`; `scope_down_statement`
  con `and_statement` de `byte_match_statement` `POST` sobre `method` y `/api/v1/auth/login` sobre
  `uri_path`, ambos `positional_constraint = "EXACTLY"` y `text_transformation NONE`.
- **c) `AWSManagedRulesSQLiRuleSet Version_2.7` (prioridad 3, `managed-sqli`):** `override_action {
  none {} }` y override a BLOCK, regla por regla, de las cuatro reglas `Count` de esa versión:
  `SQLiMultibyteEscapeBypass_URIPATH`, `SQLiMultibyteEscapeBypass_QUERYARGUMENTS`,
  `SQLiMultibyteEscapeBypass_BODY` y `SQLiMultibyteEscapeBypass_HEADER`. Versión fijada y lista de
  reglas `Count` según *Use-case specific rule groups* (SQL database managed rule group)
  (`https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-use-case.html`) y
  *AWS Managed Rules changelog* (versión estática 2.7, 2026-12-17)
  (`https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-changelog.html`).
- **d) `AWSManagedRulesKnownBadInputsRuleSet Version_1.30` (prioridad 4,
  `managed-known-bad-inputs`):** `override_action { none {} }` y override a BLOCK, regla por regla
  (sin override global), de sus ocho reglas `Count`: `ApacheMod_HTTP2`, `Java4Shell_BODY`,
  `Java4Shell_QUERYARGUMENTS`, `Java4Shell_HEADER`, `Java4Shell_AUTHORIZATION_HEADER`,
  `Ruby2Shell_METHODOVERRIDE_HEADER`, `Ruby2Shell_MethodOverride_BODY` y
  `Ruby2Shell_MULTIPARTMETHOD`. Fuentes: *Baseline rule groups* (Known bad inputs managed rule
  group) (`https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html`)
  y el *changelog* (versión estática 1.30, 2026-12-17).
- **e) `AWSManagedRulesCommonRuleSet Version_1.24` (prioridad 5, `managed-common-rule-set`):**
  `override_action { none {} }` y **sin overrides**: todas las reglas vienen en Block y ninguna pasa
  a COUNT porque ninguna bloquea una petición legítima del contrato OpenAPI con ruta y parámetro
  concretos (revisión por regla abajo). `SizeRestrictions_BODY` y `NoUserAgent_HEADER` siempre en
  BLOCK. Versión y acciones por regla según *Baseline rule groups* (Core rule set managed rule
  group) y el *changelog* (versión estática 1.24, 2026-12-17).

Tabla por regla de `AWSManagedRulesCommonRuleSet Version_1.24` (acción y justificación; todas en
BLOCK, sin override):

| Regla | Acción | Justificación |
|---|---|---|
| `NoUserAgent_HEADER` | BLOCK | Obligatoria en BLOCK; un cliente legítimo del contrato envía `User-Agent`. |
| `UserAgent_BadBots_HEADER` | BLOCK | Firmas de bots (p. ej. `nessus`, `nmap`); ningún cliente legítimo las envía. |
| `SizeRestrictions_QUERYSTRING` | BLOCK | Los query args del contrato (`plate`, `next`, `file`, `url`) son cortos; >2048 bytes no es legítimo. |
| `SizeRestrictions_Cookie_HEADER` | BLOCK | Una cookie >10.240 bytes no es legítima para esta API. |
| `SizeRestrictions_BODY` | BLOCK | Obligatoria en BLOCK; coincide con el límite Kestrel de 8192 bytes (413). |
| `SizeRestrictions_URIPATH` | BLOCK | Las rutas del contrato son fijas y cortas; >1024 bytes no es legítimo. |
| `EC2MetaDataSSRF_BODY` | BLOCK | Ningún cuerpo del contrato lleva la dirección de metadatos EC2. |
| `EC2MetaDataSSRF_COOKIE` | BLOCK | Ninguna cookie del contrato lleva la dirección de metadatos EC2. |
| `EC2MetaDataSSRF_URIPATH` | BLOCK | Las rutas del contrato no llevan la dirección de metadatos EC2. |
| `EC2MetaDataSSRF_QUERYARGUMENTS` | BLOCK | `/api/v1/diagnostics/fetch?url=` rechaza literales IP y solo admite el host allowlisted `diag-sim`; la dirección de metadatos no es legítima. |
| `GenericLFI_QUERYARGUMENTS` | BLOCK | `file` (regex `^[a-z0-9][a-z0-9-]*\.csv$`), `next` (ruta local) y `url` no admiten `../` legítimo. |
| `GenericLFI_URIPATH` | BLOCK | Las rutas del contrato no tienen `../`. |
| `GenericLFI_BODY` | BLOCK | Ningún cuerpo del contrato lleva patrones LFI legítimos. |
| `RestrictedExtensions_URIPATH` | BLOCK | Las rutas del contrato no terminan en extensiones restringidas (`.log`, `.ini`, etc.). |
| `RestrictedExtensions_QUERYARGUMENTS` | BLOCK | `file` debe terminar en `.csv` (extensión no restringida); el resto de query args no lleva extensiones restringidas. |
| `GenericRFI_QUERYARGUMENTS` | BLOCK | Coincide con URLs que contienen un host IPv4; `url` en `/api/v1/diagnostics/fetch` rechaza literales IP (solo hosts allowlisted). |
| `GenericRFI_BODY` | BLOCK | Ningún cuerpo del contrato incrusta una URL con host IPv4. |
| `GenericRFI_URIPATH` | BLOCK | Las rutas del contrato no incrustan URLs RFI. |
| `CrossSiteScripting_COOKIE` | BLOCK | El contrato no admite payloads XSS en cookies. |
| `CrossSiteScripting_HEADER` | BLOCK | El contrato no admite payloads XSS en headers. |
| `CrossSiteScripting_QUERYARGUMENTS` | BLOCK | `plate` es `^[A-Z0-9-]{3,10}$`, `file` es `.csv` allowlisted, `next` es ruta local, `url` es host allowlisted; ninguno lleva XSS legítimo. |
| `CrossSiteScripting_BODY` | BLOCK | Ningún cuerpo del contrato (login, usuarios, XML de telemetría) lleva payloads XSS legítimos. |
| `CrossSiteScripting_URIPATH` | BLOCK | Las rutas del contrato son fijas. |

### Web ACL del ALB (scope `REGIONAL`)

`aws_wafv2_web_acl.alb`, `default_action` allow, métricas y sampled requests habilitados, con las
**mismas reglas c), d) y e)** (mismos versiones fijadas y mismos overrides por regla) y prioridades
1..3, y asociada al ALB con `aws_wafv2_web_acl_association.alb` (`resource_arn = aws_lb.main.arn`,
`web_acl_arn = aws_wafv2_web_acl.alb.arn`). **Sin geo ni rate limit:** ese WAF ve la IP de
CloudFront, no la del usuario, y el ALB solo recibe tráfico de CloudFront por su SG.

### Datos personales en ambos web ACL

`data_protection_config` con acción `SUBSTITUTION` (`https://docs.aws.amazon.com/waf/latest/APIReference/API_DataProtection.html`)
y `FieldToProtect` (`https://docs.aws.amazon.com/waf/latest/APIReference/API_FieldToProtect.html`):
`SINGLE_HEADER` `authorization`, `SINGLE_HEADER` `cookie` y `SINGLE_QUERY_ARGUMENT` `plate`, `file`,
`url`, `next`. **Solo enmascara las salidas del WAF (logs y sampled requests):** los valores siguen
llegando al origen y **no es una sanitización de otros logs**.

### Logging de ambos web ACL

- Log groups **`aws-waf-logs-fleetsec-staging-cloudfront`** y
  **`aws-waf-logs-fleetsec-staging-alb`** (`aws-waf-logs-<prefijo>-cloudfront` y
  `aws-waf-logs-<prefijo>-alb`), prefijo obligatorio de AWS WAF
  (`https://docs.aws.amazon.com/waf/latest/developerguide/logging-cw-logs.html`), retención 365 días y
  cifrado con la CMK `aws_kms_key.logs` del módulo. La key policy agrega una declaración por log group
  con `Principal = logs.us-east-1.amazonaws.com` y `ArnEquals
  kms:EncryptionContext:aws:logs:arn` igual al ARN exacto de ese log group
  (`https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html`).
- `aws_wafv2_web_acl_logging_configuration` por web ACL **sin `logging_filter`**: per
  `LoggingConfiguration` de WAFv2 (`https://docs.aws.amazon.com/waf/latest/APIReference/API_LoggingConfiguration.html`)
  `LoggingFilter` es `Required: No`; al omitirlo no hay filtro y se registran todas las peticiones
  inspeccionadas.
- `aws_cloudwatch_log_resource_policy.waf_logs` explícita para `delivery.logs.amazonaws.com` con
  `logs:CreateLogStream` y `logs:PutLogEvents`, `Resource` de los dos log groups (`<arn>:*`) y
  condiciones `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn =
  arn:aws:logs:us-east-1:<cuenta>:*`, forma oficial del *Log group resource policy* de CloudWatch
  Logs (`https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-CloudWatchLogs.html#AWS-logs-infrastructure-V2-CloudWatchLogs-log-group-resource-policy`).
- Estos logs son **telemetría de seguridad** y **no reemplazan los access logs del ALB ni de
  CloudFront** (Próximos Pasos; B4-13 sigue como riesgo residual).

### Excepciones geográficas temporales

- Variable **`geo_exceptions`**: lista de objetos `{ cidr, expires, reason, owner }`, por defecto
  vacía. Validaciones con `can()`: `cidr` IPv4 (`can(cidrnetmask(...))`) **y con prefijo /24 a
  /32** (la estrategia es una excepción temporal por IP; un rango más amplio como `/0` o `/16`
  desactivaría la geo-restricción para todos y se rechaza), `expires` RFC 3339 (`can(regex(...))` y
  `can(timeadd(..., "0s"))`), `reason` y `owner` no vacíos, y vencimiento con
  `timecmp(expires, plantimestamp()) > 0`. Terraform 1.17.3 **sí** evalúa `plantimestamp()` en la
  validación durante el plan (probado), así que no hace falta precondition; **nunca check block**.
  Pruebas: `accepts_valid_geo_exception` (/24), `accepts_host_geo_exception_32` (/32),
  `rejects_geo_exception_slash_0`, `rejects_geo_exception_slash_16` y los rechazos de vencimiento,
  formato, IPv6 y motivo/responsable vacíos.
- `aws_wafv2_ip_set.geo_exceptions`: scope `CLOUDFRONT`, `ip_address_version = "IPV4"`,
  `addresses = [for item in var.geo_exceptions : item.cidr]`.
- **Impacto en VPN:** la geolocalización usa la IP de salida de la VPN; un usuario con VPN cuya
  salida esté fuera de CO/PE/US queda bloqueado. **Estrategia:** excepción temporal por IP con
  motivo, responsable y vencimiento, limitada a prefijos IPv4 de **/24 a /32** (por IP o, como
  máximo, su /24). El vencimiento se controla en cada plan, pero **no retira la IP del WAF
  desplegado por sí solo**: la retirada requiere un cambio aplicado. `AnonymousIpList` no se usa
  porque puede bloquear a usuarios legítimos que salen por VPN, proxies o proveedores de
  alojamiento.

### Gate y Checkov (4b-2b)

- **Gate:** el plan offline tiene 109 recursos y queda limpio con solo **dos tolerancias nuevas**
  (log groups de WAF), cada una con referencia exacta, razón y fuente en `policy.json`
  (`tolerated_unknowns[].source`). El resto de los contratos (reglas, orden, versiones, overrides,
  acciones, scope-down, data protection, logging, asociación, distribución, certificado y alias) los
  aserta `terraform test`. Además se **retiró el interruptor** `sg_inline_invariant_enabled` de
  `terraform_gate.py`: `SG_INLINE_WITH_SEPARATE_RULES` queda siempre activa (ver ADR-0017).

| Dirección (módulo `security_baseline`) | Campos | Referencia exacta | Razón | Fuente |
|---|---|---|---|---|
| `aws_cloudwatch_log_group.waf_cloudfront` | `kms_key_id` | `aws_kms_key.logs.arn` | ARN de CMK calculado al aplicar; el log group de WAF referencia la CMK de logs del mismo plan | `encrypt-log-data-kms.html` (Encrypt log data in CloudWatch Logs using AWS KMS) |
| `aws_cloudwatch_log_group.waf_alb` | `kms_key_id` | `aws_kms_key.logs.arn` | ARN de CMK calculado al aplicar; el log group de WAF referencia la CMK de logs del mismo plan | `encrypt-log-data-kms.html` (Encrypt log data in CloudWatch Logs using AWS KMS) |

- **Checkov 3.4.17:** 314 recursos evaluados (157 por raíz: `modules/security-baseline` e
  `infra/staging`), 0 failed y 18 skipped por raíz; los skips nuevos de la corrección final están
  listados en la tabla de skips con razón, fecha, responsable y referencia. Ningún otro skip.

## 4c — Monitoreo y cumplimiento (PR 4c)

### SNS de alertas de seguridad

- Topic `aws_sns_topic.security_alerts` (`<prefijo>-security-alerts`) cifrado con su CMK dedicada
  `alerts` (`kms_master_key_id = aws_kms_key.alerts.arn`), con alias determinista
  `alias/<prefijo>-alerts` y rotación anual (`enable_key_rotation = true`).
- La key policy de `aws_kms_key.alerts` tiene exactamente tres declaraciones, sin modificar las
  demás CMK del módulo: `KeyAdministration4c` (la misma declaración de administración de las demás
  CMK del módulo, raíz de la cuenta con `kms:*`), `AllowCloudWatchAlarmsSnsPublish` para
  `cloudwatch.amazonaws.com` con `kms:GenerateDataKey*` y `kms:Decrypt`, limitada por
  `StringEquals aws:SourceAccount` y `ArnEquals aws:SourceArn` con los ARN exactos de las cuatro
  alarmas (la guía de CloudWatch indica que `aws:SourceArn` debe ser el ARN de la alarma que
  notifica), y `AllowEventBridgeSnsPublish` para `events.amazonaws.com` con
  `kms:GenerateDataKey*` y `kms:Decrypt`, **sin** `aws:SourceAccount`, `aws:SourceArn` ni
  `aws:SourceOrgID` porque la documentación de SNS indica que esas condiciones no son compatibles
  con EventBridge hacia topics cifrados
  (`https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html`, sección *Enable
  compatibility between event sources from AWS services and encrypted topics*; el `Resource: "*"`
  es semántica de key policy de KMS).
- La CMK de logs ya no contiene esas dos declaraciones de servicio `cloudwatch.amazonaws.com` ni
  `events.amazonaws.com` y conserva intactas sus declaraciones de CloudWatch Logs, roles, CloudTrail,
  RDS, ECS y WAF; así las condiciones de SNS (en particular la declaración de EventBridge sin
  condiciones) no quedan en la CMK que cifra CloudTrail, Flow Logs y WAF.
- Topic policy `aws_sns_topic_policy.security_alerts`: conserva la administración del topic para la
  cuenta propietaria (`arn:aws:iam::<cuenta>:root`, acciones `sns:AddPermission`, `sns:DeleteTopic`,
  `sns:GetTopicAttributes`, `sns:ListSubscriptionsByTopic`, `sns:RemovePermission`,
  `sns:SetTopicAttributes` y `sns:Subscribe`, sin `sns:Publish`). `sns:Publish` se concede solo a
  `cloudwatch.amazonaws.com` (limitado por `aws:SourceAccount` y los cuatro ARN de alarma) y a
  `events.amazonaws.com` (limitado por `aws:SourceAccount` y el ARN exacto de la regla central de
  EventBridge). Fuentes: `https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html`
  y `https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html`.
- Suscripción `aws_sns_topic_subscription.security_alerts_email` (protocolo `email`, endpoint
  `var.security_alert_email`). `security_alert_email` es obligatoria en el módulo y validada por
  formato; en `infra/staging` el valor por defecto es `security-alerts@example.com` (ficticio de
  `example.com`). La confirmación del correo es **N/A operativo** sin cuenta real.

### CloudTrail, metric filters y alarmas

- El detalle de la integración CloudTrail → CloudWatch Logs (log group cifrado con la CMK `logs`,
  retención 365 días, rol de entrega y key policy) está en la sección CloudTrail. El trail conserva
  la captura de todos los eventos de administración de lectura y escritura, incluidos los servicios
  globales, sin selectores ni exclusiones.
- Exactamente cuatro metric filters y cuatro alarmas sobre `/fleetsec-staging/cloudtrail`. Todos los
  filtros usan namespace `LogMetrics`, `metric_transformation.value = "1"` y `default_value = "0"`.
  Todas las alarmas usan `statistic = "Sum"`, `period = 300`, `threshold = 1`,
  `comparison_operator = "GreaterThanOrEqualToThreshold"`, `treat_missing_data = "notBreaching"` y
  `alarm_actions = [arn:aws:sns:us-east-1:<cuenta>:<prefijo>-security-alerts]`.

| Control | Filtro | Alarma | Patrón exacto | Fuente oficial |
|---|---|---|---|---|
| CloudWatch.1 / CIS AWS Foundations Benchmark v1.4 4.3 (login root) | `<prefijo>-cloudwatch-1-root-login` | `<prefijo>-cloudwatch-1-root-login-alarm` | `{$.userIdentity.type="Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !="AwsServiceEvent"}` | `https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-1` |
| CloudWatch.4 / CIS AWS Foundations Benchmark v1.4 4.4 (cambios IAM) | `<prefijo>-cloudwatch-4-iam-policy-changes` | `<prefijo>-cloudwatch-4-iam-policy-changes-alarm` | `{($.eventSource=iam.amazonaws.com) && (($.eventName=DeleteGroupPolicy) \|\| ($.eventName=DeleteRolePolicy) \|\| ($.eventName=DeleteUserPolicy) \|\| ($.eventName=PutGroupPolicy) \|\| ($.eventName=PutRolePolicy) \|\| ($.eventName=PutUserPolicy) \|\| ($.eventName=CreatePolicy) \|\| ($.eventName=DeletePolicy) \|\| ($.eventName=CreatePolicyVersion) \|\| ($.eventName=DeletePolicyVersion) \|\| ($.eventName=AttachRolePolicy) \|\| ($.eventName=DetachRolePolicy) \|\| ($.eventName=AttachUserPolicy) \|\| ($.eventName=DetachUserPolicy) \|\| ($.eventName=AttachGroupPolicy) \|\| ($.eventName=DetachGroupPolicy))}` | `https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-4` |
| CloudWatch.10 / CIS AWS Foundations Benchmark v1.4 4.10 (cambios de security groups) | `<prefijo>-cloudwatch-10-security-group-changes` | `<prefijo>-cloudwatch-10-security-group-changes-alarm` | `{($.eventName=AuthorizeSecurityGroupIngress) \|\| ($.eventName=AuthorizeSecurityGroupEgress) \|\| ($.eventName=RevokeSecurityGroupIngress) \|\| ($.eventName=RevokeSecurityGroupEgress) \|\| ($.eventName=CreateSecurityGroup) \|\| ($.eventName=DeleteSecurityGroup)}` | `https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html#cloudwatch-10` |
| Requisito de la ficha (DisableKeyRotation; no es CIS 4.7) | `<prefijo>-disable-key-rotation` | `<prefijo>-disable-key-rotation-alarm` | `{($.eventSource=kms.amazonaws.com) && ($.eventName=DisableKeyRotation)}` | `https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html` y `https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html` |

- AWS declara que el patrón recomendado de CloudWatch.4 difiere de la guía CIS porque solo toma
  eventos de la API de IAM; el patrón anterior es el que publica AWS y no agrega ni quita términos
  (`cloudwatch-controls.html#cloudwatch-4`, nota *Our recommended filter pattern in these
  remediation steps differs from the filter pattern in the CIS guidance*). El cuarto filtro es el
  requisito de la ficha (DisableKeyRotation); el patrón completo del control CIS 4.7
  (`CloudWatch.7`, DisableKey/ScheduleKeyDeletion) queda en Próximos Pasos.

### AWS Config (solo us-east-1)

- `aws_iam_service_linked_role.config` crea una vez el rol de servicio `config.amazonaws.com`
  (`arn:aws:iam::<cuenta>:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`).
  `aws_config_configuration_recorder.main` usa ese rol y `recording_group` con `all_supported = true`
  e `include_global_resource_types = true` (todos los tipos soportados, incluidos los globales);
  `aws_config_configuration_recorder_status.main` queda `is_enabled = true`.
- `aws_config_delivery_channel.main` entrega al bucket de logs con prefijo propio `config` y
  `s3_kms_key_arn = aws_kms_key.s3.arn`. La bucket policy agrega las tres declaraciones oficiales de
  `config.amazonaws.com` (`AWSConfigBucketPermissionsCheck` con `s3:GetBucketAcl`,
  `AWSConfigBucketExistenceCheck` con `s3:ListBucket` y `AWSConfigBucketDelivery` con
  `s3:PutObject` sobre `<bucket>/config/AWSLogs/<cuenta>/Config/*`, `s3:x-amz-acl =
  bucket-owner-full-control` y `aws:SourceAccount`), y la key policy `s3` agrega
  `AllowAwsConfigDelivery` con `kms:Decrypt` y `kms:GenerateDataKey` limitado por
  `StringEquals aws:SourceAccount`. Fuentes oficiales:
  `https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-policy.html`,
  `https://docs.aws.amazon.com/config/latest/developerguide/s3-kms-key-policy.html`,
  `https://docs.aws.amazon.com/config/latest/developerguide/using-service-linked-roles-config.html`
  y `https://docs.aws.amazon.com/config/latest/developerguide/iamrole-permissions.html`. El rol de
  servicio no tiene permisos de S3/KMS; por eso la entrega usa el service principal
  `config.amazonaws.com` con `aws:SourceAccount`.
- Reglas administradas (todas en us-east-1): `CLOUD_TRAIL_ENABLED`, `ENCRYPTED_VOLUMES`,
  `GUARDDUTY_ENABLED_CENTRALIZED`, `S3_BUCKET_PUBLIC_READ_PROHIBITED`, `IAM_PASSWORD_POLICY`,
  `ROOT_ACCOUNT_MFA_ENABLED` e `IAM_ROOT_ACCESS_KEY_CHECK`. `IAM_PASSWORD_POLICY` recibe
  `MaxPasswordAge = 90`, `MinimumPasswordLength = 14`, `PasswordReusePrevention = 24`,
  `RequireLowercaseCharacters = true`, `RequireNumbers = true`, `RequireSymbols = true` y
  `RequireUppercaseCharacters = true`, iguales a `aws_iam_account_password_policy`
  (`https://docs.aws.amazon.com/config/latest/developerguide/iam-password-policy.html`).
- **Alcance limitado a us-east-1:** Config queda solo en us-east-1; la regla
  `GUARDDUTY_ENABLED_CENTRALIZED` evalúa GuardDuty en us-east-1 (el resto de las 17 regiones queda
  cubierto por los detectores y features que aserta `terraform test`; Config en todas las regiones
  queda en Próximos Pasos y su costo depende de los configuration items registrados; en producción
  se evalúa limitar los tipos de recurso. Costo: **N/A operativo** sin cuenta real; referencia de
  precios `https://aws.amazon.com/config/pricing/`).
- **CIS 3.5 y Config.1:** CIS AWS Foundations Benchmark v1.4 3.5 exige AWS Config en todas las
  regiones, por lo que la fila de AWS Config de `README.md` §11 queda en **FAIL** (este módulo
  habilita Config solo en us-east-1 por decisión de alcance; Config multirregión está en Próximos
  Pasos). Config.1 de Security Hub exige AWS Config en las regiones donde se usa Security Hub
  CSPM; en este módulo Security Hub CSPM se usa solo en us-east-1, donde Config sí está
  (`https://docs.aws.amazon.com/securityhub/latest/userguide/config-controls.html`).

### GuardDuty y EventBridge HIGH+

- Variables `guardduty_regions` (17 regiones comerciales habilitadas por defecto: `ap-northeast-1`,
  `ap-northeast-2`, `ap-northeast-3`, `ap-south-1`, `ap-southeast-1`, `ap-southeast-2`,
  `ca-central-1`, `eu-central-1`, `eu-north-1`, `eu-west-1`, `eu-west-2`, `eu-west-3`,
  `sa-east-1`, `us-east-1`, `us-east-2`, `us-west-1`, `us-west-2`) y `guardduty_opt_in_regions`
  (default `[]`; opt-in comerciales oficiales: `af-south-1`, `ap-east-1`, `ap-east-2`,
  `ap-south-2`, `ap-southeast-3`, `ap-southeast-4`, `ap-southeast-5`, `ap-southeast-6`,
  `ap-southeast-7`, `ca-west-1`, `eu-central-2`, `eu-south-1`, `eu-south-2`, `il-central-1`,
  `me-central-1`, `me-south-1`, `mx-central-1`). La lista oficial se consultó el 2026-12-31 en
  `https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html`. Validaciones en
  módulo y raíz: las 17 por defecto siguen siendo exactamente obligatorias; `guardduty_opt_in_regions`
  rechaza duplicados, regiones inválidas, particiones no comerciales (`cn-*`, `us-gov-*`) y solape
  con las 17 por defecto. **No se consulta el estado real de la cuenta (sin data sources): la lista
  debe reflejar las regiones opt-in habilitadas en la cuenta antes de desplegar y el estado actual
  de la cuenta no fue consultado.** Los detectores, features y reglas de reenvío usan el conjunto
  combinado local (`guardduty_all_regions`). Pruebas en módulo y raíz: aceptan las 17 en cualquier
  orden, aceptan una región opt-in y rechazan los casos inválidos/duplicados/particiones/solape.
- Evidencia oficial de disponibilidad de GuardDuty en las 17 regiones:
  `https://docs.aws.amazon.com/general/latest/gr/guardduty.html` (endpoints de GuardDuty en las 17
  regiones), `https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_regions.html` (sin
  exclusiones comerciales para S3 Protection ni Malware Protection for EC2 en la sección
  *Region-specific feature availability*),
  `https://docs.aws.amazon.com/guardduty/latest/ug/s3-protection.html` (S3 Protection disponible en
  cualquier región donde GuardDuty soporte la feature),
  `https://docs.aws.amazon.com/guardduty/latest/ug/malware-protection.html` y
  `https://docs.aws.amazon.com/guardduty/latest/ug/gdu-service-account-region-list.html` (la tabla
  de service accounts de Malware Protection for EC2 incluye las 17 regiones).
- Por región: `aws_guardduty_detector.main` con `region = each.key`, `enable = true` y
  `finding_publishing_frequency = "FIFTEEN_MINUTES"` (sin el bloque `datasources` deprecado), y
  `aws_guardduty_detector_feature` para `S3_DATA_EVENTS` y `EBS_MALWARE_PROTECTION` en `ENABLED`.
  El skip inline autorizado `CKV2_AWS_3` (una sola directiva en el bloque del detector, cubre sus 17
  instancias) y la justificación están en la tabla de skips.
- **Costo potencial:** S3 Protection, Malware Protection for EC2 y los snapshots EBS pueden generar
  cargos; no hay estimación verificada sin cuenta real y cualquier activación real requiere
  estimación y aprobación. Referencia: `https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-pricing.html`.
- **EventBridge HIGH+:** en las regiones del conjunto combinado distintas de us-east-1 (16 con el preset por defecto, mas las opt-in configuradas) existe una regla
  `aws_cloudwatch_event_rule.guardduty_forward` (`region = each.key`, nombre
  `<prefijo>-guardduty-high-forward`) con patrón `source = ["aws.guardduty"]`,
  `detail-type = ["GuardDuty Finding"]` y `detail.severity[0].numeric = [">=", 7]`, y un target al
  ARN exacto del bus por defecto de us-east-1 (`arn:aws:events:us-east-1:<cuenta>:event-bus/default`)
  con el rol compartido `<prefijo>-guardduty-events-forward`. La trust policy de ese rol único
  permite `sts:AssumeRole` a `events.amazonaws.com` con `StringEquals aws:SourceAccount = <cuenta>`
  y `ArnEquals aws:SourceArn = <los 16 ARN exactos de las reglas regionales>` (sin comodines); la
  política de permisos concede solo `events:PutEvents` sobre el ARN exacto del bus por defecto de
  us-east-1. En us-east-1 existe una única regla central
  `<prefijo>-guardduty-high-alerts` con el mismo patrón y un target al topic de alertas; recibe los
  hallazgos locales de us-east-1 y los reenviados de las otras 16 regiones; no existe regla que
  reenvíe de us-east-1 a su propio bus. El umbral 7 cubre HIGH (7.0–8.9) y CRITICAL (9.0–10.0)
  (`https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html`). El esquema
  de eventos y el operador numérico están documentados en
  `https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html`,
  `https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-guardduty.html` y
  `https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html`.
- **Sin `aws_cloudwatch_event_bus_policy` (decisión documentada):** la documentación de EventBridge
  indica que el bus por defecto de la cuenta solo permite eventos de una cuenta y que una policy de
  recurso permite `PutEvents` de otra cuenta
  (`https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-bus-perms.html`); la tabla de
  permisos de targets por IAM role indica que el bus destino requiere resource-based policy cuando
  está en **otra cuenta** (`https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-events-iam-roles.html`,
  *When the target event bus is in another account, the target bus's resource-based policy must
  allow the sender account*). El reenvío es dentro de la misma cuenta, por lo que no se agrega
  `aws_cloudwatch_event_bus_policy`.
- **Exfiltración por DNS:** el escenario de la ficha (bloque 04) incluye
  `Trojan:EC2/DNSDataExfiltration`; GuardDuty lo detecta y, al ser un hallazgo HIGH, la regla central
  lo publica al topic de alertas. No se implementa Route 53 Resolver DNS Firewall en este PR (ver
  Próximos Pasos).

### Security Hub

- `aws_securityhub_account.main` en us-east-1 con `enable_default_standards = false` y dos
  `aws_securityhub_standards_subscription` por ARN oficial:
  `arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0` y
  `arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/1.4.0`. Fuentes:
  `https://docs.aws.amazon.com/cli/latest/reference/securityhub/describe-standards.html` y
  `https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html`.
- **Versión CIS:** v1.4.0 es la versión que exige la ficha; AWS documenta que hoy recomienda CIS AWS
  Foundations Benchmark v5.0.0 para mantenerse al día (`cis-aws-foundations-benchmark.html`,
  *However, we recommend using v5.0.0 to stay current with security best practices*).
- **Puntaje objetivo ≥ 80 %: N/A operativo** sin cuenta real, no medible en este PR. Método de
  medición al desplegar: Security Hub muestra el score por estándar y el resumen en la consola
  (`Summary` y `Security standards`), lo calcula por primera vez dentro de los 30 minutos de la
  primera visita y lo actualiza cada 24 horas; requiere AWS Config configurado para grabar
  recursos; el score es la proporción de controles **Passed** sobre controles habilitados con datos
  (`Passed`, `Failed`, `Unknown`; excluye `No data`), redondeada al entero más cercano
  (`https://docs.aws.amazon.com/securityhub/latest/userguide/standards-security-score.html`).
  También puede medirse al desplegar agregando los findings de cada estándar por
  `Compliance.Status`.

### Gate, Checkov y pruebas (4c)

- Plan offline real de 226 recursos: 0 findings y 0 errores con `policy_source=base-trusted-with-candidate-additions`,
  `gate_policy_source=base`; adiciones estrictas: 5 excepciones de wildcard
  (`kms-key-administration-4c`, `kms-sns-cloudwatch-alarm-generate-data-key`,
  `kms-sns-eventbridge-generate-data-key`, `iam-cloudtrail-log-streams`,
  `s3-config-delivery-write`) y 3 tolerancias de valores desconocidos
  (`aws_cloudwatch_log_group.cloudtrail.kms_key_id`, `aws_iam_role.cloudtrail_logs.managed_policy_arns`,
  `aws_iam_role.guardduty_forward.managed_policy_arns`), cada una con referencia exacta, razón y
  fuente oficial. El gate admite además el contexto exacto de la trust policy de reenvío de
  EventBridge: ARN de las 16 reglas en otras regiones solo si la declaración completa coincide
  (`events.amazonaws.com`, `sts:AssumeRole`, `aws:SourceAccount` exacto y la lista exacta de los 16
  ARN, sin comodines ni condiciones extra); cualquier otro ARN de región distinta sigue fallando con
  `ARN_CONDITION_MISMATCH`.
- **Correcciones finales T1 (A1–A5):** plan offline real de **235 recursos**, gate limpio (0 findings,
  0 errors, **105 casos de fixture** incluido el HCL `port-variable`); adiciones estrictas de la
  política: 2 excepciones de wildcard del bucket forense (`s3-forensic-deny-insecure-transport` y
  `s3-forensic-deny-version-deletion`) y 2 tolerancias (`aws_secretsmanager_secret.fleetpay_api_key.kms_key_id`,
  `aws_s3_bucket_server_side_encryption_configuration.forensic.rule`), con razón y fuente oficial.
  `terraform test`: **109/109** en `modules/security-baseline` y **15/15** en `infra/staging`;
  `test_terraform_controls.py` actualizado (selectores avanzados de CloudTrail, secretos/bucket sin
  valores, outputs forenses). Checkov 3.4.17: **0 failed** en `modules/security-baseline` e
  `infra/staging` (`157` recursos y `18` skipped por raíz; sin skips nuevos no justificados).
- `terraform test`: 97/97 pruebas base de 4c en `modules/security-baseline` y 5/5 base en
  `infra/staging` (ampliadas a 109/15 arriba). `test_terraform_controls.py` agrega controles
  estáticos de exactamente cuatro filtros y cuatro alarmas, selectores avanzados de CloudTrail,
  retiro de `CKV2_AWS_10`, permanencia de `CKV_AWS_252` y ausencia de `aws_cloudwatch_event_bus_policy`
  y de `datasources` deprecado en GuardDuty.
- Checkov 3.4.17 sin findings (0 failed) en `modules/security-baseline` e `infra/staging`; el
  inventario de skips actualizado está abajo. `CKV2_AWS_10` se retiró; `CKV_AWS_252` se mantiene
  como excepción aceptada; los skips nuevos autorizados de esta corrección son `CKV2_AWS_57` en
  `aws_secretsmanager_secret.fleetpay_api_key` y los tres del bucket forense (`CKV_AWS_18`,
  `CKV_AWS_144`, `CKV2_AWS_62`).

## Reglas del gate sobre `plan.json` (`terraform_gate.py`)

`SG_OPEN_WORLD` (0.0.0.0/0 o ::/0 en cualquier SG, incluido el default, y en recursos de regla
suelta), `DEFAULT_SG_HAS_RULES`, `DEFAULT_SG_MISSING`, `DEFAULT_SG_DUPLICATE`, `NACL_DATA_HAS_RULES`,
`NACL_DATA_MISSING`, `NACL_DATA_ASSOCIATION_MISMATCH`, `NACL_DATA_WRONG_ASSOCIATION`,
`ROUTE_TABLE_ASSOCIATION_MISSING`, `ROUTE_TABLE_ASSOCIATION_DUPLICATE`,
`ROUTE_TABLE_ASSOCIATION_MISMATCH`, `ROUTE_IN_PRIVATE_TABLE`, `IGW_ROUTE_NOT_PUBLIC`,
`NON_CREATE_ACTION`, `RELATION_UNRESOLVED`, `WILDCARD_NOT_ALLOWED`, `WILDCARD_EXCEPTION_MISMATCH`,
`WILDCARD_PRINCIPAL`, `KEY_POLICY_WILDCARD_PRINCIPAL`, `ADMINISTRATOR_ACCESS`,
`UNKNOWN_SECURITY_VALUE`, `POLICY_UNPARSEABLE`, `ARN_CONDITION_MISMATCH`,
`ARN_WILDCARD_NOT_ALLOWED`, `FLOW_LOGS_TRUST_POLICY`, `NOT_ACTION_NOT_ALLOWED`,
`NOT_RESOURCE_NOT_ALLOWED`, `NOT_PRINCIPAL_NOT_ALLOWED`, `PASSWORD_POLICY_WEAK`,
`PUBLIC_ACCESS_BLOCK_INCOMPLETE`, `KMS_ROTATION_DISABLED`, `S3_BUCKET_MISSING`,
`S3_VERSIONING_MISSING`, `S3_SSE_MISSING`, `S3_OBJECT_LOCK_MISSING`, `S3_LIFECYCLE_MISSING`,
`S3_TLS_DENY_MISSING`, `CLOUDTRAIL_HARDENING`, `CLOUDTRAIL_KEY_POLICY_DESCRIBE_MISSING`,
`FLOW_LOGS_MISSING`, `SUBNET_TIER_COVERAGE`, y en 4b-1: `SG_RULE_CIDR_NOT_ALLOWED` (reglas de SG solo
hacia referencias a SG o prefix lists de los gateway endpoints aprobados; cualquier CIDR en una regla
que no sea el 0.0.0.0/0 o ::/0 ya cubierto por `SG_OPEN_WORLD` falla), `SG_RULE_TARGET_NOT_APPROVED`
(el origen/destino por SG debe resolver a un `aws_security_group`), `SG_RULE_PREFIX_LIST_NOT_APPROVED`
(la prefix list debe resolver al `prefix_list_id` de un `aws_vpc_endpoint` tipo Gateway de servicio
aprobado: `s3` o `dynamodb`), `NAT_NOT_ALLOWED` (prohibición de NAT: ningún `aws_nat_gateway`),
`GATEWAY_ENDPOINT_ROUTE_TABLE_NOT_APP` (endpoints gateway asociados solo a tablas de ruta Tier app),
`CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED` (la prefix list de CloudFront solo se admite como entrada
TCP/443 en el SG del ALB, en las cuatro formas de declarar reglas con fixtures positivos y
negativos; ver sección 4b-2a),
`SG_INLINE_WITH_SEPARATE_RULES` (un `aws_security_group` referenciado como `security_group_id` por
`aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` o
`aws_vpc_security_group_egress_rule` no puede configurar `ingress` ni `egress` en línea, ni
siquiera vacíos; la relación se resuelve por la referencia de cada regla y no por la mera presencia
de ambos tipos en el plan; siempre activa desde 4b-2b, sin interruptor),
`RDS_SG_HAS_RULES` (el SG de RDS no tiene reglas inline ni recursos de regla sueltos),
`ECS_TRUST_POLICY` (la trust policy de un rol ECS solo admite `Allow`, `Principal Service ecs-tasks.amazonaws.com`, `Action sts:AssumeRole`, `StringEquals aws:SourceAccount` y `ArnLike aws:SourceArn arn:aws:ecs:<region>:<cuenta>:*`; se valida en `validate_condition_arns` para el patrón documentado y rechaza principal, acción, cuenta o ARN distintos) y `SERVICE_PRINCIPAL_TRUST_SOURCE_ACCOUNT` (invariante genérica: toda declaración `Allow` de una trust policy de `aws_iam_role` con `Principal` de servicio exige `StringEquals aws:SourceAccount` exacto igual a la cuenta del plan; los roles de Flow Logs, ECS y monitoreo de RDS cumplen; fixture negativo exacto). Las tres reglas de SG cubren todas las formas de declarar reglas —`aws_security_group` inline, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` y `aws_vpc_security_group_egress_rule`—, con un fixture negativo exacto por forma para cada regla.

En CI el job `terraform` prepara la configuración del gate con `gate_policy.py`, ejecutado desde la
copia de la base `.security-config/.github/security/gate_policy.py` siempre que exista en la base;
la base actual ya lo contiene, así que este PR registra `gate_policy_source=base` (`head-bootstrap`
queda solo para un bootstrap en el que la base no tenga `gate_policy.py`). La política de la base
es autoritativa para el contenido de la política y las entradas nuevas del candidato solo se aceptan
como **adiciones estrictas** (excepciones de wildcard con id e identidad nuevos, tolerancias para
pares dirección/campos no cubiertos por la base, variantes nuevas de fixture o superconjunto de
reglas esperadas en variantes de la base; nada de la base puede modificarse ni eliminarse). Toda excepción agregada exige razón y
fuente oficial (`https://docs.aws.amazon.com/...` con sección), igual que las de la base.
`check_base_rules` verifica además que el código candidato del gate reproduzca las reglas esperadas
por los fixtures negativos de la base y ningún hallazgo en los positivos, pero es una regresión de
fixtures, no una garantía de procedencia del código: `terraform_gate.py`, el workflow y
`trusted_config.py` se ejecutan desde el PR (R-07; alcance en B4-05).

El reporte distingue `gate_policy_source` (procedencia de la herramienta que preparó la política)
de `policy_source` (procedencia de la política): `base-trusted` cuando no hubo adiciones,
`base-trusted-with-candidate-additions` cuando el candidato agregó excepciones o tolerancias (nunca
`base-trusted` en ese caso) y `head-candidate` solo si la base no tiene `terraform_gate`. Si el
árbol confiable contiene `gate_policy.py`, el evaluador exige `gate_policy_source=base`. Tanto el
reporte (`metadata.policy_additions`) como el resumen del job (`GITHUB_STEP_SUMMARY`) listan cada
adición con id, recurso, acciones y recursos, razón y fuente; las tolerancias listan dirección,
campos, razón y fuente si existe. El evaluador acepta `base-trusted-with-candidate-additions` y
rechaza `policy_source=head-candidate` cuando la política base contiene `terraform_gate` (definición
cerrada como B4-02). Además, si el árbol de seguridad confiable que ejecuta la evaluación contiene
`gate_policy.py`, rechaza un reporte `terraform-gate` con `gate_policy_source` distinto de `base`
(la condición se basa en el árbol, no en la metadata; ver 4b-2a). R-07/B4-05 sigue abierto. El gate resuelve cada instancia del plan contra su configuración base
(incluidos `count`/`for_each`,
índices `[0]`/`[1]`, claves, `count.index`, `each.key`, referencias indexadas y splats) y resuelve
las referencias de configuración a instancias concretas; nunca empareja por nombre ni por `Tier`, y
cualquier relación que no pueda resolverse de forma inequívoca falla con `RELATION_UNRESOLVED`. El
plan del CI parte de estado vacío: cualquier acción distinta de `create` falla con
`NON_CREATE_ACTION`.

Reglas de red y controles base: cada subred Tier app o data tiene exactamente una
`aws_route_table_association` explícita hacia una tabla de su misma Tier y VPC (sin duplicadas); las
tablas app/data no tienen ninguna ruta explícita no local (`aws_route` o bloque `route` inline, de
cualquier destino) y las rutas a Internet Gateway solo se admiten en tablas Tier public; la NACL de
data existe, está asociada exactamente al conjunto de subredes Tier data de su VPC, ninguna subred
data está asociada a otra NACL (incluido `aws_network_acl_association`) y tiene cero reglas; existe
exactamente un `aws_default_security_group` por `aws_vpc`, vinculado por referencia a esa VPC y sin
bloques ingress/egress; cada `aws_s3_bucket` tiene versionado Enabled, SSE-KMS con CMK, su propio
public access block con los 4 flags, lifecycle a GLACIER a los 180 días, bucket policy que deniega
tráfico sin TLS y Object Lock COMPLIANCE con bucket keys desactivadas, todos relacionados por
referencia al bucket; existe el public access block de cuenta con los 4 flags; existe al menos un
`aws_cloudtrail` y todos los del plan son multi-región, con log file validation, CMK y la declaración
`kms:DescribeKey` de CloudTrail; los demás controles (contraseñas 14/90/24, KMS, Flow Logs) fallan si
el recurso falta o si cualquier instancia lo incumple.

Fixtures propios (`.github/security/fixtures/terraform-gate/manifest.json` +
`.github/security/terraform_gate_fixtures.py`): **104 variantes** (10 positivas: el plan real con
`Resource: "*"` en las key policies, una excepción con recursos y patrones en orden invertido,
`Deny` con `NotAction`/`NotResource`/`NotPrincipal` permitidos con `Statement` objeto, las cuatro
formas positivas de la prefix list de CloudFront y los tres casos positivos de la corrección de SGs;
94 negativas, con al menos una por cada regla definida en el gate y conjunto exacto de reglas
esperadas, incluidas las de contexto exacto de los dos patrones de ARN,
`NotAction`/`NotResource`/`NotPrincipal`, forma de `Statement`,
`SERVICE_PRINCIPAL_TRUST_SOURCE_ACCOUNT`, las tres reglas de SG en las cuatro formas de declaración
—inline, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` y
`aws_vpc_security_group_egress_rule`—, los cinco negativos nuevos de
`SG_INLINE_WITH_SEPARATE_RULES` y los cuatro negativos de `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED`,
construidas sobre las direcciones expandidas reales del módulo con dos AZ e instancias `[0]` y
`[1]`), más la raíz HCL `port-variable` que el CI planea offline:
Checkov 3.4.17 **no** la detecta (0 hallazgos) y el gate la marca `SG_OPEN_WORLD` (el puerto se
resuelve a 22 en el plan).
Un test unitario recorre todas las reglas definidas en `terraform_gate.py` y falla si alguna no
tiene un fixture negativo que la dispare con el conjunto exacto esperado. Entre los negativos están
`Principal "*"` en key policy (`KEY_POLICY_WILDCARD_PRINCIPAL`), acción wildcard no autorizada en
key policy (`WILDCARD_NOT_ALLOWED`) y `Resource "*"` en una política IAM (`WILDCARD_NOT_ALLOWED`).

## Checkov sobre el Terraform real

- La política de Checkov tiene forma estructurada obligatoria: `unsafe_fixtures` con `file` y
  `expected_checks`, `safe_fixtures` y `real_terraform_roots` declarado (sin descubrimiento legacy ni
  compatibilidad transitoria; `run_checkov.py` falla si falta). El job `checkov` ejecuta el runner
  desde `.security-config/.github/security` (código y política de la base).
- El runner ejecuta Checkov con todos los checks de AWS (sin `--check`) sobre las raíces declaradas
  (`modules/security-baseline` e `infra/staging`), clasifica cada ejecución en hallazgos / sin
  hallazgos / error, y nunca convierte un error en verde (código de salida inesperado, JSON ausente
  o incompleto, errores de parseo, timeout).
- El job `terraform` ejecuta Checkov sobre la raíz `port-variable` y su paso de validación
  (`check_port_variable_checkov.py`) usa el código de salida real de Checkov, no uno calculado desde
  `failed_checks`: exige JSON completo y válido, `summary` coherente con `resource_count > 0`, cero
  `parsing_errors`, código real 0 y cero hallazgos; cualquier otro resultado hace fallar el job y la
  evidencia guarda el código real y la salida completa (stdout y stderr).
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
| `CKV_AWS_252` | `aws_cloudtrail.main` | aceptación de riesgo (no falso positivo): la ficha no pide notificaciones SNS de entrega de CloudTrail; la señal de seguridad la dan las alarmas de CloudWatch. Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/security-pipeline.md` B4-03; `docs/terraform-baseline.md` 4c | aceptado; notificación por archivo en Próximos Pasos |
| `CKV2_AWS_3` | `aws_guardduty_detector.main` (una directiva inline en el bloque; cubre sus 17 instancias) | no aplicable (no es un falso positivo): Checkov 3.4.17 (`GuardDutyIsEnabled.json`) exige conexión desde cada `aws_guardduty_detector` a `aws_guardduty_organization_configuration` con `auto_enable` o `auto_enable_organization_members` `ALL`/`NEW`, que solo existe con AWS Organizations; el proyecto es de cuenta única sin Organizations (ADR-0003). La habilitación real de GuardDuty en las 17 regiones la prueban `terraform test` (`enable = true` y sus features por región). Responsable Kevin Avilez, 2026-12-30. Referencia: `docs/adr/0003-single-account-no-organizations.md`; definición del check `checkov/terraform/checks/graph_checks/aws/GuardDutyIsEnabled.json`; `docs/terraform-baseline.md` 4c | no aplica (cuenta única sin Organizations) |
| `CKV2_AWS_57` | `aws_secretsmanager_secret.jwt_signing_key` | aceptación de riesgo (no falso positivo): secreto sin versión en Terraform y rotación automática pendiente de soporte de versiones de clave en la app; rotación manual documentada. Responsable Kevin Avilez, 2026-12-28 | retiro con rotación automática en backlog |
| `CKV2_AWS_57` | `aws_secretsmanager_secret.auth_account_hmac_key` | aceptación de riesgo (no falso positivo): secreto sin versión en Terraform y rotación automática pendiente de soporte de versiones de clave en la app; rotación manual documentada. Responsable Kevin Avilez, 2026-12-28 | retiro con rotación automática en backlog |
| `CKV2_AWS_57` | `aws_secretsmanager_secret.fleetpay_api_key` | aceptación de riesgo (no falso positivo): secreto FleetPay sin valor ni versión en Terraform y rotación manual pendiente de soporte de versiones de clave; la app no consume FleetPay en AWS en este baseline. Responsable Kevin Avilez, 2026-12-31. Referencia: `docs/secrets-policy.md` sección 4; `docs/terraform-baseline.md` | retiro con rotación automática en backlog |
| `CKV_AWS_18` | `aws_s3_bucket.forensic` | bucket forense dedicado; el access logging de S3 exigiría otro bucket y queda fuera de esta corrección | fuera de alcance |
| `CKV_AWS_144` | `aws_s3_bucket.forensic` | arquitectura de cuenta única y región única (us-east-1); replicación cross-region no es parte del bucket forense | fuera de alcance |
| `CKV2_AWS_62` | `aws_s3_bucket.forensic` | el bucket forense recibe copias manuales/snapshots; las notificaciones de eventos S3 no son parte de esta corrección | fuera de alcance |
| `CKV_AWS_91` | `aws_lb.main` | aceptación de riesgo (no falso positivo): no se habilitan access logs del ALB para no almacenar URIs con datos personales (Ley 1581) y porque la ficha no los exige; el logging del WAF (4b-2b) da telemetría de seguridad pero no reemplaza los datos operativos del ALB, que quedan como riesgo residual. Responsable Kevin Avilez, aprobado 2026-12-29. Referencia: `docs/security-pipeline.md` B4-13; Ley 1581 de 2012 | retro con access logs filtrados/redactados o cuando la ficha lo exija (B4-13 abierto como riesgo residual; access logs en Próximos Pasos, no 4b-2b) |
| `CKV_AWS_86` | `aws_cloudfront_distribution.main` | aceptación de riesgo (no falso positivo): sin access logs de CloudFront para no almacenar URIs con datos personales (Ley 1581); control distinto de `CKV_AWS_91` (ALB) con la misma razón de datos personales; el logging del WAF es telemetría de seguridad y no reemplaza los access logs operativos de CloudFront (riesgo residual). Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/security-pipeline.md` B4-13 y B4-20; Ley 1581 de 2012 | B4-13 abierto como riesgo residual; access logs de CloudFront en Próximos Pasos |
| `CKV_AWS_374` | `aws_cloudfront_distribution.main` | decisión de diseño (no falso positivo): la geo se aplica en el web ACL de CloudFront (CO/PE/US) para admitir excepciones temporales por IP; la restricción de CloudFront se declara explícitamente `restriction_type = "none"`. Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/terraform-baseline.md` 4b-2b; `docs/security-pipeline.md` B4-20 | no aplica (la geo vive en el WAF) |
| `CKV_AWS_305` | `aws_cloudfront_distribution.main` | aceptación de riesgo (no falso positivo): la distribución sirve la API REST, que no tiene objeto raíz por defecto; no forma parte del contrato. Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/openapi/fleetsec-openapi-v1.yaml`; `docs/terraform-baseline.md` 4b-2b | no aplica (API sin objeto raíz) |
| `CKV_AWS_310` | `aws_cloudfront_distribution.main` | aceptación de riesgo (no falso positivo): un solo origen (el ALB interno por VPC origin) sin grupo de origin failover; el target group del ALB cubre las dos AZ app. Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/terraform-baseline.md` 4b-2b | failover a un segundo origen fuera de alcance (4b-2) |
| `CKV2_AWS_47` | `aws_cloudfront_distribution.main` | aceptación de riesgo (no falso positivo): el control exige `AWSManagedRulesAnonymousIpList` además de `AWSManagedRulesKnownBadInputsRuleSet`; `AnonymousIpList` no se usa porque puede bloquear usuarios legítimos que salen por VPN, proxies o proveedores de alojamiento, y `KnownBadInputs` sí está en el web ACL adjunto. Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/terraform-baseline.md` 4b-2b; `docs/adr/0008-rate-limiting-and-client-ip.md`; `https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-ip-rep.html` | no aplica (AnonymousIpList no se usa por la estrategia VPN) |
| `CKV2_AWS_32` | `aws_cloudfront_distribution.main` | aceptación de riesgo (no falso positivo): los headers de seguridad los emite la app (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` en `src/FleetSec.Api.Secure/Program.cs`), con pruebas sobre sus respuestas (`poc/tests/secure_hardening_check.py`); las respuestas generadas por CloudFront o por el WAF, como un 403, no los llevan (riesgo residual documentado). Responsable Kevin Avilez, 2026-12-29. Referencia: `docs/terraform-baseline.md` 4b-2b; `docs/security-pipeline.md` B4-13 | respuesta de borde sin headers de la app (riesgo residual) |

El skip temporal `CKV2_AWS_5` de `aws_security_group.tasks` (4b-1) **se retiró en 4b-2a**: el SG se
adjunta al `aws_ecs_service` por `network_configuration` y Checkov pasa sin el skip. En 4b-2a se
agregó `CKV_AWS_91` (ALB) y en 4b-2b los seis skips autorizados de `aws_cloudfront_distribution` de
la tabla. En 4c **se retiró `CKV2_AWS_10`** (CloudTrail ya entrega a CloudWatch Logs con log group,
rol y CMK), `CKV_AWS_252` se mantiene como excepción aceptada con la razón nueva y **se agregó un
único skip nuevo autorizado, `CKV2_AWS_3`**, en el bloque `aws_guardduty_detector` (una directiva
inline que cubre sus 17 instancias; no aplica en cuenta única sin Organizations, ADR-0003). En
total quedan **18 directivas de skip inline vigentes**: las 14 anteriores más `CKV2_AWS_57` en
`aws_secretsmanager_secret.fleetpay_api_key` y `CKV_AWS_18`, `CKV_AWS_144` y `CKV2_AWS_62` en
`aws_s3_bucket.forensic`. Checkov 3.4.17 reportó 18 skipped por raíz (0 failed) en la verificación
local; ningún otro skip nuevo.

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

- "Sin claves de root activas": **N/A operativo** en 4c, verificado por la regla Config
  `IAM_ROOT_ACCESS_KEY_CHECK` (implementada y asertada por `terraform test`; la ausencia real de
  claves requiere una cuenta AWS y queda como N/A operativo). La regla global
  `ROOT_ACCOUNT_MFA_ENABLED` también es N/A operativo en cuanto al estado real de la cuenta.
- Existencia/validez real de la CMK, del bucket, del trail y de los Flow Logs; que AWS acepte las
  key policies y la entrega de logs; rotación efectiva de claves; retención/transición real de S3.
- El ID real de un prefix list, ALB, CloudFront, WAF, RDS, Secrets Manager, ECS y DynamoDB: 4b.
- 4b-2a: emisión real de los dos certificados ACM y creación/validación de los registros CNAME en
  Route 53; creación real del ALB, listener, target group y servicio ECS Fargate; digest definitivo
  de la imagen (el tag inmutable `var.image_tag` sí está fijado y validado, pero no se publica ni
  despliega en AWS en este PR).
- 4b-2b: creación real del VPC origin, la distribución de CloudFront, el registro alias `A` en
  Route 53, los dos web ACL de WAF, el IP set de excepciones geográficas, la asociación del web ACL
  regional al ALB, los dos log groups de WAF, las dos configuraciones de logging y la resource policy
  de entrega; que AWS acepte la resource policy de `delivery.logs.amazonaws.com`, las asociaciones
  WAF→CloudFront y WAF→ALB, las versiones fijadas de los managed rule groups y los overrides a
  BLOCK; geolocalización real de IPs, aplicación real de la geo y del rate limit, y entrega real de
  los logs de WAF.
- 4c: confirmación de la suscripción email al topic de alertas; creación/aceptación real del topic
  SNS cifrado, del log group y del rol de CloudTrail, de AWS Config (service-linked role, delivery
  channel, reglas), de los 17 detectores/features de GuardDuty, de las 16 reglas de reenvío y la
  regla central de EventBridge, del rol compartido y de Security Hub con sus dos estándares;
  evaluación real de GuardDuty y de las alarmas; puntaje de Security Hub ≥ 80 % y su medición
  (N/A operativo sin cuenta real, con el método documentado en la sección 4c); cualquier costo real
  de Config (configuration items), de S3 Protection, Malware Protection for EC2 y snapshots EBS de
  GuardDuty (sin estimación verificada; requiere estimación y aprobación antes de activar).
- **Precondición de despliegue (N/A operativo):** `viewer_domain_name` y `origin_domain_name` son
  nombres propios dentro de la zona pública de `hosted_zone_id`; `origin_domain_name` no es el
  nombre DNS que AWS genera para el ALB.


## Cumplimiento de las condiciones del 4b-2b

El borde (CloudFront, los dos web ACL de WAF con su logging y ADR-0002) se implementó en este PR
(4b-2b). Las condiciones registradas en el backlog de `docs/security-pipeline.md` (B4-20) quedan
cumplidas:

- **SQLi 2.7 y KnownBadInputs 1.30** con versiones fijadas y sus reglas `Count` por defecto
  sobreescritas a BLOCK regla por regla.
- **Common Rule Set 1.24** con la tabla `COUNT`/`BLOCK` justificada por regla de la sección 4b-2b;
  `SizeRestrictions_BODY` y `NoUserAgent_HEADER` en BLOCK.
- **Rate limiting** de 1.000 req/300 s por IP en `POST /api/v1/auth/login`.
- **Geo** Colombia, Perú y USA con impacto VPN y excepciones con vencimiento validado en la
  variable (nunca check block).
- **`data_protection_config`** en ambos web ACL (`authorization`, `cookie`, `plate`, `file`, `url`,
  `next`) con las reglas dentro de `aws_wafv2_web_acl`.
- **Logging de ambos web ACL** que conserva todas las peticiones (sin `logging_filter`).
- **Excepciones de Checkov previstas** `CKV_AWS_86`, `CKV_AWS_374`, `CKV_AWS_305`, `CKV_AWS_310`,
  `CKV2_AWS_47` y `CKV2_AWS_32`, cada una con razón, fecha, responsable y referencia; ningún otro
  skip.
- **Pareja de políticas administradas** CachingDisabled (`4135ea2d-6df8-44a3-9df3-4b5a84be39ad`) +
  AllViewerExceptHostHeader (`b689b0a8-53d0-40ab-baf2-68738e2966ac`) por ID constante, con
  `Authorization`, `Origin` y encabezados de preflight reenviados y `OPTIONS` permitido,
  documentada como decisión de diseño (no como limitación de AWS).
- **B4-13 sigue abierto como riesgo residual (Próximos Pasos, no 4b-2b):** el ALB no tiene access
  logs (skip `CKV_AWS_91`) y CloudFront tampoco (skip `CKV_AWS_86`); el logging del WAF es
  telemetría de seguridad y no reemplaza los datos operativos del ALB ni de CloudFront.

### Mejoras fuera de la ficha

El listado consolidado de mejoras no exigidas por la ficha, con su razón, está en la sección
«Desafíos y Próximos Pasos» del README; aquí se conserva la justificación técnica y la evidencia.

- Access logs del ALB y de CloudFront (B4-13).
- Matriz de ruta + método + autenticación + query strings de la OpenAPI contra la configuración de
  CloudFront (B4-18).
- Prueba de paridad OpenAPI-código.
- Prueba de dos usuarios a través de CloudFront real.
- Subredes dedicadas para el ALB.
- Filtro y alarma CIS 4.7 (DisableKey/ScheduleKeyDeletion): no se hizo porque la ficha solo pide
  DisableKeyRotation; el patrón completo de Security Hub CloudWatch.7 incluye ScheduleKeyDeletion y
  términos adicionales fuera de la ficha.
- Notificaciones SNS de entrega de CloudTrail (CKV_AWS_252): no se hizo porque la ficha no las pide;
  la señal de seguridad la dan las alarmas y la notificación queda por archivo en Próximos Pasos.
- AWS Config en todas las regiones: no se hizo porque la ficha pide Config solo en us-east-1; el
  despliegue multirregión agregaría configuration items y costo, y GuardDuty en las 17 regiones ya se
  prueba con `terraform test`.
- Malware Protection for S3: no se hizo porque la ficha pide S3 Protection y Malware Protection for
  EC2 (`EBS_MALWARE_PROTECTION`); Malware Protection for S3 es una feature distinta con su propio
  costo y activación.
- DNS Firewall: no se hizo porque la ficha no lo pide; la exfiltración por DNS del escenario 04 se
  detecta con GuardDuty (`Trojan:EC2/DNSDataExfiltration`).
