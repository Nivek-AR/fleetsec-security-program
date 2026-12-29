# ADR-0016 — Base Terraform del bloque 4a (módulo `modules/security-baseline`)

- **Estado:** propuesto en el PR 4a (pendiente de revisión y merge)
- **Fecha:** 2026-12-28
- **Decisores:** Kevin Avilez (candidato)

## Contexto

El entregable 03 pide un módulo Terraform con los controles del PDF y el pipeline debe dejar de
marcar el Terraform real como `DEFERRED`. No hay cuenta AWS conectada todavía: el plan debe poder
correrse sin cuenta ni red, y todo lo que dependa de AWS real debe quedar declarado como N/A
operativo. El bloque 4 se divide en 4a (esta base), 4b (RDS, Secrets, ECS, endpoints, ALB,
CloudFront, WAF, DynamoDB) y 4c (metric filters/alarmas, Config, GuardDuty, Security Hub, tabla de
cumplimiento).

## Decisiones

1. **Versiones y lock.** Terraform `= 1.17.3`, `hashicorp/aws = 6.75.0`, `.terraform.lock.hcl`
   versionado con hashes `linux_amd64` y `windows_amd64` en cada raíz/módulo que hace `init`
   (`modules/security-baseline`, `infra/staging`, fixture `port-variable`). CI usa
   `init -backend=false -input=false -lockfile=readonly`. Checkov se mantiene en `3.4.17`.
2. **Región fija.** `us-east-1` explícita en el provider de la raíz, validada en variables del módulo
   y de la raíz. Los AZ IDs se pasan por variable (`az_ids`): mínimo 2, sin duplicados, `use1-az3`
   rechazada.
3. **Plan sin cuenta.** Provider con los 4 `skip_*` (`skip_credentials_validation`,
   `skip_metadata_api_check`, `skip_region_validation`, `skip_requesting_account_id`), credenciales
   ficticias sólo por entorno del job, `account_id` ficticio por variable validada (`^[0-9]{12}$`),
   sin backend y sin data sources que consulten AWS. Las políticas se arman con `jsonencode` sobre
   ARNs determinísticos (`account_id`, `aws_region`, `name_prefix`) para que el plan muestre valores
   reales y el gate pueda evaluarlos.
4. **Dos CMK en 4a, con consumidor en el mismo PR.** `s3` (bucket de logs, entrega de Flow Logs a
   S3 y CloudTrail) y `logs` (log group de Flow Logs). Las CMK de `rds` y `ecs` se crean en 4b con
   sus consumidores. Ninguna key policy usa `Principal "*"`; cada acceso de servicio queda restringido
   con las condiciones documentadas por AWS (matriz completa en `docs/terraform-baseline.md`). La
   CMK `s3` tiene una sola key policy inline en `aws_kms_key.s3`, que el gate inspecciona directo.
   La declaración requerida por la guía de CloudTrail usa `kms:DescribeKey` con `Resource: "*"`:
   según la AWS KMS Developer Guide (*Creating a key policy → Elements in a key policy*,
   `https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements`),
   en una key policy el valor de `Resource` es `"*"`, que significa `"this KMS key"`; el asterisco
   identifica la KMS key a la que está adjunta la policy.
5. **Un bucket de logs con Object Lock.** Bucket `fleetsec-<env>-logs` con Block Public Access de
   bucket y de cuenta (4 flags), SSE-KMS con la CMK `s3` referenciada por ARN completo, versionado,
   lifecycle a Glacier a los 180 días, deny de tráfico sin TLS y Object Lock `COMPLIANCE` con
   retención por defecto de 365 días (variable validada). `bucket_key_enabled = false` porque la
   documentación de AWS advierte que una Bucket Key invalida la key policy de entrega de logs
   vendedores.
6. **VPC de 3 capas y NACL de data deny-all.** Subredes public/app/data en las AZ de `az_ids`
   (por AZ ID), route tables de app y data sin ruta a internet, `aws_default_security_group` sin
   reglas y NACL de data sin reglas (deny all). La regla de 5432 desde app y su retorno efímero
   nacen en 4b con RDS. Ningún SG de 4a admite 0.0.0.0/0 ni ::/0.
7. **Flow Logs con entrega documentada.** Dos `aws_flow_log` (un destino cada uno): CloudWatch Logs
   con rol IAM (`vpc-flow-logs.amazonaws.com`, confianza con `aws:SourceAccount` y
   `aws:SourceArn = arn:aws:ec2:<region>:<cuenta>:vpc-flow-log/*`) y log group cifrado con CMK y
   retención definida; S3 sin rol IAM, con bucket policy para `delivery.logs.amazonaws.com` y la
   key policy de la CMK del bucket.
8. **CloudTrail** multi-región, con validación de integridad de archivos, cifrado con la CMK `s3` y
   bucket policy con `aws:SourceArn` del trail. La key policy `s3` incluye las tres secciones
   requeridas por la guía oficial de CloudTrail: cifrado, descifrado y `kms:DescribeKey` para
   `cloudtrail.amazonaws.com` con `Resource: "*"` (semántica de key policy de KMS, no un wildcard)
   y `aws:SourceArn` del trail.
9. **Política de contraseñas IAM** 14/90/24. "Sin claves de root activas" queda como N/A operativo
   en 4a y trazado a la regla Config de 4c.
10. **Respeto de decisiones de 4b en la documentación:** CloudFront con VPC Origins y ALB interno;
    RDS con secreto maestro administrado y rotación administrada de 30 días; la app sigue en SQLite
    y no se migra.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| `aws_iam_policy_document` para las políticas | resuelve en un data source y complica la evaluación del plan; `jsonencode` deja la política como valor conocido y auditable por el gate |
| Tres CMK (`rds`, `s3`, `ecs`) desde ya | `rds` y `ecs` quedarían sin consumidor hasta 4b (viola "ninguna CMK sin consumidor en el mismo PR") |
| Bucket separado para CloudTrail y para Flow Logs | duplica CMK y políticas; un solo bucket de logs con Object Lock y prefijo `AWSLogs/<cuenta>/*` cubre ambos con `aws:SourceArn` distintos |
| Replicación cross-region del bucket de logs | fuera del alcance 4a y del plan gratuito; queda como skip justificado de Checkov |
| `data.aws_ec2_managed_prefix_list` / `data.aws_availability_zones` | consultan AWS en plan y rompen el plan offline |

## Consecuencias

- Positivas: todo el bloque 4a se valida sin cuenta AWS (fmt, validate, `terraform test` con
  `mock_provider`, plan offline, gate propio y Checkov bloqueante).
- Riesgos: las condiciones de las key policies y las bucket policies no se probaron contra AWS real;
  el primer apply del bloque 4 debe confirmar entrega de CloudTrail y Flow Logs.
- Deuda registrada y **cerrada en PR 4b-1**: `docs/secrets-policy.md` ya no describe rotación con
  Lambda para la credencial de RDS; documenta el secreto maestro administrado con rotación administrada
  de 30 días sin Lambda y el modelo de secretos de la app de 4b-1.
