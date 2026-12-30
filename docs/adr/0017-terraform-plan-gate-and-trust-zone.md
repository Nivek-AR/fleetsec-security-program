# ADR-0017 — Gate de Terraform en CI y transición de la zona de confianza

- **Estado:** aceptado y vigente en `main` (4a, 4b-1 y 4b-2a ya en `main`; el interruptor
  `sg_inline_invariant_enabled` se retiró en el PR 4b-2b y la invariante `SG_INLINE_WITH_SEPARATE_RULES`
  queda siempre activa)
- **Fecha:** 2026-12-28 (actualizado 2026-12-29 en 4b-2b)
- **Decisores:** Kevin Avilez (candidato)

## Contexto

Hasta el bloque 3, el único control sobre Terraform era Checkov sobre cinco fixtures y la cobertura
del Terraform real quedaba `DEFERRED`. El bloque 4a agrega Terraform real y necesita: un gate que no
pueda debilitarse desde un PR, verificación sin credenciales AWS, y una transición explícita de la
autoridad de la rama base al gate nuevo.

## Decisiones

### Gate de CI (job `terraform`, requerido sin break-glass)

1. `terraform fmt -check -recursive -diff`, `init -backend=false -input=false -lockfile=readonly`
   (único paso con red: descarga del provider para el lock), `validate`, `terraform test -no-color`
   con `mock_provider` (sin credenciales) y plan offline de `infra/staging` y del fixture HCL
   `port-variable` dentro de `sudo -n unshare -n -- bash -c ...` (namespace de red sin interfaces):
   un intento de llamada a AWS falla y hace fallar el job; si `unshare -n` no está disponible, el job
   falla en lugar de correr con red.
2. **Gate propio sobre `plan.json`** (`.github/security/terraform_gate.py`): resuelve cada
   instancia del plan contra su configuración y referencias considerando `count`/`for_each`
   (índices `[0]`/`[1]`, claves, `count.index`, `each.key`, referencias indexadas y splats); nunca
   empareja por nombre ni por `Tier`, y una relación no resuelta de forma inequívoca falla con
   `RELATION_UNRESOLVED`. Falla ante cualquier acción distinta de `create`
   (`NON_CREATE_ACTION`); recorre todos los SG (incluido el default y los recursos de regla suelta),
   policies IAM, trust policies, bucket policies y key policies. Verifica que cada subred Tier app
   o data tenga exactamente una asociación explícita a una tabla de su misma Tier y VPC (sin
   duplicadas); que las tablas app/data no tengan ninguna ruta explícita no local (`aws_route` o
   bloque `route`) y que las rutas a Internet Gateway solo estén en tablas public; que la NACL de
   data exista, esté asociada exactamente al conjunto de subredes Tier data de su VPC, ninguna
   subred data esté asociada a otra NACL y tenga cero reglas; que exista exactamente un
   `aws_default_security_group` por `aws_vpc`, vinculado por referencia y sin bloques
   ingress/egress; que cada `aws_s3_bucket` tenga versionado Enabled, SSE-KMS con CMK, su propio
   public access block con los 4 flags, lifecycle a GLACIER a los 180 días y bucket policy que
   deniegue tráfico sin TLS, relacionados por referencia al bucket, con Object Lock COMPLIANCE y
   bucket keys desactivadas, y el public access block de cuenta con los 4 flags; que exista al
   menos un `aws_cloudtrail` y todos sean multi-región, con log file validation, CMK y la
   declaración `kms:DescribeKey` de CloudTrail. Con el mismo criterio, todo control base falla si el
   recurso falta o si cualquier instancia lo incumple. También falla si algún SG admite 0.0.0.0/0 o
   ::/0, si el SG default tiene reglas, si hay un wildcard en `Action`/`Resource` fuera de las
   excepciones (en las key policies el `Resource: "*"` exacto no cuenta como wildcard porque
   identifica la propia KMS key según la AWS KMS Developer Guide, mientras que en políticas IAM, de
   S3 y de confianza sigue requiriendo excepción documentada), si hay `AdministratorAccess`, si una
   key policy tiene `Principal AWS "*"`, si un valor de seguridad queda desconocido sin tolerancia
   documentada o si un ARN de condición no coincide con partición/región/cuenta del plan. Toda
   declaración `Allow` de una trust policy de `aws_iam_role` con `Principal` de servicio exige
   `StringEquals aws:SourceAccount` exacto igual a la cuenta del plan
   (`SERVICE_PRINCIPAL_TRUST_SOURCE_ACCOUNT`), y las reglas de SG (`SG_RULE_CIDR_NOT_ALLOWED`,
   `SG_RULE_TARGET_NOT_APPROVED`, `SG_RULE_PREFIX_LIST_NOT_APPROVED`) cubren todas las formas de
   declarar reglas: `aws_security_group` inline, `aws_security_group_rule`,
   `aws_vpc_security_group_ingress_rule` y `aws_vpc_security_group_egress_rule`, con origen/destino
   por SG y prefix lists. La invariante genérica `SG_INLINE_WITH_SEPARATE_RULES` (un
   `aws_security_group` referenciado como `security_group_id` de una regla separada no puede
   configurar `ingress` ni `egress` inline, ni siquiera vacíos) es **siempre activa**: en 4b-2a se
   había introducido el interruptor `sg_inline_invariant_enabled` para no aplicarla sobre fixtures
   base anteriores a la corrección, y en 4b-2b se retiró porque los fixtures de `main` ya están
   corregidos; los cinco negativos siguen fallando con esa regla exacta.
3. **Excepciones y tolerancias explícitas en `policy.json`:** cada excepción de wildcard declara
   servicio/tipo, `Sid`, `Effect`, acciones, recursos, condiciones y `expected_uses`; el gate expande
   los valores desde el propio plan (`account_id`, región, partición, `name_prefix` y ARNs que
   construye el módulo) y compara partición, servicio, región, cuenta y tipo de recurso
   exactamente, con correspondencia uno a uno entre recursos y patrones independiente del orden.
   En las key policies el `Resource: "*"` exacto es semántica de KMS (identifica la propia clave),
   no un patrón de ARN y no requiere excepción; en IAM/S3/trust `Resource: "*"` sigue requiriendo
   excepción. Los wildcards en `Action` (incluidos `kms:*` y `GenerateDataKey*`) requieren su
   excepción exacta y `Principal: "*"` sigue bloqueado en todas. Los dos únicos patrones de ARN con
   wildcard admitidos en condiciones solo se aceptan con la declaración completa y las condiciones
   exactas de su contexto oficial (Effect, Principal, Action, Resource y Condition; Sid no se valida;
   sin claves extra y un solo `aws:SourceAccount` igual a la cuenta del plan): `vpc-flow-log/*` solo
   en la trust policy de `aws_iam_role` con Principal Service `vpc-flow-logs.amazonaws.com`, Action
   `sts:AssumeRole`, `ArnLike aws:SourceArn` y `StringEquals aws:SourceAccount`; y
   `arn:aws:logs:<region>:<cuenta>:*` solo en `ArnLike aws:SourceArn` de declaraciones Allow con
   Principal Service `delivery.logs.amazonaws.com` y `aws:SourceAccount` exacto, en key policy
   (acciones KMS publicadas para entrega de logs a S3 cifrado, `Resource: "*"`) o bucket policy
   (`s3:GetBucketAcl`/`s3:ListBucket` sobre el bucket exacto, o `s3:PutObject` sobre
   `<bucket>/AWSLogs/<cuenta>/*` con `s3:x-amz-acl = bucket-owner-full-control`), con las fuentes
   oficiales por acción en `docs/terraform-baseline.md`.
   En todas las políticas del plan, `Allow` con `NotAction`/`NotResource` falla
   (`NOT_ACTION_NOT_ALLOWED`/`NOT_RESOURCE_NOT_ALLOWED`), `Allow` con `NotPrincipal` es
   `POLICY_UNPARSEABLE`, `Deny` con `NotAction`/`NotResource` se admite, y `Deny` con `NotPrincipal`
   solo se admite en `bucket_policy` (nunca en IAM de identidad, trust ni key policy:
   `NOT_PRINCIPAL_NOT_ALLOWED`). Elementos mutuamente excluyentes y `Statement` vacío, no objeto o
   con elementos no objeto producen `POLICY_UNPARSEABLE` sin omitir el elemento inválido. Cada valor desconocido tolerado
   declara dirección, campos, predicado (referencia a la CMK del mismo plan o argumento ausente de
   la configuración) y razón. Las fuentes oficiales están en `docs/terraform-baseline.md`.
4. **Fixtures del gate en cada PR:** 104 variantes sintéticas actuales (10 positivas —el plan real
con `Resource: "*"` en las key policies, una excepción con recursos y patrones en orden invertido,
`Deny` con `NotAction`/`NotResource`/`NotPrincipal` permitidos con `Statement` objeto, las cuatro
formas positivas de la prefix list de CloudFront y los tres casos positivos de la corrección de
security groups— y 94 negativas, con al menos una por regla definida en el gate y conjunto exacto
de reglas esperadas, incluidas las de contexto exacto de los dos patrones de ARN, `Not*`, forma de
`Statement`, `SERVICE_PRINCIPAL_TRUST_SOURCE_ACCOUNT`, las tres reglas de SG en las cuatro formas
de declaración —inline, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` y
`aws_vpc_security_group_egress_rule`—, los cinco negativos de `SG_INLINE_WITH_SEPARATE_RULES` y los
cuatro negativos de `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED` (la prefix list de CloudFront solo se
admite como entrada TCP/443 en el SG del ALB), construidas sobre las direcciones expandidas reales
del módulo con dos AZ e instancias `[0]` y `[1]`) más la raíz HCL
`port-variable` que el CI planea offline: Checkov 3.4.17 no la detecta (falso
negativo documentado por puerto no literal) y el gate la marca `SG_OPEN_WORLD`. Un test falla si
alguna regla definida en `terraform_gate.py` no tiene un fixture negativo que la dispare. El paso de
Checkov sobre `port-variable` usa su código de salida real y exige JSON completo, resumen coherente
con `resource_count > 0`, cero `parsing_errors`, código 0 y cero hallazgos; la evidencia conserva el
código real y la salida completa.
5. **Checkov bloqueante sobre el Terraform real:** todos los checks de AWS (sin `--check`) sobre las
   raíces declaradas; clasificación por ejecución en hallazgos / sin hallazgos / error (código de
   salida inesperado, JSON ausente o incompleto, errores de parseo o timeout nunca dan verde);
   fixtures con conjunto exacto de checks esperados; se elimina `allow_deferred_real_terraform` y
   `evaluate_core` rechaza `DEFERRED`. Los 14 skips inline vigentes (cuatro de 4a: `CKV_AWS_18`,
   `CKV_AWS_144`, `CKV2_AWS_62`, `CKV_AWS_252`; `CKV2_AWS_3` en `aws_guardduty_detector`, no
   aplica en cuenta única sin Organizations, ADR-0003; `CKV2_AWS_57` en los dos secretos;
   `CKV_AWS_91` en el ALB y los seis de 4b-2b en `aws_cloudfront_distribution`: `CKV_AWS_86`,
   `CKV_AWS_374`, `CKV_AWS_305`, `CKV_AWS_310`, `CKV2_AWS_47` y `CKV2_AWS_32`; `CKV2_AWS_5` se
   retiró en 4b-2a y `CKV2_AWS_10` se retiró en 4c) están justificados en el código y listados en
   `docs/terraform-baseline.md`.
6. **Artefactos con retención limitada (14 días), nunca en Git:** `terraform-report` (reporte del
   gate, requerido), `terraform-plan-artifacts` (`plan.tfplan`, `plan.json`, resumen del plan sin
   valores, salida de `validate` y de `terraform test`) y `terraform-gate-fixtures`; el job `checkov`
   publica además `checkov-raw` con el JSON completo de Checkov.
7. **Sin acciones nuevas:** Terraform se instala con `.github/security/install_tool.py` (versión y
   SHA-256 fijados), así que no se agrega ninguna acción JavaScript nueva y no hay avisos de Node 20.

### Zona de tránsito / transición de la autoridad

- La autoridad de `security-policy` sigue siendo la **política de la rama base** copiada por
  `trusted_config.py` a `.security-config` (la usan `checkov`, `policy-evaluator` y la preparación
  del gate). El job `terraform` ejecuta `gate_policy.py` desde la copia de la base
  (`.security-config/.github/security/gate_policy.py`) siempre que exista en la base. En el PR 4a la
  base aún no lo tenía y se ejecutaba el del head (`gate_policy_source=head-bootstrap`); desde que
  la base lo contiene (main), el job usa la copia base y registra `gate_policy_source=base`;
  `head-bootstrap` queda solo si la base careciera de él. El workflow (evento `pull_request`),
  `trusted_config.py`, `gate_policy.py` en bootstrap y `terraform_gate.py` se ejecutan desde el PR:
  es el riesgo R-07, aceptado temporalmente y documentado desde el bloque 3; su corrección técnica
  es B4-05 (workflow, selección de configuración, plan y gate incluidos). R-07/B4-05 sigue abierto.
- La política de la base es autoritativa para el **contenido** de la política: `gate_policy.py`
  admite solo adiciones estrictas del candidato (nuevas excepciones/tolerancias con identidad nueva,
  variantes nuevas de fixture o superconjunto de reglas esperadas en variantes de la base) y toda
  excepción agregada exige razón y fuente oficial igual que las de la base. Si hay adiciones el
  reporte usa `policy_source=base-trusted-with-candidate-additions`, nunca `base-trusted`, y lista
  cada adición (id, recurso, acciones y recursos, razón y fuente) en `metadata.policy_additions` y
  en el resumen del job (`GITHUB_STEP_SUMMARY`). `check_base_rules` comprueba que el código
  candidato del gate reproduzca las reglas esperadas por los fixtures negativos de la base y ningún
  hallazgo en los positivos, pero es una regresión de fixtures, no una garantía técnica de
  procedencia del código candidato.
- El reporte distingue `gate_policy_source` (herramienta que preparó la política: `head-bootstrap`
  en este PR) de `policy_source` (`base-trusted`, `base-trusted-with-candidate-additions` o
  `head-candidate` solo si la base no tiene `terraform_gate`). El evaluador acepta
  `base-trusted-with-candidate-additions` y rechaza `policy_source=head-candidate` cuando la
  política base contiene `terraform_gate`; esa es la única definición cerrada como B4-02. El
  publicador (`main`) re-evalúa los reportes con código y política de `main`.
- **Mitigación humana, no técnica (R-07):** el ruleset `main-security` id `30632274` verificado por
  API de GitHub en solo lectura (`GET /repos/Nivek-AR/fleetsec-security-program/rulesets/30632274`,
  consulta `2026-12-29T13:04:17Z`) exige `require_code_owner_review: true` para PRs que modifican
  rutas con dueños en `.github/CODEOWNERS` (entre ellas `/.github/workflows/`, `/.github/security/`,
  `/.github/CODEOWNERS`, `/.github/ci/`, `.pre-commit-config.yaml`, `.gitleaks.toml` y
  `docs/security-pipeline.md`, con `@jeralingfree-alt` y `@jeralingpro-alt`; alcanza la aprobación de
  cualquiera de los code owners), `dismiss_stale_reviews_on_push: true` (un push nuevo descarta las
  aprobaciones previas como obsoletas si cambia el diff) y `require_last_push_approval: true` (hace
  falta al menos una aprobación posterior al último push por alguien distinto del último autor del
  push; un revisor previo puede volver a aprobar). Esto protege por revisión humana, no impide que
  un cambio aprobado del workflow, `trusted_config.py` o `terraform_gate.py` se ejecute desde el PR
  durante su propia corrida. B4-05 sigue abierto con ese alcance exacto.
- El job candidato no usa secretos ni permisos de escritura (`permissions` heredados:
  `contents: read`) y sólo lee el repo, ejecuta Terraform/Checkov y sube artefactos. El reporte debe
  demostrar, con IDs de ejecución, qué código y política rigieron en este PR.

### PR de prueba negativa post-merge (propuesto, no abierto en este PR)

Con la política nueva ya en `main`, abrir un PR temporal con: puerto 22 literal en un SG
(`SG_OPEN_WORLD`), puerto por variable en HCL (`SG_OPEN_WORLD` en el gate; Checkov sin hallazgo),
SG por defecto con reglas (`DEFAULT_SG_HAS_RULES`), un error de Checkov (raíz ausente o salida
inesperada → error, nunca verde) y módulo ausente (falla la declaración de raíz). Verificar el fallo
del job `terraform` y de `security-policy`, y cerrar el PR sin merge.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Que el job use siempre `.security-config` | cuando la base no tiene `terraform_gate` el gate no correría; la selección explícita registra qué política y qué herramienta rigieron (`policy_source` y `gate_policy_source`) |
| Gate basado sólo en Checkov | Checkov 3.4.17 no detecta puertos no literales ni `self = true` mixto (issue abierto #7745); el gate evalúa el plan ya resuelto |
| Plan online con credenciales ficticias sin aislar red | una llamada accidental al provider (STS, IMDS, un data source nuevo) podría pasar desapercibida; el namespace de red sin interfaces la convierte en fallo |
| Escanear `plan.json` con Checkov | no verifiqué la CLI de Checkov para planes en 3.4.17; el gate propio cubre el plan resuelto y Checkov cubre el HCL |

## Consecuencias

- Positivas: el Terraform real queda cubierto por dos controles independientes (Checkov sobre HCL y
  gate sobre el plan resuelto); el pipeline no puede quedar verde si Checkov falla o no puede correr.
- Riesgo: el pipeline suma un job y unos 2–4 minutos; se medirá con `measure_duration.py` y se
  reportará frente al objetivo de 15 minutos.
- Riesgo: las excepciones de wildcard son plantillas expandidas desde los valores del plan
  (`account_id`, región, partición, `name_prefix` y ARNs que construye el módulo); la correspondencia
  de recursos es uno a uno e independiente del orden. Agregar un servicio, ARN o condición nueva
  exige actualizar `policy.json`/el gate de forma explícita; el gate falla cerrado, no en silencio.
- Deuda registrada como B4-04: los contratos recurso a recurso (bucket→CMK, Flow Logs→destino y rol,
  CloudTrail→bucket, cobertura completa de lifecycle y deny TLS, matriz CMK→consumidor) hoy los
  aserta `terraform test`; el gate cubre las invariantes genéricas.

### Cierre de la transición (PR 4b-1, B4-01/B4-02)

- `run_checkov.py` exige la forma estructurada (`unsafe_fixtures` con `expected_checks`,
  `safe_fixtures`, `real_terraform_roots` declarado); se retiró la compatibilidad transitoria.
- La base ya contiene `terraform_gate`: `gate_policy.py` ejecutado desde la copia base cuando existe
  (en este PR desde el head por `head-bootstrap`) toma el contenido de la política base como
  autoritativo, admite solo adiciones estrictas del candidato y exige razón y fuente oficial en toda
  excepción agregada; `check_base_rules` es una regresión de fixtures sobre el código candidato, no
  una garantía de procedencia. El validador `port-variable` y `run_checkov.py` se ejecutan desde
  `.security-config/.github/security`; el gate `terraform_gate.py`, el workflow y `trusted_config.py`
  se ejecutan desde el PR (R-07).
- `evaluate_core.validate_trusted_report` exige `security_dir` obligatorio y directorio existente
  (si no, rechaza el reporte con falla cerrada) y rechaza `policy_source=head-candidate` cuando la
  política base contiene `terraform_gate` (definición única cerrada como B4-02), acepta
  `base-trusted-with-candidate-additions` y rechaza listar adiciones bajo `base-trusted`; el
  publicador evalúa con código y política de `main` (checkout `ref: main` en todos los jobs de
  `security-policy.yml`, verificado por test). `policy_source=head-candidate` queda solo para el
  bootstrap de una base sin `terraform_gate`. Ninguna prueba ni texto presenta como garantizado que
  modificar el workflow, `trusted_config.py`, `gate_policy.py` en bootstrap o `terraform_gate.py` no
  autoapruebe: eso no está garantizado y es R-07, con alcance exacto en B4-05 (workflow, selección
  de configuración, plan y gate incluidos) y mitigación solo humana (CODEOWNERS y aprobación
  posterior al último push del ruleset).
