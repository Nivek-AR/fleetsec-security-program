# Pipeline DevSecOps — Bloque 3

Documentación operativa del pipeline del entregable 01. Reglas de diseño en ADR-0010 a ADR-0015.

## Estructura

| Workflow | Trigger | Permisos | Qué hace |
|---|---|---|---|
| `.github/workflows/security-scan.yml` | `pull_request` a main, `push` a main, `schedule` semanal (lunes 03:00 UTC), `workflow_dispatch` solo diagnóstico (no está en `trusted_workflow.allowed_events`; no es autoridad del gate ni publica estado) | `contents: read` | Jobs visibles por separado (13 en total): `build-and-test`, `python-static`, `semgrep`, `trivy-fs`, `sbom`, `image-pin-check`, `trivy-image`, `checkov`, `terraform`, `gitleaks`, `expected-detection`, `dast-zap` y el evaluador interno no requerido `policy-evaluator`. |
| `.github/workflows/security-policy.yml` | `workflow_run` de Security Scan, `pull_request_review` (submitted/edited/dismissed), `schedule` cada 15 min (respaldo best-effort), `workflow_dispatch` con `pr_number` | `evaluate` solo lectura; `dispatch-watchdog` `contents: read` + `actions: write` (sin `statuses`); `publish-status` `statuses: write` + lecturas (sin `actions: write`) | Evalúa en un plan por PR desde `main`; despacha y **confirma** la corrida activa del vigilante (no basta HTTP 204) y recién entonces publica `security-policy`; el verde por break-glass sin confirmación se degrada a `failure`. Un error en un PR no impide armar el vigilante de otro. El `workflow_dispatch` con `pr_number` reevalúa manualmente un PR abierto (ver B3-M09). |
| `.github/workflows/break-glass-watchdog.yml` | `workflow_dispatch` lanzado por el publicador `security-policy` y encadenado por el propio watchdog | `watch` solo lectura; `publish-status` `statuses: write`; `chain` `contents: read` + `actions: write`; `finalize` `statuses: write` (sin `actions: write`) | Espera el vencimiento en chunks de hasta 330 min (máximo 5); revalida PR, HEAD, excepción, Issue, hallazgos y reviews en cada chunk con reintentos acotados; `chain_limit` publica `failure`; `chain` despacha y confirma la corrida siguiente; `finalize` (`if: always()`) cierra fallas, timeouts o cancelaciones del watch publicando `failure` sobre el HEAD abierto que coincide y nunca escribe sobre el SHA viejo. |
| `.github/workflows/break-glass-watchdog-supervisor.yml` | `workflow_run` `completed` sobre `Break-glass Watchdog` | lecturas + `statuses: write` (sin `actions: write`) | Supervisor independiente desde `main`: verifica la corrida y la correlación PR/SHA/clave/chunk contra la API (no solo por nombre), publica `failure` sobre el SHA exacto ante `failure`/`cancelled`/`timed_out`/`startup_failure` si el PR sigue abierto en el mismo HEAD, no escribe si el PR se cerró o el HEAD cambió, no contradice a otro watcher activo y repetir el evento es idempotente. Prueba real: solo se disparó para corridas manuales (PR #37); no para vigilantes creados por `GITHUB_TOKEN` (ver R-06/B3-M08). |
| `.github/workflows/security-medium-issues.yml` | `workflow_run` de Security Scan, `schedule` cada 15 min | `issues: write`, `actions: read`, `pull-requests: read`, `contents: read` | Crea o actualiza Issues `security/medium` con id estable por hallazgo ZAP MEDIUM y reconcilia corridas completadas del HEAD vigente. |
| `.github/workflows/security-critical-issues.yml` | `workflow_run` de Security Scan, `schedule` cada 15 min | `issues: write`, `actions: read`, `pull-requests: read`, `contents: read` | Crea o actualiza el Issue CRITICAL automático con los hallazgos bloqueantes exactos y reconcilia corridas completadas del HEAD vigente. |

Concurrencia: los escaneos de un mismo PR se agrupan por número de PR y cancelan corridas viejas; los
push/esquemas usan grupos únicos y nunca se cancelan. Los publicadores usan un grupo global por
publicador con `queue: max` y `cancel-in-progress: false`: GitHub permite hasta 100 pendientes por
grupo y las adicionales se cancelan/rechazan; el orden es FIFO por inicio de espera y no está
garantizado. Por eso se mantienen validaciones de SHA vigente/obsoleto, deduplicación por
identificador estable y reconciliación periódica cada 15 min desde `main` sin depender de bloqueo de
archivo local.

### Runtime de las Actions

Las Actions externas se fijan por SHA completo de 40 hex con el tag oficial en comentario y usan
releases oficiales que declaran `runs.using: node24` (GitHub retiró Node 20 de los runners el
23-09-2026): `actions/checkout` v5.1.0, `actions/setup-python` v6.3.0, `actions/setup-dotnet`
v5.4.0, `actions/cache/restore`/`save` v5.1.0, `actions/upload-artifact` v6.0.0 y
`actions/download-artifact` v7.0.0. El runtime de Node, .NET, Python y las imágenes de la aplicación
no cambia. `test_workflows.py` falla si una Action vuelve a un pin node20 o pierde el SHA completo, y
verifica el contrato de artefactos entre `security-scan.yml` y `policy-evaluator`.

## Jobs del escaneo y artefactos

| Job | Herramienta / versión | Reporte | Control |
|---|---|---|---|
| `build-and-test` | .NET 10.0.401, Python 3.12 | `build-test-report` | Restore locked-mode de los 7 proyectos, build Secure/Vulnerable/tests, `dotnet test`, unitarias del pipeline. Nunca se salta. |
| `python-static` | Ruff 0.17.8 + PyYAML 6.0.3 | `python-static-report` | Análisis recursivo de `.github/security`, `scripts/` y `poc/`: Ruff `F401,F821,F822,F823,F841`, sintaxis e importación de todos los módulos de `.github/security`. Bloqueante y exigido por `policy-evaluator`. |
| `semgrep` | Semgrep 1.190.0 | `semgrep-report` | 4 reglas C# propias; gate 0 HIGH/CRITICAL; diferencial con `--baseline-commit` en PR salvo cambios de configuración de seguridad; supresiones exactas por regla+ruta con razón/fecha/responsable/referencia. |
| `trivy-fs` | Trivy 0.77.0 | `trivy-fs-report` | CVSS v3 mayor entre fuentes con Roundup exacto de CVSS 3.1 por aritmética entera; directa >= 8.0 bloquea, indirecta >= 9.0 bloquea, relación desconocida, vector malformado o sin CVSS v3 bloquea; confirma `Relationship` direct/indirect de NuGet; registra el código de salida original y un fallo de herramienta bloquea siempre. |
| `sbom` | Trivy 0.77.0 CycloneDX | `sbom-report` + `sbom` | Publica `sbom.cdx.json` con componentes y relaciones sin filtrar; exige código de salida 0, inventario equivalente a los `packages.lock.json` y grafo de dependencias íntegro/reachable; un fallo o archivo parcial nunca se acepta. |
| `image-pin-check` | script Python | `image-pin-report` | Inventario de archivos versionados de Git: Dockerfiles/Containerfiles y YAML recursivos leídos con parser estructurado; resuelve FROM multilínea, `--platform`, etapas internas y `ARG`; rechaza `:latest`, imágenes externas sin `@sha256:` o sin resolver y acciones sin SHA de 40 hex; excluye solo fixtures declarados. |
| `trivy-image` | Trivy 0.77.0 | `trivy-image-report` + `ecs-task-storage-evidence` | Construye la imagen Secure del commit, registra su ID y ese mismo ID es el que analiza Trivy y el que ejecuta `poc/tests/ecs_task_ephemeral_storage.py --no-build` (sin reconstruir otra imagen); bloquea CRITICAL y registra el código de salida original; un fallo de herramienta o de la prueba de almacenamiento bloquea. |
| `checkov` | Checkov 3.4.17 | `checkov-report` + `checkov-raw` | Fixtures SG 22/3389 IPv4 e IPv6 (`CKV_AWS_24`/`CKV_AWS_25`): el seguro pasa y cada inseguro produce exactamente el check esperado; Terraform real (`modules/security-baseline` e `infra/staging`) escaneado con todos los checks de AWS; cada ejecución se clasifica en hallazgos / sin hallazgos / error y un error nunca da verde; sin `allow_deferred_real_terraform` (raíz ausente, sin `.tf` o 0 recursos falla). `checkov-raw` conserva el JSON completo 14 días. |
| `terraform` | Terraform 1.17.3 + provider AWS 6.75.0 + Checkov 3.4.17 | `terraform-report` (+ `terraform-plan-artifacts`, `terraform-gate-fixtures`) | Requerido sin break-glass. `fmt -check`, `init -backend=false -lockfile=readonly` (único paso con red: provider y lock), `validate`, `terraform test` con `mock_provider` (sin credenciales), plan offline de `infra/staging` y del fixture `port-variable` dentro de `sudo -n unshare -n` (sin red: un intento de llamada a AWS falla el job) y gate propio sobre `plan.json`: falla ante cualquier acción distinta de create, relación de dirección/configuración no resuelta (count/for_each, índices, claves, count.index, each.key, referencias indexadas y splats), SG abiertos 0.0.0.0/0 o ::/0 (incluido el default), SG default con reglas o ausente, NACL de data con reglas/ausente/asociada mal o compartida con otra NACL, asociación de subred app/data a tabla de su misma capa y VPC sin duplicados, rutas explícitas en tablas app/data (aws_route o bloque route, cualquier destino) e IGW fuera de public, controles base por instancia y por referencia al bucket (versionado, SSE-KMS con CMK y bucket keys desactivadas, PAB propio, lifecycle 180/GLACIER, deny TLS, Object Lock COMPLIANCE, todos los aws_s3_bucket y aws_cloudtrail, contraseñas 14/90/24, BPA de cuenta, KMS, Flow Logs, capas de subredes), wildcards fuera de excepciones exactas contra los valores del plan (partición/servicio/región/cuenta/tipo de recurso, correspondencia uno a uno independiente del orden; en key policies el `Resource: "*"` exacto es semántica de KMS y no wildcard, mientras en IAM/S3/trust requiere excepción; `Principal: "*"` bloqueado en todas; los wildcards de `Action` tienen excepción explícita; los dos patrones de ARN admitidos en condiciones —`vpc-flow-log/*` en la trust policy de Flow Logs y `arn:aws:logs:<region>:<cuenta>:*` en `ArnLike` de entrega `delivery.logs.amazonaws.com`— solo se aceptan con la declaración completa y condiciones exactas de su contexto oficial: Effect, Principal, Action, Resource y Condition sin claves extra y con un solo `aws:SourceAccount` igual al del plan), `NotAction`/`NotResource`/`NotPrincipal` en todas las políticas (`Allow` con `NotAction`/`NotResource` falla; `Allow` con `NotPrincipal` es `POLICY_UNPARSEABLE`; `Deny` con `NotAction`/`NotResource` se admite; `Deny` con `NotPrincipal` solo en bucket policy; elementos mutuamente excluyentes y `Statement` vacío/no objeto/con elementos no objeto son `POLICY_UNPARSEABLE`), `AdministratorAccess`, `kms:DescribeKey` de CloudTrail, las invariantes `CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED` (la prefix list de CloudFront solo se admite como entrada TCP/443 en el SG del ALB, con fixtures positivos y negativos en las cuatro formas de declarar reglas) y `SG_INLINE_WITH_SEPARATE_RULES` (un `aws_security_group` referenciado como `security_group_id` de una regla separada no puede configurar `ingress`/`egress` inline, ni vacíos; la relación se resuelve por referencia de la regla a su SG, no por mera presencia de tipos) y valores de seguridad desconocidos sin tolerancia documentada. Fixtures propios: 104 variantes (10 positivas + 94 negativas, incluidas direcciones expandidas [0]/[1], al menos una por cada regla definida en el gate, las tres reglas de SG en inline/`aws_security_group_rule`/ingress/egress, la invariante de trust con `aws:SourceAccount`, los cuatro positivos/negativos de la prefix list de CloudFront y los tres positivos/cinco negativos de `SG_INLINE_WITH_SEPARATE_RULES`; test que falla si falta cobertura) + raíz HCL `port-variable` que Checkov 3.4.17 no detecta; el resultado de Checkov sobre `port-variable` exige código de salida real 0, JSON completo, resumen coherente con `resource_count > 0`, cero `parsing_errors` y cero hallazgos, y la evidencia guarda el código real y la salida completa. |
| `gitleaks` | Gitleaks 8.30.1 | `gitleaks-report` | Gate con `.gitleaks.toml` (única excepción exacta V-10); reporte saneado sin secreto. |
| `expected-detection` | Semgrep 1.190.0 + Gitleaks 8.30.1 | `expected-detection-report` | Exige las 4 reglas en Vulnerable y 0 en Secure, y Gitleaks sin excepción V-10 detectando la credencial. |
| `dast-zap` | ZAP 2.17.1 (digest fijo) | `zap-report` (+ `zap-coverage`) | Staging efímero Secure + DynamoDB Local + inicializador + simulador FleetPay (`fleetpay-sim`, clave por corrida, sin puertos publicados), JWT verificado en `/auth/me`, `/api/v1/fleet/payments` verificado 2xx, Bearer por entorno del proceso ZAP, OpenAPI import + spider + requestor autenticado + activeScan, cobertura ≥ 80% (esperada 9/9) contando solo 2xx o 4xx esperadas autorizadas/justificadas por operación en la política (nunca 401/404/5xx); reporta aparte las solicitudes autenticadas no contadas y el detalle de códigos por operación. |
| `policy-evaluator` | script Python | `policy-evaluator-report` | Evaluador interno no requerido; calcula resultado desde artefactos. |

**Procedencia del código y de los reportes (R-07 y B4-02/B4-05).** Los scanners de
`security-scan.yml` ejecutan código del PR (head candidato) con la política y el código de seguridad
de la rama base copiados por `trusted_config.py` cuando existen en la base (para `checkov`,
`run_checkov.py`, `check_port_variable_checkov.py` y `gate_policy.py`); el publicador privilegiado
re-evalúa los reportes con código y política de `main`. El workflow (evento `pull_request`),
`trusted_config.py`, `terraform_gate.py` y la selección de código siguen ejecutándose desde el PR:
es el riesgo R-07 aceptado temporalmente y documentado desde el bloque 3, con corrección técnica en
B4-05 (workflow, selección de configuración, plan y gate incluidos). La mitigación es humana
—revisión CODEOWNERS y aprobación posterior al último push del ruleset `main-security` (ver más
abajo)—, no una garantía técnica.

Para el gate de Terraform, la base `main` **ya contiene** `.github/security/gate_policy.py`, por lo
que el job `terraform` ejecuta la copia de la base `.security-config/.github/security/gate_policy.py`
y registra `gate_policy_source=base`; `head-bootstrap` queda reservado para un bootstrap en el que
la base no tenga `gate_policy.py` (ya no es el caso de este repositorio). La política de la base es
autoritativa para el **contenido** de la política: las entradas de base no pueden modificarse ni
eliminarse y solo se admiten adiciones estrictas del candidato (nuevas excepciones/tolerancias con
identidad nueva, variantes nuevas o superconjunto de reglas esperadas). Toda excepción agregada
exige razón y fuente oficial (`https://docs.aws.amazon.com/...` con sección) igual que las de la
base; las tolerancias nuevas también documentan razón y fuente. Si el candidato agrega excepciones
o tolerancias, `policy_source=base-trusted-with-candidate-additions` (nunca `base-trusted`); sin
adiciones, `base-trusted`; solo en un bootstrap sin `terraform_gate` en la base se usa
`head-candidate`. El reporte (`metadata.policy_source`, `metadata.gate_policy_source`,
`metadata.policy_additions`) y el resumen del job (`GITHUB_STEP_SUMMARY`) listan cada adición con
id, recurso, acciones y recursos, razón y fuente. `check_base_rules` verifica que el código
candidato reproduzca las reglas esperadas por los fixtures negativos de la base y ningún hallazgo
en los positivos, pero es una regresión de fixtures y no demuestra procedencia del código
candidato. El publicador evalúa con código y política de `main`, y
`evaluate_core.validate_trusted_report` rechaza un reporte `terraform-gate` con
`policy_source=head-candidate` cuando la política base contiene `terraform_gate`, acepta
`base-trusted-with-candidate-additions` y rechaza adiciones listadas bajo `base-trusted`. El
parámetro `security_dir` es obligatorio (sin valor por defecto) y debe ser un directorio existente;
si no lo es, el reporte se rechaza (falla cerrada), y todos los llamadores —incluidos
`policy_evaluator.py`, `publish_policy.py`, `publish_critical_issues.py` y
`publish_medium_issues.py`— lo pasan. Desde 4b-2a, además, si el árbol de seguridad confiable que
ejecuta la evaluación (pasado como `security_dir`) contiene `.github/security/gate_policy.py`,
rechaza cualquier reporte `terraform-gate` cuyo `gate_policy_source` no sea `base`; la condición se
evalúa contra ese árbol y no contra la metadata del reporte (pruebas negativas `base-trusted` con
`head-bootstrap` y `head-candidate`, positiva con `base`, y negativa de directorio inexistente). Eso no cierra R-07/B4-05: **R-07/B4-05 sigue abierto** porque
`gate_policy_source` es metadata del reporte y `terraform_gate.py`, `trusted_config.py`, el workflow
y la selección de código continúan ejecutándose desde el PR, sin garantía técnica de procedencia de
todo el pipeline.

### Identificadores de hallazgo

El `id` de cada hallazgo es `<scanner>:<rule>:<path>` y, cuando dos hallazgos distintos comparten
scanner, regla y ruta, lleva un discriminador para que no colisionen:

| Parser | Discriminador | Motivo |
|---|---|---|
| `trivy-image`, `trivy-fs` | `PkgName:InstalledVersion`, `PkgPath` cuando existe y un hash corto del tuple crudo | Un mismo CVE afecta a varios paquetes del mismo target (por ejemplo `gcc-14-base`, `libgcc-s1`, `libstdc++6`); el hash separa tuples que el prefijo legible no distingue |
| `semgrep` | línea y columna iniciales del resultado (solo línea si no viene columna) | Una misma regla puede coincidir en varias líneas del mismo archivo, o dos veces en la misma línea |
| `gitleaks` | línea y columna iniciales del hallazgo (solo línea si no viene columna) | Dos secretos de la misma regla pueden estar en el mismo archivo o en la misma línea |
| `terraform-gate` | hash corto del mensaje | La misma regla puede repetirse en el mismo recurso con mensajes distintos |
| `image-pin` | hash corto del mensaje | Un mismo `FROM` puede reportar dos problemas distintos en la misma línea (ARG sin resolver y referencia sin fijar) |

El `id` se sanea (los caracteres fuera de `[A-Za-z0-9._:/@[]{}+-]` pasan a `-`) y se acota a 240
caracteres: cuando el saneado cambia el valor crudo o el resultado supera el límite, se añade un
sufijo `sha256` truncado calculado sobre el valor crudo, de modo que el saneado o el recorte no
hagan colisionar dos entradas crudas distintas; los ids cuya forma cruda ya es segura y cabe en el
límite quedan sin sufijo.

`checkov` (`check_id:resource:archivo`) y `zap` (`plugin:método:ruta`, formato por endpoint
registrado en ADR-0012, con el mismo saneado y tope de longitud) descartan repeticiones con su
propio conjunto `seen`, así que no emiten `id` duplicados: la clave de descarte es
`check_id`/recurso/archivo en Checkov y `plugin`/método/ruta en ZAP, de modo que una alerta o un
check distinto que comparta esa clave no se emite como segundo hallazgo. `image-pin` incluye la línea en la ruta y un hash corto del mensaje; `python-static` incluye la
línea y la columna en la regla de Ruff (las de sintaxis e importación conservan su regla); `sbom`, `expected-detection`, `build-and-test` y
`policy-evaluator` no emiten hallazgos.

Un `id` repetido sigue fallando cerrado: `evaluate_core.recompute_blocking` lanza
`PipelineError("duplicate finding id: <id saneado>")`, con el id saneado y acotado por
`sanitize_text` (redacta secretos y tokens largos antes de publicar), y `publish_policy.py` publica
esa causa en la descripción de `security-policy` en lugar de solo el tipo de excepción. Ningún
archivo de política (`policy.json`, `suppressions.json`, `gate_policy.py`) referencia ids de Trivy:
las supresiones se comparan por `(regla, ruta)` y las excepciones de break-glass contra los
`blocking` del run vigente, así que el formato del `id` no exige migración.

### Mapeo de severidades ZAP

| `riskcode` ZAP | Clasificación | Efecto |
|---|---|---|
| 3 | HIGH | Bloquea `security-policy` (como HIGH/CRITICAL). |
| 2 | MEDIUM | Crea o actualiza un Issue `security/medium` con id estable; no bloquea por sí solo. |
| 1 | LOW | Informativo en el reporte saneado. |
| 0 | INFORMATIONAL | Informativo en el reporte saneado. |

Los reportes publicados eliminan evidencia, ataques, cabeceras y cuerpos; no contienen usuarios,
JWT, Bearer ni cabeceras Authorization.

### Decisión sobre `workflow_dispatch` (B3-M09)

`workflow_dispatch` se retiró de `trusted_workflow.allowed_events` en `.github/security/policy.json`;
eventos confiables de Security Scan: `pull_request`, `push` y `schedule`. El trigger manual de
`security-scan.yml` se conserva solo para diagnóstico (por ejemplo, verificar runtime o tools), pero
una corrida con evento `workflow_dispatch` no es autoridad del gate: `publish_policy.verify_run` la
rechaza con `PipelineError("untrusted workflow event")` (falla cerrado), el plan registra el error y
no publica estado, y los publicadores MEDIUM/CRITICAL terminan con exit 1 sin crear ni actualizar
Issues. Justificación: una ejecución manual no corresponde al flujo de gate de PR/push/schedule y
aceptarla como fuente confiable permitiría estados sobre SHA fuera de ese flujo; es preferible
rechazarla explícitamente. La reevaluación manual sigue disponible en `security-policy.yml`
(`workflow_dispatch` con input `pr_number`): el plan busca la última corrida `pull_request`
completada del HEAD del PR abierto y publica/actualiza su estado; sin `pr_number` responde
`no_pr_number_provided` sin publicar. Condición de cierre conservada: decisión documentada, tests y
evidencia; cubierta por
`test_publisher_main.py::PublishPolicyMainTests::test_workflow_run_manual_security_scan_dispatch_is_untrusted_and_not_published`,
`PublishMediumMainTests::test_unsupported_event_and_untrusted_manual_scan_do_not_publish`,
`PublishCriticalMainTests::test_unsupported_event_and_untrusted_manual_scan_do_not_publish`,
`test_publishers.py::TrustedWorkflowEventTests::test_manual_security_scan_dispatch_is_untrusted_and_not_processed`,
`test_pipeline.py::PipelineTests::test_trusted_workflow_events_exclude_manual_security_scan_dispatch` y
`test_workflows.py::SecurityPolicyWorkflowTests::test_manual_security_scan_dispatch_is_not_a_trusted_event_but_publisher_manual_reevaluation_remains`.

## `security-policy` y ruleset

- **Ruleset vigente de `main`:** id `30632274`, nombre `main-security`, `enforcement: active`, condiciones
  `refs/heads/main`, sin `bypass_actors`. Exige **dos checks obligatorios**: `security-policy`
  (estado de commit publicado solo por `security-policy.yml` desde `main`, `integration_id: 15368` de
  GitHub Actions) y `build-and-test` (job de `security-scan.yml`, `integration_id: 15368`), con
  `strict_required_status_checks_policy: true` y `do_not_enforce_on_create: false`. Además: PR
  obligatorio con `required_approving_review_count: 1`, `require_code_owner_review: true`,
  `dismiss_stale_reviews_on_push: true`, `require_last_push_approval: true`, resolución de threads,
  `allowed_merge_methods: ["merge"]`, `require_extra_approval_for_unattributed_changes: true`,
  `non_fast_forward` y `deletion`. Exportación API con fecha de consulta `2026-12-29T13:04:17Z` en
  `evidence/ruleset-30632274.json`; payload editable sincronizado en
  `.github/security/ruleset-main.json`.
- **Verificación de solo lectura por API (2026-12-29T13:04:17Z):** `GET /repos/Nivek-AR/fleetsec-security-program/rulesets/30632274`
  (y `/rules/branches/main`) confirma `require_code_owner_review: true` con `CODEOWNERS` que asigna
  `@jeralingfree-alt` y `@jeralingpro-alt` a `/.github/CODEOWNERS`, `/.github/workflows/`,
  `/.github/security/`, `/.github/ci/`, `.pre-commit-config.yaml`, `.gitleaks.toml` y
  `docs/security-pipeline.md` (además de `*`): todo PR que modifica `.github/` o el pipeline exige la
  aprobación de un code owner (si hay varios dueños, la de cualquiera de ellos alcanza, según
  *Available rules for rulesets → Require a pull request before merging → Require reviews from code
  owners*,
  https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets).
  `dismiss_stale_reviews_on_push: true` descarta como obsoletas las aprobaciones previas cuando un
  push nuevo cambia el diff del PR (GitHub registra el estado del diff aprobado), y
  `require_last_push_approval: true` exige al menos una aprobación de alguien distinto de quien hizo
  el último push (un revisor previo puede volver a aprobar); juntas, tras un commit nuevo no alcanza
  la aprobación vieja para fusionar. Son controles de revisión humana del ruleset, no impiden que el
  código aprobado del PR se ejecute durante su propia corrida (R-07/B4-05).
- **Qué hace `require_extra_approval_for_unattributed_changes`:** según la documentación oficial de
  GitHub (*Available rules for rulesets → Require a pull request before merging → Additional approval
  for unattributed Copilot pull requests*,
  https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets),
  está habilitado por defecto en rulesets nuevos y existentes; cuando Copilot abre un pull request no
  atribuido a una persona, el ruleset exige una aprobación adicional sobre el número configurado
  (con 1 aprobación configurada, exige 2 aprobaciones de personas con permiso de escritura). No
  cambia el conteo de los PR abiertos por Nivek-AR; las 2 aprobaciones de break-glass (`jeralingfree-alt`
  y `jeralingpro-alt`) se validan en `security-policy`, no en el conteo general del ruleset.
- El publicador descarga y valida los reportes reales de todos los jobs esperados, recalcula blocking
  con la política de `main`, exige `report.complete == true`, `commit == head SHA`, ausencia de
  errores y consistencia con la conclusión de cada job. Un job `failure` no explicado por hallazgos,
  `cancelled`, `timed_out`, `skipped` o un artefacto ausente bloquea.
- **No exceptuables (5 jobs en `policy.json`, `allow_break_glass: false`):** `build-and-test`,
  `python-static`, `sbom`, `expected-detection` y `policy-evaluator`. `policy-evaluator` es el
  evaluador interno no requerido por el ruleset, pero igualmente no exceptuable: si falta o es
  inválido bloquea. **Exceptuable no perdona un job fallido ni un reporte ausente:** los jobs con
  `allow_break_glass: true` solo pueden ser cubiertos cuando su conclusión es `failure` y tienen
  blocking findings reales coincidentes con la excepción; un job fallido sin blocking, un
  `cancelled`/`timed_out`/`skipped`, un reporte ausente o inválido, o un `build-and-test` en rojo
  son hard failures no cubiertos por break-glass (`evaluate_source_run` en `publish_policy.py`).
- **Fork:** un PR de fork sin `workflow_run.pull_requests` se resuelve por repositorio/rama de origen,
  SHA, repositorio destino y base `main`, exigiendo un único PR abierto; cero o varias coincidencias
  fallan cerrado. El SHA del run se compara con el HEAD actual antes de procesar y antes de publicar;
  si el PR avanzó, el resultado viejo no publica sobre el HEAD nuevo. En real (PR #32): un fork
  limpio puede pasar el gate normal — head `5cc95e6913300519fdde02a2cc33df1cc5967987`, Security Scan
  run `52140710065` 12/12 success, publisher run `52140958120` publicó `security gate passed` el
  2026-12-27T16:55:14Z — pero no puede usar break-glass: head
  `4c4ebc30414f21ac22bb880d1309052056d09df4`, Security Scan `52141977324` 12/12 success y publisher
  failure `blocked: fork cannot use break-glass` a las 17:05:51Z.
- Las reviews `COMMENTED` no cambian el estado de la última revisión (solo `APPROVED`,
  `CHANGES_REQUESTED` y `DISMISSED`); los publicadores de Issues MEDIUM/CRITICAL reabren y comentan
  un Issue cerrado cuando el hallazgo sigue activo en el resultado vigente, actualizan su evidencia
  y serializan búsqueda, creación, actualización y reapertura; un informe viejo no reabre un hallazgo
  inactivo.
- Los publicadores de Issues leen `/repos/{repo}/issues?state=all&labels=...&per_page=100` y paginan
  hasta la última página corta (`publish_medium_issues.list_labeled_issues`), sin tope de 20
  páginas/2.000 Issues; el mismo lector se usa para `security/critical`. No usan `/search/issues`
  (la Search API está limitada a 1.000 resultados), por lo que ese límite no aplica a este camino.
  Tests: `test_publishers.py::RecurrentIssueTests::test_medium_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page`
  y `test_critical_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page` (2.051
  Issues; actualizan el Issue de la página 21 sin duplicarlo).
## Break-glass

Archivo en el PR: `.security/break-glass.json` (esquema `fleetsec.break-glass.v1`, ejemplo en
ADR-0012). El publicador exige:

- Conjunto exacto de `authorized_findings` igual a los hallazgos bloqueantes actuales (ni falta ni
  sobra uno).
- `created_at`/`expires_at` en UTC, `expires_at > now`, vida máxima 24 horas.
- Issue abierto con label `security/critical`, marcador de PR exacto y mismo conjunto de hallazgos.
- Dos aprobaciones vigentes de `jeralingfree-alt` (id 373279215) y `jeralingpro-alt` (id 373278785):
  IDs verificados por API, cuentas distintas con permiso de escritura, no autoras del PR, dueñas
  CODEOWNERS de todos los archivos afectados, última review `APPROVED` con `commit_id` igual al
  `pull_request.head.sha` actual. Una review posterior que pide cambios o descarta invalida; una
  review `COMMENTED` no cambia el estado. Estas 2 aprobaciones se validan solo en el break-glass a
  través de `security-policy`; el ruleset normal exige 1 aprobación de CODEOWNERS.
- Los forks no pueden usar break-glass; un PR de fork que falla un escáner no es integrable.

Reevaluación de vencimiento: el verde por break-glass solo se publica después de que
`security-policy` despache y **confirme** una corrida visible de `break-glass-watchdog.yml`
identificada por `workflow_id`, `path`, evento `workflow_dispatch`, rama `main`, repositorio y
`display_title` con correlación exacta PR/SHA/clave/chunk (nunca por `run["name"]`, que con
`run-name` es el título); el `workflow_id` se resuelve por la API desde el `path` y si no se puede
resolver se falla cerrado (sin ID fijo en `policy.json`); la publicación re-verifica esa corrida
activa por identidad justo antes de escribir el estado. La confirmación posterior al POST captura
los IDs existentes de la correlación antes de despachar y exige una corrida nueva con identidad
exacta y estado activo o `completed`/`success` (una corrida previa fallida o cancelada no confirma);
si no aparece dentro del límite, falla para que `finalize` publique `failure`. La exclusión entre
corridas de la misma clave y tramo depende exclusivamente de los grupos de concurrencia de GitHub
(publicador global `security-policy-publisher` con `queue: max`; vigilante
`break-glass-watchdog-<key>-<chunk>` con `cancel-in-progress: false`), sin bloqueo propio. Una
respuesta de la API dañada o incompleta falla cerrado y no confirma ni se toma como ausencia de
duplicado; una corrida completa que no es nuestro vigilante (otra rama, otro workflow, título que no
corresponde) se ignora. También es dañado y falla cerrado: `workflow_dispatch` sin `head_branch`,
`completed` con `conclusion` nula o fuera de los valores reales de la API, no completada con
`conclusion` no nula, `status`/`conclusion` fuera de los valores reales (`action_required` es solo
conclusión válida con `status=completed`, nunca status), o `created_at` inválido. El inventario usa
dos consultas acotadas: (a) ventana de 53.5 h (`max_lifetime_hours` 24 + cadena máxima 27.5 +
`inventory_margin_hours` 2) filtrada por `created`; y (b) una consulta por status activo real
(`queued`, `in_progress`, `waiting`, `pending`, `requested`) para corridas activas más antiguas que
la ventana. Cada consulta pagina `per_page=100` con tope realista `inventory_max_results=200` / 2
páginas y `inventory_query_attempts=2` intentos completos: cada intento exige el mismo `total_count`
en todas las páginas, IDs únicos iguales al total, sin respuestas parciales y dentro del
tope; ante inconsistencia real de paginación (total distinto entre páginas, ID duplicado, corrida
omitida por inserción, conteo parcial) descarta todo lo leído, reinicia la consulta desde la página 1
sin mezclar intentos y, si persiste, falla cerrado explícito. Solo esas inconsistencias de paginación
reintentan la consulta completa: los errores de transporte (`TransportError`), de API
(`GitHubApiError`, incluidas respuestas malformadas) y de rate limit (`RateLimitError`) conservan su
clasificación en todas las capas y no repiten la lectura del inventario. Dedupe global por `id`; `list_watchdog_runs` siempre lanza error explícito y
nunca confunde fallo con inventario vacío. El tramo que cubre el vencimiento duerme hasta
`expires_at` + 30 s (`expiry_verify_margin_seconds`), recalcula lo que falta al despertar, hace la
verificación final después del margen y publica `failure` en esa misma corrida sin encadenar. Si la confirmación
falta, la corrida no está visible o el
despacho falla, se publica `failure` (`blocked: break-glass watchdog not confirmed`) sobre el SHA
exacto. El plan se evalúa por PR y un error en un PR no impide armar el vigilante de otro. El
watchdog espera en chunks de hasta 330 minutos (máximo 5), con relectura completa y reintentos
acotados de excepción, Issue, reviews y política; si la verificación persiste fallida, o al llegar a
`chain_limit`, publica `failure`. Un error al consultar corridas para deduplicar falla cerrado. El
job `finalize` (`if: always()`) cierra dentro del mismo workflow fallas, timeouts o cancelaciones del
`watch` y fallas de `chain` publicando `failure` sobre el HEAD abierto coincidente; el `chain` verifica
la identidad del tramo actual y crea una sola corrida del tramo siguiente. El supervisor
independiente `break-glass-watchdog-supervisor.yml` (`workflow_run` `completed`, código solo de
`main`, lecturas + `statuses: write`) verifica la identidad de la corrida, que esté completada y su
correlación exacta con el evento `workflow_run` contra la API y publica
`failure` ante conclusiones `failure`, `cancelled` o `timed_out` (y `startup_failure`), sin escribir
sobre el SHA viejo si el PR se cerró o el HEAD cambió, sin contradecir otro watcher activo y de forma
idempotente ante eventos repetidos. Plazo máximo de excepción: **24 horas**. El `schedule` cada 15
minutos queda solo como respaldo best-effort porque GitHub puede retrasar u omitir corridas
programadas. La prueba real de BG-5 (PR #37) mostró que los eventos generados por `GITHUB_TOKEN` no
disparan `workflow_run`: el supervisor solo se disparó con las corridas manuales `52182910911`
(`active_watcher_exists`) y `52222372225` (`conclusion_success`), no con los tramos del pipeline
`52182654258`/`52222282343`; por eso la segunda capa real es `finalize` más la reevaluación del
publicador, y la brecha del supervisor queda como R-06/B3-M08. La exclusión del grupo de
concurrencia `break-glass-watchdog-<key>-<chunk>` se verificó en real en PR #37 (duplicado
`52182964610` detectó al primero `52182654258` y no encadenó ni publicó éxito; sin bloqueo propio).

Aislamiento de errores del publicador: el modo `plan` no falla el job por errores de un PR
(devuelve 0, emite anotaciones y summary, y el plan incluye una decisión `failure` sobre el SHA
exacto del PR identificable con error); `dispatch-watchdog` y `publish-status` corren con `always()`
sin depender de `needs.evaluate.result == 'success'`; el job de publicación incluye los errores del
plan y termina en exit 1 después de publicar el resto, dejando el error visible. Si la consulta de
vigilantes existentes falla, no se despacha y ese PR queda sin verde (`failure` verificable). En el
supervisor, un fallo al leer la corrida o el PR (`run_unreadable`/`pr_unreadable`) termina en error
con exit 1, no en skipped.

### Resultado BG-5 y limitación del supervisor

- **BG-5 intento PR #34 — evidencia inválida:** head `5588d21bc0c3c74065687d1b4da1b0a71b591331`,
  key `711061921d41022d7f95900ddd975adf`. Los watchdogs `52151666408` y `52151830214` se
  cancelaron; los publishers `52151591949` y `52151632550` publicaron failure `blocked: break-glass
  watchdog not confirmed`; no apareció una tercera corrida y el SHA conservó failure. Causa: el
  defecto de identificación por `run["name"]` con `run-name` (dos despachos para la misma clave y
  tramo). PR #34 cerrado sin merge.
- **BG-5 repetido PR #37 — aprobado:** head `471124734dfcce742fb226c91370ee9244e5010f`, key
  `5b14eb9ed289ad0b571c34868953b306`, excepción con vencimiento `2026-12-28T08:33:00Z`. Tramo 1
  canónico `52182654258` (chunk 1, cerrado 04:11:48Z); duplicado manual cancelado `52182879287`;
  duplicado ejecutado `52182964610` (04:12:00Z action `duplicate`, sin chain ni publish-status,
  finalize `safe_state`); tramo 2 confirmado `52222282343` (04:11:30Z, `chunk=2`). Verificación
  post-vencimiento a las 08:33:39.974Z (> margen 08:33:30Z) y failure publicado a las 08:34:11Z
  sobre el SHA exacto, status id `62686414869`, descripción `blocked: break-glass invalid
  (break-glass exception expired)`. Sin chunk 3 ni corridas posteriores a 08:34:38Z. PR #37 cerrado
  sin merge tras la verificación. **Aprobado con evidencia real.**
- **Limitación real del supervisor:** en PR #37 las únicas corridas del supervisor fueron
  `52182910911` (`skipped active_watcher_exists`) y `52222372225` (`skipped conclusion_success`),
  ambas disparadas por corridas manuales de `Nivek-AR`; no hubo corrida del supervisor para el
  tramo 1 ni el tramo 2 creados por `github-actions[bot]` con `GITHUB_TOKEN`, porque los eventos
  generados por `GITHUB_TOKEN` no disparan `workflow_run`. Consecuencia: el supervisor no es una
  segunda capa independiente para los vigilantes lanzados por el pipeline; la segunda capa real es
  `finalize` más la reevaluación del publicador (`pull_request_review`/`schedule`). La brecha queda
  registrada como R-06 y B3-M08.

## Consumo de API y límites de tasa

Límite de referencia: el `GITHUB_TOKEN` de GitHub Actions tiene **1.000 solicitudes por hora por
repositorio**, compartido por todos los workflows del repositorio
(https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#rate-limits
y https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). Máximo de
paginación: 100 resultados por página y 1.000 resultados por consulta filtrada
(https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api). La consulta
`created` usa la sintaxis de fechas de búsqueda
(https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax#query-for-dates)
y los filtros `event`/`status`/`created` están documentados en
https://docs.github.com/en/rest/actions/workflow-runs?apiVersion=2022-11-28#list-workflow-runs-for-a-workflow.

Con la configuración real (`inventory_max_results=200`, `inventory_max_pages=2`,
`inventory_query_attempts=2`, `inventory_margin_hours=2`, `verify_attempts=3`,
`confirm_attempts=5`, `expiry_verify_margin_seconds=30`, `api_limits`: jobs/artefactos 1 página,
validación 2 páginas, 13 jobs requeridos, 1 artefacto extra sbom, 2 aprobadores, 5 chunks de
330 min, `api_hourly_limit=1000`, `api_reserve_requests=200`), `watchdog_api_budget(policy)` calcula
**solicitudes HTTP efectivamente enviadas** (no llamadas lógicas):

Supuestos de conteo HTTP: `_request_raw(retries=3)` hace como máximo **3 intentos totales** por
llamada lógica (inicial + 2 reintentos de transporte/5xx; el único reintento de rate limit consume
uno de esos intentos, no se suma aparte); las descargas de artefacto son **2 solicitudes HTTP** cada
una (API + descarga redirigida); cada reintento de capa superior (`verify_attempts=3` en lectura,
evaluación, dedupe y lookup; `inventory_query_attempts=2` por consulta; `confirm_attempts=5`
sondeos) multiplica las solicitudes de esa operación sin doble conteo. El sondeo de confirmación
post-POST usa **solo** la consulta `created` de la ventana (1 consulta); el snapshot previo y el
dedupe usan las 6 consultas (ventana + 5 status activos).

| Operación | HTTP máximas | Cálculo |
|---|---:|---|
| Inventario completo (snapshot/dedupe) | 72 | 6 consultas × 2 páginas × 3 intentos HTTP × 2 intentos de consulta |
| Sondeo de confirmación post-POST | 12 | 1 consulta `created` × 2 páginas × 3 intentos HTTP × 2 intentos de consulta |
| Despacho inicial (incluye confirmación) | 219 | resolver 3 + existente 72 + snapshot 72 + POST 3 + 5×12 (lookup con reintentos: 219) |
| Chain despacho | 222 | resolver 3 + tramo actual 3 + búsqueda/snapshot 144 + POST 3 + 5×12 (reintento de búsqueda: 222) |
| Tramo de vigilancia (dos evaluaciones con reintentos) | 531 | duplicado 75 + 2×(PR+archivo 18 + evaluación 210) |
| Revalidación final de tramo | 228 | PR+archivo 18 + evaluación 210 |
| Inicio de tramo siguiente | 303 | dedupe 75 + PR+archivo 18 + evaluación 210 |
| Pico ventana móvil 60 min: revalidación final + chain + inicio siguiente | **753** | 228 + 222 + 303 |
| Pico ventana móvil 60 min: plan + despacho inicial + publicación + inicio primer tramo | **799** | 136 + 219 + 75 + 66 + 303 |
| Cadena completa (5 chunks, 4 chains, publicación/finalize, 27.5 h) | 4.350 | ~158 HTTP/hora promedio; límite 1.000/hora |

Cada evaluación (PR+archivo y evaluación) usa las **14 descargas** (13 jobs requeridos + el
artefacto extra `sbom`): 14 llamadas lógicas × 3 intentos HTTP = 42 + 14 descargas × 2 = 28 → **70**
por intento, y con `verify_attempts=3` → **210** por evaluación. El `plan` del publicador es 136
(`workflow_plan_http` = 70 + 3 de `get_pr` + (1+20)×3 de verificación de run/PR) y la revalidación
de publicación es 75 (resolver 3 + inventario 72).

Margen: `max_single = 531` deja **469** solicitudes frente a 1.000; picos 753 y 799 quedan por
debajo de **800** (`1.000 - 200` reservadas para los demás workflows). El peor pico modelado en
ventana móvil de 60 minutos es `worst_peak = max(max_single, peak_chain_tail, peak_initial) = 799`
(`peak_chain_tail=753`, `peak_initial=799`; la cadena completa de 4.350 solicitudes abarca 27,5 h,
~158/h promedio, y no es un pico de 60 min). `available_for_other_workflows` se recalcula desde ese
peor pico: `hourly_limit - worst_peak - reserve = 1.000 - 799 - 200 = **1**` (no
`1.000 - max_single - 200 = 269`), porque `peak_initial = 799` deja un margen real de 1 frente a
800. El campo es informativo (no un límite aplicado); `test_watchdog` hace cumplir el margen con la
aserción explícita, verifica `worst_peak == 799` y `available_for_other_workflows == 1`, y agrega un
job requerido negativo que supera 800; ningún job requerido nuevo puede agregarse sin revisar ese
presupuesto y sus tests. La prueba `WatchdogApiBudgetTests` deriva todos los valores de la
configuración real y de las constantes de `common.py` (`DEFAULT_REQUEST_RETRIES`,
`ARTIFACT_DOWNLOAD_HTTP_REQUESTS`), simula ventanas móviles de 60 minutos (revalidación final +
chain, despacho inicial) y falla si `max_single` o cualquier pico supera
`api_hourly_limit - api_reserve_requests`; también incluye un detector negativo que falla si se
suben topes/reintentos y la prueba explícita
`test_available_for_other_workflows_uses_worst_peak_not_max_single`.

Ante **403/429 por límite de API**, `common.GitHubClient` no reintenta de forma agresiva: hace como
máximo **un** reintento y solo si `Retry-After` (segundos o fecha HTTP) o `X-RateLimit-Reset` indica
una espera que quepa en `GITHUB_RATE_LIMIT_MAX_WAIT_SECONDS` (60 s por defecto, menor al timeout
mínimo de job de 4 min). Si no hay espera utilizable, la espera excede el presupuesto o el límite
persiste tras el reintento, lanza `PipelineError` y el flujo falla cerrado sin aceptar ninguna
confirmación positiva ni publicar éxito. El margen de verificación de vencimiento (30 s) cabe
holgadamente en el timeout de 355 min del job `watch`.

**Riesgos residuales de plataforma:** (1) la latencia de la cola de GitHub entre tramos encadenados
puede demorar el arranque del tramo siguiente; el tramo que cubre el vencimiento no depende de
encadenar porque verifica vencido y publica `failure` en la misma corrida. (2) Una corrida activa más
antigua que la ventana puede cambiar de estado entre las consultas filtradas por status y quedar
omitida (caso reproducido: `queued` durante la consulta `in_progress`, luego `in_progress` durante la
consulta `queued`; queda activa pero fuera del inventario). Sin agregar mecanismos nuevos, cada consumidor queda acotado y probado con esa omisión: el
dedupe del despacho/snapshot puede despachar un vigilante duplicado o fallar la confirmación
(`watchdog_run_not_visible`) publicando `failure` sobre el SHA exacto; el dedupe del watch puede
duplicar el vigilante o publicar `failure`; el supervisor publica `failure` sobre el SHA exacto o se
detiene sin escribir. Nunca se da un inventario por completo sin demostrarlo, nunca se publica
`success` sin vigilante confirmado y nunca se escribe sobre un SHA viejo.

Cuentas: `jeralingfree-alt` y `jeralingpro-alt` son dos identidades de una misma persona; demuestran
el mecanismo técnico y no constituyen segregación real de funciones. Un PR de fork nunca usa
break-glass.

## Secretos y pre-commit

- Primera barrera: hook local en `.pre-commit-config.yaml` que ejecuta
  `gitleaks git --pre-commit --staged --config .gitleaks.toml --redact`; no se configura nada global
  fuera del repo. Instalación: `pre-commit install`.
- Segunda barrera: job `gitleaks` del pipeline con la misma configuración y la única excepción exacta
  de V-10 anclada a valor y ruta (`src/FleetSec.Api.Vulnerable/FleetPay.cs`).
- Supresiones adicionales documentadas en `.github/security/suppressions.json`: solo los tres
  fixtures sintéticos preexistentes que disparan reglas genéricas (probe de `scripts/run-evidence.sh`,
  JWT `alg:none` de prueba en `poc/tests/secure_startup.py` y nombres de parámetros RSA en
  `lab/FleetSec.Secrets/Program.cs`) llevan `gitleaks:allow` inline en la línea exacta; no se añadió
  ninguna allowlist general a `.gitleaks.toml`.
- `expected-detection` ejecuta Gitleaks con una configuración derivada sin allowlist y confirma la
  detección de la credencial sin imprimir su valor.
- Push protection del repositorio permanece activa; las pruebas negativas generan secretos dentro del
  runner y no se suben a ramas.

## Cachés y duración

Cachés `actions/cache/restore`/`save` fijadas por SHA: NuGet por lockfiles/global.json; pip por
versión de herramienta y Python; binarios Trivy/Gitleaks por versión y OS. La base de vulnerabilidades
de Trivy no se cachea. Los PR de fork no guardan cachés. La duración se mide con
`.github/security/measure_duration.py --pr <N> --label sin_cache|con_cache`; objetivo ≤ 15 minutos de
punta a punta incluyendo la publicación de `security-policy`.

## Estado de verificaciones post-merge (2026-12-28)

Completadas sobre `main`: ruleset `30632274` aplicado, verificado por API y sincronizado; dos checks
obligatorios (`security-policy` y `build-and-test`) y creador `integration_id: 15368`; publicación
real de `security-policy` desde `main`; Issues MEDIUM/CRITICAL reales; break-glass con las dos
cuentas y su vencimiento; BG-1 a BG-6, concurrencia, fork y ruleset smoke de la fase B; BG-5 con
PR #34 (evidencia inválida) y PR #37 (aprobado); migración Node 24 (PR #39, merge `54ffcfb`) con
Security Scan y publicadores post-merge sin advertencias Node 20. Pendiente: supervisor para
vigilantes lanzados por el pipeline (`GITHUB_TOKEN`), cubierto como R-06/B3-M08; el Terraform real del
bloque 4a se incorpora en el PR 4a con el job requerido `terraform` y Checkov bloqueante (ver
sección siguiente); los riesgos y deuda restantes están en la sección final.

## Bloque 4a — Terraform y gate de planes (PR 4a)

El estado `DEFERRED` se eliminó: `run_checkov.py` falla si una raíz declarada no existe, no tiene
`.tf` o Checkov evaluó 0 recursos, y `evaluate_core` rechaza `DEFERRED` y exige
`real_terraform.status`, recursos > 0, fixtures ok e inventario de skips inline. Checkov corre con
todos los checks de AWS sobre `modules/security-baseline` e `infra/staging`; los 14 skips inline
vigentes (cuatro de 4a: `CKV_AWS_18`, `CKV_AWS_144`, `CKV2_AWS_62`, `CKV_AWS_252`; `CKV2_AWS_3`
en `aws_guardduty_detector` —no aplica en cuenta única sin Organizations, ADR-0003—; `CKV2_AWS_57`
en los dos secretos de la app; `CKV_AWS_91` en el ALB; y los seis de 4b-2b en
`aws_cloudfront_distribution`: `CKV_AWS_86`, `CKV_AWS_374`, `CKV_AWS_305`, `CKV_AWS_310`,
`CKV2_AWS_47` y `CKV2_AWS_32`; `CKV2_AWS_5` se retiró en 4b-2a y `CKV2_AWS_10` se retiró en 4c)
están justificados en el código y listados en `docs/terraform-baseline.md`; `CKV2_AWS_3` cubre 17
instancias en el resumen de Checkov (30 skipped por raíz).

El job `terraform` (requerido, sin break-glass) agrega `fmt -check`, `init -backend=false
-lockfile=readonly`, `validate`, `terraform test` con `mock_provider`, plan offline sin red y el gate
`terraform_gate.py` sobre `plan.json` con fixtures propios. El gate resuelve cada instancia del plan
contra su configuración y referencias con count/for_each, exige acciones create, valida asociaciones
de capa, rutas privadas, NACL de data, SG por defecto, controles base por bucket/instancia y
excepciones exactas contra los valores del plan. El paso de Checkov sobre la raíz `port-variable` usa
su código de salida real y exige JSON completo, resumen coherente con `resource_count > 0`, cero
`parsing_errors`, código 0 y cero hallazgos; la evidencia conserva el código real y la salida
completa. Detalle de controles, matriz CMK, excepciones de wildcard, tolerancias de valores
desconocidos y fuentes oficiales en `docs/terraform-baseline.md`; decisiones en
`docs/adr/0016-terraform-security-baseline-4a.md` y
`docs/adr/0017-terraform-plan-gate-and-trust-zone.md`.

Evidencia del PR 4a: `evidence/block4a-pr/` se regenera para el código final y declara explícitamente
en `run-metadata.txt` el SHA del código probado, su run y el SHA del commit documental final
(`tested_code_sha`, `tested_code_run_id`, `documentation_commit_sha`). La ejecución final en CI
queda identificada en `run-metadata.txt`, `checkov-summary.txt`, `checkov-report.json` y
`gate-report.json` (`commit` = SHA probado).

- `checkov`: `complete=true`, 5/5 fixtures ok, cobertura del Terraform real en las dos raíces,
  0 fallidos y 10 skips inline justificados (dos raíces × 5 checks documentados); el JSON completo
  queda como artefacto `checkov-raw` con su SHA-256 en `checkov-summary.txt`.
- `terraform` (candidato): `policy_source=head-candidate`, plan offline dentro de
  `sudo -n unshare -n` con 40 recursos, gate `status=clean`, 69 fixtures ok (68 variantes + raíz
  `port-variable`), Checkov sobre la raíz `port-variable` validado con su código real 0, JSON
  completo, `resource_count=1`, `parsing_errors=0` y 0 hallazgos (`CKV_AWS_24` no la detecta)
  mientras el gate la marca `SG_OPEN_WORLD`; la evidencia del paso guarda el código real y la salida
  completa.
- Evidencia resumida versionada en `evidence/block4a-pr/`: `terraform-validate.txt`,
  `terraform-test.txt`, `plan-summary.json` (recuento por tipo, sin valores), `checkov-summary.txt`,
  `checkov-report.json`, `gate-report.json`, `run-metadata.txt`, `artifact-hashes.txt` y
  `pipeline-duration.json`. Los artefactos crudos (`plan.tfplan`, `plan.json`, `checkov-raw.json`,
  zip de artefactos) quedan sólo en el CI con retención de 14 días, nunca en Git.



**Zona de confianza en el PR 4a (histórico).** La autoridad sigue siendo la política de la rama base que
`trusted_config.py` copia a `.security-config` (la usan `checkov` y `policy-evaluator`). El job
`terraform` usa la política base cuando contiene `terraform_gate`; mientras la base no la tenga,
emite un warning y ejecuta la **política y el código candidatos del head** registrando
`policy_source=head-candidate` en el reporte. Pasa a ser autoridad recién con el merge. El job
candidato no usa secretos ni permisos de escritura. La evidencia de qué código y política rigieron
en el PR 4a, con IDs de ejecución, está en `evidence/block4a-pr/` y en la sección de evidencia de
`docs/traceability-matrix.md`.

**Método del plan sin red.** Provider con los cuatro `skip_*` y credenciales ficticias por entorno;
sin backend ni data sources que consulten AWS; `plan` y `show -json` dentro de
`sudo -n unshare -n -- bash -c ...` (namespace de red sin interfaces). Si `unshare -n` no está
disponible el job falla; nunca corre un plan con red. Artefactos `plan.tfplan`, `plan.json`, resumen
del plan (recuento por tipo, sin valores), salida de `validate` y de `terraform test` quedan sólo
como artefactos del CI con retención de 14 días, nunca en Git. Evidencia resumida en `evidence/`.

## Resultados de verificación pre-merge (PR #3, 2026-12-27)

Todos los casos siguientes se ejecutaron sobre commits de la rama del PR #3 o de PR temporales
cerrados sin merge. Los PR temporales #4 y #5 quedaron `CLOSED` sin merge.

| Caso | Commit | Herramienta / versión | Resultado esperado | Resultado real | Enlace |
|---|---|---|---|---|---|
| Pipeline positivo completo | `49c4374` | Semgrep 1.190.0, Trivy 0.77.0, Checkov 3.4.17, Gitleaks 8.30.1, ZAP 2.17.1, .NET 10.0.401 | Todos los jobs en success; SBOM presente; ZAP >=80%; `policy-evaluator` passed | 11/11 jobs success; SBOM 65 componentes/66 relaciones; ZAP 9/9 (ratio 1.0); trivy-fs direct=9/indirect=52; Checkov DEFERRED; evaluator passed=true | [run 52049044031](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031) |
| `build-and-test` requerido | `49c4374` | .NET 10.0.401 + Python 3.12 | 0 fallos, restore locked, build y pruebas | success (199 pruebas .NET + 31 unitarias del pipeline) | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446275) |
| Semgrep positivo + supresiones exactas | `49c4374` | Semgrep 1.190.0 | 0 HIGH/CRITICAL, 4 supresiones específicas en Vulnerable | success, 4 supresiones exactas, 0 blocking | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446152) |
| Detection esperada (4 reglas Vulnerable/no Secure + Gitleaks sin V-10) | `49c4374` | Semgrep 1.190.0 + Gitleaks 8.30.1 | 6/6 casos OK | success, 6/6 casos | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446200) |
| Trivy filesystem real NuGet | `49c4374` | Trivy 0.77.0 | `Relationship` direct/indirect presente, 0 blocking | success, direct_packages=9 indirect_packages=52 | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446213) |
| SBOM CycloneDX | `49c4374` | Trivy 0.77.0 | CycloneDX con inventario y relaciones | success, 65 componentes, 66 relaciones | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446163) |
| Image pin control | `49c4374` | script 1.0.0 | 0 `:latest`/sin digest/acciones sin SHA | success, 83 referencias OK | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446101) |
| Trivy image Secure | `49c4374` | Trivy 0.77.0 | 0 CRITICAL | success, 0 blocking (40 hallazgos no críticos) | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446144) |
| Checkov fixtures | `49c4374` | Checkov 3.4.17 | 5/5 fixtures correctos; real Terraform DEFERRED | success, `real_terraform=DEFERRED` | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935445850) |
| Gitleaks gate | `49c4374` | Gitleaks 8.30.1 | 0 hallazgos con excepción exacta V-10 | success, 0 blocking | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446099) |
| ZAP DAST real autenticado | `49c4374` | ZAP 2.17.1 (digest fijo) | staging efímero, JWT verificado, cobertura >=80%, 0 High/Critical | success, coverage 9/9=1.0, 2 hallazgos INFORMATIONAL, reportes saneados | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031/job/160935446117) |
| Negativo Semgrep: SQL concatenado, credencial, alg:none y XXE en Secure | `d2f9c01` (PR #4 cerrado) | Semgrep 1.190.0 | 4 hallazgos HIGH bloquean | failure, 4 blocking (`hardcoded-credential`, `jwt-alg-none`, `sql-concat`, `xml-external-entities`); expected-detection falla por 4 matches en Secure | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049300058/job/160936280153) |
| Negativo Trivy image CRITICAL | `d2f9c01` (PR #4 cerrado) | Trivy 0.77.0 | CRITICAL bloquea | failure, 2 CRITICAL (`CVE-2026-70188`, `CVE-2026-88092`) en runtime 10.0.12 pinneado | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049300058/job/160936280263) |
| Negativo imagen `:latest`/sin fijar | `d2f9c01` (PR #4 cerrado) | image-pin 1.0.0 | bloquea `:latest` sin digest | failure, `image-pin:unpinned-image-or-action:docker/Dockerfile.vulnerable:13` | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049300058/job/160936279851) |
| Negativo Checkov SG abiertos 22/3389 | `d2f9c01` (PR #4 cerrado) | Checkov 3.4.17 | SG 0.0.0.0/0 y ::/0 en 22/3389 bloquean | failure, `CKV_AWS_24` y `CKV_AWS_25` sobre `terraform/unsafe-negative.tf` | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049300058/job/160936280099) |
| Negativo Gitleaks con AWS/JWT/contraseña DB falsos generados en runner | `e29c840` (PR #5 cerrado) | Gitleaks 8.30.1 | exit 1, 3 bloqueos, sin secreto en reporte | exit 1, 3 blocking (aws-access-token, jwt, generic-api-key), `no_secret_in_report` | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304494/job/160936291951) |
| Negativo ZAP High/Medium simulado | `e29c840` (PR #5 cerrado) | parser ZAP 2.17.1 | High bloquea; Medium es candidato a Issue | High bloquea `zap:40018:GET:/api/v1/vehicles`; Medium `zap:10038:GET:/api/v1/drivers/1` queda como candidato | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304494/job/160936292013) |
| Fixtures Trivy deterministas | `e29c840` (PR #5 cerrado) | parser Trivy 0.77.0 | 7.9 directa pasa; 8.0 bloquea; 8.9 indirecta pasa; 9.0 bloquea; relación desconocida y sin CVSS v3 bloquean | 6/6 casos con resultado esperado | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304494/job/160936291615) |
| Negativo detección esperada perdida (regla rota) | `e29c840` (PR #5 cerrado) | Semgrep 1.190.0 | `expected-detection` falla | failure: `expected Semgrep rule did not detect src/FleetSec.Api.Vulnerable/FleetPay.cs: fleetsec-csharp-hardcoded-credential` | [job](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304221/job/160936292087) |
| Negativo escáner saltado / informe ausente | `e29c840` (PR #5 cerrado) | workflow + evaluator | gitleaks skipped no produce reporte y el evaluador lo marca missing (bloqueo real verificado en fase B PR #12 en `main`) | job gitleaks skipped; `policy-evaluator` reporta `pipeline:missing-report:gitleaks` e `invalid-report:expected-detection`; prueba sin informes marca 10 missing | [run](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304221) / [job missing](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304494/job/160936291900) |

Nota histórica: la tabla anterior es evidencia pre-merge del PR #3 (2026-12-27). El vencimiento real
de break-glass, la cadena y el supervisor se probaron después en BG-5 (PR #34 evidencia inválida;
PR #37 aprobado con runs `52182654258`, `52182879287`, `52182964610`, `52222282343`, `52182910911`,
`52222372225` y failure post-vencimiento status `62686414869`), con la limitación del supervisor
documentada en R-06/B3-M08.

## Pruebas de la fase B (2026-12-27, evidencia real)

Todas se ejecutaron en PR temporales cerrados sin merge sobre `main`; las cabeceras y estados se
verificaron por API.

| Prueba | PR / head | Evidencia (runs / estado / Issue) | Resultado |
|---|---|---|---|
| Ruleset smoke (checks obligatorios y aprobación CODEOWNERS) | PR #10 `fcda8785118fe3791bdeadf9d068510c5ea535fc` | Security Scan `52120900340` 12/12 success; publisher `52121135292` success; aprobado por `jeralingfree-alt`; cerrado sin merge | PASS |
| Evaluador manipulado + hallazgo bloqueante no debe pasar | PR #11 `2c3d7d98ee201dbfb44b52e021c51b81d52335c8` | Scan `52122790136` failure; `security-policy` failure `blocked: 2 security finding(s) require break-glass` 14:30:33Z; Issue #15 | PASS (bloqueado) |
| Reporte de escáner ausente (gitleaks) | PR #12 `02085cefcd7ffb0594fd7b7d24882d9d83e0911a` | Scan `52122797284` success; `security-policy` failure `blocked: missing report artifact gitleaks-report` 14:30:52Z | PASS (bloqueado) |
| Issue MEDIUM real: crear/actualizar/reabrir sin duplicados | PR #13 `fa54be5ed2461277920cd661aad4affbec1ef2f6` | Scan `52124065828` (crear/actualizar) y `52124517412` success; `security-policy` success 14:45:12Z; Issue #17 `security/medium` con id estable | PASS |
| Issue CRITICAL real: crear/actualizar/reabrir | PR #14 `e0fd36f19f9439a53301d43e5f43d6b2f44f9ada` | Scans `52124073767` y `52124523027` failure; `security-policy` failure `blocked: 1 security finding(s) require break-glass` 14:44:31Z; Issue #16 | PASS |
| Concurrencia de dos PR (publishers serializados, Issues atómicos) | PR #18 `7e3ef36bf18c5afbaeccbb0e63dc2694723d59a7`, PR #19 `b6392f4aa4a49695ad6f69817cb723089f4088b1` | Scans `52124965100`/`52124969046` completados 14:47:48Z/14:47:52Z; `security-policy` failure 14:48:07Z/14:48:24Z; Issues #20 y #21 distintos, sin duplicados | PASS |
| BG-1: hallazgo bloqueante sin break-glass | PR #22 `7bb00d76c383f962ce40563deeaa7f46d6f41154` | Scan `52125378091` failure; `security-policy` failure `blocked: 1 security finding(s) require break-glass` 14:51:39Z; Issue #24 | PASS |
| BG-2: 0/1 aprobación bloquea, 2 válidas pasan | PR #23 `b8de50433d89a84f5f572de9e4303496e70f89ec` | Publisher runs `52127621092` y `52128296997`; success `security gate passed via break-glass until 2026-12-27T18:52:48Z` 15:13:09Z; luego failure expired 21:37:02Z; Issue #25 | PASS |
| BG-3: push nuevo invalida aprobaciones previas | PR #26 `ff68676d1da659ad324866ddedb8aa927f47ae1b` | Scan `52131350244` failure; publishers `52131349512`/`52131350559`; `security-policy` failure `blocked: break-glass invalid (break-glass approver jeralingfree-alt latest review is not APPROVED)` 15:39:45Z; Issue #27 | PASS |
| BG-4: excepción no lista todos los blockers | PR #28 `ff8d1f1fe0bc748b7de83e369858210b6ab40d70` | Scan `52131830783` failure; publishers `52132685001`/`52139072707`; `security-policy` failure `blocked: break-glass invalid (break-glass findings do not exactly match current blockers)` 16:39:43Z; Issue #29 | PASS |
| BG-6: build-and-test rojo no se salta | PR #30 `e4c1aafae40f6be5844c058135b0fea735dcb369` | Scan `52132368327` failure con `build-and-test` FAILURE; publishers `52139200101`/`52139247800`; `security-policy` failure `blocked: build-and-test failed (never skipped)` 16:41:10Z; Issue #31 | PASS (bloqueado) |
| Fork: gate normal y rechazo de break-glass | PR #32 `5cc95e6913300519fdde02a2cc33df1cc5967987` y `4c4ebc30414f21ac22bb880d1309052056d09df4` | Scans `52140710065`/`52141977324` success 12/12; publisher `52140958120` success 16:55:14Z; luego `security-policy` failure `blocked: fork cannot use break-glass` 17:05:51Z | PASS |
| BG-5 intento: evidencia inválida | PR #34 `5588d21bc0c3c74065687d1b4da1b0a71b591331` | Watchdogs `52151666408` y `52151830214` cancelados; publishers `52151591949`/`52151632550` failure `blocked: break-glass watchdog not confirmed`; sin tercera corrida; cerrado | FAIL de la prueba (evidencia inválida por defecto de identificación) |
| BG-5 repetido: vencimiento, cadena y concurrencia | PR #37 `471124734dfcce742fb226c91370ee9244e5010f` | Chunk1 `52182654258`, duplicado cancelado `52182879287`, duplicado ejecutado `52182964610`, chunk2 `52222282343`; supervisors `52182910911`/`52222372225`; failure post-vencimiento 08:34:11Z status `62686414869`; sin chunk 3; cerrado | PASS (aprobado) |

## Node 24 (B3-M03, PR #39)

Migración completada en PR #39 (head `4448134e2917ba1e4370d73ebbdf15ca90072865`, merge
`54ffcfb947d9e16ff339434e38bde75d6c2fa426`), acciones fijadas por SHA a releases oficiales
`runs.using: node24`: `actions/checkout` v5.1.0, `actions/setup-python` v6.3.0,
`actions/setup-dotnet` v5.4.0, `actions/cache/restore`/`save` v5.1.0, `actions/upload-artifact`
v6.0.0 y `actions/download-artifact` v7.0.0. Prueba local: 259 tests de pipeline + 199 .NET,
`python-static` 0, `image-pin-check` 0, YAML y `git diff --check`; test de regresión que falla si
una Action vuelve a node20 o pierde el SHA completo (`test_workflows.py`). Evidencia real:
Security Scan del PR `52325069551` 12/12 success y sin warnings Node 20; publicadores del PR
`52325454827`/`52325454806`/`52325454752` success (advertencia Node 20 solo porque ejecutaban
workflows de `main` previos al merge); post-merge: Security Scan push `52327861005` 12/12 success y
publicadores `52328205575`/`52328205545`/`52328205661` success, todos sin advertencias Node 20;
dispatch manual de verificación `52328253985` success 12/12 sin warnings, cuyos publicadores
`workflow_run` fallaron/saltaron por evento `workflow_dispatch` no soportado entonces; decisión y
cierre posteriores en B3-M09: `workflow_dispatch` retirado de `allowed_events`, por lo que una
corrida manual de Security Scan no es autoridad del gate ni publica estado.

## Medición de duración (B3-M07)

`measure_duration.py` fue corregido para exigir correlación estricta: `head_sha` del Security Scan
igual al HEAD del PR y rama/evento/ruta exactos; estado `security-policy` sobre ese mismo SHA con
`target_url` apuntando al `scan_run_id` exacto; corrida `Security Policy Publisher` (`workflow_run`,
mismo workflow/path) cuya ventana de `publish-status` exitoso contiene el timestamp del estado y que
fue creada después de completarse el scan; si falta o es ambigua alguna correlación falla con exit 1.
Salida con `scan_run_id`, `publisher_run_id`, `publisher_job_id` y `security_policy_status_id`
explícitos. Tests en `.github/security/tests/test_measure_duration.py` (8 casos: cadena válida y
fallos por SHA incorrecto, status sin `target_url`, publisher sin ventana, publisher anterior al
scan, correlación ambigua, status anterior al scan y error CLI).

Medición real de la corrección final con el script corregido (inicio `created_at` del Security Scan →
`created_at` del estado `security-policy` publicado), sobre el commit de implementación
`7a5648eb2cccdd7c409f1c596a2bf276e863cd0d` (PR #53):

| PR | SHA medido (`tested_implementation_sha`) | Scan run | Publisher run (job) | Status id | Inicio UTC | Publicación UTC | Duración |
|---|---|---|---:|---|---|---|---|---:|
| #53 (implementación) | `7a5648eb2cccdd7c409f1c596a2bf276e863cd0d` | `52990404763` | `52991302405` (`164074484062`) | `62952711162` | 2026-12-31T15:26:18Z | 2026-12-31T15:32:50Z | 392 s (6.53 min) |

La medición queda registrada en `evidence/final-review/pipeline-duration.json` y
`evidence/final-review/run-metadata.txt`; el head final (commit solo de documentación/evidencia) tiene
su propio run de CI registrado en la descripción del PR #53 y distinguido como `final_head_sha` sin
cambiar código después de medir. El objetivo de 15 minutos se cumple ampliamente; el job `terraform`
(331 s) fue el más largo en este run.

**Optimizaciones con evidencia:**

- **Paralelización:** en PR #40 los 11 jobs de escaneo arrancaron en paralelo entre 15:57:56Z y
  15:58:04Z; el más largo fue `dast-zap` 15:57:57Z–15:59:34Z (97 s), seguido por `trivy-image` 41 s y
  `build-and-test` 38 s. `policy-evaluator` depende de los 11 (`needs` + `if: always()`) y corrió
  15:59:41Z–15:59:48Z (7 s); el publisher arrancó 15:59:51Z y publicó 16:00:22Z. El cuello de botella
  es `dast-zap`, no la suma secuencial de jobs.
- **Caché:** PR #40 restauró NuGet (`nuget-Linux-b825...`), Trivy (`trivy-0.77.0-Linux-x64`),
  Gitleaks (`gitleaks-8.30.1-Linux-x64`), Semgrep (`pip-Linux-3.12-semgrep-1.190.0`), Checkov
  (`pip-Linux-3.12-checkov-3.4.17`) y DAST (`pip-Linux-3.12-dast-pyyaml-6.0.3`) exitosamente. La
  única comparación histórica sin/con caché (runs pre-merge `52049834901` sin caché 99 s vs
  `52049044031` con caché 114 s) corresponde a 11 jobs y no aísla la causalidad temporal; en las
  corridas actuales de 13 jobs todas usaron caché y no hay una corrida reciente sin caché
  comparable, por lo que no se declara ahorro cuantificado. La anomalía de la caché pip de
  `build-and-test` quedó corregida en B3-M04: restore y save usan la misma clave exacta versionada
  `pip-${{ runner.os }}-3.12-pyyaml-6.0.3-ruff-0.17.8`, sin `restore-keys` que mezcle cachés de
  otras herramientas.
- **Escaneo incremental Semgrep:** en PR con cambios que no tocan configuración de seguridad el log
  muestra `semgrep mode=differential` (por ejemplo PR #28 run `52131830783`, job `semgrep` 23 s)
  usando `--baseline-commit`; cuando el PR cambia reglas/supresiones/workflows se ejecuta
  `semgrep mode=full` (PR #39 run `52325069551`, job 26 s; push main `52327861005`, job 18 s),
  porque `.github/workflows/` está en `semgrep.security_config_paths`. La optimización está activa y
  evidenciada; su ahorro de tiempo es acotado en este tamaño de repositorio.

## Limitaciones conocidas, riesgos aceptados y deuda técnica

El listado consolidado de mejoras no exigidas por la ficha está en la sección «Desafíos y Próximos
Pasos» del README; esta sección conserva el detalle, la evidencia y las condiciones de cierre del
backlog B3/B4.

### Riesgos aceptados y limitaciones

| ID | Evidencia | Impacto | Prioridad | Condición de cierre |
|---|---|---|---|---|
| R-01 Latencia de cola entre tramos | ADR-0012 §6; docs/security-pipeline; tests `test_expiry_exactly_at_chunk_limit_waits_through_margin_without_chain`, `test_chunk_tail_within_expiry_margin_waits_through_expiry_without_chain` | Un tramo siguiente puede arrancar tarde; el tramo que cubre el vencimiento verifica tras el margen y publica `failure` sin encadenar, pero la cola puede acortar la ventana efectiva | Media | Aceptado como riesgo de plataforma; cerrar/reevaluar si la latencia medida afecta la ventana o se cambia la política de márgenes |
| R-02 Transición de estado entre consultas por status | Tests R4/R6 en `test_watchdog.py` y `test_publisher_main.py` (`test_watch_omitted_old_active_queued_transition_not_duplicate_and_never_success`, `test_queued_to_in_progress_omission_*`) | Una corrida activa antigua puede omitirse entre consultas; nunca produce `success` sin vigilante confirmado ni escritura sobre SHA viejo, solo duplicado/verificación fallida/`failure` | Media | Aceptado como riesgo de plataforma; cerrar con una consulta/API consistente o garantía de GitHub, conservando los tests de no-falso-verde |
| R-03 Disponibilidad de GitHub | Tests de rate limit/transporte en `test_watchdog.py`; fallos visibles de publisher/supervisor; `schedule` best-effort | Una caída, rate limit o ausencia de ejecución de workflow/supervisor puede retrasar o impedir la publicación de estado; el flujo falla cerrado y no publica éxito no confirmado | Media | Riesgo externo aceptado; se monitorea y se reintenta en la próxima reevaluación; sin cierre local completo |
| R-04 Dos cuentas de una misma persona | ADR-0006, `docs/threat-model.md`, README §10; cuentas `jeralingfree-alt` (373279215) y `jeralingpro-alt` (373278785) | Las dos aprobaciones de break-glass demuestran el mecanismo técnico, pero no son segregación de funciones real | Alta para producción / aceptada en la prueba | Producción con dos roles/personas distintas y cuentas organizacionales; en la prueba queda declarado y aceptado |
| R-05 Deriva del ruleset | Exportación API `evidence/ruleset-30632274.json` consultada 2026-12-28T15:58:02Z; `.github/security/ruleset-main.json` sincronizado; ruleset `30632274` activo | El archivo versionado podía divergir de `main` (faltaban `allowed_merge_methods`, `require_extra_approval_for_unattributed_changes`, `required_reviewers`, `do_not_enforce_on_create`) | Cerrado | **Cerrado por el punto 3**: archivo sincronizado y documentado; reabrir si la API diverge en el futuro |
| R-06 Doble falla vigilante + finalize sin supervisor para corridas del pipeline | BG-5 PR #37: supervisores `52182910911` y `52222372225` solo por corridas manuales; sin supervisor para chunk1 `52182654258` ni chunk2 `52222282343` (creados por `GITHUB_TOKEN`); eventos `GITHUB_TOKEN` no disparan `workflow_run` | Si `watch`/`publish-status` y `finalize` fallan en una corrida lanzada por el pipeline, el supervisor no se dispara; el estado puede quedar desactualizado hasta la próxima reevaluación del publicador (`schedule` best-effort) | Alta | Implementar y verificar B3-M08 (supervisor con token de GitHub App o emparejado por `workflow_dispatch`) con prueba real de falla de vigilante lanzado por pipeline |
| R-07 Procedencia del código de los scanners y del gate | El publicador re-evalúa los reportes con código y política de `main`, pero los scanners, el workflow (`pull_request`), `trusted_config.py`, `gate_policy.py` en bootstrap y `terraform_gate.py` se ejecutan desde el PR; `gate_policy.py` sí se ejecuta desde la copia base cuando existe en la base (la base ya lo contiene), el reporte registra `gate_policy_source` y `policy_source` con sus adiciones y el evaluador rechaza `gate_policy_source` distinto de `base` cuando el árbol confiable contiene `gate_policy.py`, pero el reporte de un scanner o del gate no demuestra por sí mismo la procedencia del código que lo ejecutó (todo el pipeline, no sólo Checkov/Terraform) | Un PR podría alterar código de scanner, workflow o gate para producir un reporte que el publicador acepte como válido; las mitigaciones actuales (CODEOWNERS sobre `.github/` con `require_code_owner_review`, `dismiss_stale_reviews_on_push` y `require_last_push_approval` del ruleset) son revisión humana, no garantía técnica | Alta | Abierto en B4-05 con alcance exacto: verificación técnica de procedencia del código ejecutado por todo el pipeline, incluidos workflow, selección de configuración (`trusted_config.py` y selección/ejecución de `gate_policy.py`), plan y gate (`terraform_gate.py`), con prueba real |

### Deuda técnica (backlog)

| ID | Evidencia | Impacto | Prioridad | Condición de cierre |
|---|---|---|---|---|
| B3-M01 (cerrado en corrección final) IDs únicos en el lector | Evidencia original: `evaluate_core.py` ignoraba silenciosamente finding IDs repetidos (`if fid in seen_ids: continue`) al recalcular blocking. **Cierre:** `evaluate_core.recompute_blocking` lanza `PipelineError("duplicate finding id: <id saneado>")` ante un ID repetido, con el id acotado y redactado por `sanitize_text`, y `validate_trusted_report` propaga el error (falla cerrado, sin `continue`); test de regresión `test_pipeline.py::PipelineTests::test_duplicate_finding_ids_fail_closed_in_recompute_and_trusted_validation` (LOW+HIGH con el mismo ID y `blocking=[]` antes pasaba, ahora falla y exige la causa con el id saneado). Ampliación posterior: los hallazgos que pueden compartir scanner, regla y ruta llevan discriminador (paquete, versión instalada, `PkgPath` y hash del tuple crudo en Trivy; línea y columna en Semgrep y Gitleaks, línea sola si no viene columna; hash del mensaje en el gate de Terraform y en `image-pin`), el id se sanea y se acota con sufijo hash cuando el saneado pierde caracteres o supera 240, y `publish_policy.py` publica la causa saneada en la descripción de `security-policy` | Un reporte con IDs duplicados puede ocultar un segundo hallazgo con el mismo ID y distinta severidad; con el cierre falla cerrado y nunca ignora el duplicado | Media | **Cerrado en corrección final:** `validate_trusted_report`/`recompute_blocking` rechazan IDs duplicados con error y test de regresión; condición de cierre conservada |
| B3-M02 (cerrado en corrección final) `available_for_other_workflows` | Evidencia original: `publish_policy.py` calculaba `1000 - max_single(531) - reserve(200) = 269` aunque el peor pico modelado es `peak_initial=799`. **Cierre:** `watchdog_api_budget` expone `worst_peak = max(max_single, peak_chain_tail, peak_initial) = 799` y calcula `available_for_other_workflows = hourly_limit - worst_peak - reserve = 1.000 - 799 - 200 = 1`; tests `test_watchdog.py::WatchdogApiBudgetTests::test_watchdog_api_budget_uses_real_policy_and_detects_excess` y `test_available_for_other_workflows_uses_worst_peak_not_max_single`; `docs/security-pipeline.md` §Consumo de API actualizado | El campo informativo ya no sobreestima el margen disponible frente al peor pico (antes 269; ahora 1 con reserva de 200); no es un límite aplicado | Baja | **Cerrado en corrección final:** recalculado desde el peor pico (`worst_peak=799`, `available_for_other_workflows=1`), test explícito y documentación actualizados; condición de cierre conservada |
| B3-M04 (cerrado en corrección final) Caché pip de `build-and-test` | Evidencia original: `.github/workflows/security-scan.yml` restauraba `pip-...-3.12-pyyaml-6.0.3-ruff-0.17.8` y guardaba `pip-...-3.12-pyyaml-6.0.3`; PR #40 log restauraba fallback `pip-Linux-3.12-checkov-3.4.17`; push `52327861005` registraba `Failed to save: Unable to reserve cache with key pip-Linux-3.12-pyyaml-6.0.3...`. **Cierre:** `build-and-test` restaura y guarda la misma clave exacta `pip-${{ runner.os }}-3.12-pyyaml-6.0.3-ruff-0.17.8`, sin `restore-keys` fallback, con guard `steps.pip-cache.outputs.cache-hit != 'true'`; tests `test_workflows.py::ArtifactAndCacheContractTests::test_cache_restore_save_paths_ids_and_guards_are_preserved` (restore key == save key en todos los pares) y `test_build_and_test_pip_cache_uses_exact_versioned_key_for_restore_and_save`. Evidencia real de CI: en el run del head final, el log del job `build-and-test` debe mostrar `Cache restored from key: pip-Linux-3.12-pyyaml-6.0.3-ruff-0.17.8` (hit exacto, no fallback de otra herramienta) y el paso `Save pip cache` omitido por `cache-hit == true` (o, en el primer run con la clave nueva, guardado exitoso de la clave exacta sin `Failed to save: Unable to reserve cache`) | El job ahora tiene hit exacto de su caché pip, no restaura cachés de otras herramientas y no compite por reservar la clave al guardar; no rompe el gate | Media | **Cerrado en corrección final:** claves restore/save idénticas con versiones exactas y guard de guardado; verificación de hit exacto y ausencia de error de reserva en el log real de CI del head final (capturado por el orquestador); condición de cierre conservada |
| B3-M05 (cerrado en corrección final) Límite de Issues | Evidencia original: `publish_medium_issues.py` paginaba `/repos/{repo}/issues?...&per_page=100&page=1..20` = **2.000** Issues propios y no usaba `/search/issues` (límite 1.000 resultados). **Cierre:** `list_labeled_issues` pagina hasta la última página corta (<100 resultados), sin tope de 20 páginas/2.000 Issues, y lo usan MEDIUM y CRITICAL; tests `test_publishers.py::RecurrentIssueTests::test_medium_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page` y `test_critical_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page` (2.051 Issues, actualizan el Issue de la página 21 sin duplicarlo); diferencia con Search API documentada en §`security-policy` y ruleset | Antes >2.000 Issues con label `security/medium`/`security/critical` podían dejar de revisarse; con la paginación completa todos se revisan, actualizan y deduplican; el límite de Search API de 1.000 no aplica a este camino | Baja | **Cerrado en corrección final:** paginación hasta la última página corta con tests de >2.000 Issues y documentación de la diferencia con Search API; condición de cierre conservada |
| B3-M06 (cerrado en corrección final) Variables sin uso | Evidencia original: `run_python_static.py` definía `RUFF_RULES = "F401,F821,F822,F823"` sin `F841`; variables locales asignadas y no usadas no se detectaban. **Cierre:** `RUFF_RULES` incluye `F841`; test `test_static_analysis.py::StaticAnalysisTests::test_unused_local_variable_is_blocking_via_f841` prueba que una variable local sin uso bloquea (reporte `blocking` con regla F841); se corrigieron los hallazgos reales sin `# noqa` ni silenciamiento en `evaluate_core.py`, `publish_policy.py`, `break_glass_watchdog.py` (`inputs` muerto), `dast_stage.py` (`build_env` y `plan_response` muertos), `test_role_chain_reconstruction.py` y `poc/tests/regression_isolation.py` (`zone_map` muerto); comando de verificación `ruff check --select F401,F821,F822,F823,F841 .github/security scripts poc --output-format concise` termina con 0 hallazgos (`All checks passed!`); suite Python completa en verde | Variables locales asignadas y no usadas se detectan en el gate estático y los hallazgos existentes se corrigieron en código, no con supresiones; no quedan F841 | Baja | **Cerrado en corrección final:** incorporar `F841`, corregir todos los hallazgos existentes sin silenciarlos y actualizar tests/documentación; condición de cierre conservada |
| PII-01 (cerrado en corrección final) Timeout y fallo cerrado de los patrones de `PiiRedactor` | Evidencia original: solo `JsonFieldPattern` tenía timeout de 250 ms; `EmailPattern`, `PhonePattern` y `DocumentPattern` no tenían timeout. **Cierre:** los cuatro patrones de `src/FleetSec.Api.Secure/PiiLogging.cs` se construyen con `RegexTimeout` de 250 ms (`JsonFieldPattern`, `EmailPattern`, `PhonePattern`, `DocumentPattern`); un `RegexMatchTimeoutException` en cualquier patrón devuelve `[REDACTION_FAILED]` sin contenido original ni parcial; pruebas `PiiLoggingTests::All_redactor_patterns_have_finite_250ms_timeout`, `JsonField_pattern_timeout_fails_closed_without_returning_original_content`, `Email_pattern_timeout_fails_closed_without_returning_original_content`, `Phone_pattern_timeout_fails_closed_without_returning_original_content` y `Document_pattern_timeout_fails_closed_without_returning_original_content` (cada patrón por separado, con entrada sensible y aserción de ausencia de valores originales); suite .NET completa en verde | Antes un patrón sin timeout podía quedar sin fallo cerrado ante ReDoS; ahora todos los patrones tienen timeout finito y fallo cerrado sin devolver el contenido original | Baja | **Cerrado en corrección final:** timeout finito en todos los patrones, fallo cerrado `[REDACTION_FAILED]`, prueba por patrón sin contenido original; condición de cierre conservada |
| B3-M08 Supervisor para corridas del pipeline | BG-5 PR #37 (ver R-06): supervisores `52182910911`/`52222372225` solo manuales; sin supervisor para `52182654258`/`52222282343` por `GITHUB_TOKEN` | Segunda capa independiente ausente para fallas de vigilantes lanzados por pipeline; R-06 | Media | Opción A: token de GitHub App con clave privada en vault/secret para despachar/observar sin `GITHUB_TOKEN`, o Opción B: supervisor emparejado por `workflow_dispatch` desde watchdog/finalize/publicador con correlación explícita; implementar, probar y demostrar en real |
| B3-M09 (cerrado en corrección final) `workflow_dispatch` manual | Evidencia original: `policy.json` incluía `workflow_dispatch` en `allowed_events` y el publicador rechazaba el `workflow_run`; run real `52328253985` (Security Scan dispatch) → publisher `52328626814` failure `unsupported workflow_run event`; medium `52328627041` y critical `52328626947` skipped. **Decisión y cierre:** `workflow_dispatch` retirado de `trusted_workflow.allowed_events` (`policy.json`: `pull_request`, `push`, `schedule`); `publish_policy.verify_run` rechaza toda corrida de Security Scan con evento `workflow_dispatch` con `PipelineError("untrusted workflow event")` (fail closed, sin publicar estado ni crear/actualizar Issues; MEDIUM/CRITICAL salen 1 y no publican); el trigger manual de `security-scan.yml` queda solo para diagnóstico; `security-policy.yml` `workflow_dispatch` con `pr_number` sigue reevaluando el PR abierto (`no_pr_number_provided` sin input). Justificación y condición de cierre en §Decisión sobre `workflow_dispatch` (B3-M09); tests `test_publisher_main.py::PublishPolicyMainTests::test_workflow_run_manual_security_scan_dispatch_is_untrusted_and_not_published`, `PublishMediumMainTests::test_unsupported_event_and_untrusted_manual_scan_do_not_publish`, `PublishCriticalMainTests::test_unsupported_event_and_untrusted_manual_scan_do_not_publish`, `test_publishers.py::TrustedWorkflowEventTests::test_manual_security_scan_dispatch_is_untrusted_and_not_processed`, `test_pipeline.py::PipelineTests::test_trusted_workflow_events_exclude_manual_security_scan_dispatch`, `test_workflows.py::SecurityPolicyWorkflowTests::test_manual_security_scan_dispatch_is_not_a_trusted_event_but_publisher_manual_reevaluation_remains` | Un escaneo manual de Security Scan ya no se acepta como autoridad del gate ni publica/actualiza estado (falla cerrado y visible); la reevaluación manual queda en el publisher con `pr_number` | Media | **Cerrado en corrección final:** decisión documentada (retirar `workflow_dispatch` de `allowed_events`), tests y justificación; condiciones de cierre conservadas (soportar `workflow_run` de `workflow_dispatch` o retirar el evento y dejar explícito que el dispatch manual solo reevalúa el publisher) |
| B4-01 (cerrado en PR 4b-1) Compatibilidad transitoria de `run_checkov.py` | `run_checkov.py` conserva `LEGACY_FIXTURE_EXPECTED`, `LEGACY_EXCLUDED_PREFIXES` y la descubierta legacy de raíces para la forma de política de la rama base; TRUSTED base ya tiene `checkov` con `real_terraform_roots` y fixtures estructurados | Código muerto de transición mantiene dos caminos de clasificación de fixtures/raíces y puede ocultar una configuración faltante | Media | **Cerrado en PR 4b-1:** se eliminaron `LEGACY_FIXTURE_EXPECTED`, `LEGACY_EXCLUDED_PREFIXES` y el descubrimiento legacy; `fixture_specs` exige entradas estructuradas (`file` + `expected_checks`) y `resolve_real_roots` exige `real_terraform_roots` declarado, con tests negativos en `test_pipeline.py` |
| B4-02 (cerrado en PR 4b-1 solo en su definición de evaluador) Reporte `terraform` con `policy_source=head-candidate` | El job `terraform` usa `head-candidate` solo si la política base no contiene `terraform_gate`; el evaluador rechaza `head-candidate` cuando la base ya tiene `terraform_gate` | Un reporte `head-candidate` no debe aceptarse como autoridad cuando la base ya contiene `terraform_gate` | Alta | **Cerrado en PR 4b-1 solo en esta definición:** `evaluate_core.validate_trusted_report` rechaza `policy_source=head-candidate` cuando la política base contiene `terraform_gate`, acepta `base-trusted-with-candidate-additions` y rechaza adiciones bajo `base-trusted`; pruebas en `test_pipeline.py`. No incluye procedencia técnica del código: workflow, `trusted_config.py`, `gate_policy.py` en bootstrap y `terraform_gate.py` se ejecutan desde el PR (R-07/B4-05) |
| B4-03 (cerrado en 4c) Skips `CKV_AWS_252` y `CKV2_AWS_10` | `cloudtrail.tf` retiró `CKV2_AWS_10` al implementar CloudTrail → CloudWatch Logs, log group cifrado con CMK retención 365 días, rol acotado, cuatro metric filters y cuatro alarmas; `CKV_AWS_252` se mantiene como excepción aceptada: la ficha no pide notificaciones SNS de entrega de CloudTrail y la señal de seguridad la dan las alarmas (razón/fecha/responsable/referencia en el comentario y en el inventario). Único skip nuevo autorizado en 4c: `CKV2_AWS_3` en `aws_guardduty_detector` (no aplica: Checkov 3.4.17 exige `aws_guardduty_organization_configuration` con Organizations y el proyecto es cuenta única sin Organizations, ADR-0003; `terraform test` prueba los 17 detectores y features) | El alcance 4c implementa los controles y deja el inventario documentado al día | Baja | **Cerrado en 4c:** `CKV2_AWS_10` retirado; `CKV_AWS_252` aceptado con la notificación por archivo en Próximos Pasos (`docs/terraform-baseline.md`); inventario de skips actualizado en `docs/terraform-baseline.md` y matriz |
| B4-04 Contratos recurso a recurso en el gate | Hoy `terraform test` aserta los contratos recurso a recurso: bucket→CMK (SSE-KMS con la CMK `s3`), Flow Logs→destino y rol (CloudWatch Logs con rol y S3 sin rol), CloudTrail→bucket, cobertura completa de lifecycle 180/GLACIER y deny TLS por bucket, y la matriz CMK→consumidor; el gate sólo cubre las invariantes genéricas | Una relación equivocada entre recursos (CMK distinta, destino o rol de Flow Logs incorrecto, bucket de CloudTrail distinto, lifecycle o deny TLS ausente en otro bucket o un consumidor de CMK no previsto) podría conservar los campos genéricos y pasar el gate | Media | Implementar en el gate y con fixtures negativos los contratos recurso a recurso: bucket→CMK, Flow Logs→destino y rol, CloudTrail→bucket, cobertura completa de lifecycle y de deny TLS y matriz CMK→consumidor |
| B4-08 Skip temporal CKV2_AWS_5 en el SG de tareas (secuenciación 4b-1/4b-2) | `aws_security_group.tasks` queda sin adjuntar en 4b-1 porque el servicio ECS está fuera de alcance; skip inline aprobado (Kevin Avilez, 2026-12-28) exclusivamente en ese recurso | Si 4b-2 no lo retira, el SG quedaría sin control de adjunción | Media | **Cerrado en 4b-2a:** `aws_security_group.tasks` adjunto a `aws_ecs_service` por `network_configuration`, skip eliminado, `CKV2_AWS_5` pasando sin skip (Checkov 3.4.17: 0 failed) y mismos controles de entrada/salida (entrada solo ALB 8080; tres salidas aprobadas) |
| B4-09 Auditoría PostgreSQL (pgAudit) y datos sensibles en DDL | RDS usa `log_statement=ddl` como registro mínimo, no auditoría; las sentencias DDL pueden contener datos sensibles | Sin auditoría completa de operaciones ni redacción de DDL en logs | Media | Habilitar `pgAudit` en RDS y evaluar redacción/retención de logs; documentar en el backlog de la app |
| B4-10 Rotación automática de secretos de la app y migración de la app a PostgreSQL | Los secretos de aplicación `JWT_SIGNING_KEY`, `AUTH_ACCOUNT_HMAC_KEY` y `FLEETPAY_API_KEY` se crean sin versión y con rotación manual; la app sigue en SQLite en una sola tarea sin persistencia y no consume la credencial RDS ni FleetPay en AWS, aunque la task definition referencia los ARN y el task execution role lee el secreto maestro RDS y los secretos de aplicación con permisos acotados | Rotación manual y datos de la app efímeros en ECS | Media | Soporte de versiones de clave en la app para rotación automática (retirar `CKV2_AWS_57`); migrar la app a RDS PostgreSQL (hoy sin consumidor de aplicación) |
| B4-05 Procedencia técnica del código de scanners (todo el pipeline, incluidos workflow, selección de configuración, plan y gate) | R-07: el publicador re-evalúa con código/política de `main`, pero los scanners, workflow (`pull_request`), `trusted_config.py` y `terraform_gate.py` se ejecutan desde el PR; `gate_policy.py` se toma de la copia base porque la base ya lo contiene; desde 4b-2a el evaluador rechaza `gate_policy_source` distinto de `base` si el árbol confiable contiene `gate_policy.py`; CODEOWNERS y aprobación del último push son mitigación humana, no garantía técnica | Un cambio malicioso en código de scanner, workflow o gate podría fabricar reportes aceptables; el alcance es todo el pipeline, no sólo Checkov/Terraform; el chequeo de `gate_policy_source` es metadata del reporte y no demuestra la procedencia del código | Alta | **Abierto (R-07/B4-05 sigue abierto):** definir y verificar una garantía técnica de procedencia del código ejecutado por todos los scanners, con alcance exacto en workflow (`pull_request`), selección de configuración (`trusted_config.py` y selección/ejecución de `gate_policy.py`), plan y gate (`terraform_gate.py` incluidos), con prueba real; el reporte debe distinguir procedencia real y no confundir `policy_source`/`gate_policy_source` con garantía |
| B4-11 Plataforma Fargate compatible con la CMK de almacenamiento efímero | `modules/security-baseline/ecs.tf` crea almacenamiento efímero Fargate cifrado con CMK `ecs` pero el servicio ECS es de 4b-2; una plataforma anterior a 1.4.0 no soporta esa CMK | El servicio 4b-2 podría fallar o no poder usar la CMK de almacenamiento efímero | Alta | **Cerrado en 4b-2a:** `aws_ecs_service` con `platform_version = "LATEST"`, asertado en `ecs_service_controls` de `security_baseline.tftest.hcl` y en la evidencia del PR; N/A operativo: apply real sin cuenta AWS |
| B4-12 ECS Exec deshabilitado en el servicio | El clúster tiene `execute_command_configuration` solo por `CKV_AWS_223`/`CKV_AWS_224`; el servicio ECS es de 4b-2 y ECS Exec no es compatible con `readonlyRootFilesystem` | Un servicio que habilite ECS Exec con `readonlyRootFilesystem` no es soportado por AWS | Alta | **Cerrado en 4b-2a:** `aws_ecs_service` con `enable_execute_command = false`, asertado en `ecs_service_controls` de `security_baseline.tftest.hcl` |
| B4-13 Logs del ALB y de CloudFront a CloudWatch y datos personales en la URI | Los access logs del ALB y de CloudFront son de 4b-2; las query strings `plate`, `url`, `file` y `next` pueden contener datos personales | Exposición de datos personales en logs de acceso | Alta | **Abierto como riesgo residual (Próximos Pasos, no 4b-2b):** el ALB no habilita access logs (skip `CKV_AWS_91`) y CloudFront tampoco (skip `CKV_AWS_86`), aceptados como riesgo residual para no almacenar URIs con datos personales (Ley 1581). Los logs de WAF de 4b-2b son telemetría de seguridad y **no reemplazan** los access logs del ALB ni de CloudFront. PENDIENTE en Próximos Pasos: resolver access logs con tratamiento de datos personales en URI y prueba/evidencia |
| B4-14 Pruebas de CloudFront con dos usuarios y tokens | La configuración de CloudFront es de 4b-2b; probar solo con una respuesta autenticada puede ocultar caché o autorización cruzada | Reutilización de una respuesta autenticada entre usuarios o tokens en CloudFront | Alta | **Próximos Pasos, no 4b-2b:** pruebas con dos usuarios y dos tokens distintos a través de CloudFront real, sin reutilizar nunca una respuesta autenticada entre ellos, con evidencia |
| B4-15 Redacción de WAF en logs y sampled requests | WAF es de 4b-2; la redacción debe cubrir tanto los logs como las sampled requests | Fuga de datos sensibles en logs o sampled requests de WAF | Alta | **Cumplida en 4b-2b:** `data_protection_config` con `SUBSTITUTION` en ambos web ACL para los headers `authorization` y `cookie` y los query args `plate`, `file`, `url` y `next`; la protección de datos de WAF aplica a los datos que WAF envía a logs y sampled requests (`API_LoggingConfiguration`, `API_DataProtection`) y `terraform test` la aserta (solo enmascara salidas del WAF; no es sanitización de otros logs) |
| B4-16 Skips de `CKV2_AWS_47`/`CKV2_AWS_76` sin resultado real de Checkov | Los controles de CloudFront/WAF son de 4b-2; no se acepta un skip sin ejecución real de Checkov 3.4.17 | Un skip podría ocultar un hallazgo real de Checkov en 4b-2 | Alta | **Cumplida en 4b-2b:** Checkov 3.4.17 real sobre ambas raíces sin findings (218 recursos, 14 skips: 8 heredados y los 6 autorizados en `aws_cloudfront_distribution`); `CKV2_AWS_76` no necesitó skip; resultados en `evidence/block4b2b-pr/` |
| B4-17 `TRUSTED_PROXY_NETWORKS` y `FORWARDED_HEADERS_LIMIT` según topología del ALB | La task definition de 4b-1 no define estas variables; el ALB y su topología son de 4b-2 | Un valor incorrecto permitiría suplantar `X-Forwarded-For` o confiar en proxies no autorizados | Alta | **Cerrado en 4b-2a:** task definition con `TRUSTED_PROXY_NETWORKS` = CIDR de subredes app y `FORWARDED_HEADERS_LIMIT = 1`, asertado en `ecs_container_definition_controls` y `ecs_service_controls`; `ForwardedHeadersTests` cubre suplantación de `X-Forwarded-For` con prefijo falsificado y rechazo de límites fuera de rango; ALB interno con `xff_header_processing_mode = "preserve"` |
| B4-18 Matriz de OpenAPI contra configuración de CloudFront | La OpenAPI y la configuración de CloudFront son de 4b-2 | Rutas, métodos, autenticación o query strings expuestos de forma distinta a lo definido en la OpenAPI | Alta | **Pendiente (Próximos Pasos):** la configuración de CloudFront de 4b-2b permite los siete métodos (incluido `OPTIONS`) y reenvía todos los query strings, cookies y headers del visor; la matriz por ruta + método + autenticación + query strings de la OpenAPI contra la configuración de CloudFront con prueba/evidencia queda en Próximos Pasos, fuera del alcance de este PR |
| B4-19 Tag o digest definitivo de la imagen | La task definition usa `var.image_tag`; el tag actual es inmutable (`1.0.0`, nunca `latest`) y el repositorio ECR es `IMMUTABLE` | Un tag mutable o no inmutable podría cambiar la imagen ejecutada | Alta | **Cerrado en 4b-2a con N/A operativo del digest:** task definition/servicio usan `var.image_tag` validado distinto de `latest` y el valor actual inmutable `1.0.0`; `terraform test` y `test_terraform_controls.py` lo asertan. Digest definitivo: N/A operativo porque no se publica imagen ni se despliega en AWS en este PR; fijar el digest al desplegar en 4b-5 |
| B4-20 Condiciones del 4b-2b (CloudFront y WAF) | Borde fuera de 4b-2a: CloudFront, los dos web ACL de WAF con logging y ADR-0002 | Si 4b-2b no cumple estas condiciones, el borde quedaría incompleto o con reglas/excepciones no justificadas | Alta | **Cumplida en 4b-2b:** SQLi 2.7 y KnownBadInputs 1.30 con versiones fijadas y sus reglas `COUNT` por defecto en `BLOCK` regla por regla (sin override global); Common Rule Set 1.24 con tabla `COUNT`/`BLOCK` justificada por regla y `SizeRestrictions_BODY` y `NoUserAgent_HEADER` en `BLOCK`; rate limit 1.000 req/300 s por IP en `POST /api/v1/auth/login`; geo CO/PE/US con impacto VPN y excepciones temporales por IP (prefijos IPv4 /24 a /32) con vencimiento validado en la variable (`timecmp` con `plantimestamp()`, nunca check block); `data_protection_config` en ambos web ACL; logging de ambos web ACL que conserva todas las peticiones; skips `CKV_AWS_86`, `CKV_AWS_374`, `CKV_AWS_305`, `CKV_AWS_310`, `CKV2_AWS_47` y `CKV2_AWS_32` con razón, fecha, responsable y referencia; pareja de políticas administradas CachingDisabled + AllViewerExceptHostHeader por ID constante con `OPTIONS` permitido y `Authorization`/`Origin` reenviados, documentada como decisión de diseño (no como limitación de AWS) en `docs/terraform-baseline.md` |
| B4-21 Próximos pasos fuera de la ficha (no 4b-2b) | — | Riesgo operativo/cobertura incompleta si no se abordan | Media | **Próximos pasos fuera de la ficha (no 4b-2b):** access logs del ALB y de CloudFront; prueba de paridad OpenAPI-código; prueba de dos usuarios a través de CloudFront real; subredes dedicadas para el ALB |
| B4-22 Bug de la app: usuario duplicado | `POST /api/v1/users` con usuario duplicado devolvía `500` | Error no controlado en alta de usuario duplicado | Media | **Cerrado en PR 6:** la unicidad la garantiza la restricción `UNIQUE` de SQLite (sin consulta previa); el helper interno `SqliteErrors.IsUniqueConstraintViolation` identifica la violación solo por `SqliteErrorCode == 19` y `SqliteExtendedErrorCode == 2067` (nunca por el mensaje); `POST /api/v1/users` envuelve solo `Db.InsertUser` y devuelve `409` con cuerpo exacto `{"error":"username_taken"}`, registra `users.create conflict` con `LogInformation` sin parámetros; `409` documentado en `docs/openapi/fleetsec-openapi-v1.yaml`; pruebas `DbUserConflictTests` (unicidad real 19/2067 y NOT NULL real 1299) y `poc/tests/regression_users_duplicate.py` en `scripts/run-evidence.sh` (`evidence/regression-users-duplicate.txt`); evidencia de CI en `evidence/pr6-b4-22/` |
