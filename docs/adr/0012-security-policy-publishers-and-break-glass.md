# ADR-0012 — Política `security-policy`, publicadores confiables y break-glass

- **Estado:** aceptado e implementado en `main` (actualizado 2026-12-28)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El ruleset de `main` exige dos checks obligatorios: el estado de seguridad `security-policy` y el
check `build-and-test` (más las reglas de PR/CODEOWNERS). Los
escáneres corren en el contexto no confiable del PR; publicar estados o Issues con permisos de
escritura exige separar la ejecución no confiable del publicador privilegiado y no confiar solo en un
JSON producido por el PR. Tampoco se puede usar `pull_request_target` ni ejecutar código del PR con
permisos de escritura.

## Decisión

1. **Jobs de escaneo separados:** `security-scan.yml` ejecuta jobs visibles e independientes
   (`build-and-test`, `semgrep`, `trivy-fs`, `sbom`, `image-pin-check`, `trivy-image`, `checkov`,
   `gitleaks`, `expected-detection`, `dast-zap`, `python-static`) con `permissions: contents: read` y
   sin secretos. `python-static` es bloqueante y exigido por el evaluador de política: revisa
   recursivamente todo el Python de `.github/security`, `scripts/` y `poc/` con Ruff 0.17.8
   (`F401,F821,F822,F823`), comprobación de sintaxis e importación de todos los módulos de
   `.github/security` con PyYAML 6.0.3 fijado. Un job interno `policy-evaluator`, con nombre distinto
   y no requerido por el ruleset, produce un reporte diagnóstico a partir de los artefactos
   descargados; es igualmente **no exceptuable** (`allow_break_glass: false`). Los 5 jobs no
   exceptuables de `policy.json` son `build-and-test`, `python-static`, `sbom`, `expected-detection`
   y `policy-evaluator`.
2. **Dos checks obligatorios en el ruleset:** el estado de commit `security-policy` lo publica
   `security-policy.yml` desde `main` con `permissions: statuses: write` (y solo lectura del resto) y
   `ref: main` en el checkout; no existe ningún check run con ese nombre. El ruleset vigente de
   `main` (id `30632274`, `main-security`) exige `security-policy` y `build-and-test`, ambos desde la
   integración de GitHub Actions (`integration_id: 15368`), con `strict_required_status_checks_policy:
   true`, `do_not_enforce_on_create: false`, sin bypass administrativo, `non_fast_forward` y
   `deletion`; admite únicamente `allowed_merge_methods: ["merge"]`. Exige **1 aprobación de
   CODEOWNERS** para un PR normal, dismiss stale reviews, aprobación posterior al último push y
   resolución de threads. `require_extra_approval_for_unattributed_changes: true` (documentado por
   GitHub en *Available rules for rulesets → Require a pull request before merging → Additional
   approval for unattributed Copilot pull requests*) agrega una aprobación cuando Copilot abre un PR
   no atribuido a una persona; no cambia el conteo de los PR abiertos por Nivek-AR. Las **2
   aprobaciones** validadas de `jeralingfree-alt` y `jeralingpro-alt` se exigen solo en el flujo de
   break-glass a través de `security-policy`, no en el conteo general del ruleset. La exportación
   API con fecha de consulta `2026-12-28T15:58:02Z` está en `evidence/ruleset-30632274.json` y
   `.github/security/ruleset-main.json` está sincronizado con ella (R-05 cerrado).
3. **El publicador re-evalúa todo desde main:** verifica el repositorio, nombre y ruta del workflow
   de origen, evento y que el run esté completado; consulta los jobs reales y exige el artefacto de
   cada job esperado con `report.json` válido, `complete=true`, commit igual al SHA objetivo y
   blocking recalculado con la política confiable. `failure`, `cancelled`, `timed_out`, un `skipped`
   no justificado o un informe ausente bloquean; un informe ausente nunca equivale a cero
   vulnerabilidades. **Exceptuable no perdona un job fallido ni un reporte ausente:** un job con
   `allow_break_glass: true` solo puede cubrirse si su conclusión es `failure` y tiene blocking
   findings reales que coinciden exactamente con la excepción; un fallo sin blocking, un reporte
   ausente/inválido, o cualquiera de los 5 jobs no exceptuables (`build-and-test`, `python-static`,
   `sbom`, `expected-detection`, `policy-evaluator`) bloquea siempre. `build-and-test` en rojo nunca
   se salta. Los artefactos de escáneres se aceptan
   solo cuando el fallo del job es consistente con hallazgos bloqueantes; cualquier fallo
   inconsistente bloquea. CODEOWNERS, política, parser y validadores se leen de `main`, nunca del PR.
   Antes de escribir consulta de nuevo el HEAD del PR y los estados del SHA; una corrida vieja no pisa
   una decisión más reciente.
4. **Publicadores privilegiados separados:** `security-medium-issues.yml` (Issues MEDIUM con
   identificador estable `zap:<plugin>:<método>:<ruta>`), `security-critical-issues.yml` (Issue
   CRITICAL automático con marcador de PR y hallazgos exactos) y `security-policy.yml` (estado de
   commit). Todos toman código solo de `main`, consumen datos estructurados tratados como no
   confiables con validación de origen, esquema, tamaño y campos, sanean el texto, tienen concurrencia
   serializada y fallan visiblemente si no pueden publicar. No usan contenido del PR como comandos.
   **Concurrencia:** cada publicador conserva su grupo global (`security-policy-publisher`,
   `security-medium-issues`, `security-critical-issues`) con `queue: max` y
   `cancel-in-progress: false`. Según la documentación oficial de GitHub (*Control the concurrency of
   workflows and jobs*: https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
   y *Actions limits* (https://docs.github.com/en/actions/reference/limits), `queue: max` permite
   hasta **100** ejecuciones pendientes por grupo; las adicionales se cancelan/rechazan. El orden es
   FIFO según el momento en que cada ejecución empezó a esperar en el grupo, no según el momento de
   disparo, y el orden no está garantizado porque el inicio real varía. `queue: max` no puede
   combinarse con `cancel-in-progress: true`. Por eso se mantienen las comprobaciones de SHA vigente y
   obsoleto (antes de procesar y antes de publicar), se deduplica por identificador estable de
   hallazgo/PR y no se agrupa solo por PR. Como respaldo se agrega reconciliación periódica cada 15
   minutos: `security-policy` reevalúa los PR abiertos sobre su HEAD actual y MEDIUM/CRITICAL
   recuperan la última corrida completada de Security Scan que corresponda al HEAD actual de un PR
   abierto o de `main`, validando origen y SHA, de forma idempotente y sin republicar resultados
   viejos. La serialización no depende de un bloqueo de archivo local entre runners.
5. **Break-glass:** la excepción vive en `.security/break-glass.json` del PR aprobado, por lo que al
   integrarse queda como registro en el historial y no muta el HEAD después de aprobado. Formato
   `fleetsec.break-glass.v1`:
   ```json
   {
     "schema": "fleetsec.break-glass.v1",
     "pull_request": 123,
     "created_at": "2026-12-27T12:00:00Z",
     "expires_at": "2026-12-28T00:00:00Z",
     "critical_issue": 456,
     "authorized_findings": [
       "semgrep:fleetsec-csharp-sql-concat:src/FleetSec.Api.Secure/Program.cs"
     ],
     "reason": "Ventana de emergencia documentada",
     "risk_acceptance": "Cambio urgente con mitigación compensatoria aprobada"
   }
   ```
   Debe nombrar exactamente los hallazgos bloqueantes actuales (si falta o sobra uno, falla), tener
   vida máxima de 24 h y timestamp de creación no futuro, estar ligada a un Issue abierto con label
   `security/critical` que referencia el PR y el mismo conjunto exacto de hallazgos, y exigir dos
   aprobaciones vigentes de cuentas distintas verificadas por ID (`jeralingfree-alt` 373279215 y
   `jeralingpro-alt` 373278785), con acceso de escritura, dueñas CODEOWNERS de los archivos
   afectados, ninguna autora del PR, última review `APPROVED` y `commit_id` igual al
   `pull_request.head.sha` actual. Una review posterior que pide cambios o descarta invalida; una
   review `COMMENTED` no cambia el estado de la última revisión. Un fork limpio puede pasar el gate
   normal (PR #32: Security Scan `52140710065` 12/12 y publisher `52140958120` success), pero los
   forks no pueden usar break-glass (head `4c4ebc30`, Security Scan `52141977324`, publisher
   failure `blocked: fork cannot use break-glass`) y un PR de fork que falla un escáner no es
   integrable.
6. **Vencimiento de break-glass: vigilante, cierre y supervisor.** La cola de merge no está
   disponible en repos de cuenta personal y `schedule` de GitHub no es confiable (puede retrasar u
   omitir corridas). Ningún camino de error puede dejar `security-policy` en `success` si no está
   demostrado que el break-glass sigue vigilado, y nunca se escribe sobre el SHA viejo si el PR se
   cerró o el HEAD cambió.
   - **Identidad de corrida del vigilante:** con `run-name`, la API devuelve en `run["name"]` el
     título de la corrida, no el nombre del workflow. La identidad de una corrida del vigilante se
     valida por `workflow_id`, `path` (`.github/workflows/break-glass-watchdog.yml`),
     `event == workflow_dispatch`, `head_branch == main`, repositorio y `display_title` parseado con
     correlación exacta `pr`/`sha`/`key`/`chunk`; nunca por `name`. El `workflow_id` se resuelve por
     la API a partir del `path` (`GET /repos/{repo}/actions/workflows/<file>`), verificando `id`
     positivo y `path` coincidente; si no se puede resolver se falla cerrado, y así una recreación
     del workflow no exige editar `policy.json` ni queda bloqueada por un ID fijo. Una respuesta de
     la API dañada o incompleta falla cerrado y no confirma ni se toma como ausencia de duplicado;
     una corrida completa que no es nuestro vigilante (otra rama, otro workflow, título que no
     corresponde) se ignora. Es registro dañado (y falla cerrado) faltar `id`, `status`,
     `workflow_id`, `path`, `event`, `display_title`, `created_at` válido, `repository` o
     `head_branch`; un `completed` con `conclusion` nula o fuera de los valores reales de la API; una
     corrida no completada con `conclusion` no nula; o `status`/`conclusion` fuera de los valores
     reales de la API (`action_required` es solo `conclusion` con `status=completed`, nunca
     `status`). El inventario de corridas usa dos consultas acotadas: (a) ventana de 53.5 h
     (`max_lifetime_hours` 24 + `max_chunks`×`max_chunk_minutes`/60 27.5 + `inventory_margin_hours` 2)
     filtrada por `created`, y (b) una consulta por cada status activo real
     (`queued`, `in_progress`, `waiting`, `pending`, `requested`) para encontrar corridas activas más
     antiguas que la ventana. Cada consulta pagina `per_page=100` con tope realista
     `inventory_max_results=200` / `inventory_max_pages=2` y hasta `inventory_query_attempts=2`
     intentos completos: cada intento exige el mismo `total_count` en todas sus páginas, IDs únicos
     iguales a ese total, sin respuestas parciales y dentro del tope; si el conjunto cambia durante
     la paginación (total distinto, ID duplicado, corrida omitida) se descarta todo lo leído y se
     reinicia la consulta desde la página 1, nunca mezclando intentos; si persiste falla cerrado con
     error explícito. Solo las inconsistencias reales de paginación reintentan la consulta completa:
     los errores de transporte (`TransportError`), de API (`GitHubApiError`, incluida una respuesta
     malformada) y de rate limit (`RateLimitError`) conservan su clasificación en todas las capas y
     no provocan otra lectura del inventario. Dedupe global por `id` entre consultas; una lectura parcial nunca
     se trata como inventario completo ni como ausencia de vigilante (contrato de
     `list_watchdog_runs`: siempre error explícito, nunca `[]` silencioso). Las completadas fuera de
     ventana se ignoran y las activas se conservan. El
     tramo que cubre el vencimiento espera en bucle hasta `expires_at` + `expiry_verify_margin_seconds`
     (30 s, dentro del timeout de 355 min del job), hace la verificación final después del margen y
     publica `failure` en esa misma corrida sin encadenar; ningún tramo publica éxito terminal con el
     vencimiento sin verificar. Ante 403/429 por rate limit se hace como máximo un reintento
     respetando `Retry-After` o `X-RateLimit-Reset` solo si cabe en el presupuesto de espera
     (`GITHUB_RATE_LIMIT_MAX_WAIT_SECONDS`, 60 s por defecto, menor que el job mínimo de 4 min); si
     no cabe o el límite persiste, falla cerrado sin confirmación positiva. El presupuesto se modela
     en solicitudes HTTP efectivas (no llamadas lógicas): `_request_raw` usa `retries=3` como
     intentos totales (inicial + 2 reintentos; el reintento de rate limit consume uno), las descargas
     de artefacto suman 2 solicitudes HTTP (API + redirección) y cada reintento de capa superior se
     suma sin doble conteo. El sondeo de confirmación post-POST usa solo la consulta `created` de la
     ventana (una corrida nueva siempre está allí); el snapshot previo y el dedupe usan también las
     consultas por status. Topes de evaluación: jobs y artefactos del scan 1 página, validación
     (archivos/reviews del PR) 2 páginas, `confirm_attempts=5`; si se superan falla cerrado. Con la
     configuración real con los 13 jobs requeridos actuales: sondeo 12, despacho inicial 219, chain
     222, tramo 531, máximo individual 531, picos en ventana móvil de 60 min
     `peak_chain_tail=753` (revalidación final + chain + inicio del tramo siguiente) y
     `peak_initial=799` (plan + despacho inicial + revalidación de publicación + publicación de
     estado + inicio del primer tramo), ambos <= 800 (`1000 - 200` reservados); `peak_initial=799`
     deja un margen de **1** frente a 800 y `test_watchdog` lo hace cumplir; ningún job requerido
     nuevo puede agregarse sin revisar ese presupuesto y sus tests. Cadena completa 4.350 sobre
     27.5 h. Fórmulas y
     supuestos en `docs/security-pipeline.md` con test derivado de la configuración real. Riesgo
     residual de plataforma: latencia de la cola entre tramos y transición de estado de una corrida
     activa más antigua que la ventana entre consultas por status (p. ej. `queued` al ejecutarse la
     consulta `in_progress`, luego `in_progress` al ejecutarse la consulta `queued`: queda activa pero
     omitida; los
     consumidores solo derivan en vigilante duplicado, verificación fallida o `failure`, nunca en
     `success` sin vigilante confirmado ni escritura sobre SHA viejo). Identidad y estado
     se evalúan por separado: la confirmación exige identidad + corrida visible; el sondeo posterior al
     POST captura los IDs existentes para la correlación antes de despachar y confirma solo una
     corrida nueva, con identidad exacta y estado activo o `completed`/`success`; si no aparece
     dentro del límite falla para que `finalize` publique `failure` (igual en el despacho inicial del
     publicador). El dedupe exige identidad + estado activo (o terminal `completed`/`success` cuando
     corresponde); el supervisor exige identidad + corrida completada + correlación exacta con el
     evento `workflow_run`; el `chain` verifica la identidad del tramo actual y crea una sola corrida
     del siguiente. La exclusión entre corridas de la misma clave y tramo depende exclusivamente de
     los grupos de concurrencia de GitHub: publicador global `security-policy-publisher` con
     `queue: max` y `cancel-in-progress: false`, y vigilante
     `break-glass-watchdog-<key>-<chunk>` con `cancel-in-progress: false`; no hay bloqueo propio.
   - **Publicador en tres etapas con mínimos privilegios:** `security-policy.yml` separa `evaluate`
     (solo lectura: `contents`, `actions`, `checks`, `pull-requests`, `issues`), `dispatch-watchdog`
     (`contents: read` para ejecutar código de `main` y `actions: write`; sin `statuses: write`) y
     `publish-status` (`statuses: write` y lecturas; sin `actions: write`). El plan incluye por cada
     PR la decisión y, si corresponde break-glass, el descriptor idempotente. El job de despacho
     despacha y **confirma una corrida nueva del vigilante** (ID ausente en la captura previa al
     POST) por identidad exacta y estado activo o `completed`/`success` consultando la API (no
     alcanza un HTTP 204 ni una corrida previa fallida/cancelada); un error en un descriptor se aísla y no impide
     procesar los demás PR. La publicación re-verifica la corrida activa por identidad justo antes
     de escribir el verde y solo entonces publica `success`; si la confirmación falta o la corrida
     ya no está activa publica `blocked: break-glass watchdog not confirmed` sobre el SHA exacto. Un
     error en un PR no impide armar el vigilante de otro ni publicar su estado.
   - **Aislamiento y visibilidad de errores:** el plan por PR no hace fallar el job `evaluate`
     por errores de un PR: el modo `plan` devuelve 0, emite anotaciones/summary con los errores y
     publica el plan; un PR identificable con error recibe una decisión `failure` sobre su SHA
     exacto (`blocked: policy evaluation failed (...)`) y los demás PR se despachan y publican
     normalmente. `dispatch-watchdog` y `publish-status` usan `always()` sin depender de
     `needs.evaluate.result == 'success'`; si el plan falta por un fallo total de `evaluate`, el job
     de publicación falla visible en lugar de quedar skipped. El job de publicación incluye los
     errores del plan y termina con exit 1 después de publicar lo publicable, de modo que el error
     queda visible en la corrida sin bloquear el resto. Si la consulta de vigilantes existentes
     falla, `dispatch_and_confirm_watchdog` no despacha y ese PR no recibe verde (failure
     verificable); solo una ausencia confirmada despacha y un vigilante existente se reutiliza.
     En el supervisor, `run_unreadable`/`pr_unreadable` devuelven acción `error` y el job termina
     con exit 1 (corrida fallida visible), nunca `skipped` con exit 0.
   - **Watchdog:** `break-glass-watchdog.yml` usa `workflow_dispatch` y jobs con permisos separados:
     `watch` (solo lectura) espera en chunks de hasta 330 min (máximo 5) y relee PR, HEAD, excepción,
     Issue, hallazgos, reviews y decisión; `publish-status` (`statuses: write`) publica el fallo;
     `chain` (`contents: read` + `actions: write`) despacha el siguiente chunk y **confirma que la
     corrida existe**; `finalize` (`if: always()`, `statuses: write`, sin `actions: write`) cierra
     cualquier camino de error (watch fallido/timeout/cancelado, fallo de `chain`, fallo de
     publicación) publicando `failure` sobre el HEAD abierto que coincide. Llegar a `chain_limit`
     publica `failure`; los errores de lectura de excepción/Issue/reviews/política se reintentan de
     forma acotada y, si persisten, fallan cerrado publicando `failure`; un error al consultar
     corridas para deduplicar nunca se interpreta como "no hay duplicado" (falla cerrado). Con el
     mismo SHA la excepción no puede cambiar, por lo que un desvío de clave/vencimiento o una
     lectura persistente fallida es error de verificación, no un stop silencioso. Solo PR cerrado,
     HEAD movido o repositorio distinto detienen sin escribir, y nunca se escribe sobre el SHA viejo.
     La clave idempotente combina PR, SHA de HEAD, vencimiento y huella SHA-256 del JSON canónico de
     la excepción; el `run-name` publica `pr`, `sha`, `key` y `chunk` para correlación.
   - **Supervisor independiente:** `break-glass-watchdog-supervisor.yml` se dispara con
     `workflow_run` `completed` sobre `Break-glass Watchdog`, corre código y política solo de `main`
     y tiene permisos de lectura más `statuses: write` (sin `actions: write`). Verifica la corrida
     contra la API (repositorio, `workflow_id`, `path`, evento `workflow_dispatch`, rama `main`,
     estado `completed`), exige `display_title` parseado con correlación exacta PR/SHA/clave/chunk,
     verifica consistencia exacta entre el evento `workflow_run` y la corrida leída, y valida contra
     la API: PR abierto y mismo HEAD, excepción en ese SHA y clave recalculada coincidente, chunk en
     rango. Nunca usa `run["name"]` como identidad. Ante `failure`, `cancelled`, `timed_out` o `startup_failure` publica `failure` sobre el
     SHA exacto si el PR sigue abierto y en el mismo HEAD; si el PR se cerró o el HEAD cambió no
     escribe sobre el SHA viejo; si existe otro watcher activo para la misma clave no contradice ni
     duplica; repetir el evento es idempotente (`only_if_changed`, sin duplicar ni contradecir) y
     una conclusión `success` no escribe. **Resultado real BG-5 (PR #37):** el supervisor solo se
     disparó con las corridas manuales `52182910911` (`skipped active_watcher_exists`) y `52222372225`
     (`skipped conclusion_success`); no se disparó para los tramos lanzados por el pipeline con
     `GITHUB_TOKEN` (`52182654258`, `52222282343`), porque los eventos generados por `GITHUB_TOKEN`
     no disparan `workflow_run`. Por eso la segunda capa real es `finalize` más la reevaluación del
     publicador (`pull_request_review`/`schedule`); la brecha de supervisor para corridas del
     pipeline queda como R-06/B3-M08 (opciones: token de GitHub App con clave en vault o supervisor
     emparejado por `workflow_dispatch`). BG-5 repetido (PR #37) quedó aprobado con los runs
     `52182654258`, `52182879287`, `52182964610`, `52222282343` y failure post-vencimiento status
     `62686414869`; PR #34 es evidencia inválida (dos watchdogs `52151666408`/`52151830214`
     cancelados, publishers `52151591949`/`52151632550` failure `blocked: break-glass watchdog not
     confirmed`, sin tercera corrida y SHA con failure). El cron `*/15 * * * *` permanece solo como
     respaldo best-effort. El riesgo residual de plataforma incluye que GitHub no ejecute el
     supervisor o rechace la escritura del estado, y la latencia de la cola entre tramos encadenados
     (el tramo que cubre el vencimiento verifica y publica failure en la misma corrida sin encadenar).
     MEDIUM y CRITICAL también corren cada 15 minutos para recuperar corridas completadas no
     procesadas del HEAD vigente, sin duplicar Issues ni republicar resultados obsoletos.
   - **Procedencia del código y de los reportes:** los scanners de `security-scan.yml` ejecutan
     código del PR (el head candidato) con la política de la rama base copiada por
     `trusted_config.py`; el publicador privilegiado, en cambio, re-evalúa los reportes con código y
     política de `main`. El reporte producido por un scanner no demuestra por sí mismo la procedencia
     del código que lo ejecutó: aunque el publicador recalcula blocking con su propia política, el
     JSON del scanner pudo haber sido generado por código alterado del PR. Es el riesgo residual
     **R-07** para todo el pipeline (no sólo Checkov o Terraform): las mitigaciones actuales son
     CODEOWNERS sobre `.github/` y la aprobación posterior al último push, que reducen la superficie
     de revisión pero no son una garantía técnica; queda registrado en el backlog con alcance de todo
     el pipeline (ver `docs/security-pipeline.md`).
7. **Honestidad de cuentas:** `jeralingfree-alt` y `jeralingpro-alt` son dos identidades de una misma
   persona. El mecanismo técnico se demuestra completo, pero no constituye segregación real de
   funciones; en producción aprobarían dos roles distintos.

## Consecuencias

- Estado vigente en `main` (2026-12-28): ruleset `30632274` aplicado y sincronizado con
  `.github/security/ruleset-main.json`; `security-policy` y `build-and-test` obligatorios; pruebas
  reales de la fase B (policy, Issues MEDIUM/CRITICAL, concurrencia, fork, BG-1..BG-6) y BG-5
  ejecutadas; Node 24 completado en PR #39 (merge `54ffcfb`, Security Scan y publicadores
  post-merge sin advertencias Node 20). La limitación del supervisor con corridas `GITHUB_TOKEN`
  queda abierta como R-06/B3-M08 y no se declara resuelta.
- El ruleset se cambia solo mediante PR y revisión; cualquier cambio de política o de archivo
  `.github/security/ruleset-main.json` debe reexportar el estado real y volver a ejecutar la
  verificación de API.
