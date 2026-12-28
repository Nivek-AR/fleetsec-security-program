# Pipeline DevSecOps — Bloque 3

Documentación operativa del pipeline del entregable 01. Reglas de diseño en ADR-0010 a ADR-0015.

## Estructura

| Workflow | Trigger | Permisos | Qué hace |
|---|---|---|---|
| `.github/workflows/security-scan.yml` | `pull_request` a main, `push` a main, `schedule` semanal (lunes 03:00 UTC), `workflow_dispatch` | `contents: read` | Jobs visibles por separado: `build-and-test`, `python-static`, `semgrep`, `trivy-fs`, `sbom`, `image-pin-check`, `trivy-image`, `checkov`, `gitleaks`, `expected-detection`, `dast-zap` y el evaluador interno no requerido `policy-evaluator`. |
| `.github/workflows/security-policy.yml` | `workflow_run` de Security Scan, `pull_request_review` (submitted/edited/dismissed), `schedule` cada 15 min (respaldo best-effort), `workflow_dispatch` | `evaluate` solo lectura; `dispatch-watchdog` `contents: read` + `actions: write` (sin `statuses`); `publish-status` `statuses: write` + lecturas (sin `actions: write`) | Evalúa en un plan por PR desde `main`; despacha y **confirma** la corrida activa del vigilante (no basta HTTP 204) y recién entonces publica `security-policy`; el verde por break-glass sin confirmación se degrada a `failure`. Un error en un PR no impide armar el vigilante de otro. |
| `.github/workflows/break-glass-watchdog.yml` | `workflow_dispatch` lanzado por el publicador `security-policy` y encadenado por el propio watchdog | `watch` solo lectura; `publish-status` `statuses: write`; `chain` `contents: read` + `actions: write`; `finalize` `statuses: write` (sin `actions: write`) | Espera el vencimiento en chunks de hasta 330 min (máximo 5); revalida PR, HEAD, excepción, Issue, hallazgos y reviews en cada chunk con reintentos acotados; `chain_limit` publica `failure`; `chain` despacha y confirma la corrida siguiente; `finalize` (`if: always()`) cierra fallas, timeouts o cancelaciones del watch publicando `failure` sobre el HEAD abierto que coincide y nunca escribe sobre el SHA viejo. |
| `.github/workflows/break-glass-watchdog-supervisor.yml` | `workflow_run` `completed` sobre `Break-glass Watchdog` | lecturas + `statuses: write` (sin `actions: write`) | Supervisor independiente desde `main`: verifica la corrida y la correlación PR/SHA/clave/chunk contra la API (no solo por nombre), publica `failure` sobre el SHA exacto ante `failure`/`cancelled`/`timed_out`/`startup_failure` si el PR sigue abierto en el mismo HEAD, no escribe si el PR se cerró o el HEAD cambió, no contradice a otro watcher activo y repetir el evento es idempotente. Prueba real con `workflow_run` pendiente post-merge. |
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
| `python-static` | Ruff 0.17.8 + PyYAML 6.0.3 | `python-static-report` | Análisis recursivo de `.github/security`, `scripts/` y `poc/`: Ruff `F401,F821,F822,F823`, sintaxis e importación de todos los módulos de `.github/security`. Bloqueante y exigido por `policy-evaluator`. |
| `semgrep` | Semgrep 1.190.0 | `semgrep-report` | 4 reglas C# propias; gate 0 HIGH/CRITICAL; diferencial con `--baseline-commit` en PR salvo cambios de configuración de seguridad; supresiones exactas por regla+ruta con razón/fecha/responsable/referencia. |
| `trivy-fs` | Trivy 0.77.0 | `trivy-fs-report` | CVSS v3 mayor entre fuentes con Roundup exacto de CVSS 3.1 por aritmética entera; directa >= 8.0 bloquea, indirecta >= 9.0 bloquea, relación desconocida, vector malformado o sin CVSS v3 bloquea; confirma `Relationship` direct/indirect de NuGet; registra el código de salida original y un fallo de herramienta bloquea siempre. |
| `sbom` | Trivy 0.77.0 CycloneDX | `sbom-report` + `sbom` | Publica `sbom.cdx.json` con componentes y relaciones sin filtrar; exige código de salida 0, inventario equivalente a los `packages.lock.json` y grafo de dependencias íntegro/reachable; un fallo o archivo parcial nunca se acepta. |
| `image-pin-check` | script Python | `image-pin-report` | Inventario de archivos versionados de Git: Dockerfiles/Containerfiles y YAML recursivos leídos con parser estructurado; resuelve FROM multilínea, `--platform`, etapas internas y `ARG`; rechaza `:latest`, imágenes externas sin `@sha256:` o sin resolver y acciones sin SHA de 40 hex; excluye solo fixtures declarados. |
| `trivy-image` | Trivy 0.77.0 | `trivy-image-report` | Construye la imagen Secure del commit y bloquea CRITICAL; registra el código de salida original y un fallo de herramienta bloquea siempre. |
| `checkov` | Checkov 3.4.17 | `checkov-report` | Fixtures SG 22/3389 IPv4 e IPv6 (`CKV_AWS_24`/`CKV_AWS_25`) bloquean y SG restringido pasa; Terraform real DEFERRED hasta bloque 4 (si aparece `.tf` real se escanea). |
| `gitleaks` | Gitleaks 8.30.1 | `gitleaks-report` | Gate con `.gitleaks.toml` (única excepción exacta V-10); reporte saneado sin secreto. |
| `expected-detection` | Semgrep 1.190.0 + Gitleaks 8.30.1 | `expected-detection-report` | Exige las 4 reglas en Vulnerable y 0 en Secure, y Gitleaks sin excepción V-10 detectando la credencial. |
| `dast-zap` | ZAP 2.17.1 (digest fijo) | `zap-report` (+ `zap-coverage`) | Staging efímero Secure + DynamoDB Local + inicializador + simulador FleetPay (`fleetpay-sim`, clave por corrida, sin puertos publicados), JWT verificado en `/auth/me`, `/api/v1/fleet/payments` verificado 2xx, Bearer por entorno del proceso ZAP, OpenAPI import + spider + requestor autenticado + activeScan, cobertura ≥ 80% (esperada 9/9) contando solo 2xx o 4xx esperadas autorizadas/justificadas por operación en la política (nunca 401/404/5xx); reporta aparte las solicitudes autenticadas no contadas y el detalle de códigos por operación. |
| `policy-evaluator` | script Python | `policy-evaluator-report` | Evaluador interno no requerido; calcula resultado desde artefactos. |

### Mapeo de severidades ZAP

| `riskcode` ZAP | Clasificación | Efecto |
|---|---|---|
| 3 | HIGH | Bloquea `security-policy` (como HIGH/CRITICAL). |
| 2 | MEDIUM | Crea o actualiza un Issue `security/medium` con id estable; no bloquea por sí solo. |
| 1 | LOW | Informativo en el reporte saneado. |
| 0 | INFORMATIONAL | Informativo en el reporte saneado. |

Los reportes publicados eliminan evidencia, ataques, cabeceras y cuerpos; no contienen usuarios,
JWT, Bearer ni cabeceras Authorization.

## `security-policy` y ruleset

- Único requisito de seguridad del ruleset: contexto de commit `security-policy`, publicado solo por
  `security-policy.yml` desde `main`. Ningún check run usa ese nombre.
- El publicador descarga y valida los reportes reales de todos los jobs esperados, recalcula blocking
  con la política de `main`, exige `report.complete == true`, `commit == head SHA`, ausencia de
  errores y consistencia con la conclusión de cada job. Un job `failure` no explicado por hallazgos,
  `cancelled`, `timed_out`, `skipped` o un artefacto ausente bloquea.
- `build-and-test` en rojo nunca se salta con break-glass; `expected-detection` y `sbom` tampoco.
- Un PR de fork sin `workflow_run.pull_requests` se resuelve por repositorio/rama de origen, SHA,
  repositorio destino y base `main`, exigiendo un único PR abierto; cero o varias coincidencias
  fallan cerrado. El SHA del run se compara con el HEAD actual antes de procesar y antes de publicar;
  si el PR avanzó, el resultado viejo no publica sobre el HEAD nuevo.
- Las reviews `COMMENTED` no cambian el estado de la última revisión (solo `APPROVED`,
  `CHANGES_REQUESTED` y `DISMISSED`); los publicadores de Issues MEDIUM/CRITICAL reabren y comentan
  un Issue cerrado cuando el hallazgo sigue activo en el resultado vigente, actualizan su evidencia
  y serializan búsqueda, creación, actualización y reapertura; un informe viejo no reabre un hallazgo
  inactivo.
- El ruleset preparado está en `.github/security/ruleset-main.json` (NO aplicado antes del merge):
  PR obligatorio, **1 aprobación de CODEOWNERS** para un PR normal, descarte de aprobaciones viejas,
  aprobación posterior al último push, checks requeridos `security-policy` y `build-and-test`
  aceptados desde GitHub Actions (`integration_id: 15368`, a confirmar contra el creador real del
  estado antes de aplicar), sin force push, sin borrado y sin bypass administrativo.
- Aplicación autorizada después del merge (Kevin): verificar creador del estado con
  `gh api repos/NIVEK-AR/fleetsec-security-program/commits/<sha>/statuses` y luego
  `gh api --method POST repos/NIVEK-AR/fleetsec-security-program/rulesets -H "Accept: application/vnd.github+json" --input .github/security/ruleset-main.json`.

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
programadas. Riesgo residual único de plataforma: que GitHub no ejecute el supervisor o rechace la
escritura del estado. La prueba real del supervisor con `workflow_run` queda pendiente hasta el merge. Prueba post-merge de BG-5: verificar que el supervisor (`workflow_run` `completed`) se dispara tanto con un vigilante lanzado por el pipeline mediante `GITHUB_TOKEN` + `workflow_dispatch` como con un tramo encadenado por el propio watchdog, considerando el límite de encadenamiento de `workflow_run` de GitHub, y verificar en real la exclusión del grupo de concurrencia `break-glass-watchdog-<key>-<chunk>`: dos corridas con la misma clave y tramo no se ejecutan a la vez, la segunda detecta a la primera y no encadena ni publica éxito (sin bloqueo propio).

Aislamiento de errores del publicador: el modo `plan` no falla el job por errores de un PR
(devuelve 0, emite anotaciones y summary, y el plan incluye una decisión `failure` sobre el SHA
exacto del PR identificable con error); `dispatch-watchdog` y `publish-status` corren con `always()`
sin depender de `needs.evaluate.result == 'success'`; el job de publicación incluye los errores del
plan y termina en exit 1 después de publicar el resto, dejando el error visible. Si la consulta de
vigilantes existentes falla, no se despacha y ese PR queda sin verde (`failure` verificable). En el
supervisor, un fallo al leer la corrida o el PR (`run_unreadable`/`pr_unreadable`) termina en error
con exit 1, no en skipped.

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
validación 2 páginas, 12 jobs requeridos, 1 artefacto extra sbom, 2 aprobadores, 5 chunks de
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
| Tramo de vigilancia (dos evaluaciones con reintentos) | 519 | duplicado 75 + 2×(PR+archivo 18 + evaluación 204) |
| Revalidación final de tramo | 222 | PR+archivo 18 + evaluación 204 |
| Inicio de tramo siguiente | 297 | dedupe 75 + PR+archivo 18 + evaluación 204 |
| Pico ventana móvil 60 min: revalidación final + chain + inicio siguiente | **741** | 222 + 222 + 297 |
| Pico ventana móvil 60 min: plan + despacho inicial + publicación + inicio primer tramo | **791** | 134 + 219 + 75 + 66 + 297 |
| Cadena completa (5 chunks, 4 chains, publicación/finalize, 27.5 h) | 4.278 | ~156 HTTP/hora promedio; límite 1.000/hora |

Margen: `max_single = 519` deja **481** solicitudes frente a 1.000; picos 741 y 791 quedan por
debajo de **800** (`1.000 - 200` reservadas para los demás workflows). La prueba
`WatchdogApiBudgetTests` deriva todos los valores de la configuración real y de las constantes de
`common.py` (`DEFAULT_REQUEST_RETRIES`, `ARTIFACT_DOWNLOAD_HTTP_REQUESTS`), simula ventanas móviles
de 60 minutos (revalidación final + chain, despacho inicial) y falla si `max_single` o cualquier pico
supera `api_hourly_limit - api_reserve_requests`; también incluye un detector negativo que falla si
se suben topes/reintentos.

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

## Bootstrap y verificaciones posteriores al merge

`main` no tenía `.github/` al iniciar el bloque 3. Antes del merge se ejecutan y verifican los scans,
pruebas unitarias/integración, fixtures y negativos independientes del PR. Quedan para después del
merge, en paso aparte: aplicar el ruleset, verificar que `security-policy` se publique desde main y
qué aplicación lo crea, Issues MEDIUM/CRITICAL reales, break-glass con las dos cuentas aprobadoras y
vencimiento por el ruleset real.

## Checkov DEFERRED

La cobertura del Terraform real del bloque 4 está marcada `DEFERRED` en `checkov-report`. Los
fixtures de control se ejecutan en cada corrida. Cuando exista cualquier `.tf` fuera de los fixtures,
el job lo escanea y un fallo o error de parseo bloquea; nunca cuenta como éxito por ausencia.

## Estado post-merge pendiente

Ver el reporte del bloque 3 y `docs/traceability-matrix.md` sección Bloque 3 para la lista exacta de
verificaciones que requieren el workflow en `main` y las aprobaciones de Kevin con
`jeralingfree-alt` / `jeralingpro-alt`.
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
| Negativo escáner saltado / informe ausente | `e29c840` (PR #5 cerrado) | workflow + evaluator | gitleaks skipped no produce reporte y el evaluador lo marca missing (bloqueo real de status pendiente post-merge) | job gitleaks skipped; `policy-evaluator` reporta `pipeline:missing-report:gitleaks` e `invalid-report:expected-detection`; prueba sin informes marca 10 missing | [run](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304221) / [job missing](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049304494/job/160936291900) |

Nota de fiabilidad del vencimiento: esta tabla no cubre todavía el vencimiento real de break-glass. El
`schedule` de GitHub puede retrasar u omitir corridas programadas, por lo que la corrección con
`break-glass-watchdog.yml`, `break-glass-watchdog-supervisor.yml` y el publicador en etapas con
confirmación previa al verde está en el PR #33 sin mergear; el cron se mantiene solo como respaldo
best-effort. La prueba real del supervisor con `workflow_run` queda pendiente post-merge (BG-5:
verificar disparo con vigilante lanzado por el pipeline vía `GITHUB_TOKEN` + `workflow_dispatch` y
con tramo encadenado, considerando el límite de encadenamiento de `workflow_run` de GitHub, y
verificar la exclusión real del grupo de concurrencia por clave+tramo entre dos corridas iguales,
sin cadena ni éxito duplicados).

### Duración medida

Medición punta a punta desde `createdAt` del run de PR #3 hasta el último job completado del workflow
(`updatedAt`); la publicación del estado `security-policy` no existe en `main` antes del merge y se
medirá en el paso posterior al merge.

| Condición | Commit | Run | Inicio UTC | Fin UTC | Duración |
|---|---|---|---|---|---|
| Sin caché (0 cachés en el repo antes del run, restores `Cache not found`) | `15e467f` | [52049834901](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049834901) | 03:20:10Z | 03:21:49Z | 99 s (1m 39s) |
| Con caché (restores `Cache restored successfully`) | `49c4374` | [52049044031](https://github.com/Nivek-AR/fleetsec-security-program/actions/runs/52049044031) | 03:12:38Z | 03:14:32Z | 114 s (1m 54s) |

Ambos runs terminaron con los 11 jobs en success y quedan muy por debajo del objetivo de 15 minutos.

### Verificaciones pendientes después del merge (bootstrap)

No se declaran PASS porque requieren workflows en `main`, ruleset activo o las cuentas de Kevin:

1. Publicación real del estado `security-policy` desde `main` y verificación por API de qué aplicación lo crea; fijar `integration_id` en el ruleset.
2. Aplicación y prueba real del ruleset de `main` (PR obligatorio, 1 aprobación CODEOWNERS, dismiss stale, last push approval, sin force push/borrado/bypass).
3. Verificación real de que un escáner `skipped`/informe ausente deja `security-policy` en failure y bloquea el merge.
4. Verificación real de que un PR que modifica evaluador/parser/política queda bloqueado sin aprobación CODEOWNERS.
5. Issue MEDIUM real (creación/actualización idempotente en corridas consecutivas) e Issue CRITICAL automático.
6. Break-glass real con aprobaciones de Kevin usando `jeralingfree-alt` y `jeralingpro-alt`: sin excepción bloquea; 1 aprobación bloquea; 2 válidas pasan; aprobación anterior a push nuevo no cuenta; hallazgo no listado bloquea; excepción vencida bloquea por el ruleset real; build en rojo nunca se salta; fork no puede usar break-glass.
7. Vencimiento de break-glass con el Break-glass Watchdog y su supervisor integrados en `main` (PR #33 pendiente de merge): despacho con confirmación de corrida activa antes del verde, job de despacho separado con `actions: write` sin `statuses: write`, chunks de hasta 330 min, cadena acotada, cierre `finalize`, publicación de `failure` en vencimiento/invalidación/`chain_limit`, error de lectura persistente y error de deduplicación fail-closed, supervisor independiente ante `failure`/`cancelled`/`timed_out` con correlación verificada por API e idempotencia, y corte sin escritura sobre SHA viejo. La prueba real del supervisor con `workflow_run` solo puede hacerse después del merge. Prueba post-merge de BG-5: verificar que el supervisor (`workflow_run` `completed`) se dispara con un vigilante lanzado por el pipeline (`GITHUB_TOKEN` + `workflow_dispatch`) y también con un tramo encadenado por el propio watchdog, considerando el límite de encadenamiento de `workflow_run` de GitHub, y verificar en real que el grupo de concurrencia por clave+tramo excluye dos corridas iguales (la segunda detecta a la primera y no encadena ni publica éxito; sin bloqueo propio). El `schedule` cada 15 minutos queda solo como respaldo best-effort porque GitHub puede retrasar u omitir corridas programadas; no se declara como mecanismo confiable.
8. Medición con publicación de estado incluida (pre-merge se mide hasta el fin del workflow; la publicación `security-policy` no está en `main` todavía).
