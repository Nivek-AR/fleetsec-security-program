# ADR-0012 — Política `security-policy`, publicadores confiables y break-glass

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El ruleset de `main` debe exigir un único estado de seguridad además del check de build/pruebas. Los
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
   descargados.
2. **Un solo requisito de seguridad:** el estado de commit `security-policy` lo publica
   `security-policy.yml` desde `main` con `permissions: statuses: write` (y solo lectura del resto) y
   `ref: main` en el checkout. No existe ningún check run con ese nombre. El ruleset acepta ese
   contexto únicamente desde la integración de GitHub Actions, verificada por API antes de fijarla.
   El ruleset exige **1 aprobación de CODEOWNERS** para un PR normal; las **2 aprobaciones**
   validadas de `jeralingfree-alt` y `jeralingpro-alt` se exigen solo en el flujo de break-glass a
   través de `security-policy`, no en el conteo general del ruleset.
3. **El publicador re-evalúa todo desde main:** verifica el repositorio, nombre y ruta del workflow
   de origen, evento y que el run esté completado; consulta los jobs reales y exige el artefacto de
   cada job esperado con `report.json` válido, `complete=true`, commit igual al SHA objetivo y
   blocking recalculado con la política confiable. `failure`, `cancelled`, `timed_out`, un `skipped`
   no justificado o un informe ausente bloquean; un informe ausente nunca equivale a cero
   vulnerabilidades. `build-and-test` en rojo nunca se salta. Los artefactos de escáneres se aceptan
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
   review `COMMENTED` no cambia el estado de la última revisión. Los forks no pueden usar
   break-glass y un PR de fork que falla un escáner no es integrable.
6. **Reevaluación de vencimiento y reconciliación:** la cola de merge no está disponible en repos de
   cuenta personal. El vencimiento de break-glass ya no depende solo de `schedule`: al publicarse un
   break-glass válido, `security-policy.yml` emite los descriptores de dispatch y un job separado
   `dispatch-watchdog` con **solo** `actions: write` lanza por `workflow_dispatch` el workflow
   dedicado `break-glass-watchdog.yml` (`Break-glass Watchdog`). El watchdog usa únicamente código y
   política de `main`; todos los inputs del dispatch (PR, SHA, vencimiento, clave y chunk) son no
   confiables y se revalidan contra GitHub. La clave idempotente combina PR, SHA de HEAD, vencimiento
   y huella de la excepción (SHA-256 del JSON canónico), de modo que no se duplican watchers activos.
   Cada chunk espera como máximo 330 minutos y, al despertar, vuelve a leer desde GitHub el PR, HEAD,
   archivo de excepción, Issue CRITICAL, hallazgos, reviews y decisión publicada: si sigue vigente y
   no venció, encadena otro `workflow_dispatch` con la misma clave y el siguiente chunk (cadena
   acotada por `max_chunks` de la política, 5 para 24 h / 330 min); si venció o es inválido, un job de
   publicación con `statuses: write` publica el estado `failure`; si el PR se cerró, HEAD cambió, la
   excepción cambió o la clave no coincide, detiene la cadena sin publicar. El job de encadenamiento
   tiene solo `actions: write`. El cron `*/15 * * * *` de `security-policy.yml` permanece solo como
   respaldo best-effort (GitHub puede retrasar u omitir corridas programadas) y no se usa como
   mecanismo principal; queda como riesgo residual que GitHub nunca ejecute el watcher o que un runner
   muera. MEDIUM y CRITICAL también corren cada 15 minutos para recuperar corridas completadas no
   procesadas del HEAD vigente, sin duplicar Issues ni republicar resultados obsoletos.
7. **Honestidad de cuentas:** `jeralingfree-alt` y `jeralingpro-alt` son dos identidades de una misma
   persona. El mecanismo técnico se demuestra completo, pero no constituye segregación real de
   funciones; en producción aprobarían dos roles distintos.

## Consecuencias

- Antes del merge del propio PR del bloque 3, `main` no contiene estos workflows: el estado real, los
  Issues y el ruleset no pueden verificarse de punta a punta y se listan como verificaciones
  posteriores al merge.
- El ruleset preparado en `.github/security/ruleset-main.json` no se aplica antes del merge.
