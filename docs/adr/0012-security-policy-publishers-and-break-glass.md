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
   `gitleaks`, `expected-detection`, `dast-zap`) con `permissions: contents: read` y sin secretos. Un
   job interno `policy-evaluator`, con nombre distinto y no requerido por el ruleset, produce un
   reporte diagnóstico a partir de los artefactos descargados.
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
6. **Reevaluación de vencimiento:** la cola de merge no está disponible en repos de cuenta personal.
   `security-policy.yml` corre cada 15 minutos desde `main`, reevalúa los PR abiertos y actualiza el
   mismo estado `security-policy` sobre el SHA actual cuando vence la excepción o cambia una
   aprobación/Issue. La ventana de detección del vencimiento es de hasta 15 minutos más el retraso
   del planificador de GitHub; se documenta como limitación.
7. **Honestidad de cuentas:** `jeralingfree-alt` y `jeralingpro-alt` son dos identidades de una misma
   persona. El mecanismo técnico se demuestra completo, pero no constituye segregación real de
   funciones; en producción aprobarían dos roles distintos.

## Consecuencias

- Antes del merge del propio PR del bloque 3, `main` no contiene estos workflows: el estado real, los
  Issues y el ruleset no pueden verificarse de punta a punta y se listan como verificaciones
  posteriores al merge.
- El ruleset preparado en `.github/security/ruleset-main.json` no se aplica antes del merge.
