# Pipeline DevSecOps — Bloque 3

Documentación operativa del pipeline del entregable 01. Reglas de diseño en ADR-0010 a ADR-0015.

## Estructura

| Workflow | Trigger | Permisos | Qué hace |
|---|---|---|---|
| `.github/workflows/security-scan.yml` | `pull_request` a main, `push` a main, `schedule` semanal (lunes 03:00 UTC), `workflow_dispatch` | `contents: read` | Jobs visibles por separado: `build-and-test`, `semgrep`, `trivy-fs`, `sbom`, `image-pin-check`, `trivy-image`, `checkov`, `gitleaks`, `expected-detection`, `dast-zap` y el evaluador interno no requerido `policy-evaluator`. |
| `.github/workflows/security-policy.yml` | `workflow_run` de Security Scan, `pull_request_review` (submitted/edited/dismissed), `schedule` cada 15 min, `workflow_dispatch` | `statuses: write`, `actions: read`, `checks: read`, `pull-requests: read`, `issues: read`, `contents: read` | Publica el estado de commit `security-policy` desde `main` después de revalidar jobs, reportes, excepciones, aprobaciones, Issue CRITICAL y vencimiento. |
| `.github/workflows/security-medium-issues.yml` | `workflow_run` de Security Scan | `issues: write`, `actions: read`, `pull-requests: read`, `contents: read` | Crea o actualiza Issues `security/medium` con id estable por hallazgo ZAP MEDIUM. |
| `.github/workflows/security-critical-issues.yml` | `workflow_run` de Security Scan | `issues: write`, `actions: read`, `pull-requests: read`, `contents: read` | Crea o actualiza el Issue CRITICAL automático con los hallazgos bloqueantes exactos. |

Concurrencia: los escaneos de un mismo PR se agrupan por número de PR y cancelan corridas viejas; los
push/esquemas usan grupos únicos y nunca se cancelan. Los publicadores tienen un grupo global serial
(`cancel-in-progress: false`) para impedir duplicados y escrituras cruzadas.

## Jobs del escaneo y artefactos

| Job | Herramienta / versión | Reporte | Control |
|---|---|---|---|
| `build-and-test` | .NET 10.0.401, Python 3.12 | `build-test-report` | Restore locked-mode de los 7 proyectos, build Secure/Vulnerable/tests, `dotnet test`, unitarias del pipeline. Nunca se salta. |
| `semgrep` | Semgrep 1.190.0 | `semgrep-report` | 4 reglas C# propias; gate 0 HIGH/CRITICAL; diferencial con `--baseline-commit` en PR salvo cambios de configuración de seguridad; supresiones exactas por regla+ruta con razón/fecha/responsable/referencia. |
| `trivy-fs` | Trivy 0.77.0 | `trivy-fs-report` | CVSS v3 mayor entre fuentes; directa >= 8.0 bloquea, indirecta >= 9.0 bloquea, relación desconocida o sin CVSS v3 bloquea; confirma `Relationship` direct/indirect de NuGet. |
| `sbom` | Trivy 0.77.0 CycloneDX | `sbom-report` + `sbom` | Publica `sbom.cdx.json` con componentes y relaciones sin filtrar. |
| `image-pin-check` | script Python | `image-pin-report` | Rechaza `:latest`, imágenes externas sin `@sha256:` y acciones sin SHA de 40 hex. |
| `trivy-image` | Trivy 0.77.0 | `trivy-image-report` | Construye la imagen Secure del commit y bloquea CRITICAL. |
| `checkov` | Checkov 3.4.17 | `checkov-report` | Fixtures SG 22/3389 IPv4 e IPv6 (`CKV_AWS_24`/`CKV_AWS_25`) bloquean y SG restringido pasa; Terraform real DEFERRED hasta bloque 4 (si aparece `.tf` real se escanea). |
| `gitleaks` | Gitleaks 8.30.1 | `gitleaks-report` | Gate con `.gitleaks.toml` (única excepción exacta V-10); reporte saneado sin secreto. |
| `expected-detection` | Semgrep 1.190.0 + Gitleaks 8.30.1 | `expected-detection-report` | Exige las 4 reglas en Vulnerable y 0 en Secure, y Gitleaks sin excepción V-10 detectando la credencial. |
| `dast-zap` | ZAP 2.17.1 (digest fijo) | `zap-report` (+ `zap-coverage`) | Staging efímero Secure + DynamoDB Local + inicializador, JWT verificado en `/auth/me`, Bearer por entorno del proceso ZAP, OpenAPI import + spider + requestor autenticado + activeScan, cobertura ≥ 80% de protegidas. |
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
- El ruleset preparado está en `.github/security/ruleset-main.json` (NO aplicado antes del merge):
  PR obligatorio, 2 aprobaciones, revisión de CODEOWNERS, descarte de aprobaciones viejas,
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
  `pull_request.head.sha` actual. Una review posterior que pide cambios o descarta invalida.
- Los forks no pueden usar break-glass; un PR de fork que falla un escáner no es integrable.

Reevaluación programada: `*/15 * * * *` desde `main`. Plazo máximo de excepción: **24 horas**. Ventana
de detección del vencimiento: **hasta 15 minutos** más el retraso normal del planificador de GitHub;
es una limitación conocida en repos personales sin merge queue.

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
