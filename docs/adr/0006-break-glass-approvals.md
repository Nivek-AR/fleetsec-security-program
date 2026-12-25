# ADR-0006 — Break-glass por PR con 2 aprobaciones, CODEOWNERS e issue CRITICAL

- **Estado:** aceptado (bloque 1); implementación en bloque 3
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

La prueba exige un mecanismo de emergencia para saltar un gate del pipeline: el pipeline abre un PR de
emergencia, se necesitan **2 aprobaciones + revisión de CODEOWNERS**, y cada uso queda auditado. Las
cuentas disponibles son del candidato.

## Decisión

1. **Ruleset en `main`** con:
   - *require pull request* y **2 aprobaciones** obligatorias,
   - *require review from Code Owners* (`CODEOWNERS` con los dos aprobadores),
   - sin dismiss automático que permita saltar el conteo.
2. **Flujo**: cuando un gate bloquea y se invoca break-glass, el pipeline abre un PR con el cambio de
   emergencia, crea un **issue CRITICAL** con la justificación y deja **registro auditado** en el
   historial del repo (el propio PR mergeado + el issue).
3. **Aprobaciones**: con **1 aprobación el merge queda bloqueado**; con **2 aprobaciones** pasa. Se
   verifican ambos casos en el repositorio real.
4. **Declaración de honestidad**: las dos cuentas aprobadoras (`Nivek-AR` y una segunda cuenta de
   candidato) son de la **misma persona**; **no constituyen segregación de funciones real**. En
   producción aprobarían el **Líder de Ciberseguridad** y el **Líder de DevOps**. El README lo declara
   explícitamente.
5. **Respaldo si la apertura automática falla**: el PR lo abre una tercera cuenta del candidato, con la
   misma evidencia.
6. **Nota técnica a verificar** (anotación aprobada): los PR creados con `GITHUB_TOKEN` no disparan
   workflows automáticamente. En el bloque 3 se prueba: creación del PR, ejecución de los checks, 1
   aprobación bloquea, 2 desbloquean, CODEOWNERS, issue CRITICAL y registro. Si hace falta, se propone
   la solución (por ejemplo, un token de app para abrir el PR, o un `workflow_run`/disparo explícito).

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Auto-merge directo sin aprobaciones | No deja rastro ni control; cualquier bug del pipeline podría saltar todos los gates |
| Aprobación por issue | No bloquea el merge técnicamente |
| Environments con required reviewers | Requiere que el repo tenga environments y no cubre el control de rama por sí solo; el ruleset queda más claro |
| Un solo aprobador | El PDF pide 2 |

## Consecuencias

- La fuerza real del control es administrativa (ruleset), no criptográfica: se documenta como aprobación
  de pares simulada.
- Cada uso de break-glass crea un issue y un PR, así que es visible en el historial y medible.
- Se necesita una segunda y tercera cuenta del candidato para la prueba; quedan registradas en el README.

## Referencias

- PLAN v3 — BLOQUE 3 (break-glass), ANOTACIONES (break-glass)
- `docs/secrets-policy.md`
- `docs/adr/0002-github-oidc-aws.md`
