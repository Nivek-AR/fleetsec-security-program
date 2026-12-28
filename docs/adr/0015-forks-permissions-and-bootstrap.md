# ADR-0015 — Forks, permisos mínimos y bootstrap del bloque 3

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El repositorio no tenía `.github/` al iniciar el bloque 3 (`main` en `5108462`), los rulesets estaban
vacíos y no existía branch protection. Los workflows privilegiados solo pueden ejecutarse desde la
rama por defecto; los PR de fork no deben recibir escritura ni secretos.

## Decisión

1. **Permisos mínimos:** `security-scan.yml` declara solo `contents: read` para todos los jobs. Los
   publicadores privilegiados corren en workflows separados desde `main` con permisos acotados:
   `statuses: write` para `security-policy`, `issues: write` para Issues MEDIUM/CRITICAL y lectura de
   `actions`, `checks`, `pull-requests`/`issues` según necesidad. No existe `pull_request_target`.
2. **Acciones y herramientas fijadas:** todas las `uses:` se fijan por SHA completo de 40 hex y se
   validan con `image-pin-check`; además usan releases oficiales que declaran `runs.using: node24`
   (GitHub retiró Node 20 de los runners el 23-09-2026), verificando tag oficial, commit, SHA de 40
   hex y `action.yml` en ese mismo commit: `actions/checkout` v5.1.0, `actions/setup-python` v6.3.0,
   `actions/setup-dotnet` v5.4.0, `actions/cache/restore`/`save` v5.1.0,
   `actions/upload-artifact` v6.0.0 y `actions/download-artifact` v7.0.0. Un test de workflows falla si
   una Action vuelve a un pin node20 o pierde el SHA completo. No cambian las versiones de Node,
   .NET ni Python de los jobs ni las imágenes de la aplicación. Las imágenes externas de Docker se fijan por digest (`@sha256:`), se
   rechaza `:latest` y las imágenes sin digest; Trivy y Gitleaks se descargan por versión con SHA-256
   verificado. Semgrep y Checkov se instalan por versión exacta de PyPI.
3. **Forks:** un PR de fork ejecuta escaneos con `GITHUB_TOKEN` de solo lectura, sin secretos, sin
   escritura de caché y sin poder usar break-glass. Si falla un escáner o hay hallazgos bloqueantes,
   el publicador confiable publica `security-policy` en `failure`; no es integrable.
4. **Bootstrap:** como `main` no tiene `.github/`, antes del merge del PR del bloque 3 se pueden
   ejecutar los jobs de escaneo del PR (el workflow viene de la rama del PR), las pruebas unitarias,
   la regresión local y los negativos independientes de los publicadores. No se pueden verificar de
   verdad el estado `security-policy` publicado desde main, los Issues automáticos, el ruleset, el
   break-glass con CODEOWNERS de la rama base ni el vencimiento programado; se listan como
   verificaciones posteriores al merge. No se configura el ruleset antes del merge para no bloquear
   el propio PR por ausencia del publicador. No se hace push directo a main ni se saltan protecciones.
5. **Configuración de seguridad leída de la base:** en PR, `trusted_config.py` extrae política,
   reglas, supresiones, fixtures, plan ZAP y CODEOWNERS del SHA base cuando existen. Solo durante el
   bootstrap del bloque 3 (base sin `.github/security`) usa la configuración del PR y lo registra; el
   publicador confiable siempre lee de `main`.
6. **Protección de secretos:** el secret scanning push protection del repositorio permanece activo;
   no se desactiva. Las pruebas negativas de Gitleaks generan secretos falsos dentro del runner o en
   fixtures eliminados antes de cualquier push; nunca se suben a una rama.

## Consecuencias

- El ruleset preparado en `.github/security/ruleset-main.json` se aplica solo después del merge,
  verificando antes qué aplicación crea el estado `security-policy`.
- Cualquier corrección posterior a la activación del ruleset entra por un PR nuevo que pasa por el
  pipeline, nunca por push directo a `main`.
