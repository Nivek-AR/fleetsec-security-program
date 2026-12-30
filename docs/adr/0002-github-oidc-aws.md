# ADR-0002 — Acceso de GitHub Actions a AWS por OIDC, sin claves de larga duración

- **Estado:** aceptado (bloque 1); implementación en bloques 3-5. En el bloque 4 (4b-2b) la
  decisión OIDC se mantiene, pero como la ficha no exige una cuenta AWS real el proveedor OIDC, el
  rol IAM y el environment de GitHub no se crean: **N/A operativo y Próximos Pasos**.
- **Fecha:** 2026-12-24 (actualizado 2026-12-29 en 4b-2b)
- **Decisores:** Kevin Avilez (candidato)

## Contexto

El pipeline debe desplegar `FleetSec.Api.Secure` en AWS (bloque 5) y el escenario del breach arranca con
credenciales AWS comprometidas. Guardar access keys de IAM en los secretos de GitHub reproduce el
problema que la prueba pide evitar.

## Decisión

1. **OIDC como único mecanismo**: GitHub Actions obtiene credenciales temporales por
   `AssumeRoleWithWebIdentity` contra un rol IAM cuyo trust policy restringe:
   - `token.actions.githubusercontent.com:aud` = `sts.amazonaws.com`
   - `token.actions.githubusercontent.com:sub` = `repo:<owner>/fleetsec-security-program:environment:<env>`
   - el environment de GitHub está protegido y limitado a la rama `main`.
2. **Permisos por job, explícitos en el YAML**:
   - por defecto `contents: read`;
   - `id-token: write` **solo** en el job que habla con AWS;
   - `issues: write` **solo** en los jobs que crean issues (MEDIUM de ZAP, CRITICAL de break-glass);
   - `pull-requests: write` **solo** en el job de break-glass;
   - `security-events: write` no se concede salvo que se decida subir SARIF, y si se concede, en un solo job.
3. **Prohibidas las access keys de larga duración** (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`) en
   secretos del repo, en el entorno local o en la sesión de ejecución.
4. **Validate y análisis estático sin credenciales cloud**: los jobs de Semgrep, Trivy, SBOM, Gitleaks y
   Checkov corren sin `id-token: write` y sin configurar credenciales AWS.
5. La sesión humana de Pi hacia AWS (anotación aprobada) usa credenciales temporales con MFA, nunca
   root; método propuesto en el bloque 4.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Access keys de usuario IAM en secretos de GitHub | Secreto de larga duración que no rota; es exactamente el hallazgo V-10 a escala organizacional |
| Usuario IAM fijo + rotación manual | No hay rotación real y el radio de daño es toda la cuenta |
| Rol OIDC con `sub` comodín `repo:*` | Cualquier repo podría asumir el rol; el trust policy debe fijar repo + environment |
| Runner auto-hospedado en AWS | Fuera del plan gratuito y agrega superficie que cuidar |

## Consecuencias

- El rol IAM, el OIDC provider y el environment de GitHub se crean una vez en la fase de red/OIDC
  (bloque 5) y se documentan con su trust policy exacta. **Estado en el bloque 4 (4b-2b):** la
  decisión OIDC se mantiene sin cambios y el pipeline de los bloques 3-4 corre sin credenciales
  AWS; como la ficha no exige cuenta AWS real, los tres objetos (proveedor OIDC, rol IAM y
  environment protegido) no se crean en este bloque y quedan como **N/A operativo** y en
  **Próximos Pasos** (bloque 5).
- Si el environment protegido no está disponible en el plan gratuito de GitHub para repos públicos, se
  usa un environment sin reviewers pero con `deployment branches` limitado a `main` y se declara.
- Los PR creados con `GITHUB_TOKEN` no disparan workflows automáticamente; la verificación del
  break-glass (anotación aprobada) prueba el comportamiento real y, si hace falta, propone la solución.

## Referencias

- PLAN v3 — ARQUITECTURA (OIDC y permisos por job)
- `docs/secrets-policy.md`
- `docs/adr/0006-break-glass-approvals.md`
