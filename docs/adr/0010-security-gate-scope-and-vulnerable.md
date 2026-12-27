# ADR-0010 — Alcance del gate SAST/SCA y tratamiento de Vulnerable

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El repositorio contiene dos implementaciones deliberadas: `FleetSec.Api.Secure` (remediada) y
`FleetSec.Api.Vulnerable` (las fallas V-01..V-13 que demuestra el laboratorio). El pipeline DevSecOps
del entregable 01 debe bloquear regresiones reales sin convertir la existencia intencional de
Vulnerable en un fallo permanente ni excluirla silenciosamente del análisis.

## Decisión

1. **Cobertura del gate:** Semgrep, Trivy, Gitleaks, Checkov y los controles de imagen cubren Secure,
   `lab/`, `scripts/`, `poc/`, contenedores, configuración y documentación versionada. Vulnerable
   permanece dentro del árbol escaneado.
2. **Supresiones específicas:** las cuatro reglas C# propias de Semgrep (credencial en código V-10,
   `alg:none` V-02, SQL concatenado V-01, XML con entidades externas V-04) se suprimen únicamente
   para su `rule_id` exacto y la ruta exacta de Vulnerable en `.github/security/suppressions.json`.
   Cada entrada tiene razón, fecha, responsable y referencia; no existen exclusiones generales de
   rutas ni de reglas.
3. **Detección esperada obligatoria:** el job `expected-detection` corre en todos los PR y en main.
   Ejecuta Semgrep sin aplicar las supresiones y lee el JSON: exige al menos un hallazgo de cada una
   de las cuatro reglas en el archivo vulnerable esperado y cero hallazgos en Secure. Ejecuta Gitleaks
   con una configuración derivada de `.gitleaks.toml` a la que se elimina la allowlist de V-10 y exige
   detectar la credencial en `src/FleetSec.Api.Vulnerable/FleetPay.cs`. Si una detección se pierde, el
   job falla. El valor del secreto nunca se imprime ni se guarda en el reporte.
4. **SCA NuGet:** Trivy filesystem evalúa el JSON real del repositorio. La relación `direct`/`indirect`
   se toma de `Results[].Packages[].Relationship` (Trivy 0.77.0 la reporta para los lockfiles NuGet);
   el evaluador verifica que el repositorio produzca evidencia de paquetes directos e indirectos.
5. **SBOM:** cada build exitoso publica un CycloneDX JSON completo (`components` y `dependencies` sin
   filtrar relaciones) como artefacto `sbom` del run; el reporte asociado verifica que no esté vacío.
6. **Checkov:** los fixtures de `.github/security/fixtures/terraform` demuestran que
   `CKV_AWS_24`/`CKV_AWS_25` bloquean 0.0.0.0/0 y ::/0 en 22 y 3389 y que un SG restringido pasa. El
   Terraform real se incorpora en el bloque 4; el reporte marca `DEFERRED` solo mientras no exista
   ningún `.tf` real. Si aparece Terraform real, se escanea obligatoriamente y un fallo o error de
   parseo no cuenta como éxito.

## Consecuencias

- Cambiar reglas, supresiones, parser o configuración requiere aprobación de CODEOWNERS.
- Una regla que deje de detectar su falla en Vulnerable rompe `expected-detection` antes del merge.
- El control de Terraform real queda pendiente del bloque 4 y está declarado como `DEFERRED` en el
  reporte y en el README.
