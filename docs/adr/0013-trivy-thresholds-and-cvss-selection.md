# ADR-0013 — Umbrales de Trivy, relación NuGet y selección de CVSS

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El entregable 01 exige umbrales diferentes para dependencias directas e indirectas, bloqueo ante
incertidumbre y evaluación del JSON real de Trivy, además de no fabricar dependencias vulnerables en
los lockfiles del repositorio.

## Decisión

1. **Trivy filesystem:** se ejecuta `trivy fs --format json --scanners vuln` sobre el árbol del
   repositorio. El evaluador (`parse_trivy_fs.py`) recorre `Results[].Vulnerabilities` y resuelve la
   relación de cada paquete usando `Results[].Packages[].Relationship` (`direct`/`indirect`) de la
   misma salida real de Trivy 0.77.0; también verifica que el repositorio produzca evidencia de
   paquetes directos e indirectos (en la salida real de NuGet aparecen ambos). La salida real del
   repo confirmó `Relationship: direct` e `indirect` en los lockfiles NuGet.
2. **Umbrales:** una vulnerabilidad en dependencia directa bloquea cuando el mayor CVSS v3 disponible
   es `>= 8.0`; en indirecta bloquea cuando es `>= 9.0`. Los límites se prueban con fixtures JSON
   deterministas: 7.9 directa pasa, 8.0 bloquea, 8.9 indirecta pasa, 9.0 bloquea.
3. **Selección de puntaje:** se toma el mayor `V3Score`/vector CVSS v3 utilizable entre todas las
   fuentes del objeto `CVSS` de Trivy (`nvd`, `ghsa`, `redhat`, etc.). Si no hay ningún puntaje v3
   utilizable, bloquea para revisión. Una relación de paquete desconocida o ausente también bloquea.
   El bloqueo se recalcula en el publicador confiable desde los campos del hallazgo, no se confía
   ciegamente en el campo `blocking` del reporte.
4. **Trivy image:** se bloquea toda vulnerabilidad con severidad `CRITICAL` en la imagen Secure del
   commit; el reporte crudo no se publica, solo el resumen saneado.

## Consecuencias

- Los fixtures de umbral viven en pruebas unitarias y no se introducen dependencias vulnerables en
  los lockfiles reales.
- Trivy debe actualizar su base de vulnerabilidades en cada corrida; no se cachea la base para no
  sacrificar frescura.
