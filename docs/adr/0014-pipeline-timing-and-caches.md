# ADR-0014 — Tiempo del pipeline, paralelismo y cachés

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El pipeline debe terminar en 15 minutos o menos desde el inicio del flujo del PR hasta que terminan
los checks requeridos, incluida la publicación de `security-policy`. Los runners gratuitos de GitHub
son el único cómputo disponible (costo cero, sin AWS/OIDC).

## Decisión

1. **Paralelismo:** los jobs de escaneo no dependen entre sí y corren en paralelo; `policy-evaluator`
   espera a todos con `if: always()`. `dast-zap` es el job más largo y tiene su propio presupuesto de
   `activeScan` con política `API Minimal` de 2 minutos y timeout de job de 13 minutos. Todos los jobs tienen `timeout-minutes`.
2. **Cachés:** se usa `actions/cache/restore`/`save` fijadas por SHA con claves por lockfile,
   versión de herramienta, versión de Python y plataforma:
   - NuGet: hash de `**/packages.lock.json` y `global.json`.
   - pip: versión de herramienta (`semgrep 1.190.0`, `checkov 3.4.17`, `PyYAML 6.0.3`) y Python 3.12.
   - binarios Trivy 0.77.0 y Gitleaks 8.30.1 por versión y `runner.os`.
   La base de vulnerabilidades de Trivy no se cachea; se descarga fresca en cada job que la usa.
   Los PR de fork no guardan cachés (`save` solo corre en push/schedule o PR del mismo repositorio).
3. **Semgrep diferencial:** en PR se usa `--baseline-commit` del SHA base cuando no cambian reglas,
   supresiones, `.gitleaks.toml` o workflows; si cambian esos archivos se ejecuta el escaneo completo.
   El modo se registra en el reporte.
4. **Medición:** `scripts/pipeline_duration.py` (o `.github/security/measure_duration.py`) consulta las
   marcas UTC del run y del estado `security-policy` para publicar la duración punta a punta sin caché
   (primera corrida) y con caché (segunda corrida) en el reporte del bloque. El objetivo de 15
   minutos se verifica sobre el PR real.

## Consecuencias

- Si el pipeline excede 15 minutos, se ajusta la política de ZAP y se declara el trade-off, nunca se
  omite ZAP de la medición.
- Las cachés no reducen la frescura de las bases de vulnerabilidades.
