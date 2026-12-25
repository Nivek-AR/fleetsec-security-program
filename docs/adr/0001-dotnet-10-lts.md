# ADR-0001 — Stack .NET 10 (LTS) con dos proyectos y PoC en Python

- **Estado:** aceptado (bloque 1)
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

La prueba exige una aplicación mínima propia con vulnerabilidades reales explotables y su remediación, más
un pipeline DevSecOps con SAST/SCA/DAST sobre ese stack. El plan v3 fija C#/.NET 10 (LTS), dos proyectos
(`FleetSec.Api.Vulnerable` y `FleetSec.Api.Secure`) y PoC en Python.

## Decisión

1. **.NET 10 (LTS)** como runtime y SDK, con `global.json` en la raíz que fija la versión del SDK
   (`10.0.401`) con `rollForward: latestPatch`. `global.json` evita que un runner con otro SDK cambie el
   comportamiento del build.
2. **Dos proyectos independientes** en `src/`: `FleetSec.Api.Vulnerable` (mismo contrato funcional, con
   las 13 debilidades del bloque 2) y `FleetSec.Api.Secure` (remediaciones). No comparten código de
   seguridad: así ninguna "corrección" puede filtrarse al vulnerable ni al revés.
3. **Contrato OpenAPI versionado** en `docs/openapi/fleetsec-openapi-v1.yaml`, servido por ambas APIs en
   `GET /api/v1/openapi.yaml`: es la fuente única para el PoC, para la cobertura de ZAP (bloque 3) y para
   la documentación.
4. **PoC en Python 3** (solo biblioteca estándar) en `poc/`: cada vulnerabilidad tiene su script, y una
   corrida imprime la matriz Vulnerable vs Secure. Python evita depender del runtime de la app para
   atacar y permite reutilizar los scripts en el pipeline.
5. **Imágenes base pinneadas por digest** (`mcr.microsoft.com/dotnet/sdk:<tag>@sha256:...`,
   `mcr.microsoft.com/dotnet/aspnet:<tag>@sha256:...`). Nunca `:latest`.
6. **`packages.lock.json`** por proyecto y restauración con `dotnet restore --locked-mode` en CI
   (bloque 3), para que el grafo de dependencias sea reproducible y auditable por Trivy.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Node.js / Python para la API | El plan fija .NET 10; además ASP.NET Core permite mostrar remediaciones idiomáticas (JwtBearer, binding de DTOs, XmlReader, logging) |
| Un solo proyecto con un flag `VULNERABLE` | Riesgo de que la misma línea de código sirva a ambos modos; los dos proyectos separados hacen la comparación y el diff de remediación evidentes |
| Un proyecto compartido `FleetSec.Contracts` | Duplica contrato pero agrega acoplamiento: si el contrato cambia, cambia en ambos; el contrato real es el OpenAPI versionado |
| PoC con curl/bash | Menos portable y sin aserciones; Python permite pasarlas como pruebas y publicar la matriz |

## Consecuencias

- El pipeline debe correr dos restores/builds (bloque 3); se cachean con `actions/cache` por
  `packages.lock.json` y se paralelizan.
- Cada cambio de contrato obliga a subir la versión del OpenAPI o a mantener compatibilidad en v1.
- Los dos proyectos duplican algo de infraestructura (DB SQLite, JWT), a propósito y acotado.

## Referencias

- `global.json`, `src/FleetSec.Api.Vulnerable/`, `src/FleetSec.Api.Secure/`
- `docs/openapi/fleetsec-openapi-v1.yaml`
- PLAN v3 — ARQUITECTURA, BLOQUE 2
