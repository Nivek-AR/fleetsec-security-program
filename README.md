# fleetsec-security-program

Programa de seguridad para **FleetSec S.A.S.** (prueba técnica de Ingeniería de Ciberseguridad).
Todos los datos, usuarios y credenciales del repositorio son **ficticios**.

Estado de avance: **bloques 1 y 2 ejecutados en local** (base documental + aplicación con V-01..V-13,
PoC y remediación). Bloques 3 a 9 pendientes (ver "Próximos pasos").

## 1. Qué hay en este repositorio

| Ruta | Contenido |
|---|---|
| `src/FleetSec.Api.Vulnerable/` | API .NET 10 con las 13 debilidades del laboratorio (V-01..V-10 obligatorias, V-11..V-13 bonus) |
| `src/FleetSec.Api.Secure/` | La misma API con las 13 remediaciones y el flujo legítimo intacto |
| `docs/openapi/fleetsec-openapi-v1.yaml` | Contrato OpenAPI v1 versionado (lo sirven ambas APIs en `GET /api/v1/openapi.yaml`) |
| `docs/threat-model.md` | Modelo de amenazas (activos, STRIDE, controles) |
| `docs/adr/` | ADRs de la arquitectura congelada: 0001 .NET 10, 0002 OIDC, 0003 cuenta única sin Organizations, 0004 endpoints sin NAT, 0005 buckets separados, 0006 break-glass, 0007 entrega de imagen al laboratorio |
| `docs/secrets-policy.md` | Política de secretos y la única excepción de Gitleaks |
| `docs/findings.md` | Fichas V-01..V-13: CVSS v3.1, PoC, remediación y doble prueba |
| `docs/traceability-matrix.md` | Matriz de trazabilidad por requisito |
| `poc/` | Suite PoC en Python (stdlib) + calculadora CVSS v3.1 + pruebas de flujo legítimo |
| `lab/FleetSec.Sims/` | Servicios internos simulados: `diag-sim`, `fleetpay-sim`, `metadata-sim` |
| `compose.yaml`, `docker/` | Entorno local completo (imágenes base pinneadas por digest) |
| `scripts/run-evidence.sh` | Corrida de evidencia: PoC, logs reales, flujo legítimo, CVSS y Gitleaks |

No se versiona: `.atl/` (carpeta de la herramienta), `local/` (plan de trabajo, logs y resultados) y
`Prueba/` (enunciado de la prueba). Ver `.gitignore`.

## 2. Setup local — un comando

Requisitos: Docker Desktop con contenedores Linux y Python 3.11+ (solo stdlib) para el PoC.

```bash
export FLEETPAY_API_KEY=$(grep -o 'fpk_live_[0-9a-f]\{32\}' src/FleetSec.Api.Vulnerable/FleetPay.cs)
docker compose up --build
```

La key sintética se **deriva del código vulnerable** (V-10): no se agrega ningún literal nuevo al
repositorio y `compose.yaml` la toma del entorno.

Servicios y puertos en el host:

| Servicio | URL host | Uso |
|---|---|---|
| `vulnerable` | http://127.0.0.1:18001 | `FleetSec.Api.Vulnerable` |
| `secure` | http://127.0.0.1:18002 | `FleetSec.Api.Secure` |
| `sims` | 18080 (`diag-sim`), 18081 (`fleetpay-sim`), 18082 (`metadata-sim`) | servicios internos simulados |

Usuarios semilla ficticios (contraseña `FleetSec!Demo2026`):

| Usuario | Rol | Uso |
|---|---|---|
| `conductor.demo` | `driver` | flujos de conductor (driver 1) |
| `supervisor.demo` | `supervisor` | alta de usuarios (driver 2) |
| `admin.demo` | `admin` | listado de usuarios (driver 3) |
| `probe.lockout` | `driver` | solo para el PoC de V-07 (evita bloquear a los demás) |

## 3. Reproducir la evidencia

```bash
bash scripts/run-evidence.sh
```

El script levanta el compose, genera tráfico, vuelca los logs reales de ambos contenedores y corre:

1. `poc/run_pocs.py` → matriz V-01..V-13 (Vulnerable debe EXPLOTAR, Secure debe BLOQUEAR).
2. `poc/tests/legit_flows.py` → flujos legítimos contra Secure.
3. `poc/verify_cvss.py` → cada vector CVSS v3.1 contra su puntuación de referencia.
4. Gitleaks: detecta la key sintética sin configuración, la ignora con `.gitleaks.toml` y sigue
   detectando otro secreto distinto.

Los resultados quedan en `local/results/` y los logs en `local/logs/` (ambos fuera de git). Para
bajar el entorno: `docker compose down`.

## 4. Superficie de la API

| Método y ruta | Auth | V-ID |
|---|---|---|
| `GET /api/v1/health` | anónimo | — |
| `GET /api/v1/openapi.yaml` | anónimo | — |
| `POST /api/v1/auth/login` | anónimo | V-07 (throttling), V-08 (logs) |
| `GET /api/v1/auth/me` | JWT | V-02 (alg:none) |
| `GET /api/v1/auth/redirect?next=` | anónimo | V-13 (open redirect) |
| `GET /api/v1/vehicles?plate=` | JWT | V-01 (SQLi) |
| `GET /api/v1/drivers/{id}` | JWT | V-09 (IDOR), V-08 (PII en logs) |
| `GET /api/v1/reports/download?file=` | JWT | V-06 (path traversal) |
| `GET /api/v1/diagnostics/fetch?url=` | JWT | V-03 (SSRF) |
| `POST /api/v1/telemetry/import` | JWT | V-04 (XXE) |
| `POST /api/v1/users` | supervisor/admin | V-05 (mass assignment) |
| `GET /api/v1/admin/users` | admin | prueba de escalada de V-05 |
| `GET /api/v1/fleet/payments` | JWT | V-10 (credencial embebida) |
| Cualquier respuesta | — | V-11 (CORS), V-12 (cabeceras) |

## 5. Resultados del bloque 2

Matriz reproducida con `bash scripts/run-evidence.sh` (evidencia en `local/results/poc-matrix.txt`):

| ID | Vulnerabilidad | Vulnerable | Secure |
|---|---|---|---|
| V-01 | SQL Injection | EXPLOTADO | BLOQUEADO |
| V-02 | Broken Auth / JWT alg:none | EXPLOTADO | BLOQUEADO |
| V-03 | SSRF | EXPLOTADO | BLOQUEADO |
| V-04 | XXE | EXPLOTADO | BLOQUEADO |
| V-05 | Mass Assignment | EXPLOTADO | BLOQUEADO |
| V-06 | Path Traversal | EXPLOTADO | BLOQUEADO |
| V-07 | Missing Rate Limiting | EXPLOTADO | BLOQUEADO |
| V-08 | Logging de PII | EXPLOTADO | BLOQUEADO |
| V-09 | IDOR | EXPLOTADO | BLOQUEADO |
| V-10 | Hardcoded Credentials | EXPLOTADO | BLOQUEADO |
| V-11 | CORS mal configurado (bonus) | EXPLOTADO | BLOQUEADO |
| V-12 | Cabeceras ausentes (bonus) | EXPLOTADO | BLOQUEADO |
| V-13 | Open Redirect (bonus) | EXPLOTADO | BLOQUEADO |

Flujos legítimos contra Secure: 23/23 en PASS (ver `local/results/legit-flows.txt`).
CVSS v3.1: 13/13 vectores coinciden con su puntuación de referencia.

### Mapa herramienta → V-ID (versión de los bloques 1-2)

| V-ID | PoC Python (bloque 2) | Gitleaks | Semgrep / ZAP / Trivy (bloque 3) |
|---|---|---|---|
| V-01 | sí | no | Semgrep (regla propia de SQL concatenado); ZAP no cubre en profundidad |
| V-02 | sí | no | Semgrep (validación JWT); **ZAP no cubre** |
| V-03 | sí | no | Semgrep (URL sin allowlist) |
| V-04 | sí | no | Semgrep (XmlResolver activo) |
| V-05 | sí | no | Semgrep (binding con `role`) |
| V-06 | sí | no | Semgrep (Path.Combine sin validación) |
| V-07 | sí | no | ZAP no detecta lockout; **ZAP no cubre** |
| V-08 | sí (logs reales) | no | Semgrep (interpolación de PII en log); **ZAP no cubre** |
| V-09 | sí | no | Semgrep (falta de verificación de propiedad) |
| V-10 | sí | **sí** + excepción | **ZAP no cubre**; Semgrep complementa |
| V-11 | sí | no | Semgrep (CORS con `*`/reflejo) |
| V-12 | sí | no | Semgrep (middleware de cabeceras ausente) |
| V-13 | sí | no | Semgrep (redirect sin allowlist) |

## 6. Secretos

Ver `docs/secrets-policy.md`. Resumen: el repositorio es público y no contiene secretos reales. La
credencial de V-10 es **sintética**, solo la acepta el `fleetpay-sim` local, y tiene **una única
excepción** en `.gitleaks.toml` (razón, fecha 2026-12-24, responsable Kevin Avilez), anclada al valor
exacto. La protección de push de GitHub permanece activa.

## 7. Reporte de IA

### 7.1 Herramientas y tareas concretas donde se usaron

| Herramienta | Tarea | Resultado |
|---|---|---|
| Pi (orquestador, modelo DeepSeek) | Estructura del repo, contrato OpenAPI, `FleetSec.Api.Vulnerable`, suite PoC, compose, documentación | Código y evidencia de los bloques 1-2 |
| Subagente `gentle-ai-worker` (mismo modelo) | `FleetSec.Api.Secure` con las 13 remediaciones a partir de la API vulnerable | Build limpio y remediaciones verificadas con el PoC |
| Pi | Validación de vectores CVSS v3.1 con calculadora propia | 13/13 puntuaciones coinciden |

### 7.2 Errores reales de la IA y cómo se detectaron y corrigieron

1. **Dependencia vulnerable silenciosa.** El primer `dotnet build` falló con `NU1903`:
   `Microsoft.Data.Sqlite 10.0.0` arrastra `SQLitePCLRaw.lib.e_sqlite3 2.1.11` con la vulnerabilidad
   alta GHSA-2m69-gcr7-jv3q, y `TreatWarningsAsErrors` lo convirtió en error. Se corrigió subiendo
   `Microsoft.Data.Sqlite` a 10.0.16 (y en Secure, `Microsoft.AspNetCore.Authentication.JwtBearer`
   10.0.16 más `Microsoft.Bcl.Cryptography` 10.0.16, que la propia IA agregó tras otro `NU1903`). Lección:
   la advertencia era un hallazgo real de SCA, no ruido.
2. **Variable que tapaba un módulo.** `poc/common.py` definía una función `http` sobre
   `import http.client`; el primer PoC explotó con `AttributeError: 'function' object has no attribute
   'client'`. Detectado al correr la suite contra la API local (no en revisión de código) y corregido
   con `import http.client as http_client`.
3. **PoC de path traversal que dependía del sistema de archivos.** En Windows (host) el payload
   `../../../../etc/passwd` no existe; la corrida local daba `404` y el PoC lo reportaba como no
   explotado. Se verificó que en el contenedor Linux sí explota y se decidió que la evidencia oficial
   corre siempre en el compose: la lección es que un PoC debe declarar su entorno.
4. **Puertos del host ocupados.** La primera propuesta usaba 8080/8081/8082 en el host; 8080 estaba
   ocupado por otro servicio y el primer run devolvió el 400 de ese servicio, no el del lab. Se
   comprobaron los puertos y se movieron a 18001/18002/18080-18082.
5. **Descarga de imagen bloqueada.** `python:3.13-alpine` nunca terminó de descargarse para el
   contenedor de servicios simulados. En lugar de reintentar, los simulados se reescribieron en .NET
   (`lab/FleetSec.Sims`) y el compose solo usa las imágenes `dotnet` ya pinneadas por digest.

### 7.3 Tareas de ciberseguridad que no delegaría a IA sin supervisión

La respuesta a incidentes en producción (aislamiento, erradicación, comunicación a la SIC y a los
titulares), la aprobación de excepciones de seguridad, la rotación y manejo de secretos reales y la
aceptación de riesgo residual. Un modelo puede proponer comandos y análisis, pero la ejecución
destructiva o irreversible, el juicio sobre evidencia y la responsabilidad legal exigen un humano que
firme la decisión. Tampoco delegaría la validación de que una remediación realmente bloquea el ataque:
eso se prueba ejecutando, no leyendo la salida del modelo.

## 8. Decisiones de arquitectura

Ver `docs/adr/`. La arquitectura está congelada; cualquier cambio requiere evidencia de que algo no
funciona o no está permitido y queda registrado en el archivo local del plan.

## 9. Desafíos y próximos pasos

Desafíos encontrados: las puntuaciones CVSS de referencia del PDF (V-04 8.6, V-06/V-07/V-08 7.5) no
alcanzan con `PR:L` sobre HTTP normal, así que los vectores documentan el supuesto de encadenamiento
con V-02 (`PR:N`); el PoC de V-08 necesita los logs reales del contenedor, lo que obliga a dos pasadas
de la suite; y el laboratorio local no puede usar `169.254.169.254`, por lo que el recurso interno se
representa con `metadata-sim`.

Próximos pasos (bloques 3-9):

1. Pipeline DevSecOps en GitHub Actions: Semgrep con reglas propias, Trivy SCA/imagen, SBOM CycloneDX,
   Checkov, Gitleaks, ZAP autenticado con cobertura OpenAPI >= 80%, break-glass por PR, canary y <= 15
   minutos.
2. Preflight de AWS (pendiente de conectar la cuenta) y módulo `modules/security-baseline`.
3. Despliegue por fases, VAPT en PDF con pandoc, reglas Sigma, playbook IR, MITRE ATT&CK, resumen CEO,
   video de sustentación.
