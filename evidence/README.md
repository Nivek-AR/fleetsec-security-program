# Evidencia — bloques 1 y 2 (ronda final de revisión, puntos 1-7)

Salidas limpias de la corrida de evidencia, versionadas para que el evaluador pueda revisarlas sin
ejecutar nada. Cada archivo empieza con:

```
# command: comando exacto ejecutado
# date_utc: marca de tiempo UTC
# commit: commit del código verificado (HEAD antes de agregar esta carpeta)
# exit_code: código de salida real del comando
```

- **Fecha de la corrida:** 2026-12-24 (UTC), `commit a49747f`.
- **Cómo se regenera:** `bash scripts/run-evidence.sh` (levanta el compose con un comando, corre todo y
  reescribe esta carpeta).
- **Entorno:** Docker Desktop, contenedores Linux, `.NET 10.0.401`, Python 3.13 (solo stdlib),
  Gitleaks 8.30.1 (`local/tools/gitleaks.exe`, fuera de git).
- **Fuera de git:** los logs crudos de los contenedores (`local/logs/`), porque la build vulnerable
  escribe datos personales ficticios; y `local/results/` (JSON crudos). El repo solo lleva las salidas
  limpias de esta carpeta, sin secretos ni datos personales.
- **Secretos:** ninguno de estos archivos contiene la credencial sintética ni claves JWT; Gitleaks se
  ejecuta con `--redact`.

| Archivo | Comando (resumen) | Exit | Resultado |
|---|---|---|---|
| `poc-matrix.txt` | `python poc/run_pocs.py --logs-vulnerable … --logs-secure …` | 0 | 13/13: explotado en Vulnerable, bloqueado en Secure |
| `legit-flows.txt` | `python poc/tests/legit_flows.py` | 0 | 23/23 flujos legítimos |
| `cvss-validation.txt` | `python poc/verify_cvss.py` | 0 | 13/13 vectores independientes = puntaje declarado (5 diferencias con el PDF explicadas) |
| `password-cost.txt` | `python poc/tests/password_cost.py` | 0 | costo de login medido (PBKDF2-HMAC-SHA256, 600.000) |
| `regression-redirects-v13.txt` | `python poc/tests/regression_redirects.py` | 0 | 19 bypass rechazados + 5 rutas legítimas (24/24) |
| `regression-ssrf-redirects-v03.txt` | `python poc/tests/regression_ssrf_redirects.py` | 0 | 34/34: redirecciones/destinos no permitidos rechazados (incluye IPv6/metadatos/mapped/CGNAT/multicast), permitida seguida, 502 sin internos; rebinding y todos los A/AAAA en `DiagnosticsClientTests` |
| `regression-logging-v08.txt` | `python poc/tests/regression_logging.py` | 0 | 12/12: Secure solo `driver_id`; Vulnerable sigue filtrando PII (contraste) |
| `secure-hardening-check.txt` | `python poc/tests/secure_hardening_check.py` | 0 | 21/21: 13 aserciones estáticas + 8 sondas de runtime |
| `secure-startup-jwt-key.txt` | `python poc/tests/secure_startup.py` | 0 | 9/9: no arranca sin clave JWT / HMAC de cuenta, débil, conocida, ni con ambas iguales; arranca y valida JWT con claves válidas separadas |
| `regression-rate-limit-v07.txt` | `python poc/tests/regression_rate_limit.py` | 0 | 21/21: capas IP / IP+cuenta / cuenta HMAC, global solo detección/alerta que no bloquea, progresivo, expiración, sin enumeración, muchas IPs contra una cuenta, 2 réplicas + DynamoDB Local |
| `regression-client-ip.txt` | `python poc/tests/regression_client_ip.py` | 0 | 4/4: XFF falsificado/rotado desde conexión no confiable no cambia la IP; prefijo falsificado no prevalece sobre IP del proxy confiable; sin proxy confiable se usa la conexión |
| `exposure-check.txt` | `python poc/tests/exposure_check.py` | 0 | 11/11: puertos solo en loopback; no responden en la IP de la LAN |
| `gitleaks-without-config.txt` | `gitleaks dir src` (sin config) | 1 | detecta la credencial sintética (`generic-api-key`, entropía 4.12) |
| `gitleaks-with-config.txt` | `gitleaks dir src --config .gitleaks.toml` | 0 | la única excepción (valor exacto) la oculta y no hay más hallazgos |
| `gitleaks-other-secret.txt` | `gitleaks dir local/tmp/gitleaks-probe --config .gitleaks.toml` | 1 | otro secreto distinto sigue detectándose (la excepción no es global) |
| `dotnet-restore-locked.txt` | `dotnet restore --locked-mode` en los 5 proyectos | 0 | restore reproducible con `packages.lock.json` |
| `dotnet-test-secure.txt` | `dotnet test tests/FleetSec.Api.Secure.Tests` | 0 | 155 pruebas (JWT, contraseñas, redirecciones, SSRF/rebinding, ForwardedHeaders, HMAC de cuenta, rate limit global detect-only, DynamoDB Local, logging, hardening) |
| `lab-setup-check.txt` | `python poc/tests/lab_setup_check.py` | 0 | 21/21: compose sin variables exportadas ni `.env` ni volúmenes; `docker inspect`/`docker diff` sin secretos en entorno, mounts ni archivos; broker solo en memoria; tras `docker compose down` sin contenedores, volúmenes, red ni archivos; nuevo `up` regenera claves |

El paso `gitleaks-without-config` y `gitleaks-other-secret` tienen `exit_code: 1` **esperado** (Gitleaks
devuelve 1 cuando encuentra algo); el script valida explícitamente ese código.
