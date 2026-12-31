# Evidencia — bloques 1 y 2 (revisión de aislamiento, broker mTLS y corrección V-07)

Salidas limpias de la corrida de evidencia, versionadas para que el evaluador pueda revisarlas sin
ejecutar nada. Cada archivo empieza con:

```
# command: comando exacto ejecutado
# date_utc: marca de tiempo UTC
# commit: commit del código verificado (HEAD antes de agregar esta carpeta)
# exit_code: código de salida real del comando
```

- **Fecha de la corrida vigente:** 2026-12-31 (UTC), `commit 7a5648eb2cccdd7c409f1c596a2bf276e863cd0d` (corrección final: rollback compensatorio, secretos RDS/FleetPay, bucket forense, GuardDuty opt-in, CloudTrail con datos S3, timeout por patrón en `PiiRedactor`, F841, probes Gitleaks sintéticos separados y allowlist de `.dockerignore`). La corrida completa terminó con exit 0 y sin volúmenes nuevos.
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
| `isolation-zones.txt` | `python poc/tests/regression_isolation.py` | 0 | 30/30: zonas y cargas solo en redes internas (sin borde), proxies fijos en ingreso+borde, sin red compartida ni dependencias cruzadas; Vulnerable no resuelve/conecta broker ni Secure; SSRF de Vulnerable falla por red (502) contra broker/Secure y sigue llegando a su metadata-sim; contenedor no autorizado con CSR o certificado autofirmado `CN=secure` no obtiene secretos (403/401, cadena contra CA); `/ca` solo expone certificado público (sin clave privada); Secure obtiene sus 3 secretos y sims-secure solo FleetPay; SSRF de Secure rechaza broker/secure con 400 |
| `host-isolation.txt` | `python poc/tests/host_isolation.py` | 0 | 11/11: Vulnerable y sims-vulnerable sin ruta por defecto y sin alcanzar `host.docker.internal` ni gateways en puertos de fleetsec; SSRF de Vulnerable a esos destinos falla (502) solo consultando puertos de fleetsec; demo y PoC responden en 127.0.0.1; solo los dos proxies publican exactamente 18001/18081 y 18002/18000 |
| `v10-zones.txt` | `python poc/tests/regression_v10_zones.py` | 0 | 10/10: literal sintético sigue en Vulnerable, se extrae y acepta en el sim de su zona vía proxy fijo 18081; Secure y broker sin literal; FleetPay segura independiente; sims-secure rechaza la sintética y acepta la del broker |
| `regression-logging-v08.txt` | `python poc/tests/regression_logging.py` | 0 | 12/12: Secure solo `driver_id`; Vulnerable sigue filtrando PII (contraste) |
| `secure-hardening-check.txt` | `python poc/tests/secure_hardening_check.py` | 0 | 21/21: 13 aserciones estáticas + 8 sondas de runtime |
| `secure-startup-jwt-key.txt` | `python poc/tests/secure_startup.py` | 0 | 9/9: no arranca sin clave JWT / HMAC de cuenta, débil, conocida, ni con ambas iguales; arranca y valida JWT con claves válidas separadas |
| `regression-rate-limit-v07.txt` | `python poc/tests/regression_rate_limit.py` | 0 | 42/42: capas IP / IP+cuenta / cuenta HMAC, global solo detección/alerta que no bloquea, progresivo, expiración, sin enumeración, muchas IPs contra una cuenta, 2 réplicas + DynamoDB Local con tablas inicializadas por el inicializador; escenario F reporta fallo explícito si alguna réplica degrada (`degraded=[0,0] store_errors=[0,0]`); degradación controlada con Dynamo inalcanzable o pausado (login legítimo 200, 429 por IP y por cuenta), dos réplicas con límites locales separados, eventos únicos sin PII, recuperación conservando contadores y volviendo al estado compartido, error permanente visible 500 y saturación de memoria acotada 429 |
| `regression-startup-readiness.txt` | `python poc/tests/regression_startup_readiness.py` | 0 | 6/6: orden de Compose (DynamoDB Local sano por API real -> inicializador exitoso -> Secure listo), inicializador idempotente en DynamoDB Local, Secure sin operaciones de administración de tablas, arranque con DynamoDB caído vivo y listo degradado, tabla inexistente viva pero no lista (503 not_ready, payload sin infraestructura y eventos por operación read/write/delete) y regreso a listo sin reinicio (misma instancia) |
| `regression-client-ip.txt` | `python poc/tests/regression_client_ip.py` | 0 | 4/4: XFF falsificado/rotado desde conexión no confiable no cambia la IP; prefijo falsificado no prevalece sobre IP del proxy confiable; sin proxy confiable se usa la conexión |
| `exposure-check.txt` | `python poc/tests/exposure_check.py` | 0 | 9/9: 18000/18001/18002/18081 solo en loopback; no responden en la IP de la LAN; bindings de Docker solo en 127.0.0.1 |
| `gitleaks-without-config.txt` | `gitleaks dir src` (sin config) | 1 | detecta la credencial sintética (`generic-api-key`, entropía 4.12) |
| `gitleaks-with-config.txt` | `gitleaks dir src --config .gitleaks.toml` | 0 | la única excepción (valor exacto) la oculta y no hay más hallazgos |
| `gitleaks-other-secret.txt` | `gitleaks dir local/tmp/gitleaks-probe --config .gitleaks.toml` | 1 | otro secreto distinto sigue detectándose (la excepción no es global) |
| `dotnet-restore-locked.txt` | `dotnet restore --locked-mode` en los 7 proyectos | 0 | restore reproducible con `packages.lock.json` (incluye `FleetSec.EdgeProxy` y `FleetSec.DynamoInit`) |
| `dotnet-test-secure.txt` | `dotnet test tests/FleetSec.Api.Secure.Tests` | 0 | 256 pruebas (JWT, contraseñas, redirecciones, SSRF/rebinding, ForwardedHeaders, HMAC de cuenta, política del broker, clasificador transitorio/permanente con errores envueltos de AWS y `AggregateException`, fail-closed de permisos/configuración sin memoria local, cancelación del token por presupuesto de timeout, recuperación concurrente determinista, inicializador idempotente, expiración lógica con TTL vencido aún presente, operaciones solo de datos, readiness atómico por operación con cliente simulado que deniega GetItem/PutItem/DeleteItem por separado e integración DynamoDB Local, claves reservadas únicas/acotadas con limpieza y condiciones, recuperación selectiva con backoff/intervalo validado, concurrencia/obsolescencia, circuito, fallback acotado, conservación de contadores, global detect-only, DynamoDB Local, logging, hardening) |
| `gitleaks-same-value-other-path.txt` | `gitleaks dir local/tmp/gitleaks-same-value --config .gitleaks.toml` | 1 | el mismo literal sintético copiado a otra ruta se sigue detectando (la única excepción está limitada a valor **y** archivo con `condition="AND"`) |
| `gitleaks-aws-key.txt` | `python poc/tests/gitleaks_synthetic_probe.py --kind aws-key --gitleaks local/tools/gitleaks.exe` | 1 | valor AWS sintético generado en la corrida; Gitleaks lo detecta (`aws-access-token`), `--redact` y el wrapper verifican que el valor no aparezca en la salida |
| `gitleaks-jwt.txt` | `python poc/tests/gitleaks_synthetic_probe.py --kind jwt --gitleaks local/tools/gitleaks.exe` | 1 | JWT sintético generado en la corrida; Gitleaks lo detecta (`jwt`), salida redactada sin el valor |
| `gitleaks-db-password.txt` | `python poc/tests/gitleaks_synthetic_probe.py --kind db-password --gitleaks local/tools/gitleaks.exe` | 1 | contraseña de base de datos sintética generada en la corrida; Gitleaks lo detecta (`generic-api-key`), salida redactada sin el valor |
| `lab-setup-check.txt` | `python poc/tests/lab_setup_check.py` | 0 | 26/26: compose sin variables exportadas ni `.env` ni volúmenes; 9 contenedores presentes (8 activos + inicializador one-shot ex `0`) sin secretos en entorno, mounts ni archivos (incluye claves DataProtection en memoria); privilegios mínimos verificados en inspect y runtime (sin privileged, sin host network ni Docker socket, CapDrop=ALL sin CapAdd, no-new-privileges, uid no root, CapEff vacío); broker en memoria; tras `docker compose down` sin contenedores, volúmenes, redes ni archivos; nuevo `up` regenera claves |
| `secret-leak-check.txt` | `python poc/tests/secret_leak_check.py` | 0 | 3/3: ningún valor secreto actual (JWT/HMAC/FleetPay del broker y literal sintético) aparece en `evidence/`, `local/results`, `local/logs` ni en logs vivos de contenedores |

Los pasos `gitleaks-without-config`, `gitleaks-other-secret`, `gitleaks-same-value-other-path`, `gitleaks-aws-key`, `gitleaks-jwt` y `gitleaks-db-password` tienen `exit_code: 1` **esperado** (Gitleaks devuelve 1 cuando encuentra algo); el script valida explícitamente ese código y los probes sintéticos verifican que el valor generado no aparezca en la salida.

## Evidencia de la corrección final

`evidence/final-review/` contiene la evidencia de la revisión final: `source-verification.txt` (código y documentación oficial consultada antes de cambiar), `terraform-*.txt/json` (fmt/validate/test/plan/gate/Checkov), `checkov-summary.txt` y reportes, `pipeline-duration.json`, `git-history-audit.txt`, `document-validation.txt`, `internal-terms-search.txt`, `local-verification.txt` y `run-metadata.txt`. `evidence/block5-ir/` actualiza `sigma-check.txt`, `aws-cli-validation.txt`, añade `playbook-bash-validation.txt`, `ceo-summary-pdf-build.txt` y `ceo-summary-render-check.txt`; `evidence/closing/vapt-*` queda actualizada con el PDF VAPT regenerado.

## Corridas frías consecutivas (PR #2)

Cada corrida se ejecutó desde cero y en frío: se eliminaron solo contenedores, redes,
volúmenes e imágenes del proyecto `fleetsec` (sin `docker system/volume/network/image prune` ni
tocar recursos de otros proyectos), se levantó el compose con `--build` y se ejecutó
`scripts/run-evidence.sh` con su propia etiqueta de corrida. Cada carpeta en `evidence/runs/run-N/`
contiene las salidas completas de esa corrida y `summary.txt` con commit, fecha UTC, resultado del
escenario F y código de salida. La raíz de `evidence/` corresponde a la última corrida (`run-4`).

| Corrida | Fecha UTC | Commit | Resultado escenario F | Exit |
|---|---|---|---|---|
| `run-1` | 2026-12-26T22:49:18Z | `1ccf754` | PASS `replica1=401,401 replica2=429 degraded=[0,0] store_errors=[0,0]` | 0 |
| `run-2` | 2026-12-26T23:02:41Z | `1ccf754` | PASS `replica1=401,401 replica2=429 degraded=[0,0] store_errors=[0,0]` | 0 |
| `run-3` | 2026-12-26T23:16:16Z | `1ccf754` | PASS `replica1=401,401 replica2=429 degraded=[0,0] store_errors=[0,0]` | 0 |
| `run-4` | 2026-12-27T00:14:49Z | `62fc34f` | PASS `replica1=401,401 replica2=429 degraded=[0,0] store_errors=[0,0]` | 0 |

`summary.txt` de `run-1` a `run-3` conserva su formato original; el formato nuevo (resultado
estructurado del JSON de V-07: `PASS`/`FAIL` seguido del detalle, sin pegar el nombre del escenario)
aplica desde `run-4`. Las corridas `run-1` a `run-4` son históricas del PR #2; la corrida vigente es
la de corrección final indicada arriba (`commit 7a5648eb2cccdd7c409f1c596a2bf276e863cd0d`), que
terminó con exit 0 a la primera. La evidencia no se modifica después de producida.

