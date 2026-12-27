# ADR-0011 — Staging efímero del DAST y escaneo activo autenticado con ZAP

- **Estado:** aceptado (bloque 3)
- **Fecha:** 2026-12-27
- **Decisores:** Kevin Avilez (candidato), revisión de arquitectura aprobada

## Contexto

El entregable 01 exige DAST autenticado con ZAP Automation Framework, cobertura medible sobre las
operaciones protegidas del OpenAPI, exploración más escaneo activo y manejo de hallazgos ZAP sin
filtrar credenciales en reportes o logs. El repositorio es público y no tiene AWS en este bloque.

## Decisión

1. **Staging efímero en el runner:** el job `dast-zap` construye la imagen de
   `FleetSec.Api.Secure` desde el mismo commit, reutiliza el simulador `lab/FleetSec.Sims` con alias
   `fleetpay-sim` en la red efímera (sin puertos publicados y con la clave FleetPay generada para esa
   corrida, nunca la credencial sintética V-10 ni un literal del repo), levanta DynamoDB Local fijado
   por digest y ejecuta el inicializador one-shot en una red Docker única con nombres de contenedor
   únicos. Espera la disponibilidad del simulador y verifica una respuesta 2xx real de Secure en
   `GET /api/v1/fleet/payments` antes de ZAP. El staging se destruye siempre al final (`docker rm -f`,
   `docker network rm`, `docker image rm` de las etiquetas temporales y borrado del directorio de
   trabajo). No publica puertos fuera de `127.0.0.1` ni toca el laboratorio local de otros bloques.
2. **Credenciales por corrida:** las claves JWT, HMAC y FleetPay, la contraseña del usuario de prueba
   y el JWT Bearer se generan en memoria en cada corrida; nada se escribe en el repositorio. El JWT se
   firma con la clave generada y se verifica contra el endpoint protegido `GET /api/v1/auth/me` antes
   de iniciar ZAP. El Bearer se pasa en el entorno del proceso ZAP como `ZAP_AUTH_HEADER_VALUE`
   (con `ZAP_AUTH_HEADER=Authorization`); ZAP lo aplica por sí mismo a las peticiones del staging y el
   plan no contiene la sección `env` con el token ni la cabecera.
3. **Exploración y escaneo activo:** el plan importa el OpenAPI versionado (`openapi` job), ejecuta
   `spider`, envía peticiones autenticadas a las operaciones protegidas (`requestor`), espera el
   escaneo pasivo y ejecuta `activeScan` con la política integrada `API Minimal` y presupuesto máximo de 2 minutos. El plan se lee de la
   configuración confiable de la rama base cuando existe.
4. **Cobertura ≥ 80% de operaciones protegidas:** las operaciones se clasifican desde OpenAPI:
   protegidas (seguridad Bearer), excluidas explícitamente (login, health, docs y redirect público
   declarado en el contrato) y no clasificadas. Una operación nueva sin clasificar falla. La cobertura
   se calcula desde el historial de mensajes real de ZAP: una operación cuenta solo si recibió una
   solicitud con el Bearer válido y una respuesta 2xx, o un 4xx esperado autorizado y justificado por
   operación en la política (403 solo si está justificado para esa operación y el Bearer está
   demostrado válido); nunca cuentan 401, 404 ni 5xx. Los mensajes autenticados que no cumplen el
   criterio se reportan aparte y cada operación publica sus códigos observados y contados. El
   resultado se publica como `coverage.json` saneado, sin usuarios, JWT ni cabeceras; con el
   simulador FleetPay la cobertura esperada es 9/9.
5. **Mapeo de severidades ZAP:** `riskcode` 3 (High) → HIGH, bloquea; 2 (Medium) → MEDIUM, crea o
   actualiza un Issue `security/medium`; 1 (Low) → LOW; 0 (Informational) → INFORMATIONAL. El reporte
   publicado se genera desde el JSON de ZAP eliminando evidencia, ataques, cabeceras y valores
   sensibles; el reporte crudo se borra antes de subir artefactos.
6. **Alcance declarado:** este staging no prueba ALB, WAF, TLS público ni el perímetro de AWS; eso
   corresponde al bloque 5. Queda anotado para el bloque 5 el mismo plan de ZAP contra el staging en
   AWS y la regla de no usar usuarios con contraseñas conocidas en entornos fuera del laboratorio.

## Consecuencias

- El pipeline no necesita secretos de repositorio ni OIDC/AWS para el DAST.
- Si ZAP no produce reporte, el staging falla, no hay artefacto y `security-policy` bloquea por
  informe ausente (nunca por ausencia de vulnerabilidades).
