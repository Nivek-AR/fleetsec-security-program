# RCA — Incidente FleetSec (entregable 04)

**Alcance:** análisis de causa raíz sobre la línea de tiempo de la ficha 04. Los tiempos `T+` son relativos al inicio del incidente, no horas UTC de reloj. Los datos que la ficha no da se marcan como desconocidos; las hipótesis se declaran como tales.

## 1. Resumen del incidente

- **Duración observada antes de la alerta:** 2 horas (`T+00:00` a `T+02:00`).
- **Alerta recibida:** `T+02:00`; el escenario menciona además una alerta previa del proveedor de threat intelligence (48 h antes) sobre credenciales AWS posiblemente comprometidas.
- **Confirmado por la línea de tiempo:** login de consola desde `185.220.101.22` (`T+00:00`), creación de login profile sobre `svc-monitoring` (`T+00:15`), adjunción de `AdministratorAccess` sobre `svc-monitoring` (`T+00:22`), descarga de 45,7 GB de `fleetpay-prod-drivers` con 387 `s3:GetObject` en 8 min (`T+00:35`), 12 `kms:Decrypt` sobre `prod-data-key` (`T+00:58`), flujo saliente de ~49 GB desde `10.0.2.45` hacia `185.220.101.22:443` durante 38 min (`T+01:10`), registro de una task definition con `docker.io/attacker/exfil:latest` (`T+01:40`), intento de `cloudtrail:DeleteTrail` bloqueado por SCP (`T+01:45`) y hallazgo `Trojan:EC2/DNSDataExfiltration` en `i-0abc1234def56789` (`T+01:50`).
- **Desconocido:** identidad del usuario de la consola inicial (`T+00:00`), contenido de los objetos descargados (y si contenían datos personales o de cuántos titulares), ejecución real de la task definition registrada, y asociación entre `10.0.2.45` e `i-0abc1234def56789`.

## 2. Vector inicial — hipótesis justificada

**Hipótesis:** el actor obtuvo y utilizó credenciales AWS comprometidas de una identidad con privilegios suficientes para iniciar sesión en la consola y/o ejecutar acciones IAM (`iam:CreateLoginProfile`, `iam:AttachUserPolicy`), y las usó desde una dirección de salida Tor (`185.220.101.22`). La identidad inicial concreta es **desconocida** en la ficha; no se atribuye a `svc-monitoring` ni a una persona.

**Justificación con la línea de tiempo y la alerta previa:**

1. La alerta previa del proveedor de threat intelligence (48 h antes del escenario) indicó credenciales AWS posiblemente comprometidas; es el antecedente más directo y no se ha identificado la credencial concreta.
2. A `T+00:00`, GuardDuty registra `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` desde `185.220.101.22`. La dirección está listada como nodo de salida Tor por el Tor Project (condición de nodo de salida, no evidencia automática de malicia), tiene reputación desfavorable en AbuseIPDB y VirusTotal, y AlienVault OTX aporta contexto adicional de feeds (50 pulses, `reputation: 0`, no es reputación negativa) (ver `docs/incident-response/iocs.md` §3, consultado 2026-12-30), lo que es consistente con acceso anómalo desde infraestructura de anonimización.
3. La secuencia inmediata (`CreateLoginProfile` a `T+00:15` y `AttachUserPolicy` con `AdministratorAccess` a `T+00:22`) muestra abuso de permisos IAM en minutos, no un exploit de aplicación: la ficha no reporta vulnerabilidad web ni tráfico HTTP hacia la aplicación, sino llamadas de API/consola.
4. La escalada y el acceso a datos ocurren después del login (`T+00:35` S3, `T+00:58` KMS, `T+01:10` flujo saliente), lo que encaja con uso de credenciales/sesión obtenidas y privilegios elevados, no con una intrusión inicial en la aplicación.

**Hipótesis alternativas no confirmadas (no se descartan, no cuentan como hecho):** una sesión o llave de `svc-monitoring` ya comprometida antes de `T+00:00`; un rol o perfil privilegiado cuya sesión fue robada; o un usuario IAM legítimo actuando desde Tor (descartable solo tras revisar el evento original de CloudTrail). La identificación del `userIdentity` del evento de `ConsoleLogin` en CloudTrail es el primer paso del playbook antes de contener identidades.

## 3. Attack path completo

```mermaid
flowchart LR
  A["Actor externo<br/>185.220.101.22 (salida Tor)"] --> B["T+00:00 · GuardDuty<br/>ConsoleLoginSuccess.B<br/>identidad de consola: desconocida"]
  B --> C["T+00:15 · CloudTrail<br/>iam:CreateLoginProfile<br/>svc-monitoring"]
  C --> D["T+00:22 · CloudTrail<br/>iam:AttachUserPolicy<br/>AdministratorAccess sobre svc-monitoring"]
  D --> E["T+00:35 · CloudTrail<br/>s3:GetObject x387 / 8 min<br/>fleetpay-prod-drivers · 45,7 GB"]
  E --> F["T+00:58 · CloudTrail<br/>kms:Decrypt x12<br/>prod-data-key"]
  F --> G["T+01:10 · VPC Flow Logs<br/>10.0.2.45:39201 -> 185.220.101.22:443<br/>38 min · ~49 GB salientes"]
  G --> H["T+01:40 · CloudTrail<br/>ecs:RegisterTaskDefinition<br/>docker.io/attacker/exfil:latest<br/>(ejecución: hipotética)"]
  H --> I["T+01:45 · CloudTrail<br/>cloudtrail:DeleteTrail<br/>intento bloqueado por SCP"]
  G --> J["T+01:50 · GuardDuty<br/>Trojan:EC2/DNSDataExfiltration<br/>i-0abc1234def56789"]
  J --> K["T+02:00 · Alerta recibida<br/>breach activo 2 h"]
```

**Fronteras de confianza y datos no afirmados:** la ficha no dice que `10.0.2.45` sea la IP de `i-0abc1234def56789`; no dice qué contenían los objetos de `fleetpay-prod-drivers`; no da digest de la imagen `:latest`; y el registro de la task definition no prueba ejecución. Los 45,7 GB de S3 y los ~49 GB de Flow Logs son mediciones distintas; no se suman ni se asumen como los mismos datos.

## 4. Por qué fallaron los controles existentes de FleetSec

La referencia de controles de este repositorio es el módulo `modules/security-baseline` (IaC); no se afirma que exista una cuenta desplegada. El análisis explica qué control modelado o del escenario no impidió o no contuvo el ataque:

| Fase | Control existente (repo / escenario) | Por qué no evitó o no contuvo el ataque |
|---|---|---|
| Credenciales iniciales | `aws_iam_account_password_policy.main` (`modules/security-baseline/iam.tf`) y `aws_config_config_rule.root_account_mfa_enabled` / `iam_password_policy` (`config.tf`) | La política de contraseñas no obliga MFA a usuarios IAM ni impide el uso de credenciales comprometidas; el módulo no modela MFA obligatorio para usuarios IAM ni permisos de larga duración restringidos. La alerta previa de threat intelligence no se tradujo en rotación/revocación preventiva (proceso no evidenciado). |
| Login de consola anómalo | `aws_guardduty_detector.main` y reenvío HIGH+ a SNS (`guardduty.tf`, `monitoring.tf`) | GuardDuty sí generó `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` a T+00:00, pero la alerta se atendió a T+02:00; no había playbook de contención automatizado ni revocación inmediata. No se identifica MFA como segundo factor en la ficha. |
| `CreateLoginProfile` / `AttachUserPolicy` | `aws_cloudtrail.main` y `aws_cloudwatch_log_metric_filter.iam_policy_changes` + alarma (`cloudtrail.tf`, `monitoring.tf`) | CloudTrail registró los eventos IAM, pero el filtro de cambios IAM del módulo no cubre `CreateLoginProfile` (solo cambios de política) y la alarma depende de revisión humana. No hay SCP ni permissions boundary en el módulo (ADR-0003: cuenta única sin Organizations) que impida adjuntar `AdministratorAccess` a un usuario de servicio. El SCP que bloqueó `DeleteTrail` es del escenario y no está modelado en el repo. |
| Descarga masiva de S3 | `aws_guardduty_detector_feature.s3_protection` (`guardduty.tf`), `aws_s3_account_public_access_block.main` (`s3.tf`) | S3 Protection y Block Public Access no restringen `GetObject` con credenciales válidas; el bucket `fleetpay-prod-drivers` no está modelado en el módulo con política de mínimo privilegio. El trail `aws_cloudtrail.main` (`cloudtrail.tf`) usa advanced event selectors que modelan eventos de administración de lectura/escritura y eventos de datos S3 (`resources.type = AWS::S3::Object`, `eventName = GetObject`) excluyendo el bucket del propio trail con `resources.ARN NotStartsWith`; los tests de IaC prueban que no se pierde cobertura de administración y que el bucket del trail queda excluido. Esta telemetría está modelada y validada en IaC, **no recibida en AWS**: no hay cuenta desplegada ni eventos S3 observados, por lo que la regla Sigma 4 es una detección modelada y no una detección desplegada. |
| Descifrado KMS | `aws_kms_key.*` con rotación anual (`kms.tf`) | La CMK `prod-data-key` de la ficha no está en el módulo; no hay control que restrinja `kms:Decrypt` por identidad ni alarma específica de descifrado anómalo. El permiso excesivo derivado de `AdministratorAccess` sobre `svc-monitoring` amplía el alcance. |
| Flujo saliente / exfiltración | `aws_flow_log.cloudwatch` y `aws_flow_log.s3` (`flow_logs.tf`); `aws_guardduty_detector.main` | Los Flow Logs registraron ~49 GB salientes durante 38 min, pero no hay alarma de volumen/egreso anómalo ni control de egreso para la instancia `i-0abc1234def56789` (no modelada; el módulo no crea EC2). GuardDuty marcó `Trojan:EC2/DNSDataExfiltration` a T+01:50, casi al final de la ventana de 2 h. |
| Registro de task definition | Rol de tareas ECS y mínimo privilegio ECS (`iam.tf`, `ecs.tf`) | El registro de una task definition en ECS no fue impedido; no hay control de admisión que bloquee imágenes no firmadas o `:latest`. El despliegue no está demostrado por la ficha. |
| Anti-forensics | `aws_cloudtrail.main` (multi-región, validación de archivos, `cloudtrail.tf`) y `aws_config_config_rule.cloudtrail_enabled` (`config.tf`) | El SCP del escenario bloqueó `DeleteTrail`; el módulo no modela SCP (ADR-0003) ni tiene filtro/alarma específica para `DeleteTrail`, por lo que la detección dependió del control externo del escenario. |
| Detección en aplicación | WAF (`modules/security-baseline/waf.tf`, reglas SQLi administradas) y telemetría nueva de la regla 3 | El WAF cubre tráfico HTTP de entrada, no abuso de API AWS; la telemetría de indicadores SQLi en `/api/v1` se agrega en este entregable (regla 3) y no existía antes. |

## 5. Causas raíz y factores contribuyentes

1. **Credenciales privilegiadas comprometidas sin MFA/rotación oportuna** (causa raíz probable; identidad inicial desconocida).
2. **Permisos excesivos y ausencia de límites preventivos** (sin SCP/permissions boundaries en el módulo; `AdministratorAccess` adjuntable a un usuario de servicio; `CreateLoginProfile` permitido).
3. **Telemetría insuficiente para datos S3 y egreso**: los eventos de datos S3 de `GetObject` están modelados y validados en IaC con advanced event selectors (excluyendo el bucket del trail), pero no se recibieron eventos en AWS dentro del escenario; tampoco hay alarma de volumen de egreso y la alerta se atendió con 2 h de retraso.
4. **Respuesta manual no ensayada**: no hay playbook ejecutado ni automatización de contención; la evidencia forense y el aislamiento requieren pasos manuales documentados en `docs/incident-response/playbook.md`.

## 6. Evidencia y fuentes

- Línea de tiempo de la sección 04 de la ficha técnica (enunciado no versionado en el repositorio).
- IOCs y enriquecimiento real: `docs/incident-response/iocs.md` y `evidence/block5-ir/enrichment/`.
- Mapeo de técnicas: `docs/incident-response/mitre-attack.md` (verificado contra `enterprise-attack-14.1.json`, 2026-12-30).
- Controles del repo: `modules/security-baseline/{iam,cloudtrail,monitoring,guardduty,s3,kms,flow_logs,ecs,waf}.tf` y `docs/adr/0003-single-account-no-organizations.md` (revisados 2026-12-30).
- Playbook de contención y preservación: `docs/incident-response/playbook.md`.
