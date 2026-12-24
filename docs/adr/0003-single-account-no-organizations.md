# ADR-0003 — Cuenta AWS única en plan gratuito, sin Organizations

- **Estado:** aceptado (bloque 1); preflight en bloque 4-5
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

La prueba se sustenta con el crédito gratuito del plan gratuito de AWS. No hay presupuesto de bolsillo,
ni AWS Organizations, ni cuentas separadas por ambiente. El escenario del breach menciona un SCP que
bloquea `cloudtrail:DeleteTrail`.

## Decisión

1. **Una sola cuenta AWS** en el plan gratuito, sin Organizations y sin SCPs.
2. **Región `us-east-1`**; las AZ se eligen **por ID** entre las que soportan Fargate y RDS Multi-AZ,
   excluyendo `use1-az3` (que no soporta todos los servicios requeridos). El preflight lista los IDs
   disponibles antes de fijarlos en Terraform.
3. **Compensación de la falta de SCP**: el bloqueo por SCP se documenta como parte del escenario de IR y
   **no se reproduce**; en su lugar se usan CloudTrail con validación de archivos, metric filters con
   alarma (`DisableKeyRotation`, cambios IAM, cambios SG, login root), reglas Sigma y el playbook. La
   ausencia de SCP se declara como limitación conocida en el informe VAPT y en el ADR.
4. **Presupuesto**: tope operativo de **50 USD** con alertas en 20, 35 y 50 USD del crédito. Las alertas
   de presupuesto tienen 8 a 12 h de retraso, así que no son un control en tiempo real: antes de cada
   `apply` se calcula el costo estimado por fase y **Kevin aprueba**; los servicios caros (RDS Multi-AZ,
   endpoints de VPC, WAF, Config) se encienden solo en la ventana de captura de evidencia y se apagan.
5. **Destroy por grupos e idempotente**: se destruyen los efímeros (app, ECS, EC2, ALB, CloudFront, VPC
   Origin, endpoints, RDS); se conservan e informan su retención el bootstrap de Terraform (state y su
   CMK) y la evidencia WORM. `deletion_protection` y `skip_final_snapshot` son configurables para la
   demo, con el valor de producción documentado.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| AWS Organizations con SCPs | No está en el plan gratuito y requiere una cuenta de management extra |
| Múltiples cuentas (staging / lab / logs) | Multiplica el costo y la complejidad operativa; el plan gratuito es de una cuenta |
| Apagar todo con destroy total cada vez | Perdería el state de Terraform y la evidencia WORM, que son parte del entregable |
| Dejar RDS Multi-AZ y WAF encendidos todo el tiempo | Consume el crédito en días y no aporta evidencia nueva |

## Consecuencias

- Sin SCP, la contención de anti-forensics depende de detectar y responder (Sigma regla 2, alarma de
  CloudTrail), no de impedir; se declara en el RCA.
- El costo de cada fase debe estimarse y aprobarse antes de aplicar; el bloque 4 incluye la tabla de
  servicio, costo por día, ventana de encendido, evidencia a capturar y destroy.
- `us-east-1` con dos AZ por ID: cualquier módulo debe parametrizar las AZ y no asumir `us-east-1a/b`.

## Referencias

- PLAN v3 — ARQUITECTURA (AWS) y ANOTACIONES (crédito, preflight)
- `docs/threat-model.md` (T18)
- `docs/adr/0005-separate-buckets.md`
