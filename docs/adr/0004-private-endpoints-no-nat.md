# ADR-0004 — Sin NAT: endpoints privados y CloudFront VPC Origins

- **Estado:** aceptado (bloque 1); implementación en bloques 4-5
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

Staging debe correr en subredes privadas sin salida a internet y sin NAT (costo del plan gratuito). El
ALB es el origen de CloudFront mediante **VPC Origins**, para que el tráfico público solo entre por
CloudFront + WAF y el ALB no quede expuesto.

## Decisión

1. **VPC de 3 capas en 2 AZ** (`public`, `app`, `data`) para staging.
2. **Secure en ECS Fargate** en subredes privadas; **ALB interno** con **WAF regional**, como origen de
   **CloudFront VPC Origins**:
   - Internet Gateway adjunto a la VPC, **sin rutas de salida** desde las subredes privadas;
   - el **SG del ALB solo permite** el SG administrado de CloudFront VPC Origins;
   - **NACL** con puertos efímeros de retorno (egreso TCP 1024-65535) hacia las subredes de origen;
   - orden de despliegue: VPC y ALB → VPC Origin → SG del ALB restringido al SG administrado →
     verificación.
3. **Sin NAT**, ni NAT Gateway ni NAT instance: los endpoints privados cubren la funcionalidad:
   ECR (`ecr.api` y `ecr.dkr`), S3 gateway, CloudWatch Logs y Secrets Manager.
4. **Respaldo declarado** si VPC Origins no está disponible en la cuenta/plan: **ALB público con WAF
   regional detrás de CloudFront**, restringido al **prefix list de CloudFront** (por eso el borde
   público necesita SG con 80/443 desde ese prefix list, que es la excepción permitida del PDF). Se
   declara el cambio en este ADR y en el informe.
5. **Web ACL en dos planos**: `CLOUDFRONT` en `us-east-1` (borde) y `REGIONAL` en el ALB (defensa en
   profundidad, por si el ALB se alcanza directo).
6. **Laboratorio en VPC aparte**: `FleetSec.Api.Vulnerable` en EC2 con Docker, subred aislada sin salida
   a internet; acceso por **SSM Session Manager con port forwarding** (`ssm.<region>` parametrizado por
   región y versión del agente); **IMDSv2 obligatorio con `HttpPutResponseHopLimit = 1`**; la imagen se
   entrega desde el bucket `fleetsec-lab-artifacts` por endpoint gateway de S3 (ADR-0007).

## Alternativas

| Alternativa | Por qué no |
|---|---|
| NAT Gateway | Costo por hora y por GB; el plan gratuito no lo cubre y el enunciado pide evitar salida a internet |
| NAT instance | Más barato que NAT Gateway pero agrega un servidor y parches; habría que mantenerlo |
| ALB público directo con WAF | Expone el ALB a toda internet; el PDF pide entrada solo por CloudFront + WAF. Solo es respaldo declarado |
| Endpoint de interfaz para S3 | El de S3 es gateway, sin costo por hora y sin SG |

## Consecuencias

- Los endpoints de interfaz consumen crédito por hora: se encienden en la ventana de captura y se
  destruyen con los efímeros (ADR-0003).
- El laboratorio no tiene salida a internet: toda descarga de imagen y de agente SSM depende de endpoints
  (SSM, SSMMessages, ECR/registry oficial del agente o AMI con el agente precargado).
- Si CloudFront VPC Origins no está en el plan gratuito, se activa el respaldo declarado aquí y se
  registra la decisión en el archivo local del plan.

## Referencias

- PLAN v3 — ARQUITECTURA (AWS staging y laboratorio), ANOTACIONES (CloudFront VPC Origins en orden)
- `docs/adr/0007-lab-image-delivery.md`
- `docs/threat-model.md` (T11, T19)
