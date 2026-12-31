# ADR-0004 — Sin NAT: endpoints privados y CloudFront VPC Origins

- **Estado:** aceptado (bloque 1); implementado para staging en 4a/4b-1 (VPC, endpoints y SGs) y 4b-2 (ALB/CloudFront/WAF/servicio)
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
   ECR (`ecr.api` y `ecr.dkr`), S3 gateway, **DynamoDB gateway**, CloudWatch Logs y Secrets Manager.
   - **Endpoints de interfaz (4b-1):** `ecr.api`, `ecr.dkr`, `logs`, `secretsmanager`, con DNS privado
     (`private_dns_enabled = true`) en las subredes app, puerto 443 aceptado solo desde el SG de las
     tareas.
   - **Endpoints gateway (4b-1):** `s3` y `dynamodb`, asociados **solo** a las tablas de ruta app; los
     prefix lists de esos dos gateway endpoints son las únicas salidas de prefijo del SG de tareas.
   - **NACL de data cerrada:** la NACL de data no tiene reglas (deny all) en 4a/4b-1; el SG de RDS no
     tiene reglas de entrada ni de salida y la app sigue en SQLite: no consume la credencial RDS, aunque la task definition referencia el secreto maestro administrado y el task execution role tiene permiso acotado para leerlo/descifrarlo. Las subredes app y
     public mantienen la NACL por defecto y el control lo hacen los security groups.
   - **DNS sin filtrado por SG:** el SG de tareas no lleva regla de DNS. AWS documenta que el tráfico
     hacia el resolver de la VPC (Route 53 Resolver) no se puede filtrar con security groups ni network
     ACLs (*Understanding Amazon DNS*, `https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html`:
     *"You cannot filter traffic to or from the Amazon DNS server using network ACLs or security groups."*).
     No se presenta como control contra exfiltración.
   - **Limitación de SQLite en ECS:** la aplicación sigue en SQLite dentro de la tarea Fargate
     (`/app/data/fleetsec.db`, volumen efímero). Se prevé **una sola tarea**, sin persistencia
     compartida entre réplicas ni entre reinicios: los datos de la app son efímeros y se pierden al
     reiniciar la tarea. La migración de la app a PostgreSQL (RDS ya creado; la credencial existe y está referenciada pero la app no la consume) queda en
     backlog; el rate limiter compartido usa DynamoDB.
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

## Mejoras fuera de la ficha

- **Route 53 Resolver DNS Firewall como mejora:** la ficha no lo exige y no se implementa en el
  módulo; la exfiltración por DNS del escenario 04 se detecta con GuardDuty
  (`Trojan:EC2/DNSDataExfiltration`). Se registra como mejora en la sección «Desafíos y Próximos
  Pasos» del README, junto con el resto de mejoras fuera de la ficha.

## Referencias

- `docs/adr/0007-lab-image-delivery.md`
- `docs/threat-model.md` (T11, T19)
- `README.md`, sección «Desafíos y Próximos Pasos»
