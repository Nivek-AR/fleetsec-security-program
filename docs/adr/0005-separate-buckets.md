# ADR-0005 — Tres buckets separados: state, evidencia WORM y artefactos del lab

- **Estado:** aceptado (bloque 1); implementación en bloques 4-5
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

El state de Terraform contiene todo lo necesario para reconstruir y destruir la infraestructura; la
evidencia del incidente debe ser inalterable (cadena de custodia, Ley 1581); la imagen del laboratorio
necesita un origen privado sin salida a internet. Mezclarlos en un solo bucket acopla retención,
permisos y ciclo de vida incompatibles.

## Decisión

Tres buckets con propósitos, claves KMS y policies distintas:

| Bucket | Contenido | Controles | Ciclo de vida |
|---|---|---|---|
| `fleetsec-tfstate-<cuenta>` | state de Terraform | SSE-KMS (CMK propia), versionado, `use_lockfile` (sin DynamoDB), Block Public Access, creado por un **bootstrap previo** (no por el propio state) | retención por versiones; se conserva siempre |
| `fleetsec-evidence-<cuenta>` | logs, capturas, snapshots SHA-256, cadena de custodia | SSE-KMS (CMK propia), versionado, **Object Lock COMPLIANCE** con retención mínima | retención mínima; no se borra ni con root hasta expirar |
| `fleetsec-lab-artifacts` | imagen Docker del laboratorio y su SHA-256 | Block Public Access, SSE-KMS si aplica, bucket policy y endpoint policy restringidas al **VPC endpoint** de S3, el rol EC2 solo lee **ese objeto** | objeto con **versión fijada**; se conserva para reprovisionar el lab |

Reglas comunes: Block Public Access a nivel de cuenta; SSE-KMS con CMK; sin ACLs; el acceso se concede
por policy, no por keys de larga duración.

Detalles del bucket del laboratorio (anotación aprobada): el rol EC2 solo tiene `s3:GetObject` sobre la
versión fijada del objeto y `kms:Decrypt` sobre su clave si el bucket usa SSE-KMS; antes de `docker load`
se verifica el **SHA-256** descargado; la bucket policy y la endpoint policy restringen el acceso al VPC
endpoint (`aws:SourceVpce`).

Destroy por grupos: los efímeros (app, EC2, ECS, ALB, CloudFront, VPC Origin, endpoints) se destruyen;
el **bootstrap** (state bucket y su CMK) y la **evidencia WORM** se conservan e informan su retención en
cada ejecución.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Un bucket para todo | Retention y permisos incompatibles: Object Lock aplica al bucket y bloquearía la rotación del state; además un error de borrado destruiría la evidencia |
| State en local | Sin versionado ni lock; se pierde con la máquina de quien ejecuta |
| Lock de state con DynamoDB | `use_lockfile` en S3 cubre el bloqueo sin recurso extra |
| Objeto del lab en el bucket de evidencia | El bucket WORM impide borrar versiones y complica el ciclo de vida del artefacto |
| Poner el artefacto del lab en una AMI | Válido como alternativa declarada (ADR-0007); se prefiere S3 por costo y por el ejercicio de endpoints/policies |

## Consecuencias

- El bootstrap se ejecuta una vez (bucket de state + CMK) y se documenta con su comando exacto.
- La retención mínima de Object Lock se informa siempre; no se intenta borrar antes de vencimiento.
- El bucket del lab obliga a que el laboratorio tenga VPC endpoint de S3 y rol EC2 con permisos mínimos.

## Referencias

- PLAN v3 — ARQUITECTURA (buckets), ANOTACIONES (tercer bucket `fleetsec-lab-artifacts`)
- `docs/adr/0004-private-endpoints-no-nat.md`, `docs/adr/0007-lab-image-delivery.md`
