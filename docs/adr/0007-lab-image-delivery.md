# ADR-0007 — Entrega de la imagen Vulnerable al laboratorio por S3 y SHA-256

- **Estado:** aceptado (bloque 1); implementación en bloques 4-5
- **Fecha:** 2026-12-24
- **Decisores:** Kevin Avilez (candidato)

## Contexto

El laboratorio es una VPC aislada sin salida a internet: la instancia EC2 no puede hacer
`docker pull` desde un registro público. Tampoco debe tener permisos amplios.

## Decisión

1. La imagen de `FleetSec.Api.Vulnerable` se empaqueta como `docker save` (`.tar`) y se sube al bucket
   privado **`fleetsec-lab-artifacts`** (ADR-0005) junto a su archivo **`.sha256`**.
2. La instancia EC2 la descarga por el **S3 gateway endpoint**, con un rol que solo permite:
   - `ssm:*` para Session Manager (mensajes y comandos),
   - `s3:GetObject` sobre **ese objeto y su versión fijada**,
   - `kms:Decrypt` sobre la CMK del bucket solo si el bucket usa SSE-KMS.
3. **Versión del objeto fijada** (`s3api get-object --version-id ...`) para que un cambio posterior del
   bucket no altere la evidencia.
4. **SHA-256 verificado antes de `docker load`**: si no coincide, la carga no se ejecuta y se registra el
   fallo.
5. **IMDSv2 obligatorio con `HttpPutResponseHopLimit = 1`** para que la instancia no pueda pasar su
   credencial a contenedores.
6. **Alternativa declarada** (si el bucket o el endpoint no están disponibles): **AMI con la imagen
   precargada**, construida con EC2 Image Builder o con una instancia temporal. Se documenta el cambio y
   su costo.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| `docker pull` desde Docker Hub | La subred aislada no tiene salida a internet; agregar NAT rompe la arquitectura (ADR-0004) |
| Bucket público con la imagen | Expone artefactos y no permite restringir la lectura al rol de la instancia |
| Copiar la imagen por SSM desde la máquina de quien ejecuta | Más lento, sin versión fijada ni verificación de integridad por hash |
| Guardar la imagen en el bucket de evidencia WORM | Retención incompatible y costo innecesario (ADR-0005) |

## Consecuencias

- El proceso de subida de imagen (build → `docker save` → `.sha256` → `put-object`) es parte del bloque 5
  y se documenta con comandos exactos.
- Si el bucket usa SSE-KMS, la policy debe permitir `kms:Decrypt` solo al rol de la instancia.
- La retención del artefacto es explícita: se conserva para reprovisionar el laboratorio y no se borra en
  el destroy de los efímeros.

## Referencias

- PLAN v3 — ARQUITECTURA (laboratorio), ANOTACIONES (tercer bucket)
- `docs/adr/0005-separate-buckets.md`, `docs/adr/0004-private-endpoints-no-nat.md`
