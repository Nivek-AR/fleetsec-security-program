# ADR-0017 — Gate de Terraform en CI y transición de la zona de confianza

- **Estado:** propuesto en el PR 4a (pendiente de revisión y merge)
- **Fecha:** 2026-12-28
- **Decisores:** Kevin Avilez (candidato)

## Contexto

Hasta el bloque 3, el único control sobre Terraform era Checkov sobre cinco fixtures y la cobertura
del Terraform real quedaba `DEFERRED`. El bloque 4a agrega Terraform real y necesita: un gate que no
pueda debilitarse desde un PR, verificación sin credenciales AWS, y una transición explícita de la
autoridad de la rama base al gate nuevo.

## Decisiones

### Gate de CI (job `terraform`, requerido sin break-glass)

1. `terraform fmt -check -recursive -diff`, `init -backend=false -input=false -lockfile=readonly`
   (único paso con red: descarga del provider para el lock), `validate`, `terraform test -no-color`
   con `mock_provider` (sin credenciales) y plan offline de `infra/staging` y del fixture HCL
   `port-variable` dentro de `sudo -n unshare -n -- bash -c ...` (namespace de red sin interfaces):
   un intento de llamada a AWS falla y hace fallar el job; si `unshare -n` no está disponible, el job
   falla en lugar de correr con red.
2. **Gate propio sobre `plan.json`** (`.github/security/terraform_gate.py`): recorre todos los SG
   (incluido el default y los recursos de regla suelta), policies IAM, trust policies, bucket policies
   y key policies. Falla si algún SG admite 0.0.0.0/0 o ::/0, si el SG default tiene reglas, si hay
   un wildcard en `Action`/`Resource` fuera de la lista de excepciones de `policy.json`, si hay
   `AdministratorAccess`, si una key policy tiene `Principal AWS "*"`, si un valor de seguridad queda
   desconocido sin tolerancia documentada, o si falta/débilitá un control base (contraseñas, BPA, KMS,
   versionado, SSE-KMS, Object Lock, lifecycle, deny TLS, CloudTrail, Flow Logs, capas de subredes,
   ruta a internet fuera de la tabla pública).
3. **Excepciones y tolerancias explícitas en `policy.json`:** cada excepción de wildcard declara
   servicio/tipo, `Sid`, `Effect`, acciones, recursos, condiciones y `expected_uses`; cada valor
   desconocido tolerado declara dirección, campos, predicado (referencia a la CMK del mismo plan o
   argumento ausente de la configuración) y razón. Las fuentes oficiales están en
   `docs/terraform-baseline.md`.
4. **Fixtures del gate en cada PR:** 18 variantes sintéticas (positiva + una negativa por regla)
   más la raíz HCL `port-variable` que el CI planea offline: Checkov 3.4.17 no la detecta (falso
   negativo documentado por puerto no literal) y el gate la marca `SG_OPEN_WORLD`.
5. **Checkov bloqueante sobre el Terraform real:** todos los checks de AWS (sin `--check`) sobre las
   raíces declaradas; clasificación por ejecución en hallazgos / sin hallazgos / error (código de
   salida inesperado, JSON ausente o incompleto, errores de parseo o timeout nunca dan verde);
   fixtures con conjunto exacto de checks esperados; se elimina `allow_deferred_real_terraform` y
   `evaluate_core` rechaza `DEFERRED`. Los cinco skips inline están justificados en el código y
   listados en `docs/terraform-baseline.md`.
6. **Artefactos con retención limitada (14 días), nunca en Git:** `terraform-report` (reporte del
   gate, requerido), `terraform-plan-artifacts` (`plan.tfplan`, `plan.json`, resumen del plan sin
   valores, salida de `validate` y de `terraform test`) y `terraform-gate-fixtures`; el job `checkov`
   publica además `checkov-raw` con el JSON completo de Checkov.
7. **Sin acciones nuevas:** Terraform se instala con `.github/security/install_tool.py` (versión y
   SHA-256 fijados), así que no se agrega ninguna acción JavaScript nueva y no hay avisos de Node 20.

### Zona de tránsito / transición de la autoridad

- La autoridad de `security-policy` en este PR sigue siendo la **política de la rama base** copiada
  por `trusted_config.py` a `.security-config` (el job `checkov` y `policy-evaluator` trabajan con
  ella). El job `terraform` nuevo selecciona su política así: si `.security-config/.github/security/policy.json`
  contiene `terraform_gate`, usa la política de la rama base (autoridad); si no la contiene (este PR),
  emite un `::warning::` y corre la **política y el código candidatos del head** del PR, registrando
  `policy_source=head-candidate` en el reporte. Pasa a ser autoridad sólo con el merge.
- El job candidato no usa secretos ni permisos de escritura (`permissions` heredados: `contents: read`)
  y sólo lee el repo, ejecuta Terraform/Checkov y sube artefactos. Un PR no puede debilitar el gate
  que lo evalúa: en este PR lo evalúa la política base; después del merge, la copia confiable de la
  base.
- El reporte debe demostrar, con IDs de ejecución, qué código y política rigieron en este PR.

### PR de prueba negativa post-merge (propuesto, no abierto en este PR)

Con la política nueva ya en `main`, abrir un PR temporal con: puerto 22 literal en un SG
(`SG_OPEN_WORLD`), puerto por variable en HCL (`SG_OPEN_WORLD` en el gate; Checkov sin hallazgo),
SG por defecto con reglas (`DEFAULT_SG_HAS_RULES`), un error de Checkov (raíz ausente o salida
inesperada → error, nunca verde) y módulo ausente (falla la declaración de raíz). Verificar el fallo
del job `terraform` y de `security-policy`, y cerrar el PR sin merge.

## Alternativas

| Alternativa | Por qué no |
|---|---|
| Que el job nuevo use siempre `.security-config` | en este PR la base no tiene `terraform_gate` y el gate no correría; la selección explícita deja registrado qué política rigió |
| Gate basado sólo en Checkov | Checkov 3.4.17 no detecta puertos no literales ni `self = true` mixto (issue abierto #7745); el gate evalúa el plan ya resuelto |
| Plan online con credenciales ficticias sin aislar red | una llamada accidental al provider (STS, IMDS, un data source nuevo) podría pasar desapercibida; el namespace de red sin interfaces la convierte en fallo |
| Escanear `plan.json` con Checkov | no verifiqué la CLI de Checkov para planes en 3.4.17; el gate propio cubre el plan resuelto y Checkov cubre el HCL |

## Consecuencias

- Positivas: el Terraform real queda cubierto por dos controles independientes (Checkov sobre HCL y
  gate sobre el plan resuelto); el pipeline no puede quedar verde si Checkov falla o no puede correr.
- Riesgo: el pipeline suma un job y unos 2–4 minutos; se medirá con `measure_duration.py` y se
  reportará frente al objetivo de 15 minutos.
- Riesgo: las excepciones de wildcard usan patrones de condiciones y nombres con `fleetsec-staging`;
  un cambio de `name_prefix` o de `account_id` real exige actualizar `policy.json` (el gate falla
  cerrado, no en silencio).
