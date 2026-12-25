# ADR-0009 — Aislamiento del laboratorio local, proxies de borde fijos y CA del broker en memoria

- **Estado:** aceptado (cierre de revisión de bloques 1-2); aplica solo al laboratorio local del compose
- **Fecha:** 2026-12-25
- **Decisores:** Kevin Avilez (candidato)

## Contexto

El laboratorio corre con `docker compose` sobre Docker Desktop (Windows) sin compartir nada con los
otros proyectos del equipo que usan el mismo Docker. En Docker Desktop un contenedor conectado a una
red no interna obtiene salida y puede alcanzar los servicios publicados en el `127.0.0.1` del
anfitrión a través de `host.docker.internal` o del gateway de su red. Si un componente de la zona
vulnerable (por ejemplo `FleetSec.Api.Vulnerable` con su SSRF) tiene esa salida, puede alcanzar
DynamoDB Local (`127.0.0.1:18000`), Secure (`127.0.0.1:18002`), sus propios simulados publicados u
otros servicios del anfitrión, incluidos los de proyectos ajenos.

Además, el broker de secretos del laboratorio aceptaba cualquier certificado cliente y apoyaba la
identidad únicamente en la IP de origen y en el registro de huellas. Se requiere validar también la
cadena del certificado cliente contra la CA del broker, sin exponer la clave privada de la CA y sin
transportar la clave privada de cada consumidor.

## Decisión

1. **Redes internas para las cargas de aplicación.** `vulnerable`, `sims-vulnerable`, `secure`,
   `sims-secure`, `secrets-broker` y `dynamodb-local` viven solo en redes `internal: true`
   (`fleetsec-vulnerable-zone` + `fleetsec-vulnerable-ingress`, y `fleetsec-secure-zone` +
   `fleetsec-secure-ingress`). No tienen ruta por defecto ni alcanzan el anfitrión, su gateway ni
   `host.docker.internal`. Las zonas no comparten ninguna red ni dependencia de arranque.
2. **Proxies de borde de mapa fijo para publicar solo lo necesario.** Docker Desktop no publica
   puertos desde una red `internal`; por eso dos contenedores de borde dedicados
   (`vulnerable-edge-proxy` y `secure-edge-proxy`) se conectan a la red de ingreso interna de su zona
   y a una red de borde no interna propia. Cada uno reenvía únicamente un mapa fijo de puerto local a
   IP:puerto interno (sin destino elegido por el cliente ni proxy HTTP abierto) y publica solo:
   - `127.0.0.1:18001` → `vulnerable:8080`
   - `127.0.0.1:18081` → `sims-vulnerable:8081` (PoC V-10)
   - `127.0.0.1:18002` → `secure:8080`
   - `127.0.0.1:18000` → `dynamodb-local:8000` (pruebas del rate limiter en el host)

   `sims-vulnerable` ya no publica 18080/18082, `sims-secure` y `secrets-broker` no se publican y
   todos los puertos del host quedan en `127.0.0.1`. Los proxies son infraestructura de publicación,
   no forman parte de las redes de zona; las cargas de la zona vulnerable siguen sin ruta al host.
3. **Broker mTLS con CA efímera en memoria.** Al arrancar, `secrets-broker` genera en memoria una CA
   y un certificado de servidor firmado por ella. Cada consumidor genera localmente su par de claves
   RSA y envía solo un CSR (clave pública) a `POST /enroll` por TLS validando el servidor contra la
   CA pública; el broker valida la IP de origen contra `BROKER_IDENTITY_MAP` (mapa no secreto de
   identidad/IP/nombres de secretos), firma el CSR con un sujeto controlado por el broker
   (`CN=fleetsec-consumer-<identidad>`) y devuelve solo el certificado público. En cada
   `/secrets/{name}` Kestrel y el broker validan la cadena del certificado cliente contra la CA del
   broker (`CustomRootTrust`, EKU `clientAuth`), el registro de huellas emitido por `/enroll`, el
   sujeto de identidad, la IP de origen y la allowlist explícita de secretos; todo lo demás se deniega
   por defecto. La clave privada de cada consumidor se genera en el consumidor y nunca viaja; la clave
   privada de la CA nunca se exporta, no se escribe en disco y no se sirve: `GET /ca` devuelve solo
   el certificado público.
4. **Privilegios mínimos de contenedores.** Ningún contenedor es `privileged`, ninguno usa red del
   host ni monta el socket de Docker, todos usan `cap_drop: [ALL]` sin `cap_add`,
   `no-new-privileges:true` y el usuario no root de la imagen (o `dynamodblocal` para DynamoDB Local).
   `poc/tests/lab_setup_check.py` lo verifica en `docker inspect` y dentro de cada contenedor
   (`uid != 0`, `CapEff` vacío, `NoNewPrivs=1`).

## Limitaciones explícitas del laboratorio local

- **CA efímera generada al arrancar y confiada dentro de la red interna.** La CA se crea en cada
  `docker compose up`, vive solo en la memoria del proceso broker y se descarta al apagarlo. Los
  consumidores obtienen la CA pública por HTTP dentro de la red interna `secure-zone`; no hay
  persistencia, revocación en línea, HSM/KMS ni protección de la clave de la CA más allá de la
  memoria del proceso y del aislamiento de la zona. No representa una PKI de producción.
- **Identidad de enrolamiento ligada a IP estática.** La identidad de cada consumidor se resuelve
  por su IP estática asignada por Docker en la red `secure-zone` según `BROKER_IDENTITY_MAP`; no hay
  atestación de carga de trabajo ni identidad criptográfica previa. En el laboratorio el aislamiento
  de red y la configuración del compose mantienen esas IPs; en producción no se usa este mecanismo.
- **En AWS la identidad y los secretos son del servicio gestionado.** La identidad de cada servicio
  la dan los **roles IAM de las tareas ECS** y los secretos se entregan desde **AWS Secrets Manager**
  (con permisos acotados, KMS y rotación definidos en los bloques 4-5). No se traslada al laboratorio
  la CA efímera ni el mapa de IPs estáticas.

## Alternativas consideradas

| Alternativa | Por qué no |
|---|---|
| Dejar las zonas en redes `bridge` no internas | El contenedor vulnerable alcanza `host.docker.internal`/gateway y servicios publicados del anfitrión (comprobado antes de corregir) |
| Marcar las zonas como `internal` y publicar directo | Docker Desktop deja de publicar los puertos desde una red internal; se necesita un tier de borde |
| Publicar el broker o `sims-secure` en el host | Amplía la superficie del anfitrión sin necesidad para la demo ni las PoC |
| Aceptar cualquier certificado cliente y confiar solo en IP/registro | Permite presentar un certificado autofirmado con nombre `secure`; no prueba que el cliente haya sido autorizado por la CA |
| Firmar certificados en un servicio externo o persistir la CA en disco/volumen | Expone la clave privada de la CA fuera de la memoria del broker; innecesario en el laboratorio |

## Consecuencias

- La prueba `host-isolation` y `isolation-zones` verifican que la zona vulnerable no alcanza
  `host.docker.internal`, los gateways ni los puertos publicados de fleetsec (solo se consultan
  puertos de fleetsec, nunca de otros proyectos), y que la demo/PoC siguen respondiendo en
  `127.0.0.1`.
- La prueba de suplantación con un contenedor no autorizado que se presenta con nombre `secure`
  (CSR y certificado autofirmado) no obtiene secretos; `GET /ca` no expone clave privada.
- Los proxies de borde son un componente confiable de publicación fija: si se comprometiera un
  proxy podría iniciar tráfico saliente, pero no contiene datos de la aplicación ni permite elegir
  destinos; las cargas de las zonas no pueden usar al proxy como ruta genérica.
- En AWS se reemplazan la CA efímera y el mapa de IPs por roles IAM de tareas ECS y Secrets Manager;
  las pruebas del laboratorio no sustituyen la verificación de esos controles en los bloques 4-5.
