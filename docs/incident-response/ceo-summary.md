---
header-includes:
  - \pdfinfoomitdate=1
  - \pdftrailerid{}
---

# Resumen ejecutivo para el CEO — Incidente de seguridad FleetSec

**Qué ocurrió:** durante unas dos horas, una persona no autorizada accedió a nuestra nube desde una dirección de Internet asociada a una red de anonimización (Tor). Inició sesión en la consola de administración, creó acceso de consola para el usuario de servicio `svc-monitoring`, le otorgó permisos de administrador y descargó información de un depósito de datos. Luego intentó borrar registros de auditoría (el intento fue bloqueado) y se detectó una posible salida de datos desde una instancia.

**Confirmado:** acceso no autorizado y descarga de objetos de `fleetpay-prod-drivers`: 387 descargas en 8 minutos, **45,7 GB** registrados. Además, los registros de red muestran **~49 GB** salientes desde `10.0.2.45` hacia la misma dirección externa en 38 minutos. Son mediciones distintas; no se suman.

**Falta determinar:** qué contenían los objetos descargados, si había datos personales y de cuántos titulares. Tampoco está identificado el usuario inicial de la consola ni hay prueba de que se ejecutara la configuración maliciosa que se registró. No puede afirmarse que haya datos personales afectados hasta completar esa verificación.

**Impacto Ley 1581 (condicionado a confirmar que la información afectada contiene datos personales):** se activan los deberes de responsable/encargado y el reporte a la Superintendencia de Industria y Comercio (SIC). Ley 1581 de 2012, artículo 17 literal n) (responsable): *"Informar a la autoridad de protección de datos cuando se presenten violaciones a los códigos de seguridad y existan riesgos en la administración de la información de los Titulares."* Artículo 18 literal k) (encargado): *"Informar a la Superintendencia de Industria y Comercio cuando se presenten violaciones a los códigos de seguridad y existan riesgos en la administración de la información de los Titulares;"* Texto oficial consultado el 2026-12-30: https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981. La Ley 1581 no fija el plazo.

**Plazo y vía de reporte a la SIC:** el Título V de la Circular Única de la SIC (numeral 2.1, literal f, sub-literal ii; Circular 001 del 9 de enero de 2026, Diario Oficial 53.362), consultado el 2026-12-30, establece que los Responsables del Tratamiento obligados a registrar sus bases de datos en el RNBD deben reportar los incidentes de seguridad al RNBD dentro de los **quince (15) días hábiles** siguientes al momento en que se detecten y sean puestos en conocimiento de la persona o área encargada de atenderlos; los Responsables no obligados a registrar sus bases de datos en el RNBD y los Encargados del Tratamiento deben reportar los incidentes que afecten dicha información mediante el aplicativo dispuesto en la página web de la SIC (micrositio de la Delegatura para la Protección de Datos Personales) o cualquiera de los canales habilitados por la entidad, dentro de los **quince (15) días hábiles** siguientes al momento en que se detecten y sean puestos en conocimiento de la persona o área encargada de atenderlos. [URL oficial consultada el 2026-12-30 (Título V, Circular 001 de 2026, SIC)](https://sedeelectronica.sic.gov.co/sites/default/files/normativa/T%C3%ADtulo%20V.%20Circular%20001%20del%209%20de%20enero%20de%202026.%20Publicada%20en%20el%20Diario%20Oficial%20No.%2053.362%20del%2009%20de%20enero%20de%202026.pdf). Si la base está obligada al RNBD, el reporte va por el RNBD; si no lo está (o si actúa como encargado), por el aplicativo o canales habilitados de la SIC.

**3 acciones inmediatas:**
1. **Contener y preservar evidencia** con el playbook: revocar credenciales y sesiones comprometidas, aislar la instancia y copiar evidencia forense antes de cualquier cambio destructivo.
2. **Determinar el contenido de lo descargado** y si incluía datos personales.
3. **Preparar el reporte a la SIC** por la vía que corresponda y controlar el plazo de 15 días hábiles, evaluando la comunicación a los titulares.
