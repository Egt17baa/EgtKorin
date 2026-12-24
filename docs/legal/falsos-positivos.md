<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Manual del canal de falsos positivos

Cómo funciona el canal por el que alguien dice que un dominio figura por error en las listas de EgtKorin, qué hace
cada parte y qué hace una sesión del proyecto cuando le toca. Lo leen las sesiones del proyecto y el titular.

Los textos entre comillas de cita son del abogado del proyecto y se copian letra a letra: la definición de
reclamación formal, la respuesta automática del buzón, los textos fijos B1 a B6, «Líneas de la regla 7», «Nombres
vueltos a listar», «Registro», el párrafo de datos personales y las formas de las líneas de
`docs/legal/revision-mensual.md`. Cambiar una letra de uno de ellos lo deja sin leer. Los textos que publica el
proceso automático están en `docs/legal/textos-avisos.md`; el formulario, en
`.github/ISSUE_TEMPLATE/falso-positivo.yml`; el canal, en `docs/legal/fuentes-de-datos.md` §4.2.

## 1. El canal de avisos

### 1.1 Principio

Un aviso señala un nombre: no decide nada, y nada de lo que dice es una prueba. **Ningún aviso, ni ningún número de
avisos, retira una entrada**, ni a mano ni por un programa. Una entrada sale de una lista de peligro solo por
razones que quien avisa no controla: las reglas fijas 1 a 6 del control de falsos positivos, que se aplican solas en
cada compilación (`docs/formats.md`); que su fuente la retire, lo que sigue la compilación siguiente; o una línea de
la regla 7 que decide el proyecto (apartado 3). Así, quien avisa de su propio dominio no obtiene nada y no hay
nadie a quien presionar. El titular no responde avisos ni decide sobre ellos.

### 1.2 Qué hace el proceso automático y qué no

El proceso es `.github/workflows/fp-triage.yml`, que ejecuta `scripts/fp_triage.py`. **Hace:**

- responde a cada aviso abierto con el formulario «Falso positivo», con los textos fijos de
  `docs/legal/textos-avisos.md`: si el dominio figura en la publicación vigente de las listas, en cuál y, cuando sea
  posible, de qué fuentes, y dónde pedirles la corrección; si no puede leer la publicación, no dice ni que figura ni que
  no figura;
- vuelve a mirar cada aviso abierto una vez al día y lo cierra cuando el dominio sale de las listas o a los 14
  días; al cerrarlo bloquea la conversación y, si el dominio sigue listado, le pone la etiqueta `sigue-listado`;
- cierra con un texto fijo el aviso que pasa de 3 de una misma cuenta en 24 horas o de 20 abiertos a la vez;
- el día 1 de cada mes vuelve a comprobar los avisos con la etiqueta `sigue-listado` contra la publicación vigente y
  publica la relación en el aviso de seguimiento («Revisión mensual de avisos que siguen listados»);
- avisa con un texto fijo, en ese aviso de seguimiento, cuando hay avisos en la relación y ninguna revisión anotada
  en `docs/legal/revision-mensual.md` en 45 días, y cuando hay nombres retirados vueltos a listar sin constancia
  reciente de su revisión (apartado 4), o no puede leer sus recuentos.

**No hace:** no retira nada ni escribe en `data/`; no tiene más permiso que el de escribir en los avisos, ni ningún
secreto; no ejecuta nada de lo que trae un aviso; no repite nada de lo que escribe quien avisa salvo el dominio
validado; no usa ninguna IA, ni un modelo local ni la clave de un servicio de IA: solo reglas fijas.

**Qué no dicen los textos del canal.** Ninguna respuesta afirma ni niega que una web sea peligrosa o segura: dice en qué
lista figura y, cuando es posible, de qué fuentes, con la fecha de la publicación consultada. Tampoco dicen que un aviso
se haya revisado a mano, no prometen un resultado en un plazo, no repiten nada de quien avisa salvo el dominio validado,
no describen el contenido de la web y no opinan sobre ninguna fuente. Hablan de «publicación de las listas», nunca de
una compilación diaria, porque la publicación puede estar parada.

**Apps y archivos.** El canal automático cubre solo dominios. Una app o un archivo marcado por error no pasa por el
canal: su cauce es el §4.7 de `docs/legal/fuentes-de-datos.md` (la corrección se pide a la fuente que nombra la
coincidencia) y, si llega como reclamación formal, el texto fijo B6.

### 1.3 Palanca ante una inundación de avisos

Los límites del apartado 1.2 (3 avisos por cuenta en 24 horas, 20 abiertos) frenan una inundación sin que nadie
intervenga. Si el titular quiere cortarla del todo, la palanca es el límite de interacción de GitHub. Durante un
tiempo, quien no cumple la condición elegida no puede abrir avisos, comentar, reaccionar ni editar:

- en la web: *Settings* del repositorio → *Moderation options* → *Interaction limits* → *Temporary interaction
  limits*, y elegir la condición y la duración (24 horas, 3 días, 1 semana, 1 mes o 6 meses). La más suave, «Limit
  to existing users» (`existing_users`), solo frena a las cuentas creadas hace menos de 24 horas y sin
  contribuciones: corta una inundación de cuentas nuevas sin cerrar el formulario a todos. Las otras son «Limit to
  prior contributors» (`contributors_only`) y «Limit to repository collaborators» (`collaborators_only`);
- o, con `gh` y una cuenta propietaria o administradora del repositorio:
  `gh api --method PUT repos/Egt17baa/EgtKorin/interaction-limits -f limit=existing_users -f expiry=one_week`;
  se quita con `gh api --method DELETE repos/Egt17baa/EgtKorin/interaction-limits`. Si la cuenta del titular tiene un
  límite de interacción a nivel de cuenta, esas dos llamadas devuelven el error 409 y el límite se cambia en el de la
  cuenta (`user/interaction-limits`).

Mientras dura, la vía formal (apartado 2) sigue abierta. Activarla no es obligatorio: es una opción del titular, o de
una sesión con permiso de administración del repositorio.

## 2. La vía formal: el buzón

La vía formal es el buzón seguridad.egt17baa@gmail.com. Vive en una sola constante, `FORMAL_ROUTE` de
`scripts/fp_triage.py`, y todo fichero publicado que la necesita la escribe igual. Por ahí llegan solo las
reclamaciones formales y las solicitudes de protección de datos.

Ante el buzón, **lo único que hace el titular** es abrir una sesión del proyecto cuando llega algo. No contesta, no
valora el mensaje y no decide la retirada: lo hace la sesión con el abogado, y los textos que se envían son fijos
(el titular solo pulsa «enviar»). Ante una reclamación formal sobre un dominio de una lista de peligro (`phishing` o
`malware`), lo primero es **retirarlo**, no discutir; el caso se estudia después. En las demás listas se estudia sin
retirada previa.

### 2.A Respuesta automática del buzón

La activa el titular en Gmail, una sola vez (respuesta automática, sin fecha de fin). Es igual para todo mensaje:
no hay IA ni nadie que clasifique. Gmail la envía, como mucho, una vez cada cuatro días a cada remitente, y no a lo que va a
«Spam». Es también la respuesta fija a todo lo que no llega a reclamación formal: dice qué atiende el buzón y qué tiene
que llevar cada mensaje, y para una web listada por error remite al formulario «Falso positivo».

**Asunto:** «EgtKorin: respuesta automática / automatic reply»

> Esta es una respuesta automática. Este buzón atiende tres cosas: las reclamaciones formales sobre un dominio que
> figura en las listas que publica EgtKorin; las reclamaciones formales sobre lo que EgtKorin muestra de una app o de
> un archivo; y las solicitudes de protección de datos personales.
>
> **Si crees que una web figura por error en las listas**, avisa en github.com/Egt17baa/EgtKorin/issues con el
> formulario «Falso positivo», si ya está disponible: con él, una respuesta automática te dirá lo que consta en
> las listas publicadas y, cuando sea posible, de qué fuentes viene y dónde pedir la corrección. Quien use
> EgtKorin puede pulsar «Permitir este dominio».
>
> **Para que un mensaje cuente como reclamación formal sobre un dominio** tiene que:
> 1. venir del titular del dominio, de quien actúe en su nombre o de una autoridad;
> 2. decir quién reclama (nombre y apellidos o razón social, y una dirección de contacto) y, si actúas en nombre
>    de otro, en nombre de quién;
> 3. escribir el dominio o los dominios exactos;
> 4. pedir expresamente que se retire y explicar brevemente por qué;
> 5. probar que el dominio es tuyo (no se exige a una autoridad): enviando el mensaje desde una dirección de
>    correo de ese dominio, con el correo autenticado (SPF o DKIM), publicando en su DNS un registro TXT
>    `egtkorin-reclamacion=<fecha de tu mensaje, AAAA-MM-DD>`, o con un escrito firmado por tu abogado o
>    representante;
> 6. estar escrito en español o en inglés.
>
> Primero comprobamos estos requisitos. Si se cumplen todos y el dominio figura en una lista de peligro, sale de
> ella en la primera publicación de las listas posterior a esa comprobación, y después se estudia el caso. Esa
> retirada no es una valoración de la web ni el reconocimiento de lo que dice la reclamación.
>
> **Para que un mensaje cuente como reclamación formal sobre una app o un archivo** tiene que:
> - (a) venir de quien desarrolla o distribuye la app o el archivo, o un componente que EgtKorin nombra en la app; de
>   quien actúe en su nombre; o de una autoridad;
> - (b) decir quién reclama (nombre y apellidos o razón social, y una dirección de contacto) y, si actúas en nombre
>   de otro, en nombre de quién;
> - (c) decir de qué app o archivo se trata: el nombre y, si los tienes, el nombre de paquete, la versión y el
>   SHA-256 (no adjuntes la app ni el archivo);
> - (d) decir qué muestra EgtKorin, por qué crees que es un error y qué pides;
> - (e) estar escrito en español o en inglés.
>
> Si cumple todo esto, la reclamación se estudia y te respondemos a tu dirección de contacto. No se retira nada antes
> de estudiarla. Si la app o el archivo aparece como coincidencia con malware conocido, pide también la corrección a
> la fuente que nombra la coincidencia: cuando la fuente lo retira, deja de coincidir desde la publicación siguiente
> de las listas.
>
> **Para una solicitud de protección de datos** (acceso, rectificación, supresión, oposición u otra), di qué
> derecho ejerces y sobre qué dato (por ejemplo, un dominio que te identifica).
>
> **Qué pasa con los datos de tu mensaje.** Responsable: Egt17baa, seudónimo del titular del proyecto; contacto:
> este buzón, que está en Gmail, un servicio de Google. Para preparar la respuesta, el responsable usa además un
> servicio de asistente de inteligencia artificial, que puede leer tu mensaje; Google y ese servicio pueden tratar
> los datos fuera del Espacio Económico Europeo, con una decisión de adecuación o cláusulas contractuales tipo de
> la Comisión Europea. Se usan solo para atender tu mensaje, por interés legítimo (art. 6.1.f RGPD) o, si es una
> solicitud de protección de datos, por obligación legal (art. 6.1.c RGPD). Se conservan mientras dure el caso y
> el plazo de prescripción de las acciones que pudieran derivarse. Puedes ejercer aquí tus derechos de acceso,
> rectificación, supresión, oposición y limitación, y reclamar ante la Agencia Española de Protección de Datos
> (aepd.es).
>
> Un mensaje que no es ninguna de esas tres cosas puede no recibir más respuesta que esta. EgtKorin es un proyecto
> personal sin ánimo de lucro.
>
> Respuesta automática de EgtKorin.
>
> ---
>
> This is an automatic reply. This mailbox handles three things: formal complaints about a domain that is in the lists
> EgtKorin publishes; formal complaints about what EgtKorin shows about an app or a file; and personal data protection
> requests.
>
> **If you think a website is in the lists by mistake**, report it at github.com/Egt17baa/EgtKorin/issues with the
> "False positive" form, if it is already available: with it, an automatic reply will tell you what the published
> lists show and, when possible, which sources it comes from and where to ask for a correction. Anyone using
> EgtKorin can tap «Allow this domain».
>
> **For a message to count as a formal complaint about a domain** it must:
> 1. come from the holder of the domain, from someone acting on their behalf, or from an authority;
> 2. say who is complaining (full name or company name, and a contact address) and, if you act for someone else,
>    for whom;
> 3. give the exact domain name or names;
> 4. expressly ask for its removal and briefly explain why;
> 5. prove that the domain is yours (not required from an authority): by sending the message from an e-mail
>    address at that domain, with the e-mail authenticated (SPF or DKIM), by publishing in its DNS a TXT record
>    `egtkorin-reclamacion=<date of your message, YYYY-MM-DD>`, or with a letter signed by your lawyer or
>    representative;
> 6. be written in Spanish or English.
>
> We first check these requirements. If all of them are met and the domain is in a danger list, it leaves that
> list in the first publication of the lists after that check, and the case is studied afterwards. That removal is
> not an assessment of the website nor an acceptance of what the complaint says.
>
> **For a message to count as a formal complaint about an app or a file** it must:
> - (a) come from whoever develops or distributes the app or the file, or a component that EgtKorin names in the app;
>   from someone acting on their behalf; or from an authority;
> - (b) say who is complaining (full name or company name, and a contact address) and, if you act for someone else,
>   for whom;
> - (c) say which app or file it is about: its name and, if you have them, the package name, the version and the
>   SHA-256 (do not attach the app or the file);
> - (d) say what EgtKorin shows, why you think it is a mistake and what you ask for;
> - (e) be written in Spanish or English.
>
> If it meets all of this, the complaint is studied and we reply to your contact address. Nothing is removed before it
> is studied. If the app or the file is shown as a match with known malware, also ask for the correction at the source
> that the match names: when the source removes it, it stops matching from the next publication of the lists.
>
> **For a data protection request** (access, rectification, erasure, objection or another), say which right you
> exercise and about which data (for example, a domain that identifies you).
>
> **What happens with the data in your message.** Controller: Egt17baa, pseudonym of the project's owner; contact:
> this mailbox, which is on Gmail, a Google service. To prepare the reply, the controller also uses an artificial
> intelligence assistant service, which may read your message; Google and that service may process the data
> outside the European Economic Area, under an adequacy decision or standard contractual clauses of the European
> Commission. The data are used only to handle your message, on the basis of legitimate interest (Art. 6(1)(f)
> GDPR) or, for a data protection request, of a legal obligation (Art. 6(1)(c) GDPR). They are kept while the case
> lasts and for the limitation period of any legal action that could arise from it. You can exercise here your
> rights of access, rectification, erasure, objection and restriction, and complain to the Spanish data protection
> authority, Agencia Española de Protección de Datos (aepd.es).
>
> A message that is none of those three things may get no reply other than this one. EgtKorin is a personal, non-profit
> project.
>
> Automatic reply from EgtKorin.

### 2.B Qué cuenta como reclamación formal

> **Reclamación formal.** Cuenta como reclamación formal, y solo ella, el mensaje que cumple **todos** estos
> requisitos:
>
> 1. **Por dónde.** Llega por escrito al buzón seguridad.egt17baa@gmail.com. Un aviso o un comentario en GitHub, un
>    mensaje en redes sociales o cualquier otro cauce no es una reclamación formal.
> 2. **Quién reclama.** (a) El titular del nombre de dominio listado o del dominio del que cuelga; (b) quien actúe en
>    su nombre (abogado, apoderado o representante legal), diciendo en nombre de quién actúa; o (c) una autoridad
>    pública o un órgano judicial, en el ejercicio de sus funciones.
> 3. **Identificación.** Dice quién reclama: nombre y apellidos o razón social, y una dirección de contacto. Un
>    mensaje anónimo o firmado solo con un seudónimo no es una reclamación formal.
> 4. **Qué dominio.** Escribe el nombre o los nombres de dominio exactos. Una reclamación genérica («todas mis webs»,
>    «mi empresa») no basta para los nombres que no escribe.
> 5. **Con qué base.** Dice, aunque sea en una frase, por qué pide que el dominio deje de figurar (por ejemplo, que la
>    web es suya y legítima y la inclusión perjudica su reputación o su actividad), y pide expresamente que se retire.
> 6. **Prueba de que el dominio es suyo** (no se exige a una autoridad), una de estas:
>    - el mensaje se envía desde una dirección de correo de ese dominio o del dominio del que cuelga, y el correo
>      llega autenticado para ese dominio (SPF o DKIM);
>    - el dominio publica en su DNS un registro TXT con el texto `egtkorin-reclamacion=<AAAA-MM-DD>`, con la fecha del
>      mensaje;
>    - lo firma un abogado o representante que se identifica y declara actuar en nombre del titular.
> 7. **Idioma.** Está escrito en español o en inglés.
>
> **Qué pasa con una reclamación formal.** Si el dominio figura en una lista de peligro (`phishing` o `malware`) de
> la publicación vigente, sale de ella en la **publicación siguiente** de las listas, por una línea de la regla 7
> (véase «Líneas de la regla 7»). El caso se estudia **después**, con el abogado. La
> retirada no es una valoración del dominio ni el reconocimiento de lo que afirma la reclamación. Si el dominio no
> figura en ninguna lista de peligro, se responde con el texto fijo B3; si figura solo en una lista que no es de
> peligro (anuncios, rastreadores, acortadores o alojamientos), con el B4 y se estudia sin retirada previa; si se
> refiere a una app o a un archivo (lista de *hashes*), con el B6.
>
> **Un nombre y el mismo con `www.`.** En las listas de peligro (`phishing` y `malware`), EgtKorin trata un nombre de
> dominio y ese mismo nombre con un solo `www.` delante como un único sitio. Por eso, la retirada de uno vale para los
> dos, aunque la reclamación escriba solo uno. Este trato no se extiende a ningún otro subdominio.
>
> **Lo que no llega a eso** recibe la respuesta automática del buzón (§2.A) y, si alguien de una sesión del proyecto
> lo lee, el texto fijo B1. No se retira nada.
>
> **Una solicitud de protección de datos** (arts. 15 a 22 RGPD) no es una reclamación formal y no necesita los
> requisitos 4 a 6: basta con que diga qué derecho ejerce y sobre qué dato. Una oposición (art. 21) al tratamiento de
> un dominio que identifica a quien la ejerce se resuelve retirándolo (regla 7; §4.8 de `fuentes-de-datos.md`). Si
> hay dudas razonables sobre la identidad, se pide solo lo imprescindible para resolverlas (art. 12.6 RGPD).
>
> **Una reclamación sobre una app o un archivo** no lleva los requisitos de arriba, que son los de un dominio: lleva los
> de las letras (a) a (e) de la respuesta automática (§2.A). Se estudia con el abogado y se responde, sin retirada
> previa: con el B6 si se refiere a la lista de *hashes*.

### 2.C Qué hace la sesión cuando llega algo al buzón

1. **Abogado primero.** La sesión, con el abogado, lee el mensaje y comprueba uno a uno los requisitos del
   apartado 2.B. Para el requisito 6 no abre ninguna web del dominio: comprueba el correo autenticado, el registro
   TXT o el escrito del representante.
2. **No es una reclamación formal.** Ya recibió la respuesta automática; si la sesión lo lee, envía B1 con los
   números de los requisitos que faltan. No se retira nada.
3. **Es una reclamación formal y el dominio figura en una lista de peligro** (`phishing` o `malware`) de la
   publicación vigente: la sesión prepara una línea de la regla 7 (apartado 3) por un commit y una revisión
   normales, con el mensaje `data(fp): regla 7, retirada:<AAAA-MM-DD>-<n>`, sin motivo. El dominio sale en la
   publicación siguiente. En el buzón, el mensaje recibe la referencia de la línea como etiqueta, y se envía B2. Si
   la compilación rechaza la línea (apartado 3), la sesión no la fuerza: lo estudia con el abogado.
4. **El dominio no figura en ninguna lista de peligro:** B3. **Figura solo en una lista que no es de peligro**
   (anuncios, rastreadores, acortadores o alojamientos): B4, y se estudia sin retirada previa. **Se refiere a una app
   o a un archivo:** B6. Antes de enviar B3 se comprueba también el mismo nombre con o sin `www.`.
5. **Solicitud de protección de datos:** B5. Una oposición al uso de un dominio que identifica a quien la ejerce se
   resuelve con una línea de la regla 7, como en el punto 3.
6. **Después, el estudio.** El caso se estudia con el abogado. Su única salida en el repositorio es mantener o
   quitar la línea de la regla 7, por un commit y una revisión normales; nada de lo que se decide se escribe en un
   aviso ni en un texto público.

**Coste aceptado, dicho tal cual:** el dueño de una web peligrosa puede sacarla de las listas con una reclamación
formal de verdad. Los requisitos no lo evitan; lo que evitan es que un tercero retire un dominio ajeno y que el
proyecto actúe sin saber con quién trata.

### 2.D Textos fijos que envía la sesión (B1 a B6)

Español e inglés en el mismo mensaje. Los marcadores se rellenan solo con datos propios del proyecto, nunca con nada
que haya escrito quien reclama: `<requisitos>`, los números o las letras de la lista de la respuesta automática que
faltan (por ejemplo, «2 y 5» o «(b)»); `<dominio>`, el nombre en forma ASCII; `<fecha>`, la fecha de la publicación consultada; `<lista>`
y `<fuente>`, el tipo de lista y el nombre de la fuente; `<via-fuente>`, la vía de corrección de esa fuente;
`<descripcion>`, de esta tabla fija: anuncios «bloquea servidores de publicidad a elección de quien usa la app»;
rastreadores «bloquea servidores de rastreo a elección de quien usa la app»; acortadores «dice que es un acortador
de enlaces»; alojamientos «dice que el enlace usa un subdominio de un servicio de alojamiento gratuito o de DNS
dinámico». Cada texto se cierra con «Respuesta de EgtKorin.» / «Reply from EgtKorin.».

**B1. No es una reclamación formal.**

> Hemos leído tu mensaje. No cumple los requisitos de una reclamación formal (falta: `<requisitos>`, según la
> respuesta automática que recibiste), así que no se ha tramitado como tal y no se ha retirado ningún dominio. Puedes
> enviarla de nuevo completa. Si crees que una web figura por error, el formulario «Falso positivo» de
> github.com/Egt17baa/EgtKorin/issues te dirá lo que consta en las listas publicadas y, cuando sea posible, de qué
> fuentes viene y dónde pedir la corrección.
>
> We have read your message. It does not meet the requirements of a formal complaint (missing: `<requisitos>`, as
> listed in the automatic reply you received), so it has not been handled as one and no domain has been removed. You
> can send it again in full. If you think a website is listed by mistake, the "False positive" form at
> github.com/Egt17baa/EgtKorin/issues will tell you what the published lists show and, when possible, which sources it
> comes from and where to ask for a correction.

**B2. Acuse de una reclamación formal con retirada.**

> Hemos recibido tu reclamación formal sobre `<dominio>`. Sale de las listas de peligro de EgtKorin en la siguiente
> publicación de las listas; los dispositivos reciben el cambio cuando actualizan sus listas. Esta retirada no es una
> valoración de la web ni el reconocimiento de lo que dice la reclamación. Después se estudiará el caso; si hace
> falta algo más, te escribiremos a esta dirección.
>
> We have received your formal complaint about `<dominio>`. It leaves EgtKorin's danger lists in the next
> publication of the lists; devices receive the change when they update their lists. This removal is not an
> assessment of the website nor an acceptance of what the complaint says. The case will be studied afterwards; if
> anything else is needed, we will write to this address.

**B3. El dominio no figura en ninguna lista de peligro.**

> `<dominio>` no figura en las listas de peligro publicadas por EgtKorin el `<fecha>`, ni tampoco sus dominios
> superiores, así que no hay nada que retirar. Esto no es una valoración de la web. Si ves un bloqueo o un aviso sobre
> este dominio, puede deberse a una versión anterior de las listas en el dispositivo, que se corrige al actualizarlas.
>
> `<dominio>` is not in the danger lists published by EgtKorin on `<fecha>`, nor are its parent domains, so there is
> nothing to remove. This is not an assessment of the website. If you see a block or a warning about this domain, it
> may come from an older version of the lists on the device, which is corrected when the lists are updated.

**B4. Figura solo en una lista que no es de peligro.**

> `<dominio>` figura en la lista de `<lista>` de EgtKorin porque lo incluye la fuente `<fuente>`. Esa lista no dice
> que una web sea peligrosa: `<descripcion>`. La retirada previa se aplica a las listas de peligro; tu reclamación se
> estudiará y te responderemos a esta dirección. Para pedir la corrección en origen: `<via-fuente>`.
>
> `<dominio>` is in EgtKorin's `<lista>` list because the source `<fuente>` includes it. That list does not say that a
> website is dangerous: `<descripcion>`. Prior removal applies to the danger lists; your complaint will be studied and
> we will reply to this address. To ask for a correction at the source: `<via-fuente>`.

**B5. Acuse de una solicitud de protección de datos.**

> Hemos recibido tu solicitud de protección de datos. EgtKorin la atenderá en los plazos del Reglamento General de
> Protección de Datos. Si es una oposición al uso de un dominio que te identifica, el dominio sale de las listas en
> la siguiente publicación. Si tenemos dudas razonables sobre tu identidad, te pediremos solo lo imprescindible para
> resolverlas.
>
> We have received your data protection request. EgtKorin will handle it within the time limits of the General Data
> Protection Regulation. If it is an objection to the use of a domain that identifies you, the domain leaves the
> lists in the next publication. If we have reasonable doubts about your identity, we will ask only for what is
> strictly needed to resolve them.

**B6. Se refiere a una app o a un archivo (lista de *hashes*).**

> Las coincidencias de apps y archivos vienen de la lista de *hashes* de EgtKorin, que se forma con fuentes públicas;
> la app nombra las fuentes de la coincidencia. Para pedir la corrección en origen: `<via-fuente>`; cuando la fuente
> la retira, deja de coincidir desde la publicación siguiente. Tu reclamación se estudiará y te responderemos a esta
> dirección.
>
> App and file matches come from EgtKorin's hash list, which is built from public sources; the app names the sources
> of the match. To ask for a correction at the source: `<via-fuente>`; when the source removes it, it stops matching
> from the next publication. Your complaint will be studied and we will reply to this address.

### 2.E Plazos de una solicitud de protección de datos

El plazo es el del RGPD: un mes desde la recepción, prorrogable dos meses más avisando dentro del primero
(art. 12.3 RGPD). Una retirada por reclamación formal no tiene plazo legal; el proyecto se fija la publicación
siguiente.

## 3. Líneas de la regla 7

> **Líneas de la regla 7.** Toda retirada que decide el proyecto sin un aviso público, sea cual sea su motivo, se
> anota en `data/falsos-positivos.txt` con la misma forma de referencia, `retirada:<AAAA-MM-DD>-<n>` (la fecha del día
> en que se escribe y un número de orden de ese día). Una línea vale contra toda fuente, presente o futura, hasta que
> el proyecto la quita. Ningún texto público dice el motivo de una línea, y una retirada no es una valoración del
> dominio. Si una fuente que no listaba un nombre retirado lo lista después, la compilación lo cuenta y el proyecto
> vuelve a estudiar esa línea.

Cómo es una línea (`data/falsos-positivos.txt`, FP-1 y FP-5c; `docs/formats.md`, regla 7 y «Recuentos de la
regla 7»):

- cuatro campos separados por un tabulador: el nombre, la fecha, la referencia `retirada:<AAAA-MM-DD>-<n>` y los ids
  de las fuentes que lo listaban, separados por comas; la fecha de la referencia es la del día en que se escribe la
  línea y `<n>` empieza en 1 cada día;
- el mensaje de todo commit que añade o quita una línea es `data(fp): regla 7, retirada:<AAAA-MM-DD>-<n>`, sin
  motivo;
- una línea que nombra un sufijo público, una plataforma o un nombre protegido invalida el fichero y la compilación
  falla;
- la regla 7 quita el nombre, lo que cuelga de él y también una entrada de **sufijo** por encima del nombre. Mientras
  la línea siga, ese padre y lo que cuelga de él dejan de bloquearse: es una pérdida de cobertura dentro del mismo
  dominio registrable, nunca una afirmación de que el sitio sea seguro. En las listas de peligro quita también la
  pareja del nombre con o sin `www.` (§2.B);
- ninguna línea caduca por sí sola. La compilación cuenta, solo con totales: `retirada_lines` (las líneas),
  `retirada_relisted` (nombres de esas líneas que hoy lista una fuente que no está en su cuarto campo, o que cubre
  una entrada de sufijo de cualquier fuente) y `retirada_relisted_since` (el primer día de la racha actual con
  `retirada_relisted` mayor que cero). Los tres van en `source-counts.json` de la publicación; los nombres, solo en
  el informe local (`--fp-report`), nunca en la CI;
- **una fuente retenida no cuenta**: el día que está retenida no vuelve a listar nada, así que una retención corta la
  racha de `retirada_relisted_since`. Cuando la fuente vuelve, la racha empieza ese día, y el aviso del proceso
  automático cuenta desde ahí.

## 4. Nombres vueltos a listar

> **Nombres vueltos a listar.** Una sesión del proyecto programada cada semana mira el recuento
> `retirada_relisted` de la última publicación. Si es cero, termina. Si es mayor que cero, revisa en local todos los
> nombres vueltos a listar: por defecto quita su línea de la regla 7, y la mantiene solo si hay una razón escrita que
> el proyecto guarda en privado; entonces la nueva inclusión se estudia con el abogado. En los dos casos deja
> constancia en `docs/legal/revision-mensual.md` con una línea de cuentas, sin nombres. Si el recuento sigue mayor
> que cero y pasan 7 días sin constancia, el proceso automático lo dice en el aviso de seguimiento.
>
> Antes de activar una fuente nueva, el informe de su ensayo da, en local, los nombres de la regla 7 que volvería a
> listar, y se miran antes de activarla.

La sesión semanal la programa el proyecto; el titular no la arranca. Lee `retirada_relisted` de
`source-counts.json` de la publicación vigente. Los nombres los ve solo en una compilación local con
`--fp-report` (sección `name\tretirada_relisted_by`, `docs/formats.md`), y nunca los escribe en un aviso, un commit,
la CI ni un texto público. La razón para mantener una línea no se escribe en el repositorio. La constancia es una
línea con esta forma fija:

> `- <AAAA-MM-DD> · nombres vueltos a listar: <n> · revisados: <n>`

## 5. Revisión mensual

La revisión de los avisos que siguen listados es **mensual** y tiene dos partes:

- **La parte automática** la hace el proceso del apartado 1.2 el día 1 de cada mes: la relación de los avisos con la
  etiqueta `sigue-listado`, comprobados otra vez contra la publicación vigente. No valora nada y no retira nada.
- **La parte de juicio** es una sesión del proyecto con el abogado, a partir de esa relación. Nunca escribe en un
  aviso y no tiene ningún poder sobre el proceso automático. Su única salida es una línea de la regla 7 por un commit
  y una revisión normales, si decide retirar, y, siempre, una línea fechada en `docs/legal/revision-mensual.md` que
  deja constancia de que se hizo, con esta forma fija:

> `- <AAAA-MM-DD> · relación del <AAAA-MM-DD> · avisos en la relación: <n> · revisados: <n>`

La sesión la programa el proyecto; el titular no la arranca. Cómo se arranca sin el titular es un elemento de la
puerta de salida de la V1. Si pasan 45 días sin línea con avisos en la relación, el proceso automático lo dice en el
aviso de seguimiento.

`docs/legal/revision-mensual.md` empieza con esta cabecera:

> # Revisiones de los avisos que siguen listados y de los nombres vueltos a listar
>
> Registro de las revisiones descritas en `docs/legal/falsos-positivos.md`. Una línea por revisión, con fechas y
> cuentas. No lleva ningún dominio, ningún número de aviso ni ningún dato personal, ni el motivo de ninguna línea de
> la regla 7. Una línea no valora ninguna web.

## 6. Registro

> **Registro.** El motivo de cada línea de la regla 7 y el enlace al caso no se guardan en el repositorio: viven solo
> en el buzón seguridad.egt17baa@gmail.com, con la referencia de la línea como etiqueta. En el repositorio solo
> quedan la línea de `data/falsos-positivos.txt` y, en `docs/legal/revision-mensual.md`, la constancia de cada
> revisión.

El aviso público con los comentarios del proceso automático es el registro de cada aviso (fecha, publicación
consultada, fuente y resultado). Lo que la CI imprime o sube del control de falsos positivos son totales y códigos
de regla; un nombre solo aparece como los 12 primeros caracteres hexadecimales de su SHA-256, y eso no es anonimato:
sirve para que ningún lector ni ningún buscador encuentre un nombre en la salida del proyecto.

## 7. Plantilla «Falso positivo» (P6-02)

La plantilla P6-02 («Dominio bloqueado por error») es el formulario `.github/ISSUE_TEMPLATE/falso-positivo.yml`, con los
textos del §4.2 del dictamen de la tercera ronda de C0.2 (no publicado, `docs/legal/fuentes-de-datos.md` §10.7) copiados
letra a letra y la vía formal puesta, salvo la frase que dice en qué lista y de qué fuentes figura el dominio, que es la
que fijó el abogado el 2026-12-22. Título: «Falso
positivo: web bloqueada o marcada por error» / «False positive: website blocked or flagged by mistake». No hay
avisos en blanco (`.github/ISSUE_TEMPLATE/config.yml`) y el formulario no tiene ningún campo de texto libre salvo el
dominio: «Dominio» / «Domain»; «¿Dónde lo ves?» / «Where do you see it?»; «¿Qué pides?» / «What are you asking
for?»; y la casilla «Entiendo que este aviso es público, que la respuesta es automática y que un aviso no retira por
sí solo ningún dominio» / «I understand that this report is public, that the reply is automatic and that a report
alone never removes a domain».

## 8. Datos personales

> **Datos personales del canal.** Responsable: Egt17baa, seudónimo del titular del proyecto; contacto:
> seguridad.egt17baa@gmail.com. Finalidad: responder a los avisos de falsos positivos y a las reclamaciones, y
> limitar el abuso del canal. Base jurídica: interés legítimo (art. 6.1.f RGPD). Datos: el nombre de la cuenta de
> GitHub que abre el aviso y el dominio avisado; en el buzón, lo que contenga el mensaje. Destinatarios de los
> mensajes del buzón: Google (Gmail) y un servicio de asistente de inteligencia artificial que el responsable usa
> para preparar la respuesta y que puede leerlos; ambos pueden tratar los datos fuera del Espacio Económico Europeo,
> con una decisión de adecuación o cláusulas contractuales tipo de la Comisión Europea. Conservación: el aviso queda
> público en GitHub, que es responsable independiente de su plataforma; los correos del buzón se conservan mientras
> dure el caso y el plazo de prescripción de las acciones que pudieran derivarse. Derechos (acceso, rectificación,
> supresión, oposición, limitación): por seguridad.egt17baa@gmail.com; también puedes reclamar ante la Agencia
> Española de Protección de Datos (aepd.es).

## 9. Límites dichos tal cual

- Igualar la forma de las líneas de la regla 7 no garantiza que nadie pueda inferir su causa (por las fechas, o por
  un aviso público anterior sobre el mismo dominio). Lo que se garantiza es que ningún texto público dice la causa de
  una línea.
- Un dominio retirado que otra fuente lista después sigue fuera de las listas publicadas hasta que el proyecto
  vuelve a estudiar su línea (apartado 4).
- Una línea de la regla 7 deja sin bloquear el nombre retirado y lo que cuelga de él; es pérdida de cobertura, no un
  aval.
