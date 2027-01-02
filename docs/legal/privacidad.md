# Política de privacidad de EgtKorin

*Versión de 2027-01-02. Se aplica a EgtKorin desde la versión v1.0.0.*

**1. En pocas palabras.** EgtKorin funciona en tu móvil. La app no envía a su titular ningún dato tuyo: no hay cuentas, analítica, informes de fallos ni publicidad. Por su cuenta, la app solo se conecta para dos cosas: descargar las listas de EgtKorin y, si activas el filtro de webs, reenviar, sin cifrar, las consultas DNS que no bloquea al DNS de salida que elijas.

**2. Quién está detrás.** EgtKorin lo publica Egt17baa (ver el [aviso legal](aviso-legal.md)). Como la app no le envía ningún dato de quien la usa, no trata datos personales tuyos a través de ella. Si le escribes, sí recibe lo que le cuentes: lo explica el punto 7.

**3. Qué guarda EgtKorin en tu móvil.**

| Qué | Para qué | Cuánto tiempo |
|---|---|---|
| Tus ajustes | Funcionar como has elegido | Hasta que los cambies |
| Registro de bloqueos: la web bloqueada, por qué lista, la hora y, si Android lo dice, qué app la pidió | Que veas qué se ha bloqueado y puedas permitirlo | 7 días. Lo que los pasa se borra en una limpieza diaria, que Android puede retrasar un poco |
| Tus excepciones del filtro y su fecha | No bloquear lo que has permitido | Hasta que las quites |
| Resultados del análisis de apps: las apps instaladas, su versión y fechas, dónde están sus archivos y el SHA-256 de estos, el certificado de quien las firma, los rastreadores encontrados, su nivel de riesgo y los motivos | Avisarte y mostrarte cada app | Mientras la app siga instalada. Si la desinstalas, se borra en un análisis posterior; con el antivirus de apps desactivado, no se borra hasta que lo actives |
| Señales de vigilancia: si una app tiene accesos que permiten vigilar, si se declara de supervisión, si coincide con una lista pública de apps espía y los motivos | Mostrarte cada app y avisarte | Lo mismo que los resultados del análisis de apps |
| Las apps que marcas como de confianza: su nombre de paquete, el certificado de quien las firma y la fecha | No repetirte avisos sobre ellas | Hasta que les quites la confianza en su ficha o desinstales la app; entonces se borra en un análisis posterior, y con el antivirus de apps desactivado no se borra hasta que lo actives. Si la app está archivada u oculta, o es de fábrica, se conserva |
| Resultados del antimalware de archivos (si lo activas): ruta, tamaño, fechas y los números con que Android identifica el archivo, su SHA-256 y el resultado; y, si es un comprimido o una app, el SHA-256 de lo que lleva dentro | No volver a analizar lo que no ha cambiado y mostrarte el estado | Mientras el archivo exista; si ya no está, se borra en un análisis posterior. Con el antimalware de archivos desactivado o sin el acceso a los archivos, no se borra hasta que lo actives y le des ese acceso |
| Cuarentena: la copia apartada de cada archivo, su nombre y carpeta originales, la fecha, el motivo, su tamaño y su SHA-256 | Poder restaurarlo o borrarlo | Hasta que lo restaures o lo borres |
| Lo que restauras: su ruta, su SHA-256, la fecha y el motivo | No volver a apartar lo que has devuelto | Mientras el archivo exista; si ya no está, se borra en un análisis posterior. Con el antimalware de archivos desactivado o sin el acceso a los archivos, no se borra hasta que lo actives y le des ese acceso |
| Las listas descargadas | Comparar | Hasta que otras las sustituyan |
| Datos de funcionamiento: fechas del último análisis y de la última actualización, por dónde iba un análisis, con el tiempo y los intentos que lleva, cuándo se vio por última vez el móvil cargando y sin usarse (para elegir cuándo mirar los archivos grandes), cómo y cuándo arrancó EgtKorin la última vez que se encendió el móvil y cuándo le avisó Android de ello, si el filtro no arrancó porque había otra VPN conectada, si alguna vez ha arrancado solo y si tocaste «Entendido» en el aviso sobre ello (para avisarte si no arranca solo, no repetir ese aviso y no cortar otra VPN) y qué avisos están pendientes o ya se han mostrado. Qué aviso se te dio de cada app o archivo se borra con su resultado o cuando el archivo sale de la cuarentena. Los avisos dentro de la app sobre archivos que no se movieron o restauraron del todo llevan su nombre y dónde estaban | Seguir donde lo dejó, avisarte y no repetir avisos | Se van sustituyendo por los nuevos; los avisos sobre archivos, hasta que los veas o los cierres; si había otra VPN, hasta que el filtro funcione o lo apagues; si ha arrancado solo alguna vez y si tocaste «Entendido», hasta que borres los datos de EgtKorin o lo desinstales |

Un archivo que eliges con «Analizar archivo» o compartes con EgtKorin se analiza una vez, con una copia temporal que se borra después o, si la app se cierra a medias, la próxima vez que uses esa función. EgtKorin no guarda el archivo ni su resultado, salvo que acabe en la cuarentena. Si pides moverlo a ella y no se puede, guarda su nombre y dónde estaba hasta que veas o cierres el aviso. Si el archivo pasa de 256 MB, EgtKorin lo lee sin hacer una copia entera, no puede moverlo a la cuarentena y, si tocas «Mirar ahora», lo vuelve a leer para mirar lo que lleva dentro. Nada de lo anterior entra en las copias de seguridad de Android ni en la transferencia a otro móvil. Todo se borra si desinstalas EgtKorin o borras sus datos en los ajustes de Android, **también los archivos que estén en la cuarentena**: restaura antes lo que quieras conservar. Al restaurar un archivo, Android puede anotar su ruta en su registro interno, que EgtKorin no puede borrar; iría en un informe de errores de Android si tú lo compartes.

Saber que alguien mira esto ya es delicado: EgtKorin no anota si abres los contactos de ayuda ni si guardas un informe, y nada de esto sale del móvil.

**Informes.** Si guardas un informe sobre una app, se crea en tu móvil un archivo donde tú elijas. Lleva lo que EgtKorin pudo leer de esa app, el modelo del móvil y la versión de Android. EgtKorin no guarda copia ni lo envía. Solo sale del móvil si tú lo compartes o eliges guardarlo en una nube: entonces lo recibe la app o el servicio que elijas, y se aplica su política. Ese archivo ya no depende de EgtKorin: no se borra al desinstalarlo.

**4. Qué sale de tu móvil.**

- **La descarga de las listas.** EgtKorin descarga sus listas de GitHub (github.com y sus servidores de descarga), de forma automática y, si no cambias el ajuste, solo con wifi u otra red sin límite de datos. Si tocas «Actualizar ahora», usa la red que tengas. Como en cualquier descarga, GitHub ve la dirección IP de tu red y datos técnicos de la conexión. No se envía nada sobre ti, tus apps ni tus archivos. Lo que GitHub hace con esos datos se rige por su propia política de privacidad.
- **Las consultas DNS, si activas el filtro de webs.** El filtro usa la función VPN de Android solo para recibir las consultas DNS (las que hace el móvil para encontrar cada web o servicio); el resto de tu tráfico no pasa por EgtKorin. Mientras esté activado, Android deja de usar «DNS privado: Automático». EgtKorin bloquea en el móvil las consultas que están en sus listas y reenvía las demás, **sin cifrar**, al DNS de salida que elijas en Ajustes:
  - **Quad9** (la opción de fábrica), un servicio de una fundación con sede en Suiza;
  - **Cloudflare**, un servicio de una empresa de Estados Unidos;
  - **Operador**, el DNS de la red a la que estés conectado. Si esa red no ofrece uno que se pueda usar, EgtKorin usa Quad9 y lo dice en Ajustes.

  Ese servicio recibe el nombre de cada web o servicio que se consulta, junto con la dirección IP de tu red, y lo trata según su propia política de privacidad, que te recomendamos leer. Como las consultas van sin cifrar, también puede verlas quien controle la red que usas (por ejemplo, la wifi). Si no activas el filtro, EgtKorin no toca tus consultas DNS.
- **Comparación con la lista de apps espía.** La lista viene con la app y se actualiza entera, igual para todo el mundo, y se compara en tu móvil. Nadie recibe qué apps tienes ni si hay coincidencia.
- **Nada más.** La app no envía archivos, nombres, rutas, huellas SHA-256, resultados, la lista de tus apps ni ningún identificador. El analizador de archivos funciona en un proceso aislado y sin acceso a internet. Lo que tú compartes o abres en otra app, como una web o una llamada, sale por esa otra app. Android puede mostrar los avisos en otros aparatos tuyos, como un reloj, si lo tienes configurado así.

**El comprobador y la cámara.** EgtKorin solo usa la cámara cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía. El comprobador de enlaces, mensajes y QR trabaja en el móvil: no abre el enlace ni lo consulta en internet, y no guarda ni envía lo que compruebas.

**5. Permisos que pide y para qué.**

| Permiso | Para qué |
|---|---|
| Internet y estado de la red | Descargar las listas (solo con wifi u otra red sin límite, si así lo eliges) y reenviar las consultas DNS del filtro. |
| VPN (se pide al activar el filtro) | Recibir solo las consultas DNS del móvil. |
| Notificaciones | Avisarte de una coincidencia o un riesgo y mostrar que el filtro, la vigilancia o un análisis están en marcha. Si un archivo coincide con malware conocido, la notificación dice su nombre y su carpeta; las de riesgo de un archivo y las de apps no dicen cuál es. |
| Servicio en primer plano, mantener el móvil despierto y arranque | Mantener el filtro y la vigilancia en marcha, también tras reiniciar el móvil, y terminar los análisis y las actualizaciones. |
| Ver todas las apps instaladas | Analizar las apps del móvil. La lista no sale del móvil. |
| Pedir la desinstalación de apps | Abrir el diálogo de desinstalación de Android cuando tú lo pides. No desinstala nada sin que lo confirmes allí. |
| Cámara (se pide al tocar «Escanear QR») | Leer un código QR. Lo que ve la cámara no se guarda ni se envía. |
| Acceso a todos los archivos (solo si activas el antimalware de archivos) | Leer tus archivos; mover a la cuarentena, por su cuenta, uno que coincida con la lista de malware conocido; mover a ella un archivo con riesgo cuando tú se lo pides; y devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. Nunca borra un archivo tuyo sin que lo confirmes. |

**6. Tus opciones.** Puedes apagar el filtro y cada módulo, cambiar el DNS de salida, quitar los permisos en los ajustes de Android, borrar los datos de EgtKorin o desinstalarlo. Lo que la app guarda está solo en tu móvil: el titular no lo tiene, así que no puede darte acceso a ello, corregirlo ni borrarlo. Para las consultas DNS que recibió un proveedor, dirígete a ese proveedor.

**7. Si nos escribes.** Si mandas un correo a seguridad.egt17baa@gmail.com, el responsable de esos datos es Egt17baa, seudónimo del titular del proyecto, y ese mismo buzón es su contacto.

- **Qué y para qué.** Tu dirección y lo que contenga el mensaje, para responderte y atender tu reclamación. La base es el interés legítimo en hacerlo (art. 6.1.f del RGPD).
- **Quién más lo ve.** Google, que presta el servicio de correo, y un servicio de asistente de inteligencia artificial que el responsable usa para preparar la respuesta y que puede leerlo. Ambos pueden tratar los datos fuera del Espacio Económico Europeo, con una decisión de adecuación o cláusulas contractuales tipo de la Comisión Europea.
- **Cuánto tiempo.** Mientras dure el caso y el plazo en que pueda haber reclamaciones por él.
- **Tus derechos.** Puedes pedir acceso, rectificación, supresión, oposición o limitación en ese mismo buzón. Si hay dudas razonables sobre quién escribe, se te pedirá solo lo necesario para comprobarlo. A nadie se le dan por correo datos de otra persona sin haber comprobado quién es y que tiene derecho a recibirlos.

No mandes un informe de EgtKorin ni datos de otras personas si no hace falta. Lo que escribes en GitHub es público, y GitHub lo trata según su propia política.

Si crees que se tratan tus datos de forma contraria a la ley, puedes reclamar ante la Agencia Española de Protección de Datos (www.aepd.es) o ante la autoridad de protección de datos de tu país.

**8. Menores.** EgtKorin no pide la edad ni envía a su titular datos de nadie. Lo anterior vale igual para cualquier persona.

**9. Cambios.** Si EgtKorin cambia lo que guarda o lo que envía, esta política se actualiza antes de publicar esa versión. Cada versión lleva su fecha y queda en el historial del repositorio.

**10. Contacto.** Para tus datos o una reclamación, seguridad.egt17baa@gmail.com. Para lo demás, una incidencia en https://github.com/Egt17baa/EgtKorin (es pública: no pongas datos personales).

---

# EgtKorin privacy policy

*Version of 2027-01-02. It applies to EgtKorin from version v1.0.0.*

**1. In short.** EgtKorin works on your phone. The app sends its owner no data about you: there are no accounts, analytics, crash reports or advertising. By itself, the app connects for only two things: to download EgtKorin's lists and, if you turn on the site filter, to forward, unencrypted, the DNS queries it does not block to the outgoing DNS you choose.

**2. Who is behind it.** EgtKorin is published by Egt17baa (see the [legal notice](aviso-legal.md)). As the app sends the owner no data about the people who use it, the owner does not process your personal data through it. If you write to the owner, they do receive what you tell them: point 7 explains it.

**3. What EgtKorin keeps on your phone.**

| What | What for | How long |
|---|---|---|
| Your settings | To work as you chose | Until you change them |
| Block log: the blocked site, which list, the time and, if Android tells, which app asked for it | So that you can see what was blocked and allow it | 7 days. What is older is deleted in a daily clean-up, which Android may delay a little |
| Your filter exceptions and their date | Not to block what you allowed | Until you remove them |
| App scan results: the installed apps, their version and dates, where their files are and the SHA-256 of these, the certificate of whoever signs them, the trackers found, their risk level and the reasons | To alert you and show you each app | While the app stays installed. If you uninstall it, they are deleted in a later analysis; with the app antivirus off, they are not deleted until you turn it on |
| Signs of monitoring: whether an app has access that can be used to monitor, whether it declares itself a monitoring app, whether it matches a public list of spy apps, and the reasons | To show you each app and alert you | The same as the app scan results |
| The apps you mark as trusted: their package name, the certificate of whoever signs them and the date | Not to repeat alerts about them | Until you withdraw your trust on the app's page or uninstall the app; it is then deleted in a later analysis, and with the app antivirus off it is not deleted until you turn it on. If the app is archived or hidden, or came with the phone, it is kept |
| File antimalware results (if you turn it on): path, size, dates and the numbers Android uses to identify the file, its SHA-256 and the result; and, if it is a compressed file or an app, the SHA-256 of what is inside | Not to analyse again what has not changed, and to show you the status | While the file exists; once it is gone, deleted in a later analysis. With the file antimalware off, or without access to the files, it is not deleted until you turn it on and give it that access |
| Quarantine: the set-aside copy of each file, its original name and folder, the date, the reason, its size and its SHA-256 | So that you can restore or delete it | Until you restore or delete it |
| What you restore: its path, its SHA-256, the date and the reason | Not to set aside again what you have put back | While the file exists; once it is gone, deleted in a later analysis. With the file antimalware off, or without access to the files, it is not deleted until you turn it on and give it that access |
| The downloaded lists | To compare | Until others replace them |
| Operating data: dates of the last analysis and the last update, how far an analysis had got, with the time and the attempts it has taken, when the phone was last seen charging and not in use (to choose when to look inside large files), how and when EgtKorin started the last time the phone was turned on and when Android told it so, whether the filter did not start because another VPN was connected, whether it has ever started by itself and whether you tapped “Got it” on the notice about it (to tell you if it does not start by itself, not repeat that notice and not cut off another VPN), and which alerts are pending or already shown. Which alert you were given about each app or file is deleted with its result or when the file leaves the quarantine. Notices inside the app about files that were not fully moved or restored carry their name and where they were | To carry on where it left off, tell you and not repeat alerts | Replaced by the new ones as they come; notices about files, until you see or close them; whether there was another VPN, until the filter runs or you turn it off; whether it has ever started by itself and whether you tapped “Got it”, until you clear EgtKorin's data or uninstall it |

A file you choose with “Analyse file” or share with EgtKorin is analysed once, using a temporary copy that is deleted afterwards or, if the app closes halfway, the next time you use that feature. EgtKorin does not keep the file or its result, unless it ends up in the quarantine. If you ask to move it there and that is not possible, it keeps its name and where it was until you see or close the notice. If the file is larger than 256 MB, EgtKorin reads it without making a whole copy, cannot move it to the quarantine and, if you tap “Look now”, reads it again to look at what is inside. None of the above goes into Android backups or into a transfer to another phone. Everything is deleted if you uninstall EgtKorin or clear its data in Android's settings, **including the files in the quarantine**: restore first anything you want to keep. When you restore a file, Android may write its path in its internal log, which EgtKorin cannot delete; it would go in an Android bug report if you share one.

The fact that someone looks at this is already sensitive: EgtKorin does not record whether you open the help contacts or save a report, and none of this leaves the phone.

**Reports.** If you save a report about an app, a file is created on your phone where you choose. It contains what EgtKorin could read about that app, the phone model and the Android version. EgtKorin keeps no copy and does not send it. It leaves the phone only if you share it or choose to save it in a cloud: the app or service you choose then receives it, and its policy applies. That file no longer depends on EgtKorin: it is not deleted when you uninstall it.

**4. What leaves your phone.**

- **The download of the lists.** EgtKorin downloads its lists from GitHub (github.com and its download servers), automatically and, unless you change the setting, only on Wi-Fi or another unmetered network. If you tap “Update now”, it uses whatever network you have. As with any download, GitHub sees your network's IP address and technical details of the connection. Nothing about you, your apps or your files is sent. What GitHub does with that data is governed by its own privacy policy.
- **DNS queries, if you turn on the site filter.** The filter uses Android's VPN feature only to receive DNS queries (the ones the phone makes to find each site or service); the rest of your traffic does not go through EgtKorin. While it is on, Android stops using “Private DNS: Automatic”. EgtKorin blocks on the phone the queries that are in its lists and forwards the rest, **unencrypted**, to the outgoing DNS you choose in Settings:
  - **Quad9** (the default), a service of a foundation based in Switzerland;
  - **Cloudflare**, a service of a company based in the United States;
  - **Carrier**, the DNS of the network you are connected to. If that network offers none that can be used, EgtKorin uses Quad9 and says so in Settings.

  That service receives the name of each site or service queried, together with your network's IP address, and handles it under its own privacy policy, which we recommend you read. As the queries are unencrypted, whoever controls the network you use (such as the Wi-Fi) can also see them. If you do not turn on the filter, EgtKorin does not touch your DNS queries.
- **Comparison with the list of spy apps.** The list comes with the app and is updated whole, the same for everyone, and it is compared on your phone. Nobody receives which apps you have or whether there is a match.
- **Nothing else.** The app does not send files, names, paths, SHA-256 fingerprints, results, the list of your apps or any identifier. The file analyser runs in an isolated process with no internet access. What you share or open in another app, such as a website or a call, goes out through that other app. Android may show the alerts on other devices of yours, such as a watch, if you have set it up that way.

**The checker and the camera.** EgtKorin only uses the camera when you tap “Scan QR code” and while you see the capture screen. What the camera sees is used in memory to read the code; it is not stored or sent. The checker for links, messages and QR codes works on the phone: it does not open the link or look it up on the internet, and it does not store or send what you check.

**5. Permissions it asks for, and why.**

| Permission | What for |
|---|---|
| Internet and network state | To download the lists (only on Wi-Fi or another unmetered network, if you choose so) and to forward the filter's DNS queries. |
| VPN (asked when you turn on the filter) | To receive only the phone's DNS queries. |
| Notifications | To alert you to a match or a risk and to show that the filter, the watching or an analysis is running. If a file matches known malware, the notification gives its name and folder; those about a file with a risk and those about apps do not say which one it is. |
| Foreground service, keeping the phone awake and start at boot | To keep the filter and the watching running, also after the phone restarts, and to finish analyses and updates. |
| See all installed apps | To analyse the phone's apps. The list does not leave the phone. |
| Request app uninstall | To open Android's uninstall dialog when you ask. Nothing is uninstalled unless you confirm there. |
| Camera (asked when you tap “Scan QR code”) | To read a QR code. What the camera sees is not stored or sent. |
| All files access (only if you turn on the file antimalware) | To read your files; to move to the quarantine, by itself, one that matches the known-malware list; to move a risky file there when you ask it to; and to put back in its folder what you restore of what it moved from your folders. It never deletes a file of yours without your confirmation. |

**6. Your choices.** You can turn off the filter and each module, change the outgoing DNS, withdraw the permissions in Android's settings, clear EgtKorin's data or uninstall it. What the app keeps is only on your phone: the owner does not have it, so the owner cannot give you access to it, correct it or delete it. For the DNS queries a provider received, contact that provider.

**7. If you write to us.** If you send an email to seguridad.egt17baa@gmail.com, the controller of that data is Egt17baa, the pseudonym of the project's owner, and that same mailbox is their contact.

- **What and why.** Your address and whatever the message contains, to answer you and deal with your complaint. The basis is the legitimate interest in doing so (Article 6(1)(f) GDPR).
- **Who else sees it.** Google, which provides the email service, and an artificial intelligence assistant service that the controller uses to prepare the reply and that may read it. Both may process the data outside the European Economic Area, under an adequacy decision or the European Commission's standard contractual clauses.
- **How long.** While the case lasts and for the period in which claims about it may be made.
- **Your rights.** You can ask for access, rectification, erasure, objection or restriction at that same mailbox. If there are reasonable doubts about who is writing, you will be asked only for what is needed to check it. Nobody is given another person's data by email without checking who they are and that they are entitled to receive it.

Do not send an EgtKorin report or other people's data unless it is necessary. What you write on GitHub is public, and GitHub processes it under its own policy.

If you think your data is processed unlawfully, you can complain to the Spanish Data Protection Agency (www.aepd.es) or to the data protection authority of your country.

**8. Children.** EgtKorin does not ask for anyone's age or send its owner anyone's data. The above applies equally to everyone.

**9. Changes.** If EgtKorin changes what it keeps or sends, this policy is updated before that version is published. Each version carries its date and stays in the repository's history.

**10. Contact.** For your data or a complaint, seguridad.egt17baa@gmail.com. For anything else, an issue at https://github.com/Egt17baa/EgtKorin (issues are public: do not include personal data).
