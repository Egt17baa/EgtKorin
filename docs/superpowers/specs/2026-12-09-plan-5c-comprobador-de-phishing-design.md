# Plan 5c — Comprobador de enlaces, mensajes y QR · Documento de diseño

Fecha: 2026-12-09. Autoridad superior: `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`
(en adelante «la spec v1»), en especial §8.3 (filtro DNS y antiphishing) y §5 (fuentes de datos).
Este documento añade una función a la v1 y no contradice la spec salvo donde lo dice expresamente.

## 1. Intención y porqué

Hoy el antiphishing de EgtKorin (Plan 4) solo actúa cuando el móvil ya intenta abrir una web: el
filtro DNS bloquea el dominio si está en una lista. No hay forma de **preguntar antes de pulsar**.

El usuario decidió (2026-12-09) que la v1 tenga un **comprobador**. Con él, cualquiera puede pegar,
escribir o compartir un enlace o un mensaje del que duda, elegir la foto o la captura de un QR
sospechoso o **escanear el QR con la cámara** (enmienda del 2026-12-20, abajo). EgtKorin lo analiza
**dentro del móvil**, con las fuentes del proyecto, y dice qué nivel de peligro ve y por qué.

**Enmienda del 2026-12-20 (decisión del titular del 2026-12-20; dictamen del director `decisions-7.md` §87;
enmienda 71 del plan).** El titular cambia la decisión del 2026-12-09 sobre la cámara y aprueba la dependencia que
eso necesita; sus palabras están en el §10. Desde ahora el comprobador lee también un QR **con la cámara en directo**, y pide el permiso de cámara **solo
cuando el usuario toca «Escanear QR»**. La lectura desde una foto o una captura sigue igual. Cómo se hace, en
qué proceso y con qué pruebas está en el §13.5. Lo que este documento decía antes se conserva donde se cambia,
con la fecha.

El usuario pide tres cosas:

- que sea **lo más seguro posible**;
- que tenga un **límite honesto**: nunca prometer más de lo que sabe;
- que quede preparado para que, más adelante, se le puedan añadir **otros analizadores** sin
  rehacerlo.

Siguen valiendo sus dos condiciones de siempre: que **no falle** y que **no le demanden**.

## 2. Objetivos

1. **Entradas**:
   - pegar o escribir texto (un enlace o un mensaje entero);
   - **compartir** texto o un enlace desde otra app a EgtKorin;
   - **«Comprobar con EgtKorin»** en el menú del sistema que aparece al seleccionar texto;
   - elegir **una imagen** (foto o captura) que contenga un QR, con el selector del sistema;
   - **escanear un QR con la cámara** en directo, con el permiso pedido solo al tocar «Escanear QR»
     (enmienda del 2026-12-20, §13.5).
2. **Extracción**: sacar del texto los enlaces y dominios, hasta **20** por comprobación. Si hay
   más, se dice que se han analizado los 20 primeros.
3. **Análisis local**, sin red y **sin abrir nunca el enlace**:
   - **Coincidencia con lista**: el dominio está en las listas de categoría phishing o malware que
     ya usa el filtro DNS, con las mismas reglas de coincidencia que el filtro (§11 bis.2).
     Resultado: **Peligro**.
   - **Señales de engaño**. Resultado: **Precaución**, y nunca «es phishing». Son:
     - letras que se confunden entre sí o mezcla de alfabetos (por ejemplo «pаypal» con una «а»
       cirílica);
     - punycode («xn--»);
     - una IP en lugar de un nombre;
     - una «@» antes del dominio (usuario falso en la dirección);
     - un acortador de enlaces;
     - un alojamiento gratuito o un DNS dinámico muy usado en estafas;
     - el nombre de una marca conocida metido en un dominio que no es suyo;
     - puertos raros;
     - una dirección muy larga o con muchos subdominios;
     - `http` sin cifrar;
     - esquemas peligrosos (`javascript:`, `data:`, `intent:`, `file:`);
     - **señales del mensaje** (enmienda del 2026-12-20, §10; dictamen del director §93), que leen el texto entero
       y se ponen en un enlace concreto:
       - el mensaje nombra una marca conocida y el enlace no va a un dominio oficial de una marca que nombra, y
         además la marca abre el mensaje (como remitente), o el enlace es un acortador, un alojamiento o un sitio
         de contenido de usuario, o el mensaje pide una de las cuatro cosas de abajo
         (`brand_named_elsewhere`); un artículo que nombra una marca y enlaza a un periódico no da nada;
       - el nombre de una marca en la ruta de un acortador, un alojamiento o un sitio de contenido de usuario,
         también con letras repetidas o confundibles (`brand_in_path`); nunca en otros sitios;
       - el mensaje pide una de **cuatro** cosas, en español, con un enlace que no es de una marca que nombra: un
         paquete con una incidencia, una cuenta o tarjeta bloqueada, un dinero pendiente (multa, deuda,
         reembolso) o una tarjeta sanitaria que caduca (`asks_action`); nunca sin enlace, y las palabras de
         urgencia solas no son señal.
       **Ninguna heurística ni combinación de heurísticas da «Peligro»**: una tienda que escribe «tu pedido lo trae
       <paquetería>» con un enlace acortado tiene la misma forma que la estafa. Lo que cambia es que el resultado dice el
       patrón en palabras, primero, y nunca «Sin coincidencias» para esta forma.
   - **QR que no es un enlace** (red wifi, contacto, pago, SMS, teléfono o texto): se dice qué es,
     se analizan los enlaces que contenga y se marcan las señales raras. Por ejemplo, un wifi
     abierto, o un SMS o una llamada a un número de tarificación especial si se puede saber sin
     red.
4. **Resultado**:
   - tres niveles: **Peligro**, **Precaución** y **Sin coincidencias**;
   - cada señal explicada en palabras sencillas;
   - el dominio real resaltado, para que se vea a dónde lleva de verdad el enlace.
5. **Límite honesto**, siempre visible junto al resultado. El texto definitivo lo fija el
   abogado; la idea es: «EgtKorin solo conoce estafas ya denunciadas en sus listas y unas señales
   de engaño. Un enlace nuevo puede ser peligroso aunque aquí no aparezca».
6. **Extensible**: el motor organiza el análisis como **analizadores** que devuelven señales, y
   un agregador que decide el nivel. Un analizador futuro se añade sin tocar los demás (§7).

## 3. No objetivos

- **No abre, no visita y no descarga** el enlace, ni siquiera para seguir una redirección. Un
  acortador queda como «Precaución: no se puede ver a dónde lleva sin abrirlo».
- **No consulta servicios externos** (Safe Browsing, VirusTotal, etc.): telemetría cero.
- **Solo estas cuatro peticiones**: no juzga el tono de un mensaje más allá de las cuatro del §2.3 (un paquete con
  una incidencia, una cuenta o tarjeta bloqueada, un dinero pendiente, una tarjeta sanitaria que caduca), siempre con
  un enlace; las palabras de urgencia solas («urgente», «último aviso») no son señal. *Hasta el 2026-12-20 decía: «No
  juzga el tono de un mensaje («urgente», «tu cuenta se bloqueará»). Con reglas sencillas daría falsos avisos. Queda
  para un analizador futuro». Lo cambió la orden del titular del 2026-12-20 (§10; dictamen del director §93).*
- **No usa la cámara por su cuenta**: la cámara se abre solo cuando el usuario toca «Escanear QR», solo para
  leer ese QR y solo mientras se ve la pantalla de captura; nunca en segundo plano (§13.5). *Hasta el 2026-12-20
  decía: «No lee la cámara en directo: el usuario eligió (2026-12-09) leer el QR solo desde una foto o una captura,
  sin permiso de cámara». Lo cambió la decisión del titular del 2026-12-20 (§10).*
- **No lee notificaciones, SMS ni correos** por su cuenta: solo analiza lo que el usuario le da.
- No bloquea nada por sí mismo. El bloqueo sigue siendo cosa del filtro DNS.

## 4. Anti-objetivos (fracaso aunque «funcione»)

- Decir «seguro», «limpio» o «sin peligro». El tercer nivel se llama **«Sin coincidencias»**, y
  siempre va con el límite honesto.
- Llamar «phishing», «estafa» o «fraude» a un dominio concreto por una heurística. Solo una
  coincidencia con una lista de phishing da **Peligro**, y se presenta como «coincide con una
  lista de phishing denunciado», no como una afirmación propia. Lo revisa el abogado, igual que
  «Coincidencia con malware conocido» en el Plan 5a.
- Afirmar que una marca está implicada. La señal de marca dice «el dominio contiene el nombre de
  una marca conocida pero no es uno de sus dominios conocidos».
- Guardar lo analizado: no hay historial, ni copia del texto, ni de la imagen, ni de lo que ve la cámara.
- Ofrecer un botón «Abrir enlace».
- Que un texto o una imagen hostiles cuelguen la app, agoten la memoria o tarden sin límite.
- Pedir permisos nuevos peligrosos más allá de la cámara, que se pide solo al tocar «Escanear QR» (§13.5): ni
  almacenamiento ni internet nuevo para esto. Que un fallo de la cámara o de su biblioteca tire el filtro DNS o la
  vigilancia en tiempo real.

  **Enmienda del 2026-12-20** (decisión del titular del 2026-12-20, §10). *Hasta ese día este punto decía: «Pedir permisos nuevos peligrosos: no hay cámara, ni almacenamiento, ni
  internet nuevo para esto».*

## 5. Seguridad («lo más seguro posible»)

- **Todo el análisis de datos hostiles vive en el motor Rust**, que ya tiene límites, pruebas y
  fuzzing:
  - análisis de URL;
  - IDN/punycode;
  - confusables;
  - extracción de enlaces;
  - análisis del contenido del QR, una vez leído.

  Las únicas excepciones son **leer el QR de la imagen**, que hace ZXing (Java, Apache-2.0), elegida
  por el usuario (§10), y, desde el 2026-12-20, **leer el QR de la cámara**, que hace la misma ZXing a
  través de `zxing-android-embedded` en un proceso propio (§13.5). Lo que ZXing devuelve, por las dos
  vías, se trata como texto no fiable y pasa por el motor como cualquier otra entrada. Fuera de eso,
  Kotlin solo mueve bytes y pinta el resultado.
- **Límites duros**, que el motor comprueba aunque Kotlin ya los aplique:
  - texto de entrada: como mucho 64 KiB;
  - como mucho 20 enlaces;
  - cada enlace: como mucho 4 KiB;
  - cada etiqueta de dominio: como mucho 63 bytes, y el nombre como mucho 253;
  - imagen: se reduce a como mucho 2048 × 2048 píxeles en la propia lectura, **antes** de pasar a
    ZXing;
  - contenido del QR: como mucho 4 KiB;
  - tiempo máximo por comprobación.

  Superar un límite da un error explicado, nunca un cuelgue.
- **La imagen la decodifica Android** con los códecs del sistema, reduciendo el tamaño en la propia
  lectura. Después, ZXing lee el QR:
  - en un hilo de fondo, con tiempo máximo;
  - capturando cualquier excepción o falta de memoria, que se muestra como «No se ha podido leer
    el QR», nunca como un cierre de la app;
  - sin ninguna opción de ZXing que haga red o abra el contenido.
  Las pruebas de la parte Android incluyen imágenes hostiles: enormes, truncadas, que no son
  imágenes y QR con contenido de más de 4 KiB.
- **Entradas exportadas**: la actividad que recibe «compartir» y «Comprobar con EgtKorin» trata
  todo como no fiable. Además:
  - no ejecuta ninguna acción automática;
  - no acepta URIs de archivo salvo imágenes por `content://` con permiso temporal;
  - no reenvía intents;
  - solo muestra el resultado.
- **Sin persistencia**: lo analizado vive en memoria mientras la pantalla está abierta. Nada va a
  Room, a los registros ni a los informes de fallos. El texto nunca se escribe en el log.
- **Fuzzing** de cada analizador nuevo del motor (extracción, URL, IDN, confusables y contenido del
  QR), que entran en el fuzz largo de la CI.
- Auditorías como en el Plan 5a: Rust, seguridad Android, dependencias y legal.

## 6. Fuentes de datos

- **Listas de phishing y malware**: las ya aprobadas del filtro DNS. Hay que usar **solo** las de
  esas categorías. Un dominio de anuncios o de rastreo no es phishing.
- **Fuentes nuevas** (dominios de phishing, acortadores, alojamientos gratuitos, confusables y
  dominios legítimos de marcas): hay una búsqueda exhaustiva en curso (2026-12-09). Cada una pasa
  por el abogado y por el registro `docs/legal/fuentes-de-datos.md` con los mismos criterios de
  siempre: las licencias del §5 del diseño v1 (MIT, Apache-2.0, BSD, ISC, CC-BY-4.0, CC0, Unlicense o
  dominio público; ampliación del 2026-12-10), y, ante la duda,
  se rechaza.
- **Fuentes aprobadas por el usuario el 2026-12-10** (dictamen
  `docs/legal/dictamenes/2026-12-10-revision-fuentes-por-licencia.md`, con sus condiciones): ShadowWhisperer
  UrlShortener, Dynamic y Free (solo «Precaución», y Dynamic y Free solo para subdominios); el subconjunto propio y
  reciente de Emerging Threats `emerging-phishing.rules` (lista de phishing, «Peligro»); Wikidata P856 solo como
  ayuda para escribir la lista propia de marcas.
- Las listas que sean de «Precaución» (acortadores, alojamientos gratuitos, marcas) **no se
  añaden al bloqueo DNS**. Solo alimentan señales del comprobador.
- Si una fuente no se aprueba, la señal correspondiente se omite, o se cubre con una lista propia
  pequeña escrita por el proyecto (por ejemplo, los acortadores más comunes) si el abogado lo da
  por bueno.

## 7. Arquitectura

### Rust (`korin-core`)

- Módulo nuevo `check`:
  - `extract`: enlaces y dominios del texto;
  - `url`: análisis acotado y normalización IDN;
  - `signals`: un analizador por familia de señales;
  - `qr`: clasificación y análisis del contenido ya leído (URL, wifi, contacto, SMS, teléfono,
    texto);
  - `verdict`: el agregador.
- **Contrato de analizador**: cada analizador recibe la entrada ya normalizada y devuelve una
  lista de **señales**. Cada señal lleva un tipo, una gravedad (`Danger` o `Caution`), el
  fragmento afectado y una clave de texto. El agregador decide el nivel:
  - cualquier `Danger` da **Peligro**;
  - si no hay `Danger`, cualquier `Caution` da **Precaución**;
  - si no hay ninguna señal, **Sin coincidencias**.

  Así, un analizador nuevo solo tiene que devolver señales.
- **Reutiliza** el `DomainSet` del filtro para la búsqueda por dominio y por dominio padre.
- **JNI**: una entrada para texto y otra para el contenido de un QR ya leído. Las dos devuelven un
  resultado serializado, con el mismo patrón y el mismo tipo de error que el escáner del Plan 5a.

### Kotlin

- **Pantalla «Comprobar enlace, mensaje o QR»** dentro del módulo Antiphishing, con:
  - campo de texto;
  - «Pegar»;
  - «Elegir imagen con QR»;
  - «Escanear QR», solo si el móvil tiene cámara (enmienda del 2026-12-20, §13.5);
  - resultado con nivel, motivos, dominio real y límite honesto.
- Actividad de entrada para `ACTION_SEND` (`text/plain` e `image/*`) y `ACTION_PROCESS_TEXT`.
- Selector de imágenes del sistema (Photo Picker), sin permisos.
- Actividad de captura de la cámara, no exportada, en su propio proceso `:scan` (§13.5).
- Textos en español y en inglés, revisados por el abogado.

## 8. Restricciones

- **Dependencias**: las directas solo pueden ser Apache-2.0 o MIT. Aprobadas por el usuario
  (2026-12-09):
  - **ZXing** `com.google.zxing:core` (Apache-2.0), para leer el QR de la imagen. Va con la versión
    fijada y en la vigilancia de vulnerabilidades. Para la imagen solo se usa el módulo `core`, sin la
    app de ZXing; la cámara va por la dependencia siguiente, nunca en el proceso aislado.
  - El crate **`idna`** (MIT o Apache-2.0, de servo/rust-url), para IDNA/UTS-46. Sus dependencias
    indirectas con licencia Unicode-3.0 están permitidas como indirectas; `cargo-deny` lo comprueba.

  Aprobada por el titular el 2026-12-20 (decisión del titular del 2026-12-20, §10):
  - **`com.journeyapps:zxing-android-embedded` 4.3.0** (Apache-2.0), para leer el QR con la cámara (§13.5). Es la
    última versión publicada (2021-10-25) y OSV no le conoce vulnerabilidades (comprobado el 2026-12-20). Va fijada
    por hash; su `com.google.zxing:core` transitivo (3.4.1) se fuerza a la versión fijada de ZXing de arriba, y las
    dos entran en la vigilancia de vulnerabilidades. Riesgo dicho tal cual: la biblioteca no tiene versiones nuevas
    desde 2021.

  *Hasta el 2026-12-20 el primer punto decía «sin la app de ZXing y sin dependencias de cámara».*

  Cualquier otra dependencia nueva necesita la aprobación del usuario.
- **Datos**: se aplican los criterios de `docs/legal/fuentes-de-datos.md`.
- **Un solo permiso nuevo, la cámara** (decisión del titular del 2026-12-20, §10): se pide al tocar «Escanear QR» y lo usa solo el proceso `:scan`
  (§13.5); nada de almacenamiento ni de red nueva. *Hasta ese día decía «Sin permisos nuevos».*
- No debe cambiar el comportamiento del filtro DNS.
- Commits sin líneas de atribución. Los commits ya subidos no se tocan.

## 9. Enfoques considerados

- **Dónde vive la función**:
  1. dentro del módulo Antiphishing más las entradas del sistema (compartir y selección de texto);
     es lo **elegido** (mi decisión);
  2. un módulo aparte «Comprobador» en la pantalla de inicio: más visible, pero duplica el
     concepto de antiphishing;
  3. solo como entrada de compartir, sin pantalla propia: no sirve para escribir o pegar.
- **Lectura del QR**:
  1. desde una foto o una captura, sin permisos; fue lo **elegido por el usuario** el 2026-12-09, y sigue;
  2. también con la cámara en directo: más cómodo, pero añade el permiso de cámara. **Elegido por el titular el
     2026-12-20**, además de la opción 1 (decisión del titular del 2026-12-20, §10). El coste del permiso se acota con un proceso propio y una sola puerta (§13.5).
- **Dónde se lee el QR de la cámara** (dictamen del director, `decisions-7.md` §87.1):
  1. en el proceso aislado `:analyzer`: no puede, un proceso aislado no tiene permisos, así que no tiene cámara; y
     el motivo por el que las imágenes van allí (un fichero hostil que leen los códecs nativos del sistema) no vale
     para los fotogramas de la cámara, que son luminancia en bruto de la propia cámara, leída por ZXing (Java);
  2. en el proceso principal: descartado, porque allí viven el filtro DNS y la vigilancia en tiempo real, y un
     cierre, un cuelgue o una falta de memoria de una biblioteca de cámara de 2021 no puede tirar la protección;
  3. en un proceso propio, `:scan`, que solo contiene la actividad de captura y devuelve un texto: **elegido**.
- **Dónde se analiza**:
  1. en el motor Rust; es lo **elegido**, porque es lo más seguro: el código tiene límites y
     fuzzing, y se reutiliza el `DomainSet`;
  2. en Kotlin: más rápido de hacer, pero analiza datos hostiles fuera del motor probado y
     duplica la búsqueda.
- **Decodificador de QR**:
  1. ZXing en Java (Apache-2.0): muy probado y mejor con fotos; queda fuera del fuzzing del motor,
     pero Java no tiene fallos de memoria y se acota con límites. Es lo **elegido por el usuario**.
  2. `rqrr` en Rust: se puede fuzzear, pero su licencia incluye ISC, que en una dependencia
     directa necesita una excepción, y lee peor las fotos.

## 10. Decidido por el usuario (2026-12-09)

- El comprobador entra en la **v1**, antes del PR a main.
- Tiene que ser lo más seguro posible y con un límite honesto.
- QR por foto o captura. *El 2026-12-09 decía: «QR **solo por foto o captura**, sin cámara en directo («en
  principio»)». Lo cambió el titular el 2026-12-20 (abajo).*
- Debe quedar preparado para otros analizadores más adelante.
- Búsqueda exhaustiva de más listas de phishing que cuadren con el proyecto.
- Aprobó el resumen de entradas, análisis, resultado y privacidad («Está bien»).
- Lector de QR: **ZXing**.
- Aprueba el crate **`idna`**.
- **Confusables**: excepción nominativa Unicode-3.0 **solo** para la tabla oficial
  `confusables.txt` del Consorcio Unicode, revisada por el abogado y anotada en
  `docs/legal/fuentes-de-datos.md`. Hay que copiar el aviso de licencia y fijar la versión.

**Decidido por el titular el 2026-12-20** (enmienda; el detalle en el §13.5), literal:
- Decisión del titular del 2026-12-20, leer el QR con la cámara pidiendo permiso al usuario: el QR también se lee con la cámara en
  directo, y el permiso se pide solo al tocar «Escanear QR»; si se niega, se elige una imagen;
- «Sí, añádela»: aprueba la dependencia `com.journeyapps:zxing-android-embedded`;
- «La última versión de zxing-android-embedded sin vulnerabilidades»: la 4.3.0, la última publicada, sin
  vulnerabilidades conocidas en OSV el 2026-12-20, con su `core` forzado a la versión fijada de ZXing.

**Orden del titular del 2026-12-20 sobre las estafas por SMS** (enmienda; dictámenes del director `decisions-7.md`
§93 y §95), citada solo en esta parte: «tenemos que estar preparados para el phishing y las estafas más que nunca,
total prioridad en eso por favor». La redacción de su ejemplo, un SMS que empieza por el nombre de una paquetería,
pide actualizar los datos de una entrega y enlaza a un acortador, es la prueba de oro del plan, con marcas y
acortadores inventados o tomados de los datos (ningún fichero escribe el nombre de una entidad real dentro de un
mensaje de estafa fabricado; la dirección real no se escribe en ningún fichero). Resultado: las tres señales del mensaje del §2.3, siempre «Precaución», y el §3 dice «solo estas
cuatro peticiones».

## 11. Decisiones mías (revisables)

- Ubicación dentro de Antiphishing, más «compartir» y «Comprobar con EgtKorin».
- Límite de 20 enlaces y el resto de límites del §5.
- Nombre del tercer nivel: «Sin coincidencias».
- Sin historial.
- Orden de trabajo: Plan 5a, luego 5b, luego **5c (este)**, luego Plan 6 y, al final, el PR a
  main.

## 11 bis. Precisiones tras la comprobación del constructor (2026-12-09)

Decisiones mías, revisables:

1. **El 5b va antes que el 5c.** El 5c se apoya en lo que deje el 5b:
   - en su actividad de recepción de «Compartir con EgtKorin»;
   - en su tipo de error JNI, que sustituye al de los prefijos de texto, como dice
     `docs/superpowers/plans/2026-12-09-pendientes-plan-5a.md`.

   Hay **un solo** destino de «compartir». Cuando lo que llega es una imagen, la pantalla pregunta
   qué hacer con ella: «Analizar el archivo» (5b) o «Leer el QR» (5c). El texto va directo al
   comprobador.
2. **Dominio padre: se mantiene el comportamiento del filtro DNS.** El comprobador usa
   `DomainSet::matches_normalized` tal cual:
   - las entradas exactas coinciden solo con el dominio exacto;
   - las de sufijo coinciden también con sus subdominios.

   Así, el comprobador y el filtro nunca se contradicen, y no se dice **Peligro** de un subdominio
   ajeno de un alojamiento compartido. Esto corrige el §2.3, donde decía «o uno de sus dominios
   padre»: ahora es «según las reglas de coincidencia del filtro DNS».
3. **Peligro sin «Permitir»; con el cauce de rectificación.** El comprobador no bloquea nada, así
   que «Permitir» no tiene sentido en él y no toca la lista de permitidos del filtro.
   - **Peligro** dice «figura en la lista X» y ofrece el cauce de rectificación del §4.7 del
     antivirus de apps, adaptado a dominios.
   - Si el usuario ya permitió ese dominio en el filtro, se dice también, sin cambiar el nivel:
     «Tú permitiste este dominio en el filtro».
   - Si el antiphishing está apagado, el comprobador **funciona igual**, porque usa las listas
     instaladas.

   El abogado confirma que esto cumple las condiciones de las fuentes del §7 de
   `fuentes-de-datos.md`.
4. **Cómo llegan las listas de «Precaución».**
   - Se decide cuando termine la búsqueda de fuentes y opine el abogado.
   - Por defecto, las listas escritas por el proyecto van dentro de la app y se actualizan con
     cada versión.
   - Una fuente de terceros que exija poder retirarla irá por el canal firmado diario, como un tipo
     de lista nuevo. Esa opción implica:
     - cambios en el manifiesto;
     - cambios en la CI;
     - cambios en la instantánea incluida;
     - y que las versiones antiguas de la app ignoren el tipo nuevo sin fallar.
5. **Lista de marcas:**
   - la escribe y la mantiene el proyecto, bajo licencia Apache-2.0;
   - es pequeña: los bancos y servicios más suplantados en España, más los globales (correo,
     paquetería, redes sociales, tiendas);
   - contiene solo nombres de dominio oficiales;
   - la revisa el abogado.
6. **Calidad del QR:** las capturas de pantalla se leen de forma fiable; las fotos, «lo mejor
   posible». Si no se lee, se explica cómo hacer una foto mejor.

## 12. Queda para quien construye

- La lista exacta de señales y su gravedad, dentro de lo dicho en el §2.
- Cómo se empaqueta la tabla `confusables.txt` (en el motor, en tiempo de compilación, o como
  dato), dentro de la excepción del §10.
- El formato del resultado por JNI.
- El diseño visual de la pantalla, siguiendo el tema Aurora y el cristal ya existentes.

## 13. Ampliación (decisiones del usuario del 2026-12-11 y del 2026-12-17)

El Plan 5c pasa a ser «comprobador + ampliación de fuentes».

### 13.1 Fuentes nuevas aprobadas (2026-12-11)

El usuario aprobó trece fuentes, cada una con las condiciones del dictamen de ampliación (hoy en el espacio de
trabajo del Plan 5b; se copia a `docs/legal/dictamenes/` antes de cerrar ese plan): Echap ampliado, NetAPI,
uBlock badware, ScamSniffer, EasyList y EasyPrivacy (solo dominios; se levanta su exclusión), NoTrack, jcoscia
evasive-ads, las listas propias de AdGuard (Base, Móvil, Español y Spyware; solo datos), Perflyst Smart TV,
Zscaler, la Public Suffix List y la lista de acortadores de PeterDaveHello. Antes hacen falta el sistema de
listas con licencia por lista, la oferta de código fuente para las listas GPL y CC-BY-SA, y los lectores de los
formatos nuevos.

### 13.2 Vigilancia automática de licencias de las fuentes (2026-12-17)

Petición del usuario: saber, sin depender de la revisión semestral a mano, si una fuente cambia su licencia o
sus condiciones.

- Una comprobación semanal en la CI guarda la huella SHA-256 de los documentos que fundan la licencia de cada
  fuente de `data/sources.json` (su `LICENSE`, el párrafo de licencia y de procedencia de su README, o su página
  de condiciones), anotados por fuente en el registro.
- Si una huella cambia o el documento desaparece:
  - se abre una incidencia en el repositorio (le llega al titular por correo si sigue el repositorio en GitHub);
  - la publicación de **esa** lista se detiene (falla cerrada) hasta que el abogado la revise y se actualice la
    huella guardada con su visto bueno.
- Un fallo de red no cuenta como cambio: reintenta y, si sigue fallando, avisa sin detener nada.
- Sin dependencias nuevas; acciones fijadas por SHA y permisos mínimos (`issues: write` solo en ese trabajo).
- No sustituye la revisión semestral, que sigue: la comprobación solo detecta cambios en lo que mira.
- Se documenta en el registro de fuentes y en el README cómo recibir los avisos (seguir el repositorio).

### 13.3 Unit 42 (2026-12-17)

- La ficha de `unit42-timely-threat-intel` en `docs/legal/fuentes-de-datos.md` dice «rechazada (GPL)». Ese motivo
  ya no vale tras el paso a GPL-3.0-only; se corrige para dar el motivo vigente del dictamen de ampliación
  (§3.10): calidad, binarios legítimos y posibles datos personales.
- Toda fuente GPL-3.0 es admisible por licencia, pero entra solo fuente por fuente, con el visto bueno del
  abogado y del usuario, mirando además la procedencia, los falsos positivos contra programas legítimos y los
  datos personales.
- Opcional en este plan: un nuevo dictamen sobre Unit 42 limitado a los indicadores marcados claramente como
  maliciosos, con revisión a mano y sin programas legítimos. Solo entra con la aprobación del usuario.

### 13.4 Limpieza del enlace antes de abrirlo (decisión del usuario del 2026-12-18)

El usuario aprobó la propuesta «sanitizador pre-clic» en tres partes:

1. **En este plan: limpiar el enlace.** Un analizador más (§2.6), local, sin red y sin abrir el enlace:
   - quita del enlace los parámetros de rastreo (`utm_*`, `fbclid`, `gclid` y similares);
   - el dominio real sigue resaltado (§2.4);
   - un botón **«Copiar enlace limpio»** copia la versión sin rastreadores. No es un botón «Abrir enlace»
     (§4 sigue en pie), y el enlace limpio no cambia el nivel del resultado: limpiar no es «seguro».
   - La lista de parámetros es **propia** (en `data/`, Apache-2.0). Usar una lista ajena (por ejemplo
     ClearURLs, LGPL-3.0, o el filtro de URL de AdGuard, GPL-3.0) necesita el visto bueno del abogado y del
     usuario, como cualquier fuente nueva.
   - Límites, para que una entrada hostil no cuelgue la app (§4): la misma longitud máxima y el mismo tope de
     enlaces del resto del análisis. Un enlace que no se pueda leer bien no se «limpia»: se dice que no se ha
     podido limpiar.
   - Los textos nuevos los revisa el abogado.
2. **Plan 6 o V2, decisión aparte del usuario:** que EgtKorin se ofrezca para abrir enlaces («Abrir con
   EgtKorin»), los compruebe y los pase al navegador. Cambia el «no abre» de este plan, así que no entra
   sin una decisión nueva. Descartado del todo: vigilar los toques en otras apps con el servicio de
   accesibilidad (es lo que hacen las apps espía).
3. **V3:** una IA que juzgue el enlace. Lo que diga cuenta como «desconocido», nunca como positivo, y nunca
   visita el enlace.

### 13.5 Lectura del QR con la cámara (decisión del titular del 2026-12-20; dictamen del director `decisions-7.md` §87)

Decisión del titular del 2026-12-20 (sus palabras, en el §10): el QR también se lee con la cámara, con el permiso
pedido al usuario, y con la dependencia `zxing-android-embedded` en su última versión sin vulnerabilidades conocidas.
Cambia la decisión del 2026-12-09 (§3, §4, §8, §9, §10).

**Dónde.** La lectura en directo vive en un proceso propio, `:scan`: un proceso ordinario de la app (mismo
usuario de Android, así que tiene el permiso de cámara) que contiene **solo** la actividad de captura y devuelve
**un solo texto** por el resultado de la actividad. Ni el proceso aislado `:analyzer` (no tiene permisos y en él
siguen las imágenes) ni el proceso principal (filtro DNS y vigilancia en tiempo real) tocan la cámara. Si la
biblioteca no puede funcionar así, se vuelve al director; quien implementa no la pasa al proceso principal por su
cuenta.

**Lo que tiene que cumplir** (cada punto con su prueba, en el plan):

1. **Solo el proceso principal construye la app**, dicho en positivo (nombre del proceso = nombre del paquete):
   `:scan` no abre ninguna base de datos ni arranca ninguna pasada, trabajo, actualizador o servicio.
2. **Matar `:scan` a mitad de una lectura** deja el filtro y la vigilancia en marcha, y la pantalla sin resultado.
3. **Una sola puerta estrecha:** una interfaz propia (`LiveQrScan`) con seis resultados posibles (texto leído,
   cancelado, sin permiso, sin cámara, error de cámara, demasiado grande); la biblioteca solo se importa en su
   paquete, para poder cambiarla. La actividad de captura **no está exportada** y solo la arranca el toque en el
   botón de la pantalla, nunca un «compartir» ni «Comprobar con EgtKorin».
4. **Lo leído es texto no fiable y nada más:** como mucho 4 096 bytes UTF-8 (el límite de la vía de la imagen,
   comprobado otra vez en el proceso principal; más es «demasiado grande», nunca un texto recortado), y después la
   misma entrada al motor, el mismo análisis del contenido del QR y la misma pantalla de resultado. No se abre, no se
   une a una red y no se llama a nada. El resultado siempre enseña el contenido leído.
5. **Invariante 1:** cancelar, no tener permiso, no tener cámara, un error de cámara y un contenido demasiado
   grande dan «no se ha leído», nunca un resultado y nunca algo que se lea como «Sin coincidencias».
6. **La misma lectura que la de la imagen:** solo `QR_CODE`; códigos normales **e** invertidos; una prueba de
   paridad da los mismos códigos fabricados a las dos vías. Solo se decodifica dentro del recuadro.
   **Límite aceptado:** con dos códigos dentro del recuadro la cámara lee uno; la vía de la imagen dice «varios».
7. **No se guarda nada:** sin pitido, sin imagen del código guardada, ningún fotograma escrito ni enviado, sin
   servicio en primer plano de tipo cámara; la cámara vive solo mientras se ve la pantalla de captura.
8. **El permiso, según la decisión del titular del 2026-12-20:** se pide al tocar, desde la pantalla del proceso principal, con los textos
   propios de la app; el botón solo existe si el móvil tiene cámara (`android.hardware.camera.any`, no obligatoria);
   si se niega, se niega para siempre o la cámara falla, la pantalla lo dice y ofrece elegir una imagen.
9. **La vía de la imagen no cambia:** sigue solo en `:analyzer` y nunca se decodifica en otro sitio.

**La dependencia.** `com.journeyapps:zxing-android-embedded` **4.3.0**, fijada por hash; su
`com.google.zxing:core` transitivo (3.4.1) se fuerza a la versión fijada por C4 (3.5.4; la 3.6.0 solo por la regla
de C4), y la pareja la prueba la prueba de paridad. **Antes de escribir código**, una comprobación previa con
informe al director: qué dependencias resuelve de verdad (lo que no sea `core` ni un `androidx.*` que ya esté se
para y va al director: el titular aprobó esta pieza, no otras); el manifiesto de la biblioteca (el manifiesto
final gana **solo** el permiso de cámara, `uses-feature` todos no obligatorios y una actividad, en `:scan`, no
exportada; lo demás se quita); ninguna biblioteca nativa (páginas de 16 KB); su licencia y su aviso (Apache-2.0: los
textos de licencias de terceros, la pantalla «Licencias» y `NOTICE`). Las dos piezas entran en la vigilancia de
vulnerabilidades, y la puerta de la V1 vuelve a mirar OSV para las dos en la cabeza de la V1.

**Qué lo prueba y qué no.** El emulador prueba el permiso concedido, negado y negado para siempre, el móvil sin
cámara, que la actividad corre en `:scan` y la muerte del punto 2. La decodificación se prueba con fotogramas
fabricados y la prueba de paridad. **El camino óptico solo se prueba en un móvil real** (la lista manual D1: un QR
de enlace fabricado y uno de wifi leídos en directo, y la caída a elegir imagen al negar el permiso); hasta entonces
se dice que no está probado.

**Textos.** El abogado lee los textos del permiso, las dos frases de la caída a elegir imagen y una frase de
privacidad: lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía. Para el Plan 6, las
declaraciones de datos de la tienda. El antivirus de apps de EgtKorin sigue señalando el uso de la cámara en otras
apps y se deja fuera a sí mismo; no cambia, pero la lista de límites lo dice.
