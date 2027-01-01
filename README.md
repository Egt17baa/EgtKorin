# EgtKorin
App antimalware para Android.

La app Android (Kotlin/Compose sobre el motor Rust) está en [android/](android/); cómo compilarla: [docs/android.md](docs/android.md#compilar).

**Requiere Android 14 o posterior (Android 14+).** EgtKorin no se ha diseñado ni se prueba para versiones anteriores.

Claves de firma de las listas y de la APK, y cómo verificarlas: [docs/claves.md](docs/claves.md).

Si una app o un archivo aparece como coincidencia con malware conocido o con una lista pública de apps espía y crees
que es un error, cómo pedir la corrección:
[App marcada por error](docs/legal/fuentes-de-datos.md#4-riesgos-residuales-y-gestión-de-reclamaciones) (punto 7; sirve
también para los archivos).

Qué es EgtKorin, quién lo publica y qué no promete: [aviso legal](docs/legal/aviso-legal.md). Qué guarda
y qué sale del móvil: [política de privacidad](docs/legal/privacidad.md).

Huella SHA-256 del certificado de la APK (CN=Egt17baa):
`7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58`

Clave pública de las listas (`data/keys/lists.pub`):
`a169380bc7bfcda3daca1d500740a70704141784c143222a83afd759193b2080`

## Fuentes de datos

Las fuentes de las listas, con su licencia y su atribución, están en [`NOTICE`](NOTICE) y en
[fuentes-de-datos.md](docs/legal/fuentes-de-datos.md).

- Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`

Los documentos de licencia de las fuentes se comprueban dos veces por semana (flujo `licence-watch` de GitHub Actions;
detalles en el §4.3 de [fuentes-de-datos.md](docs/legal/fuentes-de-datos.md)). Cuando algo necesita revisión, esa
ejecución sale en rojo y abre o actualiza una incidencia del repositorio que no nombra ninguna fuente. Los detalles no
se publican: quien mantiene el proyecto los ve con una ejecución local,
`python3 scripts/licence_watch.py watch --sources data/sources.json --prints docs/legal/huellas-de-licencias.json
--check-out <fichero temporal> --details`. Para recibir los avisos: en GitHub, **Watch** → **Custom** → **Issues** en
este repositorio (las ejecuciones en rojo se notifican además a quien mantiene el proyecto).

## Listas de webs peligrosas: qué hay en la V1

- **La V1 no tiene lista de dominios de malware.** El filtro de webs y el comprobador de enlaces usan en la V1 una
  sola lista de peligro, la de phishing, y la app no muestra la categoría de webs de malware como protegida. El
  análisis de archivos y de apps no cambia.
- Antes de publicar, cada lista de peligro pasa por un control de falsos positivos que quita, entre otras, las
  entradas que coinciden con webs muy visitadas, con sufijos públicos o con instituciones. El método, sus cifras y sus
  límites están en el §10.9 de [fuentes-de-datos.md](docs/legal/fuentes-de-datos.md).

## Límites conocidos del antivirus de apps

**Origen de las apps: qué comprueba EgtKorin y qué no.** Cuando puede, EgtKorin comprueba qué
tienda instaló cada app. Esa comprobación tiene límites:

- **EgtKorin solo admite Android 14 o posterior (Android 14+).** Ahí el sistema indica qué app inició
  la instalación de cada app, y EgtKorin lo compara con las tiendas que reconoce. Es una comprobación de
  EgtKorin, no una garantía: una tienda que no reconoce, o una instalación hecha de otra forma, aparece
  con el motivo que explica el punto siguiente.
- **Algunas apps legítimas aparecen con el motivo «EgtKorin no ha podido comprobar que la
  instalara una tienda que reconoce».** Les pasa a las apps instaladas desde los clientes de
  F-Droid cuyo certificado EgtKorin no comprueba (como Neo Store, F-Droid Basic o el Droid-ify de F-Droid),
  desde Amazon fuera de los dispositivos Fire, desde Google Play en un sistema donde Play no
  viene de fábrica, y desde una tienda que instale a través del diálogo de instalación del
  sistema. Ese motivo **no significa** que la app sea peligrosa ni que la
  tienda no sea de fiar. Solo significa que EgtKorin no ha podido confirmarlo.
- **El origen, por sí solo, no cambia el nivel de riesgo.** Solo cuenta junto con otras
  señales, como la accesibilidad activa. La coincidencia con malware conocido **no depende** del
  origen.

**De qué apps avisa EgtKorin.** EgtKorin no avisa de todas las apps que pueden vigilar, tampoco de todas las
que se declaran de control parental o de supervisión: algunas solo aparecen en la lista de apps, con lo que pueden
hacer. Mírala de vez en cuando. Que una app se declare de control parental, o venga de una tienda conocida, no
demuestra que lo sea ni garantiza nada sobre ella. Y una app de control parental puede no declararlo: en ese caso,
EgtKorin solo muestra lo que ha podido leer de ella.

## Privacidad

EgtKorin analiza en tu móvil y su titular no recibe ningún dato tuyo: la app no envía fuera del móvil ningún
archivo, nombre, ruta, hash, resultado ni lista de apps. Solo se conecta a internet para dos cosas: descargar sus
listas desde GitHub y, si activas el filtro de webs, reenviar las consultas DNS que no bloquea al DNS de salida que
elijas en Ajustes. Si no lo cambias, es Quad9. También usa Quad9 si eliges el de tu operador y tu red no ofrece uno
que funcione, y te lo avisa en Ajustes. Esas consultas salen sin cifrar. EgtKorin solo usa la cámara cuando tocas
«Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se
guarda ni se envía. El comprobador de enlaces, mensajes y QR trabaja en el móvil: no abre el enlace ni lo consulta en
internet, y no guarda ni envía lo que compruebas. El antimalware de archivos llega apagado.
Si lo activas, pide el permiso de Android «Acceso a todos los archivos» y lo usa solo para leer tus archivos; para
mover a su cuarentena un archivo que coincida con la lista de malware conocido (o uno con riesgo, si tú se lo
pides); y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. De cada archivo que revisa
guarda en el móvil la ruta, el SHA-256 y el resultado, y también el tamaño, las fechas y los identificadores del
sistema de archivos, que usa para saber si ha cambiado. Si el archivo contiene otros (por ejemplo, un ZIP), guarda
también el SHA-256 de los que lee. Esos datos y la cuarentena no entran en las copias de seguridad de Android y se
borran al desinstalar EgtKorin. Puedes retirar el permiso cuando quieras en los ajustes de Android. Todo el detalle
está en la [política de privacidad](docs/legal/privacidad.md).

## Proyecto sin ánimo de lucro / Non-profit project

EgtKorin es un proyecto gratuito y sin ánimo de lucro. Se desarrolla y se ofrece fuera de toda actividad comercial:
sin precio, sin publicidad, sin donaciones y sin pedir datos personales a cambio.

*EgtKorin is a free, non-profit project. It is developed and offered outside any commercial activity: no price, no
advertising, no donations and no personal data asked for in return.*

## Licencia

EgtKorin es software libre: puedes redistribuirlo y modificarlo según la Licencia Pública General de
GNU **versión 3 únicamente** (`GPL-3.0-only`), publicada por la Free Software Foundation. Se distribuye
**sin ninguna garantía**, en la medida en que lo permita la ley aplicable (secciones 15 a 17 de
[`LICENSE`](LICENSE)). Los términos adicionales del artículo 7 de la GPLv3 y los avisos de terceros
están en [`NOTICE`](NOTICE).

- El código fuente de cada APK publicada es el de su etiqueta `vX.Y.Z` y el archivo de fuentes adjunto a
  esa *release*.
- Las versiones anteriores al 11 de diciembre de 2026 (hasta el *commit*
  `bcb89e110c0800fb78c78894eea5e7210205d1a2ff1d67da559957f1c60990e4`, etiqueta `apache-2.0-final`) se
  publicaron con licencia Apache-2.0 y siguen disponibles con ella.
- Los ficheros de datos propios (`data/lists/`, `data/never-block.txt`, `data/hashes-allow.txt`,
  `data/trackers.json`) siguen con licencia Apache-2.0 ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)).
  Las listas de terceros conservan su licencia: ver `NOTICE` y
  [fuentes-de-datos.md](docs/legal/fuentes-de-datos.md).
- Los textos completos de las licencias del código de terceros que lleva la app están en
  [`LICENSES/`](LICENSES/) y en la app (Ajustes ⇒ «Licencias»).
- La GPL no da derechos sobre el nombre «EgtKorin». Una versión modificada debe indicar que lo es.

La mayor parte del código de EgtKorin la genera una IA (Claude, de Anthropic) por encargo y bajo la
dirección del titular, Egt17baa, que decide qué se publica. Anthropic no patrocina ni respalda este
proyecto.

Por ahora no se aceptan contribuciones externas (*pull requests* de terceros).
