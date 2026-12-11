# EgtKorin
Anti

La app Android (Kotlin/Compose sobre el motor Rust) está en [android/](android/); cómo compilarla: [docs/android.md](docs/android.md#compilar).

**Requiere Android 14 o posterior (Android 14+).** EgtKorin no se ha diseñado ni se prueba para versiones anteriores.

Claves de firma de las listas y de la APK, y cómo verificarlas: [docs/claves.md](docs/claves.md).

Si una app o un archivo aparece como coincidencia con malware conocido y crees que es un error, cómo pedir la
corrección: [App marcada por error](docs/legal/fuentes-de-datos.md#4-riesgos-residuales-y-gestión-de-reclamaciones)
(punto 7; sirve también para los archivos).

Huella SHA-256 del certificado de la APK (CN=Egt17baa):
`7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58`

Clave pública de las listas (`data/keys/lists.pub`):
`a169380bc7bfcda3daca1d500740a70704141784c143222a83afd759193b2080`

## Fuentes de datos

Fuentes de las listas que piden atribución en este README (las demás, con su licencia, en
[`NOTICE`](NOTICE) y en [fuentes-de-datos.md](docs/legal/fuentes-de-datos.md)):

- Echap stalkerware-indicators (CC BY 4.0), modificada; ver `NOTICE`.

## Límites conocidos del antivirus de apps

**Origen de las apps: qué comprueba EgtKorin y qué no.** Cuando puede, EgtKorin comprueba qué
tienda instaló cada app. Esa comprobación tiene límites:

- **EgtKorin solo admite Android 14 o posterior (Android 14+).** Ahí el sistema indica qué app inició
  la instalación de cada app, y EgtKorin lo compara con las tiendas que reconoce. Es una comprobación de
  EgtKorin, no una garantía: una tienda que no reconoce, o una instalación hecha de otra forma, aparece
  con el motivo que explica el punto siguiente.
- **Algunas apps legítimas aparecen con el motivo «EgtKorin no ha podido comprobar que la
  instalara una tienda que reconoce».** Les pasa a las apps instaladas desde los clientes de
  F-Droid cuyo certificado EgtKorin no comprueba (como Neo Store, Droid-ify o F-Droid Basic),
  desde Amazon fuera de los dispositivos Fire, desde Google Play en un sistema donde Play no
  viene de fábrica, y desde una tienda que instale a través del diálogo de instalación del
  sistema. Ese motivo **no significa** que la app sea peligrosa ni que la
  tienda no sea de fiar. Solo significa que EgtKorin no ha podido confirmarlo.
- **El origen, por sí solo, no cambia el nivel de riesgo.** Solo cuenta junto con otras
  señales, como la accesibilidad activa. La coincidencia con malware conocido **no depende** del
  origen.
