# Claves de firma de EgtKorin (listas y APK)

Guía para la persona propietaria del proyecto (Egt17baa). Hay **dos claves independientes** y no deben
mezclarse nunca (más una tercera, solo para la APK de prueba, apartado 3):

| Clave | Para qué sirve | Dónde vive | Si se pierde |
|---|---|---|---|
| **Clave de las listas** (Ed25519) | Firma `manifest.json` de la release `lists-current`; la app solo acepta listas con esa firma | Secreto `LISTS_SIGNING_KEY` del entorno de GitHub `lists` (solo rama `main`) + 2 copias fuera de línea | Se genera otra y se publica una app nueva que la acepte |
| **Clave de la APK** (keystore PKCS12) | Firma la APK; Android solo deja actualizar una app firmada con la misma clave | Cuatro secretos `APK_*` del entorno de GitHub `release` (solo etiquetas `v*`) + 2 copias fuera de línea | **No se puede actualizar la app**: los usuarios tendrían que desinstalar y reinstalar |
| **Clave de prueba** (keystore PKCS12) | Firma la APK «EgtKorin (prueba)» que se compila en cada `push` a `main`, para instalar una encima de otra | Gestor de contraseñas del titular + cuatro secretos `PRUEBA_*` del entorno de GitHub `prueba` (solo rama `main`) | Se genera otra; la app de prueba se desinstala y se instala de nuevo (se pierden sus ajustes) |

Reglas comunes:

- Las claves se crean en un equipo de confianza (sistema actualizado, sin software dudoso), nunca en el
  navegador, en un servicio web ni en un servidor de integración continua.
- Las contraseñas del keystore deben ser largas y aleatorias, generadas por un gestor de contraseñas
  (p. ej. 24 caracteres o más). No se reutilizan entre claves.
- Nada de esto se pega en incidencias, mensajes de commit, capturas de pantalla ni chats. Un secreto
  que haya salido de su sitio se considera comprometido (véanse las secciones de compromiso).
- Los secretos de Actions **no están disponibles en pull requests desde forks**: es una protección de
  GitHub y no debe desactivarse. El flujo de firma de la APK
  ([`release.yml`](../.github/workflows/release.yml), véase [docs/android.md](android.md#publicar))
  solo usa los secretos `APK_*` en *tags* `v*` del propio repositorio (o en una ejecución manual
  sobre una de esas etiquetas con `dry_run` desactivado), nunca en PR ni en ramas.
- Copias de respaldo: dos, en medios distintos y fuera de línea (p. ej. dos memorias USB guardadas en
  sitios diferentes), cifradas (con el gestor de contraseñas, `age` o `gpg`) y con la contraseña
  guardada aparte. Compruebe una vez al año que se pueden leer.

## 1. Clave de firma de las listas

### 1.1 Compilar `korin`

Se compila desde el código fuente (no se descarga ningún binario de terceros):

```
cd core && cargo build --locked --release -p korin-cli
```

El programa queda en `core/target/release/korin`.

### 1.2 Generar el par de claves

En un directorio temporal en memoria o cifrado, dentro de un equipo de confianza. En Linux,
`/dev/shm` (memoria; desaparece al apagar); en macOS, un volumen o imagen de disco cifrados (Utilidad
de Discos); en Windows, una carpeta de una unidad con BitLocker. Haga lo mismo con todas las claves y
copias de este documento:

```
mkdir -m 700 /dev/shm/claves-egtkorin && cd /dev/shm/claves-egtkorin
/ruta/a/core/target/release/korin keygen --public lists.pub --secret lists.key
```

- `lists.key` (secreto): 64 caracteres hexadecimales (la semilla Ed25519) y un salto de línea. Se crea
  con permisos `0600` y `korin` se niega a sobrescribir un fichero existente.
- `lists.pub` (público): 64 caracteres hexadecimales y un salto de línea. Es público: se sube al
  repositorio.

`korin manifest sign` rechaza un secreto legible por el grupo o por otros usuarios; si copia el fichero
y cambian los permisos, use `chmod 600 lists.key`.

### 1.3 Guardar el secreto en GitHub

El secreto vive en el **entorno** `lists`, no en los secretos del repositorio: así solo lo reciben los
trabajos que declaran `environment: lists` y se ejecutan en la rama `main` (una copia modificada del
flujo en otra rama no puede leerlo).

1. Repositorio → **Settings → Environments → New environment**, nombre `lists`. En *Deployment
   branches and tags* elija *Selected branches and tags* y añada solo la rama `main`.
2. En ese entorno, **Add environment secret**. Nombre: `LISTS_SIGNING_KEY`. Valor: el **contenido**
   de `lists.key`: pegue solo la línea de 64 caracteres hexadecimales, sin comillas, espacios ni líneas en blanco. (El flujo elimina por
   seguridad cualquier espacio o salto de línea sobrante, pero no confíe en ello.)

Alternativa que evita el portapapeles (con la CLI `gh` ya autenticada):

```
gh secret set LISTS_SIGNING_KEY --env lists < lists.key
```

En PowerShell no existe `<`; use la entrada estándar: `Get-Content -Raw lists.key | gh secret set
LISTS_SIGNING_KEY --env lists` (`gh secret set` lee de la entrada estándar si no se da `--body`).

El flujo `lists.yml` escribe ese valor, sin espacios ni saltos de línea sobrantes, en un fichero
temporal de `$RUNNER_TEMP` con `umask 077` (permisos `0600`), firma, y borra el fichero al terminar
(paso `remove signing key`, aunque falle algo antes). El secreto se le pasa únicamente al paso `sign`
del trabajo `sign` (que solo se ejecuta en `main` y nunca en `push`) y no se imprime en ningún registro.

Si falta el secreto, el paso `sign` falla en este repositorio: un día sin publicar no puede parecer correcto. En una
copia del repositorio solo avisa, y no firma ni publica nada.

### 1.4 Copias de respaldo y borrado

1. Haga **dos copias cifradas** de `lists.key` en medios distintos fuera de línea (véanse las reglas
   comunes).
2. **No borre aún** `lists.key`. Primero haga la primera publicación (apartado 1.6) y compruebe que
   se publica y se verifica (apartado 1.7): solo entonces el secreto de GitHub está comprobado.
3. Después borre el fichero del equipo (`rm lists.key`, o apague el equipo si estaba en `/dev/shm`).
   En discos SSD el borrado no es garantizado; por eso se genera en memoria o en un disco cifrado y
   no se dejan otras copias.

### 1.5 Subir la clave pública

```
cp lists.pub /ruta/al/repositorio/data/keys/lists.pub
git add data/keys/lists.pub && git commit -m "data: lists public key"
```

La ruta exacta es `data/keys/lists.pub`; el flujo `lists.yml` y la app la usan. Sin ese
fichero el flujo nunca publica. Guarde además una **copia independiente** de la clave pública (p. ej.
en las notas de la release de la app y en una etiqueta de git firmada) para poder comprobar que
nadie la ha cambiado en el repositorio (apartado 1.7).

La clave en uso (`data/keys/lists.pub`):
`a169380bc7bfcda3daca1d500740a70704141784c143222a83afd759193b2080`

Está escrita igual en `README.md`. Una prueba exige que los dos textos digan las claves de `data/keys`, todas y ninguna más.

### 1.6 Primera publicación

El flujo `lists.yml` solo se puede lanzar a mano desde la pestaña Actions cuando ya está en la rama
principal (`main`). Por tanto:

1. Fusione la rama de trabajo en `main` (con `data/keys/lists.pub` y el secreto ya creados).
2. **Actions → lists → Run workflow** (sin marcar `dry_run` y **marcando `bootstrap`**). Sin
   manifiesto publicado no hay con qué comparar (`--previous`), y el flujo solo publica en ese estado
   si se lo pide a mano con `bootstrap`; revise el resultado (apartado 1.7).
   Antes, el aviso legal y la política de privacidad tienen que llevar su fecha: mientras uno diga «Borrador», le falte la
   fecha o quede una sin poner en la ficha de una fuente, el paso `Echap source` no deja publicar
   (`scripts/check_echap.py --publish`). Una prueba lo dice como aviso y sigue.
3. Las ejecuciones por `push` en cualquier rama son **siempre de prueba** (usan una clave desechable
   que solo existe durante esa ejecución) y nunca publican. La ejecución programada diaria (04:41 UTC, y otra a las 16:41 si a la primera le faltó algo)
   publica cuando existen el secreto y la clave pública **y** la release `lists-current` tiene un
   manifiesto firmado que verifica **y** un `build.out` de ese mismo manifiesto; si le falta algo de
   eso, falla sin publicar nada (apartado 1.11).
4. `build.out` es la salida de `korin lists build` (una línea `source <id> entries=<n> skipped=<m>` por
   fuente), con una primera línea `manifest-sha256 <hex>` que la ata al `manifest.json` de esa misma
   compilación (`scripts/plan_publish.py stamp`). Se publica en `lists-current` junto al manifiesto y la
   siguiente ejecución la pasa a `korin` como `--previous-sources` (control de encogimiento **por
   fuente**: una fuente que pierde demasiadas entradas, o se queda vacía, para la publicación). La
   ejecución con `bootstrap` publica el primer `build.out`. **Límite:** `build.out` no va firmado; su
   cabecera solo dice de qué manifiesto es. Firmarlo queda para el Plan 6 (pendientes RCI3-M1).
5. Salida de `korin lists build`: **2** = falló un control de seguridad (encogimiento total o por
   fuente, mínimo de entradas, demasiadas entradas excluidas o líneas descartadas): no se publica nada y
   hay que revisar las fuentes; **1** = error de uso o de entrada: hay que arreglar el flujo o sus datos.
   En ambos casos el trabajo `build` falla con un `::error::` que lo dice.

El flujo tiene tres trabajos: `build` (solo lectura, sin secretos) descarga las fuentes y construye las
listas; `sign` (solo lectura, entorno `lists`; único que recibe `LISTS_SIGNING_KEY`) compila `korin` desde
el mismo commit, descarga **solo** `manifest.json`, lo firma y lo verifica, y sube `manifest.sig`;
`publish` (único con permiso de escritura, sin ningún secreto) une listas y firma, vuelve a verificar con
`data/keys/lists.pub` y publica. Los artefactos de la ejecución duran 3 días. Una ejecución programada o
manual lanzada desde una rama que no sea `main` es siempre un ensayo con una clave desechable, igual que
las de `push`.

**No relance una ejecución antigua** (*Re-run*): conserva su commit, y publicaría con fecha de hoy unos datos de
antes, también lo que se ha retirado desde entonces. `sign` y `publish` lo impiden: si `main` ya no está en ese commit, o
no se puede leer, la ejecución sale en rojo (`scripts/still_main.sh`). Lance una nueva (**Run workflow**).

Dos comportamientos que conviene conocer:

- **GitHub desactiva los flujos programados tras 60 días sin actividad en el repositorio** (en
  repositorios públicos; cuenta como actividad, p. ej., un commit). No llega ningún correo de fallo:
  las listas simplemente dejan de actualizarse. Para reactivarlo: **Actions → lists → Enable
  workflow** (aparece un aviso en esa página cuando está desactivado), y después **Run workflow**
  para publicar sin esperar a la siguiente ejecución. Revise la fecha de la release `lists-current`
  de vez en cuando. La app muestra la fecha de sus listas y avisa cuando tienen más
  de 7 días.
- **Una sola fuente inaccesible puede bloquear la actualización de todas las listas unos días.** Si una fuente
  que estaba en la última publicación no se descarga, la ejecución falla, no se publica nada y los clientes
  conservan las listas anteriores (la única señal es la ejecución fallida). Cuando la última publicación
  tiene ya 3 días o más, esa fuente se retiene y las demás listas se publican; vuelve sola cuando se
  descarga. Las listas de sufijos públicos y de popularidad no se retienen nunca: sin ellas no se publica
  nada (`docs/formats.md`, «Una fuente que no se descarga»).

### 1.7 Verificar una release a mano

Cualquiera puede comprobar lo publicado, sin confiar en GitHub ni en el flujo:

```
mkdir verif && cd verif
gh release download lists-current --repo Egt17baa/EgtKorin
/ruta/a/korin manifest verify --public /ruta/al/repositorio/data/keys/lists.pub --sig manifest.sig manifest.json
```

Debe imprimir `OK lists=<n>`. Antes, compare `data/keys/lists.pub` con la copia independiente
(notas de la app o etiqueta de git firmada): si alguien con acceso al repositorio cambiara la clave
pública, esta comprobación por sí sola no lo detectaría. (Sin `gh`, descargue los ficheros desde la página de la release
`lists-current` en el navegador.) Después compruebe cada fichero de lista contra el manifiesto: en
`manifest.json`, cada entrada de `lists` tiene `file`, `sha256` y `size`.

```
sha256sum ads-*.kfl trackers-*.kfl phishing-*.kfl malware-*.kfl hashes-*.khs
```

(use solo los ficheros que existan) y compare cada resultado con el campo `sha256` de su entrada;
`size` debe coincidir con el tamaño en bytes (`wc -c`). Si algo no coincide, **no use** esas listas y
avise según `SECURITY.md`. El formato está descrito en `docs/formats.md`.

### 1.8 Rotación planificada

El flujo verifica el manifiesto ya publicado con `data/keys/lists.pub` antes de construir el nuevo
(para aplicar las protecciones anti-retroceso). Si en una rotación se cambiara la clave sin más, el
manifiesto viejo (firmado con la clave antigua) dejaría de verificar y el flujo fallaría. Por eso la
clave antigua se conserva un tiempo como `data/keys/lists-previous.pub`: si `lists.pub` no verifica el
manifiesto publicado, el flujo prueba con `lists-previous.pub`; si no verifica ninguna, falla.

Orden obligatorio:

1. Genere el par de claves nuevo (apartado 1.2) y haga sus copias de respaldo.
2. Publique una versión de la app que acepte **ambas** claves públicas (compila todas las `.pub` de
   `data/keys`, de 1 a 8) y espere a que los usuarios se actualicen.
3. En **un solo commit**, mueva la clave pública antigua a `data/keys/lists-previous.pub`
   (`git mv data/keys/lists.pub data/keys/lists-previous.pub`) y ponga la nueva en
   `data/keys/lists.pub`. En el mismo commit, escriba las dos en `README.md` y en el apartado 1.5, cada una con su
   fichero (sin eso una prueba falla).
4. En la misma sesión, actualice el secreto `LISTS_SIGNING_KEY` del entorno `lists` con la clave nueva.
5. Ejecute el flujo (Actions → lists → Run workflow) y verifique el resultado (apartado 1.7).
   Entre el paso 3 y esa publicación, lo publicado sigue firmado con la clave antigua:
   `scripts/fetch_snapshot.py --public` admite por eso varias claves (de 1 a 8; la firma tiene que ser de una de ellas).
   El trabajo `reproducible` y Gradle le dan todas las de `data/keys`, así que en ese intervalo la app se compila igual.
6. Tras la primera publicación correcta con la clave nueva, elimine `lists-previous.pub`, también de los dos textos, en
   un commit posterior. Cuando casi nadie use ya la app antigua, publique una versión que retire la
   clave vieja.

### 1.9 Compromiso de la clave

Si sospecha que la clave se ha filtrado (equipo infectado, copia perdida, secreto mostrado por error):

1. **Retire de inmediato el secreto** `LISTS_SIGNING_KEY` del entorno `lists` en GitHub (así el flujo deja de publicar).
2. **Revise** los ficheros de la release `lists-current` (¿hay algo que no publicó usted?), los
   colaboradores del repositorio, las *deploy keys* y los registros de Actions recientes.
3. Genere una clave nueva en un equipo limpio.
4. Publique una app que **revoque** la clave comprometida y acepte la nueva.
5. **No conserve la clave comprometida como `lists-previous.pub`**: el flujo daría por bueno un
   manifiesto firmado por quien tenga la clave robada. Haga en su lugar una recuperación como la
   del apartado 1.11, pero completa: borre a mano todos los ficheros de la release `lists-current`
   (en la web de GitHub, Releases → editar → quitar los *assets*), ponga la clave nueva en `data/keys/lists.pub` y el
   secreto nuevo, y ejecute el flujo a mano (**Actions → lists → Run workflow** marcando
   `bootstrap`). Sin manifiesto publicado el flujo no publica nada salvo con `bootstrap` (la
   ejecución programada falla hasta entonces). **Riesgo:** esa ejecución no aplica `--previous` ni
   `--min-ratio`, así que no detecta una lista que haya perdido entradas por error; antes de
   lanzarla, haga un ensayo (`dry_run` marcado) y revise sus listas y el resumen por fuente, y revise
   otra vez lo publicado después (la ejecución con `bootstrap` vuelve a construir; apartado 1.11).
6. Añada un aviso en `SECURITY.md` (sección «Claves de firma») con la fecha y lo que deben hacer los
   usuarios.
7. Riesgo específico: con la clave robada se puede firmar un manifiesto con un `generated_at` muy en
   el futuro. Como el cliente rechaza manifiestos que no sean más recientes que el instalado
   (anti-retroceso), esa fecha **congelaría** las actualizaciones de los clientes que lo hayan
   aceptado hasta que se arreglase. Por eso la app rechaza los manifiestos con un `generated_at` de
   más de 48 horas en el futuro, y se recupera de ese estado con la versión nueva que revoca la
   clave.

   **Cómo lo cumple la app.** El puntero de las listas instaladas guarda la huella (SHA-256 del conjunto
   ordenado de claves públicas) de las claves con las que se verificaron; la instantánea de la APK se
   instala con la huella de su propia compilación. Al arrancar y antes de cada actualización, si esa huella
   no es la de las claves que lleva la app, la app **vuelve a verificar** el `manifest.json` y el
   `manifest.sig` guardados con las claves actuales. Hasta entonces esas listas no cuentan para el filtro,
   las comprobaciones ni los análisis.
   - **Si verifican**, cuentan desde ese momento, aunque el móvil no deje escribir el puntero: decide la
     firma, no la escritura. Una copia conservada de una lista retenida se verifica aparte, y si no verifica
     queda fuera.
   - **Si no verifican** (la clave se retiró), la app olvida primero con qué lista se comparó cada resultado
     y después **borra esas listas y su suelo anti-retroceso**. Luego instala la instantánea de la APK, si
     verifica con las claves actuales. Si no puede olvidar o borrar, las listas siguen sin contar y lo
     reintenta.
   - **Si no se pueden leer** por un fallo del almacenamiento, no se borra nada, no cuentan y la actualización
     falla como «almacenamiento». La app lo reintenta sin red, primero al minuto y cada vez más espaciado,
     hasta una vez por hora.
   - **Si lo ilegible es el puntero**, la app lo reconstruye con las listas del disco que verifiquen con las
     claves actuales, sin bajar nunca del suelo anti-retroceso de estas.

   **Resultados guardados.** Después de una retirada, los archivos y apps sin marca se comparan otra vez con
   la primera lista válida. Los que estaban marcados, por malware conocido o por la lista de apps espía,
   conservan la marca: solo la quita una lista que no sea más antigua que aquella con la que se marcaron. Esa
   fecha nunca pasa del momento en que la app retira las listas, así que una fecha falsa en el futuro no deja
   una marca para siempre. Si una app cambia, se analiza de nuevo.

   Así, un `generated_at` en el futuro puesto por la clave robada no bloquea el manifiesto de la clave nueva,
   y las listas firmadas con ella dejan de contar en cuanto el móvil arranca la versión que la revoca, sin
   esperar a una descarga.
8. La protección anti-retroceso limita el daño de listas viejas, pero no el de listas nuevas falsas;
   de ahí la urgencia del paso 4.

### 1.10 Instantánea inicial de listas en la APK

La instantánea de listas que lleve la APK de fábrica debe ser **un artefacto descargado y verificado
de `lists-current`** (con el procedimiento del apartado 1.7), nunca generada durante la compilación
de la app. Motivo: KFL2 usa una clave SipHash aleatoria en cada compilación, así que generarla en el
build rompería la reproducibilidad de la APK.

### 1.11 Recuperación de una publicación interrumpida

La publicación sustituye `build.out`, después `manifest.sig` y después `manifest.json`, cada uno subido
justo después de borrar el anterior. Si se interrumpe en ese hueco (error de red o de GitHub), la release queda a
medias. Los clientes no corren peligro: una firma que no casa con el manifiesto se rechaza y
conservan sus listas.

- **Falta uno de los dos** (`manifest.json` o `manifest.sig`), **o no queda ninguno pero sí ficheros
  de lista**, **o no existe la release**: no hay manifiesto con el que comparar, así que la siguiente
  ejecución que fuera a publicar (también la programada) **falla en el paso `previous manifest` sin
  publicar nada** (fallo seguro: sin `--previous` no hay anti-retroceso, ni control de encogimiento,
  ni de listas desaparecidas). Los clientes conservan sus listas. Pasos:
  1. Descarte un compromiso de la clave (apartado 1.9) si hay algo en la release que no reconoce.
  2. Lance un ensayo (**Actions → lists → Run workflow** con `dry_run` marcado) y revise el resumen
     por fuente y las listas construidas.
  3. Si están bien, lance **Run workflow** marcando `bootstrap` (sin `dry_run`): solo esa ejecución
     manual publica sin `--previous` ni `--min-ratio`. **Esa ejecución vuelve a descargar las fuentes y a
     construir las listas**: lo que publica no es el ensayo que revisó, sino una compilación nueva (las fuentes
     pueden haber cambiado entre medias). Revise otra vez, después de publicar, la release (apartado 1.7) y el
     resumen por fuente de esa ejecución; si algo está mal, vuelva a este apartado.
- **Están los dos y verifican, pero falta `build.out` o no es de ese manifiesto** (su primera línea
  `manifest-sha256` no coincide, o sus líneas `source` no se pueden leer): estado `nosources`. Sin los
  recuentos por fuente no hay control de encogimiento por fuente, así que, igual que sin manifiesto,
  **no se publica nada** salvo con una ejecución manual con `bootstrap`. Es lo que pasa **una vez** al
  introducir `build.out` (la release publicada antes no lo tiene): la ejecución programada falla hasta
  que la persona propietaria siga los pasos 1 a 3 del caso anterior. También puede pasar si una
  publicación se interrumpe justo después de sustituir `build.out`.
- **Están los dos pero no verifican** ni con `lists.pub` ni con `lists-previous.pub` (p. ej. firma
  nueva junto al manifiesto viejo): el trabajo `build` falla en el paso `previous manifest` y remite
  aquí. Pasos:
  1. **Descarte primero un compromiso de la clave**: si los ficheros no los publicó el flujo, o hay
     algo que no reconoce en la release, en los registros de Actions o en los colaboradores, siga el
     apartado 1.9 y no este.
  2. Borre a mano `manifest.json` y `manifest.sig` de la release `lists-current` (en la web:
     Releases → `lists-current` → editar → quitar esos dos *assets*; o
     `gh release delete-asset lists-current manifest.json --repo Egt17baa/EgtKorin` y lo mismo con
     `manifest.sig`). Deje los ficheros de lista.
  3. Siga los pasos 2 y 3 del caso anterior: la release ya solo tiene ficheros de lista, y solo una
     ejecución manual con `bootstrap` publica sin `--previous` ni `--min-ratio`.

### 1.12 Quién mira los cambios de las claves

[`.github/CODEOWNERS`](../.github/CODEOWNERS) hace que GitHub pida la revisión de la persona propietaria en cada *pull
request* que toque `data/keys/`, la huella del certificado o un flujo. **Solo avisa**: ninguna regla exige su visto
bueno, que con una única persona bloquearía sus propios cambios.

## 2. Clave de firma de la APK

### 2.1 Generar el keystore

Se necesita `keytool` (viene con el JDK). El certificado no debe llevar ningún nombre real: se usa
el seudónimo.

```
keytool -genkeypair -keystore egtkorin-release.p12 -storetype PKCS12 \
  -keyalg RSA -keysize 4096 -validity 10000 -alias egtkorin \
  -dname "CN=Egt17baa"
```

`keytool` pedirá la contraseña del keystore (use una larga y aleatoria del gestor de contraseñas). En
PKCS12 la contraseña de la clave es la misma que la del almacén; guárdela como `APK_KEY_PASSWORD`
también. (Variante con curva elíptica: `-keyalg EC -groupname secp256r1` en lugar de
`-keyalg RSA -keysize 4096`.)

Huella SHA-256 del certificado (la que verifican los usuarios):

```
keytool -list -v -keystore egtkorin-release.p12 -alias egtkorin
```

Busque la línea `SHA256:` en «Huellas digitales del certificado». Con una APK ya firmada:

```
apksigner verify --print-certs egtkorin.apk
```

muestra `Signer #1 certificate SHA-256 digest:`.

### 2.2 Secretos de GitHub

Codifique el keystore en base64 para poder guardarlo como texto:

- Linux: `base64 -w0 egtkorin-release.p12 > egtkorin-release.p12.b64`
- macOS: `base64 -i egtkorin-release.p12 -o egtkorin-release.p12.b64`
- PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("egtkorin-release.p12")) | Set-Content -NoNewline egtkorin-release.p12.b64`

Los secretos viven en el **entorno** `release` (**Settings → Environments → New environment**, nombre
`release`; en *Deployment branches and tags* solo etiquetas con el patrón `v*`), no en los secretos del
repositorio: solo los recibe el trabajo `sign` de `release.yml`, que declara `environment: release`, y
solo al ejecutarse sobre una etiqueta `v*`. En ese entorno, **Add environment secret**, cree:

| Secreto | Contenido |
|---|---|
| `APK_KEYSTORE` | el contenido del fichero `.b64` |
| `APK_KEYSTORE_PASSWORD` | contraseña del keystore |
| `APK_KEY_ALIAS` | `egtkorin` |
| `APK_KEY_PASSWORD` | contraseña de la clave |

Alternativa sin portapapeles: `gh secret set APK_KEYSTORE --env release < egtkorin-release.p12.b64` (y lo mismo con
los demás, p. ej. `gh secret set APK_KEY_ALIAS --env release --body egtkorin`; las contraseñas se pueden dar por
entrada estándar desde el gestor de contraseñas). En PowerShell, que no tiene `<`:
`Get-Content -Raw egtkorin-release.p12.b64 | gh secret set APK_KEYSTORE --env release`. Después borre el `.b64` del
equipo.

### 2.3 Huella pública y copias de respaldo

- Publique la huella SHA-256 del certificado en `README.md` (hay una línea reservada) para que
  cualquiera compruebe que una APK es la suya. La huella es pública y no es secreta. Tras una
  rotación, publique ahí la huella antigua y la nueva.
- Haga **dos copias cifradas** de `egtkorin-release.p12` y de sus contraseñas, fuera de línea y en
  sitios distintos. **Perder esta clave impide actualizar la app**: Android rechaza una actualización
  firmada con otra clave y los usuarios tendrían que desinstalar (perdiendo sus datos).
- Borre el keystore del equipo de trabajo tras las copias.
- El flujo [`release.yml`](../.github/workflows/release.yml) firma cada versión con los secretos
  `APK_*` y **falla si la huella de la APK firmada no es la del certificado de publicación**, fijada
  como constante en `scripts/check_apk_cert.py` (`RELEASE_CERT_SHA256`), o si el README no publica esa
  misma huella con el formato `AB:CD:…`. Cambiar la huella del README no cambia la comprobación. Cómo publicar:
  [docs/android.md](android.md#publicar).

### 2.4 Rotación

Android permite cambiar de clave de firma con APK Signature Scheme v3 mediante un *lineage* (historial
firmado de certificados). Según la documentación de `apksigner`
(https://developer.android.com/tools/apksigner; compruebe allí la sintaxis de su versión).

1. Crear el lineage (clave antigua primero, clave nueva después):

```
apksigner rotate --out lineage --old-signer --ks egtkorin-release.p12 \
  --new-signer --ks egtkorin-release-2.p12
```

2. Firmar la APK (la clave antigua es el primer firmante; la nueva va tras `--next-signer`):

```
apksigner sign --ks egtkorin-release.p12 --next-signer --ks egtkorin-release-2.p12 \
  --lineage lineage --rotation-min-sdk-version 28 app.apk
```

(Para una segunda rotación, `apksigner rotate --in lineage --out lineage2 ...`.)

Limitaciones que debe conocer:

- La rotación v3 solo se aplica en Android 9 (API 28) o superior; por defecto, la clave rotada se
  usa en el bloque v3.1 de Android 13 (API 33) o superior, de ahí `--rotation-min-sdk-version 28`.
  Con `--next-signer` y `--lineage`, los bloques v1/v2 se firman con la clave **antigua**, que solo
  leen los dispositivos anteriores a Android 9. Como la app admite desde la API 34, ninguno de ellos
  puede instalarla, así que hoy esa limitación no afecta a nadie. Aun así, la clave antigua se sigue
  guardando con el mismo cuidado mientras exista el linaje.
- La rotación **no protege** a quienes sigan confiando solo en un certificado antiguo filtrado: quien
  tenga la clave robada puede firmar una APK maliciosa con ella y esos usuarios la verían como una
  actualización legítima hasta que pasen a la APK con el lineage. Rotar es útil para sustituir una
  clave antes de que caduque o ante sospecha leve, no para neutralizar una fuga.
- Tras rotar, publique en el README **las dos huellas**, la antigua y la nueva. Antes, adapte
  `release.yml` y `scripts/check_apk_cert.py`: hoy exigen un único firmante con la huella
  `RELEASE_CERT_SHA256` y rechazan el bloque v3.1, así que una APK con lineage no pasaría la comprobación.

### 2.5 Compromiso de la clave

1. Retire los cuatro secretos `APK_*` del entorno `release` en GitHub.
2. Rote la clave (apartado 2.4) y firme la siguiente versión con la nueva; tenga presente la
   limitación indicada: no hay forma de impedir que la clave robada firme APK que los usuarios
   aceptarían como actualización.
3. Añada un aviso en `SECURITY.md` («Claves de firma») con las versiones afectadas y la nueva huella.
4. Indique a los usuarios que solo instalen APK cuya huella coincida con la publicada en el README, y
   que, si tienen una versión afectada, la desinstalen e instalen la nueva.

### 2.6 F-Droid

La relación con F-Droid (firma propia de F-Droid o compilación reproducible con la firma de la
persona propietaria) no está decidida. Esta clave solo firma las APK que publique el propio proyecto.

## 3. Clave de la APK de prueba

La variante «prueba» (`io.github.egt17baa.egtkorin.prueba`, nombre visible «EgtKorin (prueba)») es la
compilación de publicación (R8, no depurable) con otro identificador: se instala **junto a** la app
publicada y nunca puede sustituirla. Cómo descargarla e instalarla: [docs/android.md](android.md#apk-de-prueba).

Android solo deja instalar una APK encima de otra si ambas llevan la misma firma. Por eso, en cada `push` a
`main`, el job `prueba-sign-main` de [`android.yml`](../.github/workflows/android.yml) la firma con una
**clave de prueba fija**. En las ramas y en las PR se firma con una clave desechable creada en el propio job
(no referencia ningún secreto): esas APK se instalan, pero para cambiar entre ellas o volver a la de `main`
hay que desinstalar la app de prueba.

Esta clave es **distinta** de la de publicación (apartado 2) y no protege ninguna versión publicada: solo
decide qué APK de prueba se instala encima de cuál. Aun así se trata como un secreto: quien la tuviera podría
firmar una APK que su móvil aceptaría como actualización de «EgtKorin (prueba)». El job comprueba que la APK
de prueba **no** está firmada con la clave de publicación; si lo estuviera, falla.

### 3.1 Generar el keystore

Hágalo en un equipo de confianza (véanse las reglas comunes). Necesita `keytool`, que viene con Java (JDK).
El certificado no lleva su nombre real, solo el seudónimo `Egt17baa`.

Abra una terminal en una carpeta de trabajo y copie esta orden tal cual:

```
keytool -genkeypair -keystore egtkorin-prueba.p12 -storetype PKCS12 -keyalg RSA -keysize 4096 -validity 10000 -alias clave-prueba -dname "CN=Egt17baa"
```

`keytool` le pedirá una contraseña (dos veces). Cree antes en su gestor de contraseñas una contraseña **nueva**, larga y
aleatoria (no use la de la clave de publicación) y péguela. En este tipo de fichero (PKCS12) la contraseña
de la clave es la misma que la del fichero.

El nombre interno de la clave (el «alias») es `clave-prueba`. Es a propósito un texto que no aparece en
ningún nombre de fichero ni de artefacto: GitHub tapa con `***` en los registros cualquier texto igual a un
secreto, y con otro alias taparía, por ejemplo, el nombre de la APK.

### 3.2 Guardar en su gestor de contraseñas

Cree en su gestor de contraseñas una entrada llamada «EgtKorin – clave de prueba de la APK» y guarde en ella:

- el fichero `egtkorin-prueba.p12` (como adjunto),
- la contraseña,
- el alias: `clave-prueba`.

Basta con esa copia: si se pierde, se genera otra (apartado 3.5).

### 3.3 Entorno `prueba` y secretos

**Primero el entorno, después los secretos.** Si el entorno `prueba` todavía no existe, el primer `push` a
`main` con este flujo lo **crea solo, sin ninguna restricción de rama**. Por eso, tanto si lo crea usted
como si ya lo creó GitHub, compruebe la restricción antes de añadir secretos:

1. En GitHub, abra el repositorio y vaya a **Settings → Environments**.
   - Si ya aparece `prueba`, haga clic en él.
   - Si no aparece, pulse **New environment**, escriba `prueba` y pulse **Configure environment**.
2. En **Deployment branches and tags**, cambie *No restriction* por **Selected branches and tags**.
3. Pulse **Add deployment branch or tag rule**, deje el tipo *Branch*, escriba `main` y pulse **Add rule**.
   Debe quedar solo `main` en la lista.
4. No marque **Required reviewers**: si lo marca, cada `push` a `main` se quedaría esperando su aprobación.

Después cree los cuatro secretos. Use la herramienta `gh` (GitHub CLI) ya autenticada y dé cada valor por
la entrada estándar, nunca escrito en la propia orden: así no queda en el historial de la terminal.

Abra la terminal en la carpeta donde está `egtkorin-prueba.p12` y ejecute estas cuatro órdenes, una a una:

```
base64 -w0 egtkorin-prueba.p12 | gh secret set PRUEBA_KEYSTORE --env prueba
gh secret set PRUEBA_KEYSTORE_PASSWORD --env prueba
gh secret set PRUEBA_KEY_PASSWORD --env prueba
printf 'clave-prueba' | gh secret set PRUEBA_KEY_ALIAS --env prueba
```

- La primera guarda el fichero de la clave convertido a texto (base64).
- La segunda y la tercera le piden un valor: pegue en las dos la misma contraseña de su gestor de contraseñas y pulse Intro.
- La cuarta guarda el alias.

En macOS cambie la primera orden por esta:

```
base64 -i egtkorin-prueba.p12 | gh secret set PRUEBA_KEYSTORE --env prueba
```

En Windows (PowerShell), por esta:

```
[Convert]::ToBase64String([IO.File]::ReadAllBytes("egtkorin-prueba.p12")) | gh secret set PRUEBA_KEYSTORE --env prueba
```

Para comprobarlo, en **Settings → Environments → prueba** deben verse los cuatro secretos (GitHub nunca
muestra su valor). Al final, borre `egtkorin-prueba.p12` de su equipo: la copia buena está en su gestor de contraseñas.

El job `prueba-sign-main` (único que referencia `PRUEBA_*`, solo en `push` a `main`) escribe el keystore
desde base64 con `umask 077` en `$RUNNER_TEMP`, firma con `apksigner` (v2 y v3) pasando las contraseñas por
variables de entorno, y lo borra en un paso que se ejecuta siempre. Si falta alguno de los cuatro secretos,
avisa (`::warning::`), no sube APK firmada y **no** hace fallar la CI.

### 3.4 Rotación

Cuando quiera cambiarla (o si sospecha que se ha filtrado): genere otra (3.1), sustituya la entrada de
su gestor de contraseñas (3.2) y los cuatro secretos (3.3, `gh secret set` sobrescribe). La siguiente APK de `main` lleva la
firma nueva: Android no la instala encima de la anterior, así que desinstale «EgtKorin (prueba)» (se pierden
sus ajustes, excepciones y registro; la app publicada no se toca) e instale la nueva. No hace falta lineage
(`apksigner rotate`) para la variante de prueba.

### 3.5 Si se pierde

No hay nada que recuperar: genere otra clave y siga 3.4. La única consecuencia es desinstalar la app de
prueba una vez.

## 4. Lista de comprobación de la persona propietaria

Acciones que solo usted puede hacer:

- [ ] Activar **Settings → Code security → Private vulnerability reporting** (sin esto el enlace
      «Report a vulnerability» de `SECURITY.md` no funciona).
- [ ] Compilar `korin` y generar la clave de las listas (1.1 y 1.2); dos copias cifradas fuera de línea.
- [ ] Crear el entorno `lists` con el secreto `LISTS_SIGNING_KEY` (1.3) y subir `data/keys/lists.pub` (1.5).
- [ ] Fusionar en `main`, ejecutar **Actions → lists → Run workflow**, verificar la release (1.6, 1.7) y
      solo entonces borrar `lists.key` del equipo (1.4).
- [ ] De vez en cuando, comprobar que el flujo `lists` sigue activo y que `lists-current` es reciente:
      GitHub desactiva los flujos programados tras 60 días sin actividad en el repositorio
      (reactivar en **Actions → lists → Enable workflow**), y una fuente que no se puede
      descargar puede detener la actualización de todas las listas, hasta tres días si es una dirección muerta (1.6). Si una ejecución remite a «Recuperación», ver 1.11.
- [ ] Generar el keystore de la APK (2.1), crear el entorno `release` con los cuatro secretos `APK_*` (2.2), dos copias
      cifradas fuera de línea, y publicar la huella en el README (2.3).
- [ ] Generar la clave de prueba (3.1), guardarla en su gestor de contraseñas (3.2) y crear el entorno `prueba` (solo `main`)
      con los cuatro secretos `PRUEBA_*` (3.3).
