# Claves de firma de EgtKorin (listas y APK)

Guía para la persona propietaria del proyecto (Egt17baa). Hay **dos claves independientes** y no deben
mezclarse nunca:

| Clave | Para qué sirve | Dónde vive | Si se pierde |
|---|---|---|---|
| **Clave de las listas** (Ed25519) | Firma `manifest.json` de la release `lists-current`; la app solo acepta listas con esa firma | Secreto de GitHub `LISTS_SIGNING_KEY` + 2 copias fuera de línea | Se genera otra y se publica una app nueva que la acepte |
| **Clave de la APK** (keystore PKCS12) | Firma la APK; Android solo deja actualizar una app firmada con la misma clave | Cuatro secretos `APK_*` + 2 copias fuera de línea | **No se puede actualizar la app**: los usuarios tendrían que desinstalar y reinstalar |

Reglas comunes:

- Las claves se crean en un equipo de confianza (sistema actualizado, sin software dudoso), nunca en el
  navegador, en un servicio web ni en un servidor de integración continua.
- Las contraseñas del keystore deben ser largas y aleatorias, generadas por un gestor de contraseñas
  (p. ej. 24 caracteres o más). No se reutilizan entre claves.
- Nada de esto se pega en incidencias, mensajes de commit, capturas de pantalla ni chats. Un secreto
  que haya salido de su sitio se considera comprometido (véanse las secciones de compromiso).
- Los secretos de Actions **no están disponibles en pull requests desde forks**: es una protección de
  GitHub y no debe desactivarse. El flujo de firma de la APK (Plan 3) solo se ejecutará en *tags* del
  propio repositorio, nunca en PR.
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

En un directorio temporal de un equipo de confianza (idealmente en un disco cifrado o en memoria,
p. ej. `/dev/shm` en Linux):

```
mkdir -m 700 ~/claves-egtkorin && cd ~/claves-egtkorin
/ruta/a/core/target/release/korin keygen --public lists.pub --secret lists.key
```

- `lists.key` (secreto): 64 caracteres hexadecimales (la semilla Ed25519) y un salto de línea. Se crea
  con permisos `0600` y `korin` se niega a sobrescribir un fichero existente.
- `lists.pub` (público): 64 caracteres hexadecimales y un salto de línea. Es público: se sube al
  repositorio.

`korin manifest sign` rechaza un secreto legible por el grupo o por otros usuarios; si copia el fichero
y cambian los permisos, use `chmod 600 lists.key`.

### 1.3 Guardar el secreto en GitHub

1. Repositorio → **Settings → Secrets and variables → Actions → New repository secret**.
2. Nombre: `LISTS_SIGNING_KEY`. Valor: el **contenido** de `lists.key` (la línea de 64 caracteres
   hexadecimales).

Alternativa que evita el portapapeles (con la CLI `gh` ya autenticada):

```
gh secret set LISTS_SIGNING_KEY < lists.key
```

El flujo `lists.yml` escribe ese valor en un fichero temporal de `$RUNNER_TEMP` con `umask 077`
(permisos `0600`), firma, y borra el fichero al terminar (paso `remove signing keys`, aunque falle
algo antes). El secreto solo se usa en el paso `sign` y nunca en ejecuciones por `push`.

### 1.4 Copias de respaldo y borrado

1. Haga **dos copias cifradas** de `lists.key` en medios distintos fuera de línea (véanse las reglas
   comunes).
2. Borre el fichero del equipo: `rm lists.key`. (En discos SSD el borrado no es garantizado; por eso
   conviene generar la clave en un disco cifrado o en memoria y no dejar otras copias.)
3. Compruebe que el secreto de GitHub funciona (apartado 1.6) antes de dar por buenas las copias.

### 1.5 Subir la clave pública

```
cp lists.pub /ruta/al/repositorio/data/keys/lists.pub
git add data/keys/lists.pub && git commit -m "data: lists public key"
```

La ruta exacta es `data/keys/lists.pub`; el flujo `lists.yml` y la app (Plan 3) la usan. Sin ese
fichero el flujo nunca publica.

### 1.6 Primera publicación

El flujo `lists.yml` solo se puede lanzar a mano desde la pestaña Actions cuando ya está en la rama
principal (`main`). Por tanto:

1. Fusione la rama de trabajo en `main` (con `data/keys/lists.pub` y el secreto ya creados).
2. **Actions → lists → Run workflow** (sin marcar `dry_run`).
3. Las ejecuciones por `push` en cualquier rama son **siempre de prueba** (usan una clave desechable
   que solo existe durante esa ejecución) y nunca publican. La ejecución programada diaria (04:41 UTC)
   publica cuando existen el secreto y la clave pública.

### 1.7 Verificar una release a mano

Cualquiera puede comprobar lo publicado, sin confiar en GitHub ni en el flujo:

```
mkdir verif && cd verif
gh release download lists-current --repo Egt17baa/EgtKorin
/ruta/a/korin manifest verify --public /ruta/al/repositorio/data/keys/lists.pub --sig manifest.sig manifest.json
```

Debe imprimir `OK lists=<n>`. (Sin `gh`, descargue los ficheros desde la página de la release
`lists-current` en el navegador.) Después compruebe cada fichero de lista contra el manifiesto: en
`manifest.json`, cada entrada de `lists` tiene `file`, `sha256` y `size`.

```
sha256sum ads-*.kfl trackers-*.kfl phishing-*.kfl malware-*.kfl hashes-*.khs
```

(use solo los ficheros que existan) y compare cada resultado con el campo `sha256` de su entrada;
`size` debe coincidir con el tamaño en bytes (`wc -c`). Si algo no coincide, **no use** esas listas y
avise según `SECURITY.md`. El formato está descrito en `docs/formats.md`.

### 1.8 Rotación planificada

La app del Plan 3 aceptará una **lista** de claves públicas. El orden importa para no dejar a nadie
sin listas válidas:

1. Genere una clave nueva (apartado 1.2) y haga sus copias de respaldo.
2. Publique una **versión de la app que acepte ambas claves** (la antigua y la nueva) y espere a que
   los usuarios se actualicen.
3. Cambie el secreto `LISTS_SIGNING_KEY` por la clave nueva y suba la nueva `data/keys/lists.pub`
   (o la lista de claves que defina el Plan 3).
4. Cuando casi nadie use ya la app antigua, publique una versión que retire la clave vieja.

### 1.9 Compromiso de la clave

Si sospecha que la clave se ha filtrado (equipo infectado, copia perdida, secreto mostrado por error):

1. **Retire de inmediato el secreto** `LISTS_SIGNING_KEY` en GitHub (así el flujo deja de publicar).
2. Genere una clave nueva en un equipo limpio.
3. Publique una app que **revoque** la clave comprometida y acepte la nueva.
4. Añada un aviso en `SECURITY.md` (sección «Claves de firma») con la fecha y lo que deben hacer los
   usuarios.
5. Mientras tanto, quien tuviera la clave podría firmar listas falsas; la protección anti-retroceso de
   la app (un manifiesto debe ser más reciente que el instalado) limita el daño de listas viejas
   pero no el de listas nuevas falsas, de ahí la urgencia del paso 3.

### 1.10 Instantánea inicial de listas en la APK (Plan 3)

La instantánea de listas que lleve la APK de fábrica debe ser **un artefacto descargado y verificado
de `lists-current`** (con el procedimiento del apartado 1.7), nunca generada durante la compilación
de la app. Motivo: KFL2 usa una clave SipHash aleatoria en cada compilación, así que generarla en el
build rompería la reproducibilidad de la APK.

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

En **Settings → Secrets and variables → Actions → New repository secret** cree:

| Secreto | Contenido |
|---|---|
| `APK_KEYSTORE` | el contenido del fichero `.b64` |
| `APK_KEYSTORE_PASSWORD` | contraseña del keystore |
| `APK_KEY_ALIAS` | `egtkorin` |
| `APK_KEY_PASSWORD` | contraseña de la clave |

Alternativa sin portapapeles: `gh secret set APK_KEYSTORE < egtkorin-release.p12.b64` (y lo mismo con
los demás, p. ej. `gh secret set APK_KEY_ALIAS --body egtkorin`; las contraseñas se pueden dar por
entrada estándar desde el gestor de contraseñas). Después borre el `.b64` del equipo.

### 2.3 Huella pública y copias de respaldo

- Publique la huella SHA-256 del certificado en `README.md` (hay una línea reservada) para que
  cualquiera compruebe que una APK es la suya. La huella es pública y no es secreta.
- Haga **dos copias cifradas** de `egtkorin-release.p12` y de sus contraseñas, fuera de línea y en
  sitios distintos. **Perder esta clave impide actualizar la app**: Android rechaza una actualización
  firmada con otra clave y los usuarios tendrían que desinstalar (perdiendo sus datos).
- Borre el keystore del equipo de trabajo tras las copias.

### 2.4 Rotación

Android permite rotar la clave de firma con APK Signature Scheme v3: `apksigner rotate` genera un
*lineage* que enlaza la clave antigua con la nueva, y las APK posteriores se firman con la nueva y el
lineage (`apksigner sign --next-signer ... --lineage ...`). Hágalo antes de que la clave antigua
caduque o ante sospecha de fuga, y publique la nueva huella en el README. El detalle exacto se
documentará en el Plan 3 cuando exista el flujo de publicación.

### 2.5 Compromiso de la clave

1. Retire los cuatro secretos `APK_*` de GitHub.
2. Rote la clave (apartado 2.4) y firme la siguiente versión con la nueva.
3. Añada un aviso en `SECURITY.md` («Claves de firma») con las versiones afectadas y la nueva huella.
4. Indique a los usuarios que solo instalen APK cuya huella coincida con la publicada en el README.

### 2.6 F-Droid

La relación con F-Droid (firma propia de F-Droid o compilación reproducible con la firma de la
persona propietaria) queda para el Plan 3. Hasta entonces, esta clave solo firma las APK que
publique el propio proyecto.
