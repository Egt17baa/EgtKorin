# Android

**Versiones de Android admitidas:** Android 14 (API 34) y posteriores (`minSdk` 34). Desde el 2026-12-11, por orden
del usuario, Android 8 a 13 no se admiten, no se compila para ellos ni se prueban.

## Entorno

El entorno de compilación Android es reproducible: las versiones están fijadas en
`android/sdk-versions.properties` y `scripts/android-sdk.sh` las instala tanto en local como en CI
(`ubuntu-latest`).

| Componente | Versión | Fuente |
|---|---|---|
| plataforma | `android-37.2` r02 (compileSdk 37.2, targetSdk 37, minSdk 34) | `repository2-3.xml` de dl.google.com, canal estable |
| build-tools | 37.0.0 | idem |
| NDK | 30.0.16248370 (r30) | idem |
| cargo-ndk | 4.1.2 (Apache-2.0 OR MIT) | crates.io |
| cargo-about | 0.9.3 (MIT OR Apache-2.0), con la característica `cli` | crates.io |

El script no usa `sdkmanager`: descarga directamente los tres zips (`platformUrl`, `buildToolsUrl`,
`ndkUrl`) y aborta si el SHA-256 de alguno no coincide con el fijado (`platformSha256`,
`buildToolsSha256`, `ndkSha256`). Así no se descarga en tiempo de ejecución ningún componente sin fijar
(las command-line tools recientes bajaban un «Android CLI» sin versión) y no se envían métricas de uso.
El manifiesto de Google solo publica SHA-1; cada SHA-256 se calculó al descargar el zip por TLS desde
dl.google.com tras comprobar que su SHA-1 coincidía con el del manifiesto (punto TOFU documentado; los
SHA-1 están en los comentarios de `sdk-versions.properties`). El script escribe además un `package.xml`
mínimo en cada paquete (lo que haría `sdkmanager`, con los datos del `source.properties` del zip ya
verificado): sin él, AGP no reconoce la plataforma 37.2 e intenta descargarla por su cuenta.

Para subir una versión: tomar la URL y el SHA-1 de `repository2-3.xml`, descargar el zip, comprobar el
SHA-1, calcular el SHA-256 y actualizar `sdk-versions.properties`.

### Requisitos previos

- JDK 17 o superior (se probó con OpenJDK 21), necesario para Gradle.
- `curl`, `unzip` y `sha256sum`.
- Linux x86_64 (el script descarga build-tools y NDK de Linux).

### Instalación

```sh
scripts/android-sdk.sh "$HOME/android-sdk"      # idempotente; imprime ANDROID_HOME=<dir>
export ANDROID_HOME="$HOME/android-sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$(sed -n 's/^ndk=//p' android/sdk-versions.properties)"
```

`ANDROID_NDK_HOME` se deriva de `sdk-versions.properties`, de modo que no queda desfasado al subir el NDK.
Cada paquete guarda el SHA-256 instalado en `.pinned-sha256`; si cambia en `sdk-versions.properties`, el
script lo reinstala. No se instala `platform-tools`: la compilación no lo necesita (AGP avisa de que su
licencia no está aceptada; es solo un aviso).

### Licencia del SDK

Descargar y usar la plataforma, build-tools y el NDK supone aceptar el Android Software Development Kit
License Agreement (el mismo que aceptaba antes `sdkmanager --licenses`) en nombre de quien ejecuta el
script. El script no escribe ningún fichero de aceptación en `licenses/`: así AGP no puede descargar por su
cuenta paquetes sin fijar. El SDK y el NDK son herramientas de compilación: no se redistribuyen con
EgtKorin ni se incluyen en el repositorio, y el APK resultante no los contiene (salvo las librerías
estáticas del NDK que enlaza el compilador). Quien no acepte esas condiciones no debe ejecutar el script.

### Rust para Android

Toolchain del workspace: 1.100.1 (`core/rust-toolchain.toml`).

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android --toolchain 1.100.1
cargo +1.100.1 install cargo-ndk --version 4.1.2 --locked   # versión = cargoNdk en sdk-versions.properties
```

`cargo-ndk` es una herramienta de compilación (no se enlaza ni se distribuye), por lo que no entra en
`NOTICE` ni en la comprobación de licencias directas.

`cargo-about` (versión = `cargoAbout` en `sdk-versions.properties`; aprobado por el titular el 2026-12-11 como
herramienta solo de compilación) genera `LICENSES/third-party-rust.txt`, los textos completos de las licencias de las
crates del motor (ver «Pantalla "Licencias"»). Tampoco se distribuye:

```sh
cargo +1.100.1 install cargo-about --version 0.9.3 --features cli --locked   # versión = cargoAbout
```

## Compilar

Desde `android/` (con `ANDROID_HOME` y `ANDROID_NDK_HOME` como arriba, o `android/local.properties` con `sdk.dir=...`):

```sh
./gradlew :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:licensee detekt ktlintCheck
```

- `buildRustLibs` (conectada a `preBuild`) ejecuta `cargo ndk` desde `core/`, de modo que se aplican las opciones de
  enlazado de 16 KB de `core/.cargo/config.toml`, y deja las `.so` en `app/build/generated/jniLibs` (las de release y
  prueba). `buildRustLibsHeapStats` compila la de la compilación debug (la APK de las pruebas instrumentadas) en
  `app/build/generated/jniLibsHeapStats` con la función de cargo `heap-stats`: un asignador global que cuenta el montón
  Rust del motor (`nativeHeapLiveBytes`, `nativeHeapTakePeakBytes`; `FilterSoakTest` lo exige). Ese `unsafe` extra solo
  existe en esa compilación de pruebas; en release y prueba la función no está y ambas llamadas devuelven `-1`. La misma
  `.so` lleva también la función `test-hooks` (Plan 5b): los ganchos que hacen caer o colgarse el analizador aislado en
  las pruebas de extremo a extremo («Antimalware de archivos (Plan 5b)»); release y prueba tampoco la tienen. Las dos
  tareas comparten el directorio de cargo y nunca corren a la vez (`mustRunAfter`). `-Pegtkorin.abis=x86_64` compila una
  sola ABI (por defecto, `arm64-v8a,armeabi-v7a,x86_64`). La misma lista fija `abiFilters` del APK: el APK solo lleva
  las ABI que tienen `libkorin_jni.so` (sin el filtro, una `.so` de una dependencia, como
  `libandroidx.graphics.path.so`, añadía `lib/x86/` sin el motor, y un dispositivo x86 se quedaba sin él). La CI lo
  comprueba en ambos APK. Una `RUSTFLAGS` exportada se descarta para no perder esas opciones.
- Las pruebas JVM compilan antes la `libkorin_jni.so` del equipo (`cargo build -p korin-jni --release
  --locked`, tarea `buildHostKorinJni`) y la cargan: si falta, `KorinNativeHostTest` falla con un mensaje claro.
- `assembleRelease` genera un APK **sin firmar** con R8; las reglas `-keep` de `app/proguard-rules.pro`
  protegen `KorinException` y `KorinNative`, que el código nativo busca por nombre. Las `-keepnames` conservan solo los
  nombres por los que `safeLog` quita líneas del registro (la lista `UNSAID` de `SafeLog.kt`; `SafeLogTest` las compara).
  Una lambda que no es una clase propia, o un método integrado en quien lo llama, acaba en una clase con cualquier
  nombre: `scripts/check_r8_names.py` mira el `mapping.txt` de release (job **build**) y falla si pasa con algo de las
  clases de `report` que llaman a un proveedor o con una lambda de otra, salvo las que nombra
  `scripts/report_lambdas.txt`, o si el mapa no está entero (su SHA-256 va en la cabecera). `ReportFileTest` exige que
  las lambdas compiladas de `report` sean justo las de esa lista.
- Maven Central puede responder 429 (límite de peticiones): vuelva a lanzar la orden tras una pausa, o exporte
  `GRADLE_OPTS="-Dorg.gradle.internal.repository.max.tentatives=7 -Dorg.gradle.internal.repository.initial.backoff=500"`
  (lo que hace el job `gradle-deps` de la CI) para que Gradle reintente. No hay espejos configurados en el repositorio.
- ktlint: el plugin `ktlintGradle` está en 15.0.0 (Plan 5b, tarea 0) y el motor ktlint sigue fijado a 1.8.0
  (`ktlint` en `android/gradle/libs.versions.toml`, `version.set` en el bloque `ktlint { }`): el motor 1.5.0
  arrastra una versión de logback-core con avisos de seguridad y 1.8.0 usa la 1.3.16. En 15.0.0 la extensión dice
  1.8.0, pero el plugin la sustituye por la versión de `ktlint-plugins.properties` y, si ese fichero no existe (es
  nuestro caso), por 1.5.0 (`KtlintBasePlugin.kt`, `orElse("1.5.0")`, también en el JAR publicado). Se quitará el
  ajuste cuando el motor efectivo por defecto sea ≥ 1.8.0. El JAR de 15.0.0 lleva dentro, sin reubicar, la
  biblioteca estándar de Kotlin 2.1.10, kotlinx-serialization-core y `org.jetbrains:annotations` 13.0 (Apache-2.0);
  no son artefactos de Maven aparte, así que no tienen entrada propia en `verification-metadata.xml`.
- Compose 2026.12.00 (1.13) exige `compileSdk` 37.1 o superior; por eso la plataforma es `android-37.2`.

### Instantánea de listas incluida

El APK lleva una copia de las listas de la release `lists-current`, verificada antes de empaquetarla.

- La tarea `fetchListsSnapshot` (conectada a las variantes como directorio de assets generado, de modo que `assemble*`,
  `lint` y compañía dependen de ella) construye el CLI `korin` (`buildKorinCli`) y ejecuta `scripts/fetch_snapshot.py`:
  descarga `manifest.json`, `manifest.sig` y cada lista de
  `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/`, comprueba la firma con
  `korin manifest verify --public data/keys/lists.pub` y, después, tamaño y SHA-256 de cada lista contra el manifiesto
  firmado. La tarea elimina de la raíz de assets cualquier resto que no sea `lists/`. Solo si todo pasa se escribe
  `app/build/generated/assets/lists/lists/` (el APK las incluye en `assets/lists/`); si algo falla, el script sale con 1
  y no deja salida parcial. No existe ningún modo para omitir la verificación.
- Suelo (CRY-004): `android/lists-snapshot.lock` (`manifest_sha256` y `generated_at`) es el suelo de la
  instantánea que entra en la APK. `fetch_snapshot.py --lock` acepta el `manifest.json` verificado solo si su
  `generated_at` no es anterior al del lock (con el mismo `generated_at`, solo si tiene ese mismo SHA-256) y no
  pasa de 48 h en el futuro. Así una APK nunca lleva listas más antiguas que las registradas por un commit, y una
  publicación diaria nueva de `lists-current` no rompe la compilación. El script imprime el SHA-256 y el
  `generated_at` del manifiesto que empaqueta, y `release.yml` los lee de la APK firmada y los escribe en las
  notas de la versión.
- Edad: `release.yml` no sigue si las listas de la APK que acaba de compilar tienen más de 6 días o una fecha futura
  (`scripts/check_snapshot_age.py`; un ensayo lo dice y sigue), y lo vuelve a mirar en la APK firmada justo antes de
  publicarla: la firma espera una aprobación, y mientras tanto las listas envejecen. Cuenta la más antigua: la de un tipo que va en `carried`
  es la suya. La app las da por atrasadas a los 7, y nadie debe instalarla ya así. En una compilación normal no hay tope.
- El lock es además la entrada de caché de la tarea: mientras no cambie, la tarea sigue al día sin ninguna
  petición de red; una compilación limpia (la de la CI) es la que toma la instantánea publicada más reciente.
- Subir el suelo es un commit normal en la rama de trabajo (nunca un flujo que escriba en `main`):

  ```sh
  (cd core && cargo build --locked --release -p korin-cli)
  python3 scripts/fetch_snapshot.py --public data/keys/lists.pub --korin core/target/release/korin \
    --out "$(mktemp -d)/snapshot" --write-lock android/lists-snapshot.lock
  git add android/lists-snapshot.lock && git commit -m "chore(android): raise the lists snapshot floor"
  ```

  `--write-lock` hace las mismas comprobaciones, con el lock existente como suelo (nunca lo hace retroceder), y
  solo escribe si todas pasan. Entre subidas, el actualizador renueva las listas en el móvil.
- Compilación sin red: `./gradlew :app:assembleDebug -PlistsSnapshotDir=<carpeta>` ejecuta
  `fetch_snapshot.py --from <carpeta>`, con las mismas comprobaciones, sobre una carpeta local (por ejemplo,
  una descarga previa). Una ruta relativa se interpreta respecto al directorio del proyecto raíz de Gradle
  (`android/`), no respecto al directorio desde el que se lanzó el demonio. La CI usa la release real en todos los jobs
  salvo `emulator`, que fabrica sus listas en la misma ejecución («Comprobador de enlaces de punta a punta»); ninguna APK
  de ese job sale de él.
- Las claves públicas del manifiesto llegan a la app como el campo `BuildConfig.LISTS_PUBLIC_KEYS_HEX`, que Gradle
  calcula (`listsPublicKeysHex` en `app/build.gradle.kts`) a partir de todos los `data/keys/*.pub` y que lee
  `ListsKeys.PUBLIC_KEYS_HEX` (de 1 a 8, ordenados por nombre;
  hoy solo `lists.pub`, y `lists-previous.pub` durante una rotación de `docs/claves.md`); no hay copia manual en
  `android/` ni recurso que se pueda resolver en tiempo de ejecución (CRY-005, parcial).
- En la app, `BundledLists.verify()` repite la comprobación en el dispositivo con el motor nativo
  (`nativeVerifyManifest` y `nativeCheckListFile`) y devuelve `Verified`, `Invalid(motivo)` o
  `EngineUnavailable`; nunca lanza excepciones. Lee y calcula el hash de todas las listas, así que debe
  llamarse fuera del hilo principal. El JSON del motor se lee con un lector mínimo propio
  (`MiniJson`), porque `org.json` es solo un stub en las pruebas JVM y no hay biblioteca JSON entre las
  dependencias.

### Verificación de dependencias

`android/gradle/verification-metadata.xml` fija el SHA-256 de cada artefacto (plugins, classpaths de la app,
lint, detekt y ktlint): si los bytes cambian, la compilación falla. Al cambiar o añadir una dependencia o
plugin, regénerelo con las mismas tareas que ejecuta la CI y revise el diff antes de confirmarlo:

```sh
cd android
./gradlew --write-verification-metadata sha256 :app:assembleDebug :app:assembleRelease \
  :app:testDebugUnitTest :app:lintDebug detekt ktlintCheck :app:licensee :app:assembleDebugAndroidTest
./gradlew :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:licensee detekt ktlintCheck   # con verificación
```

La CI ejecuta esa misma orden de escritura tras compilar y exige `git diff --exit-code` sobre el fichero: así
comprueba que Maven Central y Google Maven sirven exactamente los bytes fijados.

#### Firmas de las dependencias

La huella impide que un archivo cambie después; no dice quién lo hizo el día que se fijó. Eso lo dicen dos ficheros
de `android/gradle`, que comprueba `scripts/check_dependency_signatures.py`:

- `dependency-signatures.txt`: una fila por componente, con la huella completa de la clave que lo firmó y un resumen
  de sus archivos y sus SHA-256. Lo escribe el guion.
- `dependency-keys.toml`: de quién es cada clave, para qué grupos vale, qué otra fuente lo dice, y las excepciones:
  los archivos sin firma o con una que no basta, uno a uno, con su SHA-256 y el motivo. Se escribe a mano.

`check` no usa la red. Corre en cada `core.yml` y en la puerta de publicar, y sale rojo si un archivo no tiene ni fila
ni excepción, si cambió una huella, si la clave no es de ese grupo, si sobra algo o si el fichero de Gradle tiene algo
que deje entrar un archivo sin su SHA-256. `verify` usa la red solo para lo nuevo o cambiado: exige el archivo fijado,
una firma buena de una clave del grupo, hecha antes de que caducara, y que la clave no esté revocada. Al cambiar una
dependencia, con los metadatos ya regenerados:

```sh
python3 scripts/check_dependency_signatures.py verify --write
```

Las firmas se comprueban al cambiar una dependencia, no en cada compilación (decidido el 2027-01-01): un archivo ya
fijado no puede cambiar sin cambiar su huella, así que volver a mirar su firma no diría nada nuevo. Por eso
`verify-signatures` se queda en `false`.

- **Clave que no es del grupo:** no se añade sin más. Se busca en dos fuentes de quién es (su página, u otros proyectos
  que la acepten para ese grupo) y se escriben en `dependency-keys.toml`.
- **Sin firma:** una excepción nueva, con la huella que da el guion y el motivo. Se quita la de la versión anterior.
- **Un servidor se niega** (403, 429): el guion para ahí. Se espera; no se repite en bucle.
- **SHA-1 y fechas:** una firma nueva con SHA-1, de texto o con fecha futura no vale. Las viejas con SHA-1, de 2019 o
  antes, están por su nombre en `dependency-keys.toml` (`sha1`). Lo que ninguna firma dice es si quien tiene una clave
  caducada le puso una fecha anterior.
- **Filas escritas a mano:** `check` solo compara ficheros y no las distingue. El trabajo `signatures` de `core.yml` parte
  de la tabla de un commit ya revisado (`SIGNATURES_BASE`), repite `verify` con lo que cambió desde entonces y exige la
  misma tabla, byte a byte. La puerta pide `core.yml` en verde. Si nada cambió, no pide nada a la red; si un servidor se
  niega, sale rojo con el motivo y se repite más tarde.
- **Claves y excepciones nuevas:** ese trabajo las escribe en su resumen. Decidir si valen es de una persona.
- **Cómo avanza `SIGNATURES_BASE`:** lo mueve el titular, a mano, en un commit que solo cambie esa línea. El nuevo valor es
  el identificador completo de un commit de `main` con el trabajo `signatures` en verde y las claves y excepciones de su
  resumen ya miradas. Conviene moverlo después de cada cambio de dependencias, para que no se vuelva a pedir lo mismo en
  cada ejecución. Cuando no es el que tenía `main`, el trabajo lo dice en su resumen, rehace la tabla del commit nuevo
  desde la del anterior y exige la misma. El commit tiene que seguir existiendo en GitHub: la rama que lo trae se une con
  un *merge* que conserve sus commits.

#### Regeneración en CI y commits base (`verification-metadata.yml`)

El flujo manual `.github/workflows/verification-metadata.yml` regenera el fichero desde cero en un runner limpio y
lo publica como artefacto `verification-metadata`, con la tabla de firmas, solo si ninguna entrada cambió de SHA-256 y
lo nuevo tiene su firma comprobada (`verify`, arriba). Compara cada entrada
regenerada con el fichero confirmado y con **cada** commit de `VERIFICATION_BASELINE_REFS` (identificadores
completos separados por espacios): de cada uno se descarga el commit (profundidad 1), su fichero de metadatos tiene
que existir, y la entrada regenerada debe conservar todo SHA-256 fijado allí. Si dos commits base fijan hashes
distintos para la misma entrada, el flujo falla. Así una entrada que se poda y vuelve más tarde conserva su hash.

- **Solo se añade, nunca se quita ni se sustituye.** Un commit entra en la lista solo si su
  `verification-metadata.xml` es, sin modificar, el artefacto de una ejecución en verde de este flujo (el primero,
  `ebce8d0`, es la excepción documentada: el último fichero crecido de forma incremental).
- Cambiar el flujo lanza por sí solo una regeneración (su filtro `push`); esa ejecución no se usa para nada salvo
  que se quiera.
- **Al integrar la rama**, todos los commits de la lista tienen que seguir existiendo en el repositorio de GitHub.
  Un *squash merge* que borra la rama los pierde y el flujo fallaría en el checkout. Hay que integrar con un merge
  que conserve los commits, o antes sustituir la lista por commits alcanzables desde `main` (se decide
  al cerrar la rama).

### Restricciones sobre módulos de AGP 9.5.3 (temporales)

AGP 9.5.3 (y licensee, en el caso de plexus-utils) trae al build versiones de algunos módulos con avisos de
seguridad. Son herramientas de compilación: **ninguno llega a la APK** (`releaseRuntimeClasspath` no cambia). Hasta
que haya AGP 9.6.0 estable, unas restricciones (`constraints`) los suben a versiones corregidas; solo suben módulos
que el informe de dependencias muestra resueltos, nunca añaden uno nuevo:

- `android/build.gradle.kts`, bloque `buildscript { dependencies { constraints { … } } }` (classpath de plugins):
  BouncyCastle `bcprov-jdk18on`, `bcpkix-jdk18on` y `bcutil-jdk18on` 1.86 (las tres iguales), Guava 33.7.2-jre,
  jose4j 0.9.7 (bundletool), jdom2 2.0.6.1 (jetifier), plexus-utils 3.6.1 (licensee) y commons-lang3 3.18.0.
- `android/app/build.gradle.kts`, configuración `androidLintTool` (el classpath propio de la herramienta lint):
  BouncyCastle 1.86, Guava 33.7.2-jre, httpclient 4.5.14 y commons-lang3 3.18.0.

BouncyCastle, Guava y httpclient van a la versión que pide AGP 9.6.0-alpha08; jose4j, a 0.9.7 (la 0.9.6 corrige el
aviso y la 0.9.7 es el único parche posterior); los demás, a la menor versión corregida. Los identificadores de los
avisos (según OSV a 2026-12-08) están en cada `because(…)`. Las configuraciones de variante (`*CompileClasspath`,
`*RuntimeClasspath`) no se tocan. Única excepción: en `android/app/build.gradle.kts` un bloque propio pone Guava
33.7.2-jre en el bucket `ksp`, el classpath del procesador de Room (`room-compiler` 2.8.5 trae Guava 33.2.1-jre; solo
de compilación, no entra en la APK). Ese bloque se borra cuando `room-compiler` resuelva por sí solo Guava 33.7.2 o
posterior (se comprueba en cada actualización de Room); no depende de AGP 9.6. **Al pasar a AGP 9.6.0 o posterior se
borran los dos bloques de arriba (`buildscript` y `androidLintTool`)** y se regenera `verification-metadata.xml`.

### Avisos de seguridad semanales (`dependencies.yml`)

El flujo `.github/workflows/dependencies.yml` (job `advisories`, **no** es un check obligatorio) ejecuta
`scripts/gradle-advisories.py` contra OSV (`https://api.osv.dev`):

- **Módulos de Gradle:** **todos** los componentes de `android/gradle/verification-metadata.xml`, tengan el artefacto
  que tengan. Una versión con solo `.pom`/`.module` puede ser la raíz de una librería Kotlin Multiplatform (okio,
  Room, DataStore, corrutinas...): Gradle la resuelve por su metadata a la variante `-jvm` o `-android` que sí se
  ejecuta, y el aviso suele publicarse solo con la coordenada de la raíz. Si una versión que de verdad perdió la
  resolución de conflictos tiene un aviso, sale igualmente y se acepta con una línea en
  `android/advisory-exceptions.txt` que diga por qué no se ejecuta y hasta cuándo. Se pregunta por la versión exacta
  (ecosistema Maven); el script nunca compara rangos de versiones de Maven.
- **Acciones de los flujos:** **todas** las líneas `uses: owner/repo@<sha>` fijadas a un commit, en el ecosistema
  «GitHub Actions». OSV no evalúa versiones en ese ecosistema, así que se pide el paquete sin versión (tal como está
  escrito y, si difiere, en minúsculas; los nombres se comparan sin distinguir mayúsculas) y el script compara los
  rangos de cada aviso. Solo se compara un comentario que empiece por `vX.Y.Z` (tres partes numéricas), y solo contra
  rangos numéricos o una lista `versions`. **Lo que el script no puede decidir cuenta como afectado**: un rango no
  numérico, una entrada con algún rango que no se puede comparar (por ejemplo, `GIT`, aunque traiga también una lista
  `versions` sin nuestra versión), una lista `versions` con algún elemento que no es una versión numérica, una entrada
  sin rangos ni lista de versiones, una entrada sin paquete o un aviso sin entrada para ese paquete.
- **Lo que el script no puede leer para la ejecución** (sale con código 2, «could not run», con el fichero y la
  línea si es un flujo): sin librería YAML, el script cuenta en el texto completo de cada flujo todas las
  apariciones de la clave (`uses`, una comilla de cierre opcional, espacios o saltos de línea y `:`), estén donde
  estén (comentario, valor entre comillas, mapa en línea, continuación), y cada una tiene que estar en una línea
  `uses: owner/repo@<sha> # vX.Y.Z` simple que el script lee entera; la ejecución imprime las claves encontradas y
  las leídas, que deben coincidir. Cualquier otra forma detiene la comprobación, y también un escape `\x`, `\u` o
  `\U` en cualquier parte del flujo, una clave explícita `?`, un alias como clave y una acción `docker://` o local
  que no sea un flujo de este directorio. Coste aceptado: ni un comentario ni un script `run` pueden llevar `uses`
  seguido de `:` (la palabra sola sí). También la detiene una respuesta de OSV que no sea un único documento JSON con la
  forma esperada (claves repetidas incluidas), un `withdrawn` que no sea una fecha RFC 3339 pasada y una
  paginación que repite un token o pasa de 100 páginas.
- **Límite del lector de flujos:** lee líneas, no es un analizador de YAML, y no sustituye la lectura de una
  persona: cualquier cambio en `.github/` tiene que leerlo una persona.
- **Versión no comparable:** una acción cuyo comentario no empieza por `vX.Y.Z` (`# v4`, `# 4.1.0`,
  `# v4.1.0-beta`, o sin versión, como `dtolnay/rust-toolchain`, fijada a la cabeza de su rama `stable`) se consulta
  igualmente, pero **cualquier aviso de OSV para ese paquete cuenta**; sale una nota por línea. Su texto de versión
  (el que se escribe en una excepción) es la primera palabra del comentario si empieza por un dígito o por `v` y un
  dígito (`v4`, `4.1.0`, `v4.1.0-beta`) y, si no, `unversioned`. `# v4` ya no se compara como 4.0.0: el commit puede
  ser cualquier versión posterior.
- **Límite conocido:** la versión se toma del comentario; la etiqueta la comprueba quien revisa el cambio.
- **Lo que ningún control de avisos cubre** (DEP-5a-03): (a) las copias sombreadas o empaquetadas dentro de otros
  jars (`kotlin-compiler-embeddable`, lint, bundletool), que OSV atribuye a la coordenada original y no a la
  librería que las lleva; (b) la distribución de Gradle (9.9.3; OSV no tiene nada para `org.gradle:gradle*`), los zips
  del SDK y del NDK, el JDK (Temurin, fijado por versión y SHA-256 en `android/sdk-versions.properties`) y el toolchain de Rust (solo
  `cargo deny check advisories` mira los crates, no el compilador). Consultar las raíces KMP no lo resuelve. Un
  control para (a) sería OWASP Dependency-Check, que es una dependencia de compilación nueva y necesita la
  aprobación del usuario.
- Tres notas que nunca hacen fallar la ejecución: `cargo update --dry-run` en `core` y en `core/fuzz`
  (actualizaciones semver pendientes) y la versión de Rust fijada frente a la del canal estable.

Se ejecuta cada miércoles a las 05:43 UTC, a mano (`workflow_dispatch`) y en cada `push` que cambie los metadatos, el
fichero de excepciones, el script o cualquier flujo de `.github/workflows/` (todo lo que lee el script: un `uses:` nuevo
o cambiado se comprueba en el mismo `push`). **El cron solo se ejecuta desde `main`** (la rama por defecto): en otra
rama no hay ejecución semanal. Aparte, el job semanal `advisories` de `core.yml` pasa `cargo deny check advisories`
sobre `core/Cargo.toml` y sobre `core/fuzz/Cargo.toml`.

**Cómo leer una ejecución en rojo.** GitHub la envía por correo. El paso «Gradle modules and workflow actions (OSV)»
imprime cada aviso con módulo, versión, identificadores GHSA y CVE, gravedad y versión corregida, y una línea
`::error::` por problema:

- `advisory without exception`: aviso nuevo. Se actualiza el módulo (o la acción) a la versión corregida, o se añade
  una excepción si no hay corrección utilizable.
- `exception line N expired`: la excepción caducó; se revisa de nuevo y se renueva con nueva fecha o se quita.
- `exception line N matches nothing`: el aviso ya no aparece (módulo actualizado o aviso retirado); se borra la línea.
- `the advisory check could not run` (código 2): fallo de red o de lectura, o una respuesta de OSV con una
  estructura inesperada (la línea nombra el tipo de excepción). Se relanza; si persiste, se corrige la causa. Un
  check que no puede ejecutarse nunca sale en verde.

**Cómo añadir una excepción.** Una línea en `android/advisory-exceptions.txt`: `ID MÓDULO VERSIÓN CADUCIDAD MOTIVO`,
por ejemplo `GHSA-qqpg-mvqg-649v ch.qos.logback:logback-core 1.3.16 2027-03-08 no fix in the 1.3.x line ktlint uses`.
El ID es el de OSV (GHSA-…) o un alias (CVE-…); el módulo es `grupo:nombre` (o `owner/repo[/ruta]` para una acción,
como en el flujo); la versión es la exacta (para una acción, `X.Y.Z` o el texto de versión no comparable,
`unversioned` incluido); la excepción vale hasta el día de caducidad incluido. Caducidad corta (unos tres meses) y
motivo concreto.

Hoy hay cuatro excepciones, todas hasta el 2027-03-08:

- Los avisos BAJOS de logback-core 1.3.16 (GHSA-qqpg-mvqg-649v, GHSA-p47f-322f-whfh y GHSA-jhq6-gfmj-v8fx): no hay
  corrección en la rama 1.3.x que usa ktlint (la última es la 1.3.16; las correcciones empiezan en 1.5.25). El riesgo
  es bajo: es solo de compilación, dentro del proceso de ktlint, sin entrada serializada que no sea de confianza, y
  no entra en la APK. No se probó forzar logback 1.5.x en la configuración de ktlint (hace falta Gradle).
- GHSA-r937-wjx7-w2jp en `org.jetbrains.kotlin:kotlin-gradle-plugin` 2.2.10: de esa versión solo está fijado el
  `.module`, perdió la resolución de conflictos frente a la 2.5.0 y no se ejecuta; el script la consulta igualmente
  (ver arriba).

**Revisiones pendientes (disparadores).**

- AGP 9.6.0 estable: se borran los dos bloques de restricciones de D3b (`buildscript` en `android/build.gradle.kts` y
  `androidLintTool` en `android/app/build.gradle.kts`) y se regenera `verification-metadata.xml`.
- ktlint-gradle: el plugin pasó a 15.0.0 el 2026-12-10 (Plan 5b, tarea 0); el ajuste del motor sigue porque el
  motor efectivo por defecto es 1.5.0 (arriba). La comprobación se repite **el 2026-12-22 o después** (Plan 5b,
  tarea 29): versión estable más reciente (15.0.1 tenía etiqueta en GitHub y no estaba en el Gradle Plugin Portal el
  2026-12-10) y su motor efectivo por defecto.
- Cada fecha de caducidad de `android/advisory-exceptions.txt`.
- En cada actualización de Room: si `room-compiler` ya resuelve Guava 33.7.2 o posterior, se borra la restricción de
  Guava del bucket `ksp`.
- La regla de los commits base de `verification-metadata.yml` (arriba): solo se añaden, y deben seguir existiendo al
  integrar la rama.

### Almacenamiento (Plan 4, tarea 6)

- **Room** 2.8.5 (`androidx.room:room-runtime`, Apache-2.0): registro de bloqueos (se borra a los 7 días,
  `BLOCK_EVENT_RETENTION_MS`) y excepciones del usuario. El código de los DAO lo genera `room-compiler`
  (Apache-2.0) con **KSP** 2.3.15 (`com.google.devtools.ksp`, Apache-2.0); los dos son herramientas de
  compilación y no entran en la APK. El esquema de cada versión, desde la 6, lo escribe Room en
  `android/app/schemas/<AppDatabase>/<versión>.json` (`exportSchema = true`, `room.schemaLocation` de KSP, sin el plugin
  de Gradle de Room) y va en el repositorio.
  Cada escritura se fuerza al disco antes de darse por hecha (`PRAGMA synchronous=FULL` en cada conexión que se abre,
  `AppDatabase.build`): al mover un archivo a la cuarentena, el original se borra cuando la fila que dice dónde está su
  copia ya está escrita, y un corte de corriente no puede deshacerla. Vale para toda la base de datos, también para el
  registro de bloqueos. Límite conocido: un almacenamiento que dice «escrito» sin haber escrito.
- **DataStore** 1.3.0 (`androidx.datastore:datastore-preferences`, Apache-2.0): ajustes. Arrastra Okio y
  kotlinx-atomicfu (Apache-2.0) y el runtime *lite* de Protocol Buffers reempaquetado por AndroidX
  (`datastore-preferences-external-protobuf`, BSD-3-Clause, indirecta y permitida por la política de licencias;
  su aviso está en `NOTICE`).
- Inyección manual: `EgtKorinApplication` crea un único `AppGraph` (DataStore exige un solo almacén activo por
  fichero y proceso), que expone el único `NativeLoader` del proceso (el mismo que usa `KorinNative`).
- Los dominios de las excepciones se normalizan antes de guardarse (`DomainNames`: minúsculas, sin punto final,
  IDN a punycode con `java.net.IDN`, mismas reglas que `korin-core`).

### Actualizador de listas (Plan 4, tarea 8)

- **WorkManager** 2.12.0 (`androidx.work:work-runtime`, Apache-2.0; arrastra AndroidX Startup, Lifecycle,
  Tracing, Concurrent Futures, el `listenablefuture` de Guava y JSpecify, todos Apache-2.0). `UpdateScheduler`
  programa un único trabajo periódico de 24 h (`lists-update`, `ExistingPeriodicWorkPolicy.UPDATE`) con batería
  no baja y red sin medir o, si el usuario lo elige, cualquier red. `AppGraph.startListsMaintenance()` (desde
  `MainActivity`) instala la instantánea y mantiene la programación al día con el ajuste y con el filtro.
- **Con el filtro encendido** ningún trabajo pide red a WorkManager. WorkManager exige que la red predeterminada de la
  app esté validada, y en Android 17 esa red es nuestra propia VPN: si Android no la valida, el trabajo no empieza
  nunca. La red la mira el propio `UpdateWorker` (`UpdateNetworks`: las del móvil con internet, nunca nuestra VPN); si no
  hay ninguna que valga, vuelve a mirar a los 30 min, 60, 90… hasta 5 h. Con «solo con Wi-Fi» la descarga va atada a
  la red encontrada (`Network.openConnection`), que es una wifi u otra red sin límite de datos: la que Android da por
  sin medir, que puede ser la de datos móviles en una tarifa sin límite.
- **Con el filtro apagado** una VPN es de otra app, y la descarga nunca sale fuera de ella: solo se usa la red
  predeterminada que da Android, y si no vale (con límite de datos, bloqueada), espera.
- Un fallo con una red que Android no da por buena (la página de entrada de un hotel puede contestar en lugar del
  servidor) se reintenta siempre; con una que sí, solo los pasajeros, y los demás esperan a la diaria siguiente.
- **«Actualizar ahora»** (`UpdateNow`) hace un intento en el acto, sin cola, y los ajustes dicen que está en marcha y
  después su resultado. Solo sin red pasa a la cola (`lists-update-now`, `ExistingWorkPolicy.REPLACE`: ocupa el lugar
  de uno anterior que esperase). Al encender o apagar el filtro, el que espera se vuelve a encolar con lo que debe
  esperar entonces; tras una diaria que ha ido bien, se quita. `UpdateWithFilterOnTest` hace las dos cosas en el emulador con el filtro encendido.
- Descarga (`HttpsListsDownloader`): cliente HTTP de la plataforma, solo
  `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/` y redirecciones (seguidas a mano) solo a
  `objects.githubusercontent.com` y `release-assets.githubusercontent.com` por HTTPS y puerto 443; 15 s para conectar,
  60 s por lectura y 5 min como máximo por fichero (redirecciones incluidas), para que un servidor que gotea bytes no
  retenga la ejecución; sin caché ni compresión. Topes: manifiesto 1 MiB, firma 64 bytes, cada lista su `size` firmado y
  como mucho 64 MiB; nunca se lee más de un byte por encima del tope.
- Verificación (`ListsUpdater`): firma con `nativeVerifyManifest` y `ListsKeys`; `generated_at` estrictamente posterior
  al instalado (igual: al día si sus ficheros siguen intactos; menor: `ROLLBACK`) y como mucho 48 h por delante del
  reloj del móvil (`CLOCK_SKEW`). Firma que no verifica: `BAD_SIGNATURE`; firma válida sobre un JSON que no se puede
  leer (`invalid manifest JSON`): `BAD_FILE`. Tipos: `ads`, `trackers`, `phishing`, `malware`, `hashes` (`.khs`) y,
  desde el Plan 5c (tarea 11), los de «Precaución» `shorteners`, `hosting` y `psl` (`.kps`; `CAUTION_KINDS`), que se
  instalan y comprueban igual pero nunca entran en el `configJson` del filtro ni pasan por nunca bloquear. Una entrada
  de un tipo que esta versión no conoce se ignora entera: el motor la cuenta en `ignored`, y la app no
  la descarga, ni la carga, ni la instala, ni la cuenta como lista instalada. Cada lista con nombre
  `<kind>-<16 hex del sha256>.<kfl|khs|kps>`, tamaño y
  SHA-256 comprobados por ruta (`nativeCheckListFileAt`: el motor lee el fichero a trozos y nunca pasa por el montón de
  Java; un fichero que no puede abrir, `cannot read list …`, o cuya lectura falla a medias, `read error: …`, es
  `STORAGE` y no `BAD_FILE`) y carga de prueba en el motor (`nativeValidateListFile`) en el directorio de preparación.
  Una lista activa con el mismo nombre y hash se enlaza (o copia) sin descargarla; si no se puede leer, se descarga de
  nuevo. Un error inesperado termina la ejecución con `STORAGE` (la cancelación se propaga) y el aviso de cambio
  (`OnListsChanged`) no puede deshacer ni ocultar una actualización ya hecha.
- Generaciones (`FileListsStore`, en `noBackupFilesDir/lists`): `stage-*` (preparación), `gen-*` (generaciones
  inmutables) y el puntero `active` (generación, `generated_at`, listas), que se escribe el último con fichero
  temporal, `fsync`, renombrado atómico y `fsync` del directorio. Ese puntero es el estado anti-retroceso. Un
  fallo en cualquier punto deja activa la generación anterior; la siguiente ejecución limpia los restos. Tras un
  cambio, la generación anterior sigue en disco hasta el siguiente `stageDir()` (la siguiente ejecución), así
  que quien aún lea sus ficheros (el filtro de la tarea 9, hasta que recargue) nunca los ve desaparecer. El
  suelo anti-retroceso es el `generated_at` del puntero aunque falten los ficheros: entonces se puede volver a
  instalar esa misma generación (descargada o de la APK), nunca una anterior.
- Conjunto de claves y puntero ilegible (revisión de seguridad, CRY-007 y CRY-008): el puntero (`egtkorin-lists 4`, o 5;
  los formatos 1 a 3 se siguen leyendo) guarda también `keys=`, la huella (SHA-256) del conjunto de claves con el que se
  verificó la generación. Si no coincide con el de la app (una clave se retiró) o falta (puntero 1), la app
  vuelve a verificar el manifiesto guardado con las claves actuales antes de cualquier descarga o instalación
  de la instantánea (`revalidate`): si verifica, lo apunta en memoria (esa generación, con esas claves; `ListsStore.vouched`) y
  después reescribe el puntero: decide la firma, no la escritura, y con el almacenamiento lleno las listas siguen
  contando en ese proceso. Al filtro se le avisa en ese momento, antes de la instantánea y de la descarga. Si el
  manifiesto no se pudo leer no cuentan, y se reintenta en el mismo proceso y sin red tras 1, 2, 4… minutos y luego
  cada 60 (`retryWhileNotReady`); mientras, Ajustes dice que no se pudieron guardar. Si no verifica, `reset()` borra generaciones y suelo
  y se instala la instantánea de la APK (el suelo anti-retroceso es del conjunto de claves; `docs/claves.md` §1.9).
  Mientras no se sabe, esas listas no cuentan para nada (`ListsStore.trusted`): ni el filtro, ni los enlaces, ni los
  análisis, ni el informe las leen (`TrustedReadersTest`). Antes de borrarlas se olvida, en la base de datos, con qué lista se comparó cada resultado
  (`OnListsRevoked`, `ListStampsDao.forget`): ningún resultado bueno queda como comparado, aunque la lista siguiente
  lleve la misma fecha, y se compara otra vez. Lo que estaba marcado (malware conocido o en la lista de apps espía,
  archivo o app) lo sigue estando hasta que mire los mismos bytes una lista no más antigua que la retirada
  (`takesNoMarkBack`): guarda la menor de tres fechas, la suya, la de la lista retirada y hoy, menos un segundo, para
  que una fecha en el futuro no lo deje así siempre y una lista de la misma fecha no pase por ya comparada. Mientras,
  la fila se queda como está y no suena nada. Si no se puede olvidar, no se borra nada y se reintenta en la ejecución
  siguiente.
  Un puntero que existe pero no se puede leer o está corrupto **no** es «nada instalado» (revisión final I7,
  `recoverPointer`), y su recuperación **nunca baja el suelo anti-retroceso** (re-revisión N2). Se vuelve a
  verificar desde cero cada `gen-*` con las claves actuales: manifiesto y firma, y después nombre, tamaño y
  SHA-256 firmados de cada lista (por ruta, como en la actualización). El suelo es el `generated_at` más
  reciente de las generaciones cuyo manifiesto firmado verifica, aunque alguna de sus listas ya no. Entonces,
  exactamente:
  - si alguna generación no verifica, se olvida también con qué se comparó cada resultado, aunque otra se recupere: no
    se sabe cuál nombraba el puntero;
  - si alguna generación no se puede leer (error de almacenamiento: su fecha es desconocida), no se toca nada y
    la ejecución falla como `STORAGE` (se reintenta en la siguiente); lo mismo si el motor no termina la
    comprobación del manifiesto o de una lista por un error que no juzga el fichero (todo lo que no es `CONTENT`
    ni `LIMIT`: `IO`, `MEMORY`, `INTERNAL`, `ARGUMENT`): nunca cuenta como firma mala ni lleva a `reset()`, y el
    almacén, sus generaciones y su suelo no se tocan (revisión de la Tarea 8; arreglo 1 de la Tarea 26, I1);
  - si ningún manifiesto verifica (nada en disco es de confianza con las claves actuales, p. ej. tras retirar
    una clave), `reset()` y se instala la instantánea de la APK (el suelo era del conjunto de claves retirado);
  - si la generación íntegra más reciente alcanza el suelo, el puntero se reescribe a ella, de forma atómica y
    con `fsync`, con su `generated_at` como suelo;
  - si no (la generación firmada más reciente perdió una lista), **no** se elige una más antigua: solo se
    acepta la instantánea de la APK si es al menos igual de reciente (se instala sobre el puntero sin borrar
    nada antes) o una descarga al menos igual de reciente (la misma generación vuelve a bajarse y repara el
    almacén); cualquier otro resultado (sin red, una publicación más antigua) es `STORAGE` y no cambia nada, y
    mientras tanto el filtro sigue sin listas instaladas (estado «Parcial», a la vista).

  La recuperación se intenta una vez por proceso cuando reescribe el puntero o reinicia el almacén; en los casos que no
  cambian nada se repite en cada ejecución. Al volver a verificar tras un cambio de claves, solo un fallo de
  verificación (`KorinException`, manifiesto o firma ausentes o de tamaño raro) cuenta como clave retirada; un error de
  lectura deja las listas y el suelo como están y da `STORAGE` (M1). Si una ejecución deja sin generación activa, se
  avisa al filtro con `onListsChanged(null)` para que deje de usar las listas borradas (I3).
- Listas que se publicaron incompletas (`incomplete` del manifiesto firmado, `ActiveLists.incomplete`): el puntero pasa
  al formato 4 y lo guarda. En uno anterior no consta: `null`, «no se sabe», nunca «completa» (`ListWhole`, con sus tres
  valores). Se aprende del manifiesto guardado, con su firma vuelta a verificar, en lo primero que hace la siguiente
  ejecución (`revalidate`), que empieza al arrancar la app; las pantallas lo releen en ese momento (`installs`), sin
  esperar a la instantánea ni a la descarga. Hasta entonces dicen que no se ha podido comprobar.
  - `hashes` incompleta, o sin saberlo: su línea en la lista de apps, en la ficha de cada app, en Archivos y en la ficha
    de cada archivo, detrás de «no hay lista» y de «no comparado con la instalada», y «Protección parcial» en Inicio si
    el módulo está encendido. Antes de desinstalar una app sale siempre el aviso de seguridad.
  - `phishing` o `malware`: «Protección parcial» con el nombre de la categoría, si se pidió y filtra. Las de anuncios y
    rastreadores no cambian el escudo.
  - Comprobador de enlaces: `list_incomplete:<lista>` o `lists_not_known_whole` entre lo no comprobado, así que
    «Análisis parcial», nunca «Sin coincidencias»; lo que coincide sigue siendo «Peligro». Lo segundo, que dura solo
    hasta esa relectura, tiene su texto (`check_issue_lists_not_known`).
  - Una coincidencia vale igual en una lista incompleta, y la marca no cambia ningún resultado guardado: es de la lista,
    no de la app ni del archivo.
- Listas de una publicación anterior (`carried` del manifiesto firmado, `ActiveLists.carriedAt`): su edad es la de la
  primera publicación que las llevó, nunca la del manifiesto. El puntero las guarda (`carried=<lista>:<fecha>`, formato 5,
  que solo se escribe si hay alguna); el suelo anti-retroceso sigue siendo el `generated_at` del manifiesto.
  - Archivos y apps se comparan con la fecha de su propia lista (`hashesListAt`, `stalkerwareListAt`): la misma lista otra
    vez no obliga a comparar de nuevo, y a los 7 días es antigua aunque el manifiesto sea de hoy.
  - El comprobador de enlaces usa la más antigua de las listas que lee, y la línea de las fuentes, la de la suya.
  - Inicio y Ajustes enseñan la más antigua de las instaladas, y con ella se decide el aviso de los 7 días.
  - Si después esa lista se retiene, la copia que se guarda conserva esa misma fecha.
  - Sin el campo, todas son de la fecha del manifiesto, como antes.
- Autoridades de certificación vetadas (revisión final I4, `DistrustedCas`, `PlatformChainCheck`): tras la
  validación TLS normal, la cadena que Android validó (`X509TrustManagerExtensions.checkServerTrusted`) más la que
  envió el servidor se rechaza si algún certificado lleva una de las 113 claves públicas (SHA-256 del SPKI) de
  eMudhra/emSign registradas en CCADB (16 raíces, las 8 claves comprometidas y 89 intermedias más) o una
  organización (`O=`) de eMudhra. La descarga falla como `UNTRUSTED_CERTIFICATE`, sin reintento y con texto
  propio en Ajustes, y las listas instaladas se conservan. Fuentes (leídas el 2026-12-08): los informes CSV de
  CCADB `AllCertificateRecordsCSVFormatv4` y `AllCertificatePEMsCSVFormat` (ccadb.my.salesforce-sites.com), de
  los que se calculan las huellas, y el aviso de oss-security del 2026-10-20
  (openwall.com/lists/oss-security/2026/10/20/1), con el que coinciden las 8 claves comprometidas. Ningún
  certificado de otra organización en CCADB comparte una de esas claves (solo firmas cruzadas de Sectigo sobre
  certificados de eMudhra). Las cadenas de GitHub (USERTrust/Sectigo/DigiCert) no se ven afectadas.
- Redirección rechazada (CRY-015): una redirección fuera de la lista cerrada de hosts es `REDIRECT_REFUSED`
  (con texto propio en Ajustes; el registro dice que se rechazó, sin el host), no `NETWORK`: no se reintenta con retroceso
  (`UpdateFailure.transient` solo es cierto para `NETWORK` y `STORAGE`).
- Primer arranque y actualizaciones de la app: `BundledLists.installInto` instala la instantánea de la APK si es
  más reciente que la generación guardada (gana la mayor de las dos).
- Copias de seguridad (CRY-003): `data_extraction_rules.xml` (`<cloud-backup>` y `<device-transfer>`) y
  `full_backup_content.xml` excluyen todos los dominios; `DataExtractionRulesTest` falla si falta alguno.
- Permisos que añade: `INTERNET` y `ACCESS_NETWORK_STATE`.
- Guava (DEP-12-03, `com.google.guava:guava` 33.2.1-jre, GHSA-xxph-c9ww-hj94): solo está en el classpath del
  procesador de KSP. Lo trae `androidx.room:room-compiler-processing` 2.8.5 (declarado en su `.module` de Google Maven
  como `requires 33.2.1-jre`), que entra por `ksp(libs.androidx.room.compiler)`; ni `room-runtime` ni
  `room-runtime-android` 2.8.5 declaran dependencia alguna de `com.google.guava`. Las configuraciones `ksp*` no
  extienden `releaseRuntimeClasspath`, y WorkManager solo arrastra `listenablefuture` (sin código). Un constraint
  sobre `ksp` la sube a 33.7.2-jre (ver arriba). La APK no lleva Guava y el fallo (deserialización de
  `CompactHashMap`) exige datos no confiables que el procesador nunca lee.

### Filtro DNS (Plan 4, tarea 9)

- **Túnel solo-DNS** (`VpnConfig`): interfaz `10.111.222.2/32` y `fd6b:6f72:696e:1::2/128` (ULA RFC 4193, id
  global `6b:6f72:696e`, «korin»); servidor DNS virtual `10.111.222.1` y `fd6b:6f72:696e:1::1`, que son **las
  únicas rutas** del túnel (`/32` y `/128`): el resto del tráfico no entra en la VPN. `10.111.222.0/24` no lo usan
  las redes domésticas ni móviles habituales (192.168.x, 10.0.x, 10.1.x, 172.16-31.x). `allowFamily` para IPv4 e
  IPv6, para que ninguna familia quede bloqueada si un móvil rechazara una de las direcciones.
- **MTU 1500**: una respuesta EDNS0 de 1232 bytes más las cabeceras IPv6 (40) y UDP (8) son 1280, así que una
  respuesta normal nunca se trunca ni se fragmenta dentro del túnel. DNS por TCP hacia la dirección virtual no se
  atiende (limitación del Plan 4). Un cliente sin EDNS que reciba más de 512 bytes se comprueba en el E2E de la
  tarea 11.
- **Sockets hacia el resolvedor fuera del túnel**: `addDisallowedApplication(<paquete de la app>)`. La app entera
  queda fuera de su propia VPN, así que los sockets del hilo Rust (y las descargas de listas) salen por la red
  física sin `VpnService.protect()`, también con «Bloquear conexiones sin VPN» (Android siempre exime a la app
  dueña de la VPN). Consecuencia: las consultas DNS de la propia app no se filtran.
- **Otros perfiles del móvil**: el filtro solo cubre el usuario o perfil en el que está instalado EgtKorin, no los
  demás (por ejemplo, un perfil de trabajo). La app lo dice (`limits_profile`) en «Lo que el filtro no cubre» y en «Lo
  que el antivirus de apps no cubre».
- **No medida**: `setMetered(false)` (siempre disponible desde Android 14); si no, con el filtro activo todas las redes contarían como
  medidas y la actualización «solo Wi-Fi» no correría nunca.
- **Servicio en primer plano**: tipo `specialUse` (`FOREGROUND_SERVICE_SPECIAL_USE`, con la propiedad
  `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`). Android 14+ también admite `systemExempted` para apps VPN, pero solo si la
  app conserva el permiso de VPN en ese instante; si otra VPN lo quita entre la comprobación y `startForeground`,
  la llamada se rechaza y, tras `startForegroundService`, Android cierra la app. `specialUse` no tiene requisito en
  tiempo de ejecución, y `BOOT_COMPLETED`/`MY_PACKAGE_REPLACED` pueden iniciarlo. La notificación de primer plano se
  publica lo primero en `onStartCommand`, antes de cualquier trabajo lento.
- **Motor en Rust** (Plan 5a, tarea 14; sin cambios en Kotlin ni en las firmas JNI): como mucho 16 sockets
  retirados hacia los resolvedores (20 en total; al llegar al tope, el retirado más antiguo se cierra y sus
  consultas reciben SERVFAIL), un reintento sin EDNS0 cuando el resolvedor contesta FORMERR o NOTIMP al OPT que
  añadió el filtro, y los motores sustituidos se liberan en `nativeFilterUpdate` o en el siguiente
  `nativeFilterPollEvents`, fuera del hilo del filtro y del cerrojo del registro. Detalle en `docs/formats.md`,
  «Filtro DNS».
- **Hilos**: los métodos del ciclo de vida solo encolan trabajo. Toda llamada JNI, Room y DataStore del servicio
  va por un único despachador serie (`Dispatchers.IO.limitedParallelism(1)`), así que el hilo principal nunca se
  bloquea y `FilterRunner` nunca se usa desde dos hilos. Cada callback (red, receptores, acciones, alarma,
  recarga de listas, bombeo de eventos) captura y registra sus excepciones (la cancelación se propaga); el bucle
  de 1 s (tic y bombeo) captura incluso un `Error` (`survive`), porque es el que detecta un hilo caído. Si la
  preparación del servicio falla antes de seguir las entradas (base de datos, listas...), el estado pasa a
  `Error` y el servicio se para: nunca se queda en `Starting`.
- **Estado compartido** (`FilterStatus`): dos instancias del servicio pueden solaparse un momento (apagar y
  encender rápido). Cada una reclama el estado en `onStartCommand` y solo la última que lo reclamó puede
  escribirlo; la parada tardía de una instancia vieja no lo pone en `Off` mientras la nueva filtra.
- **Apagar y encender rápido** (`ServiceStarts`, `FilterTeardown.destroyed`): tras `stopSelf()` la instancia
  sigue viva hasta que Android suelta el enlace de la VPN; un arranque que la alcanza en ese rato la vuelve a
  dejar «iniciada», y Android nunca destruye un servicio iniciado (el filtro se quedaría en `Off` con el
  ajuste encendido). Por eso ese arranque llama otra vez a `stopSelf()`: `onDestroy` llega al soltarse el
  enlace y la parada final relanza el servicio si el ajuste sigue encendido (el ajuste se escribe antes de
  cada arranque y de cada parada, así que gana la última petición: encender acaba en `Active`, apagar en
  `Off`). Las órdenes de encender y apagar (pantallas, notificación y «VPN siempre activa») pasan por una sola
  cola (`SerialCommands`): cada una termina antes de que empiece la siguiente, así que las escrituras del ajuste
  quedan en el orden en que se pidieron (revisión final I1). Un arranque de «VPN siempre activa» encola el
  encendido del ajuste en cuanto llega, y el arranque y la parada final esperan a esa orden: un «apagar» del
  usuario posterior gana. Tras un `Error`, un arranque nuevo del usuario vuelve a intentarlo aunque llegue
  durante la parada (revisión final I2); si Android rechaza el relanzamiento (app en segundo plano), el
  estado queda en `Error("service not started")` en vez de en `Off` con el ajuste encendido (M6). Lo prueban
  `RestartRaceTest` (JVM, con el ciclo de vida de Android simulado: apagar y encender durante la parada,
  encender-apagar-encender, apagar durante el arranque, encender y apagar durante la parada, siempre activa y
  apagado después, arranque tras un error, relanzamiento rechazado), `SerialCommandsTest` y
  `FilterEndToEndTest.quick_off_on_ends_active` en el emulador.
- **Biblioteca nativa**: lo primero de cada arranque es `isEngineAvailable()` (carga `libkorin_jni.so` si hace
  falta; el filtro no depende de que otro componente la haya cargado). Si no se puede cargar, o un arranque
  lanza `LinkageError`, el estado pasa directamente a `Error("engine unavailable")`: se cierra el túnel (y el
  `dup` que Rust no llegó a tomar), sin reintentos ni paso directo de reserva, que tampoco funcionarían.
- **Descriptor**: el servicio guarda el `ParcelFileDescriptor` y pasa a Rust `pfd.dup().detachFd()` (Rust lo
  cierra). `closeTunnel()` es idempotente (`AtomicReference.getAndSet(null)`): el `ParcelFileDescriptor` se cierra
  una sola vez. Al apagar el filtro, `follow` para el motor y cierra el túnel (estado `Off`) **antes** de
  `stopSelf()`: Android mantiene enlazado un `VpnService` mientras exista su interfaz VPN, así que `onDestroy`
  no llega hasta que el túnel está cerrado (si el cierre esperase a `onDestroy`, el túnel no se cerraría nunca).
  `onDestroy` (revocación, sistema) también lo cierra al momento; la parada del hilo Rust (que espera a que
  termine) va al despachador serie, fuera del hilo principal.
- **Fallos** (`FilterRunner`, `RestartPolicy`): estado `2` del hilo (o un fallo al arrancar) se relanza tras 1 s, 10 s y
  60 s, hasta 3 veces en 10 min (revisión final I3); el 4.º fallo en esa ventana abandona: con «Bloquear conexiones sin
  VPN» (`isLockdownEnabled`) arranca el paso directo de reserva (`nativePassthroughStart` sobre un `dup`
  nuevo, estado `Fallback`, aviso «La protección está detenida por un error; tienes internet sin filtrar»); sin él
  cierra el túnel (estado `Error`, aviso «La protección se ha detenido por un error») y para el servicio. Mientras se
  espera el reinicio, un paso directo puente (`nativePassthroughStart`) mantiene la resolución de nombres sin filtrar
  (política más abajo); el estado es `Retrying` («Sin filtrar, reintentando…» en el escudo y en la notificación, nunca
  «Protección activa») mientras el puente responde, y `Starting` si no pudo arrancar o se paró (entonces nada responde).
  El puente sigue los resolvedores como el paso directo de reserva (un cambio de red con «Operador» lo reinicia con los
  nuevos, re-revisión N3) y se para antes de arrancar el motor otra vez. Cada reinicio vuelve a leer las listas
  instaladas (`ListsStore.active()`); si no hay ninguna instalada (almacén reiniciado o puntero ilegible), conserva las
  que usaba el filtro solo si siguen verificando con las claves actuales (`ActiveLists.stillVerifies`: manifiesto
  firmado de su generación, misma fecha, mismos ficheros, cada uno íntegro), si no arranca sin ellas (se ve «Parcial»),
  y en ambos casos pide la instantánea de la APK (`AppGraph.reinstallBundledLists`, que después entrega al filtro lo que
  haya instalado; re-revisión N6): nunca se quedan listas de una clave retirada. Una lista que el motor no acepta
  (`nativeValidateListFile`) se deja fuera y el filtro arranca o recarga con las demás: estado `Active` con esa lista en
  `missing`, en vez de caer en `Error` por una sola lista. Si el motor la rechaza por su contenido o un límite
  (`KorinErrorKind.CONTENT`, `LIMIT`) queda fuera hasta que cambie. Si no la pudo comprobar ahora (`IO`, `MEMORY` o
  cualquier otro tipo, que no dice nada de la lista), el filtro arranca igual sin ella (su categoría sale como
  ausente, nunca «protegido» por ella) y la vuelve a comprobar con espera creciente (2 s hasta 60 s); cuando carga,
  se recarga en el filtro en marcha, sin reiniciar el túnel (revisión de la Tarea 8; arreglo 1 de la Tarea 26, C1). Una recarga que falla (`nativeFilterUpdate` lanza) deja el
  filtro con el motor anterior: ni se para ni se cierra el túnel, y el tic la reintenta con espera creciente (1 s, 2 s,
  4 s... hasta 60 s) hasta que el motor la acepta. Una configuración idéntica a la aplicada no se recarga.
- **Política ante fallos del motor (decisión del usuario, 2026-12-08): disponibilidad antes que filtrado,
  acotada y a la vista.** Mientras un reinicio espera (1 s, 10 s y 60 s, como mucho 3 en 10 min, ≈ 71 s en el
  peor caso por incidente), el DNS sigue funcionando **sin filtrar** por el puente, con el estado `Retrying`
  visible. Cortar el DNS de todo el móvil hasta 60 s por espera no protegería nada (el motor está roto en ese
  rato) y empujaría a desactivar la app. Tras el 4.º fallo el final ya era abierto por diseño: `Fallback`
  (también sin filtrar, con aviso) con «Bloquear conexiones sin VPN», o `Error` y túnel cerrado sin él. Un
  «modo estricto» opcional que falle cerrado en esas esperas, para quien usa «Bloquear conexiones sin VPN»,
  queda para el Plan 6.
- **Arranque sin entradas** (re-revisión N7): si tras reclamar el estado no llegan las entradas del filtro en
  30 s (los ajustes no se pueden leer: `stored` reintenta sin emitir valores por defecto), el arranque termina
  en `Error("settings unreadable")`, con el túnel cerrado, el aviso de error y el servicio parado, en vez de
  quedarse en `Starting` para siempre.
- **Entradas del motor** (`EngineConfig`): ajustes (categorías, pausa, resolvedor), excepciones de Room ∪
  `never-block.txt` (copiado de `data/never-block.txt` a los assets por la tarea `copyNeverBlock`; como mucho
  64 KiB, comprobado por una prueba; `allow` lleva como mucho 10 000 nombres y 768 KiB, para que la configuración
  nunca pase el límite de 1 MiB del motor), las listas activas (`OnListsChanged`, registrado antes de leer la
  generación activa, recarga en caliente) y la red por defecto. Resolvedores (valores fijos, exactamente estos):
  Quad9 (`9.9.9.9`, `149.112.112.112`, `[2620:fe::fe]`), Cloudflare (`1.1.1.1`, `1.0.0.1`,
  `[2606:4700:4700::1111]`) u «Operador»: los 4 primeros DNS de la red por defecto (sin direcciones del túnel,
  de bucle local ni de enlace local), actualizados en cada cambio de red (con nuestra VPN como red por defecto,
  gracias al segundo aviso que se describe abajo). `PrivateDnsMonitor` toma dos decisiones
  separadas (visto en CI en Android 17: el aviso de red predeterminada de la app informa de **su propia VPN**,
  aunque la app está excluida de ella, con los DNS del túnel y el estado global del DNS privado): si el DNS
  privado es estricto se lee siempre de la red informada, VPN incluida; los DNS del operador salen de una red
  física: si la informada es nuestra VPN, de una red no VPN con internet y DNS, primero las que comparten
  transporte con ella (`getUnderlyingNetworks` no es pública; las capacidades de la VPN llevan p. ej.
  `WIFI|VPN`) y, dentro de cada grupo, las validadas; si no hay ninguna, se conservan los anteriores; si la red
  es física y el aviso no trae DNS, los de `getLinkProperties`; si no se pueden leer sus capacidades, los que
  haya o, si no, los anteriores. Como los avisos de nuestra VPN pueden no cambiar cuando cambia la red de debajo
  (de Wi-Fi a datos, otro DNS), un segundo aviso sigue las redes no VPN con internet (disponible, cambio de
  propiedades o capacidades, pérdida) y, mientras la red por defecto informada sea nuestra VPN, vuelve a elegir
  así los DNS del operador; un cambio de capacidades de la propia red por defecto (los transportes de nuestra
  VPN siguen a la red sobre la que va) dispara la misma elección. Solo entonces se recorren todas las redes para los DNS del operador:
  con una red por defecto física, o sin ningún aviso aún, esos avisos no cuestan nada. El DNS privado estricto
  sigue siendo el del último aviso de la red por defecto. Ambos avisos se dan de baja en `stop()`. La lectura
  inicial (`start()`) sigue el mismo camino; `start()` da tres pasos, cada uno contenido por separado (registrar
  el aviso de la red por defecto, el de las redes físicas y la lectura inicial), así que el fallo de uno no se
  salta los demás. `DefaultNetworkTracker` es el único dueño del valor publicado: lo fija dentro de sus métodos
  sincronizados, en el orden en que lo calcula, aunque la lectura inicial y los avisos lleguen por hilos
  distintos. Antes, la VPN informada dejaba «Operador» en el sustituto Quad9 (revisión final I5); mientras la
  red no tiene ninguno (por ejemplo, si solo anuncia DNS de enlace local) se usa Quad9, y los ajustes lo dicen
  (`FilterStatus.operatorFallback`). Perder la red por defecto conserva los DNS del operador: sin red no sale
  ninguna consulta, y la red siguiente los sustituye con una sola recarga; el aviso de DNS privado estricto, en
  cambio, se borra (`DefaultNetworkTracker.onDefaultLost`, spec 5b §6 M11): sin red no hay DNS que Android mande a
  otro sitio, y la red siguiente vuelve a decir si es estricto. El paso directo de reserva
  (`Fallback`) y el puente de espera también siguen los resolvedores: si cambian (por ejemplo, de Wi-Fi a datos
  con «Operador»), se reinician con los nuevos (revisión final M4). Los ajustes que lee el servicio salen de
  `SettingsRepository.stored`: un error pasajero de lectura de DataStore se reintenta sin emitir los valores por
  defecto, así que no apaga un filtro encendido (M5; la interfaz sigue usando `settings`, que sí los emite).
- **Pausa**: `paused: true` sin cerrar el túnel; alarma inexacta (`setAndAllowWhileIdle`, sin permiso de alarmas
  exactas) a `NotificationActionReceiver`, y el tic de 1 s reanuda en cuanto vence si el móvil está despierto.
- **DNS privado estricto** (`PrivateDnsMonitor`, `PrivateDnsServer`): basta una de tres cosas: el ajuste del propio
  móvil (`private_dns_mode` en `hostname`), un nombre de servidor en cualquiera de sus redes, o ese nombre en la red
  por defecto, diga lo que diga `isPrivateDnsActive` (Android solo da el nombre en modo estricto; un servidor puesto
  pero inalcanzable no es un «no») ⇒ `privateDnsBypass` y la notificación lo dice. El ajuste se mira en cada tic del
  servicio (1 s); si no se puede leer, no se sabe, diga lo que diga la red, salvo que una red dé el nombre de un
  servidor (entonces sí): la notificación y el escudo dicen que no se pudo leer el estado, nunca que el filtro está
  activo. La pantalla de inicio lo mira también con el filtro apagado: lo
  dice encima del interruptor y en la ventana del primer arranque, con el botón que abre los ajustes de red, y avisa
  de que con el filtro encendido algunas apps pueden quedarse sin conexión (Android no da por buena la red si no llega
  a ese servidor). El modo automático no cuenta: sus consultas van a los servidores del túnel. Son tres valores: sí,
  no y no se sabe (`StrictPrivateDns`). Se lee lo primero y por separado en cada aviso de la red; si no se puede leer,
  no se sabe, y nunca vale lo de la red anterior. Sin red, no, salvo que
  el ajuste lo tenga puesto. Mientras no se sabe, el tic del servicio lo vuelve a
  leer una vez por minuto, con el móvil despierto, y antes vuelve a pedir los avisos de la red por defecto si Android
  los rechazó; sabido, no se lee nada más de la red hasta el aviso siguiente.
  Mientras se filtra sin saberlo, el escudo es `Unknown` y la notificación dice que no se pudo leer el estado.
- **Registro del sistema** (`PrivateDnsMonitor`): fuera de una compilación de depuración dice cuántos servidores DNS
  hay, nunca cuáles.
- **Eventos** (`EventPump`): cada segundo, hasta 1024 eventos por llamada, una inserción por lote en Room, atribución
  con `getConnectionOwnerUid(IPPROTO_UDP, origen, destino)` siempre (sin el dueño, la línea del registro no nombra
  ninguna app, y una frase al principio lo avisa; la etiqueta de la app solo si el sistema deja ver el paquete; las
  etiquetas se guardan por UID, como mucho 64) y borrado de eventos de más de 7 días, o fechados más de un día en el
  futuro, una vez al día. La consulta del dueño se hace hasta ≈ 1 s después de la pregunta DNS, cuando el socket UDP
  puede estar ya cerrado. Medido: 0 de 10 bloqueos con app en cada una de 20 mediciones en emuladores de Android 14,
  15, 16 y 17, y ninguna línea en un móvil. La causa exacta no está medida;
  `blocked_queries_are_stored_and_attribution_is_measured` lo sigue midiendo sin exigirlo.
- **Notificaciones** (`FilterNotifications`): canal `filter_status` (prioridad baja; «Pausar 15 min», «Pausar 1 h»,
  «Hasta reactivar» y «Reanudar») y canal `filter_alerts` (prioridad alta): avisos de peligro solo para phishing y
  malware, como mucho uno por dominio cada 10 minutos (como mucho 256 dominios recordados), con «Permitir este dominio».
  Pantalla de bloqueo (CRY-009): ambos canales y las notificaciones son `VISIBILITY_PRIVATE` y llevan versión pública
  (solo el nombre de la app y «Alerta de seguridad»: ni dominio, ni app, ni acciones); «Permitir este
  dominio» y las tres de pausa exigen desbloquear el móvil (`setAuthenticationRequired`, siempre en Android 14+). La
  rama de Android 8–11 (`AllowActionPolicy`, que ignoraba «Permitir este dominio» con el teclado bloqueado) se quitó el
  2026-12-11: ya no aplica. El identificador de cada alerta (y el `requestCode` de su `PendingIntent`) lo asigna un
  contador por dominio (`DangerIds`, tabla acotada a 256 dominios), no 16 bits del `hashCode` (CRY-014). Todas las
  acciones son `PendingIntent` explícitos e inmutables hacia un receptor no exportado. Sin el permiso
  `POST_NOTIFICATIONS` (Android 13+) no se muestran; pedirlo en contexto es de la interfaz.
- **Arranque**: `BootReceiver` (`BOOT_COMPLETED` y `MY_PACKAGE_REPLACED`, para que una actualización de la APK
  no deje el filtro apagado) reactiva el servicio solo si el filtro estaba activo y la app conserva el permiso de
  VPN (`FilterResume`). Hay móviles que no entregan esos avisos hasta que se abre la app, o nunca; por eso lo mismo
  se intenta al abrir la app (`MainActivity.onResume`) y en las revisiones de 15 minutos de archivos y de apps: con el
  interruptor encendido, el permiso de VPN y el filtro parado, lo arranca. No toca los ajustes (una pausa sigue en
  pausa), no reintenta un filtro parado por un error suyo, y va por la cola de órdenes: un «apagar» o una revocación
  anteriores ganan. **Nada de esto le quita el sitio a la VPN de otra app**: `VpnService.prepare`, con el permiso
  concedido, desconecta la que haya y contesta «sí», así que antes se mira si hay una red `TRANSPORT_VPN` que no sea
  nuestra (`OtherVpn`); si la hay, o no se puede saber, no se pregunta ni se arranca. Solo el interruptor, tocado por la
  persona, llama a `prepare` sin mirar. Una VPN que aún está conectando no tiene red y no se ve, y al encender el móvil
  las dos empiezan a la vez: por eso manda lo último que eligió la persona (`VpnTurn`). Cuando el filtro cede el sitio a
  otra VPN queda anotado (`GaveWayStore`, un sí o no en su propio archivo); con esa nota, al encender el móvil se mira
  pero no se pregunta ni se arranca, ni lo hacen las revisiones de los 10 minutos siguientes. Esos 10 minutos cuentan
  desde la más tardía de dos horas de ese encendido, guardadas en el registro de arranques (`BootLog`): la primera vez que
  algo nuestro intentó arrancar y el aviso de arranque de Android. Cada una se escribe una sola vez, antes de leer los
  ajustes: ni un desbloqueo tardío ni un proceso nuevo empiezan la cuenta otra vez, y sin registro la revisión no
  pregunta. Abrir la app, actualizarla y las revisiones posteriores lo arrancan si no ven otra VPN. La nota se borra
  cuando el filtro funciona o la persona lo apaga; si no se puede leer, cuenta como puesta. Límites aceptados: sin
  nota, si otra VPN se inicia sola a la vez, una de las dos gana; abrir la app, o una revisión, en los segundos en que
  la otra conecta puede cortarla; con la nota y los módulos de archivos y de apps apagados, ese encendido queda sin
  filtro hasta abrir la app (un aviso lo dice). Y Android no dice de quién es una VPN, así que la de un perfil de
  trabajo también cuenta como de otra app: con ella conectada el filtro no vuelve solo, la portada y el aviso lo
  dicen, y el interruptor lo arranca.
  Unos ajustes
  que no se pueden leer no cuentan como «apagado» (`SettingsRepository.stored`). Tras el arranque del móvil, si la orden
  no acaba en 5 s o falla se pide otra vez, con 3 s más (los avisos de Android dan 10 s como poco). Si Android rechaza el
  servicio, falta el permiso de VPN, hay otra VPN o las dos veces quedan sin respuesta, una
  notificación lo dice; se va sola cuando el filtro funciona o se apaga. En este último caso no se sabe si el interruptor
  estaba encendido, y por eso tiene título y texto propios («Comprueba la protección»). Con otra VPN conectada, el
  escudo de la portada no aconseja apagar y encender el interruptor sin decir que eso puede cortarla. La notificación se
  quita también al abrir la app si no hay nada que arrancar. Con los módulos de archivos y de apps apagados no hay
  revisión de 15 minutos: el siguiente intento es al abrir la app. En la portada, «Protección desactivada» es solo
  para el interruptor apagado: encendido y sin filtro dice «La protección no está funcionando» (se puede ver un
  instante al abrir la app o al encender, hasta «Activando la protección…»). Con «VPN siempre activa» Android arranca
  el servicio (acción `android.net.VpnService`) y este marca el filtro como activo.
  `onRevoke` (otra VPN o el usuario) ⇒ `Off` y `filterEnabled = false`, y la instancia no
  se vuelve a arrancar aunque la escritura de los ajustes aún no haya terminado (`FilterTeardown`). `onRevoke`
  pone esa escritura (`FilterCommands.disableByRevoke`) en la cola de órdenes de la app, la misma que usa el
  «encender» del sistema: un arranque **del sistema** («VPN siempre activa») que llega después de la revocación,
  a esta instancia o a una nueva, escribe siempre después y gana. Si llega a la instancia revocada
  (`FilterTeardown.systemStarting`), esta se relanza como tras cualquier otro arranque tardío; un «apagar» del
  usuario posterior sigue ganando (spec 5b §6 M10). La prueba con hilos de verdad (`RestartRaceTest`, 1 000 vueltas)
  cubre la carrera entre instancias y la de un arranque contra la parada.
- **Si arranca solo** (`BootLog`, en su propio DataStore): de cada encendido (`BOOT_COUNT`) se guarda qué llegó
  primero (el aviso de arranque, el sistema, abrir la app u otra cosa), a qué hora, a qué hora llegó el aviso, los dos
  interruptores de entonces y si el arranque falló; y de todos ellos, si el filtro ha arrancado solo alguna vez y si
  se tocó «Entendido». Solo cuenta como arrancar solo si la persona no intervino antes de verlo funcionar en ese
  encendido: abrir la app o cualquiera de sus pantallas, tocar el interruptor o la notificación, o actualizarla, lo
  descarta; lo ya visto otro encendido no se borra. Un cambio de hora puede arrancar la vigilancia de archivos, no el
  filtro: se anota aparte, para no decir que la vigilancia no arrancó, y no cuenta para los 10 minutos de la otra VPN.
  Sin `BOOT_COUNT` no se guarda ni se dice nada. Con eso la portada enseña, bajo el escudo, una tarjeta como mucho
  (`BootCard`): que el filtro todavía no se ha visto arrancar solo (se va con «Entendido» o con un buen arranque; una
  actualización no cuenta), o que en este encendido el filtro, o la vigilancia de archivos si él está apagado, no
  arrancó hasta abrir la app. Esto último se dice 10 minutos después de abrirla, solo si la app ya había funcionado en
  un encendido anterior y el aviso de arranque no ha llegado (si llega tarde, se retira), y «Entendido» no lo calla.
  Si al encender no se pueden leer los ajustes, no se sabe qué estaba activado, y en ese encendido no se enseña la
  tarjeta de fallo. Ninguna dice por qué: no se puede saber. El botón abre la página de la app en los ajustes de
  Android, y no los de VPN, donde «Desconectar» apaga el filtro.
- Permisos que añade: `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS` y
  `RECEIVE_BOOT_COMPLETED`; el servicio exige `BIND_VPN_SERVICE` (solo el sistema puede enlazarlo).
  `ManifestTest` falla si aparece cualquier otro permiso.

### Permisos

La APK final (manifiesto combinado con el de las bibliotecas) lleva exactamente estos permisos; los fija
`android/expected-permissions.txt` (salida de `aapt2 dump permissions`, con `${applicationId}` en lugar del
id) y los comprueba `scripts/check_apk_manifest.py` sobre la APK de release (job **build**) y la `prueba`
(job **prueba APK**). Cualquier permiso más, de la app o de una biblioteca, hace fallar la CI hasta que se
revise y se añada aquí con su motivo.

| Permiso | Origen | Para qué |
|---|---|---|
| `INTERNET` | app | Descargar las listas firmadas (`lists-current`) y reenviar las consultas DNS permitidas. |
| `ACCESS_NETWORK_STATE` | app y WorkManager | Restricciones de red de la actualización (Wi-Fi / cualquier red) y DNS de «Operador». |
| `FOREGROUND_SERVICE` | app y WorkManager | El servicio VPN en primer plano y el servicio en primer plano de WorkManager, en el que corre la pasada `FULL` del antivirus de apps (ver «Primer plano» en «Antivirus de apps (Plan 5a)»). |
| `FOREGROUND_SERVICE_SPECIAL_USE` | app | Tipo del servicio VPN (ver «Filtro DNS») y del servicio en primer plano de WorkManager que usa la pasada `FULL` (`foregroundServiceType="specialUse"`, ver «Primer plano»). |
| `POST_NOTIFICATIONS` | app | Notificación de estado y alertas de phishing/malware del filtro, avisos de apps («Avisos de apps») y notificación de progreso del análisis de apps (Android 13+ lo pide al usuario). |
| `RECEIVE_BOOT_COMPLETED` | app y WorkManager | Reactivar el filtro tras reiniciar; WorkManager reprograma su trabajo periódico. |
| `WAKE_LOCK` | WorkManager | Mantener la CPU despierta mientras corre el trabajo de actualización de listas y el del análisis de apps. |
| `QUERY_ALL_PACKAGES` | app | Antivirus de apps (Plan 5a): en Android 11+ es la única forma de ver todas las apps instaladas para analizarlas (y los gestores de root de `RootSignals`). La APK se publica solo en GitHub, no en Google Play, cuya política restringe este permiso. La lista de apps, sus hashes y los resultados **no salen del móvil** (spec Plan 5a §3); la política de privacidad lo dirá (Plan 6). |
| `REQUEST_DELETE_PACKAGES` | app | «Desinstalar» en la ficha de una app (Plan 5a, tarea 12; desde la Tarea 29, nunca desde un aviso): con targetSdk ≥ 28, `ACTION_DELETE` no abre nada sin él. Solo permite abrir el diálogo de desinstalación del sistema; nada se desinstala sin que el usuario lo confirme ahí. |
| `MANAGE_EXTERNAL_STORAGE` | app | «Acceso a todos los archivos» del antimalware de archivos (Plan 5b, spec §5.9; tarea 21): vigilar Descargas (y las carpetas de documentos de mensajería de `WatchedFolders.MESSAGING` que existan), el análisis completo y mover a la cuarentena (y devolver lo que se restaura). El módulo llega apagado; el permiso se pide solo después de que el usuario lo encienda, con `files_access_explainer` delante (dictamen 2026-12-11, C3), en la pantalla del sistema `ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION` resuelta a una app del sistema (CRY-017). Sin él solo quedan «Analizar archivo» y «Compartir con EgtKorin». Se lee al abrir la app, al arrancar cada servicio y en cada pasada (`StorageAccessMonitor`); retirado, se para la vigilancia sin notificación. Android 14+ (2026-12-11): **no** se piden `READ_`/`WRITE_EXTERNAL_STORAGE` (ni con `maxSdkVersion="29"`) ni se declara `requestLegacyExternalStorage`; lo fijan `ManifestTest` y `test_check_apk_manifest.py`. `tools:ignore="ScopedStorage"`: la APK no va a Google Play. Ningún archivo, nombre ni resultado sale del móvil. |
| `CAMERA` | app (y `zxing-android-embedded`) | El QR con la cámara del comprobador (Plan 5c, enmienda 71): se pide solo al tocar «Escanear QR»; lo usa solo la actividad de captura, en el proceso `:scan`; lo que ve la cámara se usa en memoria para leer el código y no se guarda ni se envía. Los `uses-feature` de cámara son no obligatorios: un móvil sin cámara instala la app y no ve el botón. Texto de privacidad (`check_camera_privacy`, leído por el abogado; se ve bajo el botón antes de abrir la cámara, y tampoco sale sin cámara): «EgtKorin solo usa la cámara cuando tocas «Escanear QR» y mientras ves la pantalla de captura. Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía.» |
| `${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | AndroidX Core | Permiso `signature` propio de la app (se declara y se usa) para receptores dinámicos no exportados. |

El mismo script exige `android:allowBackup="false"` y que ningún componente (actividad, servicio, receptor,
proveedor) esté exportado, salvo esta lista revisada, cada uno con su permiso exacto:

- `MainActivity`: el lanzador (sin permiso).
- `androidx.work.impl.background.systemjob.SystemJobService` (WorkManager): `BIND_JOB_SERVICE`, solo el
  sistema lo enlaza.
- `androidx.work.impl.diagnostics.DiagnosticsReceiver` (WorkManager) y
  `androidx.profileinstaller.ProfileInstallReceiver` (Compose): `DUMP`, solo el sistema y `adb`.

`EgtKorinVpnService` **no** está exportado (lo enlaza el sistema con `BIND_VPN_SERVICE`, también para «VPN
siempre activa»), ni `BootReceiver` (las difusiones de arranque son protegidas y llegan igual) ni
`NotificationActionReceiver`. Un componente sin `android:exported` cuenta como exportado si tiene
`intent-filter`.

**Procesos (Plan 5c, Tarea 21b).** La app corre en tres procesos, y el mismo script los fija: un `android:process`
distinto de estos, o un componente de más en uno de ellos, hace fallar la CI.

- El principal (el paquete): todo lo demás, el grafo de la app, la base de datos, los servicios y el motor.
  `EgtKorinApplication` solo arranca algo en el proceso que se llama exactamente como el paquete
  (`Application.getProcessName()`); en cualquier otro no hace nada y el grafo no se puede construir
  (`EgtKorinApplicationTest`).
- `:analyzer`: solo `FileAnalyzerService`, aislado (`isolatedProcess`): lee archivos e imágenes hostiles (QR de una
  imagen, Tarea 21) sin permisos, sin red y sin los datos de la app.
- `:scan`: solo `ScanCaptureActivity`, la captura del QR con la cámara; no exportada, sin `intent-filter`, fuera de
  Recientes y con la ventana en `FLAG_SECURE` (abierta desde una entrada del sistema, va en la tarea de la app que
  llama, donde `excludeFromRecents` no actúa: allí la protege `FLAG_SECURE`, que deja la miniatura del tema). Ni base de datos, ni servicios, ni motor: matarlo no toca la protección.
  Abre la cámara en `onResume` y la suelta en `onPause`; devuelve al proceso principal solo el texto y el nombre del
  formato, y nada si el código es solo una parte de un contenido repartido en varios. Lo prueban `ScanCaptureActivityTest`, `LiveDecoderTest` y `test_check_apk_manifest.py`; la apertura y el
  cierre de la cámara de verdad, las filas con cámara del emulador (Tarea 24).

El conjunto de `uses-feature` también está fijado: exactamente `android.hardware.camera`,
`android.hardware.camera.autofocus` y `android.hardware.camera.any`, los tres `required="false"` (con `CAMERA`, Android
supondría obligatorios los dos primeros si no se declararan); los otros cuatro del AAR se quitan con
`tools:node="remove"`, igual que su `CaptureActivity`, que no puede estar en la APK.

**Intents del sistema (CRY-017).** Todo intent implícito del sistema (`ACTION_DELETE`, los ajustes que abre la ficha
de una app, los ajustes de notificaciones y «Acceso a todos los archivos») pasa por `SystemIntents.resolve`:
`queryIntentActivities(…, MATCH_SYSTEM_ONLY)` y, además, solo apps con `FLAG_SYSTEM`; ninguna ⇒ no se lanza nada y la
interfaz dice `system_screen_not_found`; una ⇒ esa; varias ⇒ la predeterminada de Android si está entre ellas y no es
el selector, si no la primera por paquete. Se lanza con su componente explícito, y la resolución (Binder) corre fuera
del hilo principal (`SystemScreens`). Una app que declara los mismos filtros nunca recibe esos intents.

**Textos que se pliegan.** `FoldingText` enseña un texto corto con «Más detalles» y, al tocarlo, el entero en el mismo
sitio con «Menos detalles»; TalkBack dice cuál de los dos es y ofrece el otro. Lo elegido aguanta un giro y salir de la
vista al desplazarse; al volver a la pantalla, otra vez corto. Solo se pliegan los textos de `FoldedText`, y añadir uno es
una decisión (la prueba lleva la lista): nunca un peligro, una línea de ayuda, lo que se pierde al confirmar, lo que le
falta a un resultado bueno, una protección que no funciona ni lo esencial de un permiso. Los botones van fuera, siempre a
la vista.

**Toques ocultos (CRY-020).** «Confío en esta app», «Restaurar», «Borrar» y «Conceder acceso a todos los archivos»
usan `ConfirmedButton`: `Modifier.rejectObscuredTouches()` descarta, antes que el botón, todo toque con
`FLAG_WINDOW_IS_OBSCURED` o `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (y uno sin `MotionEvent`), y la acción solo ocurre tras
una confirmación cuyo botón hace lo mismo. Los botones de la ficha de una app que abren el aviso de seguridad
(«Desinstalar», «Abrir ajustes de la app» y los de sus accesos) y el que sigue adelante dentro del aviso descartan esos
toques igual. Quien usa TalkBack o un teclado puede activarlos igual. Falta la prueba
con una superposición real (lista manual, fila «CRY-020, toque sobre Confío en esta app»).

### Seguridad: sin puerta de gestión

EgtKorin no tiene interfaz de gestión ni abre ningún puerto en escucha, y no guarda claves privadas en el teléfono.
Desde fuera solo se pueden abrir tres de sus pantallas: la actividad de inicio (exportada) acepta, además del arranque
normal, una petición validada de «detalles» o «desinstalar» una app, que siempre acaba en una confirmación del usuario
en el sistema; «Compartir con EgtKorin» (`ui.files.ShareActivity`, Plan 5b tarea 24; Plan 5c tarea 23, el único
destino de «compartir», con la etiqueta `check_share_label`) acepta solo `SEND` y `SEND_MULTIPLE` de cualquier tipo:
lee como entrada hostil solo los `content://` de `EXTRA_STREAM` que se le concedieron (nunca `file://` ni otro
esquema, ni los proveedores de la propia app), como mucho 20 (el resto solo se cuenta), de solo lectura y con los
plazos del motor; sin `EXTRA_STREAM`, el `EXTRA_TEXT` va como texto plano al comprobador de enlaces (más de 65 536
bytes se rechaza con `check_too_long`, nunca se recorta, y se mide y comprueba fuera del hilo principal); con una sola
imagen (`image/…` y `content://`) pregunta «Analizar el archivo» o «Leer el QR» (el QR se lee en `:analyzer`, tarea
21); y «Comprobar con EgtKorin» (`ui.check.ProcessTextActivity`, Plan 5c tarea 23) acepta solo `PROCESS_TEXT` de
`text/plain`: lee `EXTRA_PROCESS_TEXT` como `CharSequence` no fiable y se queda con su texto plano (los enlaces
escondidos en sus *spans* no cuentan), ignora `EXTRA_PROCESS_TEXT_READONLY` (siempre solo lectura) y **nunca** llama
a `setResult`. Las dos enseñan ellas mismas el resultado de una sola vez y no reenvían el intent ni abren nada por sí
mismas. Su pantalla es la del comprobador, con «Escanear QR» si hay cámara: `CAMERA` se comprueba y se pide solo al
tocar el botón, y nada arranca la captura ni pide el permiso sin ese toque (ni el intent compartido ni el texto
seleccionado). No toman permisos persistentes y no cambian ajustes, listas, resultados ni el estado de la protección.
En ellas y en la pantalla propia de la app, un resultado que sigue a la vista envejece con las listas con las que se
hizo: al volver a la pantalla, cada minuto mientras se ve y antes de copiar el enlace limpio se mira otra vez la fecha de
esas listas, y si ya no están al día pasa a «No se pudo comprobar del todo» («Peligro» sigue siendo «Peligro»). Esa duda
no se quita aunque el reloj cambie después.
Están fuera de la tarea de la app (`taskAffinity=""`), pero Android las abre dentro de la tarea de la app que llama (el
texto seleccionado se pide con resultado, y la hoja de compartir no abre una tarea nueva), donde `excludeFromRecents`
no actúa: esa tarea sigue en Recientes con la pantalla de EgtKorin encima. Por eso las dos llaman a
`setRecentsScreenshotEnabled(false)`: el sistema no hace captura de la pantalla para Recientes, así que la miniatura no
enseña ni guarda en disco el texto comprobado ni el veredicto. La pantalla propia de la app hace lo mismo en su tarea:
`MainActivity` lo pide al entrar en el comprobador, en el mismo fotograma, y no lo quita al salir de él, sino la próxima
vez que la app vuelve a primer plano con otra pantalla. Eso vale mientras la actividad de arriba es la del
comprobador. Deja de serlo cuando otra ventana se pone encima: el diálogo del permiso de cámara, que es del sistema; la
captura, que no tiene ventana hasta que arranca `:scan`; el selector de fotos; o la app que se elige en la barra de una
selección del campo de texto (`PROCESS_TEXT`, que Compose abre por su cuenta). Por eso esos cuatro lanzamientos pasan por
una sola puerta, `LaunchCover`, dentro de `CheckRoute`, que usan las tres pantallas (también la de la tarea propia de la
app): la ventana lleva `FLAG_SECURE` desde el toque hasta que llega la respuesta o la pantalla está otra vez delante.
`LaunchDoorTest` falla si otro archivo de `ui/check`, o `ShareActivity`, usa una de las formas de lanzar que conoce. Eso
solo mira nuestro código: no prueba que no haya más ventanas, porque Android abre algunas desde el campo de texto sin
ninguna llamada nuestra. Una de ellas era el autorrelleno: su servicio podía recibir el texto del campo y abrir encima su
propia pantalla (un desbloqueo) desde la misma actividad, sin pasar por la puerta. El campo del comprobador está por eso
fuera del autorrelleno en las tres pantallas (`ContentDataType.None` y sin «Autocompletar» en su barra), y
`NoAutofillTest` comprueba en la JVM que a Android no se le dice nada de él; con un servicio real no se ha probado. La
bandera se pone antes de lanzar nada (también con la explicación previa de EgtKorin abierta) y no se quita entre el
permiso concedido y la captura. Ponerla no basta para que Android ya cuente con ella: sale hacia el gestor de ventanas
con el siguiente fotograma y se aplica a lo que hay en pantalla en una pasada posterior, y Android no avisa de cuándo.
Por eso lo que se lanza espera a dos fotogramas enviados con la bandera puesta, o a ninguno si ya los tenía (la petición
tras la explicación, la captura tras el permiso). Se espera que basten dos; lo miden los emuladores, cinco veces
seguidas. Si la pantalla deja de estar delante mientras tanto, no se lanza nada ni se dice nada. Si los fotogramas no
llegan en 1 s, tampoco se lanza nada, y se dice, igual que si lo que se iba a abrir ya no está:

- la petición del permiso y la captura: «No se ha podido abrir la cámara», en el lugar del resultado, con la salida de
  elegir una imagen;
- el selector de fotos: «Ahora no se puede leer el QR. Inténtalo en un momento.», también en el lugar del resultado;
- la app elegida para el texto seleccionado: «No se ha podido abrir la app elegida. Inténtalo de nuevo.», al lado del
  resultado, que la persona estaba leyendo y no se toca. La pantalla se desplaza hasta la frase, que se va al
  cerrarla, con el siguiente toque o al salir.

En todos estos casos no se abre nada y la bandera se quita. `LaunchWaitTest` y `SelectionCoverTest` lo comprueban en la
JVM, con los fotogramas dados por la prueba; lo que guarda la miniatura se mide en los emuladores. Se quita también con «Ahora no», con un permiso negado, con cualquier resultado de la captura
(código, cancelada, Atrás, fallo de la cámara, sin cámara) o del selector (imagen elegida, cancelado, Atrás), si lo
lanzado no se pudo abrir, al salir de la pantalla, o cuando esta vuelve a tener el foco sin respuesta (por ejemplo, si
muere `:scan`, o tras la otra app); y se conserva si Android recrea la actividad con algo encima. La puerta abre una
ventana como mucho: con una en marcha, otro toque no lanza nada. La excepción es una app elegida para el texto
seleccionado que nunca pausó esta pantalla ni le quitó el foco (puede haberse abierto al otro lado de una pantalla
partida): pasado 1 s, el siguiente toque vuelve a responder, sin que la bandera se quite entre medias. Ningún reloj la
quita, porque la app puede tardar en aparecer.
En cualquier otro momento se puede hacer una captura del resultado. La actividad de captura de la cámara (`ScanCaptureActivity`, proceso `:scan`) **no** está exportada:
solo la abre el botón «Escanear QR» de la app, y devuelve un texto que pasa por el comprobador como cualquier otro.
Los únicos otros componentes exportados son de WorkManager y de `profileinstaller`, protegidos por
permisos que solo tienen el sistema y `adb`. Nada que desactive la protección, cambie listas o excepciones, o mueva,
restaure o borre archivos ocurre sin que el usuario actúe en las pantallas de EgtKorin. Dos guardas de CI lo imponen:
`scripts/check_apk_manifest.py` falla si la APK exporta un componente (explícitamente o por un `intent-filter`) que no
esté en `android/expected-exported.txt`, o si cambia una de sus acciones, categorías o datos fijados allí (nunca admite
un `provider` exportado); `scripts/check_no_listeners.py` falla ante sockets o servidores en escucha, un
`UdpSocket::bind` sin `connect` y un `registerReceiver` sin `RECEIVER_NOT_EXPORTED` (excepción revisada:
`// no-listener-ok: <motivo>`, con motivo).
Ese guion lee el código; el resultado se mira aparte, al final del paso de pruebas de cada emulador:
`scripts/check_open_ports.py` enciende los módulos, el filtro y el comprobador desde las pantallas de la app, espera a
que la cámara esté abierta (en el emulador sin cámara lo dice y sigue sin ella) y lee `/proc/net/{tcp,tcp6,udp,udp6}`
durante 30 s. Es rojo un puerto a la escucha con el uid de la app o de un proceso aislado, no poder leer las tablas,
que al final no sigan encendidos el filtro, la vigilancia de archivos y la cámara, y no ver un puerto abierto a
propósito con ese mismo uid.

Hay fallos que solo salen en la APK pasada por R8, así que esa APK también se arranca, sin instrumentación, en un
emulador con API 34: `scripts/check_release_runs.py` la instala, enciende la protección, acepta la VPN, espera a que el
filtro esté activo, comparte con la app un documento inventado con la entrada de las macros de Office y la imagen de un
QR inventado, y espera en la pantalla la respuesta correcta de cada uno. Al final el filtro tiene que seguir activo y el registro no
puede tener cierres de ningún proceso de la app. Corre en `android.yml` con la APK de prueba (`prueba-run`) y en
`release.yml` con la misma APK firmada que se publica (`run-signed`): si falla, `publish` no se ejecuta. El ensayo lo
repite con la APK de la clave desechable (`run-signed-dry-run`).

### Interfaz y pruebas de interfaz

- Desenfoque de cristal: Haze (`haze` + `haze-blur`, Apache-2.0), siempre (Android 14+ es el mínimo, desde 2026-12-11; la
  translucidez sin desenfoque de antes de la API 31 ya no aplica).
- Pruebas de Compose en la JVM con Robolectric 4.18.1 (MIT, solo `testImplementation`; no entra en el APK) y
  `ui-test-junit4` (Apache-2.0). `ui-test-manifest` es `debugImplementation`: no llega al APK de release.
- Los `android-all-instrumented` de Robolectric (solo SDK 35 desde 2026-12-11; el 26 ya no aplica, los de `@Config(sdk = ...)`) son código que se ejecuta en
  la JVM de las pruebas, así que no se dejan a su resolvedor propio (que no verifica SHA-256): los resuelve Gradle
  mediante la configuración `robolectricRuntime` (sus SHA-256 están en `verification-metadata.xml`), la tarea
  `syncRobolectricRuntime` los copia a `app/build/robolectric-deps` y las pruebas se ejecutan con
  `robolectric.offline=true` y `robolectric.dependency.dir` apuntando ahí. Robolectric no descarga nada ni usa
  `~/.m2`. Si una prueba pide otro nivel de SDK, añada su `android-all-instrumented` a `robolectricRuntime`
  (la versión exacta sale del error `offline` de Robolectric) y regenere los metadatos.

### Pantallas del filtro (Plan 4, tarea 10)

- **Navegación**: un navegador propio (`ui/Navigation.kt`: pila de `Route` guardada como texto con
  `rememberSaveable` y `BackHandler`); navigation-compose no es dependencia y cuatro pantallas no lo justifican.
  Inicio; «Red» lleva a Registro de bloqueos y Excepciones; «Avanzado» y la cabecera, a Ajustes; «Apps» y
  «Archivos» son pestañas de Inicio, cada una con su lista.
- **Primer encendido**: mientras `Settings.filterNoticeAccepted` sea falso, encender la protección abre antes
  `FilterFirstStartDialog`: qué recibe el filtro, que lo que no bloquea va sin cifrar y a qué DNS de salida. Solo
  «Activar el filtro» guarda la aceptación y sigue (ahí Android pide la VPN); «Ahora no» no hace nada y se vuelve a
  preguntar la próxima vez. Con los ajustes ilegibles, o si la aceptación no se pudo guardar, se pregunta otra vez.
  Si el DNS que se muestra no es el leído sino el que se pone en su lugar (`HomeState.upstreamKnown`), no nombra
  ninguno: dice que no ha podido leer cuál es.
  Apagar es directo. Los dos botones ignoran un toque tapado por otra ventana.
  Hasta esa aceptación, Inicio lleva también, bajo el escudo, al aviso legal y a la política de privacidad, en el
  navegador y solo si se tocan; después siguen en Ajustes.
- **Escudo**: «Protección activa» (hasta la Tarea 29, «Estás protegido»; dictamen de la revisión final, I1) solo con el filtro `Active` sin phishing ni malware en `missing` y sin DNS privado
  estricto. Si falta phishing o malware distingue «Desactivado por ti» (no está en los ajustes) de «Aún no
  disponible» (está activado pero sin lista instalada). Anuncios y rastreadores no cambian el escudo. `Fallback`,
  `Error` y `Error("engine unavailable")` usan los textos fijados por la spec; sin bucle de reintentos: basta con
  apagar y encender. Pide además que no tengan más de 7 días las dos fechas de las listas: la de las instaladas y la
  de las que el motor tiene cargadas (`FilterStatus.listsLoadedAtUnix`, publicada antes que el estado), que son
  las de antes si una recarga falló. Si las cargadas no están al día, el escudo lo dice y la tarjeta de Inicio enseña
  su fecha; Ajustes enseña siempre la de las instaladas.
  Si no se puede leer el estado del filtro (o el del antivirus de apps), el escudo dice «Estado
  de la protección desconocido» y ningún módulo sale activo: nunca «Protección activa» con datos viejos. Si solo
  fallan los ajustes, el estado del filtro sí se conoce y el escudo lo muestra (`Fallback`, `Error`, `Active`...),
  con la nota «No se pudieron leer o guardar los ajustes» (`HomeState.settingsUnreadable`, spec 5b §6 M11); lo que
  el escudo afirma no depende de los ajustes (`missing` ya cuenta las categorías apagadas), solo el reparto de
  «Parcial» entre «Desactivado por ti» y «Aún no disponible» usa los últimos ajustes leídos, y los módulos no salen
  activos. Los ajustes se vuelven a leer con espera creciente (1 s hasta 60 s).
  Si el análisis encuentra una app que conviene mirar (`AppsModuleState.reviewNeeded`: coincide con la lista de apps
  espía, o no tiene icono, su origen no se ha podido comprobar y tiene accesos delicados), Inicio puede decir «Hay algo
  que conviene revisar en tus apps» y ofrecer «Ver las apps». Lo dice en lugar de «Protección activa» (`Shield.Review`,
  con el dibujo de «Protección parcial») o como una línea más junto a otros estados del escudo. No dice qué app,
  cuántas ni por qué, y no lleva el borde ámbar ni el salvavidas: otra persona puede estar viendo la pantalla.
- **Barra inferior**: va debajo del contenido desplazable, no encima; así nada que se desplace hasta el borde
  (pruebas, TalkBack, teclado) queda tapado por la barra.
- **Interruptor**: primero el consentimiento de VPN (`VpnService.prepare` con la API ActivityResult; si se niega,
  sigue apagado y lo dice), después se arranca el filtro y solo entonces se pide
  `POST_NOTIFICATIONS` (nunca al abrir la app y nunca bloquea el filtro). Si falta el permiso, el escudo avisa de
  que los avisos de peligro están ocultos, con un botón a los ajustes de notificaciones de la app. Si el usuario
  niega el permiso no se vuelve a pedir en ese proceso; el aviso y la negativa sobreviven a la rotación
  (`SwitchMemory`, un ViewModel).
- **Tarjetas de módulo**: cada tarjeta es el interruptor de lo suyo: Antivirus, el de las apps
  (`Settings.appScanEnabled`); Archivos, el de los archivos (`Settings.filesEnabled`); y las otras cuatro, su
  categoría del filtro (Webs de malware, Antiphishing, Anuncios y Rastreadores).
- **Registro**: los 500 bloqueos más recientes (la base de datos guarda 7 días), filtro por categoría, «App
  desconocida» si Android no dijo qué app preguntó, «Permitir este dominio» y «Borrar registro» (borra todos los
  eventos; las excepciones se conservan). Los 7 días se aplican aunque el filtro esté apagado y no haya red (CRY-010):
  los limpia una vez al día, junto con lo fechado más de un día en el futuro (un reloj que iba adelantado), un trabajo
  propio (`BlockLogWorker`, `block-log-clean`) que no espera a la red, a la batería, al cargador ni al reposo y que no
  hace otra cosa; Android puede retrasarlo un poco. Se programa al abrir la app y al arrancar el filtro
  (`AppGraph.startListsMaintenance`), es uno solo y una actualización de la app lo conserva. También se limpia en ese
  arranque, en el trabajo diario de listas (`UpdateWorker`) y con el filtro en marcha (`EventPump`); todos con
  `BlockEventDao.deleteExpired`, que no dice en el registro del móvil qué ni cuánto borró.
- **Excepciones**: se normalizan con `DomainNames`; la parte del usuario deja sitio a never-block (256 entradas y
  96 KiB de JSON menos que los topes del motor, 10 000 y 768 KiB), así que todo lo que se guarda llega al motor.
  El tope se aplica en la única vía de escritura (`FilterCommands.allow`, que usan las pantallas y la acción de la
  notificación) dentro de una transacción de Room (`AllowedDomainDao.addIfFits`, que cuenta en SQL como
  `AllowListPolicy`); si está llena, no guarda nada y la pantalla lo dice.
- **Ajustes**: DNS de salida (Quad9, Cloudflare, Operador; si el operador no ofrece DNS utilizable se muestra
  «usando Quad9», bandera de solo lectura `FilterStatus.operatorFallback`), solo Wi-Fi, «Actualizar ahora» (trabajo
  único con `KEEP`: pulsar otra vez no corta una descarga en curso), fecha de las listas (se relee tras cada cambio
  de generación, `ListsUpdater.installs`, también la instalación de las listas incluidas), aviso a los 7 días y
  resultado de la última actualización con un texto por cada `UpdateFailure`. Ese resultado solo vive en memoria:
  la pantalla dice que se borra cuando Android cierra EgtKorin (por ejemplo al reiniciar el móvil), no «al cerrar la
  app», porque el servicio del filtro la mantiene abierta aunque se cierren sus pantallas (revisión de la Tarea 12,
  m3). Al final, las licencias y los enlaces al aviso legal y a la política de privacidad (`LegalPage`), que están en el
  repositorio: abren la página de la versión instalada (`legalPageUrl`: la etiqueta `vX.Y.Z`, el *commit* en una
  APK «prueba» y, si no, el repositorio, como el enlace al código fuente). Se abren solo al tocarlos, en el navegador que
  la persona tenga elegido, sea o no del sistema (`browserIntent`), sin más dato que la dirección; si no se puede, la
  pantalla lo dice. `PrivacyPolicyTest` exige que la política nombre, en los dos idiomas, cada permiso, cada tabla de la
  base de datos y cada DNS de salida, y que diga de la cámara y del comprobador lo mismo que la app.
- Ninguna lectura de disco, Room, DataStore o JNI en el hilo principal (todo en `Dispatchers.IO` dentro de los
  ViewModel); cada colector registra su error con `Log.w` y muestra un aviso, nunca se cae.

### Wrapper de Gradle

`gradlew` usa Gradle 9.9.3 con `distributionSha256Sum` fijado, y `gradle/wrapper/gradle-wrapper.jar` es el de esa
versión (SHA-256 `621008af...daf8`, igual al publicado en
`https://services.gradle.org/distributions/gradle-9.9.3-wrapper.jar.sha256`). La CI valida el wrapper con
`gradle/actions/wrapper-validation`.

### Prueba instrumentada del motor

`app/src/androidTest/.../EngineSmokeTest.kt` se ejecuta en un dispositivo o emulador: carga la `libkorin_jni.so` real
del APK de depuración con `NativeLoader`, llama a `nativeVersion()` y exige que `BundledLists.verify()` devuelva
`Verified` con las listas que nombra el manifiesto firmado, `phishing` entre ellas, y que el motor cargue cada una. No tiene modo de omisión: si el motor no carga, falla. Dependencias solo de
`androidTestImplementation` (no entran en el APK): `androidx.test:runner` 1.7.0 y `androidx.test.ext:junit` 1.3.0
(Apache-2.0); esta última arrastra JUnit 4 (EPL-1.0), que solo vive en el APK de pruebas, que no se publica (la CI no lo
sube como artefacto). La excepción de JUnit («solo en pruebas, nunca en la APK») cubre este APK de pruebas, que nunca se
publica (decisión del usuario, 2026-12-04).

```sh
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w io.github.egt17baa.egtkorin.test/androidx.test.runner.AndroidJUnitRunner
```

Los dos APK deben compilarse en la misma máquina: van firmados con su clave de depuración, y la
instrumentación exige que coincida.

`EngineSmokeTest` también prueba entradas hostiles en el dispositivo (Final M5): firma o manifiesto alterados,
claves inválidas, `nativeCheckListFile` con tamaños erróneos y una lista dispersa de 64 MiB + 1 byte deben
lanzar `KorinException`, y el proceso sigue vivo (`nativeVersion()` responde después).

### Pruebas en el emulador

Las pruebas de `app/src/androidTest/.../filter/` necesitan el resolvedor de respuestas fijas
`scripts/e2e_dns_stub.py` (el motor solo reenvía al puerto 53): en la CI corre en el runner como
`127.0.0.1:53` (con `sudo`) y el emulador lo alcanza como `10.0.2.2:53`. Sin `-e e2eStubResolver <ip>`
las pruebas que lo usan fallan (no se omiten):

```sh
sudo python3 scripts/e2e_dns_stub.py &        # en el ordenador que ejecuta el emulador
adb shell am instrument -w -e e2eStubResolver 10.0.2.2 \
  io.github.egt17baa.egtkorin.test/androidx.test.runner.AndroidJUnitRunner
```

- **`FilterEndToEndTest`** (servicio VPN real; consentimiento con `appops set <pkg> ACTIVATE_VPN allow`, la actividad en
  primer plano para poder arrancar el servicio): `ad.doubleclick.net` (de `data/lists/ads.txt`, en la instantánea de la
  APK; esa lista tiene formato `domains`, nombres exactos, así que sus subdominios **no** se bloquean) queda bloqueado:
  la prueba es el evento de bloqueo que el filtro guarda en Room para ese nombre, y además `ping` muestra la dirección
  del sumidero (`0.0.0.0`/`::`, o `127.0.0.1`: ping de iputils cambia un destino sin especificar por su dirección de
  origen; visto en las API 26 (ya no se prueba, 2026-12-11) y 37). Tras arrancar el filtro se resuelve un nombre de calentamiento hasta que ping
  recibe el sumidero y su evento aparece: justo después de levantarse la VPN, Android puede mandar una consulta aún por
  la red anterior (visto en la API 37: dirección real con la red VPN ya listada). Es una ventana de la puesta en marcha
  de Android, no del filtro: Android aplica la VPN a las demás apps un instante después de que `establish()` devuelva el
  túnel; lo que se consulte en ese instante no se filtra (y su respuesta queda en la caché de la red anterior). Por eso
  el estado no pasa a `Active` hasta que `VpnNetworkWatch` ve la red `TRANSPORT_VPN` de la app (revisión final M3), con
  un tope de 2 s; si se agota, se publica igual y el registro dice «no VPN network reported within 2000 ms». Esa espera
  solo se arma en la primera publicación tras un arranque o un reinicio del filtro (N4): una recarga (pausa, categorías,
  cambio de red) publica en el acto aunque Android no vuelva a avisar de la red VPN, salvo si la espera del arranque
  sigue pendiente, y entonces solo cambia el estado que se publicará. Los eventos se cuentan desde que se encendió el
  filtro, no desde cada consulta: Android guarda en caché las respuestas por red y para todas las apps, así que si otra
  app (Google Play services pide `pagead2.googlesyndication.com` por su cuenta) resolvió el nombre en esa red VPN un
  momento antes, la consulta de la prueba sale de la caché y el único evento es el de esa app; en ambos casos lo
  respondió el filtro en una red que es nueva para cada prueba; `example.com` recibe respuesta real o SERVFAIL
  controlado (sin red); al parar, el estado pasa a `Off`, no queda ninguna red con `TRANSPORT_VPN`
  (`ConnectivityManager`, que sí la veía con el filtro encendido) y el resolvedor del sistema vuelve a dar la dirección
  real de un nombre bloqueado (el emulador sale a internet por el runner); apagar y encender al momento (sin esperar a
  que se vaya la instancia vieja) acaba en `Active` con una red VPN y un nombre bloqueado recibe el sumidero. La app
  está excluida de su propia VPN, así que las consultas las hace el usuario `shell` con `ping`, que resuelve con el
  resolvedor de Android e imprime la dirección (también su stderr). Android guarda en caché las
  respuestas por red y cada arranque del filtro es una red VPN nueva; dentro de una prueba se usan nombres distintos de
  esa lista. Si una espera falla, el mensaje incluye el estado del filtro, las redes VPN, `dumpsys activity services` y
  las líneas VPN de `dumpsys connectivity`. Mide la atribución de `getConnectionOwnerUid` (cuántos
  eventos guardados tienen UID; se registra en logcat, etiqueta `EgtKorinE2E`, y la CI lo imprime). Comprueba que el DNS privado estricto (`settings put global private_dns_mode hostname`) se refleja como
  `privateDnsBypass` y restaura el ajuste; y otra vez con un servidor inalcanzable puesto antes de encender el filtro. Ya no hay `Assume` por versión: con Android 14+ como mínimo corren siempre (2026-12-11).
- **`LargeReplyTest`** (motor real sobre un tun simulado, `FakeTun`: un par `SOCK_SEQPACKET` no
  bloqueante): sin EDNS0, una respuesta de ~990 bytes llega **entera y sin TC** (el motor pide 1232 bytes al
  resolvedor y quita el OPT; no se sirve DNS por TCP en la dirección virtual, así que truncar la perdería) y
  una de más de 1232 llega truncada (TC, ≤ 512 bytes); con EDNS0 llega la respuesta completa hasta el tamaño
  anunciado (4096: 100 registros, ~1630 bytes, también por IPv6). Cada respuesta se lee de forma estricta
  (contadores, longitudes y fin exacto).
- **`FilterSoakTest`** (estrés): el `FilterRunner` de producción con el motor real sobre `FakeTun` durante 60 s; 6
  clientes en bucle cerrado (de cada 20: 8 bloqueadas A, 5 permitidas A, 4 nombres inexistentes, una AAAA permitida y
  una bloqueada por IPv6, una EDNS0 de ~990 bytes) y un goteo de paquetes hostiles cada 5 ms (basura, cabeceras
  cortadas, respuestas, otro puerto, TCP, fragmentos, etiquetas de 64 bytes). Cada 5 s cambian las entradas (otra
  generación de listas, la lista de excepciones, la categoría malware) y el motor recarga en caliente; entre los
  segundos 30 y 45 «cambia la red» (otro juego de resolvedores). Pasa si: el túnel se abre una vez, un solo arranque
  nativo, sin pass-through, fallback ni error, todas las recargas aceptadas (≥ 10), estado nativo `Running` en cada tic,
  cada consulta recibe respuesta bien formada (las bloqueadas siempre `0.0.0.0`/`::`, también durante las recargas),
  SERVFAIL ≤ 1 % de las permitidas, ≥ 3000 consultas, un evento de bloqueo por consulta bloqueada (contando los
  descartados), la mediana del montón de Java (tras GC) no crece más de 32 MiB entre el primer y el último tercio, y la
  memoria nativa cumple tres cotas. (1) El montón Rust del motor, medido exacto por su asignador global contador (solo
  en la APK debug, función `heap-stats`; sin ella la prueba falla) (`nativeHeapLiveBytes`, y cada segundo el máximo de
  `nativeHeapTakePeakBytes`, recargas incluidas), nunca pasa de su nivel inicial + 4 × el tamaño de las listas + 8 MiB.
  Durante una recarga conviven la generación nueva y la vieja (2×), y al cargar una lista están a la vez sus bytes de
  fichero y su tabla (como mucho 1× más); el resto lo acota el diseño: como mucho 512 consultas en vuelo, 1024 eventos,
  búferes de 64 KiB del tun y del resolvedor, y respuestas escritas lote a lote. (2) Su mediana no crece más de 4 MiB
  entre el primer y el último tercio (muestras cada 2 s, antes de la recarga de ese segundo). (3) Tras parar el motor,
  el montón nativo del proceso vuelve a su nivel de antes del arranque (± 16 MiB, máximo de 3 muestras tras GC). El
  montón nativo del proceso no se acota mientras dura el flood: también cuenta ART y lo nativo de la propia prueba
  (copias JNI, sockets, hilos), y osciló entre 22 y 360 MB (API 26) y entre 25 y 134 MB (API 37) sin tendencia,
  volviendo a su nivel tras la parada. Todas las muestras se registran en logcat. Límites de la cobertura: el estrés
  recorre `FilterRunner` y el motor, no el bucle del propio servicio VPN (`EventPump`, notificaciones, recargas por
  `PrivateDnsMonitor`), que cubren `FilterEndToEndTest` y las pruebas JVM; y el «cambio de red» simulado solo añade un
  resolvedor secundario (`10.0.2.3:53`): el principal (el stub) no cambia, así que no se ejerce el cambio del resolvedor
  activo bajo carga.
- `LargeReplyTest` y `FilterSoakTest` abren `MainActivity` mientras corren (en Android 15+ una app en segundo
  plano puede quedarse sin red, y los sockets del motor son de este proceso). En Android 17 (API 37) la
  protección de la red local niega (EPERM) los paquetes de la app a direcciones privadas como `10.0.2.2` sin el
  permiso de ejecución `ACCESS_LOCAL_NETWORK`: solo la compilación debug (la APK de las pruebas) lo declara,
  en `src/debug/AndroidManifest.xml`, y las pruebas lo conceden (`grantRuntimePermission`) en la API 37+; la
  APK release y la de prueba no lo llevan (permisos fijados). Si el envío al stub falla, el mensaje incluye si
  el permiso está concedido, el estado del proceso y las líneas de `dumpsys netpolicy` de su UID.
- «Operador» sin `ACCESS_LOCAL_NETWORK` (revisión final I5,
  `FilterEndToEndTest.operator_dns_works_without_local_network_permission`): en los emuladores 37.x, tras la
  ejecución principal, CI revoca el permiso (`pm revoke`; revocarlo mata el proceso de la app, por eso no lo
  hace la prueba) y lanza solo esta prueba con `-e e2eLocalNetworkRevoked true`; en cualquier otra ejecución se
  salta. Falla si el permiso sigue concedido o si el DNS de la red por defecto no es una dirección privada
  (`10.0.2.3` en el emulador: sin eso no probaría nada). Con «Operador», exige que el filtro no haya caído en el
  sustituto Quad9 (espera hasta 15 s a que se aplique) y que un nombre permitido reciba una dirección real, no
  SERVFAIL. Registra además qué pasa con un envío directo de la app a ese DNS y qué DNS trae un aviso de red
  predeterminada frente a `getLinkProperties` (medidas, no requisitos; la primera ejecución en CI dio respuesta
  directa de 61 bytes: la red local no bloquea el DNS de la red). El script exige la línea que la prueba registra
  al pasar (una prueba saltada también da `OK`). Si falla, el mensaje lleva el estado del permiso, `dumpsys
  netpolicy`, el estado del filtro y las redes VPN, y el script vuelca el logcat y las líneas VPN/DNS de
  `dumpsys connectivity`.
- **`AppScanEndToEndTest`** (`app/src/androidTest/.../apps/`, Plan 5a tarea 16): el antivirus de apps de principio a fin
  con el `AppScanner` de producción, el motor real, `PackageManager`, Room (en memoria) y `AppAlerts` (avisos reales).
  El objetivo es una APK fabricada por el proyecto, sin permisos, componentes ni recursos (`android/e2e-target`, paquete
  `io.github.egt17baa.egtkorin.e2etarget`, minSdk 34, targetSdk 35), con una clase
  `io.github.egt17baa.e2etarget.tracker.Probe` que no hace nada. La construye
  `scripts/build_e2e_target.sh <sdk> <salida>` (javac → d8 → aapt2 link → zipalign → apksigner, con la plataforma y las
  build-tools fijadas y una clave EC efímera creada con `keytool` y borrada al terminar) y deja `e2e-target.apk` y su
  SHA-256 en `e2e-target.sha256`, y dos variantes para `AnalyzerEndToEndTest` (más abajo), `e2e-target-crash.apk` y
  `e2e-target-hang.apk` con sus `.sha256`: la misma APK, firmada con la misma clave, más una entrada vacía en la raíz
  llamada `egtkorin-test-hook-crash` o `egtkorin-test-hook-hang`. **No entra nunca en la APK de la app**: solo se instala en el emulador (el hash de la
  APK reproducible no cambia). La CI la instala junto a la app, concede `POST_NOTIFICATIONS` siempre (`pm grant`;
  sin él Android descarta los avisos) y lanza esta clase sola y antes que las demás con `-e e2eTargetSha256 <sha256>`;
  la ejecución principal la excluye (`-e notClass`). La prueba escribe en `cacheDir` su propia lista KHS1 (`KHS1`,
  versión 1, el hash inyectado) y usa una firma de rastreador propia (`e2e-test`, prefijo
  `Lio/github/egt17baa/e2etarget/tracker/`): ni prefijos de terceros ni malware real. El paso de rastreadores corre en
  el analizador aislado, que solo lee el asset `trackers.json` de la propia APK: en la APK debug ese asset es
  `data/trackers.json` más esa firma (`android/e2e-target/tracker.json`, tarea de Gradle `mergeDebugTrackers`:
  rastreadores ordenados por id, claves en orden fijo, un rastreador por línea, siempre los mismos bytes); release y
  prueba siguen llevando `data/trackers.json` byte a byte (`copyTrackers`), y la tarea nueva no está en su grafo. Sin el argumento o sin el objetivo
  instalado, todas fallan (ninguna se omite). Comprueba: con el hash en la lista, fila `KNOWN_MALWARE` y `COMPLETE` con
  el hash que calculó el motor sobre la APK instalada y el rastreador `e2e-test`, y un aviso activo en el canal
  `app_alerts` (id `0x200000`, una etiqueta aleatoria que el registro de la app asocia a ese paquete, el título y la
  línea neutros y «Ver detalles» como única acción, con su `PendingIntent` exacto; ni el paquete ni el nombre de la app
  en su clave ni en sus extras: ningún «Desinstalar» en el aviso, Tarea 29; el emulador está en inglés, así que el texto se
  compara con el recurso y aparte se comprueba que el español es «Ver detalles»); con otra lista, `COMPLETE`, `LOW`, mismo hash, `e2e-test` y ningún aviso; una lista
  nueva que sí lo contiene: `rematchHashes` la convierte en `KNOWN_MALWARE` sin releer la APK (misma hora de análisis) y
  avisa; el «Desinstalar» de la ficha resuelve a una actividad del sistema (el diálogo de desinstalación; no se pulsa); rutas hostiles (relativa, con `..`, de más de 4096 bytes, 65 rutas, ninguna, contexto
  cerrado) lanzan `KorinException`, un archivo inexistente sale como `unreadable` y el proceso y la misma sesión siguen
  analizando; `sha256SelfCheck(KorinNative)` pasa con la biblioteca de esta APK en cada imagen; con `MainActivity`
  abierta (arrancada por la instrumentación), el toque simple de una notificación (`AppIntents.openApp`, el mismo para
  estado, resumen y aviso de peligro) llega a esa actividad (`onNewIntent`) y no crea una segunda (un contador de
  `onCreate`); y dos coincidencias en una misma ejecución (`AppAlerts.batch`, el objetivo y la propia APK de pruebas,
  cuyo hash también se inyecta) avisan las dos, en el mismo grupo, y suena una. Cada prueba registra al pasar una línea
  `EgtKorinE2E` («AppScanEndToEndTest passed <prueba>») y el script exige las ocho (una prueba omitida también da `OK`).
  Los avisos de las apps de la prueba (el objetivo, la APK de pruebas y el resumen) son de la prueba que los publicó: al
  terminar, los cancela y mira la lista de Android cada 10 ms hasta que ninguno haya estado activo durante 500 ms
  seguidos (tope de 10 s tras la cancelación; pasado el tope falla con «an alert outlived its cancel»), y registra en
  logcat si alguno se vio después de cancelarlo y cuántos ms después se vio por última vez (ejecuciones 48535933146 y
  48538894307: como mucho 97 ms tras la cancelación, el mayor visto, en el emulador 37.2; ver «Retirada» en «Avisos de
  apps»). La prueba siguiente **comprueba** al empezar que no hay ninguno activo (no los cancela). Si algo falla, el
  mensaje da cada aviso activo con su `postTime` y su `when` frente a la hora de la limpieza anterior y la del comienzo
  de la prueba, y logcat (`EgtKorinE2E`) guarda el comienzo, la limpieza y la hora de publicación de cada aviso
  esperado.
- **`AppScanWorkerEndToEndTest`** (`apps/`, revisión final R3 M2): el trabajo del antivirus de apps tal como corre en
  la app, sin dobles: el planificador de la app encola `FULL` («Analizar ahora», `AppGraph.resumeAppScan`) en el
  WorkManager real y `AppScanWorker` lo ejecuta con el grafo real (escáner, Room, motor, listas de la APK) y su
  servicio en primer plano (`SystemForegroundService`, tipo `specialUse` en la API 34+). Con `MainActivity` abierta
  (como cuando el usuario activa el módulo) enciende el módulo, borra las filas del análisis (así la pasada relee
  todas las apps y dura lo bastante para verse; las imágenes parecen rooteadas, `ro.debuggable=1`, y las apps del
  sistema reciben el análisis completo) y espera a que el trabajo termine. Comprueba: que acabó en `SUCCEEDED` (un
  reintento o un trabajo cancelado fallan), que mientras estaba `RUNNING` hubo una notificación activa con id 3 en el
  canal `app_scan` y marcada como de servicio en primer plano (`FLAG_FOREGROUND_SERVICE`), que hubo una conciliación
  posterior al comienzo, la primera pasada consta como hecha y se escribieron filas, y que el proceso de la app
  (`pidof`) es el mismo del comienzo. Las dos notificaciones de servicio en primer plano de la app (la del
  análisis, id 3, y la de estado del filtro, id 1) piden mostrarse en el acto (`FOREGROUND_SERVICE_IMMEDIATE`).
  Sin eso, desde Android 12 el sistema las retrasa unos 10 s. La prueba exige dos plazos:
  el servicio en primer plano ≤ 2 s después de verse el trabajo `RUNNING`, y la notificación ≤ 2 s después
  de eso. Lo mismo con el filtro DNS «Activo» (como en `FilterEndToEndTest`:
  `appops … ACTIVATE_VPN allow` y `graph.filter.start()`), y además que el filtro no salió de «Activo» en ningún
  momento de la pasada. Y con el filtro «Activo», tras dejar terminar lo que el módulo encoló al encenderse (y la
  primera vuelta del periódico): desinstalar el objetivo de `AppScanEndToEndTest` (su fila desaparece) e
  instalarlo otra vez (`pm install` de la APK que la CI copia a `/data/local/tmp`, `-e e2eTargetApk`) → su fila
  aparece en menos de 60 s, sin que haya corrido el periódico (mismo id y misma próxima ejecución) ni ningún
  trabajo único (`FULL`, `RECONCILE`): la trae el receptor de paquetes que registra el servicio VPN. Y la confianza en
  ese objetivo: sigue tras actualizarlo y se borra, en el análisis completo siguiente, tras desinstalarlo; con
  `pm uninstall -k` (se guardan sus datos) sigue en Android 15 o posterior, y en Android 14 solo se registra. Al terminar
  vuelve a dejar el módulo como estaba (apagado: sin trabajos), para el filtro, reinstala el objetivo si falta y
  cancela los avisos que el análisis real haya publicado (los registra en logcat) y espera, como mucho 10 s, a que
  Android no muestre ninguno (W-C M2). Antes de cada `FULL` exige que los `FULL` anteriores acabaran en `SUCCEEDED` o
  `CANCELLED` (W-C N2). Deja, a propósito, las filas del análisis y el cursor que avanzan sus pasadas (W-C M3); el tope
  de la clase en la CI es de 900 s. La CI la lanza sola, después de
  `AppScanEndToEndTest`, y la ejecución principal excluye las dos; el script exige las cuatro líneas
  «AppScanWorkerEndToEndTest passed <prueba>». Un cierre del proceso en esta prueba es un hallazgo del producto.
  No cubre «Pausar» y «Reanudar» ni un móvil real (ver la lista siguiente).
- **`AnalyzerEndToEndTest`** (`apps/`, Plan 5b tarea 7): el analizador aislado (`FileAnalyzerService`, proceso
  `:analyzer`). La CI copia el objetivo y sus dos variantes a `/data/local/tmp` y pasa sus rutas (`-e e2eTargetApk`,
  `e2eTargetCrashApk`, `e2eTargetHangApk`) y el presupuesto de las pruebas de cuelgue (`-e analyzerBudgetMs 5000`). Una
  prueba que instala una variante deja el objetivo normal al terminar. Cada una exige al empezar que el módulo esté
  apagado y sin trabajos pendientes, y libera el cliente del propio grafo (`graph.analyzer.release()`), para que solo
  sus clientes tengan el analizador. Comprueba:
  - `tracker_phase_runs_in_the_isolated_process`: la fila del objetivo es `COMPLETE` con `[e2e-test]`; la prueba
    mantiene un enlace propio desde antes del escaneo (la pasada suelta el analizador al acabar y Android mata el
    proceso aislado: «isolated not needed»), y `ps -A -o PID,UID,NAME` muestra antes y después el mismo y único
    `:analyzer`, con un uid aislado (`Process.isIsolatedUid`) distinto del de la app. En Android 14+ el proceso
    aislado se llama `<paquete>:analyzer:<clase del servicio>` (ejecución 48739766636); las pruebas y
    `e2e_faults.py` aceptan ese nombre y `<paquete>:analyzer`;
  - `analyzer_reads_trackers_asset`: el cableado por defecto de `AnalyzerClient` (la comprobación de solo lectura del
    dispositivo, revisión 6e menor 1): un descriptor de lectura y escritura se rechaza sin enlazar, y la APK del objetivo
    recibe una respuesta (la comprobación del uid llamante del servicio pasa en un dispositivo) con `e2e-test`, leída
    del asset en el proceso aislado;
  - `analyzer_crash_keeps_hash_verdict_and_filter_keeps_running`: la variante «crash» con su propio hash en la lista y
    el filtro DNS «Activo»: el motor de depuración hace `abort()` en `:analyzer` (fallo declarado, `signal` de
    `analyzer`); la fila queda `KNOWN_MALWARE`, `PARTIAL` con `analyzer_died`, avisa, y el filtro y el proceso de la
    app siguen;
  - `analyzer_hang_unbind_kills_isolated_process` (con `AnalyzerHangProbe`, compartida con la tarea 27): la variante
    «hang» con 5 s de presupuesto: el resultado es `TimedOut`, nunca `Died`, y el pid de `:analyzer` desaparece como
    mucho 5 s después; registra `killed_by=unbind|watchdog|none` según se fuera antes o después de la hora del vigilante
    (inicio + presupuesto + 15 + 15 s). Si en una imagen desenlazar no lo mata, falla con esos datos y va a revisión
    [B1]; la CI imprime el `killed_by` de cada API;
  - `analyzer_watchdog_kills_a_hung_call_nothing_unbinds` (tarea 3 M4): un enlace propio de la prueba que nunca se
    suelta; `protocolVersion()` abre el motor en el proceso aislado, y la llamada colgada acaba con `DeadObjectException`
    no antes de la hora del vigilante ni más de un tic (1 s) y un margen después (fallo declarado, `kill` de
    `analyzer`).
  Tres pruebas más solo corren en su propio paso de la CI (`-e e2eAnalyzerPhase`; sin él se saltan):
  `kill_between_write_and_alert_phase_a` (`kill-a`) arma el punto de fallo `after-verdict-write` (fichero
  `filesDir/test-hooks/after-verdict-write`, ver abajo), enciende el módulo y analiza el objetivo con su hash en la
  lista: el proceso de la app se mata a sí mismo entre guardar la fila `KNOWN_MALWARE` y publicar su aviso (fallo
  declarado, `kill` de `main`). Es la única ejecución cuyo final esperado es «Process crashed», y la comprobación de
  fallos solo la acepta como ese `kill` declarado. `kill_between_write_and_alert_phase_b` (`kill-b`), en el proceso
  siguiente: el barrido del arranque publica el aviso y escribe `alertedKind`; registra las líneas «passed» de las dos
  fases, apaga el módulo y borra la fila. `first_permission_read_posts_the_pending_alert` (`permission`, traspaso de
  la tarea 5): la CI revoca `POST_NOTIFICATIONS` antes (revocarlo mata el proceso); la fila se guarda sin aviso y sin
  marca, la prueba concede el permiso y la primera lectura del proceso por `AppGraph.checkAlertPermission` (lo que
  llama `MainActivity.onResume`) publica el aviso pendiente. El script exige la línea «AnalyzerEndToEndTest passed
  <prueba>» de las ocho.
- **`FileScanEndToEndTest`** (`files/`, Plan 5b tarea 27; spec §5.13 «Emulador», puntos 1–6 y 8): el antimalware de
  archivos de principio a fin. La única coincidencia es la cadena EICAR, que la prueba construye en tiempo de ejecución
  (`E2eSamples`, en dos mitades: ningún archivo del repositorio la contiene entera) y cuyo SHA-256 escribe en una lista
  KHS1 propia en `cacheDir`; una `FileScanQueue` de la prueba la lee y usa todo lo demás de la app (Room, cuarentena,
  avisos, analizador, `ProviderGate`, «Guardar como»). La CI concede «Acceso a todos los archivos» con `appops set
  <paquete> MANAGE_EXTERNAL_STORAGE allow` (solo Android 14+: ningún `pm grant` de los permisos antiguos) y
  `POST_NOTIFICATIONS`. Comprueba:
  - `eicar_in_downloads_is_moved_and_alerts_with_sound`: EICAR en `Download` → fila `HELD`, el original fuera, sin fila
    de archivo, y aviso en `file_alerts` (importancia alta, con sonido) con «Restaurar», «Borrar» y «Ver detalles»;
  - `restore_with_taken_name_uses_restaurado_suffix`: con el nombre ocupado, se restaura como «nombre (sufijo).ext»
    (`files_restored_name_suffix`: «restaurado» en español, «restored» en la imagen en inglés) y el otro archivo no se
    toca;
  - `delete_from_alert_opens_quarantine_and_deletes_only_after_tap_and_confirm` [N15]: el intent de «Borrar» del aviso
    solo abre la cuarentena en esa fila (ninguna fila cambia); el borrado llega tras un toque real (`input tap`) en
    «Borrar» y otro en la confirmación. Los textos de la pantalla se buscan recorriendo el árbol de accesibilidad
    nodo a nodo (`E2e.windowTexts`), no con `findAccessibilityNodeInfosByText`: el proveedor de nodos de Compose
    (`ComposeAccessibilityNodeProvider`, Compose UI 1.13.1) no implementa esa búsqueda y no encuentra nada en una
    pantalla Compose (ciclo 5 de la CI: `MainActivity` reanudada y la espera agotada en 34, 37.0 y 37.2, causa
    inferida de eso; si vuelve a fallar, el diagnóstico imprime los textos de la ventana);
  - `docx_with_macro_alerts_risk_and_is_not_moved`: un `.docx` hecho con `java.util.zip` con `word/vbaProject.bin` →
    `RISK` con `office_macro`, nunca movido. No todo riesgo se notifica; todos se ven en la pantalla;
  - `analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive`: con el módulo y la vigilancia reales encendidos,
    un archivo `EGTKORIN-TEST-HOOK:crash` por la cola de la app (fallo declarado, `signal` de `analyzer`) → fila
    `FAILED`, `UNSCANNED`, `analyzer_died` **con su hash**; el proceso, el modo y el dueño de la vigilancia (y
    `FileWatchService`, si es el dueño) siguen, y el archivo siguiente se analiza. El archivo se escribe entero bajo
    `.pending-<nombre>` (nombre que la cola salta), con `fsync`, y se renombra: la vigilancia nunca lo abre a medias
    (ciclo 4 de la CI: la fila salió `NO_MATCH` sin que el analizador muriera; la prueba registra ahora la fila entera
    para confirmar la causa). Buscándola se halló un fallo abierto de la app, corregido: una lectura que no llegaba al tamaño
    del `fstat` con que se abrió el archivo (el tamaño y la fecha con que se sella la fila) se guardaba como su hash y
    su análisis («Sin coincidencias» parcial), y la pasada siguiente la daba por «sin cambios». Ahora el hash corto no
    es hash (`unreadable`), un análisis que solo dice `unreadable` sin nada encontrado no cuenta como leído (así queda
    `FAILED`/`UNSCANNED`), y un hash corto con otros motivos también queda «No se pudo analizar», nunca «Análisis
    parcial» (ronda 4, m-R3-1; `FileVerdictsTest`). Ronda 4 (I-R3-1): solo se vuelve a leer, con el mismo tamaño y
    fecha, la fila cuyo **hash** se quedó corto (sin hash y `unreadable`), y con límite: en la pasada siguiente, luego
    a los 15 min, 1 h, 4 h y 16 h (cuenta `shortReads` de la fila, columna nueva de la versión 4 de la base de datos,
    `MIGRATION_3_4`, `MigrationTest`), y nunca sola tras 6 lecturas; sigue «No se pudo analizar» hasta que cambian su
    tamaño o su fecha, que reinician la cuenta. Un archivo con hash entero cuyo análisis dice `unreadable` (entrada
    cifrada o no soportada, ZIP roto) conserva su «Análisis parcial» y queda «sin cambios». Mientras espera una ruta de
    la vigilancia, los reintentos guardados ceden: tras el archivo que se lee en ese momento va la nueva, y los demás
    esperan a la siguiente pasada que recoja lo guardado (`FileScanQueueTest`);
  - `analyzer_hang_unbind_kills_isolated_process` [N11]: `AnalyzerHangProbe` sobre `analyzeFile` con
    `EGTKORIN-TEST-HOOK:hang` y 5 s → `TimedOut`, nunca `Died`; registra `killed_by=` [B1] y, desde esta tarea (menor
    m4 de la tarea 7), las dos horas desde el inicio de la llamada (`goneAfterCallMs`, `watchdogAfterMs`);
  - `what_android_says_of_the_end_of_the_isolated_analyzer`: un `kill -9` de fuera a mitad de una llamada y, después, una
    caída del motor. Registra `isolated_exit_reason killed=… fallen=…` y cada motivo que guarda Android; es roja si la
    muerte de fuera se toma por una caída, o al revés;
  - `isolated_process_cannot_read_files_quarantine_or_open_a_socket`: `EGTKORIN-TEST-HOOK:probe` → `probe_files_denied`,
    `probe_quarantine_denied` y `probe_net_denied`;
  - «Analizar archivo» y «Compartir» contra el proveedor de otra app, `TestDocumentsProvider`, que va **solo en la APK
    de pruebas** (`src/androidTest/AndroidManifest.xml`; corre en el proceso y el uid del paquete de pruebas). Está
    escrito en Java (`src/androidTest/java`) y solo usa el framework y `java.*`: en su propio proceso solo se carga la
    APK de pruebas, de la que la compilación quita las bibliotecas que ya lleva la app, también la de Kotlin (ciclo 1
    de la CI: `NoClassDefFoundError: kotlin/text/Regex` en su inicializador, «Unknown authority» y el proceso de la
    app muerto con él). [N14]:
    `test_documents_provider_is_registered_from_the_test_apk` comprueba en cada imagen que el sistema lo registra desde
    esa APK y que `DocumentsContract.isDocumentUri` lo reconoce (si no, pasaría a `src/debug/AndroidManifest.xml`).
    `picked_match_not_moved_nor_counted` (coincidencia mostrada y ofrecida para mover, nada movido, guardado ni
    contado), `picked_move_and_save_as_restore` (movido como `PICKED`, borrado por su proveedor y restaurado con
    «Guardar como» en un documento que rechaza `"rw"`: la app cae a `"w"`, tarea 24),
    `picked_delete_refused_by_security_exception_keeps_copy_and_says_so` (un proveedor que dice borrar pero lanza
    `SecurityException`: la copia queda y se avisa `sourceLeft`), `picked_move_is_deleted_by_the_systems_own_provider`
    (lo mismo con un documento del proveedor del propio sistema, creado y concedido en su selector: contesta al
    borrado, el archivo ya no está y no queda ningún aviso; es el control de lo que contesta el proveedor de prueba),
    `stuck_provider_read_is_abandoned_at_its_deadline`
    (una lectura que no acaba se abandona en su plazo, con el tiempo registrado) y
    `share_accepts_a_granted_content_uri_and_rejects_file` (un `ACTION_SEND` real del usuario `shell` con `am start`:
    el documento que su proveedor concedió a la app se analiza, `checkUriPermission` mediante; un `file://` no se abre,
    ni un documento del mismo proveedor que no se concedió). El proveedor de prueba lleva `forceUriPermissions` (ciclo
    3 de la CI): está exportado sin permiso, y sin eso el sistema no anota la concesión a un paquete que ya puede
    leerlo, y `checkUriPermission`, que solo mira concesiones anotadas, dice que no (MediaStore lo lleva por lo mismo).
    Límite conocido y deliberado de la app: un archivo compartido desde un proveedor exportado sin permiso y sin
    `forceUriPermissions` no se analiza («share: refused, no grant» en el registro); leerlo con los derechos de
    EgtKorin en nombre de quien lo comparte podría ser un diputado confundido.
  Archivos de más de 256 MiB, leídos por páginas (`LargeZips` los hace sin ocupar lo que miden; `LargeFileRig` les da una
  base de datos y una cola propias). Van en un paso suyo, menos la primera:
  - `a_name_that_is_not_text_is_read_by_its_bytes`: un archivo cuyo nombre no es UTF-8 se abre por sus bytes y se compara;
    donde Android no deja crear ese nombre, lo dice;
  - `known_file_at_the_end_of_a_4_gib_zip_is_found_in_the_memory_of_a_small_one`: una coincidencia en la última entrada de un
    ZIP de 4 GiB con 10 000 se encuentra, y la app no usa más memoria que con uno pequeño;
  - `analyzer_killed_and_app_gone_in_each_page_of_a_large_zip_go_on_from_it`: el analizador muere en cada página, y la app
    desaparece en las primeras; se sigue desde ahí, sin releer, con un intento más por página, y sale el mismo resultado;
  - `new_list_over_a_partial_large_zip_opens_nothing`: una lista nueva se compara con lo guardado, sin abrir el archivo;
  - `compression_bomb_in_a_large_zip_ends_it_partial_with_its_reason`: queda «Análisis parcial» con su motivo;
  - `analyzer_memory_has_its_limits_and_the_filter_outlives_the_passes`: pico de memoria del analizador (`VmHWM`) de 144 MiB
    como mucho en el caso corriente y 240 en el peor, ninguna muerte en las pasadas (3; en el job `small-memory`, 20) y el filtro
    activo en todas. Las cifras van al resumen aunque pase;
  - `look_now_starts_and_cancelled_says_so`: «Mirar ahora» empieza, se cancela con un toque y dice que se canceló.
  Tarjeta de memoria: `memory_card_is_read_whole_and_its_file_moves_and_comes_back`. «Análisis completo» lee un archivo limpio
  y otro de la lista, mueve este y restaurado vuelve entero. En todas las versiones, sobre el almacenamiento del móvil; en
  Android 14, además, sobre una tarjeta virtual (`sm set-virtual-disk`, `-e e2eCard <nombre>`). Si la imagen no la hace, el
  resumen dice que no se probó y no es roja.
  Seis pruebas más, en dos fases dirigidas por el script (`-e e2eFilesPhase`): `kill_mid_move_phase_a`
  (`kill-move-a`, punto `mid-move-after-q` en `Quarantine.moveLocked`: `<id>.q` escrito, fila `MOVING`, original en su
  sitio) y `kill_mid_move_phase_b` (`kill-move-b`: tras la recuperación del arranque, un solo ejemplar —en su sitio o
  `HELD`— con los bytes de EICAR, ningún `.part`); `kill_between_file_write_and_alert_phase_a` (`kill-alert-a`, punto
  `after-file-verdict-write` en `FileScanQueue.store`, tras guardar una fila que avisa) y `_phase_b` (`kill-alert-b`: el
  barrido del arranque publica el aviso de riesgo y escribe `alertedKind`); y `kill_in_a_page_of_a_large_zip_phase_a`
  (`kill-large-a`: la app se mata en la tercera página de un ZIP de 2 GiB; si sigue viva, es roja) y `_phase_b`
  (`kill-large-b`: en el proceso siguiente se sigue desde la última página guardada, no se relee ninguna anterior, y nada
  dice que está entero hasta que lo está). El script exige la línea «FileScanEndToEndTest passed <prueba>» de todas.
- **`ListsKeyWithdrawnEndToEndTest`** (`lists/`). Una actualización de la app que retira una clave de las listas. La CI compila
  una APK con otra clave desechable y listas firmadas con ella, la instala encima (`-e e2eListsPhase withdrawn-a`:
  `app_with_the_key_compares_with_its_lists`) y después la de siempre (`withdrawn-b`):
  `update_without_the_key_drops_its_lists_and_keeps_its_marks` (las listas de esa clave dejan de contar antes de descargar
  nada, lo que marcaron sigue marcado y el filtro arranca con las de ahora) y
  `lists_signed_with_the_withdrawn_key_are_rejected_and_those_of_now_go_in`. Esas listas se copian al emulador
  (`-e e2eWithdrawnLists`, `-e e2eNewerLists`) y ninguna clave sale del job.
- **`ProviderDeathEndToEndTest`** (`files/`). El proceso del proveedor de otra app muere mientras EgtKorin usa un
  documento suyo: `dies_while_a_document_is_copied_to_be_analysed` (sale «No se pudo analizar»),
  `dies_while_the_qr_of_an_image_is_read` (la imagen no se ha podido leer),
  `dies_while_a_held_copy_is_written_into_its_document` («Guardar como»: no se restaura y la copia sigue entera en la
  cuarentena) y `dies_inside_the_delete_of_a_move` (la copia sigue y queda el aviso de que el original puede seguir en
  su app). Cada vez, el proceso principal es el mismo y el filtro DNS, encendido desde el principio, responde a un
  nombre bloqueado que nadie le había pedido. `TestDocumentsProvider` mata su propio proceso; en las tres primeras el
  documento es una tubería cuyo otro extremo guarda la prueba, así que sigue abierto cuando el sistema ya ha terminado
  con esa muerte. El script exige la línea de las cuatro.
  En una app que se une al proveedor con una referencia estable, estas pruebas acaban con su propio proceso. Para verlo
  hay una entrada manual del flujo, `provider_death_at`, con el identificador entero de un commit anterior: los
  trabajos del emulador compilan la app de ese commit con las pruebas de hoy, lanzan cada una sola y piden que Android
  haya matado la app por depender del proveedor. Ningún push la usa.
- **`FileTableMemoryTest`** (`files/`). Mide el pico de memoria (PSS) de la app con 50 000 y con 200 000 resultados en una
  base de datos propia de la prueba: el barrido de avisos, una pasada con listas nuevas, otra sin nada nuevo y el estado
  de Inicio. El segundo pico no puede pasar del primero en más de un 10 %. No publica ni retira avisos.
- **`DatabaseSyncEndToEndTest`** (`data/`). Lee `PRAGMA synchronous` en la conexión que escribe de la base de datos de
  la app y exige 2 (`FULL`), que pone la propia app al abrirla: con menos, un corte de corriente puede deshacer la fila
  de un archivo recién movido. El valor y el modo del diario van al resumen del trabajo en cada versión, sea cual sea.
- **`AppWatchEndToEndTest`** (`apps/`). Lo que la app lee de las apps que un móvil puede esconder, la comparación con la
  lista de la clase `stalkerware` y el asistente para quitar una app. Usa dos apps propias de `android/e2e-watch`,
  `e2e-watch.apk` y `e2e-watch-other.apk` (las compila `scripts/build_e2e_target.sh`), que no piden permisos. Sus
  servicios no hacen nada, salvo uno: el de accesibilidad de `e2e-watch.apk` dice que no es una herramienta de
  accesibilidad y lee de verdad las ventanas y los eventos que Android le da; un proveedor de la misma app cuenta a la
  prueba qué textos ha tenido, y solo responde a EgtKorin. La CI las instala solo para esta clase y las quita después:
  `e2e-target` tiene que seguir sin componentes, y las demás pruebas, ver el mismo móvil que sin ellas. El certificado y los hashes se leen del móvil. Lo
  que una prueba cambia en los Ajustes lo devuelve al acabar, también si falla (`DeviceChoices`). Comprueba:
  - `accessibility_service_on_and_not_bound_is_read_as_on`: con `UiAutomation` en uso, Android no enlaza otros servicios
    de accesibilidad; uno encendido en los Ajustes se lee como encendido. La línea `accessibility on=… bound=…` dice
    qué servicios enlazados daba Android.
  - `marks_under_the_application_and_under_the_manifest_are_read`: un valor conocido de `isMonitoringTool` en cada sitio.
  - `chosen_keyboard_autofill_service_and_sms_app_are_read_with_the_apps_own_permissions`: el teclado, el autorrelleno y
    la app de SMS elegidos. Exige que la imagen tenga el papel de app de SMS: todas son de teléfono.
  - `four_contexts_with_apps_and_files_refuse_and_lose_nothing`: los cuatro contextos que permite el motor, a la vez, y
    veinte comparaciones; ninguno rechazado, ninguna perdida y ninguno abierto al final. No prueba que la segunda lista
    ceda el suyo cuando hace falta un quinto, ni cómo une las piezas la app: eso lo miran las pruebas sin móvil.
  - `listed_file_stays_in_its_place_with_a_neutral_alert`, `app_listed_by_its_certificate_gives_one_neutral_alert` y
    `app_listed_by_its_file_gives_one_neutral_alert`: un solo aviso, que no dice cuál es ni qué se encontró,
    tampoco en lo que llevan sus intents; el archivo no se mueve.
  - `autofill_step_opens_the_settings_which_stay_and_says_what_changed`: el paso abre la lista de servicios de los
    Ajustes, que sigue delante a los cinco segundos; al volver, «Sigue activo» sin cambio y «Hecho» con otro servicio.
  - `screens_of_one_listener_and_of_the_keyboards_are_androids_and_stay`: qué pantalla abre cada uno. Las líneas
    `settings_screen what=… opened=… after_5s=… names_the_app=…` van al resumen del trabajo en cada versión; la última
    parte dice, con sí o no, si la pantalla nombra la app de prueba.
  - `leaving_the_assistant_leaves_nothing_in_the_recents` («Salir ya») y
    `recents_image_of_the_assistant_shows_nothing_of_it`.
  - `home_with_something_to_review_is_read_by_the_tool_and_not_shown_in_the_recents`: con algo que revisar, la
    herramienta de accesibilidad de la prueba lee la frase de Inicio y «Ver las apps» lleva a la lista; la imagen de
    recientes no enseña nada de Inicio.
  - `the_details_of_an_app_to_review_lead_to_the_assistant_and_back`: el camino de una persona, de Inicio a la lista, a la
    ficha y, con «Quiero quitarla», al asistente, sin que se abra nada de Android; «Atrás» vuelve a la ficha.
  - `service_that_is_not_a_tool_reads_none_of_the_discreet_screens_and_reads_another`: con los dos servicios enlazados a
    la vez, la herramienta de la prueba lee los textos de Inicio con algo que revisar, la lista, la ficha, el asistente
    y el informe, y el servicio que no es una herramienta no tiene ninguno. Antes y después lee los de otra pantalla
    de la app, para saber que estaba leyendo.
  - `steps_of_accessibility_and_notifications_say_done_only_without_their_access`: los pasos del asistente dicen «Hecho»
    solo cuando la app ya no tiene ese acceso, y «Sigue activo» al volver sin cambio.

  Todas corren en todas las versiones, quince en total. En las demás el asistente se pone
  directamente sobre `MainActivity`, con las mismas piezas: la app que quitan no tiene por qué tener un nivel cuya ficha
  lleve a él.
- **`ReportEndToEndTest`** (`report/`). «Guardar un informe» como lo hace una persona: de la ficha de la app de prueba
  (`e2e-watch.apk`) al selector de Android y a un archivo en Descargas. Corre con esas dos apps instaladas, en todas las
  versiones, y el script exige la línea de las cuatro:
  - `report_is_saved_in_downloads_whole_and_with_its_fingerprint`: el archivo está entero, lleva el nivel de un análisis
    hecho para él y su SHA-256 es el que dice la pantalla.
  - `leaving_the_app_while_it_saves_leaves_the_report_whole`: «Salir ya» mientras el informe espera al análisis de otras
    apps, antes de que se escriba nada; el archivo acaba entero y no queda ningún permiso guardado. Si no es seguro que
    se saliera antes de que acabase de guardar, su línea dice «NOT JUDGED» y no es un fallo.
  - `picker_left_without_choosing_leaves_nothing`: al volver del selector sin elegir no hay archivo nuevo y la pantalla
    no dice nada.
  - `recents_image_shows_nothing_of_the_report`. Mide además la imagen que queda con el selector delante, que no es de
    EgtKorin: la línea `report_picker_thumbnail` dice qué enseña, y no se exige nada.
- **`WatchEndToEndTest`** (`files/`, Plan 5b tarea 28; spec §5.13 puntos 7 y 9–14, §5.4, §5.9, §6 CRY-017). «Otra
  app» escribe como el usuario `shell`: un guion que se pasa a `sh` por `UiAutomation.executeShellCommandRw`
  (`printf … > /sdcard/Download/<nombre>`). Banderas de depuración (`TestHooks.flag`, ver abajo):
  `watch-only-file-observer` y `watch-only-media-store` dejan un solo disparador (se leen al crear el anfitrión de la
  vigilancia; la prueba apaga y enciende el tiempo real para crear uno nuevo), `force-no-realtime` fuerza «sin tiempo
  real» y `force-realtime` permite el tiempo real en un SDK que `RealtimeSupport` aún no lista, para poder medirlo.
  Las dos se leen al crear el coordinador, así que la CI las arma con `run-as` antes de
  las ejecuciones (`force-realtime` desde el principio, en todas las imágenes); `force-no-realtime` gana. La ejecución
  sin fase comprueba:
  - `shell_write_seen_by_file_observer_within_30s` y `shell_write_media_store_measured`: cada una registra
    `trigger=<nombre> sdk=<n> seen=<bool> ms=<n>` (la fila llega a Room en 30 s o no). La de `FileObserver` es una
    aserción dura en cada SDK de `RealtimeSupport.MEASURED_SDKS`, en cada push: un fallo es rojo y va a revisión,
    sin repetir. La de MediaStore es solo una medida: una escritura del shell no pasa
    por MediaStore, así que mide al indexador y no a nuestro observador; no comprueba nada ni dice nada de «Tiempo
    real»;
  - `unsupported_versions_match_measurements`: falla en los dos sentidos con `FileObserver`: listado y no vio la
    escritura, o la vio y el SDK no está listado (la regla de «los dos disparadores» queda retirada);
  - `stat_reads_back_a_known_mtime_on_shared_storage` (tareas 17 y 18): un archivo de `Download` con una hora de
    modificación conocida (con milisegundos, `setLastModified`) la devuelve por el mismo `stat` de la vigilancia
    (`FileStamps.read`, `st_mtim`), y su tamaño;
  - `media_store_tells_of_a_file_in_downloads`: la consulta de `MediaStoreLook` al MediaStore de verdad contesta, con la
    versión que da `MediaStore.getVersion`; un archivo de otra app en `Download` le sube la generación y el número de
    archivos, y al borrarlo el número baja;
  - `filter_on_one_ongoing_notification` (el filtro aloja la vigilancia: una sola notificación continua, nunca la de
    `FileWatchService`), `filter_off_watch_service_notification` (`FileWatchService` con su notificación en
    `file_watch`, la única), `realtime_off_no_ongoing_and_periodic_finds_new_file` (ninguna continua; la comprobación
    de 15 minutos, `AppGraph.periodicFileCheck` como la corre su trabajo, encuentra el archivo nuevo);
  - `system_intents_never_reach_the_decoy` (CRY-017): `e2e-decoy.apk` (paquete `io.github.egt17baa.e2edecoy`, sin
    permisos ni código, de `android/e2e-decoy`, construido por `scripts/build_e2e_target.sh`) declara los filtros de
    `ACTION_DELETE` `package:`, `ACTION_APPLICATION_DETAILS_SETTINGS`, `ACTION_ACCESSIBILITY_SETTINGS`,
    `ACTION_SECURITY_SETTINGS` y `ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION`; la prueba comprueba que el señuelo
    compite de verdad (sale sin `MATCH_SYSTEM_ONLY`) y que `SystemIntents.resolve` da una app del sistema, nunca él.
  En su propio paso (`-e e2eWatchPhase`): `no_realtime_shows_periodic_and_no_second_notification` (`no-realtime`),
  `without_access_screen_and_shield_say_so` (`no-access`, tras `appops … deny`: tarjeta y escudo con `NO_ACCESS`),
  `module_off_install_and_5a_database_change_nothing` (`db5a-a` escribe una base de datos versión 2 con el DDL del 5a y
  EICAR en `Download`; la CI deniega el acceso, como una instalación nueva; `db5a-b`: migrada y conservada, escudo como
  en el 5a, EICAR en su sitio, nada analizado ni movido, ninguna pantalla de permiso abierta),
  `weekly_pass_runs_interrupted_and_resumes` (`weekly`: 600 archivos; `files-weekly` corre al cargar y estar inactivo,
  con `dumpsys battery set ac 1`, la pantalla apagada (`KEYCODE_SLEEP`: el disparador de inactividad del planificador
  solo vale con ella apagada) y `cmd activity idle-maintenance` —y, si el planificador espera un minuto, el trabajo
  que la app programó, con `cmd jobscheduler run -f -n androidx.work.systemjobscheduler <paquete> <id>`: desde API 34
  WorkManager 2.12 programa en ese espacio de nombres, y el id sale de `JobScheduler.forNamespace(…).allPendingJobs`
  por el `EXTRA_WORK_SPEC_ID` de `files-weekly` (ciclo 6 de la CI: el id leído de `dumpsys` sin espacio de nombres no
  encontraba nada y nada se forzaba); el diagnóstico imprime el estado del trabajo, su id, `mWakefulness` y las
  líneas del planificador para ese trabajo—, se para al desenchufar y sigue desde el cursor en la misma pasada hasta el final; registra
  `files_per_second=<n> sdk=<n>` [S7], `cursor_write_ms=` (media de 200 escrituras del cursor en un almacén propio) y
  `unlisted=`/`truncated=`; falla si una carpeta del almacenamiento compartido no se pudo listar, que dejaría todas las
  pasadas incompletas, tarea 20) y `boot_starts_watch_service_on_this_sdk` (`boot-prepare` deja el módulo encendido
  con tiempo real y el filtro apagado; reinicio del sistema con `svc power reboot`, reconocido por un `boot_id` nuevo
  y `sys.boot_completed=1`; la CI lee si `FileWatchService` corre en
  primer plano antes de `boot-check`, porque `am instrument` para la app, y lo pasa con `-e e2eBootService`: `running`
  en 60 s; si aparece más tarde, hasta 180 s, `late`, que también falla, con su tiempo como medida; antes del paso de
  comprobación imprime lo que dejó el arranque en logcat: las trazas de depuración `boot receiver:` y `boot watch:`
  —dueño, modo y negativa— (solo en la compilación de depuración), los avisos de la app, las líneas del sistema que la
  nombran y su estado `stopped=`. Ciclo 8 de la CI: en API 34 el servicio no estaba a los 60 s y sin el registro del
  arranque no se pudo saber por qué; en 37.0 y 37.2 arrancó por `BOOT_COMPLETED` en 9 y 13 s. Ciclo 9: el reinicio
  era brusco (`adb reboot`, que init hace sin el apagado del sistema) y los permisos se habían dado con `appops set` en
  esa misma sesión; en API 34 el receptor corrió unos 9 s después de `BOOT_COMPLETED` y decidió `owner=NONE` —módulo
  apagado o sin «Acceso a todos los archivos», no una negativa de Android—, mientras que en 35, 36 y 37 el mismo flujo
  eligió el servicio. Desde entonces la CI reinicia como un usuario, con `svc power reboot` (apagado del sistema),
  imprime `appops get` de `MANAGE_EXTERNAL_STORAGE` y `ACTIVATE_VPN` antes y después, y `boot-check` registra el
  módulo, el tiempo real y el acceso que lee tras el reinicio. Ciclo 10: en API 34 el permiso seguía concedido antes y
  después del reinicio, la decisión fue `owner=SERVICE … access=true` y `FileWatchService` corría 9 s después del
  arranque; también en verde en 35, 36, 37.0 y 37.2. **Estado de la causa:** que el reinicio brusco perdiera el
  permiso recién cambiado (Android guarda los cambios de permisos especiales en disco más tarde o en su apagado) es la
  explicación que apoyan los dos ciclos, no un hecho medido: la pérdida del permiso tras el reinicio brusco nunca se
  observó directamente (el ciclo 9 no imprimía el acceso). **Lo que puede ver un usuario:** si el móvil se apaga de
  golpe (sin batería, un cuelgue del sistema) poco después de conceder «Acceso a todos los archivos», puede que
  Android no haya guardado el permiso; entonces la app muestra el acceso como no concedido y no vigila los archivos
  hasta que se conceda otra vez. Un reinicio normal lo guarda) y
  `sticky_restart_brings_the_watch_service_back` (`sticky-check`, tarea 19: la CI abre la app con esos ajustes, ve
  `FileWatchService` en primer plano, manda la app al fondo, declara un `kill` de `main` y mata el proceso principal con
  `su 0 kill -9`; espera hasta 180 s a que el servicio vuelva en primer plano en un proceso nuevo y lo pasa con
  `-e e2eStickyService`). La pasada semanal comprueba que sigue de verdad: en cada mirada hasta el final la cuenta no
  baja de donde se paró y el inicio de la pasada es el mismo, y se la ve seguir más allá de ese punto (revisión I3).
  También en su paso, `install_with_the_filter_off_is_analysed_without_opening_the_app` (`install`, con la ruta de la
  APK objetivo en `-e e2eTargetApk`): con el filtro apagado, la vigilancia encendida y ninguna pantalla de EgtKorin
  abierta, una app desinstalada pierde su fila y, instalada otra vez, vuelve a tenerla. Los trabajos del análisis de
  apps se cancelan antes, así que solo lo puede haber dicho el receptor de paquetes (`PackageWatch`).
  Sin biblioteca de pruebas de WorkManager. El script exige la línea «WatchEndToEndTest passed <prueba>» de las
  quince e imprime las medidas por API.
- `filter/FilterBootEndToEndTest` (dos reinicios más en cada fila, después del de la vigilancia): con el filtro
  encendido y los módulos apagados, reiniciar y, sin abrir la app, exigir el servicio de VPN en primer plano y la traza
  de depuración `filter: Active` de ese arranque, hasta 180 s (los segundos, en el resumen); y con el receptor de
  arranque de la propia app desactivado, reiniciar, ver que en 30 s nada lo arranca, abrir la app y exigir lo mismo. La
  CI lo lee antes de la prueba que lo comprueba, porque `am instrument` para la app.
- `filter/OtherVpnEndToEndTest`: la APK de pruebas conecta una VPN propia (`OtherVpnService`, otro paquete) con el filtro
  encendido y parado; abrir la app no la desconecta en 5 s, y el interruptor sí. Y como al encender el móvil: la otra pide el sitio y aún no conecta; si el
  filtro lo cedió antes, puede conectar; sin esa nota, el filtro arranca y la otra no conecta (el control).
- **`RealtimeMatrixTest`** (`files/`, cierre R15): la matriz que prueba el
  «Tiempo real» por versión de Android. Doce filas: escritura directa en Download, nombre temporal y renombrado,
  descarga real de `DownloadManager` desde un `ServerSocket` de la propia prueba (`LoopbackHttpServer`, 127.0.0.1),
  inserción en MediaStore, carpeta nueva con ficheros a profundidad 1 y 2, carpeta movida dentro, carpeta borrada y
  vuelta a crear, ráfaga de 5000 ficheros, servicio matado y vuelto a arrancar, reinicio del sistema, carpetas de
  WhatsApp, WhatsApp Business y Telegram, e `InotifyProbe` con control negativo; y la fila 11b:
  con «Tiempo real» en pantalla, una carpeta de mensajería que no existía se crea y se escribe en ella al momento, y
  la traza `watch offer:` debe nombrar el disparador que vio cada fichero (una 11b roja va a revisión).
  «La otra app» es `e2e-writer.apk`
  (paquete `io.github.egt17baa.e2ewriter`, de `android/e2e-writer`, construido por `scripts/build_e2e_target.sh`): un
  proveedor sin interfaz con «Acceso a todos los archivos» que escribe como lo haría otra app; solo lo pueden llamar
  EgtKorin y el shell. Cada fila exige dos cosas: el fichero se ve dentro de su tope (una fila COMPLETA de análisis
  con el SHA-256 y el tamaño exactos del fichero escrito; una fila fallida o parcial nunca cuenta) y la línea de
  vigilancia de la pestaña Archivos dice la verdad (se lee del mismo `HomeViewModel.state` que pinta la pantalla:
  «Tiempo real» solo con `REALTIME` y sin retraso). Una fila falla con «INVARIANT 1» si se pierde un fichero mientras
  la pantalla decía «Tiempo real» todo el tiempo. La ráfaga (fila 8) pasa con tres cosas: los 5001 ficheros
  analizados enteros dentro del tope; ninguna brecha pasada la espera del debouncer, es decir, nunca «Tiempo real»
  mientras un fichero no está analizado, ni esperando en la cola, ni en mano de la cola (`total - done` de la llamada
  en curso), visto en dos miradas separadas por esa espera y, con la cola en reposo, sin restar nada (`BurstAccount`,
  probado en la JVM por `BurstAccountTest`); y el «Tiempo real» de vuelta al final. Si el «Tiempo real» cayó o no
  mientras había ficheros esperando solo se anota (`claim_dropped=`), con el mayor número en mano (`max_in_hand=`) y
  las miradas bajo una llamada que no es un lote (`nondrain_polls=`). La lleva `scripts/realtime_matrix.sh`: una pasada que da el
  veredicto, pasadas de medida con un solo disparador (`watch-only-file-observer`, `watch-only-media-store`), el
  servicio matado con `su 0 kill -9` y el reinicio con `svc power reboot`; una fila que el emulador no puede probar
  se marca «owed on device» con su motivo. Una pasada cuenta solo si JUnit termina en `OK` sin marcas de fallo.
- **Reemplazo en segundo plano del escaneo de apps** (I2; revisiones 27+28 N1,
  N6, N7 y N8): su propio paso de la CI, **fuera de toda instrumentación**. Una prueba instrumentada corre en el
  proceso de la app con la exención de instrumentación (la lanzó el shell), así que Android le deja arrancar un
  servicio en primer plano desde el fondo haga lo que haga la app: no prueba nada. Por eso el paso lo lleva el script
  con el receptor `E2eAppScanReceiver`, solo de la variante debug (`src/debug`; exportado pero protegido por
  `android.permission.DUMP`, que tiene el shell y ninguna app normal; nunca en release ni prueba).
  - `APP_SCAN_START`, con la app abierta (`am force-stop` antes del APK de pruebas y de la app): arma la bandera de
    depuración `app-scan-hold` (el `FULL` entra en primer plano y espera ahí antes de analizar, como mucho 10 min; en
    release y prueba la bandera nunca está armada), enciende el módulo, borra las filas del escaneo y «Analizar
    ahora». Así siempre hay un análisis en marcha que reemplazar.
  - El script espera a `SystemForegroundService` en primer plano, HOME y 15 s; comprueba que el proceso del APK de
    pruebas no corre, que el estado del uid de la app (`am get-uid-state`) está por debajo de `TOP` y `BOUND_TOP`, y
    que ninguna actividad de la app está reanudada (un volcado sin el campo es rojo, no «en el fondo»).
  - `APP_SCAN_REPLACE`: anota si hay un `FULL` en marcha, suelta la espera y «Analizar ahora» otra vez, que lo
    reemplaza. Desde el proceso de la app, cuando el trabajo nuevo está `RUNNING` y su worker ha registrado que su
    `setForeground` volvió (`app scan: foreground entered work=<id>`, visto en el proceso con `TestHooks.traced`:
    `handover`), mira la notificación en primer plano cada 50 ms hasta el final. REPLACE borra el WorkSpec anterior,
    así que no se puede saber si el trabajo viejo ha acabado (re-revisión 3, m-R3-3): al empezar, la notificación id 3
    puede ser también la del worker viejo que se está parando; lo que sigue es del nuevo, y perder su primer plano da
    un hueco o una cola por encima de los límites, rojo. Registra `background_replace done case= first_running= filter_off= new_id= handover= samples=
    fg_samples= gaps= max_gap_ms= tail_ms= held= end= sdk=`. `held`: en primer plano hasta el final, con como mucho un hueco de
    100 ms como mucho (el relevo) y uno final, al acabar el trabajo, de 2 s como mucho. El worker escribe en
    debug `app scan: foreground entered work=<id>` cuando entra en primer plano: el script exige esa línea con el id
    del trabajo nuevo.
  - Cada segundo el script lee de `dumpsys activity services` las líneas `allow*`/`reason*` del `ServiceRecord` de
    `SystemForegroundService`, y tras la marca la línea `Background started FGS` de `ActivityManager` para el paquete
    (en API 34 el volcado no trae esos campos; ciclo 7 de la CI), y saca los códigos (`allowStartForeground=`,
    `mAllowStart_*=`, `code:`, el motivo de «while in use») y `tempAllowListReason`: **la razón que da Android para
    permitir el arranque en primer plano**. Los imprime con el resultado y en el resumen del job. En el ciclo 7 fue
    `OP_ACTIVATE_VPN` en 34, 37.0 y 37.2: la app tiene el consentimiento de VPN. Con él, primer plano mantenido y `SUCCEEDED` es el aprobado.
  - `APP_SCAN_END` quita la espera y apaga el módulo, como esperan los pasos siguientes.
  - Rojo si: no hay línea `done` en 16 min; no había un `FULL` en marcha (`first_running=false`); no hubo relevo; el
    filtro no estaba apagado; el `setForeground` del trabajo nuevo no volvió mientras corría (`handover=false`, salvo
    con «refused», donde no lo registra); el trabajo nuevo no acaba `SUCCEEDED`; ni primer plano mantenido (con la línea del
    worker para ese id) ni «refused» (Importante, a revisión, sin repetir); primer plano perdido antes del final;
    primer plano y «refused» a la vez; ningún código leído del volcado; un código de exención que no es de la app
    (`INSTR`, `SHELL`, listas de permitidos, `TEMP`) o una lista temporal; o la comprobación de fallos de su ventana
    no es verde. Un código distinto de los vistos (`PROC_STATE_TOP`, `DENIED`, `OP_ACTIVATE_VPN`) se avisa, a
    revisión, y no falla.
  - **Sin el consentimiento de VPN** (el último paso del job): `appops set <pkg> ACTIVATE_VPN default`, y el
    mismo paso dos veces: un `FULL` **arrancado** en el fondo (`APP_SCAN_BACKGROUND_START`, con la app ya en el fondo:
    enciende el módulo, borra las filas y «Analizar ahora» sin espera; `case=start`) y uno **reemplazado** allí
    (`case=replace`). Aprueba: primer plano mantenido por otro código legítimo (nunca `OP_ACTIVATE_VPN`, que diría que
    la retirada no se aplicó), o la línea «refused» y el análisis acaba `SUCCEEDED` (el receptor espera también a una
    ejecución reprogramada), con la comprobación de fallos limpia. Un análisis que ni entra en primer plano ni acaba es
    rojo: Importante, a revisión, sin repetir. Después devuelve el consentimiento (`ACTIVATE_VPN allow`) y lo dice en
    su registro.
- **Medidas por API (de la CI).** Se anotan aquí tras cada ejecución. `RealtimeSupport.MEASURED_SDKS` es una lista
  de permitidos (I4): **34, 35, 36 y 37**, porque `FileObserver` vio la escritura de otra app en `Download`
  en cada ejecución medida de cada imagen (de 6,0 a 6,5 s). Cualquier otro SDK, también los futuros, tiene «Revisión
  cada 15 minutos». «Tiempo real» se promete solo para las carpetas que vigila el `FileObserver`: `Download` y dos
  niveles debajo, y las carpetas de `WatchedFolders.MESSAGING` que existan (se
  vigilan por su ruta, sin prometer nada de ninguna app; la notificación de la vigilancia dice solo «Descargas»). MediaStore es la vía de respaldo y aquí solo se mide.
  Además de los tres emuladores obligatorios, dos jobs, `emulator (35, google_apis)` y `emulator (36, google_apis)`
  (nombres de check fuera, por ahora, del conjunto obligatorio de `main`), corren
  la misma suite de emulador que la API 34 (antes, solo las dos pruebas de disparadores: filas «solo medida» de la
  tabla); la línea de disparadores de cada API queda en el resumen del job y la de `FileObserver` es aserción dura. **Ninguna versión se da
  por «Tiempo real» sin esta medida.** Ejecuciones (seen, ms):

  | API | `FileObserver` ciclo 3 | ciclo 5 | ciclo 6 | MediaStore ciclo 3 | ciclo 5 | ciclo 6 |
  |---|---|---|---|---|---|---|
  | 34 | — | — | sí, 6072 | — | — | no |
  | 35 (solo medida) | sí, 6453 | sí, 6363 | sí, 6524 | sí, 1296 | no | no |
  | 36 (solo medida) | sí, 6188 | sí, 6484 | sí, 6220 | sí, 4345 | sí, 4092 | no |
  | 37.0 | — | — | sí, 6041 | — | — | no |
  | 37.2 | — | — | sí, 6061 | — | — | no |

  «—»: la ejecución no llegó a ese paso (la tarea 27 estaba en rojo antes); se midieron las tres ejecuciones
  con `FileObserver` visto en todas las imágenes. El resto de medidas:

  | API | `FileWatchService` tras reiniciar | tras matar el proceso | reemplazo en segundo plano | archivos/s semanal | escritura del cursor (ms) | `unlisted` |
  |---|---|---|---|---|---|---|
  | 34 | pendiente | pendiente | pendiente | pendiente | pendiente | pendiente |
  | 37.0 | pendiente | pendiente | pendiente | pendiente | pendiente | pendiente |
  | 37.2 | pendiente | pendiente | pendiente | pendiente | pendiente | pendiente |
- **Puntos de fallo de la app (`TestHooks`)**: `TestHooks.point(name)` existe en los tres tipos de compilación
  (`src/debug`, `src/release`, `src/prueba`). En release y prueba está vacío; en debug, si existe
  `filesDir/test-hooks/<name>`, lo borra (se dispara una vez) y hace `Process.killProcess(myPid())`. Es inerte hasta que
  `EgtKorinApplication` le da el `Context` (solo en el proceso principal) y nunca lanza; en las pruebas JVM no hace
  nada. Hay tres puntos: `after-verdict-write`, en `AppScanner.write()` entre (1) guardar la fila y (2) publicar su
  aviso; `after-file-verdict-write`, en `FileScanQueue.store()` tras guardar una fila que avisa y antes de avisar, y
  `mid-move-after-q`, en `Quarantine.moveLocked()` con `<id>.q` completo y el original aún en su sitio (tarea 27).
  `TestHooks.flag(name)` (tarea 28) es un interruptor: activo mientras exista el fichero, nunca se gasta ni mata; en
  release y prueba siempre es falso. Banderas: `watch-only-file-observer` y `watch-only-media-store`
  (`AppGraph.newWatchHost`), y `force-realtime` y `force-no-realtime` (`AppGraph.fileWatch`). Las pruebas JVM de
  `FileWatchServiceTest` arman `force-realtime` (corren en la variante debug). `scripts/check_apk_contents.py` (jobs **build** y de la APK de
  prueba, y `release.yml` sobre la APK firmada) comprueba que sus cadenas, las de `DEX_MARKERS`, no están en ningún
  `classes*.dex`; en **build**, además, que la APK debug las tiene todas (si no, la comprobación estaría ciega).

#### Comprobación de fallos de cada paso y estrés de primer plano

Cada paso de pruebas del emulador se juzga también por las líneas de registro que añadió
(tarea 6d y tarea 7), con `scripts/e2e_faults.py` (sus pruebas: `scripts/test_e2e_faults.py`), que la CI
ejecuta con `python3 -I` (sin rutas del entorno ni del directorio actual):

- **Registro continuo:** desde el principio del job, `adb logcat -b main -b system -b crash -b events` se vuelca a un
  fichero. Tras cada paso, el script registra una línea de sincronización (`log -t EgtKorinE2E`), espera hasta 10 s a
  que llegue al fichero (si el lector murió o se retrasa, el paso es rojo) y clasifica la ventana que va desde el final
  de la anterior hasta ahí (`classify --stream`); las ventanas se siguen unas a otras, así que las líneas escritas entre
  dos pasos también se leen, y tras el último paso se lee una ventana final (cualquier fallo en ella es rojo). Antes de
  cada paso los búferes se fijan en 16 MiB y se releen (en el estrés, uno menor hace rojo el paso). Cada paso imprime
  cuánto costó la comprobación frente a la duración del paso («fault check cost»), y al final el mayor porcentaje de
  la API. Solo avisa, para revisión, si la comprobación tardó más de 10 s en un paso, o más del 10 % de un paso de más
  de 60 s (`cost_warns` en `scripts/e2e_faults.py`): un porcentaje alto de un paso de
  menos de un segundo son unos segundos fijos, ya aceptados, y un aviso que salta en cada ejecución se acaba
  ignorando.
- **Fallos:** de los procesos de la propia app, el paquete (`main`), `:analyzer` (`analyzer`; en Android 14+ el
  sistema lo nombra `<paquete>:analyzer:<clase del servicio>`, que cuenta igual) y `:scan` (`scan`, la captura de la
  cámara de la Tarea 21b), de cuatro tipos:
  `crash` (Java), `signal` (señal fatal, tombstone, informe de debuggerd), `anr` y `kill` (una instancia de proceso que
  murió sin ninguno de los otros tres, sin que la matara ActivityManager —`Killing <pid>:` o `am_kill`, como al
  desenlazar un proceso aislado o al terminar `am instrument`— y sin rastro del matador por falta de memoria: así acaba
  un proceso que se mata a sí mismo o al que mata su vigilante). Una muerte por ActivityManager solo se explica por un
  motivo de la lista (menor m5 de la tarea 7): de falta de memoria (`low mem…`, `lmk`) o uno del propio sistema
  (`isolated not needed`, `stop <paquete>…`, `finished inst`, `remove task`, permisos revocados, `empty #n`,
  `cached #n`, `trim empty`, `too many cached`); con otro (`excessive cpu`…) la muerte es un fallo `kill` y el informe
  muestra la línea de ActivityManager. Los patrones van anclados al nombre del paquete. Se
  cuentan instancias de proceso (pids) por proceso y tipo.
- **Declaraciones:** una prueba que hace fallar un proceso a propósito lo declara **antes** con `E2e.declareFault(process,
  kind, count, what)`, que registra `e2e-declared-fault process=<main|analyzer> kind=<crash|signal|anr|kill>
  count=<n> what=<texto>`. Cada fallo encontrado debe ir después de una declaración de su proceso y su tipo con cuenta
  libre, y cada cuenta declarada debe usarse: un fallo sin declarar, de otro tipo o proceso, anterior a su declaración,
  o uno declarado que no ocurre, son rojos. Una ejecución que no pasó solo es verde si acabó por un `kill` declarado de
  `main`, sin otro fallo (la fase a de arriba).
- **Pids reutilizados y nombre del proceso (n-1):** los pids se asignan a los procesos de la app con
  los arranques y muertes de todo el registro hasta el final del paso. Una línea de fallo que trae el nombre del
  proceso se atribuye por ese nombre: el de `Fatal signal … pid N (nombre)` de libc y la línea de órdenes
  `>>> … <<<` de debuggerd. El sistema puede cortar el nombre a 15 caracteres (el final en un proceso de app, como
  `AnalyzerService`; el principio en un servicio nativo, como `android.hardwar`). Es **nuestro** si es el nombre de
  uno de nuestros procesos o un final de al menos 8 caracteres de uno (rojo con cualquier pid); es **de otro
  proceso** si no es ni principio ni final de ninguno (no cuenta, aunque su pid fuera nuestro: el bucle de caídas del
  HAL de UWB de la imagen 37.2, ejecución 48846651633). Una línea sin nombre legible, o con uno que no se distingue
  del nuestro (un principio cortado como `io.github.egt17`, que comparte la app de prueba, o un final de menos de
  8 caracteres), sigue la regla del pid: un pid reutilizado cuenta como de la app y el paso es rojo, aunque otras
  líneas del mismo pid nombren a otro proceso (sin excepción; revisión de 27+28 m1). No es nombre legible (revisión
  I1): un marcador (`<unknown>` de bionic, `>>> <unknown> <<<` de debuggerd, `<pre-initialized>`), el de un zygote o
  de un proceso aún sin especializar (`zygote`, `zygote64`, `usap64`, `app_process64`, `main`), uno vacío o un texto
  que no es nombre de proceso (espacios, paréntesis): justo lo que imprime una caída nuestra antes o durante la
  especialización, o con la memoria rota. Una línea que nombra uno de nuestros procesos se etiqueta con ese nombre, no
  con lo que fue su pid (m2). Tras el reinicio (`svc power reboot`) la CI escribe en el registro continuo la línea
  `e2e-faults: device rebooted, pid map reset`, y las líneas que siguen se leen solo con los procesos arrancados
  después (m3: los demonios del arranque reutilizan los pids de la app).
- **Estrés de primer plano** (solo a mano: `workflow_dispatch` con `foreground_stress`, más `foreground_stress_runs`,
  50 por defecto, y `foreground_replace_runs`, 10): tras la ejecución normal de `AppScanWorkerEndToEndTest`, la clase
  corre `foreground_stress_runs` veces y su reproducción dirigida (un `FULL` reemplazado mientras corre,
  `-e e2eForegroundReplace true`) `foreground_replace_runs` veces, cada una etiquetada (`-e e2eRunTag`). Cualquiera de
  los dos puede ser 0, no ambos: `foreground_stress_runs` 0 y `foreground_replace_runs` 30 es el estrés solo de
  reemplazo; la ejecución normal de la clase va siempre antes. Se cuentan sus
  formas de primer plano y se guardan sus líneas de memoria. Un fallo no para el bucle. Una ejecución cuya instancia
  principal mató el sistema (sin fallo, con rastro del matador por falta de memoria que nombra el proceso principal, de
  logcat o del registro del núcleo con `su 0 dmesg`) cuenta como «killed», no roja; sin ese rastro, o en una imagen sin
  `su 0 dmesg`, es roja. Al final, la línea «foreground stress on API N» y el resumen del job dicen `green`, `RED` o
  `NOT GREEN` (solo ejecuciones «killed», ninguna roja); en los dos últimos casos el job falla, así que un estrés con
  ejecuciones matadas nunca se lee como verde (o-4) y va a revisión.

**Comprobación manual (no automatizable en el emulador):** «VPN siempre activa» con «Bloquear conexiones sin
VPN» no se puede activar desde `adb` sin root en estas imágenes. En un móvil: Ajustes → Red → VPN → EgtKorin →
siempre activa (no todos los móviles enseñan esa opción), y comprobar que el filtro arranca solo tras reiniciar. Aparte,
con «bloquear» también: que arranca solo, que un dominio de la lista se
bloquea, que la descarga de listas sigue funcionando (la app está excluida de su VPN) y que, si el filtro
falla repetidamente, pasa a «Fallback» con aviso en vez de dejar el móvil sin red. La lógica de fallback la
cubren las pruebas JVM de `FilterRunner`.

#### Comprobaciones manuales pendientes

La lista incluye las nueve comprobaciones de archivos y de proceso aislado que pidió la tarea 29 (rutas reales de WhatsApp,
Telegram y Signal; tarjeta SD; arranque en varios fabricantes; batería de la vigilancia; CRY-017; CRY-020; proceso
aislado en arm64; archivos por segundo; desenlazar mata `:analyzer`); un test de `scripts/` comprueba que las nueve
siguen. Un defecto que salga de una fila va, con su prueba, al plan que la haga
suya; el comprobante de esta lista para el Plan 6 está en `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md`.

Lo que ni la CI ni este entorno pueden ver: no hay más dispositivos que los emuladores x86_64 de la CI, a los que
solo llegan `am instrument` y el script del job, y una cifra de batería o de CPU de un emulador no dice nada de un
móvil. Ninguna de estas comprobaciones se hizo en el Plan 5a y ninguna lo bloquea; el código sigue como está, con el
coste que aceptaron las decisiones que lo eligieron. Es el guion para el agente `tester-android` del complemento
`android-qa-libre` o para una persona con un móvil. Si alguna falla, su arreglo va en el plan que la haga suya (el
Plan 6 la recoge antes de la primera release). Una línea por comprobación: qué hacer → qué debe verse. El resultado va
al final de su fila: `**Resultado (AAAA-MM-DD):** móvil: qué se vio`, `emulador, «prueba»: qué demuestra` (el nombre de
la prueba, entre acentos graves) o `límite: qué no se ha comprobado`. La puerta `P6-06` no se cierra con una fila sin él.

Al final de cada fila está cómo se comprueba, hasta que tiene resultado: **Prueba**, la que lo demuestra en un emulador o en
la JVM, que cuenta cuando la ejecución de la versión candidata sale verde; **Pendiente del móvil**, lo que se mira en un móvil
real con Android 17; **Daño**, si sin mirarlo alguien podría salir perjudicado: ahí no vale un límite escrito si se puede
probar.

*Mediciones (solo con un móvil real):*

- **Batería de la primera pasada:** activar el antivirus de apps por primera vez con muchas apps instaladas y dejar
  terminar la pasada `FULL` → en Ajustes → Batería, el consumo de EgtKorin se limita a la duración de la pasada y
  no sigue después.
  **Pendiente del móvil.**
- **CPU de la interfaz en segundo plano** (tarea 13, menor 6): durante una pasada `FULL`, salir de la app (también
  desde la ficha de una app) y medir la CPU del proceso (`adb shell top -p <pid>` o el perfilador) → el gasto es el
  del análisis; el hilo principal queda en reposo.
  **Pendiente del móvil.**
- **Abrir la app con el módulo apagado** (tarea 11, C6): con el antivirus de apps desactivado, abrir y cerrar la
  app varias veces → los trabajos que arranca cada apertura (`adb shell dumpsys jobscheduler`) terminan en el
  acto sin analizar nada (ninguna fila ni notificación de progreso) y no se notan en la batería.
  **Prueba:** `module_off_install_and_5a_database_change_nothing`.
- **Instalación durante la primera pasada**: instalar una app mientras corre la
  primera pasada `FULL` → la app nueva se analiza al terminar la pasada (no se pierde) y se anota cuánto esperó.
  **Prueba:** `an_app_installed_during_the_first_pass_is_scanned_after_a_restart_in_the_pause`.
- **Velocidad y batería del análisis completo de archivos** (Plan 5b, tarea 20, [S7]): con muchos archivos en el
  almacenamiento compartido (y una tarjeta SD, si la hay), lanzar «Análisis completo» y dejarlo terminar → anotar
  los archivos por segundo que registra el log (`full scan (MANUAL): … files/s`) y el consumo en Ajustes → Batería;
  después, con el móvil cargando y sin usar, comprobar que `files-weekly` corre y se para al desenchufar o encender
  la pantalla, y sigue después desde donde iba.
  **Pendiente del móvil.**
- **Desbordamiento de la cola de inotify sin ráfaga visible** (Plan 5b, revisión NR-2): con el tiempo real
  activo, crear miles de carpetas y archivos en `Download` mientras el hilo principal de la app está ocupado (o con
  `adb shell kill -STOP`/`-CONT` del proceso durante la creación) → anotar si `logcat` muestra el aviso de cola
  desbordada del núcleo y si la tarjeta deja de decir «Tiempo real» en los 30 min siguientes; ninguna carpeta nueva
  queda sin vigilar después del siguiente recorrido.
  **Prueba:** `row08_burst_of_5000_files`. Lo forzado, **pendiente del móvil**.
- **Vigilar y después listar** (Plan 5b, revisión NR-1): `adb shell mkdir -p /sdcard/Download/a/b/c` y, al momento,
  escribir un archivo en `c` → en `dumpsys`/log, `a`, `b` y `c` quedan vigiladas y el archivo se ofrece a la cola.
  **Prueba:** `row05_mkdir_then_file_depth_1_and_2`.
- **`BOOT_COUNT` ilegible:** en un móvil o imagen cuyo `adb shell settings get global boot_count` no dé un número →
  tras un reinicio, la siguiente ejecución periódica sigue funcionando (relee los datos de todas las apps, más
  lenta, pero sin errores ni avisos repetidos).
  **Prueba:** `unreadable_boot_count_triggers_full_reconcile`. **Pendiente del móvil.**

*En pantalla (emulador o móvil):*

- **Arranque en frío con el módulo encendido** (tarea 13, menor 11): forzar la detención de la app y abrirla →
  anotar si se ve «Protección parcial · Antivirus de apps desactivado» (o «Desactivado») y durante cuánto; lo
  correcto es que no aparezca, o solo un instante antes del estado real.
  **Pendiente del móvil.**
- **«Pausar» y al momento «Reanudar»** durante la primera pasada → una sola notificación de progreso y la cuenta
  sigue desde donde iba, sin volver a cero.
  **Prueba:** `resume_right_after_pause_starts_a_new_full_run`.
- **«Analizar ahora» con una pasada en marcha** → no aparece una segunda notificación de progreso.
  **Prueba:** `full_scan_replaced_while_running_keeps_the_foreground`.
- **Fin de una pasada `FULL`** → la notificación de progreso desaparece.
  **Prueba:** `full_scan_runs_as_foreground_work_to_the_end`.
- **Filtro encendido** (Android 14+, siempre; revisión final R3 M2): primera pasada `FULL` hasta el final, y otra con «Pausar» y
  «Reanudar» → la app no se cierra y el filtro sigue «Activo»; instalar una app con el filtro encendido → su fila
  aparece sin esperar al periódico. La CI cubre la pasada hasta el final y la instalación en los emuladores
  (`AppScanWorkerEndToEndTest`), no «Pausar» y «Reanudar» ni un móvil real.
  **Prueba:** `full_scan_with_the_filter_active_runs_as_foreground_work_to_the_end`,
  `install_while_the_filter_is_active_is_scanned_at_once`.
- **Confiar en una app, o desinstalarla, justo cuando aparece su aviso** (decisión del proyecto sobre la causa de
  C0) → el aviso se va (puede verse un instante, nunca se queda).
  **Prueba:** `trust_stays_with_an_update_and_goes_when_the_app_is_uninstalled`.
- **Notificación de un trabajo parado** (tarea 11, re-revisión 2): pausar o desactivar el módulo con la pasada en
  marcha → el trabajo termina (`dumpsys jobscheduler`) y ninguna actualización de su notificación se queda colgada.
  **Prueba:** `full_scan_runs_as_foreground_work_to_the_end`, `resume_right_after_pause_starts_a_new_full_run`.
- **Toque en un aviso en API 34 y 35** (revisión final, T16 menor 1): `AppScanEndToEndTest.tapOptions()` tiene una
  rama para API 34 y 35. Desde 2026-12-11 la matriz de la CI es 34, 37.0 y 37.2, así que la rama de la API 34 se
  ejecuta en la CI; la API 35 tiene el job `emulator (35, google_apis)`, que corre
  la suite completa (también `AppScanEndToEndTest`), así que esa rama se ejecuta allí también.
  **Prueba:** `notification_tap_reuses_the_open_activity`.
- **Permiso de notificaciones** (siempre aplica en Android 14+, con el permiso sin conceder): activar el antivirus desde la tarjeta de
  inicio y, aparte, desde sus ajustes → se pide `POST_NOTIFICATIONS` en ambos casos y, al responder, la pista de
  la pestaña Apps cambia según la respuesta.
  **Prueba:** `first_permission_read_posts_the_pending_alert`.
- **«Ver detalles» de un aviso** → abre la ficha de esa app (el aviso ya no tiene «Desinstalar», Tarea 29). En la
  ficha de una app sin «Quiero quitarla», «Desinstalar» → «Antes de eliminar»; «Mantener por ahora» no hace nada y «Desinstalar de todos
  modos» abre el diálogo del sistema (con riesgo bajo, análisis completo e instalada por una tienda
  conocida, el diálogo del sistema sale ya); tras desinstalar, la ficha dice que la app ya no está. Un aviso publicado por
  una versión anterior, con su «Desinstalar», solo abre la ficha.
  **Prueba:** `uninstall_intent_resolves_to_system_dialog`.
- **Aviso de B estando en la ficha de A:** tocar el aviso de otra app → se abre la ficha de B, sin una segunda
  `MainActivity` (Atrás no vuelve a otra copia de la app).
  **Prueba:** `notification_tap_reuses_the_open_activity`.
- **Girar el móvil durante «Volver a analizar»** → el análisis sigue y el resultado aparece en la ficha.
  **Pendiente del móvil.**
- **Botones desactivados** en tema claro y oscuro → se ven atenuados y no responden.
  **Prueba:** `disabled_button_label_is_the_enabled_colour_at_material_disabled_alpha`. **Pendiente del móvil.**
- **Tarjeta del antivirus durante una llamada en curso** (activar o desactivar) → no admite otro toque hasta que
  termina.
  **Prueba:** `antivirus_tile_is_disabled_while_a_scan_call_is_in_flight`. **Pendiente del móvil.**
- **Aviso de root** en una imagen rooteada → aparece «Tu móvil parece estar rooteado (…)»; al apagar el módulo,
  desaparece.
  **Resultado (2027-01-01):** límite: no se ha visto en un móvil con root.
- **Pasos para quitar una app** (asistente): con una app de prueba que tenga cada acceso, abrir cada paso en Android 14,
  15 y posteriores y en móviles de varios fabricantes → se abre la pantalla de ese acceso (la de notificaciones, ya en la
  app; la de autorrelleno, con la lista de servicios), y el nombre que da EgtKorin es el que se ve allí. Al volver, el paso
  dice «Hecho» solo si se hizo. Cancelar la desinstalación → a los pocos segundos, «No se ha podido quitar esta app».
  **Daño.** **Prueba:** `steps_of_accessibility_and_notifications_say_done_only_without_their_access`,
  `autofill_step_opens_the_settings_which_stay_and_says_what_changed`. Otras marcas, **pendiente del móvil**.
- **Guardar un informe**: desde la ficha, el aviso antes de desinstalar y el asistente, en Descargas, en una memoria USB y
  en una nube → el archivo se abre entero en otro aparato y su SHA-256 es el de la pantalla. Elegir un archivo que ya
  tenía algo y aceptar sobrescribirlo → no se toca, y se dice. Salir de la pantalla, o pulsar «Salir ya»,
  mientras guarda y volver → está el resultado, también en una memoria USB y en una nube. Girar el móvil con el selector
  abierto → se guarda una vez.
  **Daño.** **Prueba:** `report_is_saved_in_downloads_whole_and_with_its_fingerprint`,
  `leaving_the_app_while_it_saves_leaves_the_report_whole`. En una nube, **pendiente del móvil**. No se ha probado con
  una memoria USB.
- **Compartir el informe**: la otra app recibe el archivo entero, también si se guardó en una nube y si se vuelve a abrir
  EgtKorin entre guardar y compartir. Mirar qué enseñan Recientes con el selector y con el menú de compartir delante: los
  pone Android, pueden enseñar el nombre del archivo y EgtKorin no los cubre.
  **Prueba:** `recents_image_shows_nothing_of_the_report`. El menú de compartir es de Android y puede enseñar el nombre
  del archivo.
- **Recientes con las pantallas de apps**: desde la pestaña Apps, la lista, la ficha, el informe, el asistente y los
  contactos, con y sin un diálogo encima, ir a recientes → la tarjeta de EgtKorin no enseña lo que había. Volver a Inicio, salir y entrar →
  la tarjeta vuelve a tener imagen.
  **Daño.** **Prueba:** `recents_image_is_off_on_these_screens_and_back_on_after`,
  `recents_image_of_the_assistant_shows_nothing_of_it`. **Pendiente del móvil.**
- **Inicio con algo que revisar**: con TalkBack leyendo Inicio, hacer que aparezca la frase → TalkBack sigue leyendo Inicio
  sin perder el sitio, y lee la frase y «Ver las apps». En recientes, la tarjeta no enseña Inicio. Si TalkBack no lo lee,
  esta protección de Inicio no puede quedarse.
  **Daño.** **Prueba:** `home_with_something_to_review_is_read_by_the_tool_and_not_shown_in_the_recents`. **Pendiente
  del móvil.**
- **«Salir ya»** en cada una de esas pantallas y en el aviso de seguridad, con el filtro encendido → la app se cierra y no
  queda en recientes, la VPN y su notificación siguen, y al abrirla otra vez sale Inicio.
  **Daño.** **Prueba:** `leaving_the_assistant_leaves_nothing_in_the_recents`. **Pendiente del móvil.**
- **TalkBack en esas pantallas** → lee «Salir ya» lo primero, lee todos los textos y diálogos, y anuncia el resultado de
  cada paso al volver. Con un servicio de accesibilidad que no se declara herramienta, el contenido no se lee.
  **Daño.** **Prueba:** `service_that_is_not_a_tool_reads_none_of_the_discreet_screens_and_reads_another`. Con TalkBack,
  **pendiente del móvil**.
- **Varios avisos de apps a la vez** (tarea 12, menor 4): tras un análisis que avisa de dos o más, el resumen
  («Avisos de EgtKorin sobre apps: N») coincide con los avisos visibles, y vuelve a coincidir al descartar uno o al tocarlo.
  **Prueba:** `the_summary_counts_the_active_alerts_of_every_kind`.
- **Cambios de red con el filtro encendido** (15c, M5): pasar de Wi-Fi a datos y viceversa, y activar y
  desactivar el modo avión → sin cortes ni ANR, el filtro no se queda en «Iniciando» y el estado del DNS privado es
  el correcto justo después de cada cambio. Lo que hay hoy es `FilterEndToEndTest` y la prueba de estrés, en verde
  en las tres imágenes.
  **Daño.** **Prueba:** `filter_survives_a_dns_flood_with_reloads_and_a_network_change`. **Pendiente del móvil.**

*Comprobador de enlaces, mensajes y QR (Plan 5c; en el móvil del titular, con listas publicadas):*

- **Tiempo de una comprobación** con las listas reales → el resultado sale en 5 s como mucho, y un dominio de prueba
  que está en la lista da «Peligro», no «No se pudo comprobar del todo».
  **Prueba:** `open_and_one_check_with_big_lists_are_bounded`. Con las listas publicadas, **pendiente del móvil**.
- **QR de enlace fabricado, leído con la cámara** → enseña el enlace leído y el resultado de su dominio.
  **Pendiente del móvil.**
- **QR de wifi fabricado, leído con la cámara** → dice que es una red wifi y no enseña la contraseña.
  **Daño.** **Pendiente del móvil.**
- **Negar el permiso de cámara** → sale la frase que lo explica y «Elegir imagen con QR».
  **Prueba:** `camera_denied_falls_back_to_picker`, `camera_denied_for_good_falls_back_to_picker`.
- **Recientes desde el comprobador de la app**: con un texto comprobado, abrir Recientes → la miniatura no enseña el texto
  ni el resultado.
  **Prueba:** `recents_thumbnail_after_an_entry`.
- **Recientes con la pregunta del permiso de cámara abierta**: con un texto comprobado, tocar «Escanear QR», no
  responder y abrir Recientes → la miniatura no enseña el texto ni el resultado. Repetirlo desde «Compartir», desde
  «Comprobar con EgtKorin» y desde la app; después, responder → la captura de pantalla del resultado vuelve a funcionar.
  **Prueba:** `recents_thumbnail_with_something_over_an_entry`.
- **Recientes nada más tocar «Escanear QR»**, con el permiso ya concedido: con un texto comprobado, tocar el botón e ir a
  Inicio enseguida, antes de ver la cámara; abrir Recientes → la miniatura no enseña el texto ni el resultado. Repetirlo
  desde «Compartir», desde «Comprobar con EgtKorin» y desde la app; después, volver, salir de la cámara con Atrás y hacer
  una captura de pantalla → funciona.
  **Prueba:** `recents_thumbnail_right_after_the_scan_tap`.
- **Recientes con el selector de fotos abierto**: con un texto comprobado, tocar «Elegir imagen con QR», no elegir nada y
  abrir Recientes → la miniatura no enseña el texto ni el resultado. Repetirlo desde «Compartir», desde «Comprobar con
  EgtKorin» y desde la app; después, volver, salir del selector con Atrás y hacer una captura de pantalla → funciona.
  **Prueba:** `recents_thumbnail_with_something_over_an_entry`.
- **Recientes con otra app abierta desde el texto seleccionado**: con un texto comprobado, seleccionar una parte en el
  campo, elegir en la barra otra app (un traductor) y, con ella encima, abrir Recientes → la miniatura no enseña el texto
  ni el resultado. Repetirlo desde las tres pantallas; después, cerrar la otra app y hacer una captura → funciona.
  **Prueba:** `recents_thumbnail_with_something_over_an_entry`.
- **Autorrelleno**: con un gestor de contraseñas activo, tocar el campo del comprobador en las tres pantallas → no ofrece
  nada, y la barra que sale con una pulsación larga no tiene «Autocompletar».
  **Pendiente del móvil.**
- **Pantalla de captura** → solo se ven textos de EgtKorin; al salir, se apaga el indicador de cámara.
  **Prueba:** `camera_granted_reaches_the_capture_screen_in_scan`, `camera_is_released_when_capture_leaves_the_screen`.
- **Foto real de un QR** (un cartel, un papel arrugado, poca luz), elegida como imagen → lo lee, o dice que no pudo;
  nunca un resultado bueno sin haberlo leído.
  **Pendiente del móvil.**
- **«Compartir»** un mensaje desde WhatsApp, Gmail y el navegador → se abre el comprobador con ese texto.
  **Prueba:** `shared_text_from_another_app_is_checked`.
- **«Comprobar con EgtKorin»** al seleccionar texto en Chrome y en Mensajes → igual.
  **Prueba:** `process_text_from_a_text_field`.
- **TalkBack** → lee el nivel, los motivos y el límite del resultado, en ese orden, y se llega a todos los botones.
  **Prueba:** `screen_reads_in_order_with_named_controls`.

*Origen, avisos y memoria (cierre del Plan 5a; con un móvil real):*

- **Origen de cada tienda de la tabla de «Tiendas conocidas»:** con cada una (Play, F-Droid y sus clientes, Amazon,
  Samsung, Huawei y Xiaomi), instalar una app desde ella y abrir su ficha → el origen se lee como conocido (no sale
  «EgtKorin no ha podido comprobar que la instalara una tienda que reconoce»). Anotar qué tiendas instalan mediante
  el diálogo del instalador del sistema (las que lo hagan pueden salir como desconocidas).
  **Resultado (2027-01-01):** límite: el origen de las demás tiendas se ha comprobado con sus datos públicos, no
  instalando desde cada una.
- ~~**Móvil actualizado de Android 10 a 11 o posterior:** con apps instaladas antes de la actualización → anotar si su
  origen sale como desconocido hasta que se actualizan.~~ — ya no aplica (Android 14+, 2026-12-11).
- **CRY-017, intents implícitos del sistema** (`ACTION_DELETE` y los ajustes que lanza la ficha): con una segunda
  app de prueba que declare el mismo filtro de intent, tocar «Desinstalar» y cada acceso a ajustes de la ficha →
  anotar si el sistema muestra un selector o abre la app de prueba en vez de la pantalla del sistema.
  En el emulador lo comprueba `WatchEndToEndTest.system_intents_never_reach_the_decoy` (resolución, sin tocar); en un
  móvil real, tocar cada entrada con el señuelo instalado.
  **Prueba:** `system_intents_never_reach_the_decoy`.
- **Archivos en un móvil real** (tareas 19, 24 y 11; Plan 5b): (1) con el filtro apagado y el módulo encendido,
  reiniciar → `FileWatchService` arranca en la ventana del arranque (Android 14, 15 y 16+, `specialUse`); (2) un
  `startForeground` que falla (p. ej. sin permiso de notificaciones y con la app en segundo plano) seguido de
  `stopSelf` no produce el cierre «did not call startForeground» (en la JVM lo cubre
  `FileWatchServiceTest.foreground_refused_reports_stopped_with_periodic_enqueued`; en el emulador no se puede forzar);
  (3) con el filtro en marcha alojando la vigilancia, pararlo con la app en segundo plano → `FileWatchService` toma el
  relevo o el aviso «refused» queda en el registro (el caso automático más cercano es el reemplazo en segundo plano
  del escaneo de apps, llevado fuera de la instrumentación con `E2eAppScanReceiver`); el reinicio sticky tras matar el proceso lo comprueba el emulador
  (`sticky_restart_brings_the_watch_service_back`); (4) compartir un archivo desde otra app real
  (Archivos, un navegador) → se analiza; compartir un `file://` → no se abre; (5) «Mover a cuarentena» de un documento
  compartido solo con lectura → la copia queda y se pide borrarlo en su app (`SecurityException` del proveedor); (6) un
  proveedor real que no acepta `"rw"` al «Guardar como» → se escribe con `"w"` o `"wt"`; (7) una APK de más de 256 MiB → su
  hash se compara sin copia, y «Mirar ahora» la lee si la entrega un proveedor de archivos del móvil, sin cierre (tarea
  11, preocupación 2).
  **Daño.** **Prueba:** `boot_starts_watch_service_on_this_sdk`, `sticky_restart_brings_the_watch_service_back`,
  `share_accepts_a_granted_content_uri_and_rejects_file`,
  `picked_delete_refused_by_security_exception_keeps_copy_and_says_so`, `picked_move_and_save_as_restore`. El reinicio y
  la nube, **pendientes del móvil**.
- **Rutas reales de WhatsApp, Telegram y Signal** (Plan 5b, tarea 29; `WatchedFolders.UNVERIFIED`): con cada app
  instalada y un documento recibido por ella (un PDF y una APK de prueba), anotar la carpeta donde queda
  (`adb shell ls` sobre las rutas de la sección «Qué se vigila») y lanzar «Análisis completo» → el documento sale en
  la lista de archivos revisados; las rutas que existan se anotan para decidir si se vigilan; las que no existan, se
  quedan como están.
  **Daño.** **Pendiente del móvil.**
- **Tarjeta SD real** (Plan 5b, tarea 29): con una tarjeta SD con un archivo de prueba (EICAR) y otro limpio, lanzar
  «Análisis completo» → ambos se leen y el de prueba sale como coincidencia; «Mover a cuarentena» del de prueba →
  se mueve, o dice «no se pudo mover» con el motivo (almacenamiento de solo lectura o sin espacio) y el archivo
  sigue donde estaba, con «Reintentar» disponible.
  **Daño.** **Prueba:** `memory_card_is_read_whole_and_its_file_moves_and_comes_back`. (Android 14, con una tarjeta
  virtual; si la imagen no la hace, el resumen de la ejecución lo dice y la fila pasa a límite.)
- **Arranque tras reiniciar en varios fabricantes** (Plan 5b, tarea 29): en móviles de al menos tres fabricantes
  (p. ej. Samsung, Xiaomi y Google), con el módulo encendido, reiniciar sin abrir la app → en unos minutos la
  vigilancia vuelve a estar «Activa» (`adb shell dumpsys activity services` muestra `FileWatchService`) o la
  pantalla dice con claridad por qué no (ahorro de batería del fabricante, inicio automático denegado).
  **Daño.** **Prueba:** `boot_starts_watch_service_on_this_sdk`. **Pendiente del móvil.**
- **Batería de la vigilancia en un día normal** (Plan 5b, tarea 29): con la vigilancia encendida un día entero de
  uso normal (descargas incluidas) → en Ajustes → Batería EgtKorin queda por debajo de los consumos de las apps de
  uso diario y no mantiene el móvil despierto de noche (`adb shell dumpsys batterystats`); anotar el porcentaje.
  **Daño.** **Pendiente del móvil.**
- **Proceso aislado en un móvil arm64 real** (Plan 5b, tarea 29): en un móvil físico arm64 analizar una APK grande y
  un archivo comprimido → el análisis termina; `adb shell ps -A | grep :analyzer` muestra el proceso aislado
  mientras dura y ningún cierre ni `analyzer_died` en el registro.
  **Daño.** **Pendiente del móvil.**
- **Desenlazar mata el proceso aislado en un móvil real** (Plan 5b, tarea 29, [B1]): lanzar un análisis, y a mitad
  pulsar «Pausar» o salir de la cola → `adb shell ps -A | grep :analyzer` deja de mostrar el proceso en unos
  segundos, sin esperar al vigilante (cierre del enlace, no del tiempo); si sigue vivo pasados 30 s, anotar el
  fabricante y la versión de Android.
  **Prueba:** `analyzer_hang_unbind_kills_isolated_process`.
- **CRY-020, toque sobre «Confío en esta app»:** con una app de prueba (con superposición concedida) que envíe la
  acción `DETAILS` con su propio paquete y pinte una superposición parcial sobre el veredicto → anotar si el toque
  llega a «Confío» y si el toque trae `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`.
  **Prueba:** `obscured_flags_detected`.
- **Aviso de coincidencia con malware conocido**, plegado y desplegado, en español e inglés y en una pantalla
  estrecha → el título no se corta antes del nombre de la app y la línea «Paquete: …» se ve al desplegar.
  **Pendiente del móvil.**
- **Ajustes de notificaciones de la VPN:** con la app abierta, tocar la entrada de ajustes de notificaciones de la
  notificación del sistema de la VPN → se abre una sola actividad de ajustes.
  **Pendiente del móvil.**
- **Móvil con poca memoria y una APK grande** (Rust I1 y M3): analizar una app con una APK muy grande, y otra con un
  directorio central muy grande, en un móvil de poca RAM → la app termina con «No se pudo analizar» o «Análisis
  incompleto» y no se cierra ni se pierde el veredicto por hash.
  **Daño.** **Prueba:** `analyzer_memory_has_its_limits_and_the_filter_outlives_the_passes`. (en un emulador; la memoria que tenía,
  en el resumen de `small-memory`).

*En el móvil, además:*

- **El filtro, tras reiniciar**: con el filtro encendido, reiniciar, desbloquear y no abrir la app → en unos minutos
  sale el icono de VPN, sin avisos repetidos; dos veces seguidas. En un móvil que no deja arrancar a la app: al abrirla,
  el filtro vuelve sin tocar el interruptor.
  **Daño.** **Prueba:** `the_filter_comes_back_by_itself_after_a_reboot`, `opening_the_app_brings_the_filter_back`.
  **Pendiente del móvil.**
- **Otra VPN, con el filtro encendido y parado**: conectar la de otra app, comprobar que el interruptor de EgtKorin sigue
  encendido, abrir y cerrar EgtKorin y esperar 20 minutos → la otra sigue conectada y la portada dice «La protección no
  está funcionando». Si al conectarla EgtKorin se apaga solo, el caso no se da: anotarlo.
  **Daño.** **Prueba:** `opening_the_app_does_not_disconnect_another_vpn_and_the_switch_does`. **Pendiente del móvil.**
- **VPN siempre activa**, sin bloquear, en un móvil que la ofrezca → al reiniciar, el filtro vuelve solo.
  **Daño.** **Pendiente del móvil.**
- **VPN siempre activa con «Bloquear conexiones sin VPN»**: lo que dice la comprobación manual del filtro, antes de esta
  lista → con internet y sin él, anotado; al reiniciar, vuelve sola.
  **Daño.** **Pendiente del móvil.**
- **Actualizar con datos dentro**: con la APK de prueba anterior usada un rato, instalar encima la nueva, de la misma
  ejecución → los ajustes y las apps de confianza siguen, y ningún aviso se repite.
  **Daño.** **Prueba:** `update_without_the_key_drops_its_lists_and_keeps_its_marks`. **Pendiente del móvil.**
- **Falsas alarmas en un móvil corriente**: «Análisis completo» de apps y de archivos, dos veces, con las listas de la APK
  y con las publicadas → cuántas apps y archivos corrientes marca, y cuáles.
  **Daño.** **Pendiente del móvil.**
- **Archivo grande, por la noche**: `prueba-4gb.zip` en Descargas, el móvil cargando y sin usar → por la mañana dice que lo
  ha mirado entero, y el móvil no quema. Con «Mirar ahora», empieza y se puede cancelar.
  **Daño.** **Prueba:** `known_file_at_the_end_of_a_4_gib_zip_is_found_in_the_memory_of_a_small_one`,
  `look_now_starts_and_cancelled_says_so`. **Pendiente del móvil.**

### Antivirus de apps (Plan 5a)

- **Firmas de rastreadores**: `data/trackers.json` viaja en la APK como el asset `trackers.json`, copiado byte a byte
  por la tarea `copyTrackers` (registrada en `onVariants`, como `copyNeverBlock`). `TrackerSignatures` lo lee una sola
  vez (`AppGraph.trackerSignatures`) con `readBounded`, como mucho 1 MiB; si falta o sobra, `IOException`. Su método
  `entries()` da el nombre y la categoría por id; la ficha de la app lo usa (`AppDetailViewModel`).
- **Validación**: la hace el motor, no Kotlin: `nativeScanOpen` comprueba formato y licencia (`docs/formats.md`) al
  abrir un contexto de análisis. Un `trackers.json` inválido es un error del motor y la app muestra «No se pudo
  analizar».
- **Autocomprobación de SHA-256**: cada `NativeScanEngine.open()`, tras comprobar que el motor está cargado y antes de
  buscar la lista `hashes` y de `nativeScanOpen`, pasa por `nativeCheckListFile` el ejemplo de dos bloques de FIPS 180-4
  (los 56 bytes ASCII `abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq`, resumen `248d6a61…19db06c1`): debe
  aceptar el resumen correcto y rechazar (`KorinException`) el mismo con su último dígito cambiado. Usa el mismo
  backend `sha2` que el análisis, en la CPU del propio móvil, sin entrada JNI nueva; son dos llamadas de 56 bytes por
  lote. Si falla cualquiera de las dos, no se abre contexto y el lote falla con `ENGINE_UNAVAILABLE` («No se pudo
  analizar»): un backend de hash erróneo no decide nunca si un archivo está o no en la lista. Un símbolo que falta
  sigue el camino de siempre (`ENGINE_UNAVAILABLE`). `KorinNativeHostTest` lo comprueba con la biblioteca real del
  host; los emuladores de CI, en x86_64. Además, el job `core-arm64` de `core.yml` ejecuta las pruebas de
  `korin-core` y `korin-jni` en el runner Linux arm64 de GitHub (`ubuntu-24.04-arm`) dos veces: con el backend que
  `sha2` elige en esa CPU y con el de software forzado (`--cfg sha2_backend="soft"`), y escribe en el log cuál
  usó (`sha256_backend_gives_the_fips_vectors`, deducido con la misma regla que `sha2`, no informado por él). Es
  **Linux, no Android, y solo 64 bits**: no ejecuta el motor dentro de una app ni con el cargador de Android, y
  `armeabi-v7a` (armv7, 32 bits) sigue sin ejecutarse nunca.
- **Comprobaciones**: `scripts/test_data_files.py` (`test_trackers_json_license_and_ids`: `format` 1, `Apache-2.0`,
  ids únicos `[a-z0-9-]`, prefijos `L…/`) y, en el job `build` del CI, un `unzip -p` de la APK de release comparado con
  `cmp` contra `data/trackers.json`.
- **Señales de root (`RootSignals`)**: heurística de sospecha, nunca una afirmación. Mira rutas de `su` (`SU_PATHS`,
  solo `File.exists`; `su` no se ejecuta jamás), gestores de root instalados (`ROOT_MANAGERS`), `test-keys` en
  `Build.TAGS` y `ro.debuggable == 1` o `ro.secure == 0` leídos con `/system/bin/getprop` (tope de 1 s y 128 bytes,
  nunca en el hilo principal). Cada sonda va contenida y no tapa las demás. Una sonda que no responde (lanza, o
  `getprop` agota el tiempo o no arranca) es «desconocida» para su señal, y esa señal conserva la última respuesta que
  dio mientras EgtKorin siga abierta en memoria (se pierde cuando Android cierra la app, por ejemplo al reiniciar el
  móvil; el servicio del filtro puede mantenerla abierta aunque el usuario cierre sus pantallas); sin respuesta
  anterior, no hay señal. Así un fallo suelto no hace que un lote reanalice todas las
  apps del sistema y vuelva a avisar de ellas. Una sonda que responde «no» es «no». Conjunto vacío = no se dice nada; la
  app no afirma «no está rooteado». Las imágenes `userdebug` de los emuladores de CI dan `DEBUGGABLE_BUILD`
  (`ro.debuggable=1`), así que ninguna prueba E2E debe esperar un conjunto vacío en ellas. Los gestores de root se ven
  gracias a `QUERY_ALL_PACKAGES` (ver «Permisos»): sin él, Android 11+ oculta los paquetes ajenos a `getPackageInfo`.
  Por eso el manifiesto ya no lleva el `<queries>` con los cuatro paquetes que añadió la tarea 6, que sobraba; si algún
  día se quitara `QUERY_ALL_PACKAGES`, habría que volver a ponerlo.
- **Procedencia de `ROOT_MANAGERS`** (comprobada el 2026-12-08 en el código del proyecto oficial):

  | Paquete | Estado | Fuente |
  |---|---|---|
  | `com.topjohnwu.magisk` | confirmado | `APP_PACKAGE_NAME` en `app/core/build.gradle.kts` de `topjohnwu/Magisk` |
  | `me.weishu.kernelsu` | confirmado | `defaultManagerPackageName` en `manager/app/build.gradle.kts` de `tiann/KernelSU` (las compilaciones de PR usan `.pr`) |
  | `me.bmax.apatch` | confirmado | `namespace` en `app/build.gradle.kts` de `bmax121/APatch`, sin `applicationId` propio (AGP usa el `namespace`) |
  | `eu.chainfire.supersu` | **sin verificar** | nombre conocido de la ficha de Google Play; la ficha ya no responde (404) y el repositorio de Chainfire no tiene manifiesto. Un nombre erróneo es inocuo: no coincide con nada |

- **Hechos de las apps instaladas (`InstalledApps`, `AndroidInstalledApps`)**: lo que el puntuador de riesgo (tarea 8)
  necesita de cada app, leído de Android (spec Plan 5a §5). Solo el usuario y perfil actuales; EgtKorin no se incluye.
  Nada de esto se llama en el hilo principal (lo usa el escáner, tarea 10, en segundo plano).
  - `summaries()`: `getInstalledPackages`; rutas con el APK base primero y luego los splits; «del sistema» =
    `FLAG_SYSTEM` o `FLAG_UPDATED_SYSTEM_APP`. Un fallo del listado entero se propaga.
  - `facts()`: un solo `getPackageInfo(GET_PERMISSIONS | GET_SERVICES | GET_RECEIVERS` + firma`)`.
    `NameNotFoundException` ⇒ `null` (ya no está); cualquier otra excepción al leer el paquete se propaga (la cola la
    guarda como `PACKAGE_UNREADABLE`). Permisos concedidos según `requestedPermissionsFlags`; servicio declarado con
    `BIND_ACCESSIBILITY_SERVICE` o `BIND_NOTIFICATION_LISTENER_SERVICE`, receptor con `BIND_DEVICE_ADMIN`.
  - Cada lectura secundaria va contenida y, si falla, ese hecho queda en `null` («desconocido»), con un `safeLog`:
    etiqueta (se usa el nombre del paquete), instalador, marca, superposición, actividad de lanzador y firma. La
    superposición se lee con `AppOpsManager.unsafeCheckOpRawNoThrow(OPSTR_SYSTEM_ALERT_WINDOW)`, el modo tal como está
    puesto, solo si la app pide `SYSTEM_ALERT_WINDOW` (si no, `false`); `MODE_DEFAULT` remite al permiso concedido; con
    otro modo que no sea permitir o negar, o si la consulta falla, queda en `null` y el puntuador usa «lo pide».
  - `capabilities()`: una lectura por lote: accesibilidad activa (dos fuentes, en la tabla), administradores activos
    (`DevicePolicyManager.activeAdmins`) y acceso a notificaciones (ajuste seguro `enabled_notification_listeners`, lo
    que lee `NotificationManagerCompat`; sin valor = nadie; con una entrada que no es un componente, una app que no
    se nombra es desconocida). Cada conjunto ilegible es `null` y la app lo ve como desconocido. También quién es la
    app de SMS, el teclado y el autorrelleno (`Choice`: leído o no, y el paquete).
  - Hechos con más de una fuente o que dependen de una elección. «Desconocido» es `null`: nunca «no».

    | Hecho | Fuente | Desconocido cuando |
    |---|---|---|
    | `accessibilityEnabled` | servicios enlazados (`getEnabledAccessibilityServiceList(FEEDBACK_ALL_MASK)`) unidos a los encendidos (ajuste seguro `ENABLED_ACCESSIBILITY_SERVICES`) | ninguna la nombra y una de las dos falló o traía una entrada que no es un componente; si una la nombra, está activa |
    | `defaultSmsApp` | `RoleManager.isRoleAvailable(ROLE_SMS)` y `Telephony.Sms.getDefaultSmsPackage` | falla, o hay rol y la respuesta es `null`; sin rol, nadie lo es |
    | `declaresVpn` | un servicio con `BIND_VPN_SERVICE`; no dice si la VPN está conectada | solo en un archivo APK |
    | `declaresKeyboard`, `keyboardSelected` | un servicio con `BIND_INPUT_METHOD`; `InputMethodManager.getCurrentInputMethodInfo` | falla o responde `null` |
    | `declaresAutofill`, `autofillSelected` | un servicio con `BIND_AUTOFILL_SERVICE` o `BIND_AUTOFILL`, su primer nombre, que Android aún acepta; `AutofillManager.getAutofillServiceComponentName` | falla o responde `null` (también si el usuario no eligió ninguno: Android no los distingue) |
    | `monitoring` | los metadatos `isMonitoringTool` de la aplicación (`getApplicationInfo(GET_META_DATA)`, una lectura aparte) y los que están directamente bajo `<manifest>` (`ManifestMark`), que solo se leen si en la aplicación no hay marca o es `child_monitoring`: esta cuenta si allí está la misma o ninguna, y con otra es `OTHER`. `child_monitoring`, `enterprise_management` u otro texto, comparados tal cual; sin ellos en ninguno de los dos sitios, `NONE` | falla una lectura, o hay que leer el manifiesto del APK base y no se encuentra o pasa de un tope |
    | `fromGooglePlay` | la misma fuente de instalación que el origen: `KNOWN_STORE` e instalador `com.android.vending`; una app del sistema o un archivo, no | el origen es `UNREADABLE` |
    | `pairValues` | los certificados de la firma, uno por firmante o por certificado del historial (`PackageCertificate`) | no hay datos de firma |

    `ManifestMark`: Android no entrega los metadatos puestos directamente bajo `<manifest>`, así que se leen del
    manifiesto compilado. Los recursos de una app juntan varios manifiestos (el de Android, el del APK base, los de
    sus *splits* y los de capas de recursos): cuenta solo el que lleva el paquete de la app y ningún nombre de
    *split*; con ninguno o con más de uno, desconocido. El mismo archivo repetido cuenta una vez: el del paquete
    `android` ya está entre los de toda app. Los atributos se buscan por su identificador de recurso. Resolver un
    texto que es un recurso puede costar lo que la app quiera, así que un nombre que es un recurso no se resuelve y
    deja la marca desconocida; de los valores se resuelve uno por manifiesto (si no se puede, es `OTHER`), y con un
    segundo queda desconocida. Tienen tope los ficheros mirados (256) y los elementos y textos leídos (200 000); un
    manifiesto de más de 4 MB según el directorio del ZIP (en el base o en un *split*) no se abre, y un elemento de más
    de 64 atributos deja la marca desconocida. Quedarse sin memoria al leer un hecho (`OutOfMemoryError`) pierde solo
    ese hecho, como cualquier otro fallo.

    Un teclado o un autorrelleno sin leer cuenta como señal desconocida solo si la app declara ese servicio. Los SMS,
    solo si pide un permiso de SMS, no tiene ninguno concedido y no se sabe cuál es la app de SMS. Una app que no pide
    SMS no puede ser la app de SMS: no saber cuál es no cuenta en ella.
  - `PackageCertificate`: SHA-256 de tres líneas (`egtkorin-package-certificate-v1`, el paquete y el SHA-1 del
    certificado), sin salto final. Identifica el par de paquete y certificado; no prueba integridad. Un paquete sin
    punto no da ningún valor. `InstalledApps.pairValues` lee solo la firma, para las filas guardadas sin él.
  - Origen (CRY-016): `KnownStores.originOf(InstallSource, SDK)`, función pura
    sobre lo que Android registró. `InstallSource` lleva el instalador
    (`getInstallSourceInfo(pkg).installingPackageName`; la rama `getInstallerPackageName` de antes de la API 30 se quitó el
    2026-12-11), el
    iniciador (`initiatingPackageName`) y su firmante (`initiatingPackageSigningInfo`), que el sistema fija con el uid
    que pidió la instalación, y si el paquete instalador es una app del sistema (`FLAG_SYSTEM` o
    `FLAG_UPDATED_SYSTEM_APP`; un instalador que no está instalado no lo es). Es «tienda conocida» solo si el nombre
    está en `KnownStores.INSTALLERS`, el iniciador es ese mismo nombre, y el instalador es de fiar como
    paquete: app del sistema o firmado con el certificado fijado para ese nombre
    (`KnownStores.SIGNERS`); si no, «desconocido». Un firmante con varios certificados nunca casa con un pin; con
    historial de rotación vale cualquier certificado del historial. **Una app del sistema tiene siempre origen «tienda
    conocida»** (es del fabricante), así no se puntúan como «fuera de tienda» las apps de fábrica cuando hay root o
    «Analizar también las apps del sistema». Si no se pudo leer la fuente de instalación (la lectura lanzó una
    excepción), o la regla necesita saber si el instalador es del sistema y esa lectura falló, el origen es `UNREADABLE`
    («ilegible»), nunca «tienda conocida», y distinto de `UNKNOWN` (se leyó bien y no hay instalador, no es una tienda
    conocida o no se puede creer): el puntuador no acusa de «fuera de tienda» sin saberlo, así que `UNREADABLE` no
    puntúa. Una app del sistema sigue siendo «tienda conocida» aunque falle esa lectura. El origen no se guarda: el
    siguiente `reconcile` vuelve a puntuar, sin migración.
  - Oculta del lanzador: sin actividad `MAIN`/`LAUNCHER` y no del sistema (una app del sistema da `false`).
  - `SigningDigest`: identificador del firmante para «Confío en esta app», no una comprobación de certificados.
    SHA-256 (hex en minúsculas) del certificado **más antiguo** de `signingCertificateHistory`, que sobrevive
    a la rotación de clave; con varios firmantes, los SHA-256 de `apkContentsSigners` ordenados y unidos por «,»;
    (la rama de antes de la API 28 con `signatures`/`GET_SIGNATURES` se quitó el 2026-12-11).
  - `changedSince(seq)`: `getChangedPackages`; `null` solo cuando Android dice que no cambió nada desde `seq`. Una
    lectura que falla **lanza** (no se confunde con «nada cambió»). La secuencia vive en memoria y empieza de cero al
    arrancar, así que solo vale en el arranque en que se leyó: quien la usa la guarda con el número de arranque (ver
    «Trabajo en segundo plano»). `bootCount()`: `Settings.Global.BOOT_COUNT`, `null` si no se puede leer.
- **Cola del análisis (`AppScanner`, tarea 10)**: una sola cola en serie (`Mutex`, no reentrante: los métodos
  públicos la toman y los auxiliares internos no), cancelable entre apps (`ensureActive`), en `Dispatchers.IO`, con
  una sesión nativa por llamada (abierta solo si hace falta y cerrada siempre con `use {}`). Cada app se escribe en su
  propia sentencia de Room, nunca una transacción para toda la pasada, para no acaparar SQLite mientras «Permitir»
  de la notificación del filtro espera. Con el módulo apagado, o ajustes ilegibles, todo devuelve 0 sin tocar nada.
  EgtKorin (`selfPackage`) no se analiza nunca y su fila, si la hubiera, se borra.
  - **Sin cambios** = mismos `versionCode`, `lastUpdateTime`, rutas (`pathsKey`) y tipo de análisis requerido
    (`fullAnalysis`: no es del sistema, o «Analizar también las apps del sistema», o alguna señal de root, con una
    comprobación por lote). Una fila válida sin archivos (celda JSON corrupta, que `ScanConverters` lee como lista
    vacía) o con un hash guardado que no decodifica a 32 bytes se vuelve a analizar.
  - **Lista `hashes` nueva**: la hora de la lista se lee una vez por lote **antes** de abrir el motor y se graba en cada
    fila (si la lista cambia a mitad, el sello queda viejo y solo cuesta otra comparación). Una fila sin cambios cuyo
    sello no es el actual se **vuelve a comparar** con sus hashes guardados (`match`), sin releer los APK, en
    `scanPackages`, `scanAll`, `reconcile` y `rematchHashes`; solo `force` relee una app sin cambios. `known` se
    recalcula por archivo; una fila que deja de ser «Coincide con malware conocido» se reanaliza desde los APK en la
    misma pasada. Sin lista, `rematchHashes` devuelve 0. El actualizador de listas lo llama tras cada generación nueva.
  - **Reintentos**: una fila FAILED sin cambios se reintenta con `force`, si el fallo fue `ENGINE_UNAVAILABLE` o
    `NO_HASH_LIST`, o 24 h después de `scannedAtMs`; los fallos duraderos (archivo enorme, límite de tiempo…) no
    vuelven a hashear gigas en cada pasada. **Un fallo nunca borra un resultado válido**: si la app no cambió y su
    fila no es FAILED, el fallo se registra y la fila se queda. Si el motor lanza o un archivo es ilegible, se
    releen los hechos: la app ya no está ⇒ se borra; cambió ⇒ se analiza una vez más con los hechos nuevos.
  - **Fallos**: `facts()` que lanza o sin rutas ⇒ FAILED con `PACKAGE_UNREADABLE`; `LinkageError` ⇒
    `ENGINE_UNAVAILABLE`; una sesión que no se abre (cualquier fallo de `open()`, p. ej. `too many scan contexts` o
    una lista que no se puede leer en ese momento) no dice nada de ninguna app ⇒ `ENGINE_UNAVAILABLE` (salvo
    `NO_HASH_LIST`), que se reintenta en la pasada siguiente; un fallo dentro de un análisis sigue como estaba. La
    cancelación nunca se guarda como fallo. Una fila FAILED siempre lleva motivo (sin lista
    ⇒ `NO_HASH_LIST`, sin archivos ⇒ `PACKAGE_UNREADABLE`, si no `ENGINE_ERROR`), y el motivo sale solo de una
    excepción o del primer archivo con `issue`, nunca de los avisos de la fase de rastreadores.
  - **Más de 64 rutas**: llamadas de hasta 64 en orden, uniendo archivos (concatenados). Cada llamada se captura por
    separado: si una falla, se guardan los archivos de las anteriores con el fallo, así un hash conocido ya encontrado
    sigue dando «Coincide con malware conocido» (PARTIAL); sin coincidencia, FAILED con el motivo de esa llamada. La
    cancelación se propaga y se comprueba antes de cada llamada después de la primera: una app cancelada no guarda
    fila. Más de 256 ⇒ FAILED / `PACKAGE_UNREADABLE` sin llamar al motor (una app instalada fuera de tienda decide
    cuántos splits tiene; marcarla ilegible sería una forma de saltarse el hash). **Presupuesto por app** (Plan 5b,
    `AppBudget`): 90 s y 512 MiB de DEX para toda la app, compartidos por todas las llamadas de los dos pasos. El
    tiempo lo mide la app con su propio reloj (el motor no lo devuelve), que empieza una vez por app: una app que
    cambió mientras se leía y se analiza otra vez sigue con lo que le queda, no con otros 90 s. Cada llamada recibe
    lo que queda, y con 0 no se llama al motor ni al analizador; los archivos no alcanzados salen con `time_limit`.
    Para el analizador, lo que queda se mide después de conectar y comprobar la versión (ese tiempo se descuenta;
    sin nada ⇒ `analyzer_timeout` sin llamada), y conectar o comprobar la versión nunca espera más de lo que queda
    más el margen. Cota: una app termina como mucho 90 s más el margen decidido de 15 s ([B1]) después de empezar.
    El DEX leído (`dex_bytes`) se descuenta de lo que queda, sin bajar de 0 (el byte de sondeo puede pasarse en uno).
  - **Dos pasos** (Plan 5b): el paso 1 solo hashea, en el proceso de la app, y guarda la fila como HASHED con su
    veredicto por hash, y avisa, antes de buscar rastreadores; así un malware conocido queda guardado y avisado
    aunque el analizador muera o se cuelgue. El paso 2 busca rastreadores en el proceso aislado `:analyzer`
    (`IsolatedTrackerAnalyzer`), por descriptores de solo lectura, y escribe solo las columnas de rastreadores y el
    estado (COMPLETE o PARTIAL), sin cambiar el veredicto ni volver a avisar. Los archivos se abren antes del hash y se
    mantienen abiertos hasta el final del paso 2; antes de llamar al analizador se comprueba que cada ruta sigue
    siendo el mismo archivo que el descriptor (dispositivo, inodo, tamaño, fecha): si no, `unreadable` sin llamada.
    Así los rastreadores describen los mismos bytes que el hash. Una respuesta con `dex_bytes` mayor que lo pedido más
    uno, o con un rastreador que no está en las firmas de la app, es `invalid_reply`. Muerte, tiempo agotado o
    respuesta inválida ⇒ PARTIAL con el aviso (`analyzer_died`, `analyzer_timeout`, `invalid_reply`), nunca FAILED ni
    otro veredicto. Analizador no disponible, incluida una llamada parada por «Pausar» (`release()`, que desconecta
    el analizador sin esperar a la llamada en curso), no escribe nada: la fila sigue HASHED y la pasada siguiente
    solo repite el paso 2. Las apps del sistema sin análisis completo no pasan por el analizador. Las filas antiguas
    PARTIAL con el aviso `pending` (Task 2) se vuelven a analizar enteras. La comparación con una lista nueva y la
    repuntuación mantienen HASHED ([S20]). La interfaz muestra HASHED como «Análisis incompleto».
  - **Fallos del analizador en apps** (Minor 8): tres apps seguidas cuyo paso 2 acaba en
    `analyzer_died` o `analyzer_timeout` paran el paso 2 el resto de la llamada. Las tres guardan su aviso; las
    siguientes quedan HASHED (pendientes, sin marcar) y su paso 2 se repite en la pasada siguiente. Cualquier otro
    resultado del analizador pone la cuenta a cero; «no disponible» ni cuenta ni la pone a cero. El cursor (DataStore)
    guarda la hora de la última parada (`trackerStepStoppedMs`; no nulo = hubo parada y desde entonces no ha terminado
    ninguna pasada sana, y la pantalla lo dice) y el `ANALYZER_VERSION` del motor (`analyzerVersion`). Una pasada
    completa (`scanAll`, `reconcile`) es **sana** si llegó al final, el paso 2 no se paró y ninguna llamada del paso 2
    acabó «no disponible»; solo al terminar una pasada sana se guarda la versión y se borra la parada, en una sola
    escritura. Una pasada cancelada o pausada y `scanPackages` no hacen ninguna de las
    dos cosas. Si en una llamada la versión es otra (o no hay ninguna guardada), las filas sin cambios PARTIAL con
    `analyzer_died` o `analyzer_timeout` repiten solo el paso 2; no hay otro reintento automático (una app que mata al
    analizador lo mataría en cada pasada). Veredictos y avisos no cambian.
  - **Un analizador nuevo mira otra vez las apps completas.** Cada fila guarda la versión del analizador que dio sus
    rastreadores (`trackersVersion`). Una fila COMPLETE sin cambios con otra versión, o sin ninguna guardada, repite una
    vez solo el paso 2: sin volver a calcular el hash y sin avisar. Como la versión está en la fila, una pasada cortada
    sigue por las que faltan. Si esa segunda lectura falla o queda a medias, la fila pasa a PARTIAL y conserva los
    rastreadores de antes; si el analizador no estaba disponible, queda como estaba y se intenta en la pasada siguiente.
  - **Repuntuación (`rescore`)**: la puntuación depende de lo que está activo ahora (accesibilidad, administrador,
    acceso a notificaciones), no solo del APK. `rescore(names)` lee los hechos y recalcula riesgo y veredicto sobre los
    datos de archivo guardados, sin sesión nativa ni lectura de APK, para filas sin cambios con análisis completo que no
    son FAILED ni «Coincide con malware conocido». Solo escribe (y avisa) si cambian veredicto o motivos; si solo cambia
    para qué puede servir la app (`WatchLevel`), escribe eso y no avisa. No toca `scannedAtMs`. En la pasada de cambios
    entran las apps con un acceso activo y las elegidas como teclado, autorrelleno y app de SMS. **Nunca baja ni
    reescribe el nivel por no saber**: un motivo guardado se apoya en un hecho
    (`ACCESSIBILITY_ACTIVE` en la accesibilidad activa, `DEVICE_ADMIN_ACTIVE` en el administrador activo,
    `NOTIFICATION_ACCESS_ACTIVE` en el acceso a notificaciones, `OVERLAY` en la superposición de AppOps,
    `HIDDEN_FROM_LAUNCHER` en si está oculta, `UNKNOWN_SOURCE` en el origen, `KEYBOARD_SELECTED` y `AUTOFILL_SELECTED`
    en cuál es el teclado y el autorrelleno elegidos, `SMS` y `DEFAULT_SMS_APP` en cuál es la app de SMS, y
    `DECLARES_VPN` en los servicios que declara; por los demás no se retiene nada) y **se pierde por un hecho desconocido** cuando no está entre los motivos nuevos y su hecho
    es desconocido ahora (lectura fallida, que el puntuador trata como ausente). Si se pierde alguno y el veredicto
    nuevo es del mismo nivel o menor, la fila guardada se queda y no se avisa; si es mayor, se escribe (un riesgo mayor
    no se retiene nunca). Sin motivos perdidos se escribe lo calculado, suba o baje: que otro hecho `*_ACTIVE` sea
    desconocido ya no retiene nada por sí solo. Una fila PARTIAL sigue PARTIAL. **La misma regla vale al reanalizar**
    (una app actualizada o un análisis forzado): si la fila guardada es válida y con análisis completo, y el análisis
    nuevo (no FAILED, completo) la retendría, se guardan los archivos, versión, rutas, rastreadores, estado y hora
    nuevos pero con el veredicto y los motivos guardados (y un `safeLog`). De otra instalación (otro
    `firstInstallTime`) no se retiene nada, tampoco para qué puede servir la app. Solo entran los niveles alto, medio y bajo:
    «Coincide con malware conocido», a un lado o al otro, no se retiene nunca, ni «Sin analizar» o «Sin valorar». La
    retención acaba en la primera repuntuación en que el hecho vuelve a leerse. Queda un resto aceptado: si un dato
    deja de leerse, el nivel puede quedar uno por debajo hasta que la lectura se recupera; la ficha dice qué no se
    pudo leer. `reconcile()` termina con `rescore()` (salvo las apps que acaba de analizar) y
    anota `lastFullReconcileMs`. Las apps instaladas se recorren en orden al azar (`shuffled`, `SecureRandom`), otro en
    cada pasada: la notificación del análisis dice por cuál va («N de M») y cada aviso sale mientras se analiza su app,
    así que con un orden conocido se sabría de cuál es. Nada depende del orden: una pasada cortada sigue por las filas
    guardadas, y ningún aviso se retrasa. `rematchHashes()` y `rescore(names)` barajan igual sus filas, porque una pasada
    que espera enseña esa cuenta en su notificación. Hay una sola cuenta de progreso por `reconcile()`:
    tras la pasada se publica N de N (N = apps de la pasada) y la repuntuación final no publica progreso por fila, así que
    la cuenta nunca retrocede; la cancelación se sigue comprobando antes de cada fila. `rescore(names)` llamado por sí solo informa fila a fila, como
    siempre.
  - **Avisos**: tras cada escritura, `AppAlertSink.publish(fila, confianza)` y, según lo que devuelve, la marca
    `alertedKind` (Plan 5b, tarea 5: ver «Avisos decididos desde lo guardado y barrido» en «Antimalware de archivos
    (Plan 5b)»); hay confianza solo con fila de confianza y la misma firma conocida. Antes de cada borrado (`delete`,
    en trozos de 900), `retire(nombre)` por cada nombre, después el borrado y, al final, la confianza (abajo). Un sumidero que lanza se registra y la
    cola sigue. El sumidero es `AppGraph.appAlerts` (ver «Avisos de apps (tarea 12)»).
  - **Eventos de paquete**: `AppGraph.packageEvents` (búfer de 64, se descarta el más viejo; `emitPackageEvent` usa
    `tryEmit` y nunca suspende). `collectPackageEvents` convierte cada evento en `scanPackages(listOf(nombre))` (una
    app desinstalada se borra porque ya no tiene hechos) y contiene sus excepciones. Un evento perdido lo recupera la
    siguiente vuelta `CHANGES` (tarea 11). Los borrados van en trozos de como mucho 900 nombres (`IN (…)`; el tope de 900 era por la API
    26–29, que ya no aplica desde 2026-12-11).
- **Trabajo en segundo plano (tarea 11)**: `AppScanWorker` (WorkManager) solo construye un `ScanModeRunner` con la
  cola (`AppScanQueue`, que implementa `AppScanner`), el cursor y `AppGraph.installedApps` (una sola instancia, la
  misma que usa la cola), y traduce su resultado: terminado ⇒ `success`, sin terminar ⇒ `retry`. La cancelación
  (un trabajo parado, «Pausar») siempre pasa.
  - **Modos**. `CHANGES` (periódico, cada 15 min, nombre `apps-periodic`): si la secuencia guardada es de este
    arranque (`bootCount` legible e igual al guardado), `changedSince(secuencia)`: `null` ⇒ no cambió nada, **no se
    reconcilia**; con paquetes ⇒ `scanPackages(nombres)` y, cuando ha vuelto, se guarda la secuencia nueva; si la
    lectura falla ⇒ reconciliación y la secuencia guardada se queda. Sin secuencia, con el número de arranque
    ilegible o en otro arranque ⇒ reconciliación con un ancla nueva, leída **antes** de reconciliar
    (`changedSince(0)`: su secuencia, o 0 si no cambió nada; si falla, ninguna, y la siguiente vuelta reconcilia
    otra vez) y guardada con el número de arranque cuando `reconcile()` ha vuelto. Además se reconcilia si
    `lastFullReconcileMs` falta o tiene 24 h o más (o el reloj fue hacia atrás: `ahora - última ∉ [0, 24 h)`). Como
    mucho una reconciliación por vuelta; una vuelta sin reconciliación repuntúa las apps con accesibilidad,
    administración o acceso a notificaciones activos ahora (la unión de los conjuntos legibles; vacía ⇒ nada).
    `RECONCILE` (`apps-reconcile`, al abrir la app en `MainActivity.onResume`): `reconcile()` con el mismo anclaje
    si la secuencia no es de este arranque. `FULL` (`apps-full`, primer análisis, «Analizar ahora» y «Reanudar»):
    `reconcile()` **sin forzar**, nunca `scanAll` ni `force`: lo ya analizado y sin cambios se salta, así una vuelta
    cortada se reanuda donde se quedó. `FULL` también ancla, siempre (también tras el primer análisis): lee el número
    de arranque y el ancla **antes** de `reconcile()` y, si la prueba de `lastFullReconcileMs` se cumple, una sola
    escritura guarda `initialScanDoneMs` (si era nulo), `firstScanPausedMs = null`, la secuencia y el arranque. Un
    ancla guardada por `CHANGES` durante la pasada sería más nueva que su lista de apps, y una app instalada entre
    medias no estaría en ninguna; el ancla anterior solo hace que el siguiente `CHANGES` nombre otra vez unas pocas
    apps, que se saltan si no cambiaron.
  - **Quién hace la primera pasada: solo `FULL`**, en primer plano (ronda de arreglos 1 de
    la tarea 11). «La ventana» es: el cursor se leyó bien y `initialScanDoneMs` es nulo. En ella `CHANGES` y
    `RECONCILE` hacen lo mismo y **nunca reconcilian**: en el arranque de la secuencia guardada,
    `changedSince(secuencia)` y `scanPackages(nombres)` (si la lectura falla, se registra y la secuencia se queda);
    en otro arranque, solo un ancla nueva y el arranque, en una escritura, sin analizar nada (lo que falta es de la
    primera pasada), salvo con la primera pasada en pausa: entonces, antes de esa escritura, `scanPackages` de las apps
    instaladas o actualizadas (`lastUpdateTime`) desde que empezó esa pasada (`firstScanStartedMs`; si no consta, desde
    la pausa), porque una app nueva no es parte de lo que se pausó, ni está en la lista de apps de la pasada si llegó
    con ella en marcha, y la pasada puede no seguir nunca; no se aplica la regla de 24 h; y después la repuntuación de
    las capacidades activas. Así abrir la app sigue viendo una app instalada hace un minuto. **Un cursor ilegible no es la ventana**: `CHANGES` y
    `RECONCILE` reconcilian como fuera de ella (si no, un cursor que nunca se pudiera leer pararía toda
    reconciliación).
  - **Quién escribe el cursor**: `lastFullReconcileMs` solo `reconcile()` (la cola); `sequence` y `bootCount` el
    runner; `firstScanPausedMs` «Pausar» (y lo borran «Reanudar», apagar el módulo y el runner en `FULL`);
    `firstScanStartedMs` el runner en `FULL` antes de todo lo demás, una sola vez aunque la pasada se corte y siga (y lo
    borran apagar el módulo y el final de la primera pasada);
    `initialScanDoneMs` el runner en `FULL`, una sola vez y solo si `reconcile()` volvió **y**
    `lastFullReconcileMs` cambió durante la llamada (prueba de que la cola trabajó: con el módulo apagado devuelve 0
    y no anota nada). Cada escritura es `update { it.copy(...) }` de sus campos y va contenida: si falla, se
    registra y la vuelta sigue siendo buena (la siguiente reconcilia, que es barato). Un cursor ilegible
    (`IOException`) no es la ventana ⇒ reconciliación. Cualquier otro fallo de la cola o de Android ⇒ `retry` con el
    cursor como estaba.
  - **Reintento de fallos duraderos**: una fila FAILED sin cambios se reintenta en la primera reconciliación al menos
    un día después del fallo; en segundo plano puede tardar hasta casi dos días (un fallo escrito fuera de la
    reconciliación diaria, o una reconciliación al abrir la app que reinicia el reloj diario), antes si se abre la
    app. Mientras tanto la app sale como «No se pudo analizar», nunca puntuada; una actualización la analiza en el
    acto.
  - **Programación (`AppScanScheduler`)**: solo el observador de `AppGraph` (en su ámbito de fondo, nunca por
    `SerialCommands` ni con `runBlocking`) llama a `enable`/`disable`, siguiendo `Settings.appScanEnabled` (el valor
    guardado: un error de lectura se reintenta y nunca cuenta como «apagado»). `enable(context, firstScan)` deja el
    periódico (`UPDATE`) y, según `FirstScan`: `DONE` ⇒ un `RECONCILE` con `REPLACE` (así se ven las apps que
    cambiaron con el módulo apagado; uno ya encolado se sustituye y la reconciliación se reanuda); `PENDING` (también
    con el cursor ilegible) ⇒ el `FULL` con `KEEP`; `PAUSED` ⇒ ningún trabajo puntual. Al apagar el módulo,
    `disable` cancela los tres nombres y después se borra la pausa, así encenderlo de nuevo empieza la pasada.
    `reconcileSoon` (abrir la app) usa `KEEP`. Si el flujo de ajustes falla con algo que no es el `IOException` de
    la lectura (que ya se reintenta dentro), se registra y se vuelve a leer tras una espera (1 s, que se dobla hasta
    60 s), para siempre (`retryWithBackoff`, en `settings/QuietRetry.kt`); la cancelación no se reintenta nunca. El
    `distinctUntilChanged` va **después** del reintento: el mismo valor leído de nuevo no vuelve a llamar a `enable`
    ni a `disable` (con la primera pasada hecha, `enable` sustituye el `RECONCILE`, y una vez por minuto sería un bucle
    de trabajo cancelado), y un cambio hecho mientras esperaba sí se ve.
  - **Sin tope de reintentos ni restricciones**. El reintento es el de WorkManager por defecto (exponencial desde
    30 s, como mucho 5 h) y no hay tope: `FULL` es el dueño de la primera pasada, así que termina, se pausa o sigue
    encolado, nunca acaba en `Result.failure()` (un escáner que siempre falla queda en unas cinco vueltas al día).
    Ninguna restricción de batería, ni en el periódico ni en `FULL`: el periódico es el único detector con el filtro
    apagado, y quitarlo con poca batería pararía la detección justo cuando el usuario no lo puede notar; `FULL` se ve
    y se puede pausar.
  - **«Pausar», «Reanudar» y «Analizar ahora»**: sus únicas entradas son `AppGraph.pauseAppScan()` y
    `AppGraph.resumeAppScan()` (la pestaña Apps, tarea 13; nunca el planificador). «Pausar» escribe
    `firstScanPausedMs` (la hora de la pausa) **y después** cancela `apps-full`; lo que la pasada guardó se queda. Solo
    se escribe mientras `initialScanDoneMs` es nulo (pausado ⇒ primer análisis no hecho); después del primer análisis
    «Pausar» solo cancela el `FULL` en marcha y no guarda nada (una pausa que bloqueara la reconciliación diaria para
    siempre sería una pérdida de seguridad). La pausa sobrevive a cerrar la app y a reiniciar, y **no caduca**: nada
    reanuda la pasada solo. Termina con «Reanudar» o «Analizar ahora» (se borra el campo **y después** se encola
    `FULL`; si no se puede borrar, no se encola y el resultado es `false`) o apagando el módulo. Un `FULL` que
    encuentra la pausa no hace nada y termina bien (respaldo contra cualquier encolado que se cruce con la pausa).
    «Reanudar» y «Analizar ahora» **siempre** sustituyen (`REPLACE`) el `FULL`: uno que espera su reintento (con
    `KEEP` podría no hacer nada durante horas) y también uno que está corriendo. Un estado leído de la base de datos
    no distingue una vuelta que hace la pasada de una que va a terminar sin hacerla (cancelada y aún sin parar, o
    saltándose por la pausa); conservarla podía dejar la primera pasada sin dueño. WorkManager ejecuta la cancelación
    de «Pausar» y el encolado de «Reanudar» en su único ejecutor serie, en el orden de llamada, así que la
    cancelación llega siempre antes. Una pasada sustituida sigue desde lo que guardó (una app sin cambios se salta);
    solo el contador vuelve a empezar. **Las apps nuevas se siguen
    analizando**: con el módulo encendido cada `PackageEvent` va a `scanPackages(listOf(nombre))`, en la ventana,
    con la pausa y después; la pausa para la pasada pendiente, nunca el aviso de una instalación. Límites: mientras
    corre la pasada `FULL`, el evento espera a la cola hasta que acaba; sin el filtro ni la vigilancia de archivos en
    marcha no hay receptor, y la app la encuentra el periódico (cada 15 min, que Android puede retrasar) o abrir la
    app.
  - **Primer plano**: solo `FULL`, con `setForeground` (notificación 3, canal «Análisis de apps» de importancia baja,
    sin nombres de apps). El servicio es el `SystemForegroundService` de WorkManager, fusionado en el manifiesto con
    `foregroundServiceType="specialUse"` y `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` «On-device scan of installed apps
    and stored files against a known-malware hash list» (desde el Plan 5b, Tarea 20, también lo usa el «Análisis
    completo» de archivos). **Por qué `specialUse`**: `dataSync` tiene una cuota diaria desde Android 15
    y no describe un análisis local; `specialUse` ya está declarado (`FOREGROUND_SERVICE_SPECIAL_USE`, por el filtro)
    y no tiene requisitos previos. Si Android niega el primer plano (`ForegroundServiceStartNotAllowedException` u
    otra excepción), se registra y el análisis sigue en segundo plano; si WorkManager lo corta, la siguiente vuelta
    salta lo hecho. El progreso de la cola se publica con `setProgress` (`done`, `total`) y, en primer plano, en la
    notificación: se vuelve a llamar a `setForeground` (mismo id y tipo) con «Revisando las apps instaladas: N de M» y
    una barra (`setProgress`), o la barra indeterminada y «Revisando las apps instaladas…» si no hay total; categoría
    de progreso y `setOnlyAlertOnce`. Como mucho una actualización por segundo, y gana el último valor. Una
    actualización ya empezada termina aunque la vuelta acabe mientras tanto (`NonCancellable`, y `doWork` la espera
    antes de devolver su resultado, como pide WorkManager); la espera entre actualizaciones sí se cancela. **Nunca el
    nombre ni la etiqueta de una app** (`ScanProgress.current` no se usa): la pantalla de bloqueo puede mostrarla
    entera. Si el primer `setForeground` se negó, no se intenta ninguna actualización; si una actualización falla, una
    línea de registro y ninguna más en esa vuelta; el análisis sigue en los dos casos. Sin botón de acción: «Pausar»
    está solo en la app (decidido en la tarea 13: una acción en la notificación necesitaría su propio receptor y un
    `PendingIntent`, una superficie de seguridad propia, para ahorrar un toque; la notificación ya abre la app).
  - **Receptor de paquetes (`PackageChangeReceiver`)**: uno solo por proceso, de `PackageWatch`
    (`AppGraph.packageWatch`), en el contexto de la aplicación. Lo piden, cada uno mientras corre, `EgtKorinVpnService`
    y `FileWatchService`: una app nueva se ve al momento con cualquiera de los dos, y con los dos hay un solo evento.
    `PackageWatch` arranca antes el colector que entrega `packageEvents` a la cola (ya suscrito cuando se registra el
    receptor: un evento sin colector se pierde), también en un proceso que Android rehace sin abrir ninguna pantalla.
    Lo quita 15 s (`HANDOVER_MS`) después de que acabe el último servicio, si no ha llegado otro: al apagar el filtro,
    el servicio de la vigilancia empieza un poco después, y lo instalado entre medias también se oye. Si Android niega el
    registro, se prueba otra vez a los 5 s, 30 s, 2 min y 10 min (`RETRY_MS`) mientras siga alguno de los servicios, y
    después solo cuando arranque otro; mientras tanto los cambios los ve la vuelta `CHANGES`. Se registra con
    `RECEIVER_NOT_EXPORTED` siempre (`ContextCompat.registerReceiver`; son difusiones protegidas del sistema). `onReceive`
    solo llama a `AppGraph.emitPackageEvent`, sin E/S ni `goAsync`, y contiene sus excepciones:
    `PACKAGE_ADDED` y `PACKAGE_REPLACED` ⇒ `Changed`, `PACKAGE_FULLY_REMOVED` ⇒ `Removed`; un `PACKAGE_ADDED` con
    `EXTRA_REPLACING` se ignora (llega también `REPLACED`). Sin ninguno de los dos servicios no hay receptor: los cambios
    los ve la siguiente vuelta `CHANGES`. El servicio del filtro tiene además su propio colector, que solo vacía la caché de etiquetas de `EventPump`
    (`forgetLabels()`, en el mismo hilo que el bombeo): una app instalada, actualizada o quitada puede cambiar la
    etiqueta de un UID.
- **Avisos de apps (tarea 12)** (`AlertPolicy`, `AppAlerts`, `AppIntents`): canal `app_alerts` («Avisos de apps»,
  importancia alta, `lockscreenVisibility = VISIBILITY_PRIVATE`), creado en `startListsMaintenance` (contenido) y, si
  aún no existe en el proceso, antes del primer aviso (un trabajo en segundo plano puede avisar sin que se haya
  abierto la app tras actualizarla). Una notificación por app: id `0x200000` (`ID_BASE`, por
  encima de los avisos del filtro, ≤ `0x111000`) y una etiqueta aleatoria.
  - **Neutros, por fuera y por dentro**. Una app con acceso a notificaciones, o quien mire el móvil, puede leer los
    avisos. Todos son iguales, también con malware: `AppAlertBuilder` solo recibe identificadores al azar y si suena,
    así que ni la app (nombre, paquete, icono), ni el motivo, ni el tipo, ni el nivel, ni la lista pueden llegar a los
    textos, la versión pública, los extras, la etiqueta, el grupo, el canal, las acciones ni los intents (quien tiene un
    `PendingIntent` puede enviarlo y recibir el `Intent` que llevaba). `AppAlertNeutralTest` recorre la notificación
    entera y compara la de un tipo con la del otro: solo cambian los identificadores al azar y la hora.
  - **Etiqueta** (`AppAlertTags`). 128 bits de `SecureRandom` en hexadecimal, una nueva para cada aviso; no sale del
    paquete. Solo el archivo de preferencias privado `app_alert_tags` dice de qué app es cada una (fuera de las copias y
    del traspaso a otro móvil, como todo `sharedpref`: `data_extraction_rules.xml` y `full_backup_content.xml`). Se guarda
    antes de publicar y se borra al retirar el aviso, así que sirve tras morir el proceso y tras reiniciar.
  - **Almacenamiento lleno o ilegible**. El aviso sale igual y el registro queda en memoria (`AlertStore`): en ese
    proceso todo sigue igual. Si además el proceso muere, no se sabe de qué app es cada aviso que quede, y si la marca de
    la fila (`alertedKind`) tampoco se pudo escribir, no consta que se avisó. Entonces, en cada barrido:
    - Antes de publicar (`AppAlerts.adoptStrays`), una app que merece aviso y no tiene marca ni aviso suyo a la vista se
      queda con uno de los avisos a la vista sin dueño, y no se publica otro: todos dicen lo mismo. Solo se reparten los
      que sobran tras contar uno por cada app con marca y sin aviso conocido a la vista, porque pueden ser los suyos. Si
      los que quedan también podrían ser de la app, su aviso se publica en silencio: antes dos veces que ninguna. En el
      arranque siguiente ya hay uno para cada una y no se publica más. Esa duda vale solo para ese barrido, acabe como
      acabe (`sweepEnded`): un aviso posterior suena.
    - Al terminar (`AppAlerts.trimStrays`) quedan, como mucho, tantos avisos sin dueño como apps con marca, con aviso
      vigente y sin uno conocido a la vista: al quitar la última de esas apps, o confiar en ella, se retiran todos.
    - Una etiqueta guardada puede ser de un aviso más viejo: el disco se llenó, la app pasó de riesgo alto a malware
      conocido y solo la marca llegó a escribirse. Si ese aviso viejo ya no está a la vista, la app cuenta como si no
      tuviera etiqueta; así el aviso nuevo ni se retira ni se da a otra app. A cambio, si queda algún aviso sin dueño, una
      app cuyo aviso descartó el usuario también cuenta, y puede quedar a la vista un aviso de más, que no suena, aunque
      se desinstale su app, hasta que el usuario lo descarte.

    Tocar un aviso sin dueño solo abre EgtKorin; uno repartido abre la ficha de la app que se lo quedó. Límite: si no se
    puede escribir nada, tampoco consta que el usuario descartó un aviso (o que Android lo quitó al reiniciar), y ese
    aviso vuelve a salir en el arranque siguiente.
  - **Avisos que ya no se merecen**. Cada barrido retira también los avisos a la vista de una app que ya no merece
    ninguno, aunque su fila no tenga marca (no se pudo escribir, o se confió en la app justo antes de que saliera el
    aviso). Nunca el de una app que lo merece, ni uno publicado mientras el barrido leía las filas: ese lo mira el
    siguiente.
  - **Avisos de una versión anterior**. `AppAlerts.replaceOld` cambia cada uno, en silencio, por uno neutro con
    identificadores nuevos, y retira el viejo solo cuando el sistema ya lista el nuevo. Si no lo lista (Android lo
    descartó por su límite de avisos), el viejo se queda y se prueba otra vez en la llamada siguiente: al arrancar la
    app, también con el antivirus de apps apagado; antes de tocar cualquier aviso; en cada barrido y en cada recuento
    del resumen. Primero salen todos los nuevos, en orden al azar, y después se van los viejos: no se ve cuál cambia a
    cuál. Uno retirado no vuelve, aunque el sistema aún lo liste.
  - **Un aviso nuevo de una app que ya tiene otro a la vista** (por ejemplo, un riesgo alto que pasa a malware conocido)
    sale con una etiqueta nueva, porque Android no hace sonar el que se publica encima de otro. El anterior se retira
    cuando el nuevo ya está a la vista, o consta que el usuario lo ha visto; hasta entonces se queda, y la app cuenta una
    sola vez al publicar. La etiqueta anterior se guarda con la nueva: si el proceso muere entre las dos cosas, el
    barrido siguiente retira la que sobra.
  - **De uno en uno**. Publicar, retirar, cambiar y contar pasan por un único cerrojo del proceso
    (`AppAlerts.LOCK`). Se toma siempre después de `AlertSweeper.exclusive`, y dentro nada suspende ni espera a ese otro,
    así que no se bloquean entre sí. Dentro se escribe en disco, y por eso el hilo principal nunca lo toma: al tocar
    o descartar un aviso solo pide un recuento, que va en segundo plano.
  - **Cuándo (solo al cambiar)**. `AlertPolicy.standing`: veredicto `KNOWN_MALWARE` ⇒ malware conocido (sin mirar la
    confianza: la confianza oculta puntuaciones, nunca una muestra conocida); `HIGH` y sin confianza ⇒ riesgo alto;
    lo demás (MEDIUM, LOW, NOT_RATED, UNSCANNED, rastreadores) nunca avisa. Solo deciden el veredicto y la confianza.
    `AlertPolicy.decide` devuelve ese aviso solo si: malware conocido y la fila anterior no lo era, o aparece un
    `sha256` con `known` que la anterior no tenía (un conjunto que solo encoge no avisa); riesgo alto y la anterior
    no era `HIGH`, o las dos firmas son conocidas y distintas (una app reempaquetada avisa otra vez). Cualquier otra
    escritura (veredicto igual, bajada retenida, una nueva coincidencia de hashes que solo mueve `hashesListAtUnix`)
    no avisa ni toca el `NotificationManager`: 300 filas sin cambios son 300 llamadas puras. Un aviso descartado por
    el usuario no se vuelve a publicar mientras la fila siga igual. Desde el Plan 5b (tarea 5) `decide` solo dice si
    una escritura borra la marca guardada (`AlertPolicy.carriedMark`); qué se publica o se retira lo decide
    `AlertPolicy.action` desde lo guardado (ver «Avisos decididos desde lo guardado y barrido»).
  - **Retirada**. Si la fila anterior era `KNOWN_MALWARE` o `HIGH` y la actual ya no merece aviso (baja de nivel, pasa a
    confiable, falla el análisis) se cancela. `retire` (app desinstalada, antes de borrar su fila) cancela también: un
    botón de acción no descarta su notificación. Aceptado: HIGH → FAILED → HIGH avisa dos veces (la primera se canceló
    entre medias); una app confiable con riesgo alto cuya firma deja de leerse no avisa. Un aviso cancelado pocos
    instantes después de publicarse puede verse un momento antes de irse: el aviso puede aparecer y luego irse. Medido
    en los emuladores de la CI (ejecuciones 48535933146 y 48538894307, la limpieza de `AppScanEndToEndTest`): visto por
    última vez a lo sumo 97 ms después de la cancelación, el mayor valor medido (37.2; en la primera ejecución: 36, 37 y
    2 ms en 37.2 y 1 ms en API 26 y 37.0; en la segunda: 97, 1 y 1 ms en 37.2, 16 y 16 ms en 37.0, y ninguno en API 26),
    y siempre desaparecido dentro de la ventana de 500 ms. Es la cifra más grande vista, no un tope; nunca comprobado en
    un móvil.
  - **Agrupación y sonido**. Iguales para todos los tipos, porque la diferencia los delataría. Todos van
    en el grupo `app_alerts`; dentro de un lote (`AppAlerts.batch`: una ejecución de `AppScanWorker` en cualquier
    modo, porque `RECONCILE` al reactivar el módulo puede encontrar varios; o un barrido) suena el primero, y otro
    solo si ninguno ha sonado en los últimos 60 s (`SOUND_GAP_MS`, con un reloj que no retrocede); los demás se muestran a
    la vez, en silencio (`GROUP_ALERT_SUMMARY`). El lote es la propia ejecución del trabajo y viaja con su
    corrutina: la marca «ya sonó uno» es un elemento de contexto de hilo (`ThreadLocal.asContextElement`) de esa
    corrutina, porque el sumidero no suspende y la cola lo llama en línea, bajo `withContext` y su `Mutex`. Una app
    instalada o cambiada mientras corre una ejecución se analiza fuera del lote (el colector de eventos de paquete es
    otra corrutina, en `AppGraph.background`) y su aviso suena, también con el primer análisis en pausa. Las llamadas
    anidadas son una sola ejecución, y esta termina al volver, con una excepción o con la cancelación. Desde dos
    avisos activos, del tipo que sean, hay un resumen (id `0x200001`, sin etiqueta): solo cuántos son («Avisos de EgtKorin
    sobre apps: %d»), `GROUP_ALERT_CHILDREN` y `setOnlyAlertOnce` (nunca suena), sin acciones, sin nombre de app; abre la app.
    Tras cada aviso y cada cancelación se cuentan los avisos activos (`activeNotifications`, id `ID_BASE`); lo que se
    acaba de publicar o de retirar se cuenta por lo hecho, no por la lista (que puede no reflejarlo aún). Menos de dos ⇒
    se cancela. Además se vuelve a contar 0,3, 1 y 3 s después del último cambio, y nunca más veces
    (`AppAlerts.recountSoon`): también tras cada barrido, haya cambiado algo o no, y cuando el usuario descarta un aviso o
    lo abre, aunque no se sepa de qué app es o la actividad se cierre al momento. La difusión de un descarte acaba con el
    primer recuento (Android entrega las de la app de una en una, y al borrar muchos avisos el último esperaría a los
    demás); los otros dos siguen en el proceso. Si la lista no se puede leer, se registra
    y no cambia nada. Coste aceptado: en una ejecución con varios avisos en el mismo minuto solo suena uno, también si otro
    es de malware conocido.
  - **Confirmar que se vio** (revisiones andc N1 y m1–m5). Android puede quitar un aviso sin decírselo a la app: por
    el límite de avisos por app, al forzar la detención o al bloquear el canal. Por eso un aviso solo cuenta como
    publicado cuando se cumple una de estas condiciones:
    - el sistema lo lista (`activeNotifications`), al momento o en los reintentos fuera del análisis (a los 0,1, 0,3,
      0,8 y 2 s);
    - el usuario lo toca (`MainActivity` recibe su token);
    - el usuario lo descarta (intent de borrado).

    Mientras no se cumple ninguna, queda pendiente en `app_alerts_pending`, en disco y escrito antes de `notify`. Lo
    que se lee y se escribe ahí pasa por un único cerrojo del proceso. El token guardado de cada aviso lleva el tipo, un
    resumen de la evidencia (los hashes conocidos o la firma y los motivos) y un id al azar; de él, la notificación solo
    lleva el id. Una evidencia nueva es siempre un aviso
    nuevo, que suena aunque siga a la vista otro anterior del mismo tipo.

    Un aviso pendiente que ya no está se vuelve a publicar. Suena como mucho tres veces más (seguramente nadie lo vio) y
    después sale en silencio, sea del tipo que sea. Mientras está a la
    vista, ningún aviso vuelve a sonar (`setOnlyAlertOnce`).

    **Riesgo residual (m5)**: una app con acceso a notificaciones puede quitar cualquier aviso, se haga como se
    haga. La app sigue marcada como malware conocido dentro de EgtKorin y el escudo sigue en rojo. Además, «acceso a
    notificaciones activo» es uno de los motivos de riesgo.
  - **Textos**. Título «Aviso de EgtKorin sobre una app» y, debajo, «Abre EgtKorin para ver los detalles.»; el resumen,
    su título y la misma línea. Qué app es y qué se encontró se ve en la ficha.
  - **Pantalla de bloqueo** (CRY-009). Todo aviso, también el resumen, es `VISIBILITY_PRIVATE` con una versión
    pública con el título y la línea de un aviso, sin número ni acciones.
  - **Acciones**. Solo «Ver detalles» (también al tocar el aviso), en los dos tipos. Pide el móvil desbloqueado
    (`setAuthenticationRequired`, siempre en Android 14+); `setAutoCancel`. **Ningún aviso ofrece «Desinstalar»**
    (Tarea 29; dictamen `2026-12-12-revision-final-plan-5b.md`, C1, opción A): quien
    instaló una app para vigilar a alguien puede notar que desaparece, así que la desinstalación solo se ofrece en la
    ficha, con su aviso de seguridad (más abajo).
  - **Intents** (`AppIntents`). El `PendingIntent` va a `MainActivity` (explícito), con la acción
    `io.github.egt17baa.egtkorin.apps.DETAILS`, `data = egtkorin-alert:<etiqueta>` (los hace distintos por
    aviso, `Intent.filterEquals`) y la etiqueta en el extra `io.github.egt17baa.egtkorin.apps.ALERT_TAG`, nunca el
    paquete; `NEW_TASK | CLEAR_TOP | SINGLE_TOP` (la actividad abierta recibe `onNewIntent`, sin segunda copia), código 0,
    `FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT`. `MainActivity` está exportada, así que cualquier app puede enviarle esas
    acciones: `AppIntents.requestOf` solo acepta `.DETAILS` con una etiqueta en el extra, `data` exactamente
    `egtkorin-alert:<esa etiqueta>` y que sea la de un aviso guardado en este móvil; o bien, sin etiqueta,
    `.DETAILS` o `.UNINSTALL` con un nombre de paquete válido (`isPackageName`, ≤ 255) en el extra
    `io.github.egt17baa.egtkorin.apps.PACKAGE` y `data` exactamente `package:<ese nombre>`; y nunca una relanzada desde
    recientes (`FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY`).
    `MainActivity` trata su intent en `onCreate` (solo sin estado guardado) y en `onNewIntent`, y no navega: pasa la
    petición a `AlertRequestHandler`, que con cualquiera de las dos acciones solo hace
    `AppGraph.appDetailRequests.request(paquete)` (la tarea 13 lo recoge, navega a la ficha y llama a `consume`).
    Ninguna petición abre el diálogo de desinstalación (Tarea 29). Nada se desinstala sin el diálogo del sistema, y
    nada se desinstala solo: `AppIntentsTest.nothing_is_uninstalled_but_through_the_details_screen_button` fija que
    `ACTION_DELETE` se construye en un sitio, que solo lo lanza el botón de la ficha y que no hay ninguna API que
    borre un paquete por sí misma.
  - **Permiso de notificaciones** (siempre en Android 14+). Esta tarea no lo pide (no tiene pantalla). Lo pide la tarea 13 al
    activar el antivirus de apps (tarjeta Antivirus o ajustes del módulo), después de escribir el ajuste; nunca al abrir
    la app ni otra vez tras una negativa en el mismo proceso. `AppAlerts.canPost()` dice si un aviso se vería ahora; un
    `SecurityException` se contiene. **El punto 11 del informe de cierre del Plan 5a ya no vale** (decisión 7 del
    usuario, Plan 5b; los números de «decisión N» son del registro de decisiones del propio proyecto, que no se
    publica): sin permiso no se publica nada ni se escribe la marca, y lo encontrado mientras tanto **se
    publica al concederlo** (barrido de avisos; ver «Avisos decididos desde lo guardado y barrido»).
- **Interfaz (tarea 13)** (`ui/apps/*`, `ui/home/*`). Reglas:
  - **Estado y botones** (`appsModule`, `AppScanControls`): la fase sale del ajuste, del cursor y de si el trabajo
    `FULL` está en marcha (`AppScanScheduler.fullRunning`: `RUNNING`, no `ENQUEUED`). Desactivado ⇒ «Analizar ahora»
    deshabilitado con el motivo; analizando ⇒ solo «Pausar»; en pausa ⇒ solo «Reanudar»; pendiente o hecho ⇒
    «Analizar ahora». «Reanudar» y «Analizar ahora» son la misma llamada (`AppGraph.resumeAppScan`, nunca forzada);
    «Pausar» es `AppGraph.pauseAppScan`. Mientras una llamada está en curso todos los botones están deshabilitados; un
    `false` o una excepción se muestra hasta cerrarlo. Ninguna pantalla llama al planificador ni a WorkManager: el
    interruptor del módulo solo escribe `Settings.appScanEnabled` (lo sigue el observador de `AppGraph`). Un fallo al
    leer el cursor, las filas o la lista de confianza se registra, se reintenta (1 s → 60 s) y deja el estado como
    «no se pudo leer»: no se afirma nada. Un fallo al leer el trabajo `FULL` o las señales de root se registra, se lee
    como «no en marcha» y «sin señales» y se reintenta con la misma espera; no marca el estado como ilegible. El aviso
    de root solo se muestra con el módulo activo.
  - **Escudo** (orden fijo): comprobando ⇒ «Comprobando»; estado ilegible (también el del antivirus de apps) ⇒
    desconocido; módulo activo con apps de malware conocido ⇒ «Atención: hay apps que coinciden con la lista de malware
    conocido» (el interruptor de protección y la pausa siguen funcionando, y hay un botón a la lista); después, como en
    el Plan 4, pero «Protección activa» exige además el antivirus de apps activo, con el primer análisis hecho y su estado
    legible; si no, «Protección parcial» dice qué falta (desactivado, primer análisis pendiente o en pausa). Con el
    módulo desactivado no hay escudo rojo: la cola no borra filas y la de una app ya desinstalada lo dejaría rojo para
    siempre.
  - **Ficha: volver a analizar** (`AppDetailViewModel`): solo con el módulo activo y una fila `FAILED` o `PARTIAL`,
    `scanPackages(listOf(paquete), force = true)` (la única llamada forzada de la interfaz; nunca `scanAll(force)`).
    Espera detrás de la cola («En cola o analizando…»), el botón queda deshabilitado y un fallo se muestra. Al volver
    la ficha al frente (diálogo de desinstalar, ajustes), `scanPackages(listOf(paquete), force = false)`: la fila de
    una app desinstalada desaparece y la ficha dice que ya no está instalada o aún no se ha analizado.
  - **Permiso de notificaciones**: `ProtectionSwitch.askNotificationsIfNeeded()` al activar el módulo (tarjeta o
    ajustes), después de escribir el ajuste; nunca al abrir la app ni tras una negativa. Una negativa no bloquea el
    módulo. La pestaña Apps muestra un aviso con un botón a los ajustes de notificaciones mientras
    `AppAlerts.canPost()` sea falso (permiso denegado o canal «Avisos de apps» apagado).
  - **La confianza se va con la app** (`TrustOfGone`). En cada análisis completo se pregunta a Android por cada app de
    confianza que no esté en la lista de instaladas, tenga o no resultado guardado, y al analizar una app suelta que
    ya no está, por esa. Solo se borra si Android, preguntado también por las desinstaladas
    (`MATCH_UNINSTALLED_PACKAGES`), contesta que no la conoce: una app actualizada, archivada, oculta o de fábrica la
    conserva, y si la lectura falla se vuelve a preguntar en el análisis siguiente. Se borra lo último, tras el aviso
    y el resultado, sin que se cuele un barrido ni lo corte una cancelación. La confianza es de la instalación a la
    que se dio: con fecha anterior a la de instalar la app no cuenta en ningún sitio (`isTrusted`), y se borra al
    guardar el resultado, antes de decidir el aviso, y al empezar cada análisis completo, aunque el resultado no
    cambie. Cuando el análisis ve otra instalación que la guardada, solo se queda si la nueva no es anterior a esa y la
    confianza se dio entre la instalación nueva y ahora (`notOfInstall`). Si no se ve otra y falta una de las dos
    fechas, no se toca. «Confío» guarda la fecha más tardía entre la de ahora y la de instalación, por si el reloj iba
    adelantado. Límite: con el análisis de apps apagado no se borra nada hasta que se enciende.
  - **«Ya no confío»** solo borra la fila de confianza: no publica ningún aviso (el usuario está viendo la ficha con
    su riesgo). La app vuelve a contar como riesgo alto y sus avisos futuros dejan de silenciarse. Desde el Plan 5b
    (tarea 5) tampoco lo publica un barrido posterior: `AppGraph.untrustApp` borra la fila de confianza y guarda como
    ya mostrado lo que la app merece sin confianza (`alertedKind`), las dos cosas a solas con los barridos.
  - **Confianza, desinstalar, administradora, accesibilidad**: «Confío en esta app» solo con riesgo alto, medio o
    bajo y certificado conocido: guarda `TrustedAppEntity(paquete, signingDigest, fecha)` y después cancela su aviso.
    Sin certificado no se ofrece, y una línea dice por qué. Con malware conocido no hay ningún botón de confianza y
    una fila de confianza guardada se ignora. Una fila de confianza con otro certificado no cuenta y la ficha lo
    dice. Una app de confianza conserva su veredicto y motivos, con la marca. «Desinstalar» solo abre el diálogo del
    sistema (`AppIntents.uninstall`); nada se borra desde la app. Antes de abrir el
    diálogo de desinstalar o unos ajustes, la ficha muestra un aviso de seguridad («Antes de eliminar» o «Antes de
    seguir»): quien puso la app puede notar el cambio, quitarla puede borrar pruebas, y a qué teléfonos pedir ayuda. Solo
    sigue quien pulsa «Desinstalar de todos modos» o «Abrir ajustes de todos modos»; «Mantener por ahora», Atrás o girar el
    móvil no abren nada. Los botones de administradora y de accesibilidad avisan siempre; «Desinstalar» y «Abrir ajustes de
    la app», siempre menos con riesgo bajo, análisis completo y todo lo que lo sostiene leído y de ahora (`knownLow`):
    módulo activado; ningún nivel de `WatchLevel`, y sabido; instalada por una tienda conocida; app, versión y accesos
    iguales a los analizados; icono, permisos, firmante y marca de vigilancia (`monitoring`) leídos, y también cuál es la app de SMS, el teclado y el
    autorrelleno si la app podría serlo; y comparada con la lista de malware instalada, que no está anticuada. Una app
    de fuera de una tienda conocida, o de origen desconocido, avisa siempre, por bajo que sea su nivel. En cuanto se
    piden otra vez los datos (al volver a la ficha o abrirla de nuevo) y hasta que se leen, también avisa. Donde no
    avisa, el enlace «¿Te preocupa quién puso esta app?» abre el mismo texto (`warnsBefore`). El botón que sigue
    adelante no hace nada en los primeros 600 ms,
    para que un doble toque no se salte el aviso. El aviso se queda abierto si llegan datos nuevos de la app, y se cierra
    si la ficha pasa a otra o si la app ya no está. Si Android cierra el proceso con el aviso abierto, vuelve al
    leerse la app, también si la primera lectura falla. El texto se desplaza cuando no cabe, con los botones a la vista.
    El diálogo rechaza los toques tapados (CRY-020). Los nombres de los archivos que coinciden con
    malware conocido se muestran limpios como la etiqueta de la app (`AlertPolicy.label`: una línea, 40 caracteres como
    mucho); el SHA-256, entero. Administradora activa ⇒ explicación y botón a los
    ajustes de seguridad; accesibilidad activa ⇒ botón a sus ajustes; capacidades desconocidas ⇒ ningún bloque.
    `MainActivity` lanza esas pantallas conteniendo `ActivityNotFoundException` y `SecurityException`.
  - **Quitar una app paso a paso y a quién llamar** (`Route.RemovalAssistant`, con el paquete; `RemovalViewModel`,
    `RemovalAssistantScreen`): enseña los pasos que la app necesita, de uno en uno y en este orden: administradora,
    accesibilidad, acceso a notificaciones, teclado, autorrelleno y desinstalar (`stepsFor`). Cada paso dice el nombre que
    hay que buscar, que es el que la app dio a ese acceso y puede no ser el suyo (`RemovalEntryReader`), y tiene un botón que
    abre la pantalla de Android por `SystemScreens`. Nada se abre sin un toque, y la app no cambia nada por su cuenta. Al
    volver se lee todo otra vez: solo dice «Hecho» de lo que se leyó como hecho; lo que no se pudo leer, «No se pudo
    comprobar». Un paso sin hacer no corta el camino. Lo leído se olvida al ocultarse la pantalla, y todo lo demás al
    salir de ella; no se guarda ni se registra nada, tampoco un fallo, y `safeLog` quita de las trazas las líneas de estas
    clases, también en la versión publicada: R8 conserva sus nombres. No los de sus lambdas, que junta con otras en clases
    de cualquier nombre: por eso lo que lee por `InstalledApps`, que sí registra sus fallos, son referencias a funciones
    (`RemovalSources.of`). Si una pantalla de Android no se abre, el registro lo dice sin decir cuál. El aviso de seguridad sale antes del primer paso, sea cual sea, otra vez si se sale del asistente o la app
    cambia, y siempre antes de desinstalar. Tras pedir la desinstalación se comprueba durante unos segundos si la app sigue;
    si sigue, lo dice y aconseja pedir ayuda, y lo mismo, sin ofrecer pasos, si la app administra el móvil o el perfil
    (`DevicePolicyManager`). Android no distingue para EgtKorin entre un fallo y una persona que cancela.
    «Ver a quién llamar», aquí y al final del aviso de seguridad, abre los contactos (`Route.Contacts`). Sus textos
    están comparados enteros, línea a línea, con los comprobados (`ContactTextsTest`); los números no son enlaces. El aviso
    tiene también «Salir ya», porque tapa el de la pantalla de debajo, y sus tres botones están siempre a la vista.
    Al asistente solo se entra por «Quiero quitarla», en la ficha de una app de los dos niveles que muestran la ayuda
    delante; ahí va la última, igual que los demás botones y sin aviso propio, porque el asistente lo da antes del primer
    paso. Ningún aviso de Android lo abre. «Atrás», también desde el informe abierto en él, vuelve a la ficha. La ficha de
    las demás apps sigue con «Desinstalar».
  - **Guardar un informe** (`Route.Report`, con el paquete; todo en el paquete `report`): lo ofrecen la ficha de cualquier
    app analizada (con ayuda delante, entre «Mantener por ahora» y quitarla), el aviso antes de desinstalar, después de
    «Ver a quién llamar», y el asistente, hasta que la app ya no está. La pantalla dice qué es el archivo antes de guardarlo;
    el nombre propuesto es neutro (`datos-AAAA-MM-DD.txt`) y el sitio lo elige la persona en el selector de Android.
    - `ReportSaver` es uno para toda la app, como su `ReportFile`: guarda un informe cada vez, sigue aunque la pantalla se
      cierre y tiene el resultado, solo en memoria, hasta que alguien lo ha visto y cierra la pantalla (`ForgetReport`);
      otra pantalla encima no lo borra. Si Android acaba con el proceso mientras guarda, el resultado se pierde.
    - El permiso del selector se va con la actividad, y «Salir ya» la cierra: mientras guarda se pide a Android uno que
      dure (`KeptDocuments`) y se suelta al acabar, pase lo que pase. Si el proceso muere antes, se suelta al abrirse el
      siguiente. Si el proveedor no lo da, se sigue con el del selector.
    - No se guarda que se hizo un informe. Con el análisis de apps activado, la fila de la app se escribe otra vez, con
      fecha nueva, igual que con «Volver a analizar»; con el análisis desactivado no cambia nada. Los fallos se registran
      con las mismas frases que los del análisis y los de la copia de documentos.
    - Antes de leer nada se analiza la app otra vez, dos minutos como mucho si hay otro análisis delante. Solo si el
      análisis es de ahora, no ha fallado y es de esa misma instalación (`sameVersion`) se escriben el nivel, los motivos
      y las listas, con las frases de la ficha, también las de lo que quedó pendiente, sin comparar o con una lista
      incompleta o antigua (`ReportLevel.kt`). Si no, una frase los sustituye a los tres, y otra dice si un análisis
      anterior, el guardado al pulsar o el nuevo, encontró una coincidencia.
    - Cada lista se juzga por separado: una coincidencia que no consta que sea de este análisis no se da como de ahora. En
      su lugar, o detrás de lo que sí es de ahora, se dice que un análisis anterior encontró una coincidencia.
    - Cada lista en la que está la app sale con sus fuentes, la licencia de cada una y su fecha, del manifiesto firmado de
      esa misma lista (`licensedSources`). De una que ya no es la instalada no se da nada.
    - Compartir solo se ofrece si se guardó, y avisa antes. Se comparte el mismo archivo, con permiso de lectura y nada más:
      EgtKorin no hace otra copia. El aviso lleva su «Salir ya», separado de sus dos botones. El selector y el menú de
      compartir son de Android: no son discretos ni lo llevan.
  - **Pantallas discretas y «Salir ya»** (`Discreet`, `Leavable`, `DiscreetScreen`): la lista de apps, la ficha, el
    informe, el asistente, los contactos, «Lo que se sigue viendo», la pestaña Apps, Inicio mientras haya algo que
    revisar en las apps (`AppsModuleState.reviewNeeded`) y, siempre, esté o no en una lista, la ficha de un archivo y el
    resultado de los elegidos o compartidos no dejan imagen en las apps recientes y piden a Android que reserve su
    contenido a las herramientas de accesibilidad. El de los compartidos no lleva
    «Salir ya»: su pantalla vive en la tarea de la app que comparte. Inicio tampoco lo lleva. Como es una sola
    protección que se pone y se quita (`Discreet(on)`), la pantalla no se rehace al cambiar. Límite: mientras dura, una
    ayuda que no se declara herramienta de accesibilidad no lee Inicio. Cada diálogo es otra ventana y lleva el suyo: el
    aviso de seguridad, la confirmación de `ConfirmedButton` cuando la pantalla que la abre es discreta
    (`DiscreetAsBelow`) y el mensaje de una pantalla de Android que no se abrió. La imagen no vuelve al salir de la
    pantalla, sino en el siguiente arranque con otra (`RecentsImage`), igual que en el comprobador. Se pueden hacer
    capturas de pantalla: pueden hacer falta como prueba. «Salir ya», siempre a la vista, cierra la app y la quita de
    recientes; `MainActivity.finishAndRemoveTask` olvida además lo que un aviso hubiera pedido abrir, así que la próxima vez
    se abre Inicio. La protección sigue como estaba. «Lo que se sigue viendo» dice, desde cada una de estas pantallas menos
    los contactos y las de archivos, qué no ocultan.
  - **Lista**: dos apartados. El principal tiene las apps de usuario y las del sistema en una de las dos listas, con
    riesgo alto o sin icono y con accesos (`HIDDEN_ACCESS`), marcadas «Sistema»; «Apps del sistema», al final, el resto.
    Orden (`Place`; cuenta lo más alto entre el nivel y el riesgo): en las dos listas, malware conocido, en la de apps
    espía, `HIDDEN_ACCESS`, riesgo alto, sin analizar (y no se pudo analizar, o riesgo sin determinar), `CAPABLE`,
    medio, `DECLARED`, bajo, solo comparada; luego la etiqueta. Con el módulo desactivado se
    muestran las filas guardadas bajo «Antivirus de apps desactivado: estos resultados pueden estar anticuados». La
    etiqueta de una app siempre pasa por `AlertPolicy.label`. El origen solo aparece como el motivo «EgtKorin no ha
    podido comprobar que la instalara una tienda que reconoce»; el nombre del paquete, en «Acerca de» («Paquete:
    <nombre>», sin limpiar); con un nivel (alto, medio o bajo), una nota fija que dice qué es el nivel («El nivel de
    riesgo es una estimación de EgtKorin…», no con coincidencia ni sin analizar); con cualquier nivel, también sin él,
    que EgtKorin no reconoce todas las apps que sirven para vigilar a una persona (`apps_limits_watching`, que sale
    también en los ajustes del módulo; no con coincidencia ni si el análisis falló); los rastreadores, como «SDK de
    <nombre> (<categoría>)» con la nota de que no indican qué datos se envían ni cambian el riesgo.
- **Tiendas conocidas (`KnownStores.INSTALLERS`)** (comprobado el 2026-12-08). Un nombre erróneo es inocuo (no
  coincide con nada, y desde CRY-016 un nombre solo cuenta si el instalador es app del sistema o está fijado, así que
  un nombre falso o suplantado no gana nada); omitir uno marcaría como «fuera de tienda» las apps de esa tienda. Sin
  instalador, `com.google.android.packageinstaller` (APK abierto a mano), navegadores, gestores de archivos y `adb` ⇒
  desconocido.

  | Tienda | Paquete | Estado | Fuente |
  |---|---|---|---|
  | Google Play | `com.android.vending` | primaria | Ayuda de Play Console: «the package name for the Google Play Store is com.android.vending» |
  | F-Droid | `org.fdroid.fdroid` | primaria | `f-droid.org/packages/org.fdroid.fdroid` |
  | F-Droid Basic | `org.fdroid.basic` | primaria | `f-droid.org/packages/org.fdroid.basic` («F-Droid Basic»); incluido como F-Droid (decisión del proyecto) |
  | F-Droid Privileged Extension | `org.fdroid.fdroid.privileged` | primaria | `f-droid.org/packages/org.fdroid.fdroid.privileged`; instala en nombre de F-Droid, incluido como F-Droid |
  | Neo Store | `com.machiav3lli.fdroid` | primaria | `f-droid.org/packages/com.machiav3lli.fdroid` |
  | Droid-ify | `com.looker.droidify` | primaria | `f-droid.org/packages/com.looker.droidify` |
  | Amazon Appstore | `com.amazon.venezia` | primaria | guía oficial de IAP de Amazon (`<queries>` del Appstore) |
  | Samsung Galaxy Store | `com.sec.android.app.samsungapps` | primaria | Samsung Developers, «Get Age Signals» (Galaxy Store Content Provider API): `static final String GALAXYSTORE = "com.sec.android.app.samsungapps"` |
  | Huawei AppGallery | `com.huawei.appmarket` | **secundaria** | fuentes secundarias coincidentes (APKMirror, respuestas de Stack Overflow con `setPackage`); la referencia de Quick App de developer.huawei.com que lo usa aparece en buscadores pero respondió 503 |
  | Xiaomi GetApps | `com.xiaomi.mipicks` | **secundaria** | fuentes secundarias coincidentes (aviso técnico de NCC Group, CVE-2024-4406, «GetApps … (com.xiaomi.mipicks)»; bayton sysapps); dev.mi.com y el libro blanco de privacidad de Xiaomi no dan el paquete |
  | Xiaomi GetApps (nombre antiguo) | `com.xiaomi.market` | **secundaria** | APKMirror («GetApps», paquete `com.xiaomi.market`); sin fuente de Xiaomi |
- **Certificados fijados (`KnownStores.SIGNERS`)**. Solo los de una tienda cuyo SHA-256 se leyó en el sitio de la
  propia tienda, con la URL y la fecha; ninguno de memoria, de un espejo ni de terceros.

  | Paquete | SHA-256 del certificado de firma | Fuente | Leído |
  |---|---|---|---|
  | `org.fdroid.fdroid` | `43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab` | <https://f-droid.org/en/docs/Release_Channels_and_Signing_Keys/>, «F-Droid client app for Android», «APK signing certificate fingerprint» (el certificado PEM publicado en la misma página da ese SHA-256) | 2026-12-09 |

  | `com.looker.droidify` | `ed8859c55af311162658b94af982b9f091dcd27628d4de3486d1217ebf3c9935` | <https://raw.githubusercontent.com/Droid-ify/client/main/README.md> (repositorio del propio proyecto), apartado «Signature»: `ED:88:59:…:99:35`, escrito en minúsculas y sin dos puntos (32 bytes; el README no dice «SHA-256», lo deducimos de la longitud). El propio README avisa: «Signature for versions from F-Droid might be different», así que la versión de F-Droid, firmada por F-Droid, sigue como «desconocida» | 2026-12-11 |

  Tiendas **sin fijar**, con la fecha de la comprobación (2026-12-11) y por qué:
  - `org.fdroid.basic`: la página de claves de F-Droid no lo nombra, y su ficha en f-droid.org no da huella.
  - `com.machiav3lli.fdroid` (Neo Store): ni su ficha en f-droid.org ni el README del repositorio dan huella; no se
    encontró fuente primaria.
  - `com.amazon.venezia` (Amazon Appstore): sin fuente primaria encontrada (la documentación de Amazon consultada no
    publica huella).
  - `com.sec.android.app.samsungapps` (Samsung), `com.huawei.appmarket` (Huawei) y `com.xiaomi.mipicks` /
    `com.xiaomi.market` (Xiaomi): sin fuente primaria encontrada (developer.huawei.com y dev.mi.com no publican la
    huella); son apps del sistema en sus móviles, donde no hace falta pin. Siguen como hasta ahora.
  Una huella solo se añade con fuente primaria (nunca de blogs, foros ni espejos de APK).
- **Lo que cierra la regla de origen y lo que no** (CRY-016):
  - Cerrado: un dropper que lleva el nombre de una tienda (para las tiendas que son apps del sistema y para F-Droid fijado); el `EXTRA_INSTALLER_PACKAGE_NAME` copiado a través del instalador del sistema y
    `pm install -i` (el iniciador registrado no es la tienda).
  - **Cerrado desde 2026-12-11 (antes, abierto en Android 8 a 10, API 26–29, aceptado):** ya no aplica, porque Android 14 es el mínimo. Texto histórico: el sistema no registra nada propio, así que
    una app instalada a través del instalador del sistema con el nombre de Play sigue contando como de Play cuando Play
    está presente. En esas versiones el origen lo puede falsificar un dropper al que el usuario ya dejó instalar apps.
    La coincidencia con malware conocido no depende del origen.
  - **Coste en falsos «desconocido»:** los clientes sin pin (Neo Store,
    F-Droid Basic) y el Droid-ify que firma F-Droid, Amazon fuera de los Fire y Play en una ROM donde no es app del sistema, siempre;
    cualquier tienda que instale mediante el diálogo del instalador del sistema (qué tiendas lo hacen **no se
    sabe**: hace falta un dispositivo con cada una). (La nota sobre pasar de Android 10 a 11 ya no aplica, 2026-12-11.) El origen solo no cambia ningún veredicto: cuenta únicamente junto con otras señales,
    y lo hace en estas reglas de `RiskScorer` (la primera que se cumple decide; «origen desconocido» es
    `origin == UNKNOWN`): ALTO con un administrador de dispositivo activo (H2); ALTO con instalar apps y estar oculta
    del lanzador (H3); ALTO con accesibilidad activa y SMS o acceso a notificaciones activo (H4); MEDIO con
    accesibilidad activa (M1); MEDIO con superposición (M3); y MEDIO con estar oculta del lanzador y algún dato personal
    (SMS, llamadas, contactos, ubicación en segundo plano, cámara o micrófono) o incluir una VPN (M5). También ALTO, y
    después de H4, con estar oculta del lanzador y ser el teclado o el autorrelleno elegido (H5), y con estar oculta,
    accesibilidad activa y llamadas, ubicación en segundo plano o micrófono (H6). En todas ellas el origen
    desconocido es una de las condiciones. La regla H1 (accesibilidad activa, superposición y SMS) y las reglas M2 y M4
    no lo usan. El analizador se equivoca hacia el aviso, a propósito.
- **Para qué puede servir una app (`WatchLevel`, `watchOf`)**: aparte del riesgo, y sin cambiarlo. Sale de los mismos
  hechos. Gana el más alto:
  - `LISTED`: coincide con la lista de apps de vigilancia (archivo o pareja); no sale de los hechos (`shownLevel` lo
    pone delante).
  - `HIDDEN_ACCESS`: riesgo alto, de fuera de una tienda conocida, oculta del lanzador y con algo con lo que vigilar:
    un acceso activo (accesibilidad, notificaciones, teclado o autorrelleno elegidos) o un permiso concedido (SMS,
    llamadas, ubicación en segundo plano o micrófono).
  - `CAPABLE`: de fuera de una tienda conocida, con accesibilidad o acceso a notificaciones activos y dos o más de SMS,
    llamadas, ubicación en segundo plano, micrófono e incluir una VPN.
  - `DECLARED`: la propia app lo declara en su manifiesto (`MonitoringMark`). Declararlo no quita ningún otro nivel.

  Ninguna señal sola da los dos del medio, y ninguno de los que salen de los hechos avisa. Con cada nivel va su estado
  (`WatchState`): `PENDING`, sin calcular (filas de una versión anterior, análisis fallido); `KNOWN`, lo que no se pudo
  leer no lo cambiaría; `UNKNOWN`, sí podría cambiarlo, y el nivel es el de lo leído, o el guardado si solo lo quita una
  lectura fallida. Por eso solo «ningún nivel» con `KNOWN` dice que no tiene ninguno; los demás avisan antes de
  desinstalar. Se guarda en cada análisis y cada vez que se puntúa otra vez; al final de `reconcile` se rellenan las
  filas pendientes y se ponen al día las de malware conocido, las fallidas y las solo comparadas que están en `UNKNOWN`,
  solo en sus columnas (`AppScanDao.setWatch`): ni el veredicto ni el aviso cambian. Lo que la app declara no se vuelve
  a leer mientras la fila sea de la misma app y lo tenga; un análisis forzado, y la ficha, sí lo leen. Si esa lectura
  falla y la app es la misma (`sameApp`), queda lo que la fila tenía, también los valores de la pareja, y con ello se
  puntúa. La primera frase del aviso de antes de desinstalar usa lo que la ficha acaba de leer o, si no lo tiene, lo de
  la fila; una coincidencia con una lista va delante.
  **Cómo se enseña** (`watchText`, `WatchCard`, `sheetOrder`, `rowTitles`):
  - Cada nivel tiene su título y su texto, los mismos en la ficha y en la lista. Lo que la app declara se dice con
    cualquier nivel, y si se declara de control parental su texto habla aparte al menor, a la persona adulta y a quien la
    puso. Los accesos que se nombran son los concedidos o activos, más la función de VPN, que el nivel también cuenta
    (`accessNames`); si esta vez no se pudo leer ninguno, el texto habla del análisis anterior y no nombra ninguno.
  - Con un nivel, el riesgo sale debajo solo si es medio, alto o sin determinar: nunca «Riesgo bajo». Sin nivel, si no
    se sabe que no lo tiene (`PENDING`, `UNKNOWN`), eso ocupa el sitio de «Riesgo bajo»; en los demás casos se añade.
  - `HIDDEN_ACCESS` y `LISTED` llevan un borde de 2 dp y un salvavidas de un color fijo (`AuroraColors.watch`), que no
    sigue al color elegido, llega a 3:1 sobre cualquier cristal y nunca es el de un texto. El título ya lo dice todo sin
    ellos, así que el icono no se lee en voz alta. Los demás niveles y el malware no los llevan.
  - En esos dos, la ficha ofrece primero ayuda, que no se nota («Ver a quién llamar», «Mantener por ahora», que solo
    cierra la ficha, «Guardar un informe»), y al final «Quiero quitarla», sin destacar, que abre el asistente; después, los datos y el resto de botones.
    Los otros niveles y el malware conservan el orden de siempre. En las dos listas a la vez va delante la de apps
    espía, también en el aviso de seguridad, que dice las dos frases.
  - Si la app es el teclado o el autorrelleno del móvil, la ficha avisa de que no se busque ayuda escribiendo en él; en
    una coincidencia con la lista de apps espía, es lo primero que dice.
  - «Confío en esta app» no quita el nivel ni el aviso, dice desde qué día y no se ofrece en una coincidencia con la
    lista de apps espía: quien la marcó puede no ser quien usa el móvil.
- **Puntuación de riesgo (`RiskScorer`)** (spec Plan 5a §5): función pura sobre `AppFacts`; no ve los rastreadores
  (no puntúan) ni las señales de root. Cada señal es un `RiskReason` con su texto `apps_reason_<nombre>` (es y en), que
  explica qué permite, sin acusar. `*_ACTIVE` solo si Android dice que está activa; si la app la declara y está
  apagada o no se sabe, `*_DECLARED`. Superposición: concedida, o desconocida y pedida. SMS, llamadas, contactos,
  ubicación en segundo plano, cámara o micrófono y estado del teléfono: concedidos; instalar apps y ver todas las apps:
  pedidos. La app de SMS cuenta también como SMS. El micrófono, incluir una VPN y ser el teclado, el autorrelleno o la
  app de SMS elegidos tienen además su propio motivo, y `PARENTAL_FROM_PLAY` es el único sin texto. Los nombres se
  guardan y su orden es el que se enseña: un motivo nuevo va al final. Fuera de tienda:
  solo `origin == UNKNOWN`. Oculta: solo `true`. Decide la primera regla que se cumple
  (H1–H6 alto, M1–M5 medio; tabla en el plan, tarea 8); ninguna ⇒ bajo, sin regla. P1, antes de H1, deja en medio una
  app que se declara de control parental y cumple condiciones que EgtKorin ha podido leer; nunca la baja de medio, y
  una lectura que falla la deja en alto. EgtKorin no avisa de todas las apps que pueden vigilar, tampoco de todas las
  que se declaran de control parental o de supervisión: algunas solo aparecen en la lista de apps, con lo que pueden
  hacer (`apps_limits_not_alerted`, en los límites del módulo y en el README). Que una app se declare de control
  parental, o venga de una tienda conocida, no demuestra que lo sea ni garantiza nada sobre ella
  (`apps_limits_declared`, en los mismos sitios); detrás, la app dice dónde se pide una corrección
  (`apps_limits_correction`). Los motivos van con los de la
  regla primero y luego en el orden del enum. `CalibrationCases` fija perfiles de teclado, gestor de contraseñas,
  lanzador, banca, cliente de F-Droid, MDM y apps de fábrica (ninguno sale alto), y de troyano bancario y stalkerware
  (alto). `AppStringsTest` lee los `strings.xml` con el parser XML del JDK y comprueba que ningún `apps_*` dice
  «virus», «maliciosa», «limpia» ni «segura» (palabras completas: «Seguridad» y «Antivirus» sí valen) y que todos
  existen en los dos idiomas.
- **Apps y la lista de apps espía (`stalkerware`)** (`StalkerwareMatcher`, `StalkerwareRows`): una lista de hashes aparte
  de la de malware, que nunca cambia el veredicto, los motivos ni el estado del análisis. Se buscan los hashes de los
  archivos de la app y los valores de su paquete junto con cada uno de sus certificados (`PackageCertificate`): el
  paquete solo, o el certificado solo, no son una coincidencia.
  - Lo guardado (`stalkerwareMatch`, `stalkerwareListAtUnix`): `FILE`, `PAIR` o `NONE` con la fecha de la lista; `null` es
    no comparada. `NONE` solo si se buscaron todos los archivos y todos los firmantes; con uno sin leer, `null`. Solo al
    propio Android (`android`) le bastan sus archivos: su nombre no tiene punto y no da un valor con su certificado. Una
    coincidencia se queda con su fecha si la comparación falla o ya no hay lista, también si la app se analiza otra vez:
    solo la quita otra comparación entera de la misma app. La fecha
    dice que lo de ahora se comparó con esa lista; si no consta, la coincidencia se queda sin ella y se vuelve a comparar
    en cada pasada. Lo que dice cada valor hoy lo decide `comparedWith`: una lista
    vieja o distinta de la instalada es «no comparada», nunca «no está».
  - Se compara justo antes de guardar la fila, para que haya un aviso y no dos, y al final de cada pasada completa o de
    una lista nueva con las filas que no son de la lista de ahora, sin leer ningún APK. Cada fila, una vez por pasada;
    tras tres fallos seguidos no se compara más hasta la siguiente.
  - Aviso (`AlertKind.STALKERWARE_LIST`): también en una app de confianza y de riesgo bajo; el malware conocido va
    antes. Una fecha nueva, o un par que pasa a ser archivo, no avisa otra vez. Por fuera es igual que los demás: no
    dice la clase ni la app.
  - Contextos: como mucho uno, que deja su sitio a la lista de malware (`givingWay`): se cierra y el de malware se abre
    sin soltar el cerrojo, para que ninguna comparación ocupe el hueco. Orden de cerrojos: primero el motor de archivos,
    después este; con este en la mano no se llama al motor de archivos, y nunca se pide en el hilo principal.
  - En la pestaña Apps, la lista y la ficha (`SpyListGap`): lo que no está comparado con la lista instalada, porque es
    otra, es antigua o no la hay, lo dice («No comparada con la lista de apps espía»; en la pestaña y en la lista, una
    vez), y también si esa lista salió incompleta o no se sabe. Nunca se añade a una coincidencia. La pestaña Apps cuenta
    las que coinciden, aunque sean de confianza o estén también en la de malware, y las que se declaran de supervisión;
    un cero de coincidencias solo sale si se compararon todas, con el primer análisis hecho. Lo mismo con el cero de
    malware conocido, que pide además que esa lista esté entera y no sea antigua; los ceros de «Riesgo alto» y «No se
    pudieron analizar» piden el primer análisis hecho. De uno en adelante, la cuenta sale siempre.
  - Aviso de seguridad antes de desinstalar: su primera frase dice la coincidencia con la lista
    (`apps_safety_first_listed`). Sale siempre salvo que se sepa que la app no está en la lista instalada, que salió
    entera, o que la publicación nunca tuvo esa lista (`StalkerwareList.unpublished`; retirada, rechazada o sin saberlo
    no cuenta).
- **Archivos y la lista de apps espía** (`StalkerwareFileAnswer`, `FileScanQueue.rematchListed`, `ListedFile`): el mismo
  comparador que las apps (`AppGraph.stalkerwareMatcher`), nunca otro.
  - Se buscan el hash del archivo y los de sus entradas al terminar de analizarlo, acabe como acabe, y sin el cerrojo del
    motor de archivos en la mano. Una coincidencia es el hallazgo `stalkerware_list_match` y deja el archivo en «Riesgo»:
    **nunca se mueve, se borra ni va a la cuarentena por ella**, y el malware conocido sigue su regla sin cambios.
  - `stalkerwareListAtUnix`: la fecha de la lista de la coincidencia, o de una comparación entera sin ninguna. Entera es
    con el hash propio y todas las entradas; si no, `null`, no comparado.
  - Una lista nueva, o la primera, se compara con los hashes guardados (los propios y `file_entry_hashes`) sin leer
    archivos, haya o no lista de malware. Solo se lee otra vez un comprimido cuyas entradas no están guardadas, o son de
    otra versión del analizador: una vez por lista y proceso, con las mismas paradas que `readStale`. Una fila cuyo
    análisis no llegó a todas las entradas se compara por su hash y sigue como no comparada.
  - Si el comparador no contesta, o contesta con otra lista, no cambia nada y lo intenta la pasada siguiente. Una
    coincidencia de los mismos bytes se conserva con su fecha hasta una comparación entera con una lista no anterior;
    esta quita solo ese hallazgo (`FileScanRules.carried`, `withdraw`).
  - Aviso (`FileAlertKind.STALKERWARE_LIST`): el mismo que el de cualquier otro riesgo de un archivo (ver «Avisos de
    archivos»), uno por archivo. Si el archivo ya tenía un aviso de riesgo con el mismo contenido y sigue a la vista,
    o contado en un resumen que sigue a la vista, no se publica nada y solo cambia la marca; si ya no está, sale uno
    nuevo, con otra etiqueta. Lo que contaba un resumen que se borró no lo cuenta el siguiente.
    Si la lista retira la coincidencia y quedan otros riesgos, no avisa otra vez.
  - Pantallas: la frase del hallazgo con la fuente (si la lista instalada es la de la coincidencia) y la fecha, «EgtKorin
    no lo ha movido.» y, en un instalador, «No comparado con la lista de apps espía» cuando `comparedWith` no puede decir
    otra cosa. Moverlo o borrarlo pide antes el aviso de seguridad (`FileSafetyWarning`), cada vez.
  - Cuarentena (`HeldInList`): mientras su pantalla vive, los hashes de lo guardado se comparan con la lista instalada,
    en una pregunta y sin guardar, mover ni avisar nada; otra vez si llega una lista. «Borrar» pide el aviso si la fila
    trae el hallazgo o su hash está en la lista, y también mientras no hay respuesta (el aviso no dice que esté en ella).
    La fila no guarda los hashes de sus entradas: de una coincidencia por una entrada solo se sabe si se movió con ella.
  - Un archivo elegido o compartido dice, como la ficha, si la lista de malware salió incompleta o no se sabe
    (`PickedResultState.listWhole`); si la lista cambia durante la tanda, no se sabe.
  - Un archivo elegido o compartido de la lista de apps espía que EgtKorin no puede mover lo avisa en su tarjeta, antes
    de «EgtKorin no puede borrar este archivo…»: `files_picked_safety_notice`, `files_safety_evidence`,
    `files_safety_other_ways` y «Ver a quién llamar», que abre los contactos; al volver está el mismo resultado, sin
    analizar otra vez. También si al moverlo la app de la que viene ya no deja borrarlo.

### Antimalware de archivos (Plan 5b)

- **El proceso aislado** (spec Plan 5b §4, enfoque B, y §5.1): todo lo que lee la estructura de un archivo hostil
  (contenedores, DEX, rastreadores) corre en `FileAnalyzerService`, declarado con `android:isolatedProcess="true"`,
  `android:process=":analyzer"` y `android:exported="false"`, sin permisos ni filtros (`ManifestTest`). Un proceso
  aislado no tiene permisos, ni red, ni acceso a los datos de la app ni a la cuarentena: si un archivo lo hace caer o
  lo cuelga, solo muere ese proceso; el filtro, la vigilancia y la cuarentena siguen. La app que da un documento es
  tan hostil como el documento: lo que haga caer o cuelgue a su proveedor tampoco se lleva el proceso de la app
  («`ForeignProviders`», abajo).
- **El contrato** es la interfaz AIDL `IFileAnalyzer` (`app/src/main/aidl`, `buildFeatures.aidl = true`):
  `protocolVersion()`, `analyzeFile(fd, budgetMs)`, `analyzeAppFiles(fds, budgetMs, dexBudgetBytes)` y, desde el
  Plan 5c (tarea 21), `decodeQr(fd, budgetMs)`; y `analyzeFilePage(fd, cursor, pageMs, budgetMs)`, una página de un
  archivo grande (`docs/formats.md`, «Páginas de un archivo grande»). Solo recibe descriptores de solo lectura abiertos por la app; nunca
  una ruta, un nombre, la lista `hashes` ni datos de la app. `ANALYZER_PROTOCOL` (3 desde las páginas, 4 desde
  que se elige entre varios QR) es la versión
  de este contrato, la que da `protocolVersion()`; no es la del motor. El `"v"` de las respuestas de archivo y de app
  es `ANALYZER_REPLY_VERSION` (1), igual al `PROTOCOL_VERSION` del motor (`KorinNativeHostTest` lo comprueba con la
  biblioteca real); el formato de esas respuestas no cambió, ni `ANALYZER_VERSION`, así que no se vuelve a analizar
  nada guardado. Lo que devuelve no es fiable: la app lo valida con `nativeParseAnalysis` («Respuesta del analizador»
  en `docs/formats.md`), y la respuesta de `decodeQr` con `QrReplyParser`.
- **El servicio** abre su contexto de análisis una vez, en la primera llamada (un hilo Binder, nunca el principal): el
  motor debe cargar, pasar la autocomprobación de SHA-256 y aceptar el asset `trackers.json` de la propia APK
  (`nativeScanOpen(json, null)`: la lista `hashes` nunca entra en el proceso aislado). Si algo de eso falla, el
  servicio queda «no disponible» y cada llamada lanza `IllegalStateException`. Cada llamada exige, por este orden, que
  quien llama sea la propia app (`Binder.getCallingUid() == applicationInfo.uid`; si no, `SecurityException`), de 1 a
  64 descriptores, `budgetMs` de 1 a 600 000 y `dexBudgetBytes` de 0 a 512 MiB (`IllegalArgumentException`); una
  página, `pageMs` de 1 a 600 000, `budgetMs` de 1 a 900 000 y un cursor de como mucho 400 bytes, y corre con la
  prioridad de segundo plano. Los
  descriptores que recibe son copias suyas y los cierra al terminar. Un error del motor vuelve como
  `IllegalStateException`, que Binder sí transporta. Que el proceso aislado pueda leer el asset y cargar la `.so` se
  comprueba en el emulador (tarea 7); si no pudiera leer el asset, la app le pasaría ese JSON, que es del proyecto y no
  secreto.
- **El cliente** (`AnalyzerClient`, `AppGraph.analyzer`, uno por proceso): un archivo a la vez (`Mutex`), cada llamada
  Binder en un hilo propio (nunca en el principal ni en el de quien llama), y `protocolVersion()` una vez por enlace
  (otra versión ⇒ `Unavailable`). Espera `budgetMs + 15 s` (`ANALYZER_MARGIN_MS`); sin respuesta, desenlaza el
  servicio, lo que mata el proceso aislado, y da `TimedOut` («fuera de plazo»). `DeadObjectException`, o la muerte del
  binder durante la llamada, es `Died`; una muerte con el proceso ocioso no se achaca a la llamada siguiente, que
  vuelve a enlazar. Un enlace rechazado, uno que no conecta en 10 s o una excepción del servicio es `Unavailable`; tras
  **tres seguidos** no vuelve a enlazar durante 10 minutos y contesta `Unavailable` al momento (nunca un bucle de
  enlaces). Solo una respuesta mantiene el enlace; tras cualquier otra cosa, la siguiente llamada vuelve a enlazar.
  Cancelar una llamada desenlaza al momento sin esperar a que vuelva la llamada Binder. `release()` (la cola al quedar
  ociosa y «Pausar») desenlaza al momento y **nunca espera a una llamada** (spec §5.11 y §6): la que esté en curso
  vuelve enseguida como `Unavailable` («no analizado»; quien pausa la vuelve a poner en cola), que no cuenta para la
  pausa de 10 minutos. Las colas (tareas 6, 16 y 19) llaman a `release()` para «Pausar», y sus pruebas de «Pausar»
  comprueban que el analizador queda desenlazado sin esperar a la llamada.
- **Argumentos y descriptores, antes de enlazar**: el cliente comprueba los mismos límites que el servicio (1 a 64
  descriptores, `budgetMs` de 1 a 600 000, `dexBudgetBytes` de 0 a 512 MiB) y que cada descriptor sea **de solo
  lectura** (`flags & O_ACCMODE == O_RDONLY`: con `fcntl(F_GETFL)`; la rama de API 26 a 29 que leía `flags:` de
  `/proc/self/fdinfo/<fd>` se quitó el 2026-12-11). La comprobación falla cerrada: un descriptor que no se puede consultar cuenta como que no. Si algo
  falla, no enlaza, contesta `Unavailable` y lo registra: es un fallo de quien llama, y no cuenta para la pausa. Así
  un analizador comprometido nunca recibe un descriptor con el que pueda escribir en un archivo del usuario.
  Cualquier cosa que lance la llamada Binder en su hilo, también un `Error`, es `Unavailable`: nada escapa del hilo
  `analyzer-call`, porque en Android eso mataría el proceso de la app y el filtro con él.
- **QR de una imagen** (Plan 5c, tarea 21; `QrReader` en la app, `QrImageDecoder` en `:analyzer`): la app solo abre
  la imagen (`content://` con autoridad, sin `usuario@` delante de ella, nunca un proveedor de la propia app; en los
  hilos de `ProviderGate`, y la consulta al gestor de paquetes en `Dispatchers.IO`) y pasa el descriptor de solo
  lectura a `decodeQr`; **nunca decodifica una imagen**, tampoco si el analizador no está disponible (`Unavailable`).
  En el proceso aislado el decodificador corre en un hilo propio bajo el vigilante, con tres límites: la imagen se lee
  entera hasta 32 MiB (más ⇒ `TOO_LARGE`), Android la decodifica en software reducida a 2 048 px por el lado mayor
  antes de que ZXing la vea, y el texto de un código ocupa como mucho 4 096 bytes UTF-8 (más ⇒ `TOO_LARGE`). La
  respuesta es un byte de estado: 0 texto (seguido del texto), 1 ningún código, 2 más de diez códigos (seguido de
  cuántos textos distintos), 3 no se pudo leer, 4 demasiado grande, 5 fuera de plazo, 6 de dos a diez códigos para
  elegir; otra cosa, o una longitud que no cuadra, es «no se pudo leer».
  El estado 6 lleva todo de una vez, para no volver a leer una imagen que podría ser ya otra: un byte con cuántos son
  (2 a 10), el ancho y el alto de la imagen decodificada y, por código, el centro (x, y), el lado, el largo del texto y
  el texto en UTF-8; cada número menos el primero, en dos bytes, el alto delante. Como mucho, 41 046 bytes. La app no se
  fía: cuántos fuera de 2 a 10, medidas fuera de 1 a 2 048, un centro fuera de la imagen, un lado de cero o mayor que
  el lado corto de la imagen, un texto vacío, de más de 4 096 bytes o con UTF-8 roto, o un byte de menos o de más ⇒
  «no se pudo leer».
  Cómo se decide: ZXing (`MultiDetector` y luego el `Decoder` de QR de cada símbolo, `TRY_HARDER`) pasa dos veces, la
  imagen y la imagen invertida (códigos claros sobre pantalla oscura), dentro del mismo presupuesto. Un símbolo
  detectado que no se lee, que da un texto vacío o que es parte de un *structured append* ha fallado. Cuentan los
  textos distintos de las dos pasadas:
  - **Dos o más** ⇒ elige la persona (nunca la app), aunque otros símbolos hayan fallado: con varios códigos alineados
    ZXing ve además «símbolos» hechos con esquinas de códigos distintos, y no se distinguen de un código dañado. Por
    eso se dice siempre que puede haber más. Cada sitio lleva su número, también si repite un texto; el mismo código
    visto en las dos pasadas (mismo texto, centros a menos de medio código) cuenta una vez. Los números van por filas de
    arriba abajo, y en cada fila de izquierda a derecha; son de la misma fila los que tienen el centro a menos de medio
    código por debajo del más alto. Con más de diez sitios ⇒ estado 2.
  - **Uno** ⇒ texto; pero si algo ha fallado ⇒ «no se pudo leer», aunque haya al lado un código legible: una lectura
    parcial nunca sale como un único texto limpio.
  - **Ninguno** ⇒ «no se pudo leer» si algo ha fallado o si cualquiera de las dos pasadas vio patrones de localización;
    «ningún código» solo si ninguna los vio.
  - **Lo que queda sin ver** (límite declarado): con más de un código en la imagen puede leerse solo uno. Micro QR y
    rMQR no se leen. Por eso la pantalla del resultado enseña el contenido leído, para que el usuario vea qué se ha
    comprobado
    («Contenido leído», como texto escapado y aislado, nunca pulsable) y le pide debajo que mire si es el código que
    quería comprobar (`check_qr_one_read`). La pantalla no decide sola si un contenido puede llevar la
    contraseña de un wifi: usa lo que dice el motor (`qr.kind` = `wifi` o `qr.redacted`, que sigue su marca `WIFI`;
    docs/formats.md, «Informe»). Entonces no se enseña en bruto: solo los campos del motor y
    `check_qr_wifi_password_hidden` (no se muestra entero el contenido, porque puede llevar la contraseña). Sin `qr`
    (el motor no dijo qué es) no se enseña nada del contenido (revisión de la tarea 22, C-1 e I-1).
  - **En el cliente**: espera la cerradura de llamadas como mucho 5 s (`QR_QUEUE_WAIT_MS`); si sigue ocupada por un
    análisis de archivo o de app ⇒ `Busy`, sin enlazar (`BusyLarge`, con su propio texto, si es una página de un
    archivo grande: una sola entrada enorme puede alargarla minutos). Ningún resultado de un QR cuenta para la pausa de 10 minutos
    ni la reinicia (C1: una imagen hostil leída tres veces no para el análisis de archivos), y durante la pausa es
    `Unavailable` al momento. Al terminar, sea cual sea el resultado, desenlaza salvo que otra llamada espere la
    cerradura (C2: `:analyzer` no queda vivo tras una lectura); tras una respuesta 5 desenlaza siempre, porque el hilo
    del decodificador puede seguir ocupado y el archivo que espera debe recibir un proceso nuevo, no ese.
  - **Un solo plazo desde el toque** (`QR_READ_BOUND_MS`, 40 s): `QrReader` lo fija al empezar y todo sale de él. La
    apertura espera como mucho min(10 s, lo que queda) (`QR_OPEN_BUDGET_MS`); el presupuesto de la llamada es min(10 s,
    lo que queda − 15 s de margen) (`QR_BUDGET_MS`, `ANALYZER_MARGIN_MS`); la cola, el enlace y la comprobación de
    versión se pagan de él, cada uno esperando como mucho lo que queda, como en `analyzeAppFilesWithin`. Sin
    presupuesto, antes de la cerradura o con ella ⇒ `TimedOut` sin llamar al decodificador. Así la espera más larga
    del cliente (presupuesto más margen) acaba como tarde a los 40 s del toque.
  - **El motor**: `decodeQr` no lo usa, pero el cliente comprueba `protocolVersion()` en cada enlace, y eso abre el
    motor en el proceso aislado (`AnalyzerEndToEndTest` se apoya en ello). Si el motor falla, la lectura es
    `Unavailable`, que es la dirección segura; el texto del QR necesita el motor de todos modos, en el proceso de la
    app, para clasificarse (`check::classify_qr`).
  - **Dependencia**: **ZXing core** 3.5.4 (`com.google.zxing:core`, Apache-2.0, sin dependencias transitivas; fijada
    en 3.5.4, C4, y verificada en `verification-metadata.xml`). Decodifica imágenes solo en `:analyzer`
    (`analyzer/QrImageDecoder.kt`); fuera de ahí solo la usa la captura con la cámara, en su propio proceso `:scan`
    (`scan/zxing/`, a través de ZXing Android Embedded 4.3.0, con `core` fijada `strictly` en 3.5.4). Nunca en el
    proceso principal de la app (`QrReaderTest` lo comprueba en el código fuente). Su línea está en `NOTICE`.
- **El vigilante** (`AnalyzerWatchdog`, dentro del proceso aislado) [B1]: si una llamada dura `budgetMs + 15 s + 15 s`
  (30 s tras el presupuesto), el proceso se mata a sí mismo (`Process.killProcess(myPid())`). Siempre después de que el
  cliente desenlace: desenlazar es la primera muerte, y la que hay que comprobar en el emulador; el vigilante es la
  última. Un cuelgue es `analyzer_timeout`, nunca `analyzer_died`. Comprueba los plazos cada segundo.
- **Quién cerró el analizador** (`AnalyzerDeaths`, `AndroidAnalyzerDeaths`): si muere a mitad de un archivo se mira el
  motivo que guarda Android (`getHistoricalProcessExitReasons`), 1 s como mucho.
  - Falta de memoria, o un `SIGKILL` de fuera: no es culpa del archivo. Se vuelve a leer con las esperas y el tope de
    una lectura corta (`analyzer_killed_retry`, cuenta `shortReads`) y a la sexta se para (`analyzer_killed`).
  - Cualquier otra muerte: `analyzer_died`, y no se vuelve a leer.
  - Android no guarda nada de esa muerte, o dice que no sabe el motivo: `analyzer_died`, y se intenta una vez al día con
    el móvil enchufado, con el mismo tope.
  - Un cierre que decide Android o la persona (por ejemplo, el de otro analizador que ya no hacía falta) no cuenta: se
    sigue esperando el de la llamada. Que Android guarde el motivo de un proceso **aislado** no está comprobado: lo dice la prueba de emulador
    `what_android_says_of_the_end_of_the_isolated_analyzer`.
  - En el carril de los archivos grandes las dos clases de muerte cuentan igual. El freno de tres muertes seguidas
    tampoco las distingue. Los archivos que elige o comparte la persona y las apps siguen diciendo `analyzer_died`.
- **`EgtKorinApplication`** también arranca en el proceso aislado; allí no hace nada (ni grafo, ni WorkManager, ni
  barrido), y el grafo no se puede construir (`IllegalStateException`). `isAnalyzerProcess()` usa `Process.isIsolated()`
  [N16]; la rama de 26 y 27 por uid (`uid % 100000`) ya no aplica (2026-12-11). WorkManager y los demás proveedores
  solo se instalan en el proceso principal.
- **Ganchos de prueba** [S3]: la `.so` de depuración (`buildRustLibsHeapStats`, con `heap-stats,test-hooks`) hace caer
  el analizador ante una entrada `egtkorin-test-hook-crash` y lo cuelga ante `egtkorin-test-hook-hang` (las pruebas en
  el emulador de la tarea 7). La CI comprueba que esa marca está en la `.so` de depuración y en ninguna de release ni de
  prueba, y `core.yml` compila esos ganchos (`cargo check --features test-hooks`) en cada push.
- **Avisos decididos desde lo guardado y barrido** (tarea 5; spec Plan 5b §5.2 puntos 3–6 y §5.12; `AlertPolicy`,
  `AppAlerts`, `AlertLedger`, `AppAlertLedger`, `AlertSweeper`). Cada fila de app guarda en `alertedKind` el tipo de
  aviso publicado (`KNOWN_MALWARE`, `HIGH_RISK` o nulo). `AlertPolicy.action(fila, confianza)` compara lo que la fila
  merece (`standing`) con esa marca: lo merece y no consta ⇒ publicar; consta y ya no lo merece ⇒ retirar (cancelar y
  dejar la marca nula); si no, nada (un aviso descartado no vuelve: descartarlo no borra la marca).
  - **Orden de escritura** (`AppScanner.write`): (1) la fila, con la marca que da `AlertPolicy.carriedMark` (un aviso
    nuevo merecido según `decide` —primera coincidencia, hash conocido nuevo, firma cambiada— la borra; nada más la
    toca; se parte de la marca guardada en ese momento, no de la leída al empezar); (2) `AppAlertSink.publish`, que
    devuelve `Published`; (3) `setAlerted` con el tipo publicado (`POSTED`) o nulo (`RETIRED`). Sin permiso
    (`NOT_PERMITTED`) o si la notificación falla (`NOTHING`) no se escribe la marca. Si el proceso muere entre (1) y
    (3), el barrido publica el aviso. Borrar: primero `retire` (se cancela el aviso), después la fila.
  - **Barrido** (`AlertSweeper.sweep(motivo)`, uno por proceso en `AppGraph.alertSweeper`, con un libro por origen:
    el de apps y, desde la tarea 17, el de archivos y cuarentena): retira lo que ya no toca y, solo si `canPost()`, publica lo
    pendiente (apps: agrupado y como una sola ejecución para el sonido, sea del tipo que sea, con el resumen desde dos; archivos: ver tarea 17)
    y escribe la marca; después cancela toda notificación propia (`AlertLedger.owns`: en apps, id `0x200000` y una
    etiqueta guardada) cuya clave no tiene fila, y las de apps que sobran sin dueño conocido (`trimStrays`; antes de publicar, `adoptStrays` reparte las que se puedan), y nunca toca las demás (filtro, resumen, otras etiquetas). Cada paso se
    contiene y se registra. Los barridos y las escrituras de la cola van de uno en uno (`AlertSweeper.exclusive`).
    Cuándo: al arrancar el proceso de la app (`EgtKorinApplication.onCreate` ⇒ `AppGraph.sweepAlerts(APP_START)`, en
    segundo plano y nunca en el proceso aislado), al empezar cada llamada de la cola (`AppScanner`, antes de abrir el
    lote, solo con el módulo activo), al conceder `POST_NOTIFICATIONS` y en `onResume` si `canPost()` pasó de falso a
    verdadero o en la primera lectura del proceso que lo encuentra permitido (`AppGraph.checkAlertPermission`, leído
    fuera del hilo principal). **Cada libro se barre solo con su módulo activo** (tarea 17, `AlertLedger.enabled`): el
    de apps con `appScanEnabled` (`GatedLedger`), el de archivos con `filesEnabled`; un ajuste que no se lee cuenta
    como apagado. Un libro apagado no se toca: no publica, no retira y no cancela huérfanos (no lee sus filas; al
    activarlo, su pasada barre). `canPost` del barrido es «puede publicar alguno de los dos canales»; cada sumidero
    mira el suyo y devuelve `NOT_PERMITTED` (sin marca) si su canal está apagado.
  - **Tras actualizar desde el esquema 2** [B2]: `MIGRATION_2_3` da por publicado lo que el esquema 2 merecía, así que
    el primer barrido no publica nada; la marca `HIGH_RISK` de una app de confianza se retira en silencio. Coste
    (B2): lo encontrado con el esquema 2 sin permiso de notificaciones no se publica al concederlo; ninguna
    versión publicada tiene el esquema 2.
  - **Esquema 4** (ronda 4 de las tareas 27+28): `MIGRATION_3_4` añade a `file_scan_results` la columna `shortReads`
    (0 en toda fila existente; el resto de columnas, igual). Una fila de la versión 3 guardada tras una lectura corta
    cuenta como nunca leída corta: se lee otra vez y se cuenta desde ahí (`MigrationTest`).
  - **Esquema 8:** `MIGRATION_7_8` añade a `file_scan_results` dos índices, el de sus grupos y el de la marca de aviso.
    No cambia ninguna fila ni ninguna columna.
  - **Esquema 9:** `MIGRATION_8_9` añade a `app_scan_results` la versión del analizador que dio los rastreadores
    (`trackersVersion`); ninguna fila la conoce, así que cada app completa se mira otra vez una vez.
  - **Esquema 10:** `MIGRATION_9_10` añade la tabla `large_file_progress`, vacía: por dónde va cada archivo grande que
    se lee por páginas (cursor, páginas, tiempo gastado y veces que la página siguiente no terminó). Se va con la fila
    de su archivo. Un archivo de más de 256 MiB guarda los hash de lo que lleva leído aunque su fila sea parcial, hasta
    10 000 (320 KB); los demás, hasta 3 000 y solo con la lista entera, como antes.
- **Una fila con un veredicto que no se leyó** (spec §5.6, §5.12; revisión T4-M3): un veredicto guardado desconocido
  se lee como `UNSCANNED` y toda escritura válida empareja `UNSCANNED` con `FAILED`; una fila `UNSCANNED` con otro
  estado (`verdictUnread`) se vuelve a analizar desde sus APK en la siguiente pasada: nunca se salta, ni se vuelve a
  emparejar desde sus hashes, ni se repuntúa. Los archivos siguen la misma regla en la tarea 16.
- **Cuarentena** (tarea 15; spec Plan 5b §5.6 y §5.12; `files/Quarantine.kt`, `QuarantineFs.kt`, `RestoreNames.kt`;
  `AppGraph.quarantine`). Cada archivo se guarda como `noBackupFilesDir/quarantine/<id>.q`, sin su extensión; el
  nombre, la carpeta, la fecha, el motivo, el SHA-256 y el tamaño están en Room (`quarantine`). Una operación a la vez
  (`Mutex`), en `Dispatchers.IO`. Cada paso pasa por `QuarantineFs` (la real, `AndroidQuarantineFs`: `Os.rename` con
  `fsync` de la carpeta, `Os.remove` también, `Os.stat`, `FileChannel.force`, `StatFs`,
  creación exclusiva con `CREATE_NEW`), para que las pruebas corten el proceso tras cualquier paso.
  - **Mover**: fila `MOVING` ⇒ si quedan menos de tamaño + 16 MiB libres, o si la copia
    dejaría el móvil por debajo del umbral de «almacenamiento bajo» de Android (5 % del volumen,
    como mucho 500 MiB; cuenta el menor de dos: lo libre ahora por encima de ese umbral, y lo que da
    `StorageManager.getAllocatableBytes`, que por sí solo suma la caché de otras apps que Android podría borrar y una
    escritura normal no borra), `NO_SPACE` ⇒ copia desde el **mismo**
    descriptor a `<id>.part` con lecturas posicionales desde 0 (`pread`; da igual dónde dejó el hash el
    desplazamiento, [S5]) ⇒ `sync` ⇒ hash de la copia = el analizado (si no, `Changed`) ⇒ `rename` a `<id>.q`, con
    `fsync` de la carpeta: si falla por lo que sea, salvo porque el sistema de archivos no sincronice carpetas
    (`EINVAL`, `ENOSYS`, `EOPNOTSUPP`), el movimiento se deshace y el original se queda ⇒ ruta:
    la identidad del descriptor (dispositivo, inodo, tamaño y fecha) debe ser la de la ruta (si no, `Changed`) y se
    borra el original. Solo se dice «movido» (`HELD`) si el borrado dijo que borró, si se sabe que el original ya no
    está o si en su ruta se han leído otros bytes. Si el borrado da un error y el archivo sigue ahí, no se movió. Si no
    se sabe (la tarjeta está fuera, o no se puede mirar), la fila se queda `MOVING` con su copia, se contesta que no se
    ha podido confirmar y lo termina el repaso de abajo. Por qué no se movió: `EROFS` ⇒ `SD_READ_ONLY`;
    `EACCES`/`EPERM` ⇒ `NO_PERMISSION`; un error que no se sabe nombrar ⇒ `OTHER`, con el texto neutro
    `files_move_failed_other`, que no dice causa. Elegido (solo si su proveedor dice que se puede borrar; si no ⇒ `PROVIDER_REFUSED_DELETE`, sin copiar
    nada): aviso guardado ⇒ `HELD` ⇒ se pide el borrado a su proveedor, y conteste lo que conteste la copia se queda.
    Todo fallo anterior al borrado del original borra `.part`, `.q` y la fila: el archivo sigue en su sitio y el
    resultado lo dice.
  - **Restaurar** (la confirmación es de la interfaz): un archivo elegido o compartido da `NeedsSaveAs` y se
    restaura con `restoreTo(id, uri)` en el documento que el usuario creó con «Guardar como»: se escribe, se
    sincroniza y se cierra (un proveedor puede confirmar solo al cerrar), se vuelve a leer y solo si todo eso va
    bien y da el hash guardado se borra `.q`; si no, sigue en la cuarentena (abajo, «Guardar como»). No entra en
    `restored_files` ni escribe fila de resultado (§5.6). Uno con ruta: hash de `.q`; la carpeta debe ser absoluta, sin `.` ni `..` y
    estar dentro del almacenamiento compartido (`StorageManager.storageVolumes` y el principal) también tras resolver
    enlaces; se recrea si falta (si no se puede ⇒ `Kept(folder_unavailable)`); nombre libre «nombre.ext», «nombre
    (restaurado).ext», «nombre (restaurado 2).ext»… hasta 999 (`files_restored_name_suffix`), siempre creado con
    creación exclusiva: nunca sobrescribe. Fila `RESTORING` con el destino **antes** de crear e identidad del creado (`fstat`
    de su descriptor: nadie mira su ruta mientras está vacío) **antes** del primer byte [S8]; copia y hash del restaurado; la fila pasa a `DELETING` con su destino (la
    restauración queda confirmada: desde ahí nada vuelve a tocar el archivo restaurado, aunque el usuario lo edite);
    `restored_files`, fila de `file_scan_results` con el
    veredicto del motivo, la fecha y tamaño del restaurado, el analizador y la lista actuales y la marca que
    merecería (`NOT_MOVED` para una coincidencia, `RISK` para un riesgo: no se publica nada) [S10]; se borran `.q` y
    la fila. Justo tras confirmarse, también en el arranque que la termina, y con la copia que una restauración a medias
    dejó fuera (la que dice su aviso), se pide a Android que ponga el archivo en su
    índice (`MediaScannerConnection.scanFile`, sin esperar; si falla no cambia nada). Un archivo que una app escribe por
    su ruta queda en ese índice como «todavía escribiéndose» y solo lo ve la app que lo escribió, así que no salía en
    las apps que listan desde ahí, aunque estuviera en su carpeta. Mover a la cuarentena no lo necesita (Android quita
    la entrada al borrar por la ruta) ni «Guardar como» (lo pide el proveedor del sistema al cerrar). Esa llamada de
    Android escribe la ruta en el registro del sistema (`logcat`), no en el de la app. El aviso dice dónde ha quedado:
    «Restaurado como «x» en: Almacenamiento interno › Download (Descargas)» (`FolderPlace`: cada carpeta limpia por su cuenta, las
    ocho últimas y «…» delante si hay más; una tarjeta se dice; el espacio de otro usuario no se dice nunca como de este).
    Motivos de `Kept`: `folder_unavailable`, `no_permission`, `names_exhausted`, `hash_mismatch` y
    `not_held` (la fila ya no está retenida), `document_not_empty` (solo «Guardar como»: el documento elegido ya tiene
    contenido o no se sabe su tamaño) y `other` (causa desconocida).
  - **Regla: la copia guardada se borra solo** (a) en la misma llamada que la restauró, si **todos** los pasos fueron
    bien (escribir, cerrar, sincronizar, una relectura entera y la escritura de la fila), (b) en un borrado que la
    persona confirmó, o (c) al terminar una fila ya guardada como `DELETING`. Si falla un paso, no hay segunda
    oportunidad: aunque después se lea entera, no se da por restaurada. Fuera, una restauración solo borra lo que
    escribió esa misma llamada, tras su propio fallo, y solo si sigue como lo dejó: mismo archivo, tamaño y fechas que
    justo después de escribir, y los bytes de `.q` (o un comienzo, si la copia se cortó). Ante la duda, se guardan los
    dos y se dice que fuera puede haber quedado una copia (`quarantine_save_as_left_behind`,
    el mismo aviso para archivos y documentos; abajo, «Los avisos se guardan»). Entre la última mirada y el borrado
    queda una ventana mínima (Linux no ofrece «borrar si no ha cambiado»). Volver a restaurar con esa copia aún ahí
    usa el nombre libre siguiente; un documento con contenido se rechaza.
  - **Sin estados a medias en el proceso vivo**: cada operación corre en `NonCancellable` (quien llama puede irse,
    la operación termina), y una excepción que no es de E/S (un fallo de Room, un error) se resuelve en el momento con
    las reglas del arranque antes de devolver un resultado o relanzarla; si la fila sigue a medias, se pasa una vez la
    recuperación entera, sin bucle. Lo que se pida después de un archivo a medias lo resuelve primero; si no se puede,
    o si eso termina una restauración anterior, la respuesta es «no se ha podido confirmar». Tras confirmarse (fila
    `DELETING`), una restauración nunca acaba en excepción: lo que queda se reintenta una vez y, si vuelve a fallar, lo
    termina el arranque siguiente; el resultado es `Restored`. Quien llama a `restoreTo` borra el documento **solo** si
    se llegó a abrir para escribir (`DocumentWrite.opened`), sigue como lo dejó la escritura (`DocumentWrite.closed`) y
    `restoreTo` devolvió un `Kept` o `NeedsSaveAs`; nunca ante una excepción.
  - **«Guardar como»** (tarea 24; `files/SaveAsRestore`, `AppGraph.saveAsRestore`): el «Restaurar» confirmado de un
    archivo elegido abre `ACTION_CREATE_DOCUMENT` con el nombre del proveedor (sin caracteres de control ni de
    dirección, entero). **El selector puede devolver un documento que ya existe** (en DocumentsUI el usuario toca un
    archivo y confirma «¿Sobrescribir?»; auditoría DNH-M3, B-7). Por eso, antes de abrirlo para escribir se consulta
    su tamaño (`OpenableColumns.SIZE`): si es mayor que 0 o no se puede saber, no se abre, el archivo sigue en la
    cuarentena y se dice (`Kept(document_not_empty)`, `quarantine_kept_document_not_empty`); el documento queda tal
    cual. Antes de empezar, el documento se apunta en un diario (`noBackupFilesDir/saveas/<id>`: URI y nombre).
    Justo antes de abrirlo para escribir, la entrada se marca `opening`, y en cuanto está abierto y se
    ha visto que sigue vacío, `written`, antes del primer byte. Cada escritura del diario se sincroniza, se
    renombra y se sincroniza la carpeta, para que la marca sobreviva a un corte de corriente. La primera llamada del
    proceso (y la pantalla de la cuarentena al abrirse y antes de cada borrado) lo repasa: fila aún `HELD` y entrada
    `written` ⇒ la restauración no se confirmó: el documento **se deja como está**, entero, a medias, editado o vacío, y
    se dice por su nombre (`quarantine_save_as_left_behind`, en plural por restauraciones), sin preguntar si aún existe
    (un proveedor no distingue «no hay» de «no lo sé»); fila `HELD` sin
    `written` (también `opening`: la apertura pudo fallar) ⇒ EgtKorin no escribió en él y se deja; fila `DELETING` o ya
    sin fila ⇒ es el archivo restaurado y se deja (Tarea 15 M-a). En el proceso vivo, la restauración que falla borra su
    documento solo si sigue como lo dejó: se compara byte a byte (60 s) y, después, el tamaño y la fecha que da el
    proveedor deben ser los de justo tras la escritura; si no, si no da fecha, si entrega menos bytes o si no contestó a
    tiempo (podría seguir escribiendo), se queda y se dice. Una sincronización solo se perdona si el descriptor no la
    admite (`EINVAL`, una tubería); cualquier otro fallo es un fallo. Solo se borra un
    documento que esta restauración llegó a abrir para escribir. Así, una restauración que para sin escribir (id no
    válido, diario no escrito, `not_held`, `hash_mismatch`, `document_not_empty`, apertura fallida) puede dejar en la
    carpeta elegida el documento vacío que creó el selector: no se puede distinguir de un documento vacío del usuario,
    y no se borra. El documento se abre con `"rw"`, que no lo vacía, y, si el
    proveedor no lo admite (`IllegalArgumentException`, `UnsupportedOperationException` o `FileNotFoundException`), con
    `"w"` y, por último, con `"wt"`. Ya abierto, se vuelve a mirar su tamaño en el descriptor: si tiene contenido, otra
    app acaba de escribir en él, y se deja como está (`document_not_empty`). Se vuelve a leer entero antes de dar nada
    por restaurado. Riesgo residual: un proveedor que solo admite un modo que vacía, o que da una tubería (sin tamaño),
    y el instante entre esa mirada y el primer byte.
    **Nunca bajo el cerrojo de la cuarentena** (revisión de la tarea 24, I1: el proveedor del documento es el de
    cualquier app que el selector ofrezca): `restoreTo` (1) bajo el cerrojo comprueba el hash de `.q` y pasa la fila
    a `RESTORING` sin destino (ninguna otra operación la toca entonces, y la recuperación de este mismo proceso la
    salta); (2) sin el cerrojo escribe y relee el documento en hilos propios (`files/BoundedCalls`, como mucho 2, con
    `CancellationSignal` y 300 s; pasado el plazo se abandona ⇒ `Kept(other)`, nunca `Restored`); (3) bajo el cerrojo
    otra vez confirma (`DELETING`) solo si se releyó entero, y si no vuelve a `HELD`. Si el proceso muere en (2), el
    arranque devuelve la fila `RESTORING` sin destino a `HELD` y el diario dice el documento, como arriba, si estaba
    marcado `written`.
    El borrado y el nombre del documento que hace `SaveAsRestore` van también por hilos propios con 30 s: un
    proveedor que no contesta se dice (`quarantine_save_as_left_behind`), no se espera.
  - **Borrar** (solo tras la confirmación): `DELETING` ⇒ `.q` ⇒ fila. No se borra (la respuesta es el fallo de siempre,
    `quarantine_delete_failed_named`, y no se pierde nada) mientras el diario de «Guardar como» tenga una entrada de ese
    archivo (`SaveAsRestore.unsettled`): sin la fila, el repaso siguiente tomaría el documento por el archivo restaurado
    y nunca lo diría. Pasa si el aviso no se pudo guardar; en cuanto se guarda, se puede borrar. La comprobación está en
    `Quarantine.delete`, así que vale para cualquiera que borre. Una entrada que no se puede leer se dice como una copia
    sin nombre y se quita: si se quedara, ese archivo no se podría borrar nunca.
  - **Los avisos se guardan** (`files/QuarantineNotices`, `noBackupFilesDir/quarantine-notices`): «puede que una
    restauración dejara una copia» y «seguía en su sitio» se escriben enteros y sincronizados (nombre temporal,
    renombrado, carpeta) **antes** de cambiar la fila (o la entrada del diario) de la que salen, y solo se quitan cuando
    la persona cierra la tarjeta, y solo lo que esa tarjeta decía (los de un documento movido, además, cuando se sabe
    que no hacen falta; más abajo). Si la app muere antes de que se lean, el proceso siguiente los dice; si
    muere entre el aviso y la fila, se dicen una vez (el mismo archivo y tipo no se repite) y, como mucho, cuando ya no
    hay nada ahí. Si no se puede guardar el aviso, la fila se queda como está y la recuperación siguiente lo intenta otra
    vez. Cada línea guarda el tipo, el nombre y una clave que ninguna tarjeta enseña (la ruta, o la URI del documento):
    solo ella dice si dos avisos son del mismo archivo, así que dos archivos del mismo nombre en dos carpetas son dos
    avisos y cerrar uno no quita el otro. Hasta 100 nombres; a partir de ahí
    solo sube el número, que se dice («…» en lugar de los nombres). Dañado, no cierra la app ni tapa la cuarentena: se
    dice lo que se puede leer, y una línea sin nombre legible se cuenta. Si el archivo está y no se puede leer, cerrar
    una tarjeta no borra nada (vuelve a salir), y el aviso siguiente lo empieza de nuevo y añade una copia sin nombre
    («…») por lo que pudiera decir. En todas las tarjetas cada nombre va entre «» y pasa por `FileTexts.messageName`.
  - **Los avisos de un documento movido** (el mismo archivo de avisos; uno por movimiento, nunca los dos):
    - `quarantine_original_maybe_left` (clave: el `id` de la fila). Se guarda **antes** de que la fila sea `HELD` y de
      preguntar al proveedor; si no se puede guardar, no se mueve nada y al proveedor no se le pregunta. Se quita si
      el proveedor contesta que borró el documento. Se queda con cualquier otra cosa: no contesta, falla, dice que no
      o dice que ese documento no existe, o la app muere antes de saberlo; la recuperación que deja `HELD` un
      documento elegido lo guarda también, una sola vez. Mientras se espera al proveedor no se enseña.
    - `quarantine_not_moved_after_close` (clave: la URI). Se guarda si no se movió nada: el proveedor dijo, antes de
      copiar, que no deja borrar el documento, el documento cambió, no se pudo guardar la copia, o la pantalla se
      cerró antes. No se guarda si la cuarentena falló con una excepción: no se sabe qué dejó. Volver a mover el mismo
      documento quita el anterior.
    - Los dos se quitan cuando su respuesta se ha visto: su tarjeta entera dentro de la ventana y la pantalla en primer
      plano, o cerrada por la persona. En la duda, se quedan. Uno que no se puede quitar del disco no lo dice este
      proceso, y sale en la escritura siguiente; tras un reinicio puede decirse una vez más.
    - Pasados los 100 nombres se guarda su clave sin el nombre, para que el número baje cuando se quitan.
    - **Limitación conocida:** si la app muere antes de que la copia esté guardada, puede no decirse nada: el documento
      no se ha tocado.
      La recuperación no conoce la URI: si termina un movimiento cortado, no quita un «no se movió» anterior del mismo
      documento, que se queda hasta que se cierra su tarjeta.
  - **El registro del dispositivo no lleva el texto de ninguna excepción.** El de `java.nio.file` es la ruta entera, y un
    proveedor escribe lo que quiere en la suya. `safeLog` es la única puerta: de una excepción, sus causas y las
    suprimidas escribe la clase, `errno`, `FsFailure` o `KorinErrorKind`, y las líneas de su pila (clase, método,
    línea). Los mensajes propios de la app no llevan nombres de archivo, rutas, URI, dominios ni nombres de apps.
    `scripts/test_log_without_exception_text.py` falla si `android.util.Log` recibe una excepción fuera de `SafeLog.kt`
    o si un mensaje lleva su texto; `SafeLogTest` y `NamesInLogTest` miran lo que se escribe. Quedan fuera las trazas
    de la compilación de depuración (`EgtKorinE2E`), que sí llevan rutas, y lo que Android escribe por su cuenta: si un
    fallo cierra la app, el sistema registra la excepción con su texto, y al restaurar, Android escribe la ruta porque
    se le pide indexar el archivo. El permiso `UPDATE_APP_OPS_STATS`, que la CI
    cuenta, lo dice la app con sus palabras cuando es lo que falta para leer la superposición de otra app.
  - **Al arrancar, al abrir la cuarentena y tras una excepción** (`EgtKorinApplication.onCreate` ⇒
    `AppGraph.recoverQuarantine()`, en segundo plano, solo en el proceso de la app y solo si existe la carpeta):
    si alguien puede estar escribiendo el original (`LookGate.mayLookAgain`), no se abre y la fila espera; `MOVING` sin
    `.q` ⇒ se borra la fila, salvo que su `.part` esté entero: si el original ya no está, es la única copia y se guarda;
    si no se sabe, espera; `.q` correcto y el original entero ⇒ se termina el borrado (si
    la carpeta de la cuarentena contesta al sincronizar; si no, la fila espera); `.q` y se
    sabe que el original no está, o en su ruta se han leído otros bytes ⇒ `HELD`; si no se sabe, la fila espera con su
    copia y no se dice que se movió. «No está» pide todo esto a la vez: su ruta es de un volumen montado ahora; el
    acceso a todos los archivos está dado, antes y después de mirar; al mirarlo, Android contesta que no existe (un
    fallo por otra causa no lo dice); su carpeta se lee entera y no tiene ese nombre, tampoco con otras mayúsculas; y
    el almacenamiento contesta al sincronizar esa carpeta. Si la carpeta tampoco existe, se sube hasta la primera que se
    lea, sin pasar de la raíz de su volumen, y una raíz vacía no vale: con la tarjeta fuera no se sabe. Mientras una
    fila espera, un archivo igual en la misma ruta no se mueve otra vez: así una fila que espera no acaba en dos
    guardadas. Un borrado sincroniza su carpeta: si el almacenamiento no contesta (`EIO`, `ENXIO`, `ENODEV`,
    `ENOTCONN`), no se da por hecho; un sistema de archivos que no sincroniza carpetas no cambia nada. Tras un
    borrado que no se da por hecho, y al arrancar, la copia se borra solo si los bytes del original se han leído en su
    sitio; por eso, si la copia no se puede leer y el original está entero, el movimiento se deshace y se dice.
    Elegido con `.q` ⇒ `HELD`, y se dice que el documento puede seguir en su app. Una `.q` que ya no da su hash se borra
    solo si el original sigue
    entero; si se sabe que no está, se queda `HELD` (puede ser lo único que queda; restaurarla dice `hash_mismatch`). `RESTORING`: **nunca
    se termina ni se toca su destino**, contenga lo que contenga; vuelve a `HELD` y se dice que puede haber quedado una
    copia, salvo si se sabe que no está (su carpeta se lee y no lo tiene) o que la restauración no llegó a escribir. No
    hace falta una pantalla: el arranque guarda el aviso y resuelve la fila. El coste, aceptado: tras un corte puede haber dos
    copias. Justo antes de borrar el original de un `MOVING` se vuelve a mirar la identidad entera (con tamaño y
    fecha): si algo escribió mientras tanto, no se borra. Un `MOVING` que se deshace
    con el original visto en su sitio, con el hash analizado, se dice (`quarantine_move_still_in_place`, en pasado:
    «Cuando lo comprobó…»). Editado, ausente o ilegible, no se dice; de un documento elegido no se pregunta a su
    proveedor, y nunca se dice que seguía en su sitio. Y
    `MoveResult.NotMoved` («sigue donde estaba») se contesta de una ruta solo si aún nombra ese archivo; si no,
    `Changed`. `DELETING` ⇒ se termina (con destino: se
    anotan `restored_files` y, si el archivo aún da su hash, su fila; nunca se toca el archivo). Un `.part` sin fila se borra; una `.q` sin
    fila no se borra nunca. Si el original se sabe que ya no está (`MOVING` sin `.q`) o la fila es `HELD` y no hay
    `.q`, el `.part` es lo único que queda: pasa a ser la `.q`, cuadre o no su hash (restaurarla dice `hash_mismatch`),
    y solo se borra si está vacío. Junto a una `.q` buena se borra; en cualquier otra duda se queda. Lo
    que no se puede leer ahora espera a la vez siguiente. Nunca toca una operación en curso: todas tienen el cerrojo, y
    un «Guardar como» que escribe sin él está apuntado (`savingAs`). Mientras una fila no listada siga ahí, la pantalla
    nunca dice que la cuarentena está vacía; si quedó a medias, dice cuántas (`quarantine_unfinished`), y no lo dice de
    una operación en curso. Un movimiento que el repaso no puede terminar, porque no se sabe si el original sigue en su
    sitio, sale debajo con su nombre y dos botones, cada uno con su confirmación: «Quedarme la copia» (`keepStuck`: la
    fila pasa a `HELD`) y «Borrar» (`deleteStuck`: se borra la copia, con el aviso de que puede ser la única; un archivo
    de la lista de stalkerware pide además el aviso de siempre). Ninguno borra
    el original, tampoco si entonces se ve en su sitio: la copia se guarda o se borra como se pidió, y si se borró se
    dice que el original sigue ahí. Si otra app lo está escribiendo, ni se mira. Solo si entonces se sabe que ya no
    está, «Borrar» no borra: la copia puede ser la única, y se dice. Cuando el repaso
    termina un movimiento, se retiran el resultado de esa ruta con ese hash y su aviso de «no se pudo mover». Una fila
    `HELD` cuya copia ya no está no ofrece «Restaurar», solo «Borrar», y lo dice. Lo mismo una cuya copia se ha
    leído y no es el archivo que se iba a mover (cortada o dañada, `Quarantine.damaged`): se conserva, y se dice que así
    no se puede restaurar. Cada copia se lee entera una vez por proceso, aparte; la que no se pudo leer no se llama
    dañada. Un corte entre crear el destino y guardar su identidad deja un archivo **vacío** que nadie
    borra, y se dice (aceptado, [S8]).
- **«Analizar archivo» y «Compartir con EgtKorin»** (tarea 24; spec Plan 5b §5.8; `files/PickedScans`,
  `ui/files/ShareActivity`, `PickedResultScreen`): el selector del sistema (`ACTION_OPEN_DOCUMENT`, `*/*`, varios) y
  la actividad de compartir, sin ningún permiso de almacenamiento. Resultados de una sola vez, solo en memoria: no
  se guardan en `file_scan_results`, no cuentan para el escudo y nada se mueve solo. Como mucho 20 por vez; cada
  archivo tiene 330 s de abrir a veredicto (copia de tubería, hash y análisis); pasado eso, o ante cualquier fallo
  del proveedor, «No se pudo analizar». «Mover a cuarentena» solo para una coincidencia o un riesgo con hash cuyo
  documento es de un `DocumentsProvider` con `FLAG_SUPPORTS_DELETE` en `FLAGS`; se abre y se hashea otra vez y solo
  se mueve si sigue siendo el analizado (coincidencia ⇒ `KNOWN_MALWARE`, marcada como ya avisada porque la movió el
  usuario; riesgo ⇒ `RISK_BY_USER`). Si no, la pantalla dice que se borre desde la app de origen.
- **Una lista de hashes antigua en las pantallas de archivos y de apps** (`ListsAge`, `FileTexts.verdictTexts`,
  `WhileVisible`). Un archivo guardado que no se ha comparado con la lista instalada ya no dice «Sin coincidencias»
  (`FileTexts.notRematched`). Tampoco lo dice si la lista con la que se comparó es antigua: tiene más de 7 días, está
  fechada más de 48 h por delante del reloj o no se sabe su fecha, el mismo umbral que en el resto de la app. Se mira al
  volver a la pantalla y cada minuto mientras se ve.
  - **Cambia el título** en un archivo elegido o compartido y en la ficha de un archivo: un análisis completo sin
    coincidencias pasa a «Análisis parcial», y en el sitio de su nota va la línea de listas antiguas
    (`check_lists_old`). Un APK conserva su nivel y sus motivos. «Riesgo» y un análisis ya parcial conservan lo que
    dicen, con esa línea debajo. En la pestaña Archivos, la línea va en el sitio de «Sin coincidencias en lo analizado»
    del último análisis completo.
  - **Solo se añade la línea**, una vez, en los resultados de archivos (justo antes de la cuenta), en la lista de apps
    (arriba) y en la ficha de una app (no en una coincidencia ni en un análisis fallido, salvo que la antigua sea la
    lista de apps espía, que la ficha y la lista de apps dicen con la misma línea). El nivel de
    una app no cambia: sale de lo que la app declara, no de la lista.
  - **Sin lista, o comparada con otra** (`AppsListGap`): si no hay instalada una lista de hashes, o si la app se comparó
    con una que no es la instalada, lo dicen la ficha de la app (bajo el nivel, que no cambia) y la lista de apps (una
    vez, arriba), con las mismas frases que el escudo.
  - **No cambia nunca:** «Coincide con malware conocido», «Riesgo», «No se pudo analizar» y «Leído vacío» conservan su
    título. Los botones, los avisos, la cola, las filas guardadas, el escudo y `protects` no saben de esto; el escudo
    tiene su propia línea para la edad de las listas.
  - Un archivo elegido o compartido se juzga por la fecha de la lista que había al empezar su tanda; si al terminar hay
    otra, manda la más antigua y la tarjeta no pone fecha de lista. Una vez antigua, esa tanda lo es hasta que empieza
    otra, aunque el reloj vuelva atrás. Si no había ninguna lista, queda solo el texto que ya lo dice.
  - **Límite:** la cuenta de archivos sin coincidencias de los resultados se queda como está, con la línea al lado.
- **Lo que «Sin coincidencias» de un archivo no alcanza, dicho donde sale.** Que no haya coincidencias no quiere decir
  que EgtKorin haya mirado todo lo que el archivo guarda. Por eso las dos notas de un resultado completo
  sin coincidencias (`files_no_match_note` y, en un APK con motivos, `files_no_match_apk_note`) acaban diciendo que, si
  guarda otros archivos en un formato que EgtKorin no conoce, no los ha mirado. Tras un análisis completo, la pestaña
  Archivos nunca dice la palabra sola, sino «Sin coincidencias en lo analizado», y `files_honest_limit` dice que tener
  archivos así, o de los formatos que solo se comparan por su hash, no cambia por sí solo el estado del escudo.
- **JavaScript en un PDF y macros en un documento son corrientes en archivos legítimos.** Bajo «Motivos», una nota por
  cada una (`files_reasons_pdf_note`, `files_reasons_macro_note`), una sola vez aunque el motivo se repita, lo dice y da
  el consejo de no abrirlo ni activarlas si no se esperaba el archivo. No sale en «Coincide con malware conocido»:
  ahí nada debe quitarle peso al resultado.
- **Lo que se dice de un archivo lleva su nombre y nunca sale dentro de la tarjeta de otro** (`PickedResultViewModel`,
  `FileDetailViewModel`, `QuarantineViewModel`, `MoveMessages`; textos del dictamen de 2026-12-24). El nombre se toma al
  pedir la acción y pasa por una sola función, `FileTexts.messageName`: sin controles, marcas de dirección ni caracteres
  que no se ven, sin marcas combinables al principio, con las comillas y lo que se les parece (también `>>`) cambiadas
  por `'`, cortado por el medio (se ve la extensión) y con la dirección aislada. Cada lista de
  resultados lleva el número de su tanda; una tanda nueva quita en el acto las tarjetas de la anterior. En la ficha, el
  mensaje va con la fila (hash, tamaño, fecha, inodo) por la que se pidió. Si la respuesta llega con otro archivo en
  pantalla, o el usuario pasa a otro sin cerrar el mensaje, se dice aparte, bajo «Sobre un archivo que pediste mover
  antes». En la cuarentena cada mensaje nombra su archivo, también si se abrió el aviso de otro. Para que no se
  amontonen (`saying`, en `MoveMessages`), de lo que salió bien (borrado, restaurado, movido) se queda solo lo último;
  un fallo, un «no se ha podido confirmar» o un movido que puede seguir también en su app de origen se quedan, uno por
  archivo, hasta que el usuario los cierra o el mismo archivo tiene otra respuesta: lo que sale bien con un archivo
  nunca quita el fallo de otro. El archivo se distingue por su fila, o por su documento y su contenido, no por su
  nombre. Un «está en la cuarentena» desaparece en cuanto su fila deja de estar `HELD` (`HeldFiles`): en la ficha, en
  los mensajes tardíos y en la tarjeta de un archivo elegido. Se quedan también
  al girar el móvil, pero no si el proceso muere: solo están en memoria. Si no se sabe qué pasó (una excepción al
  mover, borrar o restaurar, también con «Guardar como», o `moveByUser` sin respuesta), el texto dice que no se ha
  podido confirmar, no que el archivo siga donde estaba o en la cuarentena.
- **`ForeignProviders`: la única puerta al proveedor de otra app** (`files/ForeignProviders`). Android mata a todo
  proceso que tiene una referencia **estable** a un proveedor cuyo proceso muere, y las llamadas de `ContentResolver`
  la toman (un descriptor y un cursor la guardan hasta que se cierran): el proceso principal, con el filtro DNS dentro,
  caería con cualquier app que muriera mientras se lee su documento. Por eso toda llamada (consultar, abrir para leer o
  para escribir, borrar) va por un cliente **inestable** (`acquireUnstableContentProviderClient`), y un proveedor que
  muere, que no está o que no da nada es un fallo como cualquier otro (`IOException`), con los textos de siempre. No se
  le vuelve a preguntar por otro camino. El cliente vive lo que vive lo que dio, y se cierra una sola vez, después de
  cerrar el descriptor o el cursor, también si la llamada falla, se cancela o se abandona. Un trozo de archivo se rechaza y se
  cierra: el que tiene una longitud conocida, como hace Android, y además el que empieza en un desplazamiento. `ForeignProvidersGuardTest` lee el
  código de la app y falla si algo llama a un proveedor por otro sitio; una excepción es una línea exacta con su motivo.
- **`ProviderGate`: el proveedor de otra app nunca bloquea nada de la app** (tarea 24, revisión I1 e I2;
  `files/ProviderGate`). Toda llamada al proveedor de un documento elegido o compartido (`query` del nombre, el tamaño
  y `FLAGS`, la apertura, la lectura y el borrado, cada una por `ForeignProviders`) va por esta clase, una sola para
  todo el proceso: en sus propios hilos (como mucho 4, nunca `Dispatchers.IO`), con plazo y `CancellationSignal`.
  Pasado el plazo la llamada se abandona (se cancela la señal y se cierra el descriptor; lo que devuelva luego se
  cierra y se borra) y el archivo queda «No se pudo analizar» (`unreadable`), nunca «Sin coincidencias». Con todos los
  hilos ocupados por proveedores que no contestan, una llamada nueva se rechaza en el acto. Como mucho 2 archivos
  elegidos o compartidos se analizan o se mueven a la vez en todo el proceso (los demás esperan su turno sin hilo);
  cada documento se copia primero a `cacheDir/picked` (como mucho 256 MiB; menos de lo que declaró es
  `unreadable`; uno mayor no se copia: «Un archivo grande elegido o compartido», más abajo) y todas las copias juntas no pasan de 512 MiB. El motor y la cuarentena solo leen esa copia. «Mover a
  cuarentena»: la cuarentena guarda la copia privada (`Quarantine.move` rechaza un documento elegido sin copia
  privada), y **después, fuera de su cerrojo**, se pide al proveedor que borre el documento (30 s). **Qué cuenta como
  borrado:** solo una respuesta. EgtKorin manda la misma llamada que `DocumentsContract.deleteDocument` y mira lo que
  ese método no dice: si el proveedor contestó algo. Una respuesta vacía (`null`), un error, «ese documento no
  existe», la muerte del proveedor o el plazo pasado son «no se sabe» (`Deletion.UNKNOWN`): la copia se queda en la
  cuarentena, su aviso también, y la pantalla dice que se borre desde su app. No se le vuelve a preguntar si el
  documento sigue ahí. **Antes de pedirlo se mira otra vez:** el tamaño y la fecha de modificación se leen antes de
  abrir el documento para esta copia y otra vez justo antes del borrado, en su mismo plazo. Si un valor que se dio es
  ahora otro o ya no se da, o si no se pudieron leer, el borrado no se pide: lo que hay ahora puede no ser lo que se
  guardó, y queda como «no se sabe». Un valor que el proveedor nunca dio no dice nada. Una copia guardada solo sale de
  la cuarentena porque la persona la borra, o por una restauración leída de vuelta entera; nunca por lo que diga otra
  app. `PROVIDER_REFUSED_DELETE` es solo para el proveedor que, antes de copiar nada, dice que no deja borrar. Si la
  cuarentena falla al guardar la copia, se dice que no se ha podido confirmar, nunca que el documento sobra (puede ser
  el único). Si la pantalla se cierra antes de que la cuarentena empiece a guardar la copia, no se mueve nada; desde
  ese momento se sigue hasta el final, con los mismos plazos (`Quarantine.moveAnswered`, `PickedScans.finish`): el
  documento no se queda en su app solo porque nadie espere la respuesta. Entonces, si el documento se borró, el
  archivo está en la lista de la cuarentena y, si era una coincidencia, se le quita la marca de avisado para que lo
  diga su aviso de «movida a la cuarentena». Lo que nadie llegó a ver (el original que puede seguir en su app, o el
  archivo que no se movió) lo dice la cuarentena: arriba, «Los avisos de un documento movido». Un proveedor colgado
  nunca retiene el cerrojo de la cuarentena ni la cola de capturas automáticas.
  **Una llamada abandonada sigue dentro del proveedor** y puede cambiar el documento cuando ya nadie la espera.
  `ForeignProviders` recuerda los documentos que tienen dentro una escritura o un borrado, desde que la llamada entra
  hasta que vuelve, deje quien deje de esperarla (`inside`; el mismo documento por su URI o por la de una carpeta es
  uno). Mientras haya una, «Guardar como» no escribe en ese documento (`Kept(other)`, antes de apuntarlo en el diario:
  la copia sigue en la cuarentena) y ese documento no se mueve (`NotMoved(OTHER)`, antes de copiarlo). Cuando vuelve,
  las dos cosas se pueden hacer otra vez.
  **Límite con el proveedor de otra app:** EgtKorin se fía de lo que contesta ese proveedor sobre su documento.
- **Motor de archivos** (tarea 14; `files/NativeFileScanEngine`, `FileVerdicts`): la copia a `cacheDir` de un
  documento elegido que llega como tubería espera los datos con `poll` en tramos cortos, se para al cancelar y cuando
  el proveedor pasa 120 s sin mandar nada (plazo de inactividad, que vuelve a empezar con cada bloque leído: un
  proveedor colgado da `IOException`, «No se pudo analizar»; uno lento que sigue mandando se copia entero; Tarea 16),
  y al final pide `checkError()`: un proveedor que murió o cerró con error tampoco deja una copia cortada. Un error de
  `poll` que no es `EINTR` es una `IOException`, nunca una espera en bucle. Si el documento
  no da los bytes que declaró su proveedor o si el proveedor falla, la copia falla y el archivo ni
  se hashea ni se analiza: «No se pudo analizar» (`unreadable`). Un archivo del almacenamiento de más de 256 MiB, que
  la app abre ella misma por su ruta, se hashea entero y espera su turno para leerse por páginas («Archivos grandes»,
  más abajo). **Sin tamaño declarado (CRY-021, Tarea 29):** un
  proveedor que entrega una tubería no fiable (sin `createReliablePipe`), no declara su tamaño
  (`OpenableColumns.SIZE`) y se corta antes de tiempo no se puede distinguir de un archivo completo. Por eso
  `ProviderGate.stage` solo da la copia por entera con un tamaño declarado (y entonces el corte se detecta y se
  rechaza) o con un descriptor que es un archivo normal cuyo tamaño de `fstat` es el de la copia; si no,
  `StagedDocument.sizeConfirmed` es falso y `FileVerdicts.decide` añade `size_unconfirmed`: «Análisis parcial» («No se
  pudo comprobar que el archivo llegó entero»), nunca «Sin coincidencias» completo. Una coincidencia de hash sigue
  valiendo: lo leído es exactamente malware conocido.
  **Riesgo residual (CRY-021):** el resultado habla del contenido en el momento de la lectura, no del archivo final.
  Está aceptado: no hay forma de saber si un archivo normal «ha terminado», y un archivo que crece vuelve a
  analizarse cuando su tamaño o su fecha cambian.
- **Cola de archivos** (tarea 16; `files/FileScanQueue`, `AppGraph.fileQueue`): un archivo a la vez, con un
  `Mutex`; con el módulo apagado (`Settings.filesEnabled`, que llega a `false`) o sin «Acceso a todos los archivos»
  (`StorageAccessMonitor.check()` al empezar cada llamada; un estado desconocido nunca cuenta como concedido) no
  toca nada. Por archivo: abrir ⇒ hash ⇒ fila `HASHED` **guardada** (con los motivos del paso 1: si la regla del
  nombre no corrió, `engine_unavailable`) ⇒ análisis ⇒ `FileVerdicts.decide` ⇒ fila final ⇒ una coincidencia cuya
  ruta y hash no restauró el usuario va a `Quarantine.move`. Una llamada parada porque se liberó el analizador
  (`analyzer_unavailable`, el «Pausar» de la cola de apps) se **devuelve a la cola** una vez al final de la pasada y,
  si sigue sin analizador, queda `HASHED` para la siguiente pasada; nunca se guarda como «No se pudo analizar» (una
  coincidencia no espera: su hash es el veredicto y se mueve). La cola no libera el analizador al quedarse
  inactiva (pararía una llamada de la cola de apps); sí suelta el contexto del motor (`releaseContext`). `offer`
  acepta hasta 10 000 rutas pendientes y las analiza en pasadas en segundo plano. Al llegar una lista nueva,
  `rematchStored()` compara los hashes guardados sin leer los archivos y vuelve a hashear cada coincidencia nueva
  antes de moverla. Cada pasada es un `FileAlerts.batch` (solo suena el primer aviso de riesgo) y barre los avisos al
  empezar (`AppGraph.alertSweeper`).
- **Avisos de archivos** (tarea 17; spec Plan 5b §5.7, §5.2; `files/FileAlerts`, `FileAlertLedger`, `FileIntents`,
  `FileActionReceiver`). Canal `file_alerts` («Avisos de archivos», importancia alta, privado en la pantalla de
  bloqueo con la versión pública `files_alert_public`), id `0x210000`, resumen `0x210001`, grupo `file_alerts_risk`.
  Etiqueta por aviso: `q:<id>` (fila de cuarentena) o, para una fila de archivo, 128 bits al azar que se guardan con su
  ruta en preferencias privadas (`FileAlertTags`, fuera de copias y traspasos) hasta que el aviso se retira. El tipo es `FileAlertKind` (tarea 16), que es también la marca `alertedKind`:
  - `MOVED` (fila `HELD` de una coincidencia): con sonido, nunca agrupado; «Restaurar», «Borrar» y «Ver detalles».
  - `NOT_MOVED` (coincidencia con `moveFailure`): con sonido, nunca agrupado, con su motivo (`files_not_moved_*`;
    `MoveFailure.OTHER` ⇒ `files_move_failed_other`, que no nombra causa); «Ver detalles».
  - `RISK` y `STALKERWARE_LIST`: agrupados; en un mismo `batch` solo suena el primero; resumen silencioso desde dos
    (`<plurals>` `files_alert_risk_summary`). **Todos son iguales, sea cual sea el archivo y lo que se encontró**:
    «Aviso de EgtKorin sobre un archivo», «Abre EgtKorin para ver los detalles.» y solo «Ver detalles». «Mover a
    cuarentena» está en la ficha del archivo, para cualquier riesgo con hash.
    No todo riesgo se notifica; todos se ven en la pantalla.
  - En las coincidencias con malware conocido, nombre con `DisplayText.clean(…, 40)` (movido a `text/` en esta tarea: lo usan apps, archivos y la interfaz) y la
    carpeta (último segmento, limpio) como subtexto; nunca la ruta completa.
  - **Ningún intent hace una acción de cuarentena** [N15]: «Restaurar», «Borrar» y «Ver detalles» llevan a
    `MainActivity` (exportada) intents explícitos e inmutables, distintos por `data` (`egtkorin-file:<etiqueta>`) y
    acción, que solo **abren una pantalla** (`FileRequestHandler` ⇒ `AppGraph.fileScreenRequests`, que navega la
    tarea 23): un id que no es UUID, que no coincide con su `data` o que no nombra una fila `HELD` abre la lista de la
    cuarentena y no dice nada de lo que existe. Los del aviso de un archivo, riesgo o coincidencia, llevan su etiqueta
    y el número al azar de su envío, nunca el archivo; una etiqueta desconocida, o de un archivo sin fila guardada, abre
    la lista de archivos. Restaurar y borrar
    solo ocurren con un toque dentro de la app. Todas las acciones piden desbloquear (`setAuthenticationRequired`).
  - `FileActionReceiver` (`exported="false"`) solo recibe que un aviso se descartó; ignora cualquier otra acción.
  - **Avisos de una versión anterior** (`FileAlertLedger.replaceOld`): al arrancar, también con el módulo apagado, y en
    cada barrido, cada uno se cambia en silencio por uno de ahora, o se retira si su archivo ya no lo merece. Su marca
    se borra antes y vuelve cuando el sistema lista el nuevo. Uno cuyo registro se perdió abre la lista de archivos;
    quedan como mucho tantos como archivos con marca y sin aviso conocido (`trimStrays`). Los de coincidencias no
    movidas se cuentan aparte: si sobran, se retiran todos y cada archivo que queda vuelve a avisar una vez.
  - **Libro** (`FileAlertLedger`, gobernado por `filesEnabled`): marcas de `file_scan_results` y de las filas `HELD`
    de la cuarentena. Nunca da por pendiente una ruta restaurada con ese hash (`restored_files`, [S10]; la misma ruta
    con otro contenido sí avisa) ni un movimiento pendiente (coincidencia sin `moveFailure`, [S9]). Las marcas que la
    restauración escribe (`NOT_MOVED`, `RISK`, tarea 15) son nombres de `FileAlertKind` (prueba).
- **La tabla de archivos, por partes** (`data/FileRowGroup.kt`). Ni una pasada sin nada nuevo, ni un barrido de avisos,
  ni una pantalla leen `file_scan_results` entera. La base de datos cuenta las filas por grupos: las que
  tienen el mismo veredicto, estado, motivos, razones de APK, versión del analizador y lista. Son unas pocas decenas
  aunque haya 200 000 archivos. Lo que significa cada grupo lo deciden las mismas reglas de Kotlin que una fila
  (`FileLimits`, `FileTexts`, `FileScanRules`), sobre una fila que lo representa: no hay otra definición de «protegido»
  en SQL.
  - **Inicio y tarjeta de archivos** (`filesModule`): solo los grupos, con cuántas filas de cada uno están en los
    volúmenes presentes. Al momento y después, como mucho, una vez por segundo (`groupsForScreen`); lo último que se
    escribe siempre se cuenta. El final de un escaneo completo se dice con un recuento hecho después de leerlo, nunca
    con el de antes.
  - **Lista de resultados** (`FilesViewModel`): de los grupos sin nada que decir, el número; de los demás, sus filas, en
    páginas de 500 por ruta. Si un grupo tiene menos filas de las que contó, se cuenta y se lee otra vez, una sola.
    En memoria queda de cada una lo que la lista enseña. Una lista con muchos archivos que
    decir sigue creciendo con ellos, no con la tabla.
  - **Cola** (`retryStored`): solo mira las filas de los grupos que pueden tener algo pendiente
    (`FileScanRules.mayBeDue`), y de cada fila decide la regla de siempre. Con una lista nueva, de las dos que hay, las
    filas por comparar se leen en páginas de 500 por ruta (`eachPage`): todas se comparan y nunca hay más en memoria.
    Un archivo por retomar se vuelve a leer de la tabla cuando le toca: mientras tanto solo se guarda su ruta.
  - **Filas de archivos que ya no están** (`FullScanRunner.forget`, `RecoveryScan.forget`): también por páginas, y se
    olvidan página a página.
  - **Solo cambió el analizador:** un archivo que su identidad da por igual conserva su hash, que se compara con la
    lista sin leerlo, y solo se repite su análisis (`FileScanEngine.hashKept`). Ante cualquier duda (otra identidad,
    almacenamiento no emulado, sin lista) se lee entero, como siempre.
  - **Pasada adelantada** (`FullScanCatchUp`): si queda algo de otra versión del analizador lo dicen los grupos, y solo
    se cuentan mientras ninguna pasada haya acabado con la de ahora.
  - **Avisos** (`FileAlertLedger`): las filas con marca y las de un veredicto que avisa, por índice, y si tienen fila las
    rutas con aviso propio.
  - `FileRowGroupTest` compara, con filas al azar, el estado y la lista con los que salen de leer todas las filas.
    `FileTableCostTest` exige que las filas que recibe cada parte no crezcan con la tabla; con
    `EGTKORIN_TABLE_ROWS=50000,200000` mide tablas grandes.
- **Vigilancia** (tarea 18; spec Plan 5b §5.4, §5.6; `files/WatchedFolders`, `FileWatcher`, `DownloadsObserver`,
  `Debouncer`, `RecoveryScan`). Las piezas existen y están probadas; arrancarlas en el servicio es de la tarea 19.
  - **Qué se vigila:** `Download` del almacenamiento principal, dos niveles de subcarpetas, y estas carpetas cuando
    existen, sin subcarpetas (`WatchedFolders.MESSAGING`): se vigilan por su ruta,
    como cualquier carpeta que existe, y ningún texto promete nada sobre dónde guarda una app (la pantalla lista las
    carpetas vigiladas por su ruta). Fuentes leídas el 2026-12-11:
    - Telegram (DrKLO/Telegram, commit `4a0740d`, `MediaController.saveFile`): desde Android 11 guarda lo que
      descarga en su carpeta de `Android/data` (ilegible para otras apps); «Guardar en descargas» lo copia a
      `Download/Telegram`, que `Download` ya cubre. Su carpeta pública de `Android/media` solo tiene imágenes y vídeo.
    - Signal (signalapp/Signal-Android, commit `ad9eb06`, `SaveAttachmentUtil`): «Guardar» deja los documentos en
      `Download/Signal`, ya cubierto.
    - Sin fuente primaria (se vigilan si existen; la **lista manual** conserva una fila para confirmar dónde guardan
      las apps reales): `Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents`,
      `WhatsApp/Media/WhatsApp Documents`, `Telegram/Telegram Documents`,
      `Android/media/org.telegram.messenger/Telegram/Telegram Documents` y
      `Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents`.
  - **`FileWatcher`:** un `FileObserver` por carpeta (`CLOSE_WRITE`, `MOVED_TO`, `CREATE`; `CREATE` y `MOVED_TO` de
    una carpeta la añaden dentro de la profundidad, y los archivos de una carpeta movida dentro se pasan a la cola).
    Como mucho 64 carpetas: el resto, y las que el sistema no deja vigilar, van a `WatchCoverage.overflow` (revisión
    cada 15 min). Recibe además el `StorageAccess` (desvío del plan): sin acceso concedido, o ilegible, no vigila nada;
    la tarea 19 lo arranca y lo para con `StorageAccessMonitor.check()` (acceso retirado: se para sin aviso). Las
    retrollamadas fallidas se registran, no paran nada y cuentan como pérdida.
    Lo que la vigilancia no pudo saber nunca es «Tiempo real». En cada recorrido se comprueba, con la tabla del núcleo,
    que las carpetas vigiladas lo siguen estando: si esa tabla (o uno de los descriptores de inotify) no se puede leer
    tampoco al segundo intento, la vigilancia no es completa hasta que un recorrido la lea; no pide una recuperación, y
    se vuelve a intentar en el de 15 min. Un fallo de un recorrido entero, o al tratar un evento, una carpeta nueva, un
    paso aplazado o la entrega de un archivo cuenta como pérdida y pide una recuperación, como mucho una cada 15 min (reloj monótono): si falla
    otra vez dentro de ese tiempo, la recuperación queda debida, la vigilancia no es completa, y la pide el primer
    recorrido que llega después. Si el evento falló antes de llegar a `LookGate`, los nombres de esa carpeta que se
    tenían por no escritos dejan de estarlo: la vigilancia no es completa hasta que la revisión de 15 min los mira.
    Desbordamiento de la cola de inotify (revisión NR-2): `IN_Q_OVERFLOW` no llega a ningún `FileObserver`. Una
    ráfaga larga de eventos cuenta como pérdida y pide una revisión de recuperación. Una racha falsa solo cuesta una
    revisión.
    Pérdidas posibles (W1 y W2): la ráfaga de inotify, un fallo de los de arriba, el tope del antirrebote, una
    oferta que la cola rechaza, una espera del antirrebote que termina sin sello (solo es «borrado», y no cuenta, si
    el kernel avisó `DELETE` o `MOVED_FROM` de ese nombre después de su último `CREATE`, `CLOSE_WRITE` o `MOVED_TO`;
    nada se consulta para saberlo), un archivo de una carpeta movida dentro que no se pudo pasar a la cola, una carpeta vigilada
    por primera vez o perdida, y el arranque de la vigilancia (traspaso, servicio matado). Se cuentan en un solo sitio
    (`FileWatchHost.losses`): con una pendiente, la vigilancia va «con retraso» y no es completa (no es «Tiempo real»)
    hasta que termina una revisión de recuperación **empezada después de la última pérdida** sin nada rechazado, sin
    fallar y sin nada sin leer (una carpeta que no se pudo listar, o una entrada que no se pudo sellar y que, leída sin
    seguir enlaces, es un archivo, una carpeta o de tipo desconocido). Un recorrido de carpetas no la borra. Mientras
    una revisión debe repetirse, espera al menos el tiempo de calma entre pasadas. La revisión de 15 min tampoco se
    anota como hecha si su recuperación no pudo leerlo todo.
    Cuándo se mira un nombre (`files/LookGate`): EgtKorin no consulta (`lookup`, `stat`) un archivo de otra app entre su creación y su primera
    escritura, porque en las pruebas, tras una consulta así, el tamaño leído a través del montaje podía no coincidir
    con el del disco. Por eso un evento no mira nada (`IN_ISDIR` dice si es carpeta). En una carpeta vigilada deciden
    los avisos del núcleo: un archivo con su `CREATE` oído y sin `MODIFY` ni cierre desde entonces está vacío según el
    núcleo y nadie lo mira (ni la vigilancia, ni un recorrido, ni una recuperación, ni la revisión de 15 min) hasta un
    evento sobre él; con un `MODIFY` oído, la primera mirada llega X = 3 s después del último, o en el cierre; un
    `CLOSE_WRITE` o `MOVED_TO` lleva siempre a una mirada tras el antirrebote. Un recorrido (vigilancia, recuperación,
    análisis completo) no mira los nombres de una carpeta cambiada hace menos de X, ni de una en la que EgtKorin oyó un
    evento hace menos de X: espera. Un archivo leído vacío y aún abierto, sea por la vigilancia o por una
    recuperación, queda anotado y nada lo vuelve a mirar (ni los recorridos de la vigilancia, ni las recuperaciones, ni el análisis completo) hasta un evento
    sobre él o la revisión de 15 min, que es la única que lo ofrece; mientras alguno esté así, la vigilancia cuenta como
    atrasada (los textos de «pendientes», no «Tiempo real»), y deja de estarlo con un evento sobre él o cuando la
    revisión de 15 min lo lee con bytes (si sigue vacío, sigue atrasada). Se anotan como mucho 4 096 nombres; el
    más antiguo se olvida y se mira como cualquier otro. Cada entrada se mira una sola vez por paso (tipo y sello de un
    mismo `lstat`; el recorrido que inicia la vigilancia no vuelve a mirar al relistar lo que ya miró). El rastro
    de depuración y las pruebas siguen la misma regla. EgtKorin evita mirar un archivo que otra app aún está
    escribiendo, pero no siempre puede saberlo. Para el titular, dicho por su efecto: **una descarga o una copia de
    otra app puede verse vacía en todas las apps hasta reiniciar el móvil; hay que reiniciar antes de borrarla,
    subirla o compartirla.** El mecanismo no está probado. Son los límites declarados 2, 3, 8, 9 y 10
    («Límites declarados del Plan 5b», más abajo).
    Una lectura de 0 bytes nunca es un resultado (P-1). A través del montaje EgtKorin
    no distingue un archivo vacío de uno que Android entrega vacío aunque tenga contenido, y lo que la vigilancia oyó
    (`LookGate`) vive solo en memoria: un proceso nuevo no ha oído nada. Por eso hay un suelo que no depende de lo
    oído, **regla A**: una lectura de 0 bytes nunca da «Sin coincidencias», en ningún proceso y por ningún camino
    (`FileVerdicts.decide` añade `read_empty`, también para un archivo elegido o compartido). Si se oyó un `MODIFY`
    o un movimiento, es la fila de fallo («No se pudo analizar», retiene el módulo); si no, es la fila
    neutra, con el límite declarado `read_empty`: no retiene el módulo, no avisa y no respalda ningún positivo
    (`FileLimits.declaredOnly` sí, `FileLimits.backsPositive` no). Cómo se muestra
    (`FileLimits.readEmpty`): nunca entre los fallos y nunca con el título «Análisis parcial». Su título es «Leído
    vacío» y su texto pide una sola cosa, y solo si el archivo debería tener contenido («EgtKorin leyó este archivo
    vacío (0 bytes), así que no pudo analizar nada de él y no sabe nada de su contenido. Si debería tener contenido,
    reinicia el móvil antes de borrarlo, subirlo o compartirlo.»; adenda F4 del abogado, I-1, cambiada por él el
    2026-12-26: antes decía que no había que hacer nada, y con ese consejo alguien podía borrar un archivo que sigue
    entero); también es verdad en una fila de fallo, y nada en EgtKorin sugiere borrarlo. La pestaña Archivos lo dice
    también de un archivo que se ve vacío en otra app, en una tarjeta propia tras `files_pdf_limit`
    (`files_shown_empty`). En los resultados no está entre las filas
    listadas: una sola línea contada («N archivos leídos vacíos»), la última, abre y cierra su lista en el sitio (su
    flecha apunta abajo o arriba, sin «›»; TalkBack oye «Lista abierta» o «Lista cerrada» y puede abrirla o cerrarla);
    en la ficha y en un archivo elegido o compartido el texto va bajo el título, no bajo «Lo que no se pudo ver». No
    cuenta en `partial` sino en `readEmpty`, y mientras haya alguno guardado la tarjeta los cuenta en la línea
    del último análisis completo: «Sin coincidencias en lo analizado · N archivos leídos vacíos». Una lectura
    vacía junto a otro código de fallo es ese fallo («Análisis parcial», retiene el módulo). **Regla B**: una lectura vacía nunca
    sustituye a una fila que sabe más que una lectura vacía. Una fila sin mala noticia cede a la fila neutra en tres
    casos, y solo en esos (`FileScanQueue.emptyReadKeeps`, `FileScanRules.yieldsToEmptyRead`): (1) su hash es el de
    la lectura vacía (es ella misma solo el registro de una lectura vacía: un análisis cortado, el analizador ausente
    o muerto sobre un archivo vacío); (2) la puerta responde del nombre (`LookGate.vouchesNew`: oyó su `CREATE`, nada
    escrito ni movido dentro desde entonces, ninguna lectura con bytes, sin hueco y sin ser un nombre dudoso; un
    nombre que la revisión de 15 min dio por vacío tras un hueco no cuenta hasta que se oiga un `CREATE` nuevo): es
    un archivo nuevo, del que la fila vieja no habla; (3) la fila se guardó antes de este arranque del teléfono
    (`BootTime`): una vista atrasada del montaje no sobrevive a un reinicio. Los tres pasan de alarma a fila neutra,
    nunca a un positivo. Una mala noticia se queda siempre. En otro caso la fila se queda hasta una lectura con bytes o
    un listado que pruebe que el nombre ya no está; un `DELETE` oído no quita ninguna fila por sí solo. Lo que queda:
    un archivo escrito y luego dejado vacío de verdad conserva «No se pudo analizar», y el módulo parcial,
    hasta que tenga contenido, se borre o el teléfono se reinicie.
    **Límite declarado 13 — Cambia la hora del móvil** (caso 3; lista completa en «Límites declarados del Plan 5b»,
    más abajo): si cambia la hora del móvil, un archivo leído vacío marcado «No se pudo analizar» puede pasar a
    «Leído vacío», o conservar la marca más tiempo. Nunca se da un positivo. Aceptado por el titular el 2026-12-19
    («Aceptar»), para la V1 (queda escrito en la documentación). Sin condición; el Plan 6 puede guardar un número de
    arranque que no dependa del reloj, si el titular lo quiere. Una fila final que una lectura inestable de los
    mismos bytes conserva (`FileScanRules.keptFinal`) lleva la hora de esa lectura, no la de su análisis.
    **Límite declarado 11 — «Leído vacío»: Android entrega vacío un archivo con contenido**:
    un archivo que Android entrega vacío teniendo contenido (por el fallo, lo cause la app que sea), y del
    que EgtKorin no oyó la escritura, se muestra como «leído vacío», no como limpio, y no avisa; se analiza cuando
    Android lo entrega entero (la siguiente revisión de 15 min en las carpetas vigiladas, el siguiente análisis
    completo en las demás). Aceptado por el titular el 2026-12-19 («Aceptar»), para la V1 (queda escrito en la
    documentación). Sin condición; el Plan 6 decide si EgtKorin lee esos archivos por MediaStore.
    **Límite declarado 14 — Android cierra EgtKorin: nadie vigila hasta que vuelve** (clase B):
    si Android cierra EgtKorin, nada vigila Descargas hasta que Android vuelve a arrancar
    el servicio de vigilancia. Suele tardar segundos (en la CI, 1 s; 11 s en Android 14), pero Android puede
    retrasarlo más. Mientras tanto, la notificación «Revisando los archivos nuevos de Descargas» puede seguir a la
    vista. Lo que llegue en ese intervalo se analiza cuando vuelve la vigilancia o en la revisión de cada 15 minutos.
    En la CI hubo una vez (API 35) en que el servicio no volvió en 180 s. No se ha reproducido y se desconoce la causa.
    (Adenda F4 del abogado, M-6.) Aceptado por el titular el 2026-12-19 («Aceptar», sabiendo que es una excepción a
    su regla: la notificación de la vigilancia sigue a la vista sin nadie vigilando), para la V1 (queda escrito en la
    documentación). Condición: D1, que el servicio vuelva en segundos en el móvil del titular.
    Respaldo propio: mientras corre su servicio, la vigilancia recorre sus carpetas
    cada 15 min por sí misma (`FileWatchHost`), y «completa» exige además un recorrido limpio empezado hace como mucho
    30 min por el reloj monótono (`elapsedRealtime`); si no, no es «Tiempo real» y se aplica el límite de 45 min de la
    revisión de 15 min. Una carpeta vigilada por primera vez en un recorrido pide una revisión de recuperación, que
    ofrece los archivos escritos antes de su vigilancia.
    Tras un sueño largo (revisión NR3-4): `delay` no cuenta el sueño profundo y
    `elapsedRealtime` sí. El respaldo es un tic por minuto despierto: si ha pasado un periodo desde el último recorrido,
    recorre antes de publicar (el primer tic tras una noche no muestra «Protección parcial»). Una publicación que
    encuentra el último recorrido con más de dos periodos (un evento al despertar) lo publica no completo y pide un
    recorrido en el acto, una sola vez; un recorrido que corrió y no fue limpio no pide otro (sin bucle). Lo que queda:
    al despertar, el estado publicado antes del sueño se ve hasta el primer tic o evento (como mucho un minuto
    despierto; lista manual: tras una noche, «Tiempo real» en menos de un minuto y sin parpadeo).
    Raíces (revisión NR3-1): solo `Download` es obligatoria (falta mientras no está); las carpetas de
    mensajería se leen otra vez en cada recorrido: una que aparece se vigila y sus archivos van a la revisión de
    recuperación; una que desaparece no es un hueco. Una que aparece entre recorridos espera al siguiente (cambio de
    MediaStore, que pregunta también por ella, o el tic de 15 min); fila 11b de la matriz (R15) para probarlo en el
    kernel real.
  - **`DownloadsObserver`:** `ContentObserver` de `MediaStore.Downloads.EXTERNAL_CONTENT_URI` y de toda la colección
    `MediaStore.Files` externa (con descendientes). Nunca se fía de la ruta del aviso: lo que pide es una revisión de
    recuperación de todas las carpetas vigiladas.
  - **Cuándo se recorren por MediaStore** (`MediaStoreChanges`, `MediaStoreLook`): un cambio suelto, a los 3 s. Mientras
    siguen llegando (se restauran fotos), cada 3 s una sola consulta dice cuántos archivos hay en las carpetas que se
    pueden vigilar, existan o no, y cuál es la última generación que MediaStore les dio; y se mira la fecha de cada
    carpeta. La generación sube al añadir, cambiar, renombrar o mover un archivo, tenga la fecha que tenga. Si algo no es
    igual que antes del último recorrido completo, se recorren en ese momento. También si no se sabe: la consulta falla,
    no contesta en 2 s o no está el volumen, la versión de MediaStore es otra, o la vigilancia no está completa. Si todo
    es igual, se recorren al acabar los cambios y, como mucho, cada 5 min mientras duren. Las demás causas de una
    revisión (el arranque, una pérdida) no preguntan nada a MediaStore ni lo esperan: por eso el primer cambio después
    de arrancar, que no tiene con qué compararse, siempre las recorre. `MediaStoreChangesTest` prueba cada caso.
  - **Antirrebote:** un archivo se entrega cuando lleva 3 s sin eventos y dos lecturas de `FileStamp` (`stat`:
    tamaño y `st_mtim` en ms; solo archivos regulares) separadas 3 s coinciden; cada evento reinicia su espera. Un
    archivo cuyo sello no se puede leer cuenta como pérdida salvo que el kernel avisara de su borrado.
  - **`RecoveryScan`:** recorre las carpetas vigiladas con su profundidad y ofrece a la cola (`FileOffers`, que
    `FileScanQueue` implementa) cada archivo sin fila o con otro tamaño o fecha (también una fecha antigua), y cada
    contenedor comparado con otra lista `hashes` que la de ahora (cubre la nota de la tarea 16 cuando se le pasa
    `hashesListAt`, que conecta la tarea 19). Cuenta solo lo que la cola aceptó. Lo restaurado se ofrece y se lee una
    vez más: su fila no lleva identidad (el archivo se acaba de escribir) y la restauración lo exime [S10].
  - **Olvidar solo con ausencia establecida [S22]** (`Absence.established`): acceso concedido antes y después de
    listar, ruta bajo una raíz que se lista y una carpeta padre listada que no tiene el nombre (sin distinguir
    mayúsculas). Una carpeta que no se lista pregunta a la de arriba (hasta la raíz) si sigue ahí: una carpeta borrada
    se lleva sus archivos; una ilegible no dice nada. Las carpetas se listan de nuevo al olvidar (nunca con
    los listados del recorrido: un archivo llegado después sigue ahí) y una fila analizada desde que empezó la revisión
    no se olvida. El acceso se vuelve a leer justo antes de borrar. Una raíz sin
    montar, una carpeta ilegible (también si falla a medio leer) o un acceso perdido a mitad no olvidan nada.
  - **Restauración a medias (tarea 15, M-e):** si `restored.put` falla dos veces, la ruta restaurada falta de
    `restored_files` hasta el siguiente arranque; mientras una fila `DELETING` de una coincidencia conocida
    la nombre con ese hash (`Quarantine.isCommittedRestore`; restaurar un riesgo no exime, como en I4), la cola la lee como cualquier otra y no la vuelve a mover a cuarentena. Una fila
    que espera no saca ningún archivo del análisis: lo que dejó fuera una restauración cortada (`RESTORING`) se analiza
    y, si es malware conocido, se mueve por el camino de siempre. Solo si la restauración está escribiendo ahora mismo en
    este proceso, la cola espera a que acabe (`Quarantine.awaitRestore`) y entonces lee el archivo: nunca lo salta.
  - **Nombres temporales.** Un nombre que acaba en `.crdownload`, `.part`, `.partial`, `.download` o `.tmp`, o empieza
    por `.pending-`, es temporal (`FileScanRules.temporary`). La vigilancia y la revisión de 15 minutos no lo abren: lo
    miran cuando recibe otro nombre (el renombrado llega como `MOVED_TO`, y si no, lo recoge la revisión de 15 minutos
    o el análisis completo). El análisis completo lo lee, como cualquier otro, salvo que sus
    dos fechas, `ctime` y `mtime`, sean de las últimas 24 horas: ponerse un nombre así, o cambiar cada día sus permisos,
    no basta para no ser mirado nunca. Sin `ctime` decide el `mtime`; una fecha que no se puede leer, o más de un día en
    el futuro, no lo deja fuera. Uno más reciente es una
    descarga en curso: no cuenta como examinado ni deja por eso de ser completo el análisis. Si un archivo ya leído
    cambia, su resultado bueno se retira hasta que el análisis completo vuelva a leerlo; el malo se queda.
    **Limitación conocida:** lo que está en la papelera de Android (`.trashed-`) no se lee nunca. Un archivo elegido o
    compartido se analiza con cualquier nombre. En pantalla, `files_honest_limit` lo dice; justo detrás va siempre
    `files_pdf_limit` (en un PDF, JavaScript solo se busca fuera de las partes comprimidas).
  - **Limitación conocida: restaurar en una tarjeta SD o un USB (revisión F-M1, aceptada).** Fuera del volumen
    emulado, el dispositivo y el inodo de un archivo pueden cambiar al reiniciar o al volver a montar la tarjeta. La
    exención de una coincidencia restaurada va ligada a esa identidad, así que tras un reinicio un archivo restaurado
    en la tarjeta puede volver a moverse a cuarentena, y un riesgo o un movimiento fallido de la tarjeta puede avisarse
    otra vez en el análisis completo. Es el lado seguro (nada se borra y se puede restaurar de nuevo), pero una
    restauración en la tarjeta no dura más allá de un reinicio. **En el almacenamiento interno no pasa por eso:** Android
    puede darle otro número de dispositivo en cada arranque, así que allí ese número no se compara (`FileIdentities`).
    Si Android no dice de qué volumen es la ruta (puede pasar al encender), el archivo se lee otra vez, pero ese número
    solo tampoco quita una restauración ni repite un aviso. En el almacenamiento interno, un archivo es el mismo, sin cambios, si coinciden inodo, tamaño, `mtime` y `ctime`, y es otro si cambia el inodo o el
    `ctime`. Antes, con otro número, cada archivo se volvía a leer, su riesgo se avisaba otra vez y lo restaurado perdía
    su exención. No está medido si eso ocurre en un móvil real: la CI imprime los tres valores de un archivo antes y
    después de un reinicio, sin exigir nada.
- **Vigilancia de archivos (tarea 19, spec §5.4, §5.7):** `WatchCoordinator` (`graph.fileWatch`, en su propio
  despachador serie) decide quién vigila con `WatchPlan.owner`: módulo apagado o sin acceso ⇒ nadie; interruptor de
  tiempo real apagado o versión que no está en la lista de permitidos medida por la CI
  (`RealtimeSupport.MEASURED_SDKS`: 34, 35, 36 y 37, por `FileObserver`; tarea 28)
  ⇒ solo la
  revisión de 15 min; filtro en marcha y no atascado ⇒ el servicio del filtro; si no, el servicio propio
  `FileWatchService`. Cada cambio de dueño es un `FileWatchHost` nuevo (vigilante, `DownloadsObserver`, antirrebote y
  revisión de recuperación, tras leer otra vez el acceso), así que cada traspaso hace una revisión de recuperación; el
  paso a «solo 15 min» hace la suya. `files-periodic` (`FileScanWorker`, modo `PERIODIC`, cada 15 min, política
  `UPDATE`) está en cola siempre que el módulo esté encendido con acceso, vigile quien vigile: es la red de seguridad.
  - **Por qué `specialUse`:** como el filtro, el servicio no tiene requisito en tiempo de ejecución (un tipo con
    requisito puede ver rechazado `startForeground`), y `dataSync` tiene cuota diaria desde Android 15 y no describe
    una vigilancia local. Subtipo: «On-device watch of new downloads against a known-malware hash list». No
    exportado: solo lo arranca esta app.
  - **Una sola notificación continua:** con el filtro como dueño, su notificación añade
    `watch_filter_notification_suffix` y `FileWatchService` no se quiere (se para solo, con el último `startId`). Canal
    propio `file_watch`, importancia baja, privado en la pantalla de bloqueo; id `0x220000`.
  - **Arranque rechazado:** Android puede negar `startForegroundService` desde segundo plano
    (`ForegroundServiceStartNotAllowedException`) o `startForeground`: el modo es `STOPPED` [S14] (solo con
    `files-periodic` en cola; si no se pudo poner en cola, el modo dice `PERIODIC`), la revisión de 15 min cubre y el
    arranque se reintenta al abrir la app (`MainActivity.onResume` → `graph.watchFiles()`).
  - **Tras reiniciar o actualizar:** `BootReceiver` arranca también la vigilancia (`graph.watchAfterBoot()`, espera la
    decisión hasta 8 s dentro de `goAsync`): si el dueño es el servicio propio, la decisión lo arranca mientras la
    difusión de arranque lo permite.
  - **Filtro atascado (M10):** si la instancia del servicio VPN a la que se pidió parar no llega a `onDestroy` en 10 s,
    la vigilancia pasa a `FileWatchService` y, si el usuario sigue queriendo el filtro encendido, el estado del filtro
    pasa a error (`reportStuckFilter`; nada filtra), en vez de quedarse en «apagado».
  - **Acceso retirado:** `StorageAccessMonitor.onRevoked` para los vigilantes al momento; el acceso se lee al arrancar
    cada servicio, en cada revisión y al abrir la app.
- **Análisis completo (tarea 20, spec §5.5):** `FullScanRunner` (`graph.fullScan`, uno por proceso, sus vueltas nunca
  se solapan) recorre con `FullScanWalker` el almacenamiento compartido principal y cada volumen montado
  (`StorageVolume.directory`, una tarjeta SD incluida) y pasa los archivos a la cola en lotes de 256, con las reglas de
  siempre: una coincidencia exacta se mueve a cuarentena y se avisa (restaurable), un riesgo solo se avisa con «Mover a
  cuarentena», un archivo sin cambios no se vuelve a leer; los topes por archivo (hash ≤ 4 GiB, estructura y tiempo)
  son los del motor.
  - **Recorrido:** orden fijo (componente a componente, cada nombre por punto de código; las carpetas donde ordena su
    nombre), sin seguir ningún enlace simbólico (ni a archivo ni a carpeta: no hay ciclos) y sin entrar en
    `Android/data`, `Android/obb` (de cada volumen) ni en las carpetas propias de EgtKorin. Topes: 32 niveles,
    200 000 archivos por pasada, 1 000 000 de entradas de cualquier tipo por vuelta (un laberinto de carpetas vacías
    también acaba) y 100 000 entradas por carpeta (una carpeta mayor no se lee entera ni se recorre); superarlos queda
    en el resultado (`truncated`) y en el cursor. Una carpeta que no se puede listar, o una entrada cuyos atributos no
    se pueden leer (salvo que haya desaparecido de verdad), se salta y queda dicho (`unlisted`): esa pasada no es
    completa. Las dos marcas viajan en cada escritura del cursor, así que una vuelta parada no las pierde. El recorrido
    pregunta si su vuelta sigue activa antes de cada entrada y carpeta: parar el trabajo para también el listado.
  - **Cursor** (`FullScanCursor`, DataStore `file_scan`): inicio de la pasada, última ruta hecha (se guarda tras cada
    archivo), examinados (sin los que la cola salta por regla: descargas a medias y carpetas propias) y encontrados,
    `truncated`/`unlisted` (añadidos al brief: sin ellos una pasada recortada en
    una vuelta anterior parecería completa), fin y hallazgos de la última pasada y `initialDoneMs` (la primera pasada
    completa). Las dos clases de análisis comparten la pasada: una vuelta parada (desenchufado, pantalla encendida,
    «Cancelar») sigue en la siguiente, sea semanal o manual, tras la última ruta hecha.
  - **Nombres que no son texto** (`ByteNames`, `nativeListNames`, `nativeOpenName`): en Android 14 y 15 un archivo puede
    llamarse con bytes que no son UTF-8, y la lista de Java da un nombre que no lleva a él, o el de otro archivo. Si una
    carpeta tiene un nombre así (listado y no está, o repetido), se pide al motor la lista de esos nombres por sus bytes;
    tienen que ser tantos como nombres raros y la lista tiene que estar entera, o la pasada no es completa. En la app su
    ruta es la carpeta y una marca con los bytes en hexadecimal, más larga que cualquier nombre posible: quien no la
    conozca no puede abrir otro archivo por error. Se abren desde el descriptor de su carpeta, y su tamaño y fechas se
    piden al descriptor abierto. Se enseñan como texto con U+FFFD. Una carpeta así solo la lee el análisis completo. En
    las carpetas vigiladas, la revisión de recuperación los ofrece a la cola, pero siguen contando como no leídos para
    «Tiempo real»: los avisos de Android sobre ellos llevan un nombre que no dice cuál es.
  - **Olvido [S22]:** solo al final de una pasada completa (sin topes, sin carpetas sin listar, sin parar) se borran
    las filas bajo sus raíces cuyo archivo ya no está, con la guarda de la tarea 18 (`Absence.established`, listando
    de nuevo): una pasada que perdió el acceso o un volumen a mitad, o recortada, no olvida nada; tampoco una fila
    bajo una carpeta excluida ni una escrita después de empezar el olvido.
  - **Semanal:** `files-weekly` (`FileScanScheduler.enableWeekly`, cada 7 días, `setRequiresCharging(true)` y
    `setRequiresDeviceIdle(true)`, política `KEEP`), en cola con `files-periodic` mientras el módulo esté encendido con
    acceso; `disable` cancela todos los trabajos. Nunca en primer plano y sin notificación propia: solo avisa la cola
    de lo que encuentra. «Pantalla apagada» es para Android «dispositivo inactivo», y es Android quien decide cuándo.
  - **Archivos grandes** (más de 256 MiB; `LargeFileLane`, `LargeFileTurns`, `LargeFilePower`): al verlos, la cola los
    hashea enteros, los compara y les da un vistazo de 3 s como mucho. Un vídeo, una foto, un sonido, una fuente o un
    formato que nunca se abre acaba ahí. Lo demás espera (`large_waiting`, «Análisis parcial» con su propia frase) y
    retiene el módulo, contado aparte («Quedan … archivos grandes por revisar»). De más de 4 GiB no se hashea nada al
    verlos (`large_not_compared`): el hash lo calcula el carril, en 10 minutos como mucho y tres comienzos, uno por turno y antes que
    las páginas. Lo lee la app por partes de 1 MiB (`LargeHash`) y no con `nativeHashLargeFd`, que no se puede cortar.
    - **Cuándo:** `files-large` (cada 15 min, cargando e inactivo) y `files-large-charging` (cada hora, solo cargando),
      que no hace nada mientras se haya visto el móvil inactivo y cargando en los últimos tres días (DataStore
      `file_large`; los días cuentan desde que hay un archivo esperando). Antes de cada página se mira que siga
      enchufado, sin ahorro de batería y sin calor moderado (`THERMAL_STATUS_MODERATE`); si no se sabe, no se lee. Se
      sigue mirando cada segundo mientras se lee una página o un hash de más de 4 GiB: si deja de cumplirse, o si se
      para el trabajo, la app lo corta ella misma (suelta el analizador, que termina) y el archivo espera su
      siguiente turno, sin contar una muerte ni un comienzo. El tiempo leído de la página sí se apunta. Un archivo
      nuevo que espera no corta nada.
    - **Cómo:** un archivo cada vez, primero uno de más de 4 GiB sin hash y luego el que ya va empezado, en páginas de unos 3 s. La página se pide sin
      retener la cola y al acabar se suelta el analizador: un archivo nuevo o un QR espera como mucho una página. Una
      sola entrada enorme puede alargarla. Hallazgos, hashes de las entradas y cursor se guardan juntos, así que una
      muerte del proceso sigue donde iba; una versión nueva del analizador empieza de nuevo.
    - **El mismo archivo:** antes y después de cada página (y de calcular el hash de uno de más de 4 GiB) se comparan
      dispositivo, número, tamaño y fechas con los de su fila. Si algo cambia se vuelve a hashear: con los mismos bytes
      sigue en su página; con otros, o si lo dice el motor, empieza de nuevo una vez y la segunda acaba parcial
      (`changed`). Lo que dijo una página de un archivo que cambió no cuenta. Fuera de un volumen emulado (una tarjeta),
      donde esas fechas no bastan, el archivo se hashea entero otra vez antes de darlo por completo, también si solo le falta una lista; si ese hash no sale,
      queda parcial con su motivo.
    - **Lista nueva:** lo ya leído (los hashes guardados, aunque la fila sea parcial) se compara sin abrir el archivo;
      si uno está en la lista, el archivo se abre, se comprueba que tiene los mismos bytes y se mueve. Si solo faltaba
      tener una lista, ese motivo se quita sin abrirlo. Con la lista de apps espía, una coincidencia en lo leído vale y
      su ausencia no dice nada hasta el final.
    - **Cómo acaba:** completo solo con la última página y sin ningún motivo en ninguna. Parcial con su motivo a los 15
      minutos por archivo (`time_limit`; el tiempo de una página se apunta antes de pedirla), con dos muertes del
      analizador en la misma página (`analyzer_died`, o `analyzer_killed` si las dos las causó Android), con una página que no contesta o contesta mal, o con un hash de
      más de 4 GiB que no acaba (`too_large`; cortado tras ocupar él solo una tanda entera de 9 minutos, sí cuenta
      como comienzo; cortado antes tres veces seguidas, se intenta una vez al día como mucho, salvo con «Mirar ahora», y
      sigue diciendo que no se ha comparado). Volver a hashearlo porque cambió su fecha también gasta de sus 15 minutos. Más de 10 000
      entradas o 1000 hallazgos entre todas las páginas (o 256 KiB de rutas de hallazgos) lo acaban, parcial, con el
      motivo de ese límite.
  - **Manual:** `files-full` (`graph.scanFilesNow()`, `KEEP`; `graph.cancelFullFileScan()`), modo `MANUAL`, con
    `setForeground` (`specialUse`, el `SystemForegroundService` de WorkManager, cuyo subtipo pasa a «On-device scan of
    installed apps and stored files against a known-malware hash list»): id `0x230000`, canal `file_full_scan`
    («Análisis completo de archivos», importancia baja), el número de archivos revisados (nunca un nombre) y
    «Cancelar» (`WorkManager.createCancelPendingIntent`, que solo cancela el trabajo). Si Android niega el primer
    plano, se registra y sigue sin notificación, como el 5a.
  - **«Mirar ahora»:** en la ficha de un archivo que espera a que se mire por dentro (`large_waiting`; nunca con una
    coincidencia con malware conocido, ni en vídeo, foto, sonido o fuente, ni en uno de más de 4 GiB sin comparar), con
    lo que cuesta dicho antes de tocarlo. Es `files-look` (modo `LOOK`, `REPLACE`), en primer plano: id `0x230001`,
    canal `file_large` («Archivos grandes», importancia baja), cuántos archivos de dentro lleva (sin nombre ni total) y
    «Cancelar». Lee solo ese archivo, con los mismos topes y desde donde iba, y el carril le cede el paso en medio de
    una página, sin que cuente como muerte. No espera al cargador; se deja si el móvil se calienta, con el ahorro de
    batería, o si empezó cargando y se desenchufa, y la ficha dice por qué (sin causa conocida, no dice ninguna). Lo
    que falta lo sigue el carril en su turno. Cómo acabó solo está en memoria.
  - **Un archivo grande elegido o compartido** (`PickedLarge`, `PickedPages`): de más de 256 MiB no se copia nunca. Su
    hash se calcula mientras se lee (10 minutos como mucho, `ProviderGate.hash`; de una tubería sin tamaño, lo ya
    copiado cuenta y la copia se borra) y se compara. Si no llega entero, «No se pudo analizar». Solo si el descriptor
    es un archivo normal del móvil (ni tubería, ni uno que otra app sirve mientras se lee) y no es un vídeo, foto,
    sonido o fuente, su tarjeta ofrece «Mirar ahora»: el mismo trabajo, límites y reglas que el de un archivo guardado,
    sin que haga falta el módulo. El archivo se vuelve a abrir y tiene que ser el mismo antes y después de cada página;
    si no, acaba parcial (`changed`). Nada se guarda: al cerrar la pantalla o elegir otros archivos se deja. No se
    puede mover a la cuarentena, porque haría falta una copia: una coincidencia se borra desde su app.
  - **Resultado de una vuelta:** sin módulo o sin acceso no hay nada que hacer (termina); una vuelta parada por tres
    muertes del analizador se reintenta y sigue desde el cursor. `FullScanOutcome.filesPerSecond` se registra en el
    log; la tarea 28 lo anota en los emuladores como número, no como puerta, y la lista manual («Comprobaciones
    manuales pendientes», la fila «Velocidad y batería del análisis completo de archivos») tiene una línea para
    medirlo en un móvil real.
- **Pruebas locales**: `AnalyzerClientTest` (con un `AnalyzerBinder` falso, sin segundo proceso) y
  `FileAnalyzerServiceTest` (el servicio con un motor falso y el vigilante con reloj y matador inyectados) corren en
  Robolectric; la muerte real por desenlazar, el vigilante en un proceso de verdad y los ganchos son de la tarea 7. Las
  pruebas JVM abren `java.io` a Robolectric (`--add-opens`), que lo necesita para `ParcelFileDescriptor`.

### Límites declarados del Plan 5b (aceptados por el titular el 2026-12-19)

Los 24 límites que el titular aceptó al cierre del Plan 5b, cada uno como «Límite declarado». Solo están en español y
con redacción técnica. Lo que la persona tiene que saber lo dice la propia app, en español y en inglés, en la pantalla
donde importa. Las comprobaciones en un móvil real (D1) siguen pendientes: nada de esta lista se ha probado en un
móvil. El titular respondió a cuatro preguntas, todas con la opción recomendada:

- **Clase B** (1, 7, 14, 15: una palabra buena, «Tiempo real», la notificación de la vigilancia o un «Sin
  coincidencias» anterior, puede seguir a la vista un tiempo acotado sobre algo que EgtKorin no ha vuelto a mirar):
  «Aceptar», sabiendo que son excepciones a su regla (invariante 1).
- **Clase C** (2, 3, 8, 9, 10 y la línea M-2, ya arreglada: EgtKorin podría dejar vacío un archivo de otra app al mirarlo en mal
  momento): «Aceptar con D1», es decir, valen si las comprobaciones en el móvil del titular (D1) no encuentran
  ningún archivo atascado.
- **Solo para el cierre** (6, 18, 19, 21, 22, 23, 24; también el 7, aunque se respondió en la clase B): «Aceptar para
  el cierre»; cada uno se arregla, o se mide como seguro, antes de la V1.
- **El resto** (4, 5, 11, 13, 16, 17, 20): «Aceptar». El 12 se aceptó antes, el mismo día, para el 5b, y el titular lo
  aceptó también para la V1 el 2026-12-19.

Dos clases de aceptación: **para la V1 (queda escrito en la documentación)**, la V1 sale con el límite escrito; **solo
para el cierre del 5b (se arregla o se mide como seguro antes de la V1)**, el 5b se cierra con él abierto. Puertas
que siguen: los límites 21 y 22 antes de D1; todos los de solo cierre, antes del PR de V1. Ningún límite
de esta lista produce un «Sin coincidencias» nuevo sobre contenido sin leer, pero los de clase B (1, 7, 14 y 15) sí
dejan a la vista, un tiempo acotado, una palabra buena («Tiempo real», la notificación de la vigilancia o un «Sin
coincidencias» anterior) sobre algo que EgtKorin no ha vuelto a leer: cada uno dice cuánto como mucho.

1. **Límite declarado 1 — Cambios que Android no avisa** (RT-L1; clase B). Android no avisa de todos los cambios de
   un archivo. Uno así se lee en la revisión de 15 min o en la siguiente pasada completa; mientras tanto la fila
   puede seguir con su resultado anterior y la tarjeta en «Tiempo real». Aceptado por el titular el 2026-12-19
   («Aceptar»), para la V1 (queda escrito en la documentación). Sin condición.
2. **Límite declarado 2 — Un archivo que otra app aún no ha escrito** (RT-L2; clase C). EgtKorin evita mirarlo para
   no estropearlo, pero la pasada completa sí lo mira. En un caso raro, esa mirada puede dejarlo vacío para todas
   las apps hasta reiniciar el móvil. Aceptado por el titular el 2026-12-19 («Aceptar con D1»), para la V1 (queda
   escrito en la documentación). Condición: D1 no encuentra ningún archivo atascado. El patrón «Guardar como» tiene
   prueba en emulador (c9fcf0d): en cada versión, 0 archivos atascados y 0 diferencias de fila de 360 archivos, con
   120 miradas en la ventana; probado en 34, 35, 36 y 37.0; en 37.2, «no juzgado» porque el control 8c no dio
   atascos. En el móvil, D1 (comprobación 12), pendiente.
3. **Límite declarado 3 — Muchos archivos a medio crear a la vez** (RT-L2b; clase C). EgtKorin recuerda un número
   limitado; pasado ese número puede mirar alguno antes de tiempo, con el riesgo del límite 2. La tarjeta dice «con
   retraso» hasta la siguiente revisión. Aceptado por el titular el 2026-12-19 («Aceptar con D1»), para la V1 (queda
   escrito en la documentación). Condición: D1 no encuentra ningún archivo atascado.
4. **Límite declarado 4 — Archivo vacío que llega con otro nombre** (RT-L3; clase A). Un archivo que
   llega por un renombrado o un movimiento y se lee vacío queda «No se pudo analizar» (y Archivos en «Análisis
   parcial») hasta que tenga contenido o se borre, aunque estuviera vacío de verdad. Aceptado por el titular el
   2026-12-19 («Aceptar»), para la V1 (queda escrito en la documentación). Sin condición; el Plan 6 decide si lo lee
   por MediaStore.
5. **Límite declarado 5 — Con muchísimos archivos, avisos de más hasta reiniciar EgtKorin** (RT-L4; clase A). Si ha
   visto pasar muchísimos archivos sin reiniciarse, EgtKorin puede marcar «No se pudo analizar» archivos vacíos de
   verdad. Solo malas noticias. Aceptado por el titular el 2026-12-19 («Aceptar»), para la V1 (queda escrito en la
   documentación). Sin condición; D1 mide a qué distancia está el móvil del titular.
6. **Límite declarado 6 — Nombres de archivo que no son texto válido, en Android 14 y 15** (RT-L5; clase A).
   EgtKorin no puede abrir un archivo así: no se analiza, Archivos dice «Análisis parcial» y no muestra «Tiempo
   real» mientras exista. Aceptado por el titular el 2026-12-19 («Aceptar para el cierre»), solo para el cierre del
   5b (se arregla o se mide como seguro antes de la V1). Puerta: Plan 6, leer esos nombres por sus bytes, con un
   texto que diga la carpeta, es condición de publicación. **Cambiado en el Plan 6:** el archivo se lee y se analiza por
   los bytes de su nombre («Nombres que no son texto», en el análisis completo) y su ficha dice la carpeta; no se mueve
   nunca, y si es malware conocido dice «No se pudo mover». «Tiempo real» sigue sin mostrarse mientras exista.
7. **Límite declarado 7 — En Android 14 y 15, «Tiempo real» hasta 15 min con algún archivo sin leer** (RT-L5; clase
   B). Puede pasar con los nombres del límite 6; después, «Análisis parcial». Ningún archivo sale como limpio.
   Aceptado por el titular el 2026-12-19 («Aceptar», en la pregunta de la clase B), solo para el cierre del 5b (se
   arregla o se mide como seguro antes de la V1). Puerta: la misma de publicación del Plan 6 que el límite 6, que ahora
   lo lee en la revisión de recuperación, en vez de dejarlo sin leer.
8. **Límite declarado 8 — Carpetas nuevas** (RT-L6; clase C). EgtKorin puede mirar un archivo de una carpeta nueva
   antes de tiempo, con el riesgo del límite 2. El análisis no se pierde: se lee cuando la app lo escribe. Aceptado
   por el titular el 2026-12-19 («Aceptar con D1»), para la V1 (queda escrito en la documentación). Condición: D1 no
   encuentra ningún archivo atascado.
9. **Límite declarado 9 — Al arrancar EgtKorin** (clase C). Al arrancar, EgtKorin no sabe qué archivos están a
   medias y puede mirar alguno antes de tiempo, con el riesgo del límite 2. Aceptado por el titular el 2026-12-19
   («Aceptar con D1»), para la V1 (queda escrito en la documentación). Condición: D1 no encuentra ningún archivo
   atascado.
10. **Límite declarado 10 — Archivos que otra app termina de escribir más tarde** (clase C). EgtKorin puede mirarlos
    antes de tiempo, con el riesgo del límite 2; los vuelve a leer cuando la app los escribe y los cierra. Aceptado
    por el titular el 2026-12-19 («Aceptar con D1»), para la V1 (queda escrito en la documentación). Condición: D1
    no encuentra ningún archivo atascado. El «Guardar como» tiene prueba en emulador (c9fcf0d): en cada versión, 0
    archivos atascados y 0 diferencias de fila de 360 archivos, con 120 miradas en la ventana; probado en 34, 35, 36
    y 37.0; en 37.2, «no juzgado» porque el control 8c no dio atascos. En el móvil, D1 (comprobación 12), pendiente.
11. **Límite declarado 11 — «Leído vacío»: Android entrega vacío un archivo con contenido**
    (clase A). Escrito arriba, en la vigilancia (regla A), con su aceptación: para la V1, sin condición.
12. **Límite declarado 12 — Archivo vaciado después de escribirlo: «parcial»** (clase A). Un
    archivo escrito y luego dejado vacío de verdad conserva «No se pudo analizar», y el módulo parcial, hasta que
    tenga contenido, se borre o el teléfono se reinicie (descrito arriba, al final de la regla B). Aceptado por el
    titular el 2026-12-19 (antes de la lista, entre las tres preguntas) para el 5b. Aceptado para la
    V1 por el titular el 2026-12-19. Sin otra condición; el Plan 6 (lectura por
    MediaStore) distingue los dos casos.
13. **Límite declarado 13 — Cambia la hora del móvil** (caso 3; clase A). Escrito
    arriba, tras la regla B, con su aceptación: para la V1, sin condición.
14. **Límite declarado 14 — Android cierra EgtKorin: nadie vigila hasta que vuelve** (clase B).
    Escrito arriba, en la vigilancia, con su aceptación: para la V1; condición: D1, que el servicio vuelva en
    segundos.
15. **Límite declarado 15 — Muchísimos archivos de golpe** (clase B). Android puede perder avisos sin decirlo.
    EgtKorin suele notarlo y repasa, pero puede no notarlo: la tarjeta sigue en «Tiempo real» hasta la revisión de
    15 min sobre un archivo que no ha mirado. Aceptado por el titular el 2026-12-19 («Aceptar», sabiendo que es una
    excepción a su regla), para la V1 (queda escrito en la documentación). Condición cumplida: este límite tiene su
    evidencia de cierre (c9fcf0d); en el móvil, D1 (comprobación 1), pendiente.
16. **Límite declarado 16 — Formatos que solo se comparan por su huella** (clase A). `.gz`, `.rar`,
    `.doc` antiguos y algunos APK solo se comparan por su hash: salen «Análisis parcial» («Este formato solo se
    compara por su hash»), nunca «Sin coincidencias», y ese motivo, y solo ese, no cambia el estado general, como dice
    `files_honest_limit`. Aceptado por el titular el 2026-12-19 («Aceptar»; confirma la decisión de diseño), para la V1
    (queda escrito en la documentación). Sin condición.
17. **Límite declarado 17 — Ninguna prueba sigue un archivo real de punta a punta hasta la cuarentena**.
    Límite de las pruebas, no de la app: está probado que un archivo real llega a la cola y se analiza entero,
    y aparte que una coincidencia va a la cuarentena con su aviso; ninguna prueba hace las dos cosas seguidas (la app
    real no conoce EICAR sin un cambio de compilación). Aceptado por el titular el 2026-12-19 («Aceptar»), para la V1
    (queda escrito en la documentación). Sin condición; Plan 6 como pronto.
18. **Límite declarado 18 — Fuera de Descargas y de mensajería, solo la pasada semanal**. Un archivo
    nuevo fuera de las carpetas vigiladas (o en una tarjeta SD que vuelve de otro equipo) solo se analiza en la
    siguiente pasada completa; la pantalla lista las carpetas vigiladas por su ruta. Aceptado por el titular el
    2026-12-19 («Aceptar para el cierre»), solo para el cierre del 5b (se arregla o se mide como seguro antes de la
    V1). Puerta: Plan 6, tarea propia antes de la publicación (diseño y batería medida en un móvil).
19. **Límite declarado 19 — Archivos comprimidos y APK con demasiadas entradas: «Análisis parcial»**
    (clase A). La respuesta del analizador (256 KiB) cabe unas 2 900 huellas de entradas; si hay más, las que no
    caben nunca se comparan con la lista (las señaladas y los ejecutables van primero) y el archivo queda «Análisis
    parcial» para siempre, con la protección de archivos «parcial» (prueba F7: 3 000, 5 000 y 9 000 entradas).
    Aceptado por el titular el 2026-12-19 («Aceptar para el cierre»), solo para el cierre del 5b (se arregla o se
    mide como seguro antes de la V1). Puerta: Plan 6, antes del PR de V1; D1 cuenta cuántos hay (comprobación 8).
20. **Límite declarado 20 — Un dato que la ROM del móvil nunca deja leer: nunca «Protección activa»** (D-apps,
    preocupación 2). Si un dato del sistema que da el nivel de riesgo de una app
    instalada no se puede leer y las dos puntuaciones (dato ausente y presente) difieren, la app queda «Riesgo sin
    determinar» y cuenta como no analizada; en una ROM que nunca deja leer ese dato, el escudo nunca llega a
    «Protección activa». Solo malas noticias. Aceptado por el titular el 2026-12-19 («Aceptar»; la lista que leyó
    decía «Estás protegido», el texto anterior del escudo: lo aceptado no cambia), para la V1 (queda escrito en la
    documentación). Sin condición; D1 lo mira (comprobación 14).
21. **Límite declarado 21 — Cada pasada carga la tabla entera de resultados** (auditoría «no hacer daño» I-1,
    DNH-I1; coste). Aceptado por el titular el 2026-12-19 («Aceptar para el cierre»), solo para el cierre del 5b
    (se arregla o se mide como seguro antes de la V1). **Arreglado:** la pasada, los avisos, Inicio, la lista, la
    comparación con una lista nueva y la pasada adelantada leen la tabla por partes (arriba, «La tabla de archivos,
    por partes»); las filas que reciben a la vez no crecen con ella, medido con 50 000 y 200 000 sin móvil. Falta medir
    la memoria en el emulador.
22. **Límite declarado 22 — Cualquier foto o vídeo nuevo hacía repasar las carpetas vigiladas cada 3 s** (auditoría
    «no hacer daño» I-2, DNH-I2; coste). Aceptado por el titular el 2026-12-19 («Aceptar para el cierre»), solo para el
    cierre del 5b (se arregla o se mide como seguro antes de la V1). **Arreglado:** durante una ráfaga de cambios de
    MediaStore las carpetas solo se recorren al momento si algo es de ellas; si no, al acabar y como mucho cada 5 min
    (arriba, `MediaStoreChanges`). Un cambio suelto, el de una foto, las recorre a los 3 s, como antes, y si llegan con
    más de 3 s entre uno y otro, una vez por cada uno; más seguidos, una vez cuando paran. Con 5 000 fotos en 17
    minutos, 5 recorridos en vez de 313, medido sin móvil. Falta medir la batería en un móvil.
23. **Límite declarado 23 — Avisos de «Riesgo» por contenido corriente** (auditoría «no hacer daño» M-8;
    clase A). Lo que señalan las reglas da «Riesgo» y un aviso con sonido también en contenido legítimo
    frecuente (formularios PDF con JavaScript, documentos de Office con macros, `.xapk` o `.apks`); la ficha del
    archivo ofrece «Mover a cuarentena» (reversible). Aceptado por el titular el 2026-12-19 («Aceptar para el cierre»), solo para el
    cierre del 5b (se arregla o se mide como seguro antes de la V1). Puerta: el Plan 6 decide, antes de la V1, si esos
    casos avisan en silencio o solo se ven en la pantalla.
24. **Límite declarado 24 — Archivos de más de 256 MiB: «Análisis parcial»** (clase A). Por encima de
    256 MiB el motor no lee la estructura y solo compara la huella entera: un archivo así (un vídeo largo) sale
    «Análisis parcial» y deja la protección de archivos «parcial» mientras esté. Aceptado por el titular el 2026-12-19
    («Aceptar para el cierre»), solo para el cierre del 5b (se arregla o se mide como seguro antes de la V1). Puerta:
    Plan 6, con el límite 19, antes del PR de V1; solo se perdonarán los formatos que EgtKorin nunca abre, no un
    contenedor inflado por encima del tope. **Cambiado en el Plan 6:** la estructura se lee por páginas con el móvil
    cargando («Archivos grandes», más arriba) y la protección queda «parcial» solo hasta que se lee entera; los vídeos,
    fotos, sonidos y fuentes se comparan por su hash y no la dejan «parcial».

**Línea M-2 de la clase C** (auditoría «no hacer daño» M-2, DNH-M2; sin número propio): al volver a abrir un archivo
que ya tenía apuntado, EgtKorin puede mirarlo en mal momento, con el riesgo del límite 2. Aceptada por el titular el
2026-12-19 («Aceptar con D1», con la clase C), solo para el cierre del 5b. **Arreglada en el Plan 6:** la cola y la
cuarentena preguntan a la puerta (`LookGate.mayLookAgain`) antes de abrir una ruta guardada; si dice que no, la fila se
queda como está y se reintenta después. El análisis completo no pregunta: mira una vez (límite 2).

### Pantalla «Licencias» y `NOTICE` en la APK (Plan 5b, tarea 7b)

- **Por qué:** BSD-2-Clause (ESET malware-ioc) exige el texto completo de la licencia en la documentación que
  acompaña al APK, y las fuentes con licencia de atribución piden su aviso (dictamen
  `docs/legal/dictamenes/2026-12-10-ampliacion-licencias-de-datos.md`, §4.1 y §4.2.1). Hasta ahora la app no mostraba
  nada.
- **Asset:** la tarea de Gradle `copyNotice` (como `copyTrackers`, registrada en `onVariants` para todos los tipos de
  compilación) copia el `NOTICE` de la raíz del repositorio a los assets como `NOTICE`, byte a byte. La CI lo
  comprueba con `unzip -p … assets/NOTICE | cmp - NOTICE`: en el job `build` sobre la APK `release` y en el job `prueba
  APK` sobre la APK de prueba que se firma y se publica. (El job `build` también compila la APK de prueba, en el paso
  «dependency verification metadata is reproducible», pero no comprueba su `NOTICE`.)
- **Lectura:** `ui/settings/Notice` lee el asset una sola vez y como mucho 256 KiB (`readBounded`); falta, exceso,
  UTF-8 inválido (decodificación estricta: nunca caracteres de sustitución en una atribución) o un fichero vacío es
  `IOException`. `sections()` parte el texto por títulos subrayados (una línea seguida de una línea solo de `-`); el
  texto anterior al primer título es la primera sección, sin título. `LicensesViewModel` lo lee fuera del hilo
  principal y, si falla, registra y muestra `licenses_unreadable`: la app no se cierra.
- **Pantalla:** Ajustes ⇒ «Licencias» (`Route.Licenses`, sin argumento) muestra `NOTICE` completo por secciones, con el
  texto seleccionable y sin resumir ni reescribir. Los textos `licenses_*` pasan por la lectura de la tarea 12 y de la
  tarea 29.
- **Notas de la release de listas:** `scripts/publish_lists.py` (`release_notes`) pasa `manifest_licences(manifest)` a
  `release_body`; si alguna fuente del manifiesto es `CC-BY-4.0` las notas añaden `CC_BY_SENTENCE` («Lists are modified
  versions of the listed sources (normalised, deduplicated, filtered and merged); see NOTICE.»). Sin fuente CC-BY el
  cuerpo es byte a byte el de siempre. La fuente de Echap lo es, y su `license` es exactamente
  `CC-BY-4.0` (`test_echap_source_rule_self_test`: otra grafía quitaría la frase en silencio). Mientras esté en
  `data/sources.json`, `lists.yml` comprueba en cada compilación que la frase está en el cuerpo (paso
  «Echap source», `scripts/check_echap.py`). Desde la
  tarea FP-R, toda publicación cuyo manifiesto no tiene lista `malware` lleva al final `MALWARE_WITHDRAWAL_NOTE`, el
  texto literal del abogado (ES y EN); su frase de
  `phishing` nombra solo a CERT Polska, así que la publicación falla si la lista `phishing` tiene otra fuente, hasta que
  el texto se ajuste y el abogado lo vuelva a leer.
- **`NOTICE` cubre la instantánea (tarea 7c):** `scripts/check_notice_covers.py` falla si una fuente del manifiesto con
  licencia de `ATTRIBUTION_LICENCES` (`CC-BY-4.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense` y
  `Apache-2.0`, auditoría general M1) no tiene la URL de su repositorio (`https://github.com/<owner>/<repo>`, deducida
  de la URL de descarga) en `NOTICE`, o si no se puede deducir; y, para MIT, BSD, ISC y Apache-2.0, si falta en
  `NOTICE` el texto de permiso de la licencia (o la referencia a la Apache-2.0). Una licencia que no conoce (ni en esa
  lista ni en `NO_NOTICE_LICENCES`: `CC0-1.0` y la política de CERT Polska) también falla. La CI lo ejecuta en
  `android.yml` (job `build` sobre `assets/lists/manifest.json` de la APK `release` y job `reproducible` sobre la
  instantánea descargada), en `lists.yml` sobre el manifiesto construido antes de firmarlo, y en `release.yml` sobre
  la instantánea que lleva la APK firmada.
- **Pruebas:** `NoticeTest`, `LicensesViewModelTest` (JVM), `LicensesScreenTest`, `SettingsScreenTest` y
  `NavigationTest` (Robolectric); `scripts/test_publish_lists.py`.
- **Cambio a GPL-3.0-only (2026-12-11; dictamen `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §4.6 y
  §4.8):**
  - **Assets:** `copyNotice` copia también `LICENSE` (texto literal de la GNU GPL v3), `LICENSES/Apache-2.0.txt`,
    `LICENSES/third-party-rust.txt` y `LICENSES/third-party-android.txt`, byte a byte. La CI compara los cinco
    (`NOTICE` incluido) con `cmp` en las APK `release` y `prueba` (paso «legal text assets are the repository's»).
  - **Textos de terceros:** `scripts/third_party_licenses.py` genera los dos ficheros `LICENSES/third-party-*.txt` con
    el aviso de copyright y el texto completo de la licencia de cada librería de la APK. Rust: desde la salida JSON de
    `cargo about generate --frozen -m crates/korin-jni/Cargo.toml --format json` (configuración `core/about.toml`:
    destinos Android, sin dependencias de compilación ni de desarrollo; las crates propias `korin-*` se omiten).
    Android: desde el informe de `licensee` de la variante `release`
    (`app/build/reports/licensee/androidRelease/artifacts.json`); las librerías Apache-2.0 llevan el texto de
    `LICENSES/Apache-2.0.txt` y cualquier otra licencia necesita el fichero de licencia original, con su copyright, en
    `android/third-party-notices/<groupId>__<artifactId>.txt` (hoy solo el runtime *lite* de Protocol Buffers,
    BSD-3-Clause). Con `--check` falla si a una librería le falta el texto o si el fichero no es exactamente el que
    sale de las entradas actuales: `core.yml` (job `core`) lo comprueba para Rust y `android.yml` (job `build`, tras
    `:app:licensee`) para Android. **Al cambiar una dependencia** (Cargo.lock o Gradle), regenérelos:

    ```sh
    (cd core && cargo about generate --frozen -m crates/korin-jni/Cargo.toml --format json -o /tmp/about.json)
    python3 scripts/third_party_licenses.py rust --input /tmp/about.json --write
    (cd android && ./gradlew :app:licenseeAndroidRelease)
    python3 scripts/third_party_licenses.py android \
      --input android/app/build/reports/licensee/androidRelease/artifacts.json --write
    ```
  - **Pantalla:** en este orden, la cabecera de `NOTICE` (copyright, sin garantía, GPL-3.0-only, código fuente), la
    versión y el enlace al código fuente de esta compilación (`sourceUrl`: la etiqueta `vX.Y.Z` en una release, el
    *commit* en una APK «prueba» `0.0.0-prueba.<sha>`, y si no el repositorio), el texto completo de la GPL (se abre
    con un botón), el resto de `NOTICE` (términos del §7, avisos de terceros, datos) y, también con un botón, el texto
    de Apache-2.0 y los textos de terceros de Rust y de Android. Cada texto se lee como `NOTICE` (256 KiB, UTF-8
    estricto); uno ilegible se registra y se dice (`licenses_document_unreadable`) sin ocultar los demás. Pruebas:
    `LegalTextsTest` (los textos del repositorio se leen enteros dentro del límite; `sourceUrl`).
  - **Cabeceras:** `scripts/check_spdx_headers.py` (job `scripts` de `core.yml`) exige
    `SPDX-License-Identifier: GPL-3.0-only` más la línea «Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3,
    section 7): see NOTICE.» en todo fichero fuente versionado; solo `data/hashes-allow.txt` (datos propios) conserva
    Apache-2.0, y los ficheros de Gradle (`gradlew`, `gradlew.bat`, el *wrapper*, `verification-metadata.xml`) quedan
    fuera. `TestHooksTest` vive ahora en
  `src/testDebug` (comprueba el comportamiento de depuración y fallaría en las ejecuciones de `release` y `prueba`).

## Publicar

La firma y la publicación de la APK las hace [`.github/workflows/release.yml`](../.github/workflows/release.yml);
la clave y sus secretos se describen en [docs/claves.md](claves.md#2-clave-de-firma-de-la-apk).

**Publicar una versión:** cree y suba una etiqueta `vX.Y.Z` (`git tag v1.2.3 && git push origin v1.2.3`).
La etiqueta debe cumplir `^v[0-9]+\.[0-9]+\.[0-9]+$`, sin ceros a la izquierda y con `minor` y `patch` ≤ 99
(`scripts/release_version.py`); si no, el flujo falla. De ella salen `versionName` (la etiqueta sin la `v`) y
`versionCode` (`major*10000 + minor*100 + patch`), que se pasan a Gradle con `-Pegtkorin.versionName` y
`-Pegtkorin.versionCode`; sin ellas, una compilación local usa `0.0.0-dev` y `1`. Conviene proteger las
etiquetas `v*` con una regla del repositorio (**Settings → Rules → Rulesets**) para que solo la persona
propietaria pueda crearlas.

El zip de build-tools no tiene SHA-256 publicado por Google (su `repository2-3.xml` da solo SHA-1); el valor
fijado se calculó al descargarlo (confianza en el primer uso, como el de la plataforma y el NDK) tras comprobar
que el SHA-1 coincide con el publicado. Al cambiar `buildTools`, actualice también `buildToolsUrl` y
`buildToolsSha256`.

Jobs (sin cachés: la compilación de una versión no restaura nada que haya escrito otra ejecución):

- **build** (`contents: read`): decide el modo y la versión, compila `:app:assembleRelease` sin firmar con la
  instantánea real de listas (verificada por `fetchListsSnapshot`) y sube la APK sin firmar como artefacto.
- **Cambio de cierre** (el último antes de la etiqueta, después de la revisión final): solo lleva la instantánea de las
  listas (`lists-snapshot.lock`), las evidencias de la puerta y la fecha y la versión de los dos textos legales.
  `python3 scripts/check_closing_change.py --base origin/main` rechaza cualquier otra cosa. Se ejecuta a mano sobre la
  rama, antes de fusionarla: ningún flujo sabe cuál es ese cambio.
- **gate** (`contents: read`, `actions: read`; auditoría general I5): antes de firmar, `scripts/release_gate.py`
  exige que el commit de la etiqueta esté en `main` (`refs/heads/main` resuelta a un SHA M y comparación `M...SHA` = `behind` o `identical`), que
  `android.yml` y `core.yml` tengan sobre **ese mismo SHA** una ejecución terminada en verde de un `push` a la rama
  `main` de este repositorio (una de `pull_request`, de un *fork* o de otra rama no es evidencia), ninguna sin
  terminar y ninguna en rojo (`cancelled`/`skipped` no cuentan; revisión I-1), que todas las entradas de
  [`docs/release-gate.toml`](release-gate.toml) (los «obligatorio antes de la primera `v*`» de los pendientes)
  estén cerradas con evidencia, y que cada dependencia tenga su firma comprobada o una
  excepción escrita (Final M6; `check_dependency_signatures.py check`). Cualquier error de la API falla.
  `sign` y `publish` dependen de él, y `publish` vuelve a ejecutar la misma comprobación justo antes de crear la
  release (así no se reutiliza un resultado viejo al relanzar solo ese job). En modo ensayo se ejecuta pero su
  resultado no detiene el ensayo. Un `push` de una etiqueta `v*` ya no lanza `android.yml` ni `core.yml` (solo
  ramas). Para publicar: espere a que `android.yml` y `core.yml` terminen en verde sobre el commit de `main` y
  después etiquete. **Límite:** la puerta (el flujo, el script y `docs/release-gate.toml`) se lee del commit
  etiquetado. Una etiqueta `v*` sobre un commit cuyo `release.yml` quite o cambie el job `gate` firmaría con la clave
  de publicación; lo que de verdad lo impide es el ruleset de etiquetas `v*` (solo la persona propietaria las crea) y,
  si hay más de una persona, el revisor obligatorio del entorno `release` (CRY-002, abierto en la puerta).
  **Si la puerta se niega por una ejecución que no es evidencia** (una sin terminar, p. ej. `queued` o un
  `pull_request` aún en marcha; una de un *fork* que queda en `action_required`; una programada o manual en rojo
  sobre ese mismo SHA): el mensaje `::error::` del job nombra el flujo y la URL de la ejecución. Espere a que
  termine; o, en **Actions**, cancélela (`cancelled` no cuenta) o vuelva a lanzar la que falló hasta que termine en
  verde (el reintento sustituye su conclusión); una de *fork* que espera aprobación se cancela. Después relance la
  release entera (**Re-run all jobs**): `sign` y `publish` vuelven a pasar la puerta. Nunca se arregla quitando la
  ejecución roja de la evidencia: si el fallo es real, corríjalo en `main` y etiquete el commit nuevo.
- **sign** (`contents: read`, `actions: read`, `environment: release`; el **único** job con los secretos `APK_*`, y
  solo en modo publicación): antes de escribir el keystore vuelve a ejecutar `scripts/release_gate.py` sobre el commit
  etiquetado (relanzar solo este job nunca firma con un resultado viejo de `gate`); no instala el NDK; usa el JDK fijado y solo el zip de build-tools (`apksigner`, `zipalign`)
  que descarga `scripts/build-tools.sh`, comprobado con `buildToolsSha256` de `android/sdk-versions.properties`.
  Escribe el keystore desde base64 con `umask 077` en `$RUNNER_TEMP`, firma con `apksigner sign` (v2 y v3; v1
  desactivado, innecesario con minSdk 34) pasando las contraseñas por variables de entorno (`--ks-pass env:...`),
  borra el keystore en un paso con `if: always()` y comprueba con `scripts/check_apk_cert.py` (sobre
  `apksigner verify --verbose --print-certs`) que hay un único firmante, v3 presente (v2 solo se exige con minSdk
  < 28: con minSdk 34 Android y `apksigner` no consultan v2 si hay bloque v3, y lo dan como no verificado), ni v1 (tampoco
  entradas `META-INF/*.SF|RSA|...`, que `apksigner` no comprueba con minSdk ≥ 24) ni v3.1, que la huella SHA-256
  del certificado es la del certificado de publicación (constante fijada en el script, no leída del README) y que
  `README.md` publica esa misma huella; si no, falla. Sube `EgtKorin-X.Y.Z.apk` y su `.sha256`; la huella medida
  en la APK es la que va a las notas de la release. El SHA-256 de la APK firmada sale además como salida del job:
  `verify-signed`, `run-signed` y `publish` comparan con ese valor el archivo que reciben, no solo con la suma que viaja con él.
- **verify-signed** (`contents: read`, sin secretos): con el SDK y el NDK fijados (`scripts/android-sdk.sh`),
  repite en la APK firmada las comprobaciones de 16 KB y de ABI de la CI (`scripts/check_apk_native.sh`), la de que cada
  función nativa tiene su pareja en la biblioteca de cada arquitectura y `KorinException` conserva su nombre y su
  constructor (`scripts/check_apk_jni.py`: R8 podría cambiarlos), la
  puerta de permisos y manifiesto de la CI (`scripts/check_apk_manifest.py` con `android/expected-permissions.txt`) y
  comprueba que las `.so` son byte a byte las de la APK sin firmar (`scripts/check_apk_engine.py --same-libs-as`).
  Comprueba también con `scripts/check_apk_contents.py`, el mismo guion que `android.yml`, que `NOTICE`, `LICENSE` y
  todo `LICENSES/` van en la APK byte a byte y que no lleva ningún gancho de prueba, ni del analizador ni de la app.
  El job **build** comprueba antes, en la APK sin firmar, que el motor empaquetado es la compilación normal y no
  la variante `heap-stats` (mismas secciones `.text` y `.rodata` que `app/build/generated/jniLibs` y distintas de
  `jniLibsHeapStats`) y que `cargo tree` del motor no activa `test-tuning`, `heap-stats`, `jvm-test` ni `test-hooks`
  (CRY-012).
- **run-signed** (`contents: read`, sin secretos): arranca en un emulador la misma APK firmada que se publica
  (`scripts/check_release_runs.py`).
- **publish** (`contents: write`, `actions: read`, sin secretos; necesita `gate`, `sign`, `verify-signed` y `run-signed`):
  descarga el commit etiquetado y vuelve a ejecutar `scripts/release_gate.py` (si una ejecución de CI falló después
  de `gate`, o se relanza solo este job, no publica); resuelve la etiqueta con la
  API REST (pelando etiquetas anotadas) y exige que apunte al commit compilado (`github.sha`); después crea la
  release `vX.Y.Z` (no prerelease; `gh release create` falla si ya existe, así que nunca reemplaza una publicada)
  con la APK, el `.sha256` y el texto «Huella del certificado: …». Desde el 2026-12-11 (GPL-3.0-only, §6(d)) adjunta
  también el código fuente correspondiente, `EgtKorin-X.Y.Z-source.tar.gz` (`git archive` del *commit* compilado, que
  el job **build** genera y sube como artefacto `release-source`) con su `.sha256`, `LICENSE.txt` y `NOTICE.txt`.
  Antes comprueba que esa fuente es la que hizo **build**, por la huella que da el propio trabajo, y que los dos textos son,
  byte a byte, los del *commit*. Las notas dicen «Licencia: GPL-3.0-only … Código fuente correspondiente: https://github.com/<repo>/tree/vX.Y.Z y el
  archivo … adjunto». **No borre nunca** una etiqueta `v*` publicada: es la referencia del código fuente de su APK.

**Ensayo (dry run), sin publicar nada:** **Actions → release → Run workflow** con `dry_run` marcado (es el valor
por defecto). Como `workflow_dispatch` solo existe para flujos de la rama por defecto, cada *push* a una rama que
cambie `release.yml` lanza también un ensayo. En el ensayo no se ejecutan ni `sign` ni `publish` y no se
referencia ningún secreto: el job **sign-dry-run** (mismas herramientas que `sign`) crea con `keytool` un
keystore desechable, firma con él, exige que la comprobación acepte la huella de esa clave (calculada en el propio
job) y que la comprobación de publicación la **rechace**; **verify-signed-dry-run** repite las comprobaciones de
16 KB, ABI, permisos y manifiesto, textos legales, ganchos de prueba y motor sin cambios sobre esa APK, y **run-signed-dry-run** la arranca.
`dry_run` desmarcado solo se acepta lanzando el flujo sobre una etiqueta `v*`; sobre una rama, falla.

**Primera publicación desde las restricciones de AGP** («Restricciones sobre módulos de AGP 9.5.3»): compare la
salida del paso de firma con la de la publicación anterior (`release.yml` no se ejecuta en la CI de las ramas).

**Ninguna release desde un commit anterior a la tarea 7c (Plan 5b).** La APK lleva la última instantánea publicada de
las listas; desde que se publique Echap (CC-BY-4.0), esa instantánea exige su atribución en `NOTICE` y la pantalla
«Licencias». Esas comprobaciones (`check_notice_covers.py` y la comparación de los activos legales con los del repositorio) las
ejecuta `android.yml`, sobre su propia compilación y la instantánea de su ejecución, y `release.yml` las repite sobre
la APK firmada que publica (`check_notice_covers.py` y `check_apk_contents.py`). Un commit anterior a la 7c ni siquiera
las tiene en `android.yml`, ni, antes de la 7b, la pantalla «Licencias». Residuo razonado: Echap solo se publica desde
`main` (`lists.yml`, jobs `sign` y `publish`), es decir, tras la fusión de la V1, y no hay ninguna release de la app
(solo `lists-current`). Queda en las «Condiciones abiertas» de la ficha de Echap
(`docs/legal/fuentes-de-datos.md`, §9) para el procedimiento de release del Plan 6.

Verificar una APK descargada: `sha256sum -c EgtKorin-X.Y.Z.apk.sha256` y
`apksigner verify --print-certs EgtKorin-X.Y.Z.apk` (la huella debe ser la del README).

## APK de prueba

Cada ejecución de la CI produce una APK instalable **«EgtKorin (prueba)»**: el tipo de compilación `prueba`
de `app/build.gradle.kts` (`initWith(release)`: R8 con las mismas reglas `-keep` de JNI, no depurable),
con identificador `io.github.egt17baa.egtkorin.prueba` y su propio nombre visible
(`app/src/prueba/res/values*/strings.xml`). Se instala **junto a** la app publicada, nunca encima, y no
lleva ninguna clave ni vía de carga de listas de prueba: usa la misma instantánea verificada que la de
publicación. Compilarla en local: `./gradlew :app:assemblePrueba` (APK sin firmar en
`app/build/outputs/apk/prueba/`).

- **En `main`** se firma con la clave de prueba fija ([docs/claves.md](claves.md#3-clave-de-la-apk-de-prueba)):
  cada APK nueva se instala encima de la anterior y conserva ajustes, excepciones y registro. Su
  `versionCode` es el número de ejecución del flujo (crece siempre) y su `versionName`,
  `0.0.0-prueba.<commit>`.
- **En ramas y PR** se firma con una clave desechable creada en el job: se instala, pero para pasar de una
  a otra (o volver a la de `main`) hay que desinstalar antes «EgtKorin (prueba)».

Descargar e instalar desde el móvil:

1. Con la sesión de GitHub iniciada en el navegador del móvil (los artefactos no se pueden descargar sin
   sesión), abra **Actions → android**, la ejecución del commit que quiera (en `main`, para conservar los
   datos) y, en *Artifacts*, **`egtkorin-prueba-<commit>.apk`** (los 12 primeros caracteres del commit).
   Se descarga la APK directamente, sin zip. Se conserva **30 días**.
2. Ábrala desde *Descargas*. La primera vez Android pide permitir que el navegador instale aplicaciones
   desconocidas (*Ajustes → Aplicaciones → acceso especial → Instalar aplicaciones desconocidas*).
3. Si Android dice que la app no es compatible con la instalada o que hay un conflicto de paquete, es que
   la instalada lleva otra firma (una APK de rama, o una clave de prueba rotada): desinstale «EgtKorin
   (prueba)» e instale de nuevo.

Si en `main` falta alguno de los secretos `PRUEBA_*`, el job avisa en la ejecución y no sube APK firmada.

## CI (`.github/workflows/android.yml`)

En cada `push` y `pull_request`. Solo el job auxiliar **gradle dependency cache** descarga dependencias de
Gradle; los demás ejecutan Gradle con `--offline` sobre la caché que él guarda (ver «Caché de dependencias en
CI»). `GRADLE_OPTS` reintenta 7 veces con espera creciente las descargas que fallan con 429/5xx (solo en el
flujo, no en `gradle.properties`); es una segunda línea, no lo que evita los 429.

- **Lo que pasa de un job a otro** para firmarse, ejecutarse o publicarse es el mismo archivo: el job que lo hace da su
  SHA-256 como salida, y el que lo recibe lo compara antes de nada, también antes de escribir la clave
  (`scripts/artifact_sum.sh`; `scripts/test_artifacts_tied.py` recorre `release.yml`, `android.yml` y `lists.yml`).
- **gradle dependency cache** (`gradle-deps`, no es un check obligatorio): ver la sección siguiente.
- **JDK fijado** (`scripts/jdk.sh`): todos los jobs de `release.yml`, `android.yml` y
  `verification-metadata.yml` que usan Java descargan el JDK exacto de `android/sdk-versions.properties`, comprueban su SHA-256 y solo entonces lo usan; un byte distinto para
  el job. `scripts/test_jdk.py` lee los flujos y no admite otro JDK en esos jobs. Para cambiar de versión hacen falta
  las tres claves (`jdk`, `jdkUrl`, `jdkSha256`) y la misma suma en dos sitios que no dependan el uno del otro. Se fijó
  la 21.0.13.1+2, publicada antes del incidente de seguridad que Adoptium tuvo el 24-12-2026 y con el arreglo de
  CVE-2026-114938.
- **build**: checkout SHA-256 manual, validación del wrapper, el JDK fijado, restauración de la caché de dependencias
  de Gradle, `scripts/android-sdk.sh` con caché por el hash de `sdk-versions.properties` (y del script), Rust 1.100.1
  con `rustup` más los tres targets y `cargo-ndk` fijado; `cargo test --locked -p korin-jni --features jvm-test` con
  `KORIN_REQUIRE_JVM=1` (sin JVM falla, no se omite); la compilación completa (`assembleDebug`, `assembleRelease` sin
  firmar con R8, pruebas JVM, `lintDebug`, detekt, ktlint, licensee); la compilación del APK de pruebas instrumentadas;
  la alineación de 16 KB de ambos APK (`zipalign -c -P 16 -v 4` y, en cada `.so`, `llvm-readelf -lW` con todos los
  segmentos `LOAD` alineados a 0x4000 o más, y que las ABI empaquetadas sean exactamente `arm64-v8a`, `armeabi-v7a` y
  `x86_64`, cada una con `libkorin_jni.so`); los permisos y el manifiesto de la APK de release («Permisos»); que
  `assets/trackers.json` de esa APK sea idéntico a `data/trackers.json` («Antivirus de apps (Plan 5a)»); que los
  textos legales sean los del repositorio byte a byte y que los ganchos de prueba, los del analizador en la `.so` de
  cada ABI y los de la app en los `classes*.dex`, estén en la APK debug y en ninguna parte de la de release
  (`scripts/check_apk_contents.py`; el job de la APK de prueba lo ejecuta sobre la suya); que el `assets/trackers.json` de la APK debug sea `data/trackers.json` más la
  firma `e2e-test`, ordenado por id; que `NOTICE` atribuya cada fuente con licencia de atribución del
  `assets/lists/manifest.json` de la APK de release (`scripts/check_notice_covers.py`); que en esa APK la app y su
  biblioteca se encuentren por su nombre (`scripts/check_apk_jni.py`); la
  reproducibilidad de `verification-metadata.xml`, y la subida del APK de depuración como artefacto (7 días).
- **reproducible**: descarga y verifica una vez la instantánea de listas, comprueba que `NOTICE` atribuya sus fuentes
  con licencia de atribución (`scripts/check_notice_covers.py`), copia el árbol con `git archive` a dos
  directorios limpios con rutas de distinta longitud y compila `assembleRelease` en cada uno con
  `--no-build-cache` y `-PlistsSnapshotDir`. Los dos APK sin firmar deben tener el mismo SHA-256; si no, el job
  descomprime ambos y lista las entradas que difieren (`unzip` + `cmp`, más `zipinfo`), porque `diffoscope` no
  está disponible.
- **emulator**: compila el APK de depuración y el de pruebas y ejecuta todas las pruebas instrumentadas
  (`EngineSmokeTest` y las de «Pruebas en el emulador», con `scripts/e2e_dns_stub.py` en el runner) en emuladores x86_64
  con KVM (`reactivecircus/android-emulator-runner`): API 34 (`google_apis`, la minSdk), API 37.0
  (`google_apis`, la imagen x86_64 estable más reciente con páginas de 4 KB) y API 37.2
  (`google_apis_ps16k`, páginas de 16 KB: el cargador del sistema rechazaría una `.so` mal alineada). La
  compilación usa el SDK fijado vía `local.properties`; el emulador y la imagen se instalan en el SDK del
  runner, fuera de la caché. Cada pata declara en la matriz el `page-size` esperado (4096, 4096, 16384) y
  `smoke.sh` falla si `adb shell getconf PAGE_SIZE` no coincide, de modo que la pata de 16 KB no puede pasar
  en verde con un invitado de 4 KB; si no puede medirlo, el error incluye la salida cruda de `getconf`.
  `am instrument` va acotado con `timeout` y tras la ejecución se imprimen las líneas `EgtKorinE2E` de logcat
  (mediciones). Además, el job construye la APK objetivo de `AppScanEndToEndTest` con
  `scripts/build_e2e_target.sh` (SDK fijado, clave efímera), la instala, concede `POST_NOTIFICATIONS` siempre y
  lanza esa clase sola, primero, con su SHA-256; exige la línea `EgtKorinE2E` de cada una de sus ocho pruebas. Después
  corren `AnalyzerEndToEndTest` (con las dos variantes del objetivo), sus dos fases y la prueba del permiso, cada una en
  su paso, y `AppScanWorkerEndToEndTest` (tope de 900 s); al final, `FileScanEndToEndTest` y `WatchEndToEndTest` (Plan
  5b, tareas 27 y 28), cada fase en su paso, con el señuelo `e2e-decoy.apk` instalado, el reemplazo en segundo plano
  del escaneo de apps, el reinicio sticky (`su 0 kill -9`) y un reinicio del sistema con `svc power reboot` (el lector
  del registro continuo se pone al día, se para y se arranca de nuevo tras él, detrás de la marca de reinicio); la ejecución principal excluye las
  cinco clases. Dos patas más de la matriz, API 35 y 36, corren la misma suite que la API 34
  (antes, `measure-only`: solo los dos disparadores de `WatchEndToEndTest`), con el mismo tope de tiempo, y aún
  no son checks obligatorios (ajuste del propietario, en el PR de V1). En cada versión, el paso «real-time proof matrix (API …, R15)»
  corre `RealtimeMatrixTest` con `scripts/realtime_matrix.sh` y deja la tabla fila × resultado en el resumen del job
  y en el artefacto `realtime-matrix-<api>-<target>` (30 días); como API 35 y 36 no son checks obligatorios, la
  prueba de cierre de esas versiones se lee en su tabla. Antes de cada
  `adb logcat -c` entre pasos, el registro continuo se pone al día (`clear_log`, menor m2 de la tarea 7). Cada paso
  pasa además la comprobación de fallos de «Comprobación de fallos de cada paso y estrés de primer plano». El
  nombre del job se fija con `name:` para que la clave nueva no cambie
  los checks obligatorios. **Excepción documentada:** el emulador, `platform-tools` y la imagen del sistema
  los instala `android-emulator-runner` con el sdkmanager del runner y no están fijados por hash; la
  revisión de la imagen (`ro.build.fingerprint`) se registra en el log de cada ejecución.
- **analyzer memory on a small phone (34)** (`small-memory`): las dos APK de **build**, comprobadas por su suma, en un emulador con
  Android 14 al que se le piden 2 GB de memoria (`-lowram`, sin lo que el emulador la sube a 2560 MB, y `mem=2048M` al
  núcleo). Corre solo la prueba de memoria del analizador, con 20 pasadas, y escribe las cifras en el
  registro y en el resumen aunque pase. Es rojo si no corrieron las 20, si murió el analizador, o si hay un
  fallo de la app. El resumen da la memoria que tenía de verdad (`MemTotal`): si no eran 2 GB, mide igual, con un aviso y con
  esa cifra. No es un check obligatorio.
- **files to try on a phone** (`phone-files`): solo en una ejecución lanzada a mano. Hace y sube, 30 días, `prueba-4gb` y
  `prueba-1gb` (carpetas de bytes al azar, que GitHub entrega como un ZIP cada una), `prueba-macro.docx` (la macro es solo
  texto) y `hoja-qr.html` (un enlace y una red wifi, inventados). Las APK para instalar son las de **prueba APK signing** de
  esa misma ejecución; con `update_from`, también la anterior.
- **Lo que el emulador no puede juzgar** (`scripts/bench_known_causes.toml`, leído por `scripts/known_causes.py`): una
  fila de la matriz de tiempo real pasa de roja a «sin juzgar» solo si su línea es exactamente la de una causa conocida,
  en la versión de Android que dice la entrada y antes de su fecha de caducidad (60 días como mucho). Otro valor, otra
  fila, otra versión, un campo de más o de menos, o una entrada caducada: roja. Las filas que dependen del control
  positivo `8c` solo cuentan si `8c` da en esa misma ronda su propia línea conocida. En las filas `stuck-*` se lee campo a
  campo, porque su ruta cambia en cada ronda. Nada deja de ejecutarse: el resumen empieza por las filas sin juzgar, dice
  cuántas corrieron y avisa de la entrada que ya sobra porque su fila pasó.
- **Las pruebas que han corrido, contadas** (`scripts/check_tests_ran.py`): al final del paso de humo compara las pruebas
  instrumentadas de `android/app/src/androidTest` con las que el registro del emulador dice que empezaron y no se
  omitieron. Una de menos es roja y se nombra. Las que corren en otro paso o solo en algunas versiones están en el
  guion, con su motivo.
- **Arranque del emulador** (`scripts/emulator_boot.sh`): si el emulador no llega a arrancar, se intenta una segunda vez, y
  se dice en un aviso y en el resumen. Lo que falla en un emulador ya arrancado es rojo y no se repite.
- **prueba APK** («APK de prueba», arriba; no es un check obligatorio): mismo entorno que `build`; compila
  `:app:assemblePrueba` sin firmar y comprueba con `aapt2 dump badging` el paquete
  `io.github.egt17baa.egtkorin.prueba`, que no hay `application-debuggable` y que el nombre es «EgtKorin
  (prueba)» en todas las etiquetas (`application-label` y `application-label-es` obligatorias), y los permisos,
  el manifiesto y lo que atribuye `NOTICE` como en **build**. Sube la APK
  sin firmar como artefacto de un día para los jobs de firma, que usan solo el JDK fijado y el zip de
  build-tools fijado (`scripts/build-tools.sh`):
  - **prueba APK signing (test key, main)** (`prueba-sign-main`): solo en `push` a `main` y solo si `build`,
    todos los `emulator`, `reproducible` y `prueba-run` terminaron bien en ese mismo push (auditoría general M3), con
    `environment: prueba`; el **único** job que referencia los secretos `PRUEBA_*`. Comprueba antes que los
    cuatro existen (sin leer su valor); si falta alguno, `::warning::` y termina sin subir nada y sin fallar.
    Keystore desde base64 con `umask 077` en `$RUNNER_TEMP`, contraseñas por variables de entorno, borrado en
    un paso `if: always()`.
  - **prueba APK signing (throwaway key)** (`prueba-sign-throwaway`): en todo lo demás (ramas, PR); clave EC
    P-256 creada con `keytool` y borrada dentro de `scripts/sign_throwaway.sh`; no referencia ningún secreto.
    Para probar una actualización con datos en un móvil hacen falta dos APK con la misma clave, y cada ejecución usa una
    distinta. La entrada manual `update_from` (el id completo de un commit anterior) hace que esa ejecución compile
    también la APK de prueba de ese commit (que tiene que ser un antepasado del que corre), con el `versionCode` justo anterior, y firme las dos con la misma clave;
    `scripts/check_update_pair.py` exige que una se pueda instalar sobre la otra. Se instala primero la antigua, se usa, y
    después la nueva encima, sin desinstalar.
  - **prueba APK on an emulator** (`prueba-run`): siempre; la firma con otra clave desechable y la arranca en un emulador
    (`scripts/check_release_runs.py`).

  Los dos primeros firman con `apksigner` (v2 + v3, sin v1) y comprueban con `scripts/check_apk_cert.py` que la APK lleva
  un único firmante con el certificado de esa clave y que la comprobación de publicación la **rechaza** (la
  clave de prueba nunca es la de publicación), la alineación de 16 KB (`zipalign -c -P 16`) y
  `apksigner verify --print-certs`. Suben `egtkorin-prueba-<12 primeros caracteres del commit>.apk` con
  `archive: false` (la APK tal cual) y `retention-days: 30`.

  El check obligatorio **build** también compila `:app:assemblePrueba` en su paso de reproducibilidad de
  `verification-metadata.xml`, para detectar si el tipo `prueba` llegara a necesitar algún artefacto de Maven nuevo.

### Comprobador de enlaces de punta a punta (Plan 5c, tarea 24)

- **Listas de prueba.** El job `emulator` crea una clave efímera, y con ella `scripts/make_test_lists.py` firma una
  carpeta fechada en ese momento (`phishing-ejemplo.test`, `corto.test`…), que entra en la APK por
  `-PlistsSnapshotDir`; `data/keys/lists.pub` se sustituye solo en la copia de trabajo de ese job. Ninguna prueba depende
  así de una publicación ni de los días pasados, y la app no tiene reloj falso. Lo que afirma «Sin coincidencias» llama
  antes a `assertTestListsCurrent()` (`E2eCheckLists.kt`), que exige la clave de prueba (`-e e2eListsKey <hex>`) y listas
  al día. La lista de sufijos de prueba se añade en el dispositivo: las de prueba no llevan fuente que adjuntar, y esos datos son copyleft.
- **Listas grandes.** `scripts/make_big_test_lists.py --entries 636906` (1,5 × la mayor lista real) escribe listas
  sintéticas que se copian al emulador (`-e e2eBigLists <carpeta>`) para `CheckCostTest` y `FilterCostTest`. Una cota
  superada no se afloja: va a revisión, igual que un pico nativo de más de 96 MiB (aviso en el resumen del job).
  Las usa también `FilterSoakTest`, porque la APK de este job solo lleva las listas pequeñas.
- **Clave real y listas publicadas.** Como las APK del job `emulator` confían en una clave efímera, ninguna sale de él
  (`scripts/test_workflow_test_lists.py`), y `EngineSmokeTest` corre además en el job `overdue` (API 34 y 37.2) sobre
  la APK de `build`, con `scripts/engine_smoke.sh`: exige que cada una de sus pruebas se haya ejecutado y pasado, y que
  la app solo confíe en las claves de `data/keys/`.
- **Clases** (`app/src/androidTest/.../check/`): `CheckEndToEndTest` (campo, compartir, `PROCESS_TEXT`, nada guardado,
  ninguna consulta DNS, orden y nombres para TalkBack), `QrEndToEndTest` (imágenes hostiles, `:analyzer` muerto, memoria,
  y `ordinary_photo_time_is_measured`: el tiempo de una foto corriente con un código, primero con `:analyzer` sin
  arrancar y luego ya arrancado, en una línea `photo_qr_ms=…`, sin límite propio; una lectura que agota su plazo sale
  como `agotado`),
  `OldListsEndToEndTest` (listas de hace 8 días, y un resultado que se queda en la pantalla mientras el reloj del emulador
  avanza 8 días: nunca «Sin coincidencias»; con el reloj ahí, tampoco un archivo compartido; pase lo que pase, el script
  deja después el reloj como estaba),
  `HostParityTest` (host del motor frente a
  `new URL(x).hostname` de Chromium, con `host_corpus.tsv` y 2 000 mutaciones de semilla fija; cada enlace en el que el
  navegador abre un host que no está en ninguna tarjeta del informe cae en una clase de ese tipo o es una diferencia, y de
  todos los de esas clases se exige que la app no diga «Sin coincidencias»; el mismo nombre con dos o más puntos finales
  sí puede tenerlo, porque la tarjeta lo enseña; el registro da la versión del WebView y la cuenta de cada clase, y nombra
  los enlaces cuyo host no sale en un informe que sí enseña otros, `host_not_shown`, y los que tienen limpia la tarjeta de
  otro host, con ese host, `other_host_clean`) y `LiveScanEndToEndTest`.
- **`WorkProfileTest`** (`filter/`; `what_is_seen_of_a_work_profile_is_measured`, el último paso, solo con
  `-e e2eProfileApk <ruta>`). Crea un perfil de trabajo en el emulador, instala en él, y solo en él, la app auxiliar
  (`e2e-writer.apk`) y registra una línea `work_profile dns=… app_listed=… file_seen=…`: si el filtro ve el DNS de ese
  perfil, si su app sale en la lista de apps y si se ve un archivo suyo. Es una medida: ningún valor se exige, y una
  imagen que no crea el perfil da `work_profile unavailable: …`. Lo único que falla es que quede un perfil de los que
  creó esta prueba; uno ajeno ni se toca ni se cuenta como suyo.
- **`ZxingCardsHostTest`** (prueba JVM, `app/src/test/.../check/`, con el motor real del equipo). Un lector de QR abre lo
  que dan los analizadores de tarjetas de ZXing (`ResultParser`), que no siempre es lo que se lee a simple vista en el
  texto. `app/src/test/resources/check/zxing-cards.tsv` tiene 258 tarjetas y lo que da para cada una ZXing core 3.5.4:
  si ahí hay un nombre de una lista de peligro, el informe del mismo texto es «Peligro» o no está completo; las
  corrientes salen completas y sin peligro. Una versión nueva de ZXing que lea alguna de otra forma falla aquí.
- **«No hay enlaces que comprobar» y las excepciones de `HostParityTest`.** De cualquier enlace que Chromium abre, que
  no haya enlaces cuenta como un resultado limpio, y es un fallo. Hay dos excepciones, `space_in_the_name` y
  `only_a_dot`, cada una por el texto exacto del enlace y por el host que le da Chromium (`AppAnswer` en
  `HostCorpus.kt`). Con otro signo escapado en el host, un resultado limpio
  sigue siendo un fallo. Se exige además que el informe de `http:⏎//[1:0:2:0:3:0%30:4:0]/` no esté completo si Chromium
  lo abre. Seis enlaces a una IPv6 (cinco con los corchetes en ancho completo o escapados, y `https://ana maria@[::1]/`,
  con un espacio en el usuario) van en una lista aparte del corpus, para no cambiar las mutaciones de la semilla: el
  registro da el host de Chromium de cada uno (`other_brackets`), y los que abra no pueden salir limpios ni sin enlaces.
- **Cámara.** La clave `camera` de la matriz fija la cámara trasera de cada fila (`none` en la 36). Cambiar el permiso
  mata el proceso de la app, así que hay una ejecución por estado: `-e e2eCameraPhase ask|fixed|granted`. Leer un QR a
  través de la lente solo se prueba en un móvil real; `virtual_scene_qr_attempt` (37.0) es un intento que nunca da rojo.
- **Miniaturas de recientes.** `recents_thumbnail case=… shows_text=yes|no|unread` mide si la miniatura enseña el texto
  comprobado: compara cada texto con su imagen en pantalla. Esa captura, la del control y la de cada caso, solo vale
  cuando el texto ya está dibujado en ella (se miran sus propias líneas: el campo entero llega a la barra de estado) y
  dos seguidas son iguales; si no lo están en 10 s, la medida es «unread» con `why=screen_not_drawn`. En el campo de la
  propia app esos lugares no llevan su margen interior: caen un poco arriba y a la izquierda, sobre el borde y la
  etiqueta, y no dicen si su texto está dibujado; lo dicen las líneas de los demás textos del contenido. La app protege
  todas esas pantallas, así que un «yes» es un fallo, sale también como aviso y se escribe siempre como «yes» (salvo con
  `screen_not_drawn`, que lo deja entre paréntesis), aunque el control (la miniatura de la
  otra app) no enseñe su texto; un «no» con el control malo es «unread», y un «unread» también es un fallo: no se
  midió nada. `fixed_seen` da los nombres de los textos fijos de la app que se ven y `content_seen` cuántos hay de los
  demás; el contenido no se escribe nunca. Si un control falla, su miniatura y su captura de pantalla (textos
  inventados) quedan en `recents-controls/`, dentro del artefacto `realtime-matrix-…` de la fila. La imagen se busca
  en la carpeta y un nivel por debajo (Android 17 tiene una subcarpeta), y antes se borra ahí la anterior. Si Android
  no escribió ninguna, la línea dice qué había en la carpeta antes y después (nombres, tamaños y fechas) y qué otras
  carpetas de miniaturas existen. Los casos de miniaturas de `LiveScanEndToEndTest` corren en todas las filas, también
  en la 36, que no tiene cámara pero sí el botón (`camera.any`) y pide el permiso: con el diálogo del permiso o el
  selector de fotos encima (`permission_dialog_over_share`, `permission_dialog_over_own_checker`,
  `photo_picker_over_share`), y con Inicio en cuanto el toque de «Escanear QR», con el permiso concedido, lanza la
  captura (`home_after_the_scan_tap_over_share_1` a `_5`: cinco veces seguidas, cada una con un texto propio). En este
  último, `:scan` se arranca antes y se detiene con SIGSTOP hasta leer la miniatura, así que la captura está encima y no
  puede tener ventana. El lanzamiento se sabe desde dentro del proceso: la llamada (`ActivityMonitor`) y, después, la
  pausa de la pantalla, que Android pide al poner la captura encima; solo entonces sale Inicio. Si no fue así, el caso
  es «unread». No mide
  el arranque en frío de `:scan`, donde Android puede poner además su propia pantalla de inicio. Otro caso
  (`process_text_app_over_share`) selecciona el texto del campo y elige en su barra una app de la APK de pruebas
  (`ReaderActivity`), con la ventana transparente para que se vea lo que tiene debajo: con una opaca no habría nada que
  medir. La entrada de la barra se ejecuta desde la prueba, sin tocar la pantalla.
- **El comprobador de la app** (`own_checker`) se mide con un texto comprobado, y otra vez devolviendo a Android a
  propósito el permiso para hacer la imagen: ese segundo caso solo dice si esa versión enseña el texto.
- **Sin la protección** (`recents_thumbnail_uncovered case=… says=…`). El selector de fotos, la app de la selección y el
  toque de «Escanear QR» se repiten en todas las filas quitando la bandera a propósito justo después del toque, durante
  la espera de la propia app, así que lo que se abre se abre sin ella. El último se intenta hasta cinco veces y para en
  el primer «yes», que basta: solo tiene que enseñar que en esa versión la prueba puede ver el texto. Cada intento sale
  en `recents_uncovered_try`, y `flag_off_before_the_launch` dice si la bandera se quitó antes de lanzar la captura.
  Solo un «yes» ahí, un «no» en el caso de antes (los cinco, en el del toque) y el control de cada una de las dos
  pruebas en «yes» prueban que la protección actúa. Un «no» sale como aviso y no prueba nada de ella: solo que
  esa versión no lo enseña (`this_version_does_not_show_it`). Para el selector de fotos, la fila que lo prueba es la 36, la única donde se vio el texto antes de protegerlo; para el toque de «Escanear QR» son la 35 y la 36.
  Un «no» ahí queda sin explicar (`nothing_proven_it_was_shown_here_before`). Si el toque no había puesto la bandera, la prueba falla, y un texto visto se
  escribe «yes»; «unread» queda para cuando la bandera estaba, se quitó y falló otra parte de la escena.
- **Qué más se anota.** `recents_look` da en cada medida la actividad de encima de la tarea (paquete y clase), y
  `recents_activity_snapshots`, qué había antes y después en `/data/system_ce/0/activity_snapshots`, otra carpeta de
  imágenes de Android (nombres, tamaños y fechas): lo que enseñan esas imágenes no se ha mirado.

### Caché de dependencias en CI

Los jobs `build`, `reproducible`, los cinco `emulator` y `prueba` no descargan nada de Maven Central, Google Maven ni el
Plugin Portal: restauran el directorio de Gradle (`~/.gradle/caches` y `~/.gradle/wrapper`) con
`actions/cache/restore` y `fail-on-cache-miss: true`, comprueban con
`./gradlew --offline :app:syncRobolectricRuntime help` que los plugins (licensee incluido) y los jar
`android-all-instrumented` de Robolectric salen de la caché, y compilan con `--offline`.

- **Único escritor:** el job `gradle-deps` («gradle dependency cache»). La clave es
  `gradle-deps-v1-<SO>-<hash>` del hash de `android/**/*.gradle.kts`, `android/gradle.properties`,
  `android/gradle/libs.versions.toml`, `android/gradle/verification-metadata.xml`,
  `android/gradle/wrapper/gradle-wrapper.properties` y `android/sdk-versions.properties` (fija el JDK, y el directorio
  guarda también lo ya compilado); los demás jobs reciben esa clave como salida del job.
- **Acierto:** `gradle-deps` solo consulta la clave (`lookup-only`) y termina en segundos.
- **Fallo:** ejecuta una vez, con red y con la verificación de SHA-256, todas las tareas de Gradle que usan
  los otros jobs (la lista de `build` las contiene todas) más la pasada `--write-verification-metadata` de
  `build`; comprueba el resultado con `--offline` y lo guarda con `actions/cache/save`. Si algo falla no
  guarda nada: una caché parcial con esa clave no se reescribiría nunca.
- **Ámbito:** lo guardado por un `push` a `main` se restaura desde todas las ramas y PR. Una rama o PR cuyas
  dependencias difieran de `main` calienta su propio ámbito una vez (un solo job, sin descargas en paralelo).
- **Si `gradle-deps` falla**, los otros jobs se ejecutan igualmente (`if: !cancelled()`) y fallan en la
  restauración: un job omitido por una dependencia fallida contaría como check obligatorio superado.
- **Por qué** (diciembre de 2026, ejecuciones 47613191944, 47615740010 y 47617678710): con
  `actions/setup-java` y `cache: gradle` los cinco jobs compartían una clave y la guardaba el primero en
  terminar, un job `emulator`, cuyo directorio de Gradle no tiene el runtime de Robolectric, lint, detekt ni
  ktlint. Una clave guardada no se reescribe, así que `build` descargaba esos artefactos de Maven Central en
  cada ejecución y a veces recibía 429; en una PR sin caché en `main` los cinco jobs descargaban todo a la vez
  (429 en el plugin licensee).
- `release.yml` (sin cachés a propósito) y `verification-metadata.yml` (directorio de Gradle vacío a
  propósito) no usan esta caché.

`core.yml` compila `korin` y lo pasa en `KORIN_BIN` a las pruebas de Python (`scripts/test_fetch_snapshot.py`
lo necesita), en lugar de dejar que la prueba lo compile.

Acciones de terceros, todas fijadas a un commit (herramientas de CI: no se enlazan ni se distribuyen):

| Acción | Versión | Commit | Licencia |
|---|---|---|---|
| `actions/cache` | v6.1.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | MIT |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | MIT |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | MIT |
| `gradle/actions/wrapper-validation` | v6.4.1 | `8da46b539cd8fe6ab27ca75128919a18d757604c` | MIT |
| `reactivecircus/android-emulator-runner` | v2.38.0 | `a421e43855164a8197daf9d8d40fe71c6996bb0d` | Apache-2.0 |

`gradle/actions/setup-gradle` no se usa: su caché por defecto («enhanced») es un componente propietario
(`gradle-actions-caching`). La caché de Gradle la dan `actions/cache/restore` y `actions/cache/save` (mismo commit que
`actions/cache`).
