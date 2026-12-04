# Android

## Entorno

El entorno de compilación Android es reproducible: las versiones están fijadas en
`android/sdk-versions.properties` y `scripts/android-sdk.sh` las instala tanto en local como en CI
(`ubuntu-latest`).

| Componente | Versión | Fuente |
|---|---|---|
| command-line tools | 24.0 (`commandlinetools-linux-17093898`) | `repository2-3.xml` de dl.google.com, canal estable |
| plataforma | `android-37.2` (compileSdk 37.2, targetSdk 37, minSdk 26) | idem |
| build-tools | 37.0.0 | idem |
| NDK | 30.0.16248370 (r30) | idem |
| cargo-ndk | 4.1.2 (Apache-2.0 OR MIT) | crates.io |

El manifiesto de Google solo publica SHA-1 de las command-line tools. El `cmdlineToolsSha256` fijado
se calculó al descargar el zip por TLS desde dl.google.com tras comprobar que su SHA-1 coincidía con
el del manifiesto. El script aborta si el SHA-256 no coincide.

### Requisitos previos

- JDK 17 o superior (se probó con OpenJDK 21), necesario para `sdkmanager` y Gradle.
- `curl` y `unzip`.
- Linux x86_64 (el script descarga las command-line tools de Linux).

### Instalación

```sh
scripts/android-sdk.sh "$HOME/android-sdk"      # idempotente; imprime ANDROID_HOME=<dir>
export ANDROID_HOME="$HOME/android-sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$(sed -n 's/^ndk=//p' android/sdk-versions.properties)"
```

`ANDROID_NDK_HOME` se deriva de `sdk-versions.properties`, de modo que no queda desfasado al subir el NDK.
Si cambia `cmdlineToolsSha256`, el script reinstala las command-line tools (marcador
`cmdline-tools/.pinned-sha256`). No se instala `platform-tools`: la compilación no lo necesita.

### Licencia del SDK

El script ejecuta `yes | sdkmanager --licenses`, es decir, acepta las licencias del Android SDK en
nombre de quien lo ejecuta. El SDK y el NDK son herramientas de compilación: no se redistribuyen con
EgtKorin ni se incluyen en el repositorio, y el APK resultante no los contiene (salvo las librerías
estáticas del NDK que enlaza el compilador). Quien no acepte esas condiciones no debe ejecutar el script.

### Rust para Android

Toolchain del workspace: 1.97 (`core/rust-toolchain.toml`).

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android --toolchain 1.97
cargo +1.97 install cargo-ndk --version 4.1.2 --locked   # versión = cargoNdk en sdk-versions.properties
```

`cargo-ndk` es una herramienta de compilación (no se enlaza ni se distribuye), por lo que no entra en
`NOTICE` ni en la comprobación de licencias directas.

## Compilar

Desde `android/` (con `ANDROID_HOME` y `ANDROID_NDK_HOME` como arriba, o `android/local.properties` con `sdk.dir=...`):

```sh
./gradlew :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:licensee detekt ktlintCheck
```

- `buildRustLibs` (conectada a `preBuild`) ejecuta `cargo ndk` desde `core/`, de modo que se aplican
  las opciones de enlazado de 16 KB de `core/.cargo/config.toml`, y deja las `.so` en
  `app/build/generated/jniLibs`. `-Pegtkorin.abis=x86_64` compila una sola ABI (por defecto,
  `arm64-v8a,armeabi-v7a,x86_64`). Una `RUSTFLAGS` exportada se descarta para no perder esas opciones.
- Las pruebas JVM compilan antes la `libkorin_jni.so` del equipo (`cargo build -p korin-jni --release
  --locked`, tarea `buildHostKorinJni`) y la cargan: si falta, `KorinNativeHostTest` falla con un mensaje claro.
- `assembleRelease` genera un APK **sin firmar** con R8; las reglas `-keep` de `app/proguard-rules.pro`
  protegen `KorinException` y `KorinNative`, que el código nativo busca por nombre.
- Maven Central puede responder 429 (límite de peticiones): vuelva a lanzar la orden tras una pausa. No hay
  espejos configurados en el repositorio.
- Compose 2026.12.00 (1.13) exige `compileSdk` 37.1 o superior; por eso la plataforma es `android-37.2`.

### Instantánea de listas incluida

El APK lleva una copia de las listas de la release `lists-current`, verificada antes de empaquetarla.

- La tarea `fetchListsSnapshot` (conectada a las variantes como directorio de assets generado, de modo que
  `assemble*`, `lint` y compañía dependen de ella) construye el CLI `korin` (`buildKorinCli`) y ejecuta
  `scripts/fetch_snapshot.py`: descarga `manifest.json`, `manifest.sig` y cada lista de
  `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/`, comprueba la firma con
  `korin manifest verify --public data/keys/lists.pub` y, después, tamaño y SHA-256 de cada lista contra el
  manifiesto firmado. La tarea elimina de la raíz de assets cualquier resto que no sea `lists/`. Solo si todo pasa se escribe `app/build/generated/assets/lists/lists/` (el APK las
  incluye en `assets/lists/`); si algo falla, el script sale con 1 y no deja salida parcial. No existe ningún
  modo para omitir la verificación.
- Caché: la entrada de la tarea es el `generated_at` de `manifest.json` remoto (una petición de menos de
  1 MiB, vía `ValueSource`). Si no cambia, la tarea sigue al día y no descarga nada. Ese valor solo es una
  clave de caché: nunca se confía en él, la tarea verifica todo lo que descarga.
- Compilación sin red: `./gradlew :app:assembleDebug -PlistsSnapshotDir=<carpeta>` ejecuta
  `fetch_snapshot.py --from <carpeta>`, con las mismas comprobaciones, sobre una carpeta local (por ejemplo,
  una descarga previa). Una ruta relativa se interpreta respecto al directorio del proyecto raíz de Gradle
  (`android/`), no respecto al directorio desde el que se lanzó el demonio. La CI usa siempre la release real.
- La clave pública del manifiesto se genera en la compilación (`generateListsPublicKey`) como recurso
  `raw/lists_pub` a partir de `data/keys/lists.pub`; no hay copia manual en `android/`.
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
  :app:testDebugUnitTest :app:licensee :app:lint detekt ktlintCheck
./gradlew :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:licensee detekt ktlintCheck   # con verificación
```

### Interfaz y pruebas de interfaz

- Desenfoque de cristal: Haze (`haze` + `haze-blur`, Apache-2.0), solo en Android 12+ (API 31); por debajo se usa
  translucidez sin desenfoque.
- Pruebas de Compose en la JVM con Robolectric 4.18.1 (MIT, solo `testImplementation`; no entra en el APK) y
  `ui-test-junit4` (Apache-2.0). `ui-test-manifest` es `debugImplementation`: no llega al APK de release.
- Los `android-all-instrumented` de Robolectric (SDK 26 y 35, los de `@Config(sdk = ...)`) son código que se ejecuta en
  la JVM de las pruebas, así que no se dejan a su resolvedor propio (que no verifica SHA-256): los resuelve Gradle
  mediante la configuración `robolectricRuntime` (sus SHA-256 están en `verification-metadata.xml`), la tarea
  `syncRobolectricRuntime` los copia a `app/build/robolectric-deps` y las pruebas se ejecutan con
  `robolectric.offline=true` y `robolectric.dependency.dir` apuntando ahí. Robolectric no descarga nada ni usa
  `~/.m2`. Si una prueba pide otro nivel de SDK, añada su `android-all-instrumented` a `robolectricRuntime`
  (la versión exacta sale del error `offline` de Robolectric) y regenere los metadatos.

### Wrapper de Gradle

`gradlew` usa Gradle 9.9.3 con `distributionSha256Sum` fijado, y `gradle/wrapper/gradle-wrapper.jar` es el de esa
versión (SHA-256 `621008af...daf8`, igual al publicado en
`https://services.gradle.org/distributions/gradle-9.9.3-wrapper.jar.sha256`). La CI validará el wrapper
(`gradle/actions/wrapper-validation`); lo añade la Task 6.
