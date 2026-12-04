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

### Wrapper de Gradle

`gradlew` usa Gradle 9.9.3 con `distributionSha256Sum` fijado, y `gradle/wrapper/gradle-wrapper.jar` es el de esa
versión (SHA-256 `621008af...daf8`, igual al publicado en
`https://services.gradle.org/distributions/gradle-9.9.3-wrapper.jar.sha256`). La CI validará el wrapper
(`gradle/actions/wrapper-validation`); lo añade la Task 6.
