# Android

## Entorno

El entorno de compilación Android es reproducible: las versiones están fijadas en
`android/sdk-versions.properties` y `scripts/android-sdk.sh` las instala tanto en local como en CI
(`ubuntu-latest`).

| Componente | Versión | Fuente |
|---|---|---|
| command-line tools | 24.0 (`commandlinetools-linux-17093898`) | `repository2-3.xml` de dl.google.com, canal estable |
| plataforma | `android-36` (compileSdk/targetSdk 36, minSdk 26) | idem |
| build-tools | 36.0.0 | idem |
| NDK | 29.0.14206865 (r29) | idem |
| cargo-ndk | 4.1.2 (Apache-2.0 OR MIT) | crates.io |

El manifiesto de Google solo publica SHA-1 de las command-line tools. El `cmdlineToolsSha256` fijado
se calculó al descargar el zip por TLS desde dl.google.com tras comprobar que su SHA-1 coincidía con
el del manifiesto. El script aborta si el SHA-256 no coincide.

### Instalación

```sh
scripts/android-sdk.sh "$HOME/android-sdk"      # idempotente; imprime ANDROID_HOME=<dir>
export ANDROID_HOME="$HOME/android-sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
```

Si cambias `ndk` en `sdk-versions.properties`, ajusta también `ANDROID_NDK_HOME`.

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
