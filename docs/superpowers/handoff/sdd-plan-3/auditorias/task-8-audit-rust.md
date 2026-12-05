# Tarea 8 — Auditoría Rust del puente JNI (`core/crates/korin-jni`)

Revisor: Doctor Rust PhD. Skills invocadas: `doctor-rust-phd:doctor-rust`,
`doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:unsafe-ffi`, `doctor-rust-phd:rust-movil`.
Modo: solo lectura (no se ha modificado, commiteado ni empujado nada del repo; todas las compilaciones
usaron `CARGO_TARGET_DIR` en el scratchpad).

Requisito del usuario que guía la severidad: **"no quiero que el motor falle"** — ninguna entrada,
por absurda que sea, debe abortar el proceso de la app.

## Resumen

El puente está bien construido: no hay `unsafe` propio salvo `#[unsafe(no_mangle)]`, todo el manejo de
punteros lo hace `jni` 0.22.4, cada entrada pasa por un doble `catch_unwind`, los `null` y las
longitudes se comprueban antes de copiar, la excepción pendiente tiene precedencia y no se hace
ninguna llamada JNI no segura con excepción pendiente. La `.so` exporta exactamente los tres
símbolos `Java_*` y tiene los `LOAD` alineados a 0x4000 en las tres ABI (verificado). **No hay
hallazgos críticos (UB o abort alcanzable con entradas normales).**

Los dos puntos que sí pueden romper el requisito "el motor nunca falla" son de robustez:

1. `nativeCheckListFile` copia el `byte[]` entero a un `Vec` con asignación infalible y sin tope en
   Rust: si `malloc` falla (32 bits, poca RAM, lista grande) el proceso **aborta** y `catch_unwind` no
   lo puede evitar.
2. El invariante `panic = "unwind"` solo lo protege un comentario; una variable de entorno
   (`CARGO_PROFILE_RELEASE_PANIC=abort`) lo anula en silencio y ninguna prueba ejercita el pánico con
   el perfil `release`.

Cuenta: **Crítico 0 · Importante 2 · Menor 9.**

## Resultado de herramientas

| Comprobación | Resultado |
|---|---|
| `cargo test --locked -p korin-jni` | 13/13 OK (`tests/api.rs`) |
| `KORIN_REQUIRE_JVM=1 cargo test -p korin-jni --features jvm-test` | 8/8 OK (JVM real con `-Xcheck:jni`; el pánico forzado llega como `KorinException`) |
| `cargo clippy -p korin-jni --all-targets --features jvm-test -- -W clippy::pedantic -W clippy::nursery -W clippy::undocumented_unsafe_blocks` | Sin avisos de corrección; solo 3 de documentación (`too_long_first_doc_paragraph`, `missing_panics_doc` en `nativeForcePanic`) y 2 de estilo en `tests/jvm.rs` |
| `cargo deny --all-features check` | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 build --release -p korin-jni` (NDK 30.0.16248370, cargo-ndk 4.1.2) | Compila. `llvm-readelf -lW`: todos los `LOAD` con `Align 0x4000` en las 3 ABI. `llvm-nm -D --defined-only`: solo `Java_…_nativeCheckListFile`, `…_nativeVerifyManifest`, `…_nativeVersion`. `NEEDED`: `libdl.so`, `libc.so`. `BIND_NOW`, `GNU_STACK` RW (no ejecutable). **Sin `DT_SONAME` ni nota GNU build-id** (ver M6). |
| Miri | No aplicable de forma útil: no hay `unsafe` propio y Miri no ejecuta una JVM. |

Código de terceros leído para fundamentar los hallazgos: `jni-0.22.4/src/env.rs`
(`EnvUnowned::with_env` l. 4793, `EnvOutcome::resolve_inner` l. 4700, `throw`/`throw_new` l. 1014/1095,
`find_class` l. 694, `convert_byte_array` l. 3368), `jni-0.22.4/src/errors/policy.rs`
(`ThrowRuntimeExAndDefault` l. 186-245), `jni-0.22.4/src/strings/ffi_str.rs` l. 109-120,
`cargo-ndk-4.1.2/src/cargo.rs` l. 180-234, `ed25519-compact-2.6.1/src/ed25519.rs`.

## Verificaciones positivas (sin hallazgo)

- **Unwind a través de FFI**: `entry` (`lib.rs:92-117`) ejecuta el cuerpo en `catch_unwind`, y todo
  ello dentro de `EnvUnowned::with_env`, que añade otro `catch_unwind` (`env.rs:4801`); `resolve`
  envuelve además los manejadores de error en un tercer `catch_unwind` (`env.rs:4713-4731`). Ningún
  pánico puede cruzar el `extern "system"`.
- **`AssertUnwindSafe`**: correcto. Lo único capturado es `&mut Env` (estado lógico: excepción
  pendiente, que `throw_korin` consulta antes de actuar) y referencias locales de solo lectura. No hay
  estado Rust compartido que pueda quedar a medias (sin `static`, sin `Mutex`, sin `RefCell`).
- **Pánico al soltar la carga del pánico**: `lib.rs:107-109` lo captura y hace `mem::forget` del
  segundo payload. Correcto (la doble excepción no puede abortar aquí).
- **Pánico en `Drop`**: los únicos `Drop` en juego son `MUTF8Chars` (`ReleaseStringUTFChars`) y
  `AttachGuard` (unowned, `detach_impl(false)` solo registra con `log`). Ninguno entra en pánico.
- **Excepción pendiente**: tras cualquier `Err` de JNI el cuerpo sale con `?`; después solo se llama a
  `exception_check` (seguro con excepción pendiente). `throw_korin` respeta la excepción pendiente
  (p. ej. `OutOfMemoryError`), tal como documenta `docs/formats.md`.
- **Fallback**: si `KorinException` no se pudiera encontrar, `find_class` del crate captura y limpia
  `NoClassDefFoundError` (`env.rs:706-724`) → `throw_korin` devuelve `Err` → `with_env` devuelve `Err` →
  `ThrowRuntimeExAndDefault::on_error` lanza `RuntimeException("Rust error: …")`, que
  `BundledLists.verify()` captura. Las reglas R8 (`proguard-rules.pro`) mantienen la clase y su
  constructor `(String)`.
- **Referencias locales**: solo se crean un puñado por llamada (cadenas de entrada, el `JString` de
  salida, la clase de la excepción); no hay bucles que creen referencias, así que la tabla local
  (mínimo 16 garantizadas, ART crece) no se desborda. El `JString<'local>` devuelto está ligado al
  marco del llamador: correcto.
- **Hilos**: no se crean hilos ni se hace attach/detach; se usa la vinculación del hilo llamador
  (`EnvUnowned`). Sin estado global → reentrante y seguro desde varios hilos.
- **Conversiones**: `jlong → u64` con `try_from` (negativo → `negative size`, `lib.rs:215`); la
  comparación `len == size` se hace en `u64` (`lib.rs:219`), correcta también en armeabi-v7a, donde
  `usize` es de 32 bits y `size` puede superar `usize::MAX` sin truncarse. `ListEntry::check` usa
  `saturating_add(1)` (`manifest.rs:56`): `size = u64::MAX` no desborda.
- **Topes antes de copiar**: `sig` exactamente 64 y `manifest` ≤ 1 MiB se comprueban con
  `GetArrayLength` antes de `convert_byte_array` (`lib.rs:179-192`); `api` vuelve a comprobarlo
  (`api.rs:66-71`).
- **Salida JSON**: `serde_json` escapa `"`, `\` y los controles < 0x20 (`\u0000` incluido), así que la
  cadena no lleva NUL crudos; los caracteres fuera del BMP los convierte `JString::new` a MUTF-8
  (pares sustitutos) correctamente. `MiniJson` en Kotlin rechaza enteros fuera de `Long`.
- **Cripto**: `ed25519-compact` rechaza claves de orden pequeño (`WeakPublicKey` → `bad public key`) y
  `S` no canónica (`sc_reject_noncanonical`); la firma cubre el contexto de dominio
  `EgtKorin manifest v1\0` y el JSON solo se parsea tras verificar.
- **Pila**: `serde_json` limita la recursión a 128; no hay recursión propia. Sin riesgo de stack
  overflow con entradas adversas.
- **16 KB**: `core/.cargo/config.toml` aplica `-z max-page-size=16384` a los tres triples; Gradle quita
  `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` (`app/build.gradle.kts:129-133`); cargo-ndk 4.1.2 no pisa los
  rustflags del proyecto (`cargo.rs:229-234`) y con NDK ≥ r28 ya es el valor por defecto para 64 bits.
  CI (`android.yml`, paso "16 KB alignment") lo verifica sobre los APK. Comprobado localmente: 0x4000.
- **Higiene de símbolos**: solo los tres `Java_*` exportados; `nativeForcePanic` no existe en la
  build release (feature `jvm-test`, y `compile_error!` si se activa para Android, `lib.rs:32-36`).
- **Dependencias**: `jni` (MIT OR Apache-2.0), `serde`, `serde_json`, `hex` y `korin-core`; `cargo
  deny` y `scripts/check_direct_licenses.py` en CI; job semanal de advisories.

## Hallazgos

| # | Severidad | Categoría | Ubicación | Problema |
|---|---|---|---|---|
| I1 | Importante | Robustez / memoria | `korin-jni/src/lib.rs:213-225`, `lib.rs:131-140`; `jni-0.22.4/src/env.rs:3381` | Copia completa e infalible del `byte[]` de la lista, sin tope en Rust: fallo de `malloc` ⇒ abort |
| I2 | Importante | Pánicos / build | `core/Cargo.toml` `[profile.release]`; `android/app/build.gradle.kts:129-133`; `lib.rs` | `panic = "unwind"` sin guarda en compilación ni prueba en `release` |
| M1 | Menor | JNI / política de error | `jni-0.22.4/src/errors/policy.rs:203-226`; `lib.rs:116` | `ThrowRuntimeExAndDefault::on_panic` lanza sin `exception_check`; los fallos de último recurso devuelven `null` sin excepción y se registran en `log` sin logger |
| M2 | Menor | Documentación / strings | `lib.rs:29-30`, `lib.rs:142-146`; `jni-0.22.4/src/strings/ffi_str.rs:112-117` | Las cadenas mal formadas no producen `KorinException`: se decodifican con pérdida (U+FFFD) |
| M3 | Menor | API / validación | `api.rs:72-74` frente a `api.rs:47-51,104` | `publicHex` acepta mayúsculas; `sha256Hex` no |
| M4 | Menor | Memoria | `lib.rs:142-146` | `publicHex`/`sha256Hex` sin tope de longitud antes de `GetStringUTFChars` + `to_string` |
| M5 | Menor | Diseño / testabilidad | `lib.rs:179-192, 215-224` | Las puertas de longitud y la conversión `jlong` viven en closures JNI, no en `api` (sin pruebas puras) |
| M6 | Menor | Android / diagnóstico | `core/.cargo/config.toml`; `[profile.release]` | La `.so` no tiene `DT_SONAME` ni GNU build-id |
| M7 | Menor | Fuga de información | `korin-core/src/manifest.rs:198`; `api.rs:75` | El texto de error de `serde_json` (con fragmentos del manifiesto) llega a la UI |
| M8 | Menor | CI / cobertura | `.github/workflows/core.yml` (`fuzz-smoke`, `clippy`) | Sin fuzz de la capa `api`/`ListEntry::check`; corpus no persistido; `jvm.rs` no pasa clippy en CI; el fuzz no corre en `push` |
| M9 | Menor | Cadena de suministro | `core/deny.toml` | Falta `[graph] targets` y `wildcards = "deny"`; `[advisories]` sin `unmaintained`/`unsound` explícitos |

### I1 — Copia infalible y sin tope del `byte[]` de `nativeCheckListFile` (Importante)

**Evidencia.** `lib.rs:215-224` solo exige que `bytes.length == size`, y `size` es un `jlong`
arbitrario (hasta 2^63−1). Después, `read_bytes` llama a `env.convert_byte_array`, que hace
`let mut vec = vec![0u8; length as usize];` (`jni-0.22.4/src/env.rs:3381`): asignación **infalible**.
Si el asignador no puede servirla, Rust llama a `handle_alloc_error`, que **aborta el proceso**
(`SIGABRT`); `catch_unwind` no captura un abort (el propio `Cargo.toml` lo reconoce: "allocation
failure still aborts the process regardless of this setting"). Además:

- El pico de memoria es ≥ 2× el fichero: el `byte[]` en el heap de ART + la copia nativa + 64 KiB del
  búfer de `ListEntry::check` (`manifest.rs:57`), que vuelve a copiar trozo a trozo un `&[u8]` que ya
  está en memoria.
- En `armeabi-v7a` (espacio de direcciones de 32 bits, a menudo fragmentado) una reserva contigua de
  decenas de MiB puede fallar aunque haya RAM libre. Kotlin limita hoy a 64 MiB
  (`BundledLists.kt:100`), pero la frontera nativa no impone nada propio, y la documentación
  (`lib.rs:216-217`, `docs/formats.md` "sin reservar memoria") da a entender que la copia está acotada.
  En el futuro la descarga de listas usará este mismo método con ficheros de la red.

Esto contradice directamente "el motor nunca falla": un fallo de memoria debería ser una
`KorinException` (o un `OutOfMemoryError` de Java, que `BundledLists` ya captura), nunca un tombstone.

**Corrección (recomendada: no copiar).** Hashear en streaming desde el array de Java con un búfer fijo,
de modo que la memoria nativa sea O(64 KiB) sea cual sea `size` (boceto: no se ha compilado, porque
la revisión es de solo lectura):

```rust
// lib.rs — lector sobre un byte[] de Java, sin copia completa.
struct JByteArrayReader<'a, 'l> {
    env: &'a Env<'l>,
    array: &'a JByteArray<'l>,
    pos: usize,
    len: usize,
}

impl std::io::Read for JByteArrayReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.len - self.pos);
        if n == 0 {
            return Ok(0);
        }
        // jbyte = i8: leemos en un búfer i8 y lo reinterpretamos sin unsafe.
        let mut tmp = [0i8; 64 * 1024];
        let n = n.min(tmp.len());
        let start = i32::try_from(self.pos).map_err(std::io::Error::other)?;
        self.array
            .get_region(self.env, start, &mut tmp[..n])
            .map_err(std::io::Error::other)?;
        for (d, s) in buf.iter_mut().zip(&tmp[..n]) {
            *d = s.to_ne_bytes()[0];
        }
        self.pos += n;
        Ok(n)
    }
}
```

y en `api.rs` exponer `check_list_reader(sha256_hex, size, r: impl Read)` (que ya existe en
`ListEntry::check`), con un tope propio aplicado **antes** de leer:

```rust
/// Largest list file accepted (mirrors BundledLists.MAX_LIST_BYTES).
pub const MAX_LIST_BYTES: u64 = 64 << 20;
pub fn check_list_size(size: i64, array_len: usize) -> Result<u64, String> {
    let size = u64::try_from(size).map_err(|_| "negative size".to_owned())?;
    if size > MAX_LIST_BYTES { return Err("list file larger than 64 MiB".into()); }
    if u64::try_from(array_len).ok() != Some(size) {
        return Err("file size does not match manifest".into());
    }
    Ok(size)
}
```

Nota: `get_region` captura internamente `ArrayIndexOutOfBoundsException` y no deja excepción
pendiente; con excepción pendiente devolvería `Err(JavaException)` y el `?` saldría limpio. Si se
prefiere mantener la copia: reservar con `Vec::try_reserve_exact(len)` (fallible) y rellenar con
`get_region`, mapeando el error a `Failure::Message("not enough memory")`, en lugar de
`convert_byte_array`. Para `ListEntry::check` con un slice en memoria, `hasher.update(bytes)` directo
evita el búfer de 64 KiB. Prueba: JVM test con `size = 64 MiB + 1` → mensaje de tope y ninguna
asignación; propiedad en `api` (ver plan, P4/P5).

### I2 — `panic = "unwind"` protegido solo por un comentario (Importante)

**Evidencia.** Toda la estrategia "un pánico es una `KorinException`" depende de que la `.so` de
release se compile con `panic = "unwind"` (`core/Cargo.toml`, `[profile.release]`). Pero:

- `CARGO_PROFILE_RELEASE_PANIC=abort` (o `--config profile.release.panic="abort"`, o un
  `[profile.release]` en un `config.toml` de usuario en `~/.cargo/`) lo anula sin aviso. La tarea
  `cleanCargoEnvironment` (`app/build.gradle.kts:129-133`) solo elimina `RUSTFLAGS` y
  `CARGO_ENCODED_RUSTFLAGS`; `-C panic=abort` vía `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` también se
  sumaría a los flags del `config.toml`.
- Ninguna prueba ejercita el pánico con el perfil `release`: `tests/jvm.rs` corre con `cargo test`
  (perfil `dev`), y la prueba del emulador (`EngineSmokeTest`) no provoca pánicos. Una regresión a
  `abort` pasaría todo el CI y solo se notaría como cierre de la app en un dispositivo.

**Corrección.**

```rust
// lib.rs, junto al compile_error! de jvm-test
#[cfg(panic = "abort")]
compile_error!(
    "korin-jni must be built with panic = \"unwind\": every JNI entry point relies on \
     catch_unwind to turn panics into KorinException (see core/Cargo.toml)"
);
```

`cfg(panic = "...")` es estable desde Rust 1.60, así que convierte el comentario en una garantía de
compilación para cualquier vía de configuración. Además: en `cleanCargoEnvironment` eliminar también
`CARGO_PROFILE_RELEASE_PANIC` y `CARGO_TARGET_*_RUSTFLAGS`, y en `android.yml` ejecutar también
`cargo test --locked --release -p korin-jni --features jvm-test` (segundos de coste) para que la
prueba del pánico cubra el perfil que se distribuye.

### M1 — Política de último recurso de `jni` (Menor)

`ThrowRuntimeExAndDefault::on_panic` (`policy.rs:203-226`) llama a `env.throw(...)` **sin**
`exception_check`, a diferencia de `on_error`. Llamar a `Throw` con una excepción pendiente no está
permitido por la especificación JNI y, con CheckJNI (activo por defecto en APK depurables), ART puede
hacer `JniAbort`. Solo se alcanza si `entry` entra en pánico fuera del `catch_unwind` interno *después*
de que haya una excepción pendiente (en la práctica: un pánico dentro de `jni` durante
`throw_korin`), así que es casi inalcanzable. Además, `on_internal_jni_error`/`on_internal_panic`
devuelven `T::default()` (`null`) **sin** excepción y solo lo registran con `log::error!`, que no va a
ningún sitio porque no hay logger instalado; Kotlin recibe `null` en un `String` no anulable (hoy
termina en un `NullPointerException` que `BundledLists` captura como `RuntimeException`).

**Corrección.** Implementar una `ErrorPolicy` propia (`ThrowKorinAndDefault`) que en `on_error` y
`on_panic` haga `if env.exception_check() { return Ok(T::default()) }` y lance `KorinException`, o
reducir el riesgo haciendo `throw_korin` libre de pánicos. Opcional: `android_logger` (MIT/Apache)
para que los `log::error!` de `jni` lleguen a logcat.

### M2 — Cadenas mal formadas: la doc promete un rechazo que no existe (Menor)

`lib.rs:29-30` afirma que "malformed strings … become `KorinException`", pero `try_to_string`
decodifica MUTF-8 con `String::from_utf8_lossy` como reserva (`ffi_str.rs:112-117`): un sustituto
suelto se convierte en U+FFFD sin error. No tiene impacto de seguridad (la validación hex posterior
rechaza cualquier no-ASCII), pero la documentación es inexacta. **Corrección:** corregir el doc
("se decodifican con pérdida y la validación hex los rechaza") o comprobar `mutf8_chars` y rechazar
si contiene bytes no ASCII antes de convertir (lo que también resuelve M4 sin asignación Rust).

### M3 — `publicHex` acepta mayúsculas, `sha256Hex` no (Menor)

`hex::decode_to_slice` (`api.rs:73`) acepta `A-F`; `check_list_file` exige minúsculas con
`is_lower_hex` (`api.rs:47-51, 104`). Inconsistencia de contrato (y afecta a las propiedades de
mutación del plan: un cambio de caja en la clave sigue siendo válido). **Corrección:** validar
`is_lower_hex(public_hex, 64)` antes de decodificar y documentarlo en `docs/formats.md`, o documentar
que la clave acepta ambas cajas.

### M4 — Cadenas de entrada sin tope (Menor)

`read_string` (`lib.rs:142-146`) llama a `GetStringUTFChars` (copia en ART) y a `to_string`
(asignación Rust infalible) sobre cadenas de cualquier longitud, aunque solo se aceptan 64
caracteres. Un `String` de cientos de MiB desde Kotlin provocaría dos copias grandes y, en el peor
caso, un abort por memoria. Hoy los valores vienen de recursos propios, por eso es Menor.
**Corrección:** comprobar la longitud antes de convertir (p. ej. `mutf8_chars` + `to_bytes().len() <=
64` antes de `to_string`, o `GetStringLength` vía `call_method(s, "length", "()I")`) y fallar con
`"publicHex must be 64 hex characters"`.

### M5 — Lógica de frontera fuera de `api` (Menor)

Las puertas de longitud (`lib.rs:179-192`) duplican las de `api.rs:66-71`, y la conversión `jlong →
u64` + `len == size` (`lib.rs:215-224`) solo existe en el closure JNI, de modo que solo la prueba de
JVM la cubre (un caso, `-1`). **Corrección:** mover a funciones puras en `api`
(`check_sig_len(usize)`, `check_manifest_len(usize)`, `check_list_size(i64, usize) -> Result<u64,
String>`, ver I1) y llamarlas desde los closures; así son fuzzables/proptest sin JVM y hay una sola
fuente de verdad de los mensajes.

### M6 — Sin `DT_SONAME` ni build-id en la `.so` (Menor)

Verificado con `llvm-readelf -d` / `-n` sobre las tres ABI: no hay `SONAME` ni nota `GNU build-id`.
Bionic recomienda `SONAME` (sin él usa el nombre del fichero; hoy carga bien, como demuestra el
emulador), y el build-id es lo que usan `ndk-stack`, Play Console y `llvm-symbolizer` para casar un
tombstone con los símbolos: sin él, depurar un crash nativo en campo es mucho más difícil.
**Corrección** en `core/.cargo/config.toml`, para cada triple Android:

```toml
rustflags = ["-C", "link-arg=-Wl,-z,max-page-size=16384",
             "-C", "link-arg=-Wl,--build-id=sha1",
             "-C", "link-arg=-Wl,-soname,libkorin_jni.so"]
```

(`--build-id=sha1` es determinista: no rompe el job `reproducible`.) Opcional: `debug =
"line-tables-only"` en `[profile.release]` (AGP quita los símbolos al empaquetar) y subir la `.so`
sin strip como artefacto de CI para simbolizar.

### M7 — Mensajes de error con contenido del manifiesto (Menor)

`ManifestError::Json(e.to_string())` (`manifest.rs:198`) incluye el texto de `serde_json` (p. ej.
``unknown variant `x` ``, nombres de campo, línea/columna), que llega a la UI vía
`SnapshotState.Invalid`. Solo es alcanzable tras una firma válida (contenido del firmante), así que
el riesgo es bajo; aun así conviene no mostrar texto controlado externamente. **Corrección:** en
`api.rs:75` mapear `Json(_)` a un mensaje fijo (`"invalid manifest JSON"`) y conservar el detalle solo
para registro de depuración.

### M8 — Huecos de CI (Menor)

- `fuzz-smoke` (`core.yml`) cubre `korin_core::manifest::verify_manifest` (objetivo
  `manifest_verify`), **no** la capa `korin_jni::api` (tope de 1 MiB, longitud de firma, decodificación
  hex, `generated_at_unix`, `ListInfo`) ni `ListEntry::check`/`check_list_file`. No corre en `push`
  (solo PR, semanal y manual) y dura 60 s por objetivo.
- `core/fuzz/corpus/` está en `.gitignore` y no hay `actions/cache`: cada ejecución empieza con corpus
  vacío, así que 60 s apenas pasan de la superficie.
- `clippy` de `core.yml` no usa `--features jvm-test`: `tests/jvm.rs` y `nativeForcePanic` no se
  analizan con `-D warnings` en CI.

**Corrección:** ver el plan de fuzzing/propiedades; añadir `cargo clippy --locked -p korin-jni
--all-targets --features jvm-test -- -D warnings`; cachear el corpus (`actions/cache` con clave por
objetivo) o versionar un corpus mínimo de semillas.

### M9 — `deny.toml` mejorable (Menor)

Funciona (`cargo deny check` OK), pero: sin `[graph] targets = ["aarch64-linux-android",
"armv7-linux-androideabi", "x86_64-linux-android", "x86_64-unknown-linux-gnu"]` analiza también
dependencias de Windows/wasm que nunca se distribuyen (ruido en licencias/advisories); sin `[bans]
wildcards = "deny"`; sin `unmaintained`/`unsound` explícitos (dependen del valor por defecto de la
versión de cargo-deny). `cargo-audit` no está configurado, pero `cargo deny check advisories` usa la
misma base RUSTSEC y corre cada semana: suficiente.

## Plan de fuzzing y pruebas de propiedades (capa `korin_jni::api`)

### Elección del arnés

- **`proptest` 1.12.0** — licencia `MIT OR Apache-2.0` (verificada en su `Cargo.toml`), ya es
  dev-dependency de `korin-core` y está en `Cargo.lock` y aprobada por `cargo deny`: añadirla a
  `korin-jni` como `[dev-dependencies] proptest = "1"` **no amplía la cadena de suministro**. Corre en
  stable 1.97, dentro de `cargo test` del job `core` (cada `push`), con reducción (shrinking) y
  persistencia de regresiones (`tests/proptest-regressions/`, versionado). Es el arnés principal.
  Requisitos del proyecto: entrada en NOTICE y `check_direct_licenses.py` (dev-deps cuentan como
  directas).
- **cargo-fuzz** (nightly, ya montado en `core/fuzz`): complementario. Añadir dos objetivos que
  dependan de `korin-jni` (la capa `api` no necesita JVM; el crate `jni` compila en host sin la feature
  `invocation`) para que `fuzz-smoke` cubra también esta capa con guía por cobertura.
- **Alternativa estable sin libFuzzer**: un test `#[ignore]` que decodifique bytes aleatorios con
  `arbitrary` 1.5.0 (MIT/Apache, ya en el árbol vía `libfuzzer-sys` del workspace de fuzz) no aporta
  frente a proptest; no se recomienda.
- **Contador de asignaciones** para "se rechaza antes de asignar": binario de prueba propio
  (`tests/alloc_caps.rs`) con un `#[global_allocator]` envoltorio de `System` que acumula bytes en un
  `AtomicUsize` (sin dependencias). Debe ser un fichero de test separado porque el asignador global es
  por binario.

### Generadores (estrategias)

- `key_hex`: 64 hex minúsculas válidas de un par generado; variantes: longitud 0..=130, caracteres
  arbitrarios, mayúsculas, no-ASCII, `"00"*32` (clave identidad/orden pequeño), `"01"+"00"*31`.
- `sig`: `[u8; 64]` aleatorio; longitudes 0..=130; firma válida con un bit invertido; `S ≥ L`
  (no canónica): copiar `R` y poner `S = L` o `S = 2^256−1`.
- `manifest_json` válido: `prop_compose!` que construye un `Manifest` con `format = 1`,
  `generated_at` en rangos límite (`0000-01-01T00:00:00Z`, `1969-12-31T23:59:59Z`, `2024-02-29…`,
  `9999-12-31T23:59:59Z`), 0..=8 listas con `id` no vacío y único, `file` que cumple
  `valid_file_name` (1..=128, `[A-Za-z0-9._-]`, sin `.` inicial) y único, `sha256` de 64 hex
  minúsculas, `size: u64` (incluido `u64::MAX`), `kind` de los cinco valores, y `sources` con cadenas
  Unicode arbitrarias (`"\\PC*"` más `"`, `\`, `\u{0}`, controles, U+2028, emoji fuera del BMP).
  Se serializa con `serde_json::to_vec` y se firma con un par fijo por ejecución
  (`static KEYS: OnceLock<_>`), como hace `manifest_verify.rs`.
- `bytes`: `vec(any::<u8>(), 0..=4096)` para listas; tamaños `size` en
  `{0, len−1, len, len+1, u64::MAX, 2^32, 2^32+len}` (el último detecta truncamientos a 32 bits).
- Tamaños `jlong` (para `check_list_size` tras M5): `any::<i64>()` más `{i64::MIN, −1, 0, MAX_LIST_BYTES,
  MAX_LIST_BYTES+1, i64::MAX}`.

### Propiedades de `verify_manifest(public_hex, sig, manifest)`

- **P1 — nunca entra en pánico**: para `(String arbitrario, Vec<u8> 0..=130, Vec<u8> 0..=64 KiB)`
  devuelve `Ok` o `Err` (proptest falla si hay pánico). Incluir `manifest` de exactamente
  `MAX_MANIFEST_BYTES` y `MAX_MANIFEST_BYTES + 1` en casos fijos (no en cada iteración, por coste).
- **P2 — corrección positiva**: para todo manifiesto válido generado y firmado,
  `verify_manifest(hex(pk), sig, m)` es `Ok(info)` y `info` refleja el manifiesto campo a campo
  (`generated_at_unix == parse_timestamp(generated_at)`, mismas listas en el mismo orden).
- **P3 — sin firma válida no hay `Ok`** (la propiedad de seguridad):
  - clave, firma y mensaje aleatorios e independientes ⇒ `Err` (la probabilidad de un `Ok` legítimo
    es despreciable; cualquier `Ok` es un fallo);
  - partiendo de un triple válido: invertir **cualquier** bit de `sig` ⇒ `Err`; invertir cualquier bit
    de `m` ⇒ `Err("bad signature")`; truncar `m` a cualquier prefijo estricto ⇒ `Err`; añadir 1..=64
    bytes ⇒ `Err`; cambiar la clave por otra válida ⇒ `Err`;
  - mutación de `public_hex`: cualquier cambio que **altere los 32 bytes decodificados** ⇒ `Err`; un
    cambio de caja (M3) hoy sigue siendo `Ok` — la propiedad debe compararse por bytes decodificados
    hasta que M3 se resuelva, y después exigir `Err` para cualquier no-minúscula;
  - clave de orden pequeño ⇒ `Err("bad public key")`; `S` no canónica ⇒ `Err("bad signature")`.
- **P4 — topes antes de trabajar y antes de asignar**: con `manifest.len() > MAX_MANIFEST_BYTES` el
  resultado es exactamente `Err("manifest larger than 1 MiB")` **sea cual sea** `sig` y `public_hex`
  (incluidos inválidos: el orden de comprobación queda fijado); con `sig.len() != 64` y manifiesto
  ≤ 1 MiB, exactamente `"signature must be 64 bytes"`. En `tests/alloc_caps.rs`: los bytes asignados
  durante esas llamadas son ≤ 64 (solo el `String` del mensaje), independientemente del tamaño de
  entrada.
- **P5 — orden y cierre de mensajes**: todo `Err` pertenece a un conjunto cerrado de prefijos
  (`manifest larger than 1 MiB`, `signature must be 64 bytes`, `public key must be 64 hex
  characters`, `bad signature`, `bad public key`, `invalid manifest JSON`, `invalid manifest:`), y
  **ningún** `Err` contiene `public_hex` ni bytes de un manifiesto cuya firma no verificó (sin eco de
  entrada no autenticada).
- **P6 — JSON de salida**: para todo `Ok(info)`, `serde_json::to_string(&info)` no contiene bytes de
  control crudos (< 0x20), se vuelve a parsear con `serde_json::from_str::<Value>` a los mismos
  valores, y `size`/`generated_at_unix` son números enteros. Caso de JVM complementario: una fuente
  con emoji y `\u0000` atraviesa `new_string` y Kotlin la lee idéntica.
- **P7 — determinismo**: dos llamadas con las mismas entradas dan el mismo resultado.

### Propiedades de `check_list_file(sha256_hex, size, bytes)` (y `check_list_size` tras M5/I1)

- **P8 — nunca entra en pánico** para `(String arbitrario, u64 arbitrario, Vec<u8> 0..=64 KiB)`.
- **P9 — aceptación exacta**: `check_list_file(hex(sha256(b)), b.len(), b) == Ok(())` para todo `b`
  (incluido vacío: `e3b0c442…b855`).
- **P10 — rechazo**: `size != b.len()` ⇒ `Err("file size does not match manifest")` (incluidos
  `u64::MAX`, `2^32 + len`); hash con un nibble cambiado ⇒ `Err("file hash does not match
  manifest")`; un bit invertido en `b` ⇒ `Err` (hash); `b` truncado o extendido con `size` original ⇒
  `Err` (tamaño); `sha256_hex` en mayúsculas, longitud ≠ 64 o no hex ⇒ `Err("sha256 must be 64
  lowercase hex characters")`, con prioridad sobre el tamaño.
- **P11 — conversión `jlong`** (`check_list_size(i64, usize)`): `size < 0` ⇒ `"negative size"`;
  `size > MAX_LIST_BYTES` ⇒ error de tope **sin leer el array**; `size as u64 == len` ⇒ `Ok(size)`;
  resto ⇒ mismatch. Para `len` simular valores de 32 bits (la función recibe `usize`, así que la prueba
  en x86_64 cubre la aritmética; añadir `cargo test --target i686-unknown-linux-gnu`, ya instalado en
  la toolchain local, para ejecutarla con `usize` de 32 bits como armeabi-v7a).
- **P12 — lectura acotada**: con un `Read` que cuenta bytes leídos, `ListEntry::check` lee como máximo
  `size + 1` bytes aunque la fuente sea infinita (`std::io::repeat`) — garantiza que el lector en
  streaming de I1 no puede ser forzado a leer de más.

### Pruebas JVM a añadir (`tests/jvm.rs`)

`size ∈ {i64::MIN, MAX_LIST_BYTES + 1}` con array pequeño; `sig` de 0 bytes y de 1 MiB; `manifest`
vacío; `publicHex` con sustituto suelto (M2) y de 1 MiB (M4); manifiesto con emoji en `sources`
(round-trip MUTF-8); y la misma batería con `--release` (I2).

### Objetivos de cargo-fuzz (`core/fuzz`)

- `jni_verify_manifest`: entrada `key32 | sig_len:u8 | sig | msg` → llama a
  `korin_jni::api::verify_manifest(&hex::encode(key), sig, msg)` y, como `manifest_verify.rs`, también
  con una firma válida de un par fijo para llegar al parser; asserts de P4/P5 (mensajes cerrados) y P6
  (si `Ok`, el JSON reparsea).
- `jni_check_list_file`: entrada `sha_mode:u8 | size:u64 | bytes` → construye el hash real o mutado
  según `sha_mode` y comprueba P9/P10 como asserts.
- Añadirlos al bucle de `fuzz-smoke`; dependencia `korin-jni = { path = "../crates/korin-jni" }` en
  `core/fuzz/Cargo.toml` (licencia propia Apache-2.0).

### Semillas de corpus

1. El manifiesto válido de `tests/api.rs` con su firma y clave (formato `key|sig|msg`).
2. El manifiesto real del snapshot empaquetado (`fetch_snapshot.py`) con `data/keys/lists.pub`.
3. Vacío; `{}`; `"not json"`; JSON con BOM; 1 MiB exacto de espacios; 1 MiB + 1.
4. Firmas de 63/64/65 bytes; firma con `S = L`; clave `00…00` y `01 00…00` (orden pequeño); clave
   `ee ff…ff 7f` (identidad no canónica, de los tests de `ed25519-compact`).
5. Manifiestos firmados con: `format: 2`; `generated_at` `2023-02-29T00:00:00Z` (inválido),
   `9999-12-31T23:59:59Z`, `0000-01-01T00:00:00Z`; `id` duplicado; `file` `../x`, `.hidden`, 129
   caracteres; `sha256` en mayúsculas; `size: 18446744073709551615`; campo desconocido; anidamiento de
   200 niveles en `sources`; cadenas con `\u0000`, `\ud800`, U+2028 y emoji.
6. Para `check_list_file`: `b""` con el hash del vacío; `b"abc"` con `SHA_ABC` (y tamaños 2/3/4);
   `size = 2^32 + 3`.
7. Reutilizar el corpus existente de `core/fuzz/corpus/manifest_verify` (1 040 entradas locales; no
   versionado) como punto de partida, y **versionar** un corpus mínimo (las semillas anteriores) o
   cachearlo en CI (M8).

### Qué cubre ya `fuzz-smoke`

Solo `korin_core::manifest::verify_manifest` (60 s, sin corpus persistente, sin `push`): firma
arbitraria y mensajes firmados que llegan a `validate_manifest_json`. No cubre la capa `korin_jni::api`
(topes, longitud de firma, hex de la clave, `generated_at_unix`, mapeo a `ListInfo`, serialización
JSON) ni `ListEntry::check`/`check_list_file`, ni la conversión `jlong`. El plan anterior cierra esos
huecos; la parte proptest corre en cada `push` con la toolchain estable fijada.

## Orden de corrección sugerido

1. I2 (`compile_error!` con `cfg(panic = "abort")` + prueba JVM en `--release`): minutos, cierra la
   mayor amenaza al requisito.
2. I1 + M5 (lectura en streaming, `MAX_LIST_BYTES` y `check_list_size` en `api`), con P8-P12.
3. M6 (build-id/SONAME), M1 (política propia), M3/M4/M2, M7.
4. Plan de propiedades P1-P7 y objetivos de fuzz; M8/M9 en CI.
