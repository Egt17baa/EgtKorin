# Revisión — Tarea 8a (korin-jni tras la auditoría Rust), b8c14e2..c13ba7e

Revisor de solo lectura. Skills: `doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:unsafe-ffi`.
No se ha vuelto a ejecutar la batería; comprobaciones puntuales fuera del diff: `ListEntry::check`
(`core/crates/korin-core/src/manifest.rs:54-77`), `BundledLists.kt:100`, `JPrimitiveArray::get_region`
de `jni-0.22.4`, `project.rs` de `cargo-fuzz-0.13.2` (no fuerza `-Cpanic=abort`, así que el
`compile_error!` no rompe los objetivos de fuzz) y el mensaje del commit.

### Spec Compliance ✅

1. **RUST-I1** ✅
   - `nativeCheckListFile` ya no llama a `convert_byte_array`: `lib.rs` (hunk `@@ -205`) hace
     `check_sha256_hex` → `non_null` → `bytes.len(env)` → `api::check_list_size(size, len)` y luego hashea
     con `JByteArrayReader` (`GetByteArrayRegion` en trozos de `CHUNK_BYTES = 64 KiB`, búfer `Vec<i8>`
     reutilizado, `i8::cast_unsigned`, sin `unsafe`, sin indexar: `get_mut(..n)`, `saturating_sub`,
     `jsize::try_from`).
   - Memoria nativa acotada: ~64 KiB del lector + 64 KiB del búfer de `ListEntry::check`, que además
     lee como mucho `size + 1` (`r.take(size.saturating_add(1))`, manifest.rs:56).
   - `api::MAX_LIST_BYTES: u64 = 64 << 20` (api.rs, hunk inicial) coincide con
     `BundledLists.MAX_LIST_BYTES = 64L shl 20` (BundledLists.kt:100). Hay prueba que lo fija:
     `tests/api.rs::list_size_cap_matches_kotlin`.
   - El tope se comprueba antes de leer en las dos vías: `check_list_size` en JNI y
     `check_list_reader` en `api`.
   - `check_list_size` compara en `u64`, así que no trunca en armeabi-v7a.
   - Documentación corregida: secciones «Memory» y «Panic strategy» en `lib.rs`, y `docs/formats.md`
     (hunk `@@ -375`). Hay un matiz en «Memory», ver Minor 1.
2. **RUST-I2** ✅
   - `#[cfg(panic = "abort")] compile_error!` en `lib.rs` (justo tras la cabecera de módulo).
   - El paso «korin-jni JVM tests (release profile)» de `android.yml` ejecuta
     `panic_over_jni_becomes_korin_exception` con el código optimizado. La prueba JVM vive en
     `android.yml`, no en `core.yml`, y se integró ahí.
   - El implementador explica bien que cargo fuerza unwind en los perfiles de test: la garantía real
     es el `compile_error!`, que salta en la build Gradle/`cargo ndk --release`. Es el «equivalente
     que falla si el perfil cambia» que pide el brief.
3. **Fuzzing/propiedades** ✅
   - `proptest = "1"` en `[dev-dependencies]` de korin-jni (MIT OR Apache-2.0, ya en el lock).
     NOTICE actualizado.
   - `tests/props.rs` cubre P1–P12 sobre `verify_manifest`, `check_list_file`, `check_list_size` y
     `check_list_reader`.
   - `tests/alloc_caps.rs` comprueba el rechazo antes de asignar.
   - M5 aplicado: `check_sig_len`, `check_manifest_len`, `check_sha256_hex` y `check_list_size` están
     en `api`.
   - Dos objetivos cargo-fuzz, `jni_verify_manifest` y `jni_check_list_file`, añadidos al bucle de
     `fuzz-smoke` (`core.yml`).
4. **Restricciones globales** ✅
   - El único `unsafe` nuevo está en `korin-jni/tests/alloc_caps.rs` (permitido en korin-jni) y lleva
     `// SAFETY:`.
   - Los ficheros nuevos llevan cabecera SPDX.
   - Commit único `fix(jni): plan 3 security review findings`, sin Co-Authored-By, terminado en
     `Claude-Session: …session_01M7bg4fybdu8YaTdJjfdTEK`.
   - Las dependencias nuevas del crate de fuzz (`korin-jni`, `hex`, `serde_json`) son propias o
     MIT/Apache, y el crate no se distribuye.

⚠️ No verificable desde el diff (se acepta la evidencia del informe):
- clippy/fmt limpios;
- `cargo deny` y `check_direct_licenses.py` en verde;
- solo 3 símbolos `Java_*` y `LOAD` alineado a 0x4000 en las 3 ABI;
- RED/GREEN del `compile_error!` con `CARGO_PROFILE_RELEASE_PANIC=abort`.

### Strengths

- La corrección de I1 es la recomendada (streaming, sin copia) y no un simple tope. El lector no
  tiene `unsafe` ni indexación.
- El error de `GetByteArrayRegion` sale por `io::Error::other` (no `Interrupted`), así que
  `ListEntry::check` corta al primer fallo y no vuelve a llamar a JNI con una excepción pendiente.
- `multi_chunk_list_file_over_jni` toca exactamente el primer byte del segundo trozo (65 536):
  prueba real de las fronteras del lector.
- Las propiedades afirman mensajes exactos y el orden de prioridad (hex > tope > tamaño > hash), no
  solo «no pánico».
- P12 prueba la lectura acotada con fuente infinita y lectura cero cuando se supera el tope o el hex
  es inválido.
- `alloc_caps.rs` usa un binario propio con una sola `#[test]`, como recomendaba el informe.
- `check_list_file` delega en `check_list_reader`: una sola fuente de verdad, y el tope se aplica
  también en la vía slice.
- El informe es honesto con los límites: la prueba `--release` no detecta `abort` por sí sola, y P11
  no se ejecutó con `usize` de 32 bits.

### Issues

#### Critical
Ninguno.

#### Important
Ninguno.

#### Minor

1. **`core/crates/korin-jni/src/lib.rs`, sección «# Memory» (hunk `@@ -19`): afirma más de lo que es
   cierto.**
   - *Qué:* la sección dice «the design keeps every native allocation small and bounded».
     `read_string` sigue copiando `publicHex`/`sha256Hex` de cualquier longitud con
     `GetStringUTFChars` + `to_string` (asignación infalible sin tope: M4, aplazado).
   - *Impacto:* hoy ambas cadenas vienen de datos propios (una constante y el manifiesto firmado de
     ≤ 1 MiB), así que el riesgo real es nulo. Aun así, la frase choca con la regla «ni asignación
     infalible sin tope» y con el objetivo de I1 de que la documentación diga la verdad sobre la
     memoria.
   - *Arreglo:* hay dos opciones.
     - Matizar el texto: «arrays bounded; input strings are not yet length-checked (M4)» y dejar M4
       registrado para 8b.
     - O aplicar M4, que es barato: comprobar `GetStringUTFLength`/`length()` ≤ 64 antes de convertir.
2. **No hay prueba automática del `compile_error!` en CI** (`.github/workflows/core.yml` o
   `android.yml`).
   - *Qué:* la guarda solo se ha comprobado a mano (RED/GREEN del informe). Si alguien la borra o la
     pone en un `cfg` equivocado, ningún job falla, y la prueba `--release` tampoco lo detecta (cargo
     fuerza unwind en los tests).
   - *Arreglo:* añadir un paso negativo barato, por ejemplo
     `! CARGO_PROFILE_RELEASE_PANIC=abort cargo build --locked --release -p korin-jni 2>err.txt && grep -q 'panic = "unwind"' err.txt`.
3. **P11 no se ha ejecutado con `usize` de 32 bits** (informe, concern 2).
   - *Qué:* la lógica compara en `u64` y `list_size_gate_converts_jlong` cubre `2^32 + 3`, así que es
     aceptable.
   - *Arreglo:* cuando haya toolchain, añadir `cargo test --target i686-unknown-linux-gnu -p korin-jni
     --test props --test api` (o `armv7` con `cross`) a 8b.
4. **`tests/alloc_caps.rs`: `realloc` suma `new_size` y no la diferencia.**
   - *Qué:* el recuento es conservador (sobrestima), lo que es correcto para una cota superior. Pero
     `MESSAGE_ONLY = 64` deja poco margen si un día el mensaje crece por `realloc`.
   - *Arreglo:* opcional, comentar que la cota es deliberadamente pesimista.
5. **`lib.rs`, comentario «A failed `GetByteArrayRegion` leaves a Java exception pending».**
   - *Qué:* según `jni-0.22.4` (`jprimitive_array.rs:325-338`), `get_region` valida los límites y
     captura la excepción internamente: devuelve `Error::IndexOutOfBounds` sin excepción pendiente,
     salvo que ya hubiera una. El comportamiento es correcto (se lanza `read error: …` o gana la
     pendiente), pero el comentario es impreciso.
   - *Arreglo:* «if a Java exception is pending it wins in `throw_korin`; otherwise the `read error`
     message is thrown».
6. **Huecos de CI M8 aún abiertos.**
   - *Qué:* `fuzz-smoke` sigue sin correr en `push`, el corpus no persiste y no hay clippy con
     `--features jvm-test` en CI. Están fuera del alcance de 8a y declarados para 8b.
   - *Arreglo:* recordarlo en el brief de 8b.

### Assessment

**Spec:** ✅
**Task quality:** Approved
**Reasoning:** I1 queda resuelto de raíz: hash por trozos desde el `byte[]`, tope de 64 MiB igual al
de Kotlin comprobado antes de leer, y memoria nativa constante. I2 está garantizado en compilación,
con la prueba de pánico ejecutada además en release. Las propiedades y los objetivos de fuzz afirman
comportamiento real. Los menores son de documentación y de cobertura de CI y no impiden confiar en el
cambio.
