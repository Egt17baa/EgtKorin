# Tarea 17a-1 (Plan 5a) — Auditoría Rust del motor: análisis de apps, contextos de escaneo, JNI y reenviador

Revisor: Doctor Rust PhD. Skills invocadas: `doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:unsafe-ffi`,
`doctor-rust-phd:seguridad-cripto-rust`.
Modo: solo lectura. Único fichero escrito: este informe. Compilaciones con `CARGO_TARGET_DIR` y programas de prueba
en `/tmp/claude-0/s/283620078314/scratchpad/17a1/` (fuera del repositorio; ningún fichero versionado tocado).
Alcance: `git diff b0a3915..07b9451 -- core` (HEAD 07b9451): `scan/app.rs` (nuevo), `scan/archive.rs`
(`declared_entry_bound` sobre `Read + Seek`, `Zip64Search`), `scan/trackers.rs` (índice de prefijos), `scan/rules.rs`,
`korin-jni/src/{lib,api}.rs` (5 funciones JNI nuevas, registro de contextos, `check_list_path`,
`check_declared_list_size`, `load_hash_list`, `Retired`), `tunnel/{upstream,loop_,edns,config,mod,passthrough}.rs`
(Tarea 14: tope de 16 slots retirados, `take_retired`, reintento EDNS), objetivos de fuzz `jni_scan_app` y
`forwarder_ops`. Código anterior solo donde el nuevo depende de él (`dex.rs`, `manifest.rs::check`, `hashset.rs`,
`tunnel/config.rs::read_list`, `entry()`/`read_string` de `lib.rs`, zip 9.9.0, sha2 0.11.3, cpufeatures 0.3.1).

## Resumen

El código nuevo es cuidadoso y está bien acotado en casi todo. `korin-core` sigue con `#![forbid(unsafe_code)]`; el
único `unsafe` nuevo de `korin-jni` son los cinco `#[unsafe(no_mangle)]` de las funciones JNI nuevas, cada uno con su
`// SAFETY:` y con la firma que coincide con la declaración Kotlin (`KorinNative.kt:33-83`). Todos los puntos de entrada
nuevos pasan por `entry()` (catch_unwind + `ThrowKorinAndDefault`), los elementos de `String[]`/`byte[][]` se
comprueban con `IsInstanceOf` antes de usarlos (cierra el M10 del Plan 4) y cada cadena se mide antes de copiarse. El
registro de contextos de escaneo es correcto (sin uso tras cierre, cierre doble idempotente, ids nunca reutilizados).
El reintento EDNS cumple RFC 6891 §7: el OPT del resolvedor nunca llega a un cliente que no envió OPT.

Hay un hallazgo Importante (I1): el analizador de apps no acota la memoria del directorio central del ZIP; solo acota
el número de entradas. Un APK hostil instalado con un directorio central grande hace que el análisis completo reserve
aproximadamente ese tamaño (medido: 205 MB de pico con un APK de 376 MB), sin otro límite que los 4 GiB por fichero.
En un móvil con poca memoria eso termina el proceso (o aborta por fallo de reserva), y con él se pierde también el hash
de ese mismo `nativeScanApp`: un malware conocido puede así evitar su veredicto.

Cuenta: **Crítico 0 · Importante 1 · Menor 3.** Nada que el director deba recibir de inmediato.

## Resultado de herramientas

| Comprobación | Resultado |
|---|---|
| `cd core && cargo fmt --check` (toolchain 1.100.1) | Limpio. |
| `cd core && cargo clippy --all-targets --all-features -- -D warnings` | Limpio, 0 avisos. |
| `cd core && cargo test --all-features` | Todo verde, 0 fallos: cli 72; korin-core: lib 43, app_scan 22, archive 15, axml 19, dns_engine 33, dns_packet 28, dns_response 20, exhaustion 34, filter 28, hashset 23, lists 12, manifest 19, scan 25, trackers 27 (+1 ignorado), tunnel 37, tunnel_props 3 (incluye `forwarder_ops_fixed_input_reaches_the_retired_cap`); korin-jni: lib 2, alloc_caps 2, api 51, jvm 18 (JVM real), props 13. El `panicked at lib.rs:894` del registro es el pánico forzado a propósito de `nativeForcePanic` (prueba JVM). |
| `cargo clippy --release -p korin-jni --target {aarch64-linux-android, armv7-linux-androideabi} -- -D warnings` | Limpio en ambos (comprueba el código `cfg(target_os = "android")` y 32 bits; no enlaza). |
| `cargo-deny check` (binario del scratchpad) en `core/` y `core/fuzz/` | `advisories ok, bans ok, licenses ok, sources ok` (solo avisos de licencias permitidas no usadas). La cadena de suministro es de la auditoría 17a-3. |
| Miri | No aplicado: el componente `miri` no está instalado en la nightly local, y el código nuevo no tiene `unsafe` propio con lógica (los `no_mangle` y las llamadas JNI no se pueden ejecutar en Miri; `korin-core` prohíbe `unsafe`). |
| Fuzz largo | No ejecutado por mí (lo lleva el controlador, run 48347918025). |
| Programas de prueba propios (scratchpad, `upath/`) | Dos: (a) ZIP con extra field Unicode Path (0x7075) sobre `classes.dex` → M1; (b) APK de 65 000 entradas con nombres largos, pico de RSS medido en un proceso aparte → I1. Contra `korin-core` del árbol, sin tocarlo. |

## Verificaciones positivas (sin hallazgo)

- **`scan::app`, fase 1**: `open_regular` (`app.rs:246-260`) abre con `O_NONBLOCK|O_CLOEXEC|O_NOCTTY` (un FIFO no bloquea),
  comprueba `is_file` sobre el descriptor y quita `O_NONBLOCK`; el hash y el ZIP leen el mismo descriptor. `hash_file`
  cuenta los bytes leídos (no los del `metadata`), corta a 4 GiB y comprueba el reloj en cada bloque de 64 KiB, así que
  la fase 1 entera está bajo los 90 s. `/dev/zero`, directorios y FIFOs son `unreadable`.
- **`scan::app`, fase 2**: `declared_entry_bound(.., Refuse)` antes de `ZipArchive::new` (entradas ≤ 65 535; la búsqueda
  ZIP64 sin límite de zip 9.9 se rechaza, no se hace); longitud comparada con la hasheada; `has_duplicate_names` →
  `ambiguous`. Por DEX: tamaño comprimido dentro del fichero y suma de los comprimidos ≤ fichero (no se puede inflar
  el tope de ratio con datos compartidos); tope `min(64 MiB, ratio·comprimido ≥ 1 MiB, presupuesto restante)`; lectura
  con `take(cap+1)`. zip 9.9 acota además la salida al tamaño descomprimido declarado (`types.rs:127`), así que la
  capacidad `hint+1` nunca crece por duplicación. `dex_type_names` (anterior) limita a 65 535 tipos, 4 KiB por nombre,
  16 MiB de salida y 32 MiB de exploración, y exige `type_ids` estrictamente crecientes (sin alias). Presupuesto total
  de DEX 512 MiB. Sin índices que puedan salirse: `rel()` de `archive.rs` nunca resta por debajo de `base` (comprobado
  para candidatos y localizadores).
- **`TrackerDb::detect`**: índice ordenado de prefijos, búsqueda binaria por cada `/` del nombre; `validate` exige que
  todo prefijo empiece por `L` y acabe en `/`, que es lo que `detect` supone. Coste O(bytes de nombres · log prefijos).
- **Funciones JNI nuevas** (`lib.rs:508-672`): firmas JNI correctas frente a `KorinNative.kt`; `nativeScanApp` aplica el
  recuento (1..64) antes de leer elementos; `nativeMatchHashes` aplica el tope de 200 000 antes de copiar y comprueba
  32 bytes antes de `GetByteArrayRegion`; referencias locales borradas en cada vuelta (no se llena la tabla);
  `IsInstanceOf` antes de `cast_local`, así que el `// SAFETY:` de `read_string` («`jstr` es un `java.lang.String`»)
  se cumple también para los elementos de array. `full_analysis: jboolean` es `bool` en jni-sys 0.4: válido porque el
  llamador es bytecode Java/Kotlin (0/1); solo un llamador nativo podría pasar otro valor.
- **Respuestas de `scan_app`**: JSON con códigos fijos; ningún texto del APK (nombres de entrada, cadenas DEX) llega a
  Kotlin salvo los ids de la base de rastreadores, que es un recurso propio.
- **Reenviador (Tarea 14)**: `cap_retired` antes de cada `alloc_slot` (en `set_upstreams` y en la rotación de
  `current`), así que el slot liberado es el reutilizado; nunca falla un slot activo; `slots` ≤ 16 + 2·4. Las
  invariantes de `assert_invariants` (tabla, pares de `order`, `inflight` por slot, sockets de retirados, conservación)
  coinciden con la documentación del módulo, y el test fijo cruza el tope y pasa.
- **`take_retired` / `Retired`**: el hilo del filtro nunca libera un motor; `update` devuelve lo retirado más el
  `update` reemplazado; `filter_update` y `filter_poll_events` sueltan `Retired` fuera del cerrojo del registro (test
  `filter_update_drops_previous_outside_registry_lock`). Lo retenido está acotado: cada `update` y cada sondeo (≈1/s)
  vacían la lista, así que entre dos llamadas hay como mucho ~2 motores viejos. En los caminos de error (`NotRunning`,
  configuración rechazada) el motor nuevo se suelta bajo el cerrojo, como dice la doc.
- **Reintento EDNS y RFC 6891 §7**: `opt_added` se fija al primer envío y no se borra nunca (`upstream.rs:109-126`, `first_attempt` `:403`),
  y `on_reply` pasa siempre `opt_added` a `upstream_answer` (`:685`), que con él aplica `strip_opt` (OPT quitado; OPT repetido,
  fuera de adicionales, propietario no raíz o RCODE extendido ⇒ SERVFAIL). Vale para la respuesta al reenvío sin OPT,
  para una respuesta tardía al primer envío y tras una conmutación a otro resolvedor (tests
  `late_answer_with_opt_after_the_edns_retry_is_stripped`, `failover_after_edns_retry_still_strips_the_opt`,
  `malformed_opt_after_the_edns_retry_is_servfail`). `without_opt` es la inversa exacta de `with_opt` (no toca el OPT
  propio de un cliente). El reenvío es único (`edns_retry` se borra), en el mismo socket, mismo id y mismo plazo: no
  alarga la espera del cliente. Un FORMERR falso exige acertar puerto e id (igual que cualquier respuesta).
- **Cripto**: SHA-256 de `sha2` 0.11.3 (una sola versión en `Cargo.lock`) para hash de APK, listas y autocomprobación;
  las comparaciones de hash (`manifest.rs:73`, `HashSet256::contains`) son de datos públicos (hashes firmados y hashes
  de ficheros), no de secretos: la comparación no constante no filtra nada.

## Preguntas del director

### 1. `unsafe` y entradas JNI: comportamiento indefinido, pánico a través de la frontera, memoria y tiempo

`unsafe` nuevo: solo los cinco `#[unsafe(no_mangle)]` (`lib.rs:514, 552, 587, 622, 662`); el resto de `unsafe` de
`korin-jni` es anterior (`GetStringLength`/`GetStringUTFLength` `lib.rs:315/323`, `OwnedFd::from_raw_fd` `:687`,
`heap.rs`; el único cambio en `heap.rs` es `fetch_update` → `try_update`, mismo comportamiento). No encuentro UB
alcanzable desde un APK, una ruta o un array hostil. Pánico: todas las entradas pasan por `entry()`; un pánico es
`KorinException("internal error ...")`. Lo que **no** cubre el catch_unwind es un fallo de reserva de memoria (aborta),
ver I1 y M3. Límites por entrada (leídos en el código; los de tiempo de `nativeScanApp` medidos en parte):

| Entrada | Memoria | Tiempo |
|---|---|---|
| `nativeCheckListFileAt` | cadena ≤ 64 B y ruta ≤ 4096 B medidas antes de copiar; lectura en bloques de 64 KiB (constante) | ≤ 64 MiB + 1 leídos. El `open` es bloqueante tras comprobar la ruta (pregunta 3). |
| `nativeScanOpen` | JSON ≤ 1 MiB; lista KHS1 ≤ 64 MiB leída con reserva falible, pero `HashSet256::from_bytes` copia con `to_vec` infalible (pico ~128 MiB por apertura, M3); ≤ 4 contextos vivos (≤ ~256 MiB retenidos) | lineal en 64 MiB; `read_bounded` abre sin comprobar tipo de fichero (ruta privada, pregunta 3) |
| `nativeScanApp` | ≤ 64 rutas de ≤ 4096 B; por DEX ≤ 64 MiB + 1 y ≤ 16 MiB de nombres; **directorio central del ZIP sin tope propio (I1)** | fase 1 y fase 2 bajo el reloj de 90 s, comprobado entre bloques y entre entradas; lo que queda fuera del reloj es una unidad: `ZipArchive::new` (65 000 entradas, 376 MB: 0,64 s medidos en x86_64) o un DEX (≤ 64 MiB de inflado + análisis). |
| `nativeMatchHashes` | ≤ 200 000 × 32 B (6,4 MB) + `boolean[]` | 200 000 búsquedas binarias |
| `nativeScanClose` | — | O(log n); suelta el contexto fuera del cerrojo |
| `nativeFilterUpdate` / `nativeFilterPollEvents` (cambiadas) | igual que el Plan 4, más `Retired` (≤ ~2 motores) liberado fuera del cerrojo | sin cambio |
| `nativeValidateListFile` (`hashes` cambió de camino) | igual que `nativeScanOpen` para la lista | igual |

### 2. Registro de contextos: uso tras cierre, cierre doble, id adivinado o reutilizado entre hilos

Sin hallazgo. Comprobado leyendo `api.rs:980-1220` y con los tests de `tests/api.rs` y `tests/jvm.rs`:
`context()` clona el `Arc` bajo el cerrojo y suelta el cerrojo antes de escanear, así que `scan_close` durante un
escaneo solo quita la entrada del mapa y la memoria se libera cuando acaba el escaneo (sin UAF; todo Rust seguro).
Cierre doble: idempotente para un id ya emitido; un id nunca emitido (≤ 0 o ≥ `next`) es `unknown scan handle`. Los
ids crecen de uno en uno con `checked_add` y no se reutilizan nunca, así que un id viejo no puede apuntar a un contexto
nuevo. Cualquier hilo puede usar cualquier id: los ids son predecibles (1, 2, 3...), pero solo los ve código del mismo
proceso, que ya tiene acceso a todo; no hay frontera de confianza que proteger. Apertura concurrente: comprobación
temprana y comprobación definitiva bajo el cerrojo, así que nunca hay más de 4. Envenenamiento ignorado con razón
(cada sección crítica es una operación de mapa o contador). Nota para 17a-2: si Kotlin no cerrara un contexto, tras 4
fugas `nativeScanOpen` falla con `too many scan contexts` hasta reiniciar el proceso; eso es del lado Kotlin.

### 3. `check_list_path` y la doble apertura (`validate_list_file`): ¿carrera que importe?

Sin hallazgo. Las listas viven en `noBackupFilesDir/lists` (`ListsStore.kt:130`), almacenamiento privado de la app:
solo el uid de la propia app y root pueden escribir ahí. Dos ventanas:
- Dentro de `check_list_path` (`api.rs:574-580`): `metadata(path)` y luego `File::open(path)` bloqueante y `fstat`.
  Si alguien cambiara el fichero por un FIFO entre las dos, el `open` bloquearía el hilo sin límite; si lo cambiara
  por otro fichero normal, se comprobaría ese otro (la comprobación del descriptor es la que vale). `load_hash_list`
  → `read_bounded` (`api.rs:505-507`) ni siquiera comprueba el tipo. Ninguno de los dos casos tiene un atacante: quien
  puede hacerlo ya puede reescribir las listas directamente. Como endurecimiento opcional, se podría reutilizar el
  `open_regular` de `scan/app.rs` (no bloqueante + `fstat`) en los tres sitios.
- Entre la comprobación del hash (`checkListAt`) y la carga posterior (`nativeValidateListFile`, `nativeScanOpen`,
  arranque del filtro), que abren el fichero otra vez sin volver a verificar el hash: un cambio de contenido en medio
  exige escribir en almacenamiento privado (la propia app o root). La carga además valida el formato con analizadores
  acotados, así que lo peor es una lista con otro contenido, cosa que root ya puede hacer de todos modos.

### 4. ¿El SHA-256 que usa el motor es el que prueba la autocomprobación, en cada ABI?

Sí en el código; no verificado en ejecución para arm64 ni armv7. Leído: hay una única versión de `sha2` (0.11.3) en
`core/Cargo.lock`. La autocomprobación de Kotlin (`ScanEngine.kt:117-131`, vector FIPS 180-4 de dos bloques y su
negativo) llama a `nativeCheckListFile` → `ListEntry::check` (`manifest.rs:54`, `sha2::Sha256`); el hash de APK es
`sha2::Sha256` en `app.rs:282` y el de listas/hashes `hashset.rs:18`: la misma función `compress`. El backend se elige
en tiempo de ejecución y queda en caché en un estático de `cpufeatures` (`sha2-0.11.3/src/sha256.rs`): x86_64 usa
SHA-NI si CPUID da `sha`+`sse4.1`, si no el software; aarch64 usa las instrucciones SHA2 si `getauxval(AT_HWCAP)` da
`HWCAP_SHA2` (`cpufeatures-0.3.1/src/aarch64.rs:24-89`, mismo camino en Linux y Android), si no el software; armv7 solo
software. Así que en un mismo proceso la autocomprobación ejercita exactamente el backend que usarán los escaneos
(también la ruta de varios bloques, con 2 bloques; el escaneo usa 1024 por llamada, mismo bucle).

Sin verificar: los emuladores son x86_64, así que en CI se ha ejecutado SHA-NI o el software de x86_64 (depende de la
CPU que exponga el emulador, no comprobado). Nunca se ha ejecutado `aarch64_sha2::compress`, ni el software compilado
para aarch64 ni para armv7 (32 bits). Cómo verificarlo sin teléfono: (a) un trabajo de CI en un runner Linux arm64 de
GitHub (`ubuntu-24.04-arm`, CPU con SHA2) que ejecute `cargo test -p korin-core -p korin-jni` en
`aarch64-unknown-linux-gnu` (los tests ya tienen vectores conocidos: `tests/hashset.rs`, `korin-jni/tests/api.rs`,
`jvm.rs`, `cli.rs`), y otra vez con `RUSTFLAGS='--cfg sha2_backend="soft"'` para el camino sin extensión; (b) en x86_64,
`qemu-aarch64` en modo usuario (`-cpu max` y una CPU sin SHA2) y `qemu-arm` para `armv7-unknown-linux-gnueabihf`.
Ninguno de los dos está disponible aquí (no hay qemu instalado).

### 5. ¿Algún error que dependa del contenido empieza por `cannot read list` o `read error`?

No. Comprobado leyendo `check_list_path` (`api.rs:566-581`), `check_list_reader` (`api.rs:250-264`) y
`ListEntry::check` (`manifest.rs:54-77`, `:124-131`). Para `nativeCheckListFileAt` los mensajes posibles son, en orden:
formato del hash, `negative size`, `list file larger than 64 MiB` (dependen del manifiesto, no del fichero), ruta,
`cannot read list "<ruta>": ...` (solo de `metadata`, `open`, `fstat` o «no es un fichero normal»: dependen del tipo
y del acceso, no del contenido), `read error: ...` (solo `ManifestError::Io`, una lectura que falla tras abrir;
`Interrupted` se reintenta), `file size does not match manifest` y `file hash does not match manifest` (los únicos que
dependen del contenido). El `{path:?}` va después del prefijo, así que un nombre de fichero no puede fabricar el
prefijo. Un fallo JNI da `JNI error: ...` o una excepción Java pendiente, y un pánico `internal error ...`: ninguno
empieza por los dos prefijos. Lectura de un fichero normal en ext4/f2fs: no falla según el contenido (la excepción
teórica sería fs-verity con bloques corruptos ⇒ EIO ⇒ `read error`, que es de verdad un fallo de almacenamiento; la app
no activa fs-verity en las listas, por lo que he visto).

Observación en sentido contrario, para 17a-2 (no es pregunta de este informe): en `nativeValidateListFile` dos fallos
del entorno salen con el prefijo de fichero malo: `FilterError::OutOfMemory` y `FilterError::Random` se envuelven en
`TunnelError::InvalidList` («invalid list ...: not enough memory for the list», `filter.rs:41-44`, `config.rs:256`).
Si Kotlin trata ese mensaje como lista corrupta, un fallo transitorio de memoria descartaría una lista válida.

## Hallazgos

### I1 — El directorio central del ZIP no tiene tope de memoria en el análisis de apps (Importante)

`core/crates/korin-core/src/scan/app.rs:344-357` (`declared_entry_bound` y luego `zip::ZipArchive::new`), con
`AppLimits::max_file_bytes` = 4 GiB (`app.rs:62`). Establecido: **ejecutado** (medición en x86_64) y leído en zip 9.9.0
(`read/zip_archive.rs:340-375`, `read/mod.rs:186-200`).

`declared_entry_bound` acota el número de registros (≤ 65 535), pero no su tamaño: cada registro del directorio
central lleva nombre, extra y comentario de hasta 64 KiB cada uno, y zip 9.9 los lee todos a memoria (nombre crudo
como clave del mapa, campos extra, comentario) al construir el `ZipArchive`, antes de que el escaneo mire una sola
entrada. La memoria es, por tanto, lineal en el tamaño del directorio central, limitada solo por el tamaño del
fichero. Medido con un APK fabricado de 65 000 entradas vacías con nombres de 3000 bytes (376 MB): pico de RSS de
**205 MB** solo en `scan_app_files`, 0,64 s (con nombres de 100 bytes, 17 MB: 21 MB de pico). Las cabeceras locales
no tienen por qué repetir los nombres (zip no exige coherencia local/central por defecto), así que casi todo el
fichero puede ser directorio central.

Qué puede hacer un atacante: una app hostil instalada (la entrada del análisis completo, `requiresFull` para apps no
de sistema) con un APK de varios cientos de MB a ~2 GB cuyo directorio central sea casi todo el fichero. En un móvil
con poca RAM, el proceso del escáner lo mata el LMK o `malloc` falla y Rust aborta (el catch_unwind no lo cubre, lo
dice `core/Cargo.toml:19`). En ambos casos se pierde el resultado completo de ese `nativeScanApp`, **incluido el hash
de la fase 1**, porque el JSON solo se devuelve al final. Un malware conocido con esta forma evita así su veredicto, y
lo hace en cada escaneo. No comprobado en dispositivo: qué tamaño hace falta en cada gama de móvil y si el instalador de
Android acepta un APK así (lo normal es que sí: libziparchive mapea el directorio central en vez de copiarlo).

Corrección sugerida (sin dependencias ni funciones JNI nuevas): que `declared_entry_bound` (o una función hermana)
devuelva también el `cd_size` del registro de fin elegido, y que `try_scan_file` rechace con `ZipLimit` un
directorio central por encima de un tope propio de `AppLimits` (p. ej. 32 MiB; un APK real con 65 535 entradas de
nombres normales ocupa unos pocos MB) antes de `ZipArchive::new`. Defensa adicional en Kotlin, que no cambia la
interfaz: hacer primero la pasada `fullAnalysis = false` (solo hashes) y después la completa, para que un fallo de la
fase 2 no se lleve el veredicto de la 1. Test: el APK fabricado de arriba, con un tope bajo en `AppLimits`, debe dar
`zip_limit` en `tracker_issues` y conservar el hash.

### M1 — El campo extra Unicode Path (0x7075) renombra un `classes.dex` sin que conste como incompleto (Menor)

`core/crates/korin-core/src/scan/app.rs:371-372` (decide qué es DEX por `name_for_index`). Establecido: **ejecutado**
(programa de prueba) para el lado Rust; el lado Android **no comprobado** (sin dispositivo ni fuentes de AOSP aquí).

zip 9.9 aplica el campo Info-ZIP Unicode Path del directorio central si su CRC coincide con el nombre crudo
(`extra_fields/extra_field.rs:313-324`), y la comprobación de coherencia que lo limitaría está desactivada por defecto
(`ZipReadOptions::enforce_header_consistency = false`). Resultado medido: una entrada con nombre crudo `classes.dex`
y Unicode Path `readme.txt` se lista como `readme.txt`, el escaneo no la lee y devuelve `trackers: []` con
`tracker_issues: []` («todo DEX analizado»); sin el campo, el mismo APK da `["fake"]`. Android (libziparchive) usa el
nombre crudo, así que, si no aplica 0x7075 (es lo que entiendo, pero no lo he verificado), cargaría ese DEX.

Qué puede hacer un atacante: el desarrollador de una app oculta sus SDK de rastreo en el informe con un parche de unos
20 bytes, y el informe dice que el análisis está completo. Lo dejo en Menor porque la detección por prefijo ya se
evita igual de fácil con `-repackageclasses` de R8, y no afecta al hash de malware. Corrección: tratar como `ambiguous`
un APK en el que alguna entrada lleve el campo 0x7075 (zip lo expone en `extra_data_fields()`), o decidir el carácter
DEX con el nombre crudo leído por la propia función que ya recorre el final del archivo. `validate_header_consistency`
no basta: acepta, por ejemplo, `classes.dex` → `clässes.dex` (subsecuencia ASCII). El mismo lector sirve al escáner de
ficheros del Plan 4 (`walk_zip`, búsqueda del manifiesto por nombre): no revisado aquí, fuera de alcance.

### M2 — La entrada fija que cruza el tope de 16 slots no es semilla del fuzz (Menor)

`core/crates/korin-core/tests/tunnel_props.rs:131-151` (la entrada como test unitario), `.github/workflows/core.yml:147-160`
(el fuzz arranca sin corpus; no hay corpus en git, `core/fuzz/.gitignore`). Establecido: **leído** y razonado; no medido.

Pregunta del controlador: ¿importa? Sí, algo. El test unitario comprueba esa entrada exacta en cada `cargo test` (pasa).
Pero el director pidió que el fuzz de `forwarder_ops` la incluya para que las mutaciones partan de un estado más allá
del tope (fallo de un retirado y después respuestas, expiraciones, conmutación y reintento EDNS sobre lo que queda).
Llegar al tope desde cero exige el primer byte impar, al menos 17 `set_upstreams` (1/16 de los códigos) que cambien de
resolvedor, cada uno con una consulta en vuelo y sin una expiración larga entre medias; el avance hacia el tope no es
cobertura visible para libFuzzer (solo la rama final de `cap_retired`), así que en 600 s sin semilla es poco probable
que lo alcance, y el proptest de 256 casos de ≤ 512 bytes no lo alcanza (~6 `set_upstreams` esperados por caso).
Qué puede hacer un atacante: nada directamente; es cobertura de pruebas del código que gestiona sockets bajo un
resolvedor hostil. Corrección: que el paso de fuzz de CI escriba `cap_crossing_ops()` como semilla (por ejemplo un
`#[test] #[ignore]` o un pequeño binario que la vuelque en `core/fuzz/corpus/forwarder_ops/`) antes de
`cargo fuzz run forwarder_ops`, o versionar ese único fichero de corpus.

### M3 — Reservas grandes infalibles en los caminos de escaneo (Menor)

`core/crates/korin-core/src/scan/app.rs:408` (`Vec::with_capacity` de hasta 64 MiB + 1 por DEX),
`core/crates/korin-core/src/hashset.rs:127` (`entries.to_vec()`, hasta 64 MiB, que alcanza `nativeScanOpen` y
`nativeValidateListFile("hashes")` a través de `load_hash_list`, después de que `read_bounded` sí reservara de forma
falible). Establecido: **leído**.

Un fallo de reserva aborta el proceso. En `scan/app.rs` el tamaño lo fija el APK hostil dentro de los topes de
diseño (64 MiB), así que no hay amplificación, pero en armeabi-v7a (espacio de direcciones de 32 bits fragmentado) una
reserva contigua de 64 MiB puede fallar y tumbar el proceso en vez de dar `dex_too_large`; la lista de hashes está
firmada, así que no la controla un atacante. Mismo patrón que el M4 del Plan 4 (resuelto en `filter.rs:225` con
`try_reserve_exact`, no en `hashset.rs`). Corrección: `try_reserve_exact` en ambos sitios (`DexInvalid`/`dex_too_large`
y `invalid list ...` o mejor `cannot read list ...: out of memory`, para que Kotlin lo trate como almacenamiento). No
comprobado en un dispositivo de 32 bits.

## No comprobado aquí

- Nada en dispositivo ni emulador: comportamiento con poca memoria (I1, M3), si Android carga un DEX renombrado por
  0x7075 (M1), ejecución en arm64 y armv7 (pregunta 4).
- Miri (no instalado) y el fuzz largo (lo lleva el controlador, run 48347918025; su resultado no lo he visto).
- El lado Kotlin de los contratos citados (cierre de contextos, tratamiento de `invalid list` en
  `nativeValidateListFile`): es de 17a-2.
