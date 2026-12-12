# Tarea 29 (Plan 5b) — Auditoría Rust del motor: análisis de archivos, paso de rastreadores aislado, respuesta del analizador y JNI

Revisor: Doctor Rust PhD. Skills invocadas: `doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:unsafe-ffi`,
`doctor-rust-phd:seguridad-cripto-rust`.
Modo: solo lectura. Único fichero escrito en el repositorio: este informe. Compilaciones auxiliares y programas de
prueba en `/tmp/claude-0/s/283620078314/scratchpad/` (`exp/`, `fuzzcheck/`), fuera del repositorio.
Alcance (commit 96e1f4b): `korin-core/src/scan/{app,archive,file,names,reply,positional}.rs`, `scan/axml.rs`,
`scan/dex.rs`, `hashset::parse_hash_csv_column` y `CsvHashError`, las entradas JNI del Plan 5b
(`nativeHashApp`, `nativeAnalyzeAppFds`, `nativeHashFd`, `nativeAnalyzeFileFd`, `nativeNameFindings`,
`nativeParseAnalysis`, `nativeAnalyzerVersion`, `nativeMatchHashes`) con su capa `api.rs`, y los objetivos de fuzz
`hash_csv`, `file_analyze`, `analysis_result`, `name_rules`, `zip_walk`, `axml`, `dex`, `jni_scan_app`. Arrastrados:
T1-M3 y el `FileReply::fit` de la Tarea 11.

## Resumen

El motor está bien hecho en lo que más importa: no he encontrado ningún pánico alcanzable desde un archivo hostil,
ningún `unsafe` nuevo sin justificar, ni un camino en el que un error o una lectura parcial acabe en un análisis sin
`issues` (es decir, «completo y limpio»). `korin-core` sigue con `#![forbid(unsafe_code)]`; el `unsafe` nuevo de
`korin-jni` son los `#[unsafe(no_mangle)]` y dos `BorrowedFd::borrow_raw`, con su `// SAFETY:` y con negativos
rechazados antes. Los descriptores se duplican (`F_DUPFD_CLOEXEC`) y el duplicado se cierra una sola vez; el del
llamador no se cierra ni se mueve nunca. Los topes de §5.11 están en el código y los he comprobado midiendo: un
directorio central de 30 MB cuesta ~43 MB de pico y 0,1 s; un anidamiento de 3 niveles con entradas al tope
(64 + 32 + 32 MiB) cuesta 133 MB de pico, que es el peor caso de memoria del analizador por diseño.

Hay dos hallazgos Importantes. **I1**: el objetivo de fuzz `jni_scan_app` no compila desde la Tarea 11, así que la
ejecución de fuzz de 600 s que está en curso va a fallar en él y **no ejecutará** `jni_scan_app`,
`analysis_result`, `tunnel_packet` ni `forwarder_ops`. **I2**: el codificador de la respuesta, cuando no cabe en
256 KiB, quita entradas desde el final; un ZIP con unos cientos de entradas de nombre largo (o 2 400 cortas) deja
fuera el hash de la entrada que va al final, y el archivo, que contiene un malware conocido, sale como «incompleto»
(`result_limit`) en vez de «malware». No es un falso limpio, pero sí una rebaja de veredicto barata y determinista.

Cuenta: **Crítico 0 · Importante 2 · Menor 7.**

## Resultado de herramientas

| Comprobación | Resultado |
|---|---|
| `cd core && cargo test --workspace` (1.100.1) | Verde, 0 fallos: cli 83; korin-core: lib 50, app_scan 41, archive 28, axml 36, dns_engine 33, dns_packet 28, dns_response 20, exhaustion 34, file_scan 40, filter 28, hashset 41, lists 12, manifest 19, names 5, scan 25, trackers 28 (+1 ignorado), tunnel 37, tunnel_props 4; korin-jni: lib 2, alloc_caps 13, api 82, props 16. |
| `KORIN_REQUIRE_JVM=1 cargo test -p korin-jni --features jvm-test --test jvm` | 26 pasan con JVM real (sin la feature, `jvm.rs` da 0 tests: está tras `#![cfg(feature = "jvm-test")]`). |
| `cargo clippy --workspace --all-targets` | Limpio. Con `-W clippy::undocumented_unsafe_blocks`: ningún aviso en `korin-jni`. Con `indexing_slicing` y `arithmetic_side_effects` (restricción) revisé a mano los avisos de `scan/{file,app,reply,names,positional,dex}.rs` y `korin-jni/src`: todos acotados por una comprobación previa (detalle abajo). |
| `cd core/fuzz && cargo +nightly-2026-12-06 check --bins` | **Falla**: `error[E0005]: refutable pattern in local binding`, `fuzz_targets/jni_scan_app.rs:105` (I1). El resto de objetivos compila. |
| `gh run view 48910661721` (fuzz de 600 s, workflow_dispatch sobre 96e1f4b) | En curso al escribir esto. El anterior `fuzz-smoke` fue el 2026-12-09, antes de la Tarea 11 (a7fc05f, 2026-12-11): ningún fuzz ha corrido desde que `Reply` tiene dos variantes. |
| Miri, `cargo-deny`, `cargo-audit` | No ejecutados aquí (Miri no instalado; el `unsafe` nuevo son llamadas JNI/fd que Miri no ejecuta). `cargo-deny` sí pasó hoy en CI (jobs `core` y `advisories` del mismo run). Versiones: zip 9.9.0, sha2 0.11.3, jni 0.22.4, rustix 1.1.6, serde_json 1.0.157. |
| Programas propios (scratchpad `exp/`) | (a) directorio central de 65 000 registros y 30 MB → 43 MB de pico, 0,07-0,1 s; (b) ZIP anidado 3 niveles al tope → 133 MB de pico, completo; (c) `encode_file_reply` con 300 entradas de 1000 B + `evil.apk` al final → `evil.apk` fuera (I2); (d) `encode_file_reply` con 1000-1010 permisos de 256 B y un hallazgo con ruta de 4000 B → 0 hallazgos (M1). |

## Verificaciones positivas (sin hallazgo)

- **Pánicos**: ninguna indexación ni resta alcanzable sin comprobación previa. Los casos que miré uno a uno:
  `file.rs:594` (`e.path.len() - names.shown.len() - 2`: solo para entradas visitadas, cuya ruta es siempre
  `format!("{prefix}!/{shown}")`, `archive.rs:1402`; el corte cae en `!`, frontera de carácter);
  `archive.rs:570` (`rel` nunca da `usize::MAX`: todo candidato está en `start..len` y `start ≥ base`);
  `archive.rs:653` (`cd_offset < at ≤ len`); `dex.rs:100,107` (índices < tamaños comprobados por `table`);
  `axml.rs:641-643` (tras `a + 20 ≤ chunk.len()`); `names.rs:28` (retrocede como mucho 3 bytes);
  `reply.rs:520` (`fitting` no pasa de 256 KiB). Sin `unwrap`/`expect` sobre entrada en el código de producción
  del alcance.
- **`Window` y `PositionalFile`**: leen con `pread` desde su propio cursor; un origen más corto que su tamaño es
  `UnexpectedEof` → `unreadable`, nunca un fin de archivo; lo añadido después del `fstat` no se lee. El fuzz
  `file_analyze` lo comprueba (cola basura y origen cortado).
- **Formatos y fallo cerrado de `analyze_file`**: mayor de 256 MiB → `structure_too_large` sin leer; RAR, 7z, gzip,
  tar, OLE2 → `hash_only_format`; ZIP detectado también por su registro de fin (cubre el `cenoff` relativo de
  `java.util.zip` y el absoluto de libziparchive); ZIP que no abre → `unreadable`/`directory`/`zip64_locator`; dos
  ZIP concatenados → `unreadable` por `local_layout_is_contiguous`; nombres duplicados, Unicode Path o cabecera local
  distinta → su motivo; entrada cifrada o método no soportado → `unreadable`; CRC mal → error de lectura →
  `unreadable`. Un descriptor que no es un archivo normal (tubería) da `unreadable` en el analizador, así que un
  archivo servido por tubería nunca sale «completo»; el riesgo residual documentado (tubería truncada que da un
  hash de menos bytes, regla 1 del controlador) queda así acotado a «incompleto».
- **APK**: manifiesto repetido, ilegible, truncado o sin paquete → `manifest`; lanzador desconocido →
  `launcher_unknown`; `check_consistent` obliga a lo mismo en la app aunque el analizador mienta. `parse_axml`:
  presupuesto de 4 MiB de decodificado, 1024 permisos, cadenas ≤ 4096, recorrido lineal en bytes del manifiesto
  (cada atributo es una ranura distinta de ≥ 20 bytes del chunk).
- **DEX**: `dex_type_names` con 65 535 tipos, 4 KiB por nombre, 16 MiB de salida, 32 MiB de exploración y
  `type_ids` estrictamente crecientes; reserva falible en `app.rs:672` (cierra el M3 del 5a para el DEX).
- **Paso de rastreadores (`app.rs`)**: el I1 del 5a está cerrado: `bound.bytes > max_directory_bytes` (32 MiB) y
  `bound.searched > 256 KiB` → `zip_limit` antes de `ZipArchive::new` (`app.rs:580-585`). El M1 del 5a también:
  `names.differ` → `ambiguous`, y el DEX se decide con todos los nombres.
- **Plazos**: comprobados entre entradas, cada 64 KiB de una entrada, en cada registro de la pasada Unicode Path y
  cada 256 entradas virtuales; lo que queda fuera es una unidad acotada (`ZipArchive::new` de ≤ 32 MiB: 0,1 s
  medido; búsqueda de directorio ≤ 256 KiB: ~0,2 s; un DEX de ≤ 64 MiB). `local_layout_is_contiguous` solo mira el
  reloj en entradas virtuales: con muchas entradas reales hace hasta 5 lecturas de 30 B por entrada fuera del
  reloj; acotado por el directorio, no lo cuento como hallazgo.
- **Memoria del analizador**: peor caso por diseño ≈ 64 + 32 + 32 MiB de entradas anidadas vivas a la vez (medido
  133 MB). La capacidad de cada entrada es `min(tamaño declarado, tope) + 1`, y zip 9.9 no entrega más que el
  tamaño declarado, así que el `Vec` no se duplica.
- **Respuesta**: `parse_reply` mide antes de copiar, rechaza campos desconocidos, repetidos y del otro tipo, acota
  cada lista mientras la lee (`Bounded`), valida códigos, hashes, ids y permisos, y comprueba la coherencia
  formato/`apk`/lanzador. `encode_app_reply` no necesita tope propio: `TrackerDb` admite como mucho 256 ids
  válidos (`trackers.rs:111`).
- **JNI**: firmas idénticas a `KorinNative.kt:73-111`; todas las entradas pasan por `entry()` (`catch_unwind` +
  `ThrowKorinAndDefault`; prueba JVM de pánico en verde); recuentos (64 fds, 64 rutas, 200 000 hashes de 32 B,
  1024 unidades de nombre, 256 KiB de respuesta, 16 B de `kind`) aplicados antes de copiar; `IsInstanceOf` en cada
  elemento; `budgetMs` 1..600 000, `dexBudgetBytes` 0..512 MiB. Errores: `limit` para rangos y tamaños, `argument`
  para descriptor negativo, contexto desconocido o tipo de elemento, `content` para respuesta inválida; un
  descriptor que no se puede duplicar no es error sino `unreadable` en el resultado.
- **Descriptores**: `BorrowedFd::borrow_raw` solo con `fd ≥ 0`, vida limitada a la llamada; solo se duplica
  (`try_clone_to_owned`); el `OwnedFd`/`File` duplicado se suelta al final de la llamada y cierra una vez; ni
  `read` ni `seek` sobre el descriptor del llamador (en una tubería, `hash_stream` lee del duplicado, que comparte
  posición, pero una tubería no tiene posición que conservar).
- **Cripto**: SHA-256 de `sha2` 0.11.3 para archivos y entradas; las comparaciones son de datos públicos, sin
  necesidad de tiempo constante. Nada de claves ni aleatoriedad en el alcance.
- **Arrastrado T1-M3** (oráculo parcialmente circular): ya no existe. La Tarea 2 sustituyó el oráculo por listas
  fijas de rastreadores e incidencias esperadas (`tests/app_scan.rs:929-1010`, `fixed_trackers_on_fabricated_apks`),
  y la batería anterior de `app_scan.rs` sigue pasando (41/41). Cerrado.

## Hallazgos

### I1 — `jni_scan_app` no compila: la ejecución de fuzz deja sin probar cuatro objetivos (Importante)

`core/fuzz/fuzz_targets/jni_scan_app.rs:105` (`let Reply::App(r) = &parsed;`), `.github/workflows/core.yml:281-290`.
Establecido: **ejecutado** (`cargo +nightly-2026-12-06 check --bins` en `core/fuzz`) y leído el historial de CI
(`gh run list`).

La Tarea 11 (a7fc05f) añadió `Reply::File`; desde entonces ese `let` es un patrón refutable (E0005) y el binario no
compila. Ningún paso de CI de `push` lo ve: `fmt (fuzz targets)` no compila y `fuzz-smoke` solo corre en
`schedule`/`workflow_dispatch`; el último fue el 2026-12-09.

Qué pasa: la ejecución de 600 s en curso (run 48910661721) compila y ejecuta los objetivos en orden dentro de un
`bash -e`; al llegar a `jni_scan_app` (el 16.º) `cargo fuzz run` falla, el paso termina en rojo y **no se ejecutan
`jni_scan_app`, `analysis_result`, `tunnel_packet` ni `forwarder_ops`**. Entre ellos está el validador de la
respuesta que corre en el proceso de la app (`analysis_result`) y el paso de rastreadores del analizador
(`jni_scan_app`). Si alguien lee solo «15 objetivos sin fallos», tomará por probado lo que no lo está.

Corrección: `let Reply::App(r) = &parsed else { panic!("app reply expected") };` (o un `match`), y añadir a CI de
`push` un `cargo +$NIGHTLY check --manifest-path core/fuzz/Cargo.toml --bins` para que un cambio de tipos no vuelva
a romper los objetivos en silencio. Después, repetir la ejecución larga al menos de esos cuatro objetivos.

### I2 — Una respuesta demasiado larga pierde los hashes de las últimas entradas: malware conocido → «incompleto» (Importante)

`core/crates/korin-core/src/scan/reply.rs:469-476` (`fit`: primero se quitan entradas desde el final),
`reply.rs:360` (contrato documentado), y en la app `FileScanEngine.kt:639-661` (los hashes de las entradas se
comparan con `nativeMatchHashes` a partir de la respuesta). Establecido: **ejecutado** (programa `exp/src/bin/ent.rs`
contra `korin-core` del árbol) y leído.

El analizador no tiene la lista de hashes: la app compara los SHA-256 de las entradas que vienen en la respuesta.
Cada entrada ocupa su ruta (hasta 4096 B) más ~90 B, y la respuesta tiene 256 KiB; lo que no cabe se quita desde el
final y se añade `result_limit`. Medido: 300 entradas de nombre de 1000 B y `evil.apk` al final → se conservan
239, `evil.apk` no; 70 entradas de 4000 B → 64; 3000 entradas de 20 B → 2339. Es decir, cualquier ZIP de más de
~2 400 entradas (el recorrido admite 10 000) o de unas decenas de nombres largos pierde las últimas.

Escenario: un atacante mete un APK de malware conocido como última entrada de un ZIP con 300 entradas de relleno de
nombre largo (ocupa unos KB comprimido). El hash del APK nunca llega a la app; el resultado es «el resultado era
demasiado largo y falta una parte» en vez de «malware conocido». No es un falso limpio (el `result_limit` lo
impide), pero el owner pide que el motor no se deje rebajar el veredicto, y aquí basta con elegir el orden y la
longitud de los nombres. (Cómo muestra la app un `result_limit` frente a un malware es del auditor de Android.)

Corrección (sin dependencias nuevas): antes de quitar entradas, quitar **rutas**: en `fit`, recortar primero la
ruta de las entradas que no caben (p. ej. a 0 B o a 64 B + «…»), lo que deja sitio para ~3 600 hashes; y quitar
entradas solo si ni así caben. Mejor aún, ordenar las entradas para que las que pueden ser malware (contenido ZIP/APK,
DEX, ELF, PE, por `exec_kind`/`looks_like_zip` ya calculados en el visitante) vayan primero. Si se cambia el
significado de `path` hace falta subir `ANALYZER_VERSION` y documentarlo en `docs/formats.md`. Test: el caso de
arriba debe conservar el hash de `evil.apk`.

### M1 — `fit` puede quitar todos los hallazgos, aunque su contrato dice que el primero se conserva (Menor)

`core/crates/korin-core/src/scan/reply.rs:477-483`. Establecido: **ejecutado** (`exp/src/bin/fit.rs`).

`fitting` devuelve `Some(0)` cuando la base (sin entradas ni hallazgos) cabe pero el primer hallazgo no; entonces
`self.findings.truncate(0)` y se sale, sin pasar al tercer paso (que sí guarda el primer hallazgo y recorta los
permisos). Medido: APK con 1000-1010 permisos de 256 B y un hallazgo `embedded_executable` con ruta de 4000 B →
respuesta con 0 hallazgos y `result_limit`. El escenario: un APK con ~1000 permisos propios largos y un ELF fuera de
`lib/<abi>/` con ruta larga sale «incompleto» sin el hallazgo. Corrección: tratar `Some(0)` con hallazgos no vacíos
como «no cabe» (`fitting(..).filter(|&n| n > 0 || findings.is_empty())`) para que siga al tercer paso. Test con los
números de arriba.

### M2 — Arrastrado de la Tarea 11: la última rama de `fit` deja `apk = None` con formato `apk` (Menor)

`core/crates/korin-core/src/scan/reply.rs:497-502`. Establecido: **leído**. Sigue igual. Si se alcanzara, la
respuesta tendría `format: "apk"` sin `apk` y `parse_reply` la rechazaría (`Inconsistent`) → «No se pudo analizar»:
falla cerrado. Con los topes actuales no se alcanza (un hallazgo ≤ 4,1 KB, paquete ≤ 256 B, 256 ids ≤ 17 KB, ≤ 32
códigos: < 30 KB). Corrección propuesta en la Tarea 11, que mantengo: conservar `apk` vaciando permisos y
rastreadores (y `result_limit`), con un test que fuerce la rama (por ejemplo con un tope de respuesta inyectable en
test).

### M3 — La regla de JavaScript en PDF se evita sin comprimir nada (Menor)

`core/crates/korin-core/src/scan/file.rs:534` y `:756` (`%PDF-` solo en el byte 0), `scan/rules.rs:126-134` y
`file.rs:805-810` (búsqueda literal). Establecido: **leído** (comportamiento de los lectores de PDF según la norma
ISO 32000, no probado con un lector).

El límite documentado (spec 5b §2) es el JavaScript dentro de un flujo comprimido. Hay dos formas más, no
documentadas, de que el mismo PDF salga sin hallazgo ni motivo: (a) un nombre PDF con escapes `#xx` es el mismo
nombre (`/J#61vaScript` ≡ `/JavaScript`, `/J#53` ≡ `/JS`), y (b) los lectores aceptan la cabecera `%PDF-` dentro
del primer KiB, así que con unos bytes delante el archivo es `other` y no se busca nada. Ninguna rebaja un hash
conocido, y (b) no cambia nada si el PDF va comprimido igualmente. Corrección: normalizar `#xx` en los nombres
antes de comparar (o buscar también las formas con escapes de `JavaScript`/`JS`) y reconocer `%PDF-` en los
primeros 1024 bytes; o, si no se quiere, añadir las dos al límite documentado en `docs/formats.md`.

### M4 — La regla del nombre solo mira los primeros 255 bytes, y la extensión está al final (Menor)

`core/crates/korin-core/src/scan/names.rs:61-70`, entrada `nativeNameFindings` (`api.rs:1631`, admite hasta 1024
unidades UTF-16). Establecido: **leído**; no he comprobado qué nombres puede dar un proveedor de documentos.

`has_double_extension` decide por las dos últimas extensiones, pero el nombre se corta a 255 bytes antes. Un nombre
de más de 255 bytes, `factura.pdf` + 90 × U+2003 + `.apk`, se evalúa como `factura.pdf   …` y no da
`double_extension` (ni `misleading_name` si el control de dirección va al final). En un sistema de archivos Linux un
nombre no pasa de 255 bytes, así que solo afecta a nombres que vienen de un proveedor (SAF), que pueden ser más
largos; por eso Menor. Corrección: aplicar las reglas a la cola (los últimos 255 bytes) además de a la cabeza, o al
nombre entero (ya acotado a 1024 unidades).

### M5 — Cobertura del fuzz: sin semillas los objetivos de ZIP casi no llegan al camino de APK, y faltan invariantes (Menor)

`core/fuzz/fuzz_targets/{file_analyze,zip_walk,jni_scan_app,dex}.rs`, `core/fuzz/seeds/` (solo `hash_csv` y
`forwarder_ops`). Establecido: **leído** y razonado con zip 9.9 (`crc32.rs:85-127`); cobertura no medida.

- zip 9.9 comprueba el CRC-32 de cada entrada al terminar de leerla. Partiendo de un corpus vacío, una entrada no
  vacía solo se lee si el fuzzer acierta su CRC; libFuzzer puede hacerlo con las comparaciones que registra, pero
  construir además un `AndroidManifest.xml` AXML válido y un `classes.dex` en el mismo ZIP es improbable en 600 s.
  Así que `apk_facts`, `file_trackers` desde `analyze_file`, `parse_axml` a través del recorrido y la detección de
  ZIP anidados reciben poca o ninguna cobertura en `file_analyze`, `zip_walk` y `jni_scan_app`. Corrección: versionar
  semillas pequeñas generadas con los constructores de los tests (`tests/support/apk.rs`, `tests/support/dex.rs`):
  un APK con manifiesto, DEX y una entrada anidada; un ZIP con Unicode Path; un ZIP64; un PDF con `/JS`.
- `jni_scan_app` dice ejecutar «lo que corre `nativeAnalyzeAppFds`», pero llama a `app_trackers` directamente; no
  pasa por `api::analyze_app_fds` (duplicado del descriptor, `unreadable` insertado, rango de `dexBudgetBytes`). Y no
  hay objetivo para `api::analyze_file_fd` ni `api::hash_fd`. Corrección: llamar a `api::analyze_app_fds` con
  `BorrowedFd` de los archivos escritos (el fuzz corre en Linux), y añadir un objetivo corto para `analyze_file_fd`.
- `dex` solo comprueba que no hay pánico. Invariantes baratas: ≤ 65 535 nombres, cada uno ≤ 4096 B y sin NUL,
  total ≤ 16 MiB.
- `hash_csv` comprueba que cada hash aparece en algún sitio del texto, no que salga de la columna pedida; un error
  que leyera otra columna con hashes pasaría. Invariante mejor para entradas sin comillas: re-dividir por comas y
  comprobar el campo del índice de la cabecera.

### M6 — Reserva infalible de hasta 64 MiB por entrada en el recorrido de ZIP (Menor)

`core/crates/korin-core/src/scan/archive.rs:822` (`Vec::with_capacity(hint + 1)`, `hint ≤ 64 MiB` en el primer
nivel). Establecido: **leído**. Es el M3 del Plan 5a, cerrado en `app.rs:672` y `hashset.rs:150` pero no aquí. En
armeabi-v7a una reserva contigua de 64 MiB puede fallar y abortar el proceso del analizador; como es un proceso
aislado, el resultado esperado es «No se pudo analizar» (fallo cerrado; no comprobado en Kotlin ni en un dispositivo
de 32 bits). Corrección: `try_reserve_exact` y, si falla, `entry_size` (o un código nuevo) para esa entrada.

### M7 — `parse_hash_csv_column` descarta sin contarla una fila de datos que empieza por `#` (Menor)

`core/crates/korin-core/src/hashset.rs:287-289`. Establecido: **leído**. El filtro de comentarios se aplica a todas
las líneas, no solo antes de la cabecera: una fila de datos cuyo primer campo empiece por `#` desaparece sin sumar a
`skipped`, que es justo el número que `korin build` muestra para detectar un cambio de formato aguas arriba
(`build.rs:759-770`). En `samples.csv` de Echap la primera columna es el SHA256, así que hoy no pasa. Corrección:
tras la cabecera, contar como omitida toda línea no vacía que no dé hash, empiece o no por `#`. El resto del
analizador CSV está bien acotado: 64 KiB por línea, 256 campos, columna exacta y única, comillas RFC 4180 en una
línea, y todo lo que no encaja cuenta en `skipped`.

## No comprobado aquí

- El resultado de la ejecución de fuzz de 600 s (en curso); ver I1 sobre lo que no ejecutará.
- Nada en dispositivo ni emulador: memoria real del analizador en un móvil de poca RAM, abortos en 32 bits (M6),
  qué nombres largos dan los proveedores (M4).
- El lado Kotlin: cómo muestra la app `result_limit` frente a un malware (I2), qué hace si el proceso del analizador
  muere o se pasa de tiempo, y que cada contexto se cierre. Es del auditor de Android.
- Miri y `cargo-deny` locales (no instalados); `cargo-deny` pasó en CI hoy.
- Lectores reales de PDF para M3.
