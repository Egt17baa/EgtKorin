<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Pendientes del Plan 5b (cierre, 2026-12-17)

Todo lo que la revisión final del Plan 5b (tres revisores: motor `core/`, `android/` y CI/scripts/datos/docs) y la
decisión del director (decisiones 6, §19) dejaron **fuera** de la ola de correcciones. Una fila por entrada: id
estable, qué es, de dónde viene y **su casa** (el plan que la recoge). Nada de aquí es «quizá»: lo que sigue abierto
lo recoge el plan de su última columna antes de la V1 (la PR a `main` es lo último).

Casas posibles: **Plan 5c** (fuentes ampliadas y vigilante de licencias), **Plan (ii)** («protección contra apps
espía»), **Plan 6** (release y endurecimiento), **plan del aviso legal**, **titular** (decisión o acción de la
persona propietaria), **FIX-IN-5B (final wave)** (se corrige en la ola final del Plan 5b, antes de la PR a `main`) y
**Cerrado** (con la evidencia en la fila). Una fila «Plan 6» cuyo origen decía «endurecimiento del motor» sin plan lo
asigna esta lista al Plan 6; el director puede moverla. Las entradas «obligatorio antes de la primera `v*`» están
además en `docs/release-gate.toml`, que `release.yml` comprueba antes de firmar (§6).

La prueba `scripts/test_docs_lists.py` comprueba que cada id de las tres tablas de clasificación de la revisión final
y cada «Condición abierta» de la ficha de Echap están en este fichero, y que cada fila tiene una de esas casas.
Un menor nuevo que aparezca después se añade aquí con su id y se amplía la lista de la prueba.

## 1. Aparcado por decisión del director (§19.2)

| Id | Qué | Origen | Casa |
|---|---|---|---|
| P6-01 | `check_notice_covers.py` y la comparación de los activos legales (`cmp`) en `release.yml` y en el job de prueba | CI m4, 7c m2 | Plan 6 |
| P6-02 | Legal M11: la plantilla de issue «Dominio bloqueado por error» no existe y `fuentes-de-datos.md` promete «te indicaremos qué fuente lo incluye» sin que KHS1 guarde la fuente de cada entrada; se cambia el texto y `test_fuentes_claims_channels_name_echap` | CI m6, dictamen §8.5 | Plan 6 |
| P6-03 | Un ensayo de `release.yml` (dry run) antes de la primera etiqueta `v*`, o ampliar su filtro de rutas a `scripts/check_apk_*.py`, `scripts/build-tools.sh`, `scripts/release_version.py` y `android/**` | CI m11 | Plan 6 |
| P6-04 | El ruleset de `main`: nombres de los checks para las APIs 34, 35, 36, 37.0 y 37.2 (los jobs 35 y 36 no son obligatorios hoy: o se exigen, o se apunta que su rojo bloquea la fusión) | decisiones 6 §17 y §19, CI m9 | Plan 6 |
| P6-05 | Ninguna release desde un commit anterior a la Tarea 7c una vez publicada Echap (procedimiento de «Publicar») | Echap, condición abierta | Plan 6 |
| P6-06 | La lista manual de `docs/android.md` («Comprobaciones manuales pendientes»), que se ejecuta en móviles reales antes de la primera release; y las comprobaciones de release que `release.yml` no hace (las de P6-01) | CI I2, android.md | Plan 6 |
| P6-07 | `media_store_insert_seen_within_30s` (§15): los textos prometen tiempo real solo para `Download` por `FileObserver` (legal I2); la ruta de MediaStore no se promete, y la prueba va a la lista del emulador | decisiones 6 §15 y §19.2; decisiones-7 §12.2 | Cerrado (en el 5b, no en el Plan 6: fila 4 de la matriz del tiempo real, `RealtimeMatrixTest.row04_media_store_insert_by_another_app`, commit 2165beb; decisiones-7 §12.2) |
| 5C-01 | Vigilante automático de licencias (aprobado el 2026-12-17, diseño §13); sirve también a la revisión semestral de Echap (g) | decisiones 6 §19.2 | Cerrado (2026-12-20: f32016d, `licence-watch.yml`, dos veces por semana desde que el fichero esté en `main`; prueba `scripts/test_licence_watch.py`) |
| 5C-02 | Cualquier fila de las tablas de clasificación que nombre el comprobador de enlaces | decisiones 6 §19.2 | Cerrado (2026-12-22: ninguna fila de las tablas de clasificación queda abierta sobre el comprobador; las de su motor son CORE-P06, P08, P09 y P28, cerradas; prueba `test_no_row_waits_for_plan_5c`) |
| II-01 | El resto del diseño de «protección contra apps espía» (C1 (ii) del dictamen `2026-12-12-revision-final-plan-5b.md`) | decisiones 6 §19.2 | Plan (ii) |
| II-02 | Cerrar la puerta de Echap: cambiar la línea marcador `Seguridad de las víctimas: abierta` por `cerrada` en la ficha de Echap y quitar su condición de la lista. Por defecto en vigor: después del 5c y antes del Plan 6; Echap sin publicar hasta entonces (sigue siendo decisión del titular) | decisiones 6 §19.2, CI I1 | Plan (ii) |
| LEG-01 | (f) el aviso legal futuro lleva la salvedad sobre datos de terceros | Echap, condición abierta | plan del aviso legal |

## 2. Condiciones abiertas de la ficha de Echap

Copiadas una a una de `docs/legal/fuentes-de-datos.md`, ficha `echap-stalkerware-hashes`, «Condiciones abiertas»
(la (h) está cerrada y no se copia). La prueba comprueba que el comienzo de cada una está aquí.

- (f) el aviso legal futuro lleva la salvedad sobre datos de terceros — plan que redacte el aviso legal. → **LEG-01**.
- (g) revisión semestral de la licencia y de las fuentes del README — próxima el 2027-06-10 (§4.3). → **5C-01**
  (el vigilante la sirve); el titular o el plan siguiente la hacen a mano mientras no exista.
- Ninguna release de la app se compila desde un commit anterior a la Tarea 7c una vez publicada Echap —
  procedimiento de release del Plan 6. → **P6-05**.
- [ECHAP-VICTIMAS] Seguridad de víctimas de *stalkerware*: los datos de Echap siguen sin publicarse (ni en una release del APK ni
  en las listas, que solo se publican desde `main`) hasta que esté hecho el plan de protección contra apps espía. →
  **II-01** y **II-02**; hasta entonces `EchapVictimSafetyGate` falla en `main` y en un pull request a `main`.

## 3. Revisor de CI, scripts, datos y docs (`final-review-ci.md`)

| Id | Qué | Origen | Casa |
|---|---|---|---|
| CI-P01 | `android.md:1254`, línea de 133 caracteres (hay 225 de más de 120 y ninguna regla de longitud) | T5 | Plan 6 (pasada de estilo de docs) |
| CI-P03 | Ancla de la regex de `minSdk` en `check_apk_cert.py` (hoy falla cerrado) | firma m1 | Plan 6 |
| CI-P04 | Redacción de la documentación de la compilación de prueba | 7b m4 | Plan 6 (lote de docs) |
| CI-P05 | `check_notice_covers` en `release.yml` y la prueba (= P6-01) | 7c m2 | Plan 6 |
| CI-P06 | Un hash de archivo vacío contado como entrada (salida de `korin build`) | 7c m5 | Plan 6 (endurecimiento del motor) |
| CI-P07 | «Sin fuente primaria encontrada» exagerado y pin sin cruzar | T25 m2/m3 | Plan 6 (nueva búsqueda con acceso a GitHub) |
| CI-P08 | `android.md:2364-2367`, la descripción de `verify-signed` omite `--exported android/expected-exported.txt` | release roja, CI m5 | Plan 6 (lote de docs) |
| CI-P09 | Raíz de la release roja sin `--exported`: un ensayo antes de la primera etiqueta (= P6-03) | CI m11 | Plan 6 |
| CI-P10 | El arranque forzado de la pasada semanal al desenchufar, probablemente rojo en CI | 27+28 M1 | Plan 6 (vigilar la CI) |
| CI-P11 | La tabla «Medidas por API» de `android.md:1189-1198` sigue «pendiente» en 34, 37.0 y 37.2 | 27+28 M2, CI m8 | Plan 6 (lote de docs) |
| CI-P12 | Texto de la tabla legal, línea 214, con la cadena antigua | 27+28 M3 | Plan 6 (lote de docs legales) |
| CI-P13 | Ajuste de líneas de los docs | T15 M-g | Plan 6 (pasada de estilo de docs) |
| CI-P14 | DEP-5b-01: `ktlint-gradle` 15.0.1; el Paso 4 de la Tarea 29 toca a partir del 2026-12-22 | DEP-5b-01 | Plan 6 |
| CI-P15 | DEP-5b-02: JNA, mordant y clikt antiguos traídos por ktlint (solo compilación; OSV limpio) | DEP-5b-02 | Plan 6 (mantenimiento) |
| CI-P16 | DEP-5b-03: el árbol de `cargo-about` no se audita (solo compilación; salida comprobada por diff) | DEP-5b-03 | Plan 6 (límites conocidos de `android.md`) |
| CI-P17 | Legal M11: plantilla de issue y «te indicaremos» (= P6-02) | CI m6 | Plan 6 |
| CI-P18 | Decisión del titular antes de fusionar a `main`: la puerta de Echap bloquea toda la publicación programada de listas desde `main` (adenda §5, desviación 6; confirmación C.2 de §18 pendiente) | CI, «declinado» | Plan (ii) |
| CI-N3 | SDK 35 y 36 prometen «Tiempo real» pero sus checks no son obligatorios (= P6-04) | CI m9 | Plan 6 |
| CI-N4 | `check_notice_covers.py:19` solo mira las fuentes `CC-BY-4.0` de la instantánea que se envía; BSD-2 y MIT solo desde `data/sources.json` | CI m10 | Cerrado (2026-12-17, = GCI-M1: commit 1455ef4, MIT/BSD/ISC/Unlicense/Apache y texto de licencia; corre en `lists.yml` y `release.yml`) |
| CI-N5 | `core.yml:158-162` fija `cargo +1.100.1`, la versión de la toolchain está en tres sitios | CI m12 | Plan 6 |

## 4. Revisor del motor (`final-review-core.md`)

Las filas se numeran como la tabla de clasificación del revisor (`CORE-P<n>`). «Endurecimiento del motor» es una
pasada de `core/` que el Plan 6 recoge, salvo donde la tabla nombra el 5c.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| CORE-P04 | `loop_.rs` fija la política de `has_alternative`: comentario presente; nombrar «política» al próximo cambio de `tunnel` | 3c | Plan 6 |
| CORE-P05 | `MEMORY` en `PointerRecovery` = «no casa» (lado Kotlin del tipo de error) | T8 m1 | Cerrado (re-triage 2026-12-17: `lists/PointerRecovery.kt:191-193`, `transient = !kind.judgesInput`, MEMORY es no concluyente, nunca «no casa»; Tarea 26 I1; `ListsRecoveryTest.kt:500` «$kind is not a bad signature») |
| CORE-P06 | Comodines `_ => ErrorKind::Content` sobre enums exhaustivos en `korin-jni` (`api.rs:166, 681, 1237, 1692`): `match` exhaustivos | T8 m2 | Cerrado (2026-12-20: df45885, `match` exhaustivos; solo queda `_` en `TunnelError`, que es `#[non_exhaustive]`, y da `Internal`; prueba `every_api_error_has_its_kind`) |
| CORE-P07 | Frase de `RuntimeException` en `formats.md:1413` | T8 m3 | Plan 6 (lote de docs) |
| CORE-P08 | `PartialEq<str>` de `ApiError` compara solo el mensaje: nota en su doc | T8 m4 | Cerrado (2026-12-20: df45885, nota en la documentación de `PartialEq<str>`; sin prueba, es un comentario) |
| CORE-P09 | `allow has more than 10000 entries` sale como `content` | T8 m5 | Cerrado (2026-12-20: df45885, sale como `Limit`; prueba `config_allow_over_limit_rejected`) |
| CORE-P10 | Manifiesto y `lib/<abi>` por nombre mostrado (parcial: `names.any`, `unicode_path`) | T9 m2 | Plan 6 (endurecimiento del motor) |
| CORE-P11 | Huecos del reloj (SHA de entrada, visitante, bloques deflate vacíos); trabajo fuera del reloj tras vencer (`encode_file_reply`, SHA por entrada; CORE-N1) | T9 m4 | Plan 6 (medir en un dispositivo lento; hashear dentro de `read_entry`) |
| CORE-P12 | `TimedOut` como centinela | T9 m5 | Plan 6 (endurecimiento del motor) |
| CORE-P13 | Sin prueba de «método no soportado ⇒ unreadable» | T9 m6 | Plan 6 (siguiente cambio de `archive.rs`) |
| CORE-P14 | Variantes con `\` de la prueba Unicode Path | T9 n1 | Plan 6 (con CORE-P13) |
| CORE-P20 | Sin prueba de clave `launcher`/`package` ausente (dos casos en `api.rs`) | T11 m3 | Plan 6 (siguiente cambio de `reply.rs`) |
| CORE-P21 | Rama final de `fit` con `apk = None` y formato `apk` (inalcanzable, falla cerrado; = M2 de la auditoría = T29 m-3) | T11 | Plan 6 (endurecimiento del motor, con tope de respuesta inyectable) |
| CORE-P22 | RAR con APK detrás conserva `hash_only_format` (falso parcial, falla cerrado) | T11 | Plan 6 (endurecimiento del motor) |
| CORE-P24 | PDF: `#xx` y cabecera desplazada; añadirlo a los límites documentados de `docs/formats.md` | auditoría M3 | Plan 6 (lote de docs) |
| CORE-P25 | **Important** (re-triage 2026-12-17). Regla de nombre en 255 bytes (`scan/names.rs:25-35`; Kotlin manda hasta 1024 unidades, `FileScanEngine.kt:437`); y la regla de doble extensión (`scan/rules.rs:93-102`) se evita con espacios (ASCII, U+2003, U+00A0, U+3000) antes del último punto: «Sin coincidencias» completo. Arreglo: recortar espacios Unicode (más U+200B, U+FEFF, U+2060) y puntos finales de los dos últimos segmentos, y aplicar la regla también a los últimos 255 bytes; pruebas rojas: `factura.pdf .apk`, `factura.pdf\u{2003}\u{2003}.apk`, `factura.pdf\u{00A0}.apk`, 300 «a» + `.pdf.apk`, y la ruta de entrada de archivo (`file.rs:611`); fuzz de `names`/`file` antes del cierre | auditoría M4, final m1 | Cerrado (2026-12-19: 0eeafe8 5aee7d4 d7c121d 74b3763; prueba `names.rs::padded_double_extension_detected`, `file_scan.rs::padded_double_extension_in_entry_name` y `FileScanEngineTest.a_name_over_the_bound_keeps_its_tail_and_is_partial`) |
| CORE-P26 | Semillas e invariantes del fuzz | auditoría M5 | Plan 6 (fuzz) |
| CORE-P27 | Reserva infalible de hasta 64 MiB (`archive.rs:822`): `try_reserve_exact`; confirmar en un dispositivo de 32 bits | auditoría M6 | Plan 6 (endurecimiento del motor) |
| CORE-P28 | Filas CSV con `#` sin contar (solo `korin build`) | auditoría M7 | Cerrado (2026-12-20: 7da5846, la fila cuenta en `skipped`; prueba `csv_comment_rows_are_counted`) |
| CORE-P30 | Invariante `executable.len() == entries.len()` sin afirmar en el fuzz | T29 m-2 | Plan 6 (fuzz) |
| CORE-N1 | Trabajo fuera del reloj tras vencer: medir el margen de B1 con 8 000 entradas de ruta larga (= CORE-P11) | final m2 | Plan 6 |
| CORE-N2 | `HashSet256::from_bytes_with_reserve` (`#[doc(hidden)]`) en la API pública: ponerla detrás de `cfg(any(test, feature = "test-hooks"))` | final m3 | Plan 6 |

## 5. Revisor de Android (`final-review-android.md`)

La tabla de clasificación del revisor no numera sus filas; aquí llevan el id `AND-P<n>` en su orden. Las filas
«Cerrado» y «Moot» no se copian.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| AND-P01 | Un movimiento fallido o muerto desde la notificación no da respuesta (T17+18 m1 + m3 = m4): al volverse el RISK una coincidencia pendiente, retirar su aviso o dar respuesta | T17+18 | Plan 6 (endurecimiento) |
| AND-P02 | CRY-023: un servicio de escucha de notificaciones puede disparar «Mover a cuarentena»; documentarlo en `docs/android.md` (el movimiento es reversible) | CRY-023 | Plan 6 (lote de docs) |
| AND-P03 | **Important** (re-triage 2026-12-17). CRY-024: `unchanged()` (`files/FileScanQueue.kt:740-752`) confía en tamaño y fecha; añadir `dev`, `ino` **y `ctime`** (la reescritura en el sitio con `utimensat` solo cambia `ctime`) a `FileIdentity` y a la fila (migración 4→5; una fila sin identidad nunca es «sin cambios»); y el prefiltro de `RecoveryScan.needsScan` (`files/RecoveryScan.kt:101-106`, `FileStamp` en `files/Debouncer.kt:17-38`) compara lo mismo. Pruebas rojas en `FileScanQueueTest`, `RecoveryScanTest` y de migración | CRY-024 | Cerrado (2026-12-19: e96bae5, b91ed51; prueba `FileScanQueueTest.same_size_and_restored_mtime_with_a_new_ctime_is_read_again`, `RecoveryScanTest.same_size_and_mtime_with_a_new_ctime_is_offered` y `MigrationTest.migration_4_5_adds_the_identity`) |
| AND-P04 | CRY-028: rutas del usuario en logcat a través del texto de excepciones | CRY-028 | Plan 6 (higiene del registro) |
| AND-P05 | T3: error de límites de argumentos solo registrado; salto de E/S en API 30+; llamada con servicio liberado que se lee como `Unavailable` (esta última cerrada por D5-M6) | T3 | Plan 6 (notas) |
| AND-P06 | Sin índices secundarios (T4-M5); `results.all()` y `restoreTargets()` por pasada o archivo (T16 m-N3, T17+18 m9) | T4, T16, T17+18 | Plan 6 (rendimiento: medir en una descarga grande) |
| AND-P07 | La primera prueba de lectura del permiso cubre solo el predicado | T5 | Plan 6 (lista del emulador) |
| AND-P08 | Cursor de apps (versión tras el presupuesto, hora de parada nunca limpiada) | T6 N1-N4 | Cerrado (re-triage 2026-12-17: N1 `analyzer/AnalyzerClient.kt:206` da TimedOut antes de la comprobación de versión, `AnalyzerClientTest.bind_slower_than_the_budget_times_out_before_the_version_check`; N2+N3 `apps/AppScanner.kt:898-909` `recordHealthyPass` no guarda versión ni limpia la parada salvo pasada sana, y limpia `trackerStepStoppedMs`; N4 `AppScannerAnalyzerFailuresTest`, `ScanCursorStoreTest`) |
| AND-P09 | `LinkCard`, selección y carga | T7b m5-m7 | Plan 6 (pulido de UI) |
| AND-P10 | Plurales («1 archivos») | T12 m7, T22+23 m1 | Plan 6 (i18n) |
| AND-P11 | **Important** (re-triage 2026-12-17, Q2). Capacidades de la ficha en blanco cuando fallan las dos lecturas (`ui/apps/AppDetailViewModel.kt:276-280`, `AppDetailScreen.kt:193-200`): lo no leído parece «ninguna». Arreglo: con `facts == null` y `capabilities == null`, `unknownCapabilities = AppCapability.entries`; un `refresh()` conserva la lista anterior. Prueba roja en `AppDetailViewModelTest` | T13 m3 | Cerrado (2026-12-19: 561c097; prueba `AppDetailViewModelTest.unknown_capability_shows_could_not_read_line - null capability sets with failing facts are unknown`) |
| AND-P12 | **Important** (re-triage 2026-12-17, Q3) por M-d: la marca de `restored_files` (`files/Quarantine.kt:597`; `restoredAs` en `files/FileScanQueue.kt:764-768` y `files/FileAlertLedger.kt:139-142`; `data/RestoredFileDao.kt:19-20`, `delete` nunca llamado) sobrevive al archivo y la hereda otro archivo con los mismos bytes en la misma ruta: ni movimiento ni aviso. Arreglo: guardar la identidad (`dev`, `ino`, `ctime`) del archivo restaurado y exigirla, y borrar la fila cuando se establece la ausencia (`RecoveryScan.forget`, `FullScanRunner.forget`) o se abre otra identidad; misma migración que AND-P03. M-b, M-f y M-g (con m7) siguen Minor | T15 | Cerrado (2026-12-19: 258fe31; prueba `FileScanQueueTest.a_restored_file_deleted_and_dropped_again_is_moved` y `RecoveryScanTest.recovery_deletes_rows_of_files_gone_or_renamed`) |
| AND-P13 | Ofertas aceptadas con el módulo apagado (inofensivo: se descartan y la recuperación lo cubre) | T16 m4 | Plan 6 |
| AND-P14 | El registro nunca se poda; barrido solo por canal; `RecoveryScan` sigue enlaces; T17+18 n1, n2 | T17+18 m4-m6 | Plan 6 |
| AND-P15 | Sin barrido de recuperación al abrir la app (el §5.4 del spec dice que lo hay): lo cubre la revisión de 15 minutos; añadir una línea al spec o cablearlo | T19 m5 | Plan 6 |
| AND-P16 | T19 m1, m3, m4, m6, m7, m10, m12 | T19 | Plan 6 (y pruebas) |
| AND-P17 | Parámetro `debouncer` sin usar en `FileWatchHost.kt:33` | T19 m8, final m8 | Plan 6 (limpieza) |
| AND-P18 | T20: diez menores aparcados (ninguno hace «completa» una pasada por error) | T20 | Plan 6 |
| AND-P19 | Texto «Confío en esta app»; una superposición benigna desactiva en silencio cuatro botones | T21 | Plan 6 (con la adenda del abogado) |
| AND-P20 | T22+23 m3-m12: campos sin usar, etiquetas de accesibilidad, desplazamiento del resaltado, nombres de prueba; primero m4 (Restaurar/Borrar sin el nombre del archivo para TalkBack) | T22+23 | Plan 6 (UI) |
| AND-P21 | «Guardar como»: se asienta solo al abrir la pantalla de cuarentena | T24 m2 | Plan 6 |
| AND-P22 | T24 m3-m11 (m8, la puerta exportada, ya la cubre `ShareActivityTest`) | T24 | Plan 6 |
| AND-P23 | T27+28: arranque semanal forzado al desenchufar, redacción de los docs, `enableWeekly` en la prueba, trampa del consentimiento, filtro de registro del FGS, salida temprana de `bg_case` | T27+28 | Plan 6 (revisor de CI) |
| AND-P24 | `regularFileSize` sin prueba (m3) y el pin de la fuente de desinstalación no ve los literales (m4) | T29-android m3, m4 | Plan 6 (pruebas baratas) |
| AND-P25 | Room versión 4 anotada donde el plan y el spec dicen versión 3 | decisiones 6 §17 | Plan 6 (lote de docs) |
| AND-P26 | T12 m5: seguridad de las víctimas en «Desinstalar» (decisión del usuario), junto a la puerta de Echap | T12 m5 | Plan (ii) |
| AND-N1 | Un reparto puede hacer que EgtKorin lea, con su acceso a todos los archivos, un archivo que el remitente no podía leer (`ShareActivity.kt:115-127`): rechazar una autoridad que no sea de documentos, o dejarlo anotado como aceptado (el CRY-021 residual ya está en `docs/android.md`) | final m5 | Plan 6 |
| AND-N2 | Borrar tras la comprobación de identidad tiene una carrera pequeña (`Quarantine.kt:436-441`); basta una nota en el KDoc | final m6 | Plan 6 |
| AND-N4 | Texto de `result_limit` exagerado (T29 m-4, fila 31 de la tabla del revisor del motor, que la pasó a Android): `files_issue_result_limit` (`android/app/src/main/res/values-es/strings.xml:315`, «El resultado era demasiado largo y falta una parte de la lista de lo que hay dentro») dice que falta una parte aunque el motor solo haya acortado rutas (`docs/formats.md:1276, 1368`: «se acortaron rutas o se dejó fuera parte»). Redactar «puede faltar o estar acortada una parte de la lista» (con la adenda del abogado) | T29 m-4 | Plan 6 |
| AND-N3 | Un «Guardar como» fallido puede dejar la fila en RESTORING hasta el siguiente arranque (`Quarantine.kt:132`, `:747-761`): `recoverRestore` en `settleRestore` | final m7 | Plan 6 (con AND-P12) |
| T1718-M2 | Minor — `files/FileScanQueue.kt:380, 703`: una restauración que se confirma mientras `moveKnown` espera el cerrojo de la cuarentena puede volver a moverse (M-e residual; reversible, falla del lado seguro). Arreglo: `Quarantine.move`, bajo su cerrojo, rechaza un origen que sea destino de una restauración en curso o esté en `restored_files` con ese hash | T17+18 m2 (no estaba aquí; re-triage 2026-12-17) | Plan 6 (con AND-P12) |
| T1718-M7 | Minor — `files/Debouncer.kt:58-64`: lee `lateinit var job` en el `finally` de la corrutina; con un ámbito `Unconfined` puede lanzar `UninitializedPropertyAccessException`. Arreglo: `launch(start = CoroutineStart.LAZY)`, guardar y `start()` | T17+18 m7 (no estaba aquí; re-triage 2026-12-17) | Plan 6 (limpieza) |

## 6. Re-triage del 2026-12-17 y puerta de la primera release

Re-triage contra la lista adversarial (`retriage-pendientes.md`): **AND-P03, AND-P11, AND-P12 y CORE-P25** suben a
Important y se corrigen en la ola final (casa «FIX-IN-5B (final wave)», con los criterios de aceptación en la fila);
**AND-P08 y CORE-P05** se cierran con la evidencia citada; las demás filas siguen aparcadas. Se añaden los dos menores
de la Tarea 17+18 que no estaban (T1718-M2, T1718-M7).

Los «obligatorio antes de la primera `v*`» de los pendientes de los Planes 3 a 5b (DEP-001, CRY-002, Final M6 y
los demás) están en `docs/release-gate.toml`; `scripts/release_gate.py` (job `gate` de `release.yml`, auditoría
general I5) no deja firmar una etiqueta mientras alguno siga abierto. P6-01, P6-03, P6-05 y P6-06 están en esa puerta.
P6-01 queda a medias: `check_notice_covers.py` ya corre en `release.yml` (GCI-M1); falta la comparación de los
activos legales. La plantilla «Dominio bloqueado por error» de P6-02 sigue pendiente; la de licencias y créditos de
las fuentes ya existe (`.github/ISSUE_TEMPLATE/licencia-o-credito.yml`, GCI-M4).

## 7. Menores de las auditorías del 2026-12-17

Cada Minor de las seis auditorías del 2026-12-17 (`audit-stale-trust.md` = AST, `audit-silent-stop-cost.md` = ASS,
`audit-verdict-seam.md` = AVS, `general-audit-ci-lists-legal.md` = GCI, `general-audit-android.md` = GAN,
`general-audit-core.md` = GCO; en `.superpowers/sdd/2026-12-10-plan-5b-antimalware-de-archivos/`). Las filas
«FIX-IN-5B (final wave)» las corrige otro carril de la ola final; si alguna fila Minor no llega, vuelve aquí con casa
«Plan 6». Una fila **Important** no vuelve al Plan 6 por esa regla: solo se aparca con la decisión «ACEPTADO» del
titular anotada en la fila (fecha y motivo); sin ella, la PR a `main` espera a su arreglo (re-revisión n2; lo
comprueba `test_docs_lists.py`). Vale para AND-P03, AND-P11, AND-P12, CORE-P25, GAN-M1, GAN-M2, GAN-M3 y AST-M5.
Las rutas de Android son relativas a `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`.
GAN-M1, GAN-M2, GAN-M3 y AST-M5 suben a **Important** por decisión del controlador (invariante n.º 1, revisión
`review-ci-lane.md` I-2); los corrige en la ola final el carril que nombra su fila.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| AST-M1 | Minor — `files/Quarantine.kt:597`, `data/RestoredFileDao.kt`: `restored_files` no se olvida ni se ata al archivo restaurado (= AND-P12) | audit-stale-trust M1 | Cerrado (2026-12-19: 258fe31; prueba `FileScanQueueTest.a_restored_file_deleted_and_dropped_again_is_moved` y `RecoveryScanTest.recovery_deletes_rows_of_files_gone_or_renamed`) |
| AST-M2 | Minor — `files/Quarantine.kt:622-623`: `restoredResult` inventa un sello (`mtimeMs = 0`) cuando `stat` falla; usar -1 e identidad nula (§4 de la auditoría: el arreglo de AND-P03 debe llegar aquí) | audit-stale-trust M2 | Cerrado (2026-12-19: 258fe31, e96bae5; prueba `QuarantineTest.restored_row_without_a_stat_has_no_made_up_stamp`) |
| AST-M3 | Minor — `files/FileScanQueue.kt:842-870`: nombres temporales (`*.part`, `*.tmp`, `*.crdownload`, `.pending-*`, `.trashed-*`) nunca se analizan, por viejos que sean; saltarlos solo mientras son recientes y siempre analizarlos en la pasada completa | audit-stale-trust M3 | Plan 6 |
| AST-M4 | Minor — `files/FileScanQueue.kt:858-961` (`MOVE_RETRIES = 3`): un `NO_SPACE` provocado agota los reintentos automáticos de mover (el aviso NOT_MOVED sí sale); no contar `NO_SPACE`/`SD_READ_ONLY` | audit-stale-trust M4 | Plan 6 |
| AST-M5 | **Important** (era Minor; decisión del controlador, invariante n.º 1, revisión I-2: herencia Q3) — `core/crates/korin-core/src/dns/engine.rs:173-176`: una excepción DNS dada para *ads* sigue valiendo cuando el dominio pasa a *malware*; guardar la categoría de la excepción y no dejar que anule Malware/Phishing salvo si se dio contra ellas | audit-stale-trust M5 | Cerrado (2026-12-19: 2a8690f; prueba `dns_engine.rs::exception_covers_only_its_granted_categories`) |
| AST-M6 | Minor — `FullScanRoots.of`: (dev, ino, ctime) es débil en tarjetas SD FAT/exFAT; necesita comprobación en dispositivo | audit-stale-trust M6 | Plan 6 (lista del emulador / dispositivo) |
| ASS-C5 | Minor — `files/FileWatcher.kt:96-97`: `IN_Q_OVERFLOW` se pierde; pedir `requestRecovery()` ante una avalancha de eventos | audit-silent-stop-cost C-5 | Plan 6 |
| ASS-C6 | Minor — `ui/files/FilesModuleCard.kt:104`, `FilesModuleState.kt:108`: avisos revocados con la vigilancia en marcha solo dan una pista en la tarjeta; el escudo sigue «Estás protegido» | audit-silent-stop-cost C-6 | Plan 6 |
| ASS-D5 | Minor — `data/FileScanDao.kt:14` (`observeAll`): cada escritura relee y mapea toda la tabla con la UI abierta (filas sin tope) | audit-silent-stop-cost D-5 | Plan 6 (rendimiento, con AND-P06) |
| ASS-D6 | Minor — `files/FileScanQueue.kt:332`: `retryStored` carga `results.all()` y una consulta `restoredAs` por fila en cada pasada | audit-silent-stop-cost D-6 | Plan 6 (rendimiento, con AND-P06) |
| ASS-D7 | Minor — `files/Quarantine.kt:378`: la cuarentena no tiene cuota ni deduplicación por SHA-256; copias repetidas llevan el espacio al margen de 16 MiB | audit-silent-stop-cost D-7 | Plan 6 (endurecimiento de la cuarentena) |
| ASS-K2 | Minor — `files/RecoveryScan.kt:126`, `files/FullScanRunner.kt:169`: filas con `scannedAtMs` en el futuro (reloj adelantado y corregido) nunca se olvidan; tratarlas como hora desconocida | audit-silent-stop-cost K-2 | Plan 6 |
| ASS-K3 | Minor — restricción para los arreglos de C-4 y K-1: toda comprobación de edad debe tratar `last > now + tolerancia` como vieja o desconocida (y preferir `elapsedRealtime` con el contador de arranques); si C-4/K-1 se corrigen en la ola final, es criterio de aceptación | audit-silent-stop-cost K-3 | Plan 6 |
| AVS-M1 | Minor — `files/FileScanQueue.kt:499-513`: un archivo RISK reanalizado con el analizador ausente queda UNSCANNED/HASHED («No se pudo analizar») y su aviso puede retirarse | audit-verdict-seam M1 | Plan 6 |
| AVS-M2 | Minor — `files/FileTexts.kt:34`: una fila HASHED pendiente se titula «No se pudo analizar» y cuenta en `unscanned`; título «Análisis pendiente» | audit-verdict-seam M2 | Plan 6 |
| AVS-M3 | Minor — `apps/AppScanner.kt:477-483`: una fila COMPLETE de app no se rehace al subir `ANALYZER_VERSION`; `docs/formats.md` dice otra cosa | audit-verdict-seam M3 | Plan 6 |
| AVS-M4 | Minor — resultados incompletos que nunca se reintentan si nada cambia: hash `time_limit` (`core/crates/korin-core/src/scan/app.rs:317`), `invalid_reply`, trackers PARTIAL; reintento acotado como `shortReadDue` | audit-verdict-seam M4 | Plan 6 |
| AVS-M5 | Minor — `files/FileScanEngine.kt:599` frente a `apps/AppTrackerAnalyzer.kt:260-262`: un fallo del motor al validar es reintentable en archivos y PARTIAL permanente en apps | audit-verdict-seam M5 | Plan 6 |
| AVS-M6 | Minor — `files/FileScanEngine.kt:594-603`: `validate` solo captura `KorinException` y `LinkageError`; una `RuntimeException` del JNI termina la pasada | audit-verdict-seam M6 | Plan 6 |
| AVS-M7 | Minor — `docs/formats.md`: redacción de `analyzer_unavailable` y de «no valida ⇒ No se pudo analizar» para apps | audit-verdict-seam M7 | Plan 6 (lote de docs) |
| AVS-M8 | Minor — `files/FileScanQueue.kt:569-571`, `FileAlertSink.kt:34`: un movimiento de coincidencia conocida que sigue lanzando queda pendiente sin `moveFailure` y nunca se avisa (sí sale en pantalla y el escudo está rojo) | audit-verdict-seam M8 | Plan 6 |
| AVS-M9 | Minor — un analizador comprometido puede omitir hashes de entradas o hallazgos sin `result_limit` (residuo aceptado por el spec §5.1); decirlo en `docs/formats.md` «Respuesta del analizador» | audit-verdict-seam M9 | Plan 6 (lote de docs) |
| AVS-M10 | Minor — `data/ScanConverters.kt:79-84`: un JSON de `findings`/`issues` ilegible se lee como vacío (RISK sin motivo); leerlo como fila FAILED/UNSCANNED reintentable | audit-verdict-seam M10 | Plan 6 |
| GCI-M1 | Minor — `scripts/check_notice_covers.py:19`: solo CC-BY y solo en `android.yml` | general-audit-ci-lists-legal M1 | Cerrado (commit 1455ef4) |
| GCI-M2 | Minor — `scripts/publish_lists.py:296-302`: un asset se conservaba por nombre y tamaño | general-audit-ci-lists-legal M2 | Cerrado (commit f136ec3) |
| GCI-M3 | Minor — `.github/workflows/android.yml:1855-1858`: `prueba-sign-main` firmaba con las pruebas en rojo | general-audit-ci-lists-legal M3 | Cerrado (commit b096bfb) |
| GCI-M4 | Minor — `docs/legal/fuentes-de-datos.md:437-512`: §4 numerado 1,2,3,4,6,5,7 y plantilla de issue prometida | general-audit-ci-lists-legal M4 | Cerrado (commits b0ff912 y fc502e3; la plantilla «Dominio bloqueado por error» sigue en P6-02) |
| GCI-M5 | Minor — `.github/workflows/core.yml:138-148, 318-328`: `cargo-deny-action` instala paquetes sin fijar (= DEP-5a-06, CI-8b-1) | general-audit-ci-lists-legal M5 | Plan 6 |
| GCI-M6 | Minor — `scripts/check_no_listeners.py:32-35`: un alias de importación esquivaba la comprobación | general-audit-ci-lists-legal M6 | Cerrado (commit 40911be) |
| GCI-M7 | Minor — `core/crates/korin-cli/src/build.rs:737-749`, `lists.yml`: la deriva de formato (líneas saltadas) no falla; va con I1 | general-audit-ci-lists-legal M7 | Cerrado (2026-12-19: 4405873, 5a87a5d; prueba `cli.rs::skipped_share_over_bound_fails_with_2`) |
| GAN-M1 | **Important** (era Minor; decisión del controlador, invariante n.º 1, revisión I-2: entrada no verificable que acaba en positivo) — `filter/FilterRunner.kt:466-473`: tras 2 s sin red VPN se publica Active igualmente; publicar Partial/Starting con nota o seguir comprobando | general-audit-android A-M1 | Cerrado (2026-12-19: fcdb9ab; prueba `FilterRunnerTest.an_unconfirmed_vpn_network_is_never_active - Starting, then a failure`) |
| GAN-M2 | **Important** (era Minor; decisión del controlador, invariante n.º 1, revisión I-2: positivo viejo) — `filter/VpnNetworkWatch.kt:41-46`: `onLost` no hace reevaluar el estado publicado, así que Active sigue sin red VPN | general-audit-android A-M2 | Cerrado (2026-12-19: 885dbd7; prueba `FilterRunnerTest.a_lost_vpn_network_lowers_the_state - Starting until it is back` y `VpnNetworkWatchTest.losing the last vpn network is told once, after being ready`) |
| GAN-M3 | **Important** (era Minor; decisión del controlador, invariante n.º 1, revisión I-2) — `ui/home/HomeState.kt:258-263`: la tarjeta Antivirus dice «Activo» antes de que termine el primer análisis y con todas las filas FAILED | general-audit-android A-M3 | Cerrado (2026-12-19: bd29d81; prueba `HomeStateTest.antivirus_card_is_active_only_once_the_first_scan_is_done_without_failures`) |
| GAN-M4 | Minor — `ui/home/HomeState.kt:176`, `settings/SettingsRepository.kt:43-55`: un `IOException` de ajustes emite valores por defecto y oculta una amenaza | general-audit-android A-M4 | Plan 6 |
| GAN-M5 | Minor — `apps/AlertPolicy.kt:41-58`: desinstalar y reinstalar la misma muestra puede no volver a avisar (el escudo sigue rojo) | general-audit-android A-M5 | Plan 6 |
| GAN-M6 | Minor — `AppGraph.kt:787-797`: `rematchHashesSoon()` tras un cambio de listas corre fuera del worker y puede esperar hasta ~24 h | general-audit-android A-M6 | Plan 6 |
| GAN-M7 | Minor — `data/AppDatabase.kt:29-30`: `exportSchema = false` (= M9 del Plan 4) | general-audit-android A-M7 | Plan 6 (puerta PLAN4-M9 de `docs/release-gate.toml`) |
| GAN-M8 | Minor — `android/gradle/verification-metadata.xml:5`: `verify-signatures=false` (= DEP-001) | general-audit-android A-M8 | Plan 6 (puerta DEP-001 de `docs/release-gate.toml`) |
| GAN-M9 | Minor — la APK R8 nunca se ha ejecutado en un dispositivo (= I6 del Plan 4) | general-audit-android A-M9 | Plan 6 (puerta PLAN4-I6 de `docs/release-gate.toml`) |
| GAN-M10 | Minor — `filter/Notifications.kt:22-43`: 256 avisos cada 10 minutos que una app hostil puede provocar; lo cubre el arreglo de A-I6 | general-audit-android A-M10 | Plan 6 (con A-I6) |
| GCO-M1 | Minor — `core/crates/korin-core/src/scan/file.rs:772-797`, `rules.rs:122-130`: evasiones de la regla de JavaScript en PDF (cabecera desplazada, nombres `#xx`) | general-audit-core M1 | Cerrado (2026-12-19: 2c58f66; prueba `file_scan.rs::pdf_offset_header_and_escaped_names_found`) |
| GCO-M2 | Minor — `core/crates/korin-core/src/scan/dex.rs:8, 63-66`: descriptores DEX de más de 4096 bytes se saltan en silencio | general-audit-core M2 | Cerrado (2026-12-19: 1c965d8; prueba `file_scan.rs::overlong_dex_descriptor_is_partial`) |
| GCO-M3 | Minor — `core/crates/korin-core/src/scan/axml.rs:41, 139-141, 161-163`: cadenas AXML de más de 4096 unidades se saltan sin `truncated` | general-audit-core M3 | Cerrado (2026-12-19: 703892f; prueba `axml.rs::undecoded_permission_value_is_truncated`) |
| GCO-M4 | Minor — `core/crates/korin-core/src/scan/app.rs:452-456` (la doc dice que hash y trackers leen el mismo manejador) y `core/crates/korin-jni/src/api.rs:1352-1374, 1398-1436`: en apps instaladas el paso 1 y el 2 abren por separado; corregir la frase y que Kotlin (`ScanEngine.kt:172`, `FileAnalyzerService.kt:122`) compare `(dev, ino, size, mtime)` de las dos aperturas | general-audit-core M4 | Plan 6 (endurecimiento del motor) |
| GCO-M5 | Minor — `core/crates/korin-core/src/scan/file.rs:552-566`, `archive.rs:1229-1270`: ZIP con prefijo y más de 64 KiB de cola queda `Other` completo | general-audit-core M5 | Cerrado (2026-12-19: 8d88506; prueba `file_scan.rs::zip_with_long_tail_is_never_complete`) |
| GCO-M6 | Minor — `core/fuzz/fuzz_targets/*`: faltan objetivos para `TrackerDb::from_json`, `scan::hash_file` por tubería (`app.rs:291-321`) y `korin-cli build` (`build.rs:359-650`), y el invariante de `axml` sobre `truncated` (con CORE-P26) | general-audit-core M6 | Plan 6 (fuzz) |
| RCI-M7 | Minor — `scripts/check_notice_covers.py:105-107`: el texto de licencia se busca en cualquier parte de `NOTICE`, así que un solo texto MIT (o BSD, ISC) cubre a todas las fuentes de esa licencia, no el que acompaña a cada una; el copyright de cada fuente solo lo fija `test_data_files` | review-ci-lane.md m7 (revisión de la ola final, carril de CI) | Plan 6 (con P6-01) |

## 8. Revisiones de la ola final: motor y Android C

Cada Minor de `review-engine.md` (= REN, carril del motor, rama `eng3`) que no se corrige en la ola final, su
límite aceptado, y el M7 de `review-andc.md` (= RAC, carril Android C); en
`.superpowers/sdd/2026-12-10-plan-5b-antimalware-de-archivos/`. Los Important de esas dos revisiones los corrige su
carril (`final-wave-engine-report.md` «Fix round 1»; el cableado de `--previous-sources` en `lists.yml` es de este
carril). Las líneas son las de la revisión, en la rama `eng3` (las rutas del motor, relativas a
`core/crates/korin-core/src/` salvo que digan otra cosa; las de Android, relativas a
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`).

**Límite aceptado del motor (REN-L1):** brotli, un flujo zlib sin envoltorio y DMG no tienen firma reconocible al
principio del fichero (DMG solo tiene un bloque final), así que el motor no puede saber que son contenedores: quedan
como «otro» (`Other`) y solo se calcula su hash. Lo documenta `docs/formats.md` en la rama del motor. Un APK dentro de
uno de ellos no se ve; no se presenta como «analizado por dentro».

| Id | Qué | Origen | Casa |
|---|---|---|---|
| REN-M1 | Minor — `scan/rules.rs:104-106` (`is_pad`): no recorta otros caracteres invisibles (U+00AD, U+034F, U+115F, U+1160, U+180E, U+200C, U+200D, U+2061–U+2064, U+3164, U+FFA0, selectores de variante), así que `factura.pdf\u{3164}.apk` no se marca; tampoco extensiones de documento con homoglifos (`.рdf` con р cirílica). Arreglo: recortar `General_Category = Cf` y los rellenos Hangul; valorar plegar confusables en `DOC_EXTS` | review-engine.md m1 | Plan 6 (endurecimiento del motor) |
| REN-M2 | Minor — `core/crates/korin-cli/src/main.rs:604-609`: `korin scan` sale con 1 (alguna ruta con riesgo) aunque otra sea `Incomplete`; el JSON lo lleva y `docs/formats.md:909` lo dice. Falta decirlo en el `USAGE` | review-engine.md m2 | Plan 6 (endurecimiento del motor) |
| REN-M3 | Minor — `scan/archive.rs:1531`: la búsqueda de cabeceras locales en entradas anidadas no comprueba el plazo (la del nivel superior sí, `archive.rs:1270-1302`); es lineal y la acota el presupuesto de 512 MiB del recorrido | review-engine.md m3 | Plan 6 (endurecimiento del motor) |
| REN-M4 | Minor — `core/crates/korin-cli/src/build.rs:824-833, 869-878`: los valores por defecto `--max-excluded-ratio 0.2` y `--max-skipped-ratio 0.5` no se han probado con las descargas actuales (miembros de los archivos de ESET y Talos, adblock de infinitytec). Si son demasiado estrictos, `lists.yml` deja de publicar (fallo seguro, pero las listas envejecen). Un sufijo público de dos etiquetas (`co.uk`) aún puede quitar hasta un 20 % de una fuente | review-engine.md m4 | titular: ensayo de `lists.yml` (`dry_run`) con el motor fusionado, antes de la primera publicación con `bootstrap` (docs/claves.md §1.11) |
| REN-M5 | Minor — `core/fuzz/fuzz_targets/zip_walk.rs` y `axml.rs`: las comprobaciones Clean/Incomplete de `zip_walk` repiten `verdict_of` y no comprueban por sí solas que una entrada anidada de solo hash o con cabeceras locales dé `incomplete`; `axml` solo mira la geometría de atributos, no nombres ilegibles (`scan/axml.rs:908-912`) ni permisos que no son cadena | review-engine.md m5 | Plan 6 (fuzz, con GCO-M6) |
| REN-M6 | Minor — `core/crates/korin-core/src/tunnel/events.rs:60-69`: `EventQueue::push` con la cola llena hace `position` más `VecDeque::remove`, O(1024) por evento; acotado y suficiente al ritmo de 1 Hz | review-engine.md m6 | Plan 6 (endurecimiento del motor) |
| REN-M7 | Minor — pruebas de `android/` cambiadas en `b835df7` (respuestas falsas con la versión de una sola constante): no se compilaron (sin SDK) | review-engine.md m7 | titular: la PR a `main` espera a que `android.yml` las compile y pasen |
| REN-L1 | Límite aceptado — `scan/file.rs` (`sniff`): brotli, zlib sin envoltorio y DMG quedan «otro» (párrafo de arriba) | review-engine.md / final-wave-engine-report.md «Remaining» | Plan 6 (endurecimiento del motor; solo si aparece una forma fiable de reconocerlos) |
| RAC-M7 | Minor — `ui/settings/SettingsScreen.kt:49,88`: el texto de CRY-013 (DNS de salida en claro y «DNS privado: Automático») está solo en Ajustes; falta en el primer arranque del filtro, como pide A-I7. Los textos nuevos necesitan al abogado. La primera `v*` sigue bloqueada por `CRY-013` en `docs/release-gate.toml` hasta que esté | review-andc.md M7 | Plan 6 (texto del primer arranque, con CRY-013) |
| RCI3-M1 | Minor — `scripts/plan_publish.py` (`stamp`, `check_sources`), `scripts/publish_lists.py` (paso 3), `.github/workflows/lists.yml` («previous manifest»): `build.out` está atado al manifiesto firmado por su línea `manifest-sha256`, pero no está firmado. Quien tenga escritura en el repositorio puede subir un `build.out` con la cabecera correcta y recuentos bajos (`entries=0`) y la siguiente ejecución dejaría pasar el desplome de una fuente. Ese permiso ya da control de los flujos de trabajo (puede cambiar `lists.yml`), así que no abre una vía nueva, pero sí mete un dato sin firmar en un control de publicación. Arreglo: que el trabajo `sign` firme también `build.out` (o su sha256) y «previous manifest» lo verifique, o que `korin` meta los recuentos por fuente en el manifiesto firmado. Documentado en `docs/claves.md` §1.6 punto 4 | rereview-ci-lane-3.md m1 (re-revisión 3 del carril de CI) | Plan 6 (con REN-M4) |

## 9. Límites declarados del tiempo real (decisiones-7 §33.1, §35.1, §36, §38)

**Límite declarado (RT-L1, residuo de MODIFY):** el tiempo real decide cuándo mira un archivo por los avisos del
núcleo (`CREATE`, `MODIFY`, el cierre). Escribir a través de una proyección de memoria compartida (`mmap`) no da
ningún `MODIFY`. Una app que proyecta el archivo, lo deja abierto y escribe en él después del análisis no avisa:
ese cambio solo lo lee la comprobación de cada 15 minutos. Si el archivo se creó y nunca se cerró ni dio `MODIFY`,
es «sin escribir» y ni esa comprobación lo mira (decisiones-7 §35.1): solo la pasada completa semanal o manual
(RT-L2). Al cerrarse, se mira. Va con los demás límites al titular en el cierre.

**Límite declarado (RT-L2, nombres «sin escribir»):** un nombre con `CREATE` oído, sin `MODIFY`, sin cierre y con la
vigilancia escuchando sin hueco está vacío según el núcleo y nadie lo mira: ni la vigilancia, ni los recorridos, ni
las recuperaciones, ni la comprobación de cada 15 minutos. La pasada completa semanal o manual lo mira una vez por
pasada; esa mirada puede dejarlo atascado a 0 bytes si la app que lo escribe lo hace después (R-106). Va con los
demás límites al titular en el cierre.

**Límite declarado (RT-L2b, nombres «sin confirmar» de más):** tras un hueco, cada nombre «sin escribir» pasa a «sin
confirmar» y la vigilancia se muestra atrasada hasta que la comprobación de cada 15 minutos lo mira (decisiones-7
§35.2). Esa memoria guarda 4 096 nombres. Pasado ese número, el más antiguo sale (se cuenta y se registra), vuelve a
ser un archivo cualquiera, deja de contar para «atrasada» y la siguiente recuperación que no es la de 15 minutos lo
mira: una mirada más, acotada, que puede dejarlo atascado a 0 bytes si la app que lo escribe lo hace después (R-106).
Es la misma clase que la salida de la memoria de nombres «sin escribir» (decisiones-7 §36.4 m-2). Va con los demás
límites al titular en el cierre.

**Límite declarado (RT-L3, archivos vacíos que llegan por un movimiento):** un `MOVED_TO` oído marca el nombre de
destino como «puede estar escrito», venga de donde venga (decisiones-7 §36.2: un renombrado mueve el hecho, no lo
acaba; no se emparejan origen y destino por orden de entrega). Un archivo vacío que llegó por un renombrado o un
movimiento (una descarga de 0 bytes, por ejemplo) recibe la fila de fallo de §19.1 cuando se lee vacío, hasta que
una lectura encuentre bytes, o se oiga un `DELETE` o un `MOVED_FROM` de ese nombre. Es la misma clase que «truncado
a vacío» (§33.2): una mala noticia que puede ser falsa. Va con los demás límites al titular en el cierre.

**Límite declarado (RT-L4, nombres escritos que salen de la memoria acotada):** la memoria de nombres con `MODIFY` o
`MOVED_TO` oído guarda 4 096. El que sale se guarda por su nombre (un resumen de 64 bits de la ruta con una clave
secreta de cada proceso, HMAC-SHA256, decisiones-7 §36.3 y §37.2) en un conjunto de 65 536 nombres (2 MiB desde el
primer nombre que sale hasta que acaba el proceso; eran 3 MiB antes de §37.3, que quitó los tramos por nombre). Una lectura vacía de ese nombre da la fila de fallo de §19.1, sea cual sea su fecha de
cambio, hasta que se oiga un `DELETE` o un `MOVED_FROM` de ese nombre; un listado no lo acaba. Con la clave, dos
nombres comparten resumen solo por azar. Pasado ese límite (unos 70 000 nombres escritos o movidos en la vida del
proceso: 4 096 + 65 536), todo archivo leído vacío que EgtKorin no oyó crear da la fila de fallo («Análisis
parcial»), sea cual sea su fecha de cambio, hasta que el proceso se reinicia (decisiones-7 §37.3 y §39 m-2: no se
consulta la fecha del archivo ni el reloj). Una app
puede provocarlo a propósito. Se cuenta y se registra (`pastNameBound`, en el registro a 1, 2, 4, 8… nombres, sin
ruta) y se lee en el móvil del titular (D1). Es una mala noticia que puede ser falsa. Va con los demás límites al titular en el cierre.

**Límite declarado (RT-L5, nombres que no son UTF-8, decisiones-7 §38.2, R-108):** en Android 14 y 15 un archivo cuyo
nombre no es UTF-8 válido no se lee: ninguna lista de Java da sus bytes (`File.list` da otro nombre de apariencia
válida y el flujo de directorio da U+FFFD), y abrir el nombre listado no llega al archivo. EgtKorin lo cuenta como
«no leído» en cada listado (las recuperaciones, la comprobación de cada 15 minutos, los recorridos de la vigilancia y
la pasada completa), nunca como «ya no está» ni como completo. Dos entradas con el mismo nombre en un listado cuentan
un «no leído». **Acotado por decisiones-7 §40.1 (el gemelo):** un nombre contado «no leído» o duplicado solo lo
resuelve un listado de su carpeta que empezó después (una sola entrada que se abre, o ninguna); ningún evento lo
resuelve, tampoco un `DELETE` o `MOVED_FROM` oído (puede ser el gemelo el que se fue), y cualquier evento sobre ese
nombre pide una recuperación. La prueba «`DELETE` o `MOVED_FROM` oído» de §38.2 vale solo para un nombre que no está
contado así. Una llegada que un solo archivo no explica es una pérdida y lanza una recuperación: un `CREATE` sobre un
nombre que, por lo oído, ya tiene archivo (sin `DELETE` ni `MOVED_FROM` desde entonces), o un `CREATE` o `MOVED_TO`
cuya primera mirada encuentra el archivo que la fila guardada ya describe (mismo dispositivo e inodo).

**El límite, dicho por su efecto (decisiones-7 §41.2 m-3; RT-L5 y R-108):** en Android 14 y 15, una app que crea a
propósito dos entradas cuyo nombre el sistema entrega como uno solo puede mantener «Tiempo real» mostrado hasta
15 minutos (el siguiente listado) mientras una de ellas está sin leer; ningún archivo se da por limpio por ello.
Formas conocidas (todas fallan hacia «Tiempo real» hasta el siguiente listado; puede haber otras, el límite es el
efecto y no esta lista):
1. el archivo ilegible llega con un renombrado y la app sustituye su propio gemelo en el mismo instante (la del
   director, §40.1);
2. el archivo ilegible se crea con un `CREATE` (no un renombrado) sobre un nombre sin archivo oído (el gemelo no se
   oyó, o se oyó su `DELETE`) y un gemelo con otro inodo entra por renombrado dentro de la espera del debounce;
3. el gemelo no se oyó llegar y aún no tiene fila (los primeros segundos de una carpeta recién vigilada): no hay con
   qué comparar la primera mirada;
4. un nombre oído salió de los 4 096 que se guardan y no tiene fila.

Las formas 2 a 4 las halló la revisión (`review-lane1-fr40.md`, m-3). El estrechamiento barato (que un listado marque
nombres en `Arrivals`) **no se adopta**: sacaría nombres oídos de los 4 096 guardados. Leer los nombres por sus bytes
(puerta del Plan 6) acaba con la clase entera. El titular acepta o rechaza el límite en el cierre, como todos.

Una vez contado como «no leído» (en el siguiente listado, como mucho 15 minutos después), y mientras siga ahí,
Archivos lee parcial y no muestra «Tiempo real»; cualquier app puede provocarlo (adenda F4 del abogado, M-5). En
Android 16 y posteriores el montaje rechaza crear ese nombre. Leer esos archivos por sus bytes (nativo) sigue siendo
una puerta de publicación del Plan 6, con un texto que nombre la carpeta. La compilación de depuración no puede
usarse en un móvil 14/15 con ese nombre en una carpeta vigilada: CheckJNI aborta en el hilo de `FileObserver` del
propio sistema (fallo de la plataforma, no de EgtKorin). Va con los demás límites al titular en el cierre.

**Límite declarado (RT-L6, los primeros instantes de una carpeta nueva, decisiones-7 §38.3 (a)):** un archivo creado
en una carpeta nueva antes de que su observador empiece (entre el `CREATE` de la carpeta y su observador; la traza
`rt8 watch observer_started` da cuánto tarda en cada versión) no se oye crear: se mira X después del último cambio de
su carpeta, y si se escribe por primera vez más de 3 s después de crearse, esa mirada lo lee una vez vacío. En la
ejecución 1ea358e, 4 de 4 no se congelaron, y la detección siguió en pie: el `MODIFY` se oyó y el archivo se leyó
entero. En una carpeta ya vigilada y con más de X de antigüedad no hay mirada antes del primer `MODIFY` (lo juzga la
fila `held-empty` de la matriz). Va con los demás límites al titular en el cierre.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| RT-L1 | Límite declarado — `files/LookGate.kt` (KDoc de la clase): escrituras por `mmap` sin `MODIFY`; las lee la comprobación de 15 minutos, o solo la pasada completa si el archivo nunca se cerró | decisiones-7 §33.1.5, §35.1 | titular: en el cierre del 5b, con los demás límites |
| RT-L2 | Límite declarado — `files/LookGate.kt` (`mayLookAgain`) y `files/FullScanWalker.kt`: un nombre «sin escribir» solo lo mira la pasada completa semanal o manual, una vez por pasada | decisiones-7 §35.1 (m-4) | titular: en el cierre del 5b, con los demás límites |
| RT-L2b | Límite declarado — `files/LookGate.kt` (`unvouch`): pasados 4 096 nombres «sin confirmar», el más antiguo vuelve a ser un archivo cualquiera, deja de contar para «atrasada» y lo mira la siguiente recuperación que no es la de 15 minutos (contado y registrado) | decisiones-7 §36.4 (m-2) | titular: en el cierre del 5b, con los demás límites |
| RT-L3 | Límite declarado — `files/LookGate.kt` (`movedIn`, `mayHaveBeenWritten`): un archivo vacío que llegó por un renombrado o un movimiento da la fila de fallo de §19.1 al leerse vacío | decisiones-7 §36.2 | titular: en el cierre del 5b, con los demás límites |
| RT-L4 | Límite declarado — `files/LookGate.kt` (`pushOut`, `mayHaveBeenWritten`), `files/EvictedNames.kt` y `files/KeyedNameHash.kt`: un nombre escrito que sale de la memoria acotada se guarda por su nombre (resumen con clave, 65 536; 2 MiB desde el primer nombre que sale hasta que acaba el proceso) y su lectura vacía da la fila de fallo hasta un `DELETE` o `MOVED_FROM` oído; pasados unos 70 000 nombres, todo archivo vacío no oído crear da la fila de fallo, sea cual sea su fecha, hasta que el proceso se reinicia | decisiones-7 §36.3, §37.2, §37.3, §39 m-2 | titular: en el cierre del 5b, con los demás límites |
| RT-L5 | Límite declarado — `files/RecoveryScan.kt` (`children`, `unopened`), `files/FullScanWalker.kt` (`visit`, `attributes`), `files/FileWatcher.kt` (`folders`, `typeLater`, `unread`, `unsure`): en Android 14/15 un nombre que no es UTF-8 no se lee; cuenta «no leído» en cada listado y, una vez contado (en el siguiente listado, como mucho 15 min después) y mientras siga ahí, Archivos lee parcial (M-5); leerlo por bytes es puerta del Plan 6. `files/Arrivals.kt` (§40.1): un nombre contado así solo lo resuelve un listado. Límite por su efecto (§41.2 m-3): una app que crea a propósito dos entradas cuyo nombre el sistema entrega como uno puede mantener «Tiempo real» mostrado hasta 15 min (el siguiente listado) mientras una está sin leer; ningún archivo se da por limpio; cuatro formas conocidas listadas arriba; el estrechamiento por `Arrivals` no se adopta | decisiones-7 §38.2, §40.1, §41.2 (R-108) | titular: en el cierre del 5b; Plan 6: puerta de publicación |
| RT-L6 | Límite declarado — `files/FileWatcher.kt` (`queueNewFolder`, `newFolder`, `deferred`): un archivo creado en una carpeta nueva antes de que empiece su observador y escrito por primera vez más de 3 s después se mira una vez vacío; en una carpeta vigilada y con más de X no hay mirada antes de su primer `MODIFY` (fila `held-empty`) | decisiones-7 §38.3 (a) | titular: en el cierre del 5b, con los demás límites |
| R-116 | Límite declarado — `files/FileWatchService.kt`: si Android cierra EgtKorin, nada vigila Descargas hasta que Android vuelve a arrancar el servicio (segundos; una vez en la CI, API 35, no volvió en 180 s, sin reproducir); mientras tanto «Revisando los archivos nuevos de Descargas» puede seguir a la vista. Texto en `docs/android.md` (vigilancia) | adenda F4 del abogado M-6; registro R-116 | titular: en el cierre del 5b, con los demás límites |

## 10. Aparcado en la ronda de cierre (decisiones-7 §46 y §48)

Lo que el director aparcó al cerrar el 5b: la auditoría «no hacer daño» (`audit-no-harm.md` = DNH), los menores m-a
y m-b de la re-revisión 3 de trk (`rereview-trk-3.md` = TRK), n6 de la re-revisión de D-apps (`rereview-dapps-1.md`) y
m1 de su revisión de seguimiento (`review-dapps-followup.md`) (= DAP), y el endurecimiento del olfateo de gzip; en
`.superpowers/sdd/2026-12-10-plan-5b-antimalware-de-archivos/`. I-1 e I-2 son de coste, no del invariante (§48.3: ni
pérdida de datos ni un positivo falso), y solo el titular acepta cerrar el 5b con ellos abiertos (límites 21 y 22: aceptados el 2026-12-19, decisiones-7 §50.4).
Las rutas de Android son relativas a `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| DNH-I1 | **Important** (coste) — carga de la tabla entera por pasada y relectura completa en la interfaz en cada escritura (`files/FileScanQueue.kt:245,495`; `files/FileAlertLedger.kt:47,77,164`; `data/FileScanDao.kt:14`; `AppGraph.kt:636`; `ui/home/HomeViewModel.kt:117`). Se mide antes de arreglarlo, con EgtKorin encendido y apagado: 50 000 y 200 000 filas (tiempo de pasada, memoria pico, Home viva). Lo de quedarse sin memoria a 200 000 filas es una pista sin medir. Límite 21, aceptado para el cierre: primeras tareas del Plan 6, arreglado o medido seguro antes de D1 y de la PR V1 | audit-no-harm.md I-1; decisiones-7 §48.3 | Plan 6 (ACEPTADO por el titular el 2026-12-19) |
| DNH-I2 | **Important** (coste) — revisiones en tormenta por cualquier cambio de MediaStore en todo el volumen (`files/DownloadsObserver.kt:44-45`; `files/FileWatchHost.kt:173-244,356-359`; `files/RecoveryScan.kt:221-243,384`). Se mide antes: una ráfaga de MediaStore fuera de las carpetas vigiladas, con EgtKorin encendido y apagado. Límite 22, aceptado para el cierre: primeras tareas del Plan 6, arreglado o medido seguro antes de D1 y de la PR V1 | audit-no-harm.md I-2; decisiones-7 §48.3 | Plan 6 (ACEPTADO por el titular el 2026-12-19) |
| DNH-M1 | Minor — la restauración hace un `stat` por ruta entre su propio `creat` y su primera escritura, y un fallo del archivo restaurado se anuncia como «la copia guardada ya no coincide» (`files/Quarantine.kt:508,530,546-548`; `quarantine_kept_hash_mismatch`) | audit-no-harm.md M-1 | Plan 6 (antes de la PR V1) |
| DNH-M2 | Minor — la cola abre rutas guardadas sin preguntar a la puerta (reintentos, rematch, recuperación de la cuarentena); falta en el inventario §25.3.5 (`files/FileScanQueue.kt:426,460,470-477,491-503,532-557,667-680`; `files/Quarantine.kt:823-826`). Va también, en una línea, a la clase C de la lista de límites (§48.4) | audit-no-harm.md M-2 | Plan 6 (antes de la PR V1) |
| DNH-M3 | Minor en la auditoría; **bloquea el cierre del 5b** (B-7: decisiones-7 §56.1 corrige §48.4, es daño a datos con mecanismo conocido) — «Guardar como» puede escribir sobre un documento que ya existía y borrarlo sin haber escrito nada (`files/SaveAsRestore.kt:106-110,120-123,142-146,195-199`; `files/QuarantineFs.kt:184`; `ui/FileRoutes.kt:170`). El permiso de sobrescribir era para sustituir el documento, no para perderlo sin nada a cambio. Regla de §56.1: EgtKorin nunca borra un documento que no creó ni escribió en esa restauración, y nunca trunca ni escribe en uno que ya tiene contenido (la restauración se rechaza y la copia sigue en la cuarentena); pruebas rojas primero, una por camino. Lleva `quarantine_save_as_left_behind` con el texto final del abogado (DIC-M3) | audit-no-harm.md M-3; decisiones-7 §56.1 | Cerrado (2026-12-19, ronda B-7: rama b7-saveas 2fb23c5..3b0659a; review-b7.md y rereview-b7-1.md aprobadas, reverts en rojo; diff de `android/app/src/main` atestiguado solo en «Guardar como» y sus dos textos) |
| B7-M2 | Minor — un proveedor de documentos que no informa del tamaño (`OpenableColumns.SIZE`) hace que «Guardar como» se rechace siempre (Invariante #1: tamaño desconocido nunca cuenta como vacío). No es raro: afecta a cada restauración en ese proveedor. Comprobar en un móvil con un proveedor en la nube; si pasa, el texto ya dice «elige otra ubicación». Junto a esto (M-1, no es raro): tras una restauración rechazada queda en la carpeta elegida el documento vacío que creó el selector, sin aviso; con la misma comprobación se decide si se borra (solo si EgtKorin puede probar que lo creó vacío) o si el texto lo dice | rereview-b7-1.md M-1, M-2; decisiones-7 §60.3; docs/legal/dictamenes/2026-12-19-texto-b7-guardar-como.md | Plan 6 (comprobación en el móvil antes de la V1) |
| B7-M3 | Minor (raro, pero de la clase «puede dañar datos»: excepción del titular) — en «Guardar como» queda una ventana mínima entre comprobar el tamaño del documento y abrirlo (`Quarantine.kt:1001-1004`): otra app que escribiera en ese mismo documento justo en ese instante vería truncado lo que escribió. El documento es el destino vacío que el usuario acaba de elegir; no se ha encontrado ninguna secuencia que pierda un archivo que el usuario ya tenía. Remedio del abogado: abrir sin truncar y comprobar el tamaño en el descriptor ya abierto; si ningún proveedor lo permite, pasa a límite declarado y se pregunta al titular | review-b7.md M-3; docs/legal/dictamenes/2026-12-19-texto-b7-guardar-como.md; decisiones-7 §60.1 | Plan 6 (antes del PR de la V1: probar el remedio en un móvil) |
| B7-N1 | Minor (hueco de pruebas, no fallo raro) — ninguna prueba de punta a punta cubre un proveedor de documentos que se cuelga dentro de la apertura en «Guardar como»; el código lo trata bien (la señal cancelada lo corta y el documento solo marcado «opening» no se borra), pero nada se pone rojo si eso cambia. Añadir la prueba con el `FakeQuarantineFs` colgado antes de abrir | rereview-b7-1.md N-1; decisiones-7 §60.4 | Plan 6 (prueba) |
| DNH-M4 | Minor — el margen de espacio libre de 16 MiB está muy por debajo del umbral de «almacenamiento lleno» de Android (`files/Quarantine.kt:378,938`) | audit-no-harm.md M-4 | Plan 6 (antes de la PR V1) |
| DNH-M5 | Minor — la recuperación de un `MOVING` borra el `.part` antes de mirar si es la única copia (`files/Quarantine.kt:814-820`) | audit-no-harm.md M-5 | Plan 6 (antes de la PR V1) |
| DNH-M6 | Minor — rutas en el logcat de la versión publicada, a través del texto de las excepciones (`files/FileScanQueue.kt:1369`; `files/Quarantine.kt:304,779`; `files/Debouncer.kt:369`) | audit-no-harm.md M-6 | Plan 6 (antes de la PR V1) |
| DNH-M7 | Minor — un cambio de `ANALYZER_VERSION` vuelve a leer entero cada archivo del almacenamiento (regla `unchanged`, `files/FileScanQueue.kt:56-58`; `files/FileScanScheduler.kt:89-104`) | audit-no-harm.md M-7 | Plan 6 (antes de la PR V1) |
| TRK-M1 | Minor (m-a) — cuatro propiedades dictaminadas de `check_live` (`scripts/publish_lists.py`) se cumplen pero ninguna prueba las fija (sin manifiesto vivo ⇒ caducada; la comprobación antes de `create_release`/`update_release_body`; `--expect-live` ausente o mal formado ⇒ error sin llamadas; `none` con manifiesto ilegible ⇒ fallo sin escrituras). Arreglo: cuatro aserciones con `FakeApi` (solo pruebas) | rereview-trk-3.md m-a; decisiones-7 §46.4 | Plan 6 (con el siguiente cambio de trk) |
| TRK-M2 | Minor (m-b) — un ensayo (`dry_run`) puede salir rojo en una carrera con una publicación (`.github/workflows/lists.yml:146-156, :435`): un rojo falso, seguro, que alguien puede «arreglar» relanzando a ciegas. Arreglo: en el ensayo, decir «sería una ejecución caducada» y salir con 0, o decirlo en el resumen | rereview-trk-3.md m-b; decisiones-7 §46.4 | Plan 6 (con el siguiente cambio de trk) |
| DAP-N6 | Minor (n6) — `ui/allow/AllowListViewModel.kt:70-74`: con el registro de bloqueos ilegible, una excepción de peligro con `covers` no muestra «No se aplica» (`ui/allow/AllowListScreen.kt:120-124`); falla cerrado pero engaña. Arreglo: mientras el registro no se lee, cada fila de peligro muestra `allow_may_not_apply` | rereview-dapps-1.md n6; decisiones-7 §46.5 | Plan 6 |
| DAP-M1 | Minor (m1) — `apps/InstalledApps.kt` (`checkOpNoThrow` y el mapeo de modos): una operación de superposición puesta en «foreground» se lee «no permitida» mientras la app está en reposo (los Ajustes de AOSP nunca la ponen; sí `adb`, una ROM o una herramienta de gestión del dispositivo). Arreglo: leer el modo crudo (`unsafeCheckOpRawNoThrow`) | review-dapps-followup.md m1; decisiones-7 §48.6 | Plan 6 (con R-100; fila del registro) |
| GZIP-P1 | Minor — el olfateo de gzip de dos bytes marca `hash_only_format` en contenido que no es gzip (unos 5,8e-5 por adjunto; solo malas noticias: una fila de límite declarado que no retiene el módulo). Arreglo en el motor: exigir también CM = 8 y los bits reservados de FLG a 0 (RFC 1952) | progress.md (comprobación `.sgbak` del 2026-12-19); decisiones-7 §45, §46 | Plan 6 (endurecimiento del motor; `core/` congelado en el 5b) |
| LEG-M3 | Minor (texto) — `files_no_match_apk_note` (`values/strings.xml:312`, `values-es/strings.xml:312`): el aviso dice que los motivos salen de lo que el APK declara, pero `UNKNOWN_SOURCE` («no viene de una tienda») se añade siempre (`ApkFileFacts.of` pone `InstallOrigin.UNKNOWN`) y no sale del manifiesto; el texto de hoy es igual de inexacto que el propuesto (F4 M-3). Vuelve al abogado con ese hecho | rb-report.md ítem 4; review-rb.md m6; decisiones-7 §50.3 | plan del aviso legal (lote legal final) |
| LEG-G2 | Minor (texto) — `ui/files/FileDetailScreen.kt` (`Details`): la ficha de un «Sin coincidencias» comparado con otra lista usa como título el plural `files_gap_not_rematched` («Hay archivos que aún no…»); es cierto y no tranquiliza, pero habla de varios archivos. Falta un título en singular (§23.5) | rb-report.md ítem 9; decisiones-7 §50.5 | plan del aviso legal (lote legal final) |
| GAP1-M1 | Minor (coste) — con la lista instalada pero sin poder cargarse, un acierto conocido que se conserva (§49.2) intenta su copia a cuarentena en cada pasada, fuera de `MOVE_RETRIES` (`files/FileScanQueue.kt`, `moveKnown`); no cambia ningún resultado, espaciado de 1 min | rereview-ra-1.md m-1; decisiones-7 §54 | Plan 6 (antes de la PR V1) |
| GAP1-M2 | Minor — tras revocar una clave, el almacén de listas quita su suelo anti-retroceso e instala las listas de fábrica, que pueden ser más antiguas: un acierto restaurado puede retirarse y una lectura COMPLETE limpia guardar «Sin coincidencias». **Puerta: no se publica ninguna revocación de clave mientras esté abierto** | rereview-ra-1.md m-2; decisiones-7 §54 | Plan 6 (revisión de listas) |

## 11. Lote legal final: menores del dictamen del 2026-12-12 y `files_issue_manifest` (decisiones-7 §55.2, §55.3)

Nueve menores del dictamen del abogado del 2026-12-12 (M1–M6, M8–M10) nunca se aplicaron ni tenían fila, y el cambio
de `files_issue_manifest` que pidió el director (decisiones-7 §5.3) tampoco (R-82: una orden perdida sin seguimiento).
Ninguno es un positivo de seguridad falso (§55.2). Se aplican en el lote legal final, antes del PR de V1, con la
respuesta final del abogado (`docs/legal/dictamenes/2026-12-19-lote-legal-final.md`, en
`.superpowers/sdd/2026-12-10-plan-5b-antimalware-de-archivos/`; cada fila cita su sección y lleva su texto final).
**DIC-M10 y DIC-M1 van primero:** son los dos con peso jurídico. DIC-M3 no espera a la V1: va con la ronda B-7, que
bloquea el cierre del 5b (decisiones-7 §56.1). `files_issue_manifest` no se cambia ahora: una cadena de producto
cambiada después de la ejecución dejaría la cabeza del cierre sin evidencia de emulador (§44.1, §55.3); puede ir con
la ronda B-7.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| DIC-M10 | Minor (texto, peso jurídico) — `shield_detail_off` (`ui/home/ShieldTexts.kt`): «Activa el interruptor para bloquear las webs peligrosas» califica las webs de peligrosas cuando el criterio es «figura en una lista». Texto final del abogado: «Activa el interruptor para bloquear las webs que figuran en las listas de phishing y malware de EgtKorin.» / «Turn on the switch to block the sites that are in EgtKorin's phishing and malware lists.» Comprobar si el escudo puede mostrarlo con una categoría apagada | dictamen 2026-12-12 M10; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §4.1; decisiones-7 §55.2 | plan del aviso legal (lote legal final, primero) |
| DIC-M1 | Minor (texto, peso jurídico) — `ui/apps/AppDetailScreen.kt:201`: el diálogo de «Confío en esta app» usa `apps_trusted_note` («Confías en esta app…») antes de confirmar, como si ya estuviera hecho. Texto final del abogado, clave nueva `apps_trust_confirm` (solo en el diálogo; `apps_trusted_note` se queda en la ficha): «Si confías en esta app, EgtKorin dejará de avisarte de su riesgo. Si coincide con malware conocido, te lo seguirá indicando. Si la app pasa a estar firmada con otro certificado, la confianza dejará de contar. Puedes quitarla cuando quieras con «Ya no confío».» / «If you trust this app, EgtKorin will stop alerting you about its risk. If it matches known malware, EgtKorin will still tell you. If the app gets signed with another certificate, the trust will no longer count. You can remove it at any time with “I no longer trust it”.» Si cambia el rótulo de `apps_action_untrust`, cambia la cita | dictamen 2026-12-12 M1; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §4.2; decisiones-7 §55.2 | plan del aviso legal (lote legal final, primero) |
| DIC-M2 | Minor (texto) — `files_access_explainer`: falta «de lo que movió desde tus carpetas» (un archivo elegido o compartido se restaura con «Guardar como», no a su carpeta). Fragmento final del abogado: «…y para devolver a su carpeta lo que restaures de lo que movió desde tus carpetas. …» / «…and to put back in its folder what you restore of what it moved from your folders. …». El README ya lo dice (sección «Privacidad», commit ba6816c) | dictamen 2026-12-12 M2; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.2.6; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| DIC-M3 | Minor (texto) — `quarantine_save_as_left_behind`: no dice que el archivo sigue en la cuarentena ni que la copia parcial puede contener parte de un archivo marcado, y va en singular aunque `%1$s` puede llevar varios nombres. Se aplica con el texto final del abogado, con sus plurales, en la ronda B-7 (DNH-M3) | dictamen 2026-12-12 M3; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.3.1; decisiones-7 §56.1 | Cerrado (2026-12-19, ronda B-7: rama b7-saveas 2fb23c5..3b0659a; review-b7.md y rereview-b7-1.md aprobadas, reverts en rojo; diff de `android/app/src/main` atestiguado solo en «Guardar como» y sus dos textos) |
| DIC-M4 | Minor (texto) — plurales: `files_full_progress_text`, `files_picked_count`, `files_full_last`, `files_full_last_found`, `files_folders_overflow`, `files_quarantine_usage`, `files_results_no_match_count` y `apps_alert_high_summary` pasan a `<plurals>` con su forma singular (paquete 4.1) | dictamen 2026-12-12 M4; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.4.1; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| DIC-M5 | Minor (texto) — `files_no_access_only_analyze`: omite que también se puede compartir un archivo con EgtKorin sin el permiso. En el menú «Compartir» de Android EgtKorin sale con el rótulo «Analizar archivo» / «Analyse file» (`ShareActivity`), no «Compartir con EgtKorin». Texto final del abogado: «Sin el permiso «Acceso a todos los archivos» solo puedes analizar los archivos que elijas con «Analizar archivo» o que compartas con EgtKorin: no se vigila nada ni se hace el análisis completo.» / «Without the “All files access” permission you can only analyse the files you choose with “Analyse file” or share with EgtKorin: nothing is watched and no full scan runs.» | dictamen 2026-12-12 M5; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.2.2; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| DIC-M6 | Minor (texto) — `files_folders_overflow`: «análisis periódico» se confunde con el análisis completo semanal; propuesta «…solo se revisan cada 15 minutos», en plural; comprobar antes qué hace hoy el código con las carpetas que sobran (paquete 2.3) | dictamen 2026-12-12 M6; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.2.3; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| DIC-M8 | Minor (texto) — `files_full_last_found`: «archivos para revisar» cuando el contador suma coincidencias y riesgos (`FullScanCursor.found`); propuesta «…archivos con coincidencia o riesgo», en plural (paquete 2.4) | dictamen 2026-12-12 M8; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.2.4; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| DIC-M9 | Minor (texto) — ortografía y comillas: `files_detail_list` («Lista de hashes del %1$s», sin dos puntos), `files_analyzer_unstable` (EN «analyser») y `quarantine_restored` (EN comillas “…”) (paquete 1.5) | dictamen 2026-12-12 M9; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.1.5; decisiones-7 §55.2 | plan del aviso legal (lote legal final) |
| LEG-S53 | Minor (texto) — `files_issue_manifest` (`ui/files/FileTexts.kt:84`): «No se pudo leer el manifiesto de la app del APK» solo es verdad cuando no se leyó; el código `manifest` sale también cuando se leyó de una forma que el motor no puede garantizar. Mala noticia que exagera un fallo, nunca un positivo. **El abogado ya dictaminó:** rechaza la propuesta del director («…no se pudo leer por completo», falsa en el segundo caso) y da el texto final: «No se pudo leer entero o de forma fiable el manifiesto del APK (donde declara sus permisos y componentes)» / «The APK's manifest (where it declares its permissions and components) could not be read in full or reliably». No se aplica ahora; puede ir con la ronda B-7 (decisiones-7 §56.1) | decisiones-7 §5.3, §55.3, §56.1; `docs/legal/dictamenes/2026-12-19-lote-legal-final.md` §5.1.3 | plan del aviso legal (lote legal final, o con la ronda B-7) |

## 12. Órdenes del director sin fila (tabla de órdenes, decisiones-7 §55.6)

La tabla de órdenes del cierre (`tabla-ordenes.md`, en `.superpowers/sdd/2026-12-10-plan-5b-antimalware-de-archivos/`)
encontró cuatro órdenes de decisiones-7 que no tenían ni commit ni fila. P6-07 (arriba) se corrigió con la misma tabla.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| ORD-1703 | Lista de comprobación de la release — nada comprueba que `ANALYZER_VERSION` se suba cuando cambia el análisis; una release que cambia el análisis sin subirlo deja los «Sin coincidencias» guardados del analizador viejo (R-99). Añadir la comprobación a la lista de la release (o una prueba que la fije) | decisiones-7 §17.3 [pista] | Plan 6 (lista de comprobación de la release) |
| ORD-1904 | Lista de comprobación de la release — las filas bajo rutas que el recorrido excluye nunca se olvidan (`files/FullScanRunner.kt:186`); hoy nada las escribe, pero una actualización que amplíe las exclusiones del recorrido debe borrar sus filas | decisiones-7 §19.4 [nota] | Plan 6 (lista de comprobación de la release) |
| ORD-4405 | Minor (deuda del arnés de pruebas, solo pruebas) — o-1: la espera de asentamiento solo espera `!behind`, no `coverage.complete` (una carpeta aplazada, `unlisted=true`, no la retiene; residual: 3 s frente a 30 s); arreglo: esperar también mientras `unlisted` en los casos atascados. o-2: `watch=` se lee después de la espera y no se fija (N11 sobrevive); no puede poner una fila en verde. o-3: la comprobación de cabecera perdida del registro (`scripts/realtime_matrix.sh:1201`) no cubre la primera de las dos ejecuciones del caso no UTF-8 (las dos escriben la misma línea `case=` y el registro solo se vacía antes de la primera); una fila roja con `twin_first_by=none` cuya traza no tenga las primeras líneas de esa ejecución se lee como rojo del registro («no juzgado») y su `jni=` nunca se cita como «0 errores JNI»; nunca puede dar verde. El informe de cierre la nombra como deuda del arnés. **o-3 cerrado** en el 5c (2026-12-20, Tarea 0b, §63.6): cada ejecución escribe su primera línea con `run=1` (la del gemelo primero) o `run=2` (la principal) (`LookOracleTest.case`) y el script busca la de cada ejecución lanzada; falta una ⇒ `log_lost=yes` y `missing_runs=` en `instrument.txt` | review-h42-n.md o-1, o-2; review-hfix.md m-1 (o-3); decisiones-7 §44.5, §60.2 | Plan 6 (parche solo de pruebas: o-1 y o-2). o-3: Cerrado (2026-12-20: commit «test(harness): lost-header check covers both nonutf8 runs (o-3, ORD-4405)», el primer commit del arnés del 5c; prueba `scripts/test_realtime_matrix_h42.py` `NonUtf8RunHeadersTest.test_nonutf8_first_run_without_its_header_is_log_lost` y, de control, `WholeRunTest.test_nonutf8_both_headers_present_is_judged`) |
| ORD-4605 | Idea — decir en la lista de apps cuándo sube el nivel de una app en la que el usuario confía (hoy, por diseño, una app de confianza que pasa a riesgo alto no avisa; el texto del botón lo dice y el malware conocido siempre avisa) | decisiones-7 §46.5 | Plan 6 (idea) |

## 13. Política de privacidad: las dos correcciones del README (decisiones-7 §56.3, B-1)

| Id | Qué | Origen | Casa |
|---|---|---|---|
| PRIV-1 | **Puerta antes de la V1** — la política de privacidad (`docs/legal/privacidad.md`, aún sin publicar; §6.2.1 en español y §6.2.2 en inglés del dictamen) lleva las dos correcciones que ya tiene el README antes de publicarse: (1) con el DNS de salida «Operador», si la red no ofrece uno que funcione, las consultas van a Quad9 (y salen sin cifrar); (2) los datos que se guardan de cada archivo incluyen también el tamaño, las fechas y los identificadores del sistema de archivos, y el SHA-256 de cada entrada de un archivo que contiene otros (un ZIP). Al publicarla, el README recupera la frase con su enlace | docs/legal/dictamenes/2026-12-19-readme-privacidad.md (E3, advertencia sobre §6.2.1 y §6.2.2); decisiones-7 §56.3 (B-1) | plan del aviso legal (lote legal final; puerta antes del PR de V1) |
