<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Pendientes del Plan 5b (cierre, 2026-12-17)

Todo lo que la revisión final del Plan 5b (tres revisores: motor `core/`, `android/` y CI/scripts/datos/docs) y la
decisión del director (decisiones 6, §19) dejaron **fuera** de la ola de correcciones. Una fila por entrada: id
estable, qué es, de dónde viene y **su casa** (el plan que la recoge). Nada de aquí es «quizá»: lo que sigue abierto
lo recoge el plan de su última columna antes de la V1 (la PR a `main` es lo último).

Casas posibles: **Plan 5c** (fuentes ampliadas y vigilante de licencias), **Plan (ii)** («protección contra apps
espía»), **Plan 6** (release y endurecimiento), **plan del aviso legal**. Una fila «Plan 6» cuyo origen decía
«endurecimiento del motor» sin plan lo asigna esta lista al Plan 6; el director puede moverla.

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
| P6-07 | `media_store_insert_seen_within_30s` (§15): los textos prometen tiempo real solo para `Download` por `FileObserver` (legal I2); la ruta de MediaStore no se promete, y la prueba va a la lista del emulador | decisiones 6 §15 y §19.2 | Plan 6 |
| 5C-01 | Vigilante automático de licencias (aprobado el 2026-12-17, diseño §13); sirve también a la revisión semestral de Echap (g) | decisiones 6 §19.2 | Plan 5c |
| 5C-02 | Cualquier fila de las tablas de clasificación que nombre el comprobador de enlaces | decisiones 6 §19.2 | Plan 5c |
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
| CI-N4 | `check_notice_covers.py:19` solo mira las fuentes `CC-BY-4.0` de la instantánea que se envía; BSD-2 y MIT solo desde `data/sources.json` | CI m10 | Plan 6 |
| CI-N5 | `core.yml:158-162` fija `cargo +1.100.1`, la versión de la toolchain está en tres sitios | CI m12 | Plan 6 |

## 4. Revisor del motor (`final-review-core.md`)

Las filas se numeran como la tabla de clasificación del revisor (`CORE-P<n>`). «Endurecimiento del motor» es una
pasada de `core/` que el Plan 6 recoge, salvo donde la tabla nombra el 5c.

| Id | Qué | Origen | Casa |
|---|---|---|---|
| CORE-P04 | `loop_.rs` fija la política de `has_alternative`: comentario presente; nombrar «política» al próximo cambio de `tunnel` | 3c | Plan 6 |
| CORE-P05 | `MEMORY` en `PointerRecovery` = «no casa» (lado Kotlin del tipo de error) | T8 m1 | Plan 5c |
| CORE-P06 | Comodines `_ => ErrorKind::Content` sobre enums exhaustivos en `korin-jni` (`api.rs:166, 681, 1237, 1692`): `match` exhaustivos | T8 m2 | Plan 5c (primer cambio de `korin-jni`) |
| CORE-P07 | Frase de `RuntimeException` en `formats.md:1413` | T8 m3 | Plan 6 (lote de docs) |
| CORE-P08 | `PartialEq<str>` de `ApiError` compara solo el mensaje: nota en su doc | T8 m4 | Plan 5c |
| CORE-P09 | `allow has more than 10000 entries` sale como `content` | T8 m5 | Plan 5c (§11 bis.1) |
| CORE-P10 | Manifiesto y `lib/<abi>` por nombre mostrado (parcial: `names.any`, `unicode_path`) | T9 m2 | Plan 6 (endurecimiento del motor) |
| CORE-P11 | Huecos del reloj (SHA de entrada, visitante, bloques deflate vacíos); trabajo fuera del reloj tras vencer (`encode_file_reply`, SHA por entrada; CORE-N1) | T9 m4 | Plan 6 (medir en un dispositivo lento; hashear dentro de `read_entry`) |
| CORE-P12 | `TimedOut` como centinela | T9 m5 | Plan 6 (endurecimiento del motor) |
| CORE-P13 | Sin prueba de «método no soportado ⇒ unreadable» | T9 m6 | Plan 6 (siguiente cambio de `archive.rs`) |
| CORE-P14 | Variantes con `\` de la prueba Unicode Path | T9 n1 | Plan 6 (con CORE-P13) |
| CORE-P20 | Sin prueba de clave `launcher`/`package` ausente (dos casos en `api.rs`) | T11 m3 | Plan 6 (siguiente cambio de `reply.rs`) |
| CORE-P21 | Rama final de `fit` con `apk = None` y formato `apk` (inalcanzable, falla cerrado; = M2 de la auditoría = T29 m-3) | T11 | Plan 6 (endurecimiento del motor, con tope de respuesta inyectable) |
| CORE-P22 | RAR con APK detrás conserva `hash_only_format` (falso parcial, falla cerrado) | T11 | Plan 6 (endurecimiento del motor) |
| CORE-P24 | PDF: `#xx` y cabecera desplazada; añadirlo a los límites documentados de `docs/formats.md` | auditoría M3 | Plan 6 (lote de docs) |
| CORE-P25 | Regla de nombre en 255 bytes; y la regla de doble extensión se evita con espacios antes del último punto (m1: quitar espacios Unicode del penúltimo segmento y aplicar la regla al nombre entero) | auditoría M4, final m1 | Plan 6 (endurecimiento del motor) |
| CORE-P26 | Semillas e invariantes del fuzz | auditoría M5 | Plan 6 (fuzz) |
| CORE-P27 | Reserva infalible de hasta 64 MiB (`archive.rs:822`): `try_reserve_exact`; confirmar en un dispositivo de 32 bits | auditoría M6 | Plan 6 (endurecimiento del motor) |
| CORE-P28 | Filas CSV con `#` sin contar (solo `korin build`) | auditoría M7 | Plan 5c (próxima fuente CSV o cambio de `korin build`) |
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
| AND-P03 | CRY-024: identidad por tamaño y fecha; añadir ctime e ino | CRY-024 | Plan 6 (migración 4→5) |
| AND-P04 | CRY-028: rutas del usuario en logcat a través del texto de excepciones | CRY-028 | Plan 6 (higiene del registro) |
| AND-P05 | T3: error de límites de argumentos solo registrado; salto de E/S en API 30+; llamada con servicio liberado que se lee como `Unavailable` (esta última cerrada por D5-M6) | T3 | Plan 6 (notas) |
| AND-P06 | Sin índices secundarios (T4-M5); `results.all()` y `restoreTargets()` por pasada o archivo (T16 m-N3, T17+18 m9) | T4, T16, T17+18 | Plan 6 (rendimiento: medir en una descarga grande) |
| AND-P07 | La primera prueba de lectura del permiso cubre solo el predicado | T5 | Plan 6 (lista del emulador) |
| AND-P08 | Cursor de apps (versión tras el presupuesto, hora de parada nunca limpiada) | T6 N1-N4 | Plan 6 |
| AND-P09 | `LinkCard`, selección y carga | T7b m5-m7 | Plan 6 (pulido de UI) |
| AND-P10 | Plurales («1 archivos») | T12 m7, T22+23 m1 | Plan 6 (i18n) |
| AND-P11 | Capacidades de la ficha en blanco cuando fallan las dos lecturas | T13 m3 | Plan 6 |
| AND-P12 | Cuarentena: T15 M-b, M-d, M-f, M-g (con m7) | T15 | Plan 6 (endurecimiento de la cuarentena) |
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
