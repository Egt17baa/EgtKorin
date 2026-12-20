<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Plan 5c — Comprobador de enlaces, mensajes y QR, y ampliación de fuentes · Plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: `superpowers:subagent-driven-development` (elegida por el usuario como
> método permanente, con director). Pasos con casillas (`- [ ]`).

**Objetivo:** que cualquiera pueda pegar, escribir, compartir o seleccionar un enlace o un mensaje, o elegir la imagen
de un QR, y EgtKorin le diga dentro del móvil, sin red y sin abrir nunca el enlace, si coincide con una lista de
phishing o de malware («Peligro»), si tiene señales de engaño («Precaución») o si no hay coincidencias, con el dominio
real resaltado, el límite honesto siempre a la vista y una copia del enlace sin rastreadores; y ampliar el canal de
listas con las fuentes aprobadas (licencia por lista, oferta de fuente, lectores nuevos y vigilante de licencias).

**Arquitectura:** todo lo que lee datos hostiles vive en un módulo nuevo `korin_core::check` (URL, IDNA, Public
Suffix List, confusables, extracción, analizadores, agregador, limpieza y contenido del QR), con límites, plazo y un
objetivo de fuzz por analizador. Cada comprobación abre un contexto nativo con las listas instaladas en ese momento,
comprueba y lo cierra (nada viejo se reutiliza). La imagen del QR se decodifica en el proceso aislado `:analyzer` del
5b (códecs del sistema + ZXing), que devuelve solo el texto leído, no fiable. Kotlin mueve bytes, aplica la edad de
las listas y pinta; nada se guarda. Las listas de «Precaución» llegan por el canal firmado como tres tipos nuevos
(`shorteners`, `hosting`, `psl`) que el filtro DNS nunca carga.

**Tecnología:** Rust 1.100.1 (`korin-core`, `korin-jni`, `korin-cli`, `core/fuzz`), Kotlin 2.5 + Compose, AGP 9.5.3
(AIDL), GitHub Actions, Python 3.12 (biblioteca estándar). **Dos dependencias nuevas, ya aprobadas por el usuario el
2026-12-09:** el crate `idna` y `com.google.zxing:core`. Ninguna otra.

**Spec:** `docs/superpowers/specs/2026-12-09-plan-5c-comprobador-de-phishing-design.md` (la autoridad; §13.4, el
sanitizador, la aprobó el titular el 2026-12-18), que concreta la spec v1 (§5, §8.3). Fuentes:
`docs/legal/dictamenes/2026-12-10-revision-fuentes-por-licencia.md` (ShadowWhisperer UrlShortener, Dynamic y Free;
ET; Wikidata) y `docs/legal/dictamenes/2026-12-11-ampliacion-de-fuentes.md` (las trece, con su decisión del titular
del 2026-12-11; condiciones C0 y §3.x). Reglas de datos: `docs/legal/fuentes-de-datos.md`. Invariante y lista
adversarial: `.superpowers/director/arquitectura.md`. Deuda con casa en el 5c:
`docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (5C-01, 5C-02, CORE-P06, CORE-P08, CORE-P09, CORE-P28;
CORE-P05 ya está cerrada). Riesgos: `.superpowers/director/registro-de-riesgos.md` (R-20 a R-24, R-127 a R-131). Quien
ejecute una tarea lee también la sección de la spec y del dictamen que cita.

**Enmienda del 2026-12-20 (vinculante):** dictamen del director `decisions-7.md` §63 sobre este plan (1f375ae) y dos
respuestas del titular: **O1** «Dejarlas fuera de la V1» (NetAPI, ScamSniffer y las secciones `*_firstparty` de
AdGuard no entran en `data/sources.json`) y **O2** «Sí, retenerla» (una fuente cuya licencia no se puede comprobar
durante 14 días seguidos se retiene hasta revisarla, con el suelo por tipo del §63.3). Las Notas al director dicen
dónde quedó cada punto.

## Restricciones globales (Global Constraints)

- **Invariante 1 (titular, 2026-12-17), literal:** «Ningún resultado desconocido, antiguo, incompleto o no
  verificable puede convertirse en un resultado de seguridad positivo.» En el comprobador, los positivos son «Sin
  coincidencias», un nivel más bajo, la falta de aviso y «limpio». **«Sin coincidencias» solo sale si** hay al menos un
  enlace o dominio, cada uno pasó por todos los analizadores sin ningún problema (`issues` vacío), estaban cargadas las
  cinco listas (`phishing`, `malware`, `shorteners`, `hosting`, `psl`) y `marcas.json`, las
  listas tienen edad `ListsAgeState.CURRENT` en el momento de mostrarlo, no se llegó a ningún límite y no venció el
  plazo. Cualquier otra cosa es «No se pudo comprobar del todo» (`UNCHECKED`) con su motivo. Un acortador nunca es
  «Sin coincidencias» (es «Precaución»). Un código desconocido en el informe del motor (nivel, gravedad, problema)
  nunca baja el nivel: ver Tarea 20. **«Precaución» de una comprobación incompleta (§63.2):** un nivel más bajo que el
  real también es un positivo; una «Precaución» cuya comprobación no es completa (cualquier problema global o del
  enlace, listas no `CURRENT`, plazo, límite) lleva «No se pudo comprobar del todo» en su propio encabezado, en el
  resultado y en cada enlace; nunca se muestra como «Precaución» a secas (Tarea 20, `CheckHeading`). «Peligro» de una
  comprobación incompleta sigue siendo «Peligro».
- **Nunca abre, visita, descarga ni resuelve** lo analizado: ni el motor ni la app hacen red para comprobar; sin
  botón «Abrir enlace»; sin servicios externos; telemetría cero. El enlace del cauce de rectificación es del proyecto,
  nunca el analizado.
- **Nada se guarda:** ni Room, ni DataStore, ni ficheros, ni `SavedStateHandle`/`rememberSaveable` con lo analizado,
  ni logs (el texto, el QR y los dominios nunca van a `safeLog` ni a una excepción), ni el portapapeles salvo el toque
  en «Copiar enlace limpio» (con `ClipDescription.EXTRA_IS_SENSITIVE = true`). Tras una muerte del proceso la pantalla
  abre vacía.
- **Textos (spec §4, §11 bis.3):** niveles «Peligro», «Precaución», «Sin coincidencias», más «No se pudo comprobar del
  todo» y «No hay enlaces que comprobar». Solo una lista da «Peligro», dicho como «coincide con una lista de…», nunca
  como afirmación propia. Ningún texto `check_*` dice `virus`, `malicioso/malicious`, `limpio/clean`, `seguro/safe`,
  `sin peligro`, «es (una) estafa», «is a scam», «es phishing», «is phishing», «es fraude», «is fraud»; **única
  excepción**, la clave `check_copy_clean_link` («Copiar enlace limpio» / «Copy clean link», aprobada por el titular,
  §13.4). Sin «Permitir» en el comprobador. Español e inglés; todos salen de la Tarea 19 (puerta legal) y el abogado
  los relee en la Tarea 25.
- **Límites (`CheckLimits`, Rust; Kotlin los aplica antes y el motor otra vez):** texto ≤ **65 536** bytes UTF-8
  (más ⇒ error `limit` explicado, no se recorta); ≤ **20** enlaces o dominios distintos (el resto se cuenta en `more`
  y el resultado es incompleto); enlace ≤ **4 096** bytes; etiqueta ≤ **63** bytes, nombre ≤ **253** (ASCII, tras
  IDNA); contenido del QR ≤ **4 096** bytes; `part` de una señal ≤ **256** bytes; ≤ **32** señales por enlace; informe
  ≤ **256 KiB**; `configJson` ≤ **1 MiB**; `marcas.json` ≤ **256 KiB** y ≤ **500** marcas; parámetros ≤ **64 KiB** y
  ≤ **1 000** líneas; KPS1 ≤ **2 MiB** y ≤ **50 000** reglas; ≤ **4** contextos de comprobación abiertos. Plazo:
  **3 000 ms** por comprobación en el motor (la app espera 3 000 + 2 000 ms). Imagen: fichero ≤ **32 MiB**,
  decodificada a ≤ **2 048 × 2 048** en la propia lectura; QR: **10 000 ms** en `:analyzer` (la app espera eso más
  `ANALYZER_MARGIN_MS` y después desenlaza, como en el 5b). Umbrales: `many_subdomains` con **≥ 4** etiquetas a la
  izquierda del dominio registrable; `long_host` con host ASCII de **> 80** bytes; un token de marca tiene **≥ 4**
  caracteres.
- **Licencias de código:** directas solo Apache-2.0 o MIT; indirectas, además, BSD-2/3, ISC, Zlib, 0BSD o Unicode-3.0.
  Aprobadas: `idna` (Tarea 2) y `com.google.zxing:core` (Tarea 21), versión fijada y en la vigilancia de
  vulnerabilidades. **No aprobados y prohibidos sin decisión del usuario:** `url`, `publicsuffix`/`psl`/`addr` (además
  el dictamen §4.4 exige uno nominativo: datos MPL dentro de un crate), `unicode-normalization`, `unicode-script`,
  `regex`, cualquier crate YAML, `hickory-dns` (es de la V2), cualquier canario o SIEM local. Usar un crate indirecto
  (p. ej. `icu_*`) directamente lo convierte en directo: prohibido. Una candidata se anota «necesita aprobación del
  usuario» y su tarea no empieza. `cargo deny check` (workspace y `core/fuzz`) y licensee en verde.
- **Datos:** criterios de `docs/legal/fuentes-de-datos.md` y de la decisión 6. Los datos propios de `data/` siguen
  **Apache-2.0** y nunca reciben una entrada de una fuente copyleft. Ninguna fuente entra en `data/sources.json` antes
  de su tarea y de su ficha (Tarea 1). La PSL se descarga **solo** de `https://publicsuffix.org/list/public_suffix_list.dat`
  y nunca entra por un crate. Las listas de «Precaución» (acortadores, alojamientos, PSL, marcas, parámetros) **nunca**
  van al filtro DNS; `Dynamic`, `Free` y la lista propia de alojamientos solo se aplican a **subdominios**. Muestras:
  solo dominios y QR fabricados por el proyecto (dominios de `example.*`, `*.test`, `*.invalid`); nunca malware real.
- **El filtro DNS no cambia de comportamiento:** las pruebas de `dns_engine`, `filter`, `tunnel` y los objetivos de
  fuzz `dns_engine`/`kfl_load` pasan sin tocarlos; lo que el 5c añade a `DomainSet` y `DnsEngine` son métodos nuevos o
  envoltorios de la lógica existente.
- **Permisos:** ninguno nuevo (ni cámara, ni almacenamiento, ni red nueva). **Componentes exportados:** solo los de
  `android/expected-exported.txt`; el 5c añade una línea (`ProcessTextActivity`, Tarea 23) y cambia la de
  `ShareActivity` solo si cambian sus filtros. Un intent que llega es hostil: sin acción automática, sin reenviar, sin
  `setResult` con texto, sin URI que no sea `content://` con permiso temporal.
- `unsafe` **solo** en `core/crates/korin-jni`, con `// SAFETY:`; `#![forbid(unsafe_code)]` sigue en `korin-core` y
  `korin-cli`. **Ningún pánico cruza JNI** (`entry`, `ThrowKorinAndDefault`). **Nada bloquea el hilo principal**
  (llamadas nativas, Binder, decodificación, `ContentResolver`) y cada devolución de llamada contiene sus excepciones
  (`safeLog`, sin datos del usuario).
- **Cabeceras:** todo fichero nuevo empieza con `// SPDX-License-Identifier: GPL-3.0-only` y
  `// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.` (en el estilo de comentario
  de su lenguaje). Excepciones, cada una en `EXCEPTIONS` de `scripts/check_spdx_headers.py`: los datos propios nuevos de
  texto de `data/` llevan `SPDX-License-Identifier: Apache-2.0` (`data/marcas.json`, que no admite comentarios, declara
  su licencia en `NOTICE` y en su registro); el `confusables.txt` copiado de Unicode va sin modificar (`None`).
- **Fuentes (O1, §63.1 nota 2):** **ninguna fuente nueva entra en `data/sources.json` antes de la adenda del abogado
  que vuelve a dictar C0.2 sobre el hecho cierto** (Tarea 1, Paso 0). NetAPI (`netapi-compromised`), ScamSniffer
  (`scamsniffer-domains`) y las tres secciones `adguard-*-firstparty` **quedan fuera de la V1** (titular, O1,
  2026-12-20): no entran en `data/sources.json`. La entrada `echap-stalkerware-websites` la añade el Plan (ii), no el
  5c (§63.1 nota 1); el 5c solo construye su lector y su ficha.
- **Vigilante de licencias (O2, §63.3):** una fuente cuya licencia no se puede comprobar (fallo de red) durante más
  días seguidos de los que fije el abogado (propuesta: 14) se **retiene** hasta revisarla. **Esto sustituye, para este
  caso, «avisa sin detener nada» de la spec §13.2** (decisión del titular O2, 2026-12-20; el motivo es legal, no el
  Invariante 1). Un tipo de peligro nunca se publica vacío ni mermado por retenciones: por debajo de su suelo, el tipo
  no se publica (Tarea 18).
- **Commits:** mensaje en inglés **sin ninguna línea de atribución** (ni `Co-Authored-By` ni `Claude-Session`). Nunca
  reescribir lo subido. Quien implementa **nunca hace push**; lo hace el controlador. **Ninguna PR**: la PR a `main` es
  lo último de la V1, tras el Plan 6. Las listas solo se publican desde `main`.
- **Verificación Rust:** `cd core && cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings &&
  cargo test --all-features && cargo test`, `cargo deny check` (también `--manifest-path core/fuzz/Cargo.toml`) y, si se
  toca `korin-jni`, `cargo test -p korin-jni --features jvm-test`. Cada objetivo de fuzz nuevo entra en
  `core/fuzz/Cargo.toml` **y** en el bucle de `fuzz-smoke` de `.github/workflows/core.yml`.
- **Verificación Kotlin:** sin Gradle local (Maven Central responde 429). En local: `kotlinc` + JUnit contra
  `android.jar`, ktlint 1.8.0 y detekt 1.23.8 (scripts en el scratchpad). En CI: `./gradlew :app:assembleDebug
  :app:assembleRelease :app:testDebugUnitTest :app:lintDebug detekt ktlintCheck :app:licensee`, Robolectric y los
  emuladores. El informe separa lo verificado en local de lo que queda para CI. Si se tocan permisos, manifiesto,
  `data/` o `scripts/`: `python3 -m unittest discover -s scripts`.
- Checks obligatorios con el mismo nombre: `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible`,
  `emulator (34, google_apis)`, `emulator (37.0, google_apis)`, `emulator (37.2, google_apis_ps16k)`. minSdk 34,
  targetSdk 37. Distribución por GitHub, compatible con F-Droid.
- **Cinco versiones de emulador (§63.5.5):** toda prueba de emulador de este plan y toda lista de comprobación del
  plan cuenta las cinco filas de la matriz de `android.yml`: **34, 35, 36, 37.0 y 37.2** (`emulator (35, google_apis)`
  y `emulator (36, google_apis)` además de las tres obligatorias). Un rojo en cualquiera de las cinco se juzga.
- **Revisión:** cada prompt de revisión lleva la lista adversarial de `arquitectura.md` (preguntas 0 a 6) y el
  revisor contesta cada una con sí/no y `fichero:línea`. Un informe que afirma un comportamiento lo hace con
  `fichero:línea` y la prueba que lo muestra. **Menores (§63.6, §60.3):** un Menor solo se descarta si es un fallo
  raro **y** está fuera de las cuatro clases (puede dañar datos, un archivo infectado o cambiado sin verse, algo
  peligroso que parece limpio, explotable); cualquier otro se arregla o se aparca con fila.
- **R-04 (§63.6):** una tarea que añade un valor de enum del motor que cruza JNI lleva su prueba Kotlin (Tareas 10 y
  20: `every_engine_code_has_a_kotlin_mapping`).
- **Coste de CI (§63.6):** se sube según el «Plan de subidas» (al final), con el menor número de ejecuciones de la
  matriz; un push solo de documentos cancela por id su ejecución de `android`.

## Puntos de revisión (Review Focus)

Entradas que la spec no nombra y que más morderán a quien use el comprobador; cada una con su prueba en la tarea dueña.

1. **El host que abriría el navegador no es el que se lee a simple vista** (`https://paypal.com\@ejemplo.test`,
   `https://paypal.com@ejemplo.test`, `http://0x7f.1/`, `http://%70aypal.example/`, `https://ejemplo.test。com`,
   `HTTPS://WWW.PayPal.com.ejemplo.test`, punto final, tabulador o salto de línea dentro del enlace): el dominio
   resaltado y el que se busca en las listas son exactamente los que un navegador conforme a WHATWG abriría. →
   Tarea 2, `host_matches_whatwg_for_fixed_corpus`.
2. **Enlaces envueltos en puntuación o marcado al compartir un correo o un chat** (`(https://x.example/a)`,
   `<https://x.example>`, `[texto](https://x.example)`, `«https://x.example»`, `https://x.example.` al final de una
   frase, `https://x.example/a,b` dentro de la ruta): los límites del enlace son correctos y nunca se pierde el host
   real. → Tarea 5, `wrapped_links_keep_their_host`.
3. **Un móvil cuyas listas no traen los tipos nuevos** (la instantánea del APK es anterior a la primera publicación
   del 5c, primera instalación sin red, una actualización fallida): cada resultado es «No se pudo comprobar del todo»
   con «Faltan listas: actualízalas», nunca «Sin coincidencias». → Tarea 20,
   `snapshot_without_caution_kinds_is_never_no_match`.
4. **Un texto compartido enorme o raro** (un hilo de correo de 200 KiB, 500 enlaces, caracteres invisibles, texto que
   no es UTF-8 válido al pasar por JNI): error explicado o resultado parcial, sin ANR ni cierre. → Tarea 23,
   `huge_shared_text_is_refused_off_main_thread`; Tarea 5, `five_hundred_links_keep_twenty_and_count_the_rest`.
5. **Capturas reales de QR** (en modo oscuro, es decir, invertido; un QR pequeño en una foto grande; dos QR en la misma
   imagen): se lee, o se explica qué hacer. → Tarea 21, `inverted_qr_screenshot_is_read`,
   `two_qr_codes_are_reported_not_guessed`.
6. **Una página que cualquiera publica bajo el host propio de una plataforma grande** (`https://sites.google.com/view/…`,
   formularios y documentos compartidos, ficheros en bruto de un alojamiento de código; §63.5.1, R-128): la regla de
   alojamientos solo mira subdominios, la de marcas solo el host, y `google.com`, `github.com`, `microsoft.com` y
   `apple.com` están en nunca bloquear; sin más, sale «Sin coincidencias» con `google.com` resaltado. Debe salir
   «Precaución» con «en este sitio cualquiera puede publicar páginas», nunca «Sin coincidencias». → Tarea 7,
   `page_on_user_content_host_is_caution_never_no_match`; Tarea 11, `exact_hosting_entry_survives_never_block_parent`.

## Notas al director: cómo quedó cada una (dictamen `decisions-7.md` §63, 2026-12-19; titular O1 y O2, 2026-12-20)

Las diez notas de la tabla del §63.1, con su resolución y dónde está en el plan.

1. **Echap `ioc.yaml`** (§63.1 nota 1): `packages` y `certificates` van al Plan (ii); **además, la entrada
   `echap-stalkerware-websites` de `data/sources.json` la añade el Plan (ii)** (el tipo `malware` alimenta el filtro
   DNS y cortar la conexión de un stalkerware en el móvil de una víctima es la pregunta de R-30). El 5c construye solo
   el lector `echap-websites` (Tarea 12) y la ficha (Tarea 1). → Tareas 1, 12, 13, 16.
2. **C0.2** (§63.1 nota 2, R-127): C0 es común a **las trece** fuentes y su premisa («la resta de dominios populares
   que ya aplica el canal») es falsa. La Tarea 1 empieza con la adenda del abogado que vuelve a dictar C0.2 sobre el
   hecho cierto; **ninguna fuente nueva entra en `data/sources.json` antes**. **Titular, O1 (2026-12-20): «Dejarlas
   fuera de la V1»**: NetAPI, ScamSniffer y las secciones `*_firstparty` de AdGuard no entran. → Tarea 1 Paso 0,
   Tareas 15–17, Restricciones globales.
3. **Textos por tipo** (§63.1 nota 3): acordado, con la regla: una fuente cuya condición de redacción no puede cumplir
   el texto de su tipo no entra en ese tipo. El abogado lo comprueba también contra los **textos existentes del
   filtro** (aviso de bloqueo, registro: `danger_title_phishing`, `danger_title_malware`, `danger_summary`,
   `allow_danger_text_phishing`, `allow_danger_text_malware`, `shield_detail_protected`), no solo `check_*`; el caso a
   decidir es uBlock badware («Riesgo, no malware») dentro de `malware`. → Tarea 1 Paso 0, Tarea 16 Paso 1, Tarea 19.
4. **«Permitir»** (§63.1 nota 4): manda la spec. El abogado escribe en la ficha de `shadowwhisperer-urlshortener` que la
   condición (b) trata del bloqueo; los acortadores nunca llegan al filtro (`engine_config_never_contains_caution_kinds`,
   Tarea 11). → Tarea 1 Paso 1.
5. **Vigilante de licencias** (§63.1 nota 5, §63.3, R-131): «retener la fuente» acordado. **Titular, O2 (2026-12-20):
   «Sí, retenerla»**. Esto contradice la spec §13.2 («avisa sin detener nada», petición del propio titular) y la
   sustituye para este caso; el motivo es legal (una comprobación de licencia no es un resultado de seguridad). Con
   suelo por tipo (un tipo de peligro nunca se publica vacío ni mermado: por debajo, no se publica), notas de la
   versión e incidencia que nombran cada fuente retenida, `licence-check.json` ausente, ilegible o con fecha futura =
   nunca comprobada, y los días los fija el abogado (14 es la propuesta). → Tarea 18, Restricciones globales.
6. **QR en `:analyzer`** (§63.1 nota 6, §63.4): sin veto. `AnalyzerClient` hace una llamada cada vez (`Mutex`,
   `AnalyzerClient.kt:48`, campo `mutex` en `:78`): un QR espera detrás de un análisis de archivo y retrasa los
   análisis de archivos hasta 10 000 + `ANALYZER_MARGIN_MS` (15 000) ms. Espera acotada (`QR_QUEUE_WAIT_MS`), dos
   pruebas, `ANALYZER_PROTOCOL` 2 sin cambiar `ANALYZER_VERSION` (4), memoria medida en la Tarea 24. → Tareas 21, 24.
7. **«Copiar enlace limpio»** (§63.1 nota 7): solo cuando la comprobación **de ese enlace** es completa. El abogado
   dictamina en la Tarea 19 si «limpio» puede ir junto a un enlace «Precaución»; en la duda, solo en «Sin
   coincidencias». → Tareas 19, 22.
8. **Licencia por lista** (§63.1 nota 8): acordado. Además, el paquete de fuente de la instantánea **que va dentro de
   un APK** sigue disponible con la release de ese APK (el APK publicado sigue transmitiendo su instantánea); el abogado
   lo confirma en la Tarea 13; elemento de `release-gate.toml`; la pantalla «Licencias» nombra la licencia de cada
   lista incluida. → Tareas 13, 25.
9. **Primera publicación** (§63.1 nota 9): acordado; se le dice al titular en palabras llanas: en un móvil real el
   comprobador dice «No se pudo comprobar del todo» hasta las primeras listas publicadas desde `main` (V1). La
   instantánea de prueba de la Tarea 24 entra por una vía solo de pruebas (§38.5). → Tareas 24, 25.
10. **Clave de NetAPI** (§63.1 nota 10): sin objeto mientras siga la respuesta O1. Una clave o cuenta siempre para al
    titular. → Tarea 0 Paso 4.

**Requisitos nuevos del §63 (A–H)** y su sitio: **A** «Precaución» incompleta (§63.2) → Restricciones globales, Tareas
19, 20, 22. **B** sitios exactos de contenido de usuario (§63.5.1, R-128) → Punto de revisión 6, Tareas 6, 7, 11, 14,
19. **C** host frente al lector de Chromium (§63.5.2, R-129) → Tarea 24. **D** listas de tamaño real (§63.5.3, R-130) →
Tareas 10, 24. **E** cruce de la Tarea 17 (§63.5.4) → Tareas 15, 17. **F** cinco versiones (§63.5.5) → Restricciones
globales, Tarea 24, Plan de subidas. **G** fronteras del token de marca (§63.5.6) → Tareas 7, 14. **H** proceso (§63.6:
Menores, coste de CI, primera matriz con `nonutf8-nd`, o-3, R-04) → Restricciones globales, Tarea 0b, Plan de subidas.
**Límite 12 para la V1** (titular, 2026-12-19; R-101) → Tarea 0b.

**Arranque (§63):** las Tareas 0, 2, 3, 4 y 5 pueden empezar; la Tarea 1 y de la 6 en adelante esperan a que el
director lea el diff de esta enmienda.

---

### Task 0: Auditoría previa (dependencias, ganchos y fuentes sin confirmar)

**Spec:** §8, §10, §13.1. Skills: `desarrollo-movil-senior`, `doctor-rust-phd:doctor-rust`,
`abogado-digital:propiedad-intelectual-ia`.

**Ficheros:** crear `docs/superpowers/handoff/sdd-plan-5c/auditoria-previa.md`.

**Interfaces:** ninguna de código. Produce: versiones fijadas de `idna` y de `com.google.zxing:core`, el árbol de
indirectas de `idna`, y la lista de candidatas «necesita aprobación del usuario» (se espera vacía).

- [ ] **Paso 1: `idna`.** Última versión estable (crates.io y el repositorio servo/rust-url); `cargo tree -e normal`
  de una prueba en el scratchpad con `idna` y su `idna_adapter` por defecto; licencia de cada indirecta contra la lista
  de indirectas permitidas y `core/deny.toml`; tamaño que añade a `libkorin_jni.so` (arm64, release). Se anota.
- [ ] **Paso 2: ZXing.** Última `com.google.zxing:core` estable en dos fuentes (`maven-metadata.xml` de Maven Central y
  las releases de zxing/zxing); confirmar Apache-2.0, ninguna dependencia transitiva, y que `DecodeHintType.ALSO_INVERTED`
  y `QRCodeMultiReader` existen en esa versión. Se anota; la entrada de `verification-metadata.xml` la genera la CI.
- [ ] **Paso 3: Photo Picker.** Confirmar que `ActivityResultContracts.PickVisualMedia` está en `activity-compose`
  1.13.0 (ya dependencia): sin artefacto nuevo.
- [ ] **Paso 4: Fuentes sin formato confirmado.** Para Zscaler `threatlabz/iocs` y jcoscia, leer la descarga
  documentada y anotar URL exacta, formato y si pide cuenta o clave. **Una que pida cuenta, clave o registro se para**
  («necesita decisión del titular»: una clave sería un secreto del canal). NetAPI queda fuera de la V1 (O1; §63.1
  nota 10, sin objeto): si ya se anotó, se deja como dato, sin consecuencia.
- [ ] **Paso 5: Commit** `chore: plan 5c pre-flight (idna, zxing, picker, unconfirmed source formats)`.

---

### Task 0b: Base del 5c — cierre del 5b en la rama, límite 12 para la V1 y deuda o-3 del arnés

**Por qué aquí:** el límite 12 aceptado para la V1 va en el **primer commit de documentos del 5c** (§63, titular
2026-12-19T23:55Z), y o-3 (ORD-4405) va con el **primer commit del arnés del 5c** (§63.6). `plan-5c` sale de `c9fcf0d`
y no contiene el cierre del 5b (`7d4eecd`, rama `fin4`: `informe-cierre.md`, el arreglo del arnés `5e6f728`, la fila
ORD-4405 con o-3). Skills: `desarrollo-movil-senior`.

**Ficheros:** `docs/android.md` (punto 12 de «Límites declarados del Plan 5b», línea 2580 en `7d4eecd`),
`docs/superpowers/handoff/sdd-plan-5b/informe-cierre.md` (§10 y la línea del límite 12 de §6 y §13),
`scripts/realtime_matrix.sh` (comprobación de cabecera perdida del caso no UTF-8, `:1201` en `7d4eecd`),
`scripts/test_realtime_matrix_h42.py`, `docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (fila ORD-4405).

- [ ] **Paso 1: Traer el cierre del 5b** (controlador): `git merge --no-ff fin4` en `plan-5c` (lleva `7d4eecd`). Se
  espera sin conflictos (el 5c solo ha añadido `docs/superpowers/plans/` y `.superpowers/`); un conflicto se para y
  va al director. Las tareas abiertas en otros worktrees (Tarea 0) se integran después sobre esta base.
- [ ] **Paso 2: Límite 12 para la V1 (primer commit de documentos del 5c).** En `docs/android.md`, punto 12: «solo
  para el cierre del 5b, hasta que el titular lo confirme para la V1 (…)» pasa a «Aceptado para la V1 por el titular
  el 2026-12-19 (decisiones 7 §63; registro R-101). Sin otra condición; el Plan 6 (lectura por MediaStore) distingue
  los dos casos.». En `informe-cierre.md` §10: la pregunta queda con su respuesta («Respuesta del titular,
  2026-12-19: sí, también para la V1»); en §6 (tabla de clases, columna de aceptación) y §13 (puertas) el 12 deja de
  figurar «hasta que usted responda». Verificar `python3 -m unittest discover -s scripts` (`test_docs_lists`). Commit
  `docs: limit 12 accepted for V1 (owner, decisions-7 §63)`.
- [ ] **Paso 3: o-3, prueba que falla** en `scripts/test_realtime_matrix_h42.py`:
  `nonutf8_first_run_without_its_header_is_log_lost` (traza fabricada en la que falta la primera línea `case=` de la
  **primera** de las dos ejecuciones del caso no UTF-8 y está la de la segunda ⇒ la fila es `result=fail … log_lost` y
  su `jni=` no se cita), y `nonutf8_both_headers_present_is_judged` (control: las dos cabeceras ⇒ se juzga).
- [ ] **Paso 4: Verla fallar** (`python3 -m unittest discover -s scripts -p 'test_realtime_matrix_h42.py'`).
- [ ] **Paso 5: Arreglo de o-3:** la comprobación de cabecera perdida cubre las dos ejecuciones: cada ejecución deja
  su propia marca de inicio con `run=<1|2>` donde hoy se escribe la línea `rt8 look case=nonutf8 config=both dir=…`, y
  el script busca la de cada una; falta una ⇒ `log_lost=yes`. Solo arnés: ningún cambio en `android/app/src/main`.
- [ ] **Paso 6: Verificar** `python3 -m unittest discover -s scripts`; en la fila ORD-4405 de los pendientes del 5b, o-3
  pasa a cerrado con el commit y la prueba (o-1 y o-2 siguen en el Plan 6).
- [ ] **Paso 7: Commit** (el primer commit del arnés del 5c) `test(harness): lost-header check covers both nonutf8
  runs (o-3, ORD-4405)`. Va en la Subida 1 (ver «Plan de subidas»): su matriz debe mostrar `nonutf8-nd` verde desde la
  CI en 34 o en 35 (§61.1; un rojo reabre R-108).

---

### Task 1: Registro legal de las fuentes, excepción de confusables y enmiendas del diseño

**Spec:** §6, §10 (confusables), §13.1, §13.3; dictamen de ampliación §3.1–§3.20, §5, §6, §10 y su decisión; dictamen
de revisión por licencia, fichas `shadowwhisperer-*`, `et-open-phishing`, `wikidata-p856`. Skills:
`abogado-digital:despacho-digital`, `abogado-digital:propiedad-intelectual-ia` (implementa el abogado, opus).

**Ficheros:** crear `docs/legal/dictamenes/2026-12-xx-adenda-c02.md` (fecha del día; Paso 0),
`docs/legal/fuentes-de-datos.md` (§1.1, §2, fichas nuevas, ficha `unit42-timely-threat-intel`),
`docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§1, §3.1, §4, §8.4, texto literal del dictamen §3.20),
`NOTICE`, crear `LICENSES/MPL-2.0.txt`, `LICENSES/CC-BY-SA-4.0.txt`, `LICENSES/Unicode-3.0.txt`.

**Interfaces (Produces):** la adenda de C0.2 (Paso 0) y su lista de admisión por fuente; una ficha por id, con el
`id` que usará `data/sources.json`: `shadowwhisperer-urlshortener`, `shadowwhisperer-dynamic`, `shadowwhisperer-free`,
`peterdavehello-shorteners`, `publicsuffix-list`, `et-open-phishing`, `ublock-badware`, `echap-stalkerware-websites`
(su entrada la añade el Plan (ii)), `zscaler-iocs`, `easylist`, `easyprivacy`, `adguard-base-adservers`,
`adguard-mobile-adservers`, `adguard-spanish-adservers`, `adguard-tracking-servers`, `adguard-mobile-tracking`,
`notrack-trackers`, `jcoscia-evasive-ads`, `perflyst-smarttv`; y `unicode-confusables` (excepción nominativa
Unicode-3.0, solo `confusables.txt`). `netapi-compromised`, `scamsniffer-domains` y las tres `adguard-*-firstparty`
quedan registradas como **«fuera de la V1 (titular, O1, 2026-12-20)»**, sin URL de descarga activa ni entrada. Cada
ficha da URL de descarga exacta, URL y fecha de la licencia, `kind`, atribución literal para `NOTICE`, frase de
modificación, regla de retirada, `attribution_url` cuando el host no es GitHub, y el texto neutro del dictamen.

- [ ] **Paso 0: Adenda de C0.2 (antes que nada; §63.1 nota 2, R-127).** El abogado vuelve a dictar C0.2 sobre el
  hecho cierto: el canal **no** resta dominios populares; solo aplica `data/never-block.txt`, que en la compilación
  quita la entrada igual a un nombre protegido y la entrada de sufijo que es padre de uno, pero **no** sus subdominios
  (`core/crates/korin-cli/src/build.rs:999-1015`, llamada en `:1051`), y en el filtro deja pasar el nombre y sus
  subdominios, contra phishing y malware solo si la entrada que bloquea no es más profunda
  (`core/crates/korin-core/src/dns/engine.rs:212-219` y `:232`); más el cruce medido con los dominios oficiales de
  `data/marcas.json` (Tareas 15–17). Por cada una de las fuentes nuevas que siguen (todas salvo las tres de O1), la
  adenda dice si entra con esas protecciones. **Además (§63.1 nota 3):** por cada fuente con condición de redacción,
  el abogado la lee contra el texto de su tipo, el nuevo `check_*` **y los textos existentes del filtro**
  (`danger_title_phishing`, `danger_title_malware`, `danger_summary`, `allow_danger_text_phishing`,
  `allow_danger_text_malware`, `shield_detail_protected`, y los del registro de bloqueos); una fuente cuya condición no
  pueden cumplir no entra en ese tipo. Decide expresamente `ublock-badware` («Riesgo, no malware») en `malware`.
  **Ninguna fuente nueva entra en `data/sources.json` antes de este commit** (las Tareas 15–17 citan la adenda).
  Commit `docs(legal): addendum re-issuing C0.2 on the true never-block fact (director §63.1)`.

- [ ] **Paso 1: Fichas.** Pegar las del dictamen de revisión (cuatro) y redactar las del dictamen de ampliación con
  sus condiciones, más las filas del §2. Echap: la ficha de `echap-stalkerware-websites` cubre **solo** `websites`
  (los campos `packages` y `certificates` van al Plan (ii), y la entrada de `data/sources.json` también: nota 1).
  `shadowwhisperer-urlshortener`: el abogado escribe que la condición (b) («siempre con Permitir») trata del bloqueo y
  que los acortadores nunca llegan al filtro (`engine_config_never_contains_caution_kinds`, Tarea 11; nota 4). Las
  cinco fichas de O1 se escriben como «fuera de la V1».
- [ ] **Paso 2: Excepción de confusables.** Ficha `unicode-confusables`: decisión del usuario del 2026-12-09, solo la
  tabla oficial, versión fijada (la de la Tarea 4), aviso de licencia copiado a `NOTICE` y `LICENSES/Unicode-3.0.txt`.
- [ ] **Paso 3: Datos propios del 5c.** Una sección con el método de `data/marcas.json`, `data/acortadores.txt`,
  `data/alojamientos.txt`, `data/no-precaucion.txt` y `data/parametros-de-rastreo.txt`: cada entrada se comprueba en la
  web del propio titular o fabricante (URL y fecha); Wikidata P856 solo como pista (condiciones (a)–(e)); nada se copia
  de ClearURLs, AdGuard URL Tracking ni otra lista ajena.
- [ ] **Paso 4: Enmiendas.** §1.1 de `fuentes-de-datos.md` (EasyList levantada el 2026-12-11; AdGuard con la salvedad
  literal) y los cuatro cambios literales del diseño v1 del dictamen §3.20, con fecha. Ficha de Unit 42: el motivo
  vigente es el del dictamen §3.10 (calidad, binarios legítimos, posibles datos personales), no «GPL» (spec §13.3).
- [ ] **Paso 5: Textos de atribución y modificación.** En la ficha correspondiente, la frase de modificación de cada
  licencia de salida (CC-BY-SA-4.0, GPL-3.0-only, MPL-2.0), que usará `publish_lists.py` (Tarea 13), y el texto de cada
  lista compilada para la pantalla «Licencias». Añadir a `NOTICE` las atribuciones y avisos (MIT de Perflyst y Zscaler,
  BSD de ET con su errata, MPL de la PSL).
- [ ] **Paso 6: Verificar** `python3 -m unittest discover -s scripts` (`test_docs_lists`, `test_third_party_licenses`).
- [ ] **Paso 7: Commit** `docs(legal): plan 5c source records, confusables exception and design amendments`.

---

### Task 2: `check::url` — enlace y host acotados, IDNA

**Spec:** §2.3 (señales de URL), §5 (límites), §8 (`idna`). Skills: Doctor Rust (`doctor-rust`,
`seguridad-cripto-rust`).

**Ficheros:** `core/crates/korin-core/Cargo.toml` (`idna`), `core/Cargo.lock`, `core/fuzz/Cargo.lock`,
`core/crates/korin-core/src/lib.rs`, crear `core/crates/korin-core/src/check/{mod.rs,limits.rs,url.rs}`, test
`core/crates/korin-core/tests/check_url.rs`, fuzz `core/fuzz/fuzz_targets/check_url.rs`, `LICENSES/third-party-rust.txt`
(regenerado).

**Interfaces (Produces):**
```rust
pub struct CheckLimits { pub text_bytes: usize, pub items: usize, pub link_bytes: usize, pub qr_bytes: usize,
                         pub part_bytes: usize, pub signals_per_item: usize }   // Default: 65_536, 20, 4096, 4096, 256, 32
pub enum DangerousScheme { Javascript, Data, Intent, File }
pub enum Scheme { Http, Https, Dangerous(DangerousScheme), Other(String /* lowercase, ≤ 32 bytes */) }
pub enum HostKind { Domain, Ipv4(std::net::Ipv4Addr), Ipv6(std::net::Ipv6Addr) }
pub struct Host { pub ascii: String /* lowercase, punycode, no trailing dot */, pub unicode: String,
                  pub kind: HostKind, pub typed_xn: bool /* a label was typed as xn-- */ }
pub struct ParsedUrl { pub scheme: Scheme, pub userinfo: bool, pub host: Option<Host>,
                       pub port: Option<u16> /* only an explicit non-default port */,
                       pub query: Option<std::ops::Range<usize>> /* byte range in `input` */, pub input: String }
pub enum UrlError { TooLong, Unparsable, BadHost }
pub fn parse_url(input: &str, limits: &CheckLimits) -> Result<ParsedUrl, UrlError>
pub fn parse_host(raw: &str) -> Result<Host, UrlError>
```
Parser propio que sigue el URL Standard de WHATWG para lo que decide el host: quita espacios y controles C0 de los
extremos y todo tabulador o salto de línea interior; en `http`/`https` la `\` vale como `/`; userinfo es lo anterior
a la **última** `@` de la autoridad; el host se decodifica por porcentaje, se pasa por `idna::domain_to_ascii` (sabor
URL de UTS-46) y luego por los límites 63/253; IPv4 con 1 a 4 partes en decimal, `0x` u octal con `0` inicial; IPv6
entre corchetes. Una autoridad que WHATWG rechaza es `Unparsable`; un nombre que no cumple los límites, `BadHost`. El
crate `url` no está aprobado.

- [ ] **Paso 1: Pruebas que fallan:** `host_matches_whatwg_for_fixed_corpus` (tabla de pares entrada → `host.ascii`, que
  incluye cada caso del Punto de revisión 1: `https://paypal.com\@ejemplo.test` ⇒ `paypal.com` con ruta;
  `https://paypal.com@ejemplo.test` ⇒ `ejemplo.test` y `userinfo`; `http://0x7f.1/` ⇒ `Ipv4(127.0.0.1)`;
  `http://%70aypal.example/` ⇒ `paypal.example`; `https://ejemplo.test。com` ⇒ `ejemplo.test.com`; mayúsculas y punto
  final), `idn_host_has_ascii_and_unicode_forms` (`https://bücher.example` ⇒ `xn--bcher-kva.example`),
  `typed_xn_is_recorded`, `default_port_is_not_a_port` (`https://x.example:443` ⇒ `None`; `:8443` ⇒ `Some`),
  `dangerous_schemes_have_no_host`, `over_4096_bytes_is_too_long`, `label_of_64_bytes_is_bad_host`,
  `name_of_254_bytes_is_bad_host`, `invalid_ipv4_number_is_unparsable` (`http://1.2.3.999/`), `query_range_is_exact`.
- [ ] **Paso 2: Verlas fallar:** `cd core && cargo test -p korin-core --test check_url` ⇒ no compila.
- [ ] **Paso 3: Implementar**; añadir `idna` con la versión de la Tarea 0 y regenerar `third-party-rust.txt`
  (`core/about.toml`). Fuzz `check_url`: nunca pánico; si `Ok`, `host.ascii` cumple `domain::normalize` o es una IP.
- [ ] **Paso 4: Verificar** las puertas Rust y `cargo deny check`.
- [ ] **Paso 5: Commit** `feat(core): bounded WHATWG-style URL and host parsing for the link checker`.

---

### Task 3: Public Suffix List en el motor (formato KPS1)

**Spec:** §13.1 (PSL); dictamen de ampliación §3.4, §4.3, §4.4. Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/src/check/psl.rs`, test `core/crates/korin-core/tests/check_psl.rs`, fuzz
`core/fuzz/fuzz_targets/psl_load.rs`; `docs/formats.md` (sección «KPS1: sufijos públicos»).

**Interfaces (Produces):**
```rust
pub struct PublicSuffixes { /* rules: exact, wildcard, exception */ }
pub enum PslError { BadMagic, BadRule { line: usize }, NotSorted, TooLarge, TooManyRules }
impl PublicSuffixes {
    pub fn from_kps1(bytes: &[u8]) -> Result<PublicSuffixes, PslError>;
    pub fn registrable<'a>(&self, host_ascii: &'a str) -> Option<&'a str>;  // eTLD+1; None if host is a suffix
    pub fn is_known_suffix(&self, name: &str) -> bool;                     // `name` matches a rule (not only `*`)
}
pub fn kps1_from_psl_dat(text: &str) -> Result<Vec<u8>, PslError>;        // used by `korin build` (Task 11)
```
KPS1: UTF-8 sin BOM; primera línea `KPS1`; después una regla por línea en ASCII (las reglas Unicode pasan por
`check::url::parse_host`), formas `nombre`, `*.nombre` y `!nombre`, ordenadas por bytes y únicas; sin comentarios ni
líneas vacías; ≤ 2 MiB y ≤ 50 000 reglas; una línea mala invalida el fichero entero. `kps1_from_psl_dat` lee las
secciones ICANN y PRIVATE, quita comentarios (llevan nombres y correos, C0.4) y rechaza una regla que no normaliza.
`registrable` sigue el algoritmo de publicsuffix.org (regla prevaleciente; regla por defecto `*`).

- [ ] **Paso 1: Pruebas que fallan:** `registrable_follows_psl_algorithm` (vectores propios escritos desde el
  algoritmo publicado, sin copiar `test_psl.txt`, sobre un KPS1 de prueba: `www.example.co.uk` ⇒ `example.co.uk`, `x.github.io` ⇒ `x.github.io`, regla comodín y excepción), `suffix_itself_has_no_registrable`,
  `comments_are_dropped_and_rules_sorted`, `unicode_rule_becomes_punycode`, `unsorted_kps1_is_rejected`,
  `over_50000_rules_is_rejected`, `bad_line_rejects_the_whole_file`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_psl`.
- [ ] **Paso 3: Implementar** y documentar KPS1 en `docs/formats.md` (incluida la licencia MPL-2.0 del contenido y
  dónde se publica su forma fuente, Tarea 13). Fuzz `psl_load` (`from_kps1` y `registrable` sobre la entrada).
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): KPS1 public suffix rules and registrable domains`.

---

### Task 4: Confusables y mezcla de alfabetos

**Spec:** §2.3 (letras que se confunden, mezcla de alfabetos), §10 (excepción Unicode-3.0), §12 (empaquetado: lo
decide esta tarea). Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/data/confusables.txt` (copia sin modificar de
`https://www.unicode.org/Public/security/latest/confusables.txt`), `core/crates/korin-core/src/check/{confusables.rs,
scripts.rs}`, test `core/crates/korin-core/tests/check_confusables.rs`, fuzz `core/fuzz/fuzz_targets/check_confusables.rs`;
`scripts/check_spdx_headers.py` (`EXCEPTIONS`, `None`); `docs/formats.md`.

**Interfaces (Produces):**
```rust
pub const CONFUSABLES_VERSION: &str;           // the file's `# Version:` value
pub const CONFUSABLES_SHA256: &str;            // of the vendored file, also in the ficha `unicode-confusables`
pub fn skeleton(s: &str) -> String;            // fold, then confusables prototype, then ASCII lowercase
pub enum ScriptClass { Common, Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari, Thai, Georgian,
                       Hangul, Han, Hiragana, Katakana, Bopomofo, Other }
pub fn script_of(c: char) -> ScriptClass;      // own coarse table of Unicode block ranges
pub fn is_mixed_script(label: &str) -> bool;
```
La tabla entra con `include_str!` y se analiza una vez (`std::sync::LazyLock`); nada se descarga. No hay datos de
normalización (no se añade crate): `skeleton` primero pliega con una tabla propia las letras latinas con diacrítico
de U+00C0–U+017F a su base, y después aplica el prototipo de `confusables.txt`; la limitación (otros diacríticos no se
pliegan) se documenta. `script_of` es una tabla propia de rangos de bloques (datos de hecho, no `Scripts.txt`, que
necesitaría otra excepción). Mezcla: ≥ 2 clases distintas de `Common`, salvo las combinaciones permitidas de UTS #39
«Highly Restrictive» (`{Latin, Han, Hiragana, Katakana}`, `{Latin, Han, Bopomofo}`, `{Latin, Han, Hangul}` y sus
subconjuntos); `Other` mezclado con cualquier otra clase es mezcla.

- [ ] **Paso 1: Pruebas que fallan:** `cyrillic_lookalike_skeleton_is_latin` (`раураl` ⇒ `paypal`),
  `accented_latin_folds` (`paypál` ⇒ `paypal`), `mixed_latin_cyrillic_label_is_mixed` (`pаypal`),
  `all_cyrillic_label_is_not_mixed`, `japanese_with_latin_is_allowed`, `digits_and_hyphen_are_common`,
  `vendored_file_matches_version_and_sha256`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_confusables`.
- [ ] **Paso 3: Implementar**; la versión y el SHA-256 van también a la ficha `unicode-confusables` (Tarea 1). Fuzz
  `check_confusables`.
- [ ] **Paso 4: Verificar** las puertas Rust y `python3 scripts/check_spdx_headers.py`.
- [ ] **Paso 5: Commit** `feat(core): confusable skeletons and mixed-script labels for the link checker`.

---

### Task 5: Extracción de enlaces y dominios del texto

**Spec:** §2.2, §5 (límites). Skills: Doctor Rust (`doctor-rust`, `rendimiento`).

**Ficheros:** crear `core/crates/korin-core/src/check/extract.rs`, test `core/crates/korin-core/tests/check_extract.rs`,
fuzz `core/fuzz/fuzz_targets/check_extract.rs`.

**Interfaces:**
- Consumes: `PublicSuffixes::is_known_suffix` (Tarea 3), `CheckLimits` (Tarea 2).
- Produces:
```rust
pub enum ItemSource { Link, Domain, Email }
pub struct RawItem { pub text: String, pub source: ItemSource }
pub struct Extracted { pub items: Vec<RawItem> /* ≤ limits.items, distinct, in text order */,
                       pub more: usize /* distinct items left out */, pub bare_domains_searched: bool }
pub fn extract(text: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> Extracted
```
Reglas fijas: un enlace empieza por `http://`, `https://` (sin distinguir mayúsculas), `www.` (se trata como `http`)
o uno de los esquemas peligrosos de la spec (`javascript:`, `data:`, `intent:`, `file:`); termina en espacio Unicode,
en `<>"'«»“”` o al final del texto; luego se quitan de su final `.,;:!?` y un `)`/`]`/`}` sin pareja dentro del enlace.
Los puntos `。．｡` cuentan como punto. Un correo `local@dominio` da su dominio (`Email`). Un dominio suelto (`Domain`)
es `etiqueta(.etiqueta)+` con un sufijo que `is_known_suffix` reconoce y al menos una etiqueta más; sin PSL no se
buscan (`bare_domains_searched = false`). Dos apariciones iguales cuentan una vez.

- [ ] **Paso 1: Pruebas que fallan:** `wrapped_links_keep_their_host` (cada forma del Punto de revisión 2),
  `www_prefix_is_a_link`, `dangerous_schemes_are_items`, `ideographic_full_stop_is_a_dot`,
  `email_gives_its_domain`, `bare_domain_needs_a_known_suffix` (`factura.pdf` no es dominio; `ejemplo.co.uk` sí),
  `without_psl_bare_domains_are_not_searched`, `five_hundred_links_keep_twenty_and_count_the_rest` (`items.len() == 20`,
  `more == 480`), `duplicates_count_once`, `text_of_64_kib_runs_under_200_ms` (en `--release`, con 2 000 candidatos).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_extract`.
- [ ] **Paso 3: Implementar** (un solo recorrido, sin expresiones regulares). Fuzz `check_extract`: nunca pánico,
  `items.len() <= 20`, cada `text` ≤ 4 096 bytes o marcado para `TooLong` en la Tarea 10.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): link, domain and email extraction with hard limits`.

---

### Task 6: Contexto de listas del comprobador y datos propios

**Spec:** §2.3 (coincidencia con lista), §6, §7 («reutiliza el `DomainSet`»), §11 bis.2, §11 bis.3. Skills: Doctor
Rust (`doctor-rust`, `sistema-de-tipos`).

**Ficheros:** `core/crates/korin-core/src/filter.rs`, `core/crates/korin-core/src/dns/engine.rs`, crear
`core/crates/korin-core/src/check/{lists.rs,data.rs}`, tests `core/crates/korin-core/tests/check_lists.rs` y las de
`dns_engine.rs`/`filter.rs` sin cambios; fuzz `core/fuzz/fuzz_targets/check_data.rs`; `docs/formats.md` (formatos de
`marcas.json` y de parámetros).

**Interfaces (Produces):**
```rust
impl DomainSet {
    pub fn matches_proper_parent(&self, q: &str) -> Option<u8>;  // only parents with ≥ 2 labels, either kind
    pub fn matches_exact_entry(&self, q: &str) -> bool;           // `q` itself is an Exact entry (§63.5.1)
}
impl DnsEngine {
    pub fn blocking_entry(&self, name: &str) -> Option<(Category, u8)>; // first category in PRIORITY not overridden
    pub fn allow_depth_for(&self, name: &str, cat: Category) -> Option<u8>;
}
pub struct Brand { pub id: String, pub tokens: Vec<String>, pub domains: Vec<String> }
pub fn parse_brands(json: &str) -> Result<Vec<Brand>, CheckDataError>;          // ≤ 256 KiB, ≤ 500 brands
pub struct TrackingParams { /* exact names + `prefix*` */ }
impl TrackingParams { pub fn matches(&self, name: &str) -> bool; }               // ASCII case-insensitive
pub fn parse_tracking_params(text: &str) -> Result<TrackingParams, CheckDataError>; // ≤ 64 KiB, ≤ 1000 lines
pub enum ListSlot { Phishing, Malware, Shorteners, Hosting, Psl, Brands, Params }   // code(): snake_case
pub struct CheckLists { /* danger: DnsEngine (phishing + malware, never-block allow), user: DnsEngine (no sets,
                           user allow), shorteners, hosting: Option<DomainSet>, psl: Option<PublicSuffixes>,
                           brands: Option<Vec<Brand>>, params: Option<TrackingParams> */
                        pub missing: Vec<(ListSlot, MissingWhy)> }
pub enum MissingWhy { NotGiven, Unreadable }
```
`DnsEngine::decide` pasa a llamar a `blocking_entry` (mismo comportamiento: lo fijan las pruebas y el fuzz del filtro,
que no se tocan). La coincidencia de «Peligro» es `danger.blocking_entry(host)`: las mismas reglas que el filtro
(§11 bis.2), con la lista de nunca bloquear como allow de todas las categorías, como hace `EngineConfig`. «Tú permitiste
este dominio» es `user.allow_depth_for(host, cat) >= depth` (la regla de phishing y malware del filtro); no cambia el
nivel. `marcas.json`: `{"version":1,"brands":[{"id":"…","tokens":["…"],"domains":["…"]}]}`, `deny_unknown_fields`,
tokens ASCII en minúscula de ≥ 4 caracteres, dominios normalizados. Parámetros: una línea por nombre (`fbclid`) o
prefijo (`utm_*`), `#` comenta. Un dato que no valida se trata como ausente (`Unreadable`), nunca como vacío.

**Qué cubre nunca bloquear (§63.5.1; lo fija esta tarea con `fichero:línea` de la base, y el implementador lo
re-verifica y lo copia a `docs/formats.md`, «Comprobador»):**
- **En la compilación** (`core/crates/korin-cli/src/build.rs:999-1015`, `apply_never_block`, llamada en `:1051` para
  todo tipo de dominios): quita la entrada **igual** a un nombre protegido y la entrada de **sufijo** que es padre
  propio de uno (`proper_parents`, `:991-994`). **No** quita un subdominio de un nombre protegido: una entrada
  `x.google.com` de una fuente se queda. Los tipos de «Precaución» no pasan por ella (Tarea 11).
- **En el filtro y en el contexto `danger`** (`core/crates/korin-core/src/dns/engine.rs:212-219`, `allow_depth`, y
  `:223-243`, `decide`): cada nombre de nunca bloquear se envía como permiso de todas las categorías
  (`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/EngineConfig.kt:65`, primero en `:129`) y casa con
  su nombre y **todos sus subdominios**; contra `ads`/`trackers` siempre gana (`engine.rs:233`), contra
  `phishing`/`malware` solo si tiene al menos tantas etiquetas como la entrada que bloquea (`engine.rs:232`): `google.com`
  no tapa una entrada de phishing `sites.google.com`.
- Por tanto nunca bloquear **no da «Peligro» ni lo quita** en un subdominio más profundo listado, y **no dice nada** de
  una página bajo un host de una plataforma grande: eso es la sección de sitios exactos de alojamientos (Tareas 7, 11
  y 14).

- [ ] **Paso 1: Pruebas que fallan:** `proper_parent_never_matches_self` (`duckdns.org` no; `x.duckdns.org` sí),
  `danger_uses_filter_rules` (entrada exacta no alcanza subdominios; sufijo sí), `never_block_overrides_like_the_filter`,
  `user_allow_does_not_hide_danger` (sigue `Phishing`, y `allow_depth_for` lo marca), `plain_user_allow_is_not_for_phishing`,
  `brands_reject_short_token`, `brands_reject_unknown_field`, `params_prefix_and_exact`, `unreadable_list_is_missing_not_empty`,
  `never_block_parent_does_not_hide_deeper_danger_entry` (`google.com` en nunca bloquear, phishing exacto
  `sites.google.com` ⇒ `blocking_entry == Some((Phishing, 3))`), `never_block_covers_subdomains_always_for_ads_by_depth_for_danger`,
  `exact_entry_is_not_matched_by_proper_parent_rule_of_its_own_name` (`matches_exact_entry("sites.google.com")` sí,
  `matches_proper_parent("sites.google.com")` no), y las pruebas existentes de `dns_engine` y `filter` sin cambios.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_lists`.
- [ ] **Paso 3: Implementar.** Fuzz `check_data` (`parse_brands`, `parse_tracking_params`).
- [ ] **Paso 4: Verificar** las puertas Rust; `cargo test -p korin-core --test dns_engine --test filter` sin diff en esos
  ficheros de prueba.
- [ ] **Paso 5: Commit** `feat(core): link checker list context with the DNS filter's own matching rules`.

---

### Task 7: Analizadores y agregador

**Spec:** §2.3, §2.4, §3, §4, §7 (contrato de analizador), §11 bis.3, §12 (lista de señales: la fija esta tarea).
Skills: Doctor Rust (`doctor-rust`, `sistema-de-tipos`).

**Ficheros:** crear `core/crates/korin-core/src/check/{signals.rs,verdict.rs}`, test
`core/crates/korin-core/tests/check_signals.rs`.

**Interfaces:**
- Consumes: `ParsedUrl`/`Host` (T2), `PublicSuffixes` (T3), `skeleton`/`is_mixed_script` (T4), `CheckLists` (T6).
- Produces:
```rust
pub enum Severity { Danger, Caution }
pub enum SignalCode { ListPhishing, ListMalware, SchemeDangerous, SchemeUnknown, Http, IpHost, Userinfo, Port,
    Punycode, MixedScript, ConfusableBrand, BrandInDomain, Shortener, Hosting, UserContentHost, ManySubdomains,
    LongHost, QrWifiOpen, QrWifiWeak, QrPremiumNumber }
impl SignalCode { pub fn code(self) -> &'static str; pub fn severity(self) -> Severity; } // snake_case; fixed severity
pub struct Signal { pub code: SignalCode, pub part: String /* ≤ part_bytes */ }
pub enum IssueCode { ListMissing(ListSlot), ListUnreadable(ListSlot), TooManyItems, LinkTooLong, BadHost,
    Unparsable, TimeLimit, BareDomainsNotSearched }                     // code(): "list_missing:phishing", …
pub struct Findings { pub signals: Vec<Signal>, pub issues: Vec<IssueCode> }
pub struct CheckedItem { pub url: ParsedUrl, pub registrable: Option<String> }
pub trait Analyzer: Send + Sync {
    fn id(&self) -> &'static str;
    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings);
}
pub fn analyzers() -> &'static [&'static dyn Analyzer];
pub enum Level { Danger, Caution, NoMatch, Unchecked, Empty }        // code(): "danger", "caution", "nomatch", …
pub fn level_of(signals: &[Signal], issues: &[IssueCode], items: usize) -> Level;
```
Gravedad fija: `ListPhishing` y `ListMalware` son `Danger`; todas las demás, `Caution`. Analizadores (uno por familia):
listas (`danger`), esquema (`SchemeDangerous`, `SchemeUnknown`, `Http`), dirección (`IpHost`, `Userinfo`, `Port`,
`LongHost`, `ManySubdomains`), letras (`Punycode` si `typed_xn`, `MixedScript` por etiqueta), marca (`BrandInDomain`
si un token aparece en el host en ASCII y el host no es ni cuelga de un dominio oficial de esa marca;
`ConfusableBrand` si solo aparece tras `skeleton`), acortador (`shorteners.matches_normalized`) y alojamiento
(`Hosting` con `hosting.matches_proper_parent`; **`UserContentHost` con `hosting.matches_exact_entry(host)`**: el host
es exactamente uno de la sección de sitios exactos de la Tarea 14, p. ej. `sites.google.com`; §63.5.1, R-128). Las
dos reglas de alojamiento corren aunque el host cuelgue de un nombre de nunca bloquear (la lista de nunca bloquear
solo cuenta para `danger`).
**Frontera del token de marca (§63.5.6):** un token casa solo con una **etiqueta entera** del host o con una **parte
entre guiones** de una etiqueta (la etiqueta partida por `-`), nunca como subcadena suelta: con el token `ejemplo`,
`ejemplo.cuenta.test` y `ejemplo-login.test` dan señal; `contraejemplos.test` y `ejemplos.test` no. `ConfusableBrand`
aplica la misma frontera sobre `skeleton` de cada etiqueta (y de cada parte entre guiones). **Un analizador que necesita una lista ausente añade `ListMissing`/`ListUnreadable`
de esa lista y no calla.** `level_of`: algún `Danger` ⇒ `Danger`; si no, algún `Caution` ⇒ `Caution`; si no, algún
problema ⇒ `Unchecked`; si no, sin elementos ⇒ `Empty`; si no, `NoMatch`. El registrable resaltado es
`psl.registrable(host)`; sin PSL es el host entero y el problema `ListMissing(Psl)`.

- [ ] **Paso 1: Pruebas que fallan:** una por código con su caso mínimo (p. ej. `userinfo_signal_on_at_before_host`,
  `brand_on_foreign_domain` con la marca de prueba `ejemplo` y dominio oficial `ejemplo.test`,
  `brand_official_subdomain_is_silent`, `hosting_only_on_subdomains`, `shortener_is_caution_never_no_match`);
  `page_on_user_content_host_is_caution_never_no_match` (Punto de revisión 6: `hosting` con la entrada exacta
  `sites.google.com`, `google.com` en nunca bloquear, `https://sites.google.com/view/x` ⇒ `Caution` con
  `user_content_host` y registrable `google.com`; `https://www.google.com/` ⇒ sin `user_content_host`);
  `brand_token_needs_label_or_hyphen_boundary` (los cuatro casos de la frontera), `confusable_brand_uses_the_same_boundary`;
  `each_missing_slot_prevents_no_match` (propiedad con proptest: para cada `ListSlot` ausente y cualquier enlace,
  `level_of != NoMatch`), `danger_wins_over_caution`, `issue_without_signal_is_unchecked`, `zero_items_is_empty`,
  `analyzer_contract_adding_one_touches_no_other` (un analizador de prueba registrado aparte solo añade sus señales).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_signals`.
- [ ] **Paso 3: Implementar** y documentar en `docs/formats.md` cada código con su gravedad.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): link checker analyzers and the level aggregator`.

---

### Task 8: Limpieza del enlace (sanitizador)

**Spec:** §13.4 (punto 1), §4. Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** crear `core/crates/korin-core/src/check/clean.rs`, test `core/crates/korin-core/tests/check_clean.rs`,
fuzz `core/fuzz/fuzz_targets/check_clean.rs`.

**Interfaces:**
- Consumes: `ParsedUrl::query` (T2), `TrackingParams` (T6).
- Produces:
```rust
pub enum CleanOutcome { Cleaned { url: String, removed: Vec<String> }, Unchanged, NotCleaned, NotApplicable }
pub fn clean_url(url: &ParsedUrl, params: Option<&TrackingParams>, limits: &CheckLimits) -> CleanOutcome
```
Solo `http`/`https` con host (si no, `NotApplicable`). Se cortan de la cadena original los segmentos `nombre=valor`
del query cuyo nombre (decodificado por porcentaje para comparar) está en la lista, con su `&`; el resto, el
fragmento, el host y la codificación quedan **byte a byte**. Sin lista, con un `%` mal formado en un nombre, con `;`
como separador o con un query que no se puede partir sin ambigüedad ⇒ `NotCleaned` («no se ha podido limpiar»); la lista
ausente no añade nada a `issues` (limpiar no es un resultado de seguridad).
Limpiar nunca toca el nivel (el informe lo lleva aparte).

- [ ] **Paso 1: Pruebas que fallan:** `utm_and_fbclid_removed_rest_byte_identical`, `prefix_rule_matches_case_insensitive`,
  `fragment_and_encoding_untouched`, `no_tracking_params_is_unchanged`, `bad_percent_in_name_is_not_cleaned`,
  `semicolon_separator_is_not_cleaned`, `missing_list_is_not_cleaned`, `cleaning_never_changes_the_level` (mismo
  `level_of` con y sin limpieza), `non_http_is_not_applicable`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_clean`.
- [ ] **Paso 3: Implementar.** Fuzz `check_clean`: el resultado `Cleaned` vuelve a dar el mismo `host.ascii` con
  `parse_url` y es más corto que la entrada.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): tracking parameter removal that never changes the verdict`.

---

### Task 9: Contenido de un QR ya leído

**Spec:** §2.3 (QR que no es un enlace), §5. Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** crear `core/crates/korin-core/src/check/qr.rs`, test `core/crates/korin-core/tests/check_qr.rs`, fuzz
`core/fuzz/fuzz_targets/check_qr.rs`.

**Interfaces (Produces):**
```rust
pub enum QrKind { Url, Wifi, Contact, Sms, Tel, Email, Geo, Payment, Text }   // code(): snake_case
pub struct QrSummary { pub kind: QrKind, pub fields: Vec<(&'static str, String)> /* each value ≤ part_bytes */,
                       pub signals: Vec<Signal>, pub text_for_links: String }
pub enum QrError { TooLarge }
pub fn classify_qr(payload: &str, limits: &CheckLimits) -> Result<QrSummary, QrError>
```
Formas: `WIFI:` (campos `S`, `T`, `H` con escapes `\;` `\,` `\:` `\\`; **la contraseña `P` nunca se devuelve**;
`T:nopass` o sin `T` ⇒ `QrWifiOpen`; `T:WEP` ⇒ `QrWifiWeak`), `MECARD:` y `BEGIN:VCARD` (`Contact`; solo nombre,
teléfonos, correos y URL; sus URL y dominios van a `text_for_links`), `SMSTO:`/`sms:` y `tel:` (número normalizado;
`QrPremiumNumber` solo para números españoles de tarificación adicional conocidos sin red: `803`, `806`, `807`, `905`
y `118xx`, con prefijo `+34` o `0034` opcional; la fuente, el plan de numeración de la CNMC, con URL y fecha en un
comentario), `mailto:` (`Email`), `geo:` (`Geo`), `bitcoin:`, `ethereum:` y el QR SEPA `BCD` (`Payment`: solo dice
qué es y el destinatario), `http(s)://` (`Url`); cualquier otra cosa es `Text` y entera va a `text_for_links`.

- [ ] **Paso 1: Pruebas que fallan:** `wifi_open_network_is_caution`, `wifi_password_never_returned`,
  `wifi_escapes_are_read`, `premium_806_with_plus34_is_caution`, `ordinary_mobile_number_is_not_premium`,
  `vcard_urls_go_to_links`, `sepa_payment_names_recipient`, `over_4096_bytes_is_too_large`, `plain_text_is_text`.
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_qr`.
- [ ] **Paso 3: Implementar.** Fuzz `check_qr`.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): classify decoded QR payloads and flag open wifi and premium numbers`.

---

### Task 10: Comprobación completa, informe y JNI

**Spec:** §5, §7 (JNI), §11 bis.1 (tipo de error del 5b); pendientes CORE-P06, CORE-P08, CORE-P09. Skills: Doctor
Rust (`doctor-rust`, `unsafe-ffi`, `rust-movil`).

**Ficheros:** crear `core/crates/korin-core/src/check/run.rs`, `core/crates/korin-jni/src/{api.rs,lib.rs}`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/core/{KorinNativeApi.kt,KorinNative.kt}`, tests
`core/crates/korin-core/tests/check_run.rs`, `core/crates/korin-jni/src/api.rs` (pruebas), fuzz
`core/fuzz/fuzz_targets/jni_check.rs`; `docs/formats.md` («Comprobador»: configuración, informe y errores).

**Interfaces:**
- Consumes: todo lo de T2–T9.
- Produces:
```rust
pub struct CheckReport { /* level, complete, issues, more, qr, items */ }
impl CheckReport { pub fn to_json(&self) -> String; }               // ≤ 256 KiB
pub fn check_text(lists: &CheckLists, text: &str, deadline: std::time::Instant, limits: &CheckLimits) -> CheckReport;
pub fn check_qr(lists: &CheckLists, payload: &str, deadline: std::time::Instant, limits: &CheckLimits)
    -> Result<CheckReport, QrError>;
// korin-jni
pub fn check_open(config_json: &str) -> Result<i64, ApiError>;        // ≤ 4 contexts
pub fn check_text(id: i64, text: &str, budget_ms: i64) -> Result<String, ApiError>;
pub fn check_qr(id: i64, payload: &str, budget_ms: i64) -> Result<String, ApiError>;
pub fn check_close(id: i64) -> Result<(), ApiError>;
```
```kotlin
fun nativeCheckOpen(configJson: String): Long
fun nativeCheckText(check: Long, text: String, budgetMs: Long): String
fun nativeCheckQr(check: Long, payload: String, budgetMs: Long): String
fun nativeCheckClose(check: Long)
```
`configJson`: `{"lists":{"phishing":p,"malware":p,"shorteners":p,"hosting":p,"psl":p},"brands":"<texto>"|null,
"params":"<texto>"|null,"allow":[{"domain":…,"categories":[…]}],"never_block":["…"]}` (rutas absolutas o `null`,
`deny_unknown_fields`); una lista que no carga se registra en `missing`, no hace fallar la apertura. Informe:
`{"version":1,"level":…,"complete":b,"issues":[…],"more":n,"qr":null|{"kind":…,"fields":{…}},"items":[{"text":…,
"source":"link|domain|email","level":…,"host":…|null,"host_unicode":…|null,"registrable":…|null,"signals":[{"code":…,
"severity":…,"part":…}],"issues":[…],"allowed_by_user":b,"clean":{"status":"cleaned|unchanged|not_cleaned|not_applicable",
"url":…|null,"removed":[…]}}]}`. `complete` es `issues` (global y de cada elemento) vacío. El plazo se mira antes de
cada elemento; los que quedan van con `TimeLimit` y se cuentan. Errores (kinds del 5b): texto > 65 536 bytes o QR >
4 096 ⇒ `limit`; `budgetMs` fuera de 1..=600 000 ⇒ `limit`; asa desconocida ⇒ `argument`; configuración mala ⇒
`content`. **CORE-P06:** los `_ => ErrorKind::Content` sobre enums exhaustivos de `api.rs` pasan a `match`
exhaustivos. **CORE-P08:** nota en la doc de `PartialEq<str>` de `ApiError`. **CORE-P09:** `allow has more than
10000 entries` sale como `limit`.
**Plazo y apertura (§63.5.3):** el plazo de **3 000 ms** del motor **no** incluye `check_open`: el `deadline` se fija al
entrar en `check_text`/`check_qr`. La espera de la app (3 000 + 2 000 ms, Tarea 20) cubre apertura, comprobación y
cierre; la apertura con listas de tamaño real tiene su propia cota (≤ 2 000 ms, Tarea 24). Se documenta así en
`docs/formats.md`. **R-04:** cada código del informe que cruza JNI (`level`, `severity`, `signals[].code`,
`issues[]`, `qr.kind`, `clean.status`) queda en una tabla de `docs/formats.md`; Rust `codes_match_formats_md` (todo
`code()` está en la tabla y nada más) en esta tarea, y la prueba Kotlin `every_engine_code_has_a_kotlin_mapping`
(misma tabla frente a `CheckReportParser`) en la Tarea 20.

- [ ] **Paso 1: Pruebas que fallan:** `phishing_list_hit_is_danger_with_registrable`, `allowed_by_user_keeps_danger`,
  `missing_list_report_is_incomplete_never_nomatch`, `time_limit_marks_remaining_items`,
  `more_than_twenty_is_incomplete`, `text_over_limit_is_limit_error`, `report_json_round_trips_schema` (cada clave del
  esquema, nada más), `qr_wifi_report_has_no_password`, `five_contexts_is_limit`, `close_twice_is_ok`,
  `panic_in_check_becomes_internal_exception` (JVM, `--features jvm-test`),
  `lone_surrogate_text_is_an_error_not_a_panic` (JVM: cadena Java con un sustituto suelto), `allow_over_10000_is_limit`
  (CORE-P09), `codes_match_formats_md`, `deadline_starts_after_open` (una apertura lenta de prueba no consume el plazo de la comprobación).
- [ ] **Paso 2: Verlas fallar:** `cargo test -p korin-core --test check_run` y `cargo test -p korin-jni`.
- [ ] **Paso 3: Implementar.** Fuzz `jni_check` (configuración + texto a través de `api::check_*`).
- [ ] **Paso 4: Verificar** las puertas Rust y `cargo test -p korin-jni --features jvm-test`.
- [ ] **Paso 5: Commit** `feat(core,jni): link checker entry points with the coded error type`.

---

### Task 11: Tres tipos de lista nuevos en el canal y en la app

**Spec:** §6, §11 bis.4 (canal firmado, versiones antiguas ignoran el tipo nuevo); dictamen de revisión, condiciones
(c) de `shadowwhisperer-urlshortener` y (d) de `shadowwhisperer-free`; pendiente CORE-P28. Skills: Doctor Rust,
`desarrollo-movil-senior`.

**Ficheros:** `core/crates/korin-core/src/manifest.rs`, `core/crates/korin-cli/src/{build.rs,main.rs}`,
`core/crates/korin-jni/src/api.rs` (`validate_list_file`, `ManifestInfo`), `scripts/{publish_lists.py,
fetch_snapshot.py,fetch_sources.py}`, `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/lists/{ListsStore.kt,
SignedManifest.kt,ListsUpdater.kt,BundledLists.kt}`, `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/
EngineConfig.kt`, `.github/workflows/lists.yml`, `docs/formats.md`; tests en `core/crates/korin-core/tests/manifest.rs`,
`core/crates/korin-cli` (pruebas de `build.rs`), `scripts/test_publish_lists.py`, `scripts/test_fetch_snapshot.py`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/lists/` y `…/filter/`.

**Interfaces:**
- Consumes: `kps1_from_psl_dat`/`PublicSuffixes::from_kps1` (T3).
- Produces: `ListKind::{Shorteners, Hosting, Psl}`; ficheros `shorteners-<16 hex>.kfl`, `hosting-<16 hex>.kfl`,
  `psl-<16 hex>.kps`; formato de fuente `psl`; `nativeValidateListFile` acepta `shorteners`, `hosting` (KFL2) y `psl`
  (KPS1); `ManifestInfo` lleva solo los tipos conocidos y `"ignored": n`; Kotlin `CAUTION_KINDS = setOf("shorteners",
  "hosting", "psl")` y `ActiveLists.files` con esas claves; `korin build --own shorteners=<fichero> --own
  hosting=<fichero> --own-exact hosting=<fichero> --caution-exclude <fichero>` (`--own-exact`: cada línea entra como
  entrada **exacta** del tipo; §63.5.1).

**Compatibilidad hacia delante:** un tipo desconocido en un manifiesto firmado no invalida la firma ni el manifiesto:
el motor lo cuenta en `ignored` y la app no lo descarga ni lo instala (nunca cuenta como lista instalada). Las
entradas propias (`data/acortadores.txt`, `data/alojamientos.txt`) entran en su tipo como fuente
`{"name":"EgtKorin (lista propia)","license":"Apache-2.0"}` y tienen preferencia; `data/no-precaucion.txt` (`<tipo>
<dominio>` por línea) quita de `shorteners`/`hosting` lo que una fuente ajena trae por error. Los tipos de
«Precaución» no pasan por la lista de nunca bloquear (no bloquean nada) y **nunca** entran en el `configJson` del
filtro. La sección de sitios exactos (`data/alojamientos-exactos.txt`, Tarea 14) entra en `hosting` como entradas
`Exact` y `data/no-precaucion.txt` no la toca.

- [ ] **Paso 1: Pruebas que fallan:** Rust `manifest_with_unknown_kind_verifies_and_ignores_it`,
  `psl_format_builds_kps1`, `own_shorteners_are_kept_and_excluded_names_dropped`, `caution_kinds_skip_never_block`,
  `csv_comment_rows_are_counted` (CORE-P28: una fila CSV con `#` cuenta en `skipped`),
  `exact_hosting_entry_survives_never_block_parent` (Punto de revisión 6: `--own-exact hosting` con
  `sites.google.com` y `google.com` en nunca bloquear ⇒ el KFL de `hosting` la tiene como `Exact`); Python
  `file_re_accepts_caution_kinds`, `snapshot_with_caution_kinds_verifies`; Kotlin
  `unknown_kind_is_skipped_not_installed`, `caution_kinds_are_validated_by_engine`,
  `engine_config_never_contains_caution_kinds`, `snapshot_without_caution_kinds_still_installs`.
- [ ] **Paso 2: Verlas fallar** (Rust, `python3 -m unittest discover -s scripts`, JUnit local).
- [ ] **Paso 3: Implementar**; `lists.yml` pasa `--own` y `--caution-exclude` a `korin build`. Fuzz: `manifest_verify`
  y `build_sources` con semillas de los tipos nuevos.
- [ ] **Paso 4: Verificar** las puertas Rust, Kotlin local y scripts.
- [ ] **Paso 5: Commit** `feat(lists): shorteners, hosting and psl list kinds, ignored by older apps`.

---

### Task 12: Lectores de los formatos nuevos de fuente

**Spec:** §13.1 («los lectores de los formatos nuevos»); dictamen de ampliación §6.5, §3.1, §3.14, §3.15; ficha
`et-open-phishing` (a)–(d). Skills: Doctor Rust (`doctor-rust`).

**Ficheros:** `core/crates/korin-cli/src/build.rs` (o un módulo nuevo `core/crates/korin-cli/src/formats.rs`),
`scripts/fetch_sources.py` (formatos admitidos), `docs/formats.md` («Reglas de las listas de origen»); pruebas de
`korin-cli` y `scripts/test_fetch_sources.py`; fuzz `build_sources` (semillas).

**Interfaces (Produces):** formatos de fuente `echap-websites`, `suricata-et`, `hashes-text` (sin crates nuevos). El
formato `json-array` (solo ScamSniffer) y el de NetAPI no se construyen: esas fuentes quedan fuera de la V1 (O1).
`echap-websites` se construye y se prueba aquí, pero **ninguna entrada de `data/sources.json` lo usa en el 5c**: la
añade el Plan (ii) (§63.1 nota 1).

Reglas: `echap-websites` = lectura por
líneas de `ioc.yaml` que toma solo los elementos `- <dominio>` bajo una clave `websites:` y descarta todo campo de
texto libre (no es un analizador YAML general). `suricata-et`: solo `sid` en 2000000–2099999; sin `reference:url`, o
solo hacia `proofpoint.com` o `emergingthreats.net`; `msg` sin `Observed by`, `@`, `h/t`, `compromised` ni
`legitimate`; `updated_at` (`AAAA_MM_DD`) dentro de los 18 meses anteriores a la fecha de compilación (sin fecha ⇒
fuera); y solo dos formas: `dns.query; content:"<n>"; … bsize:<len(n)>;` o `tls.sni; content:"<n>"; … bsize:<len(n)>;`
⇒ entrada exacta, y `dns.query; dotprefix; content:".<n>"; … endswith;` (o `tls.sni`) ⇒ entrada de sufijo; cualquier
otra regla se cuenta en `skipped`. `hashes-text`: una línea aporta un hash solo si, recortada y sin `- `, `* ` ni `,`
finales, es exactamente un token de 64 hexadecimales; una línea que contiene `legit` (sin distinguir mayúsculas) se
descarta.

- [ ] **Paso 1: Pruebas que fallan** con ficheros fabricados: `echap_websites_ignores_packages_and_free_text`, `et_rule_out_of_sid_range_is_skipped`,
  `et_third_party_reference_is_skipped`, `et_rule_older_than_18_months_is_skipped`, `et_bsize_rule_is_exact`,
  `et_dotprefix_endswith_rule_is_suffix`, `et_partial_content_is_skipped`, `hashes_text_needs_a_whole_token`,
  `hashes_text_drops_legit_lines`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** y documentar cada formato.
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `cd core/fuzz && cargo +nightly check --bins`.
- [ ] **Paso 5: Commit** `feat(cli): echap-websites, suricata-et and hashes-text source readers`.

---

### Task 13: Licencia por lista compilada y oferta de fuente

**Spec:** §13.1 («sistema de listas con licencia por lista», «oferta de código fuente»); dictamen de ampliación §5,
§6.1–§6.4; decisión 6. Skills: `desarrollo-movil-senior`; `abogado-digital:propiedad-intelectual-ia` revisa.

**Ficheros:** `scripts/{check_notice_covers.py,publish_lists.py,fetch_sources.py,fetch_snapshot.py,
test_data_files.py}`, `data/sources.json` (campo nuevo), `.github/workflows/lists.yml`, `android/app/build.gradle.kts`
(copia de `list-licences.json`), `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/settings/{LicensesScreen.kt,
LegalTexts.kt}`, `docs/formats.md` («sources.json», «Publicación»); pruebas `scripts/test_check_notice_covers.py`,
`scripts/test_publish_lists.py`, `scripts/test_fetch_sources.py`, `scripts/test_fetch_snapshot.py`,
`scripts/test_data_files.py`, `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/settings/LicensesScreenTest.kt`.

**Interfaces (Produces):**
```python
def output_licence(source_licences: set[str], kind: str) -> str   # publish_lists.py
MODIFICATION_SENTENCES: dict[str, str]                            # texts from Task 1, keyed by licence
def source_bundle(kind: str, inputs: list[Path], build_info: dict) -> bytes   # deterministic tar.gz
```
Campo opcional `attribution_url` (https) en `data/sources.json`, **obligatorio** si el host de `url` no es
`github.com` ni `raw.githubusercontent.com`; `check_notice_covers.py` lo usa en vez de derivar la URL y no relaja
nada. `ATTRIBUTION_LICENCES` añade `CC-BY-SA-4.0`, `GPL-3.0-only`, `GPL-3.0-or-later`, `MPL-2.0`; `looks_like_cc_by`
reconoce `CC-BY-SA-*` y rechaza `CC-BY-SA-3.0` o anteriores, `NC` y `ND`. `output_licence` sigue la tabla del §5:
solo permisivas ⇒ `Apache-2.0`; algún GPL ⇒ `GPL-3.0-only`; `CC-BY-SA-4.0` sin GPL ⇒ `CC-BY-SA-4.0`; `MPL-2.0` solo en
`psl` (en otro tipo ⇒ error). La licencia por lista va en las notas de la release y en el asset de fuente, **no** en
el manifiesto firmado (su formato no cambia). Para cada lista con licencia copyleft, `publish_lists.py` adjunta
`source-<kind>-<16 hex>.tar.gz` con los ficheros descargados de sus fuentes copyleft y `BUILD.json` (por fuente: `id`,
`url`, `sha256`, `size`, `fetched_at`; versión de `korin` y commit de los scripts), ordenado, con `mtime` 0 y gzip sin
fecha; los assets de fuente viejos se retiran como las listas viejas. `lists.yml` falla si una lista copyleft no
tiene su asset. El paso «Echap in both lists» **no cambia** en el 5c (la entrada `echap-stalkerware-websites` y su
cuenta las añade el Plan (ii), §63.1 nota 1).
**La instantánea que va dentro de un APK (§63.1 nota 8):** un APK publicado sigue transmitiendo su instantánea aunque
la release de listas retire sus assets viejos. `publish_lists.py` publica además `list-licences.json` (por tipo: fichero
de la lista, licencia SPDX de salida, nombre y SHA-256 del asset de fuente o `null`; no va firmado: es información
legal, no un resultado de seguridad); `scripts/fetch_snapshot.py` lo descarga, comprueba que cada fichero de lista que
nombra es el del manifiesto firmado y que cada `source-<kind>-<16 hex>.tar.gz` de las listas copyleft de la
instantánea casa con su SHA-256, y los deja **junto a** la instantánea (no
dentro del APK) para que la release del APK los adjunte; `android/app/build.gradle.kts` copia `list-licences.json` a
los activos, y la pantalla «Licencias» (`ui/settings/LicensesScreen.kt`, `LegalTexts.kt`) nombra la licencia de cada
lista incluida; sin el fichero dice «Licencia de la lista: ver la release» (no es un resultado de seguridad). El
abogado confirma en esta tarea que adjuntar el paquete a cada release del APK cumple la oferta de fuente.

- [ ] **Paso 1: Pruebas que fallan:** `non_github_source_without_attribution_url_fails`,
  `cc_by_sa_3_is_rejected`, `nc_and_nd_are_rejected`, `output_licence_table` (cada fila del §5),
  `mpl_outside_psl_is_an_error`, `copyleft_list_gets_source_bundle`, `source_bundle_is_reproducible` (dos llamadas,
  mismos bytes), `release_body_names_each_list_licence`, `stale_source_assets_are_removed`,
  `psl_source_url_is_exactly_publicsuffix_org`, `list_licences_asset_names_each_kind`,
  `snapshot_fetch_keeps_source_bundles_of_its_copyleft_lists` (y rechaza uno cuyo SHA-256 no casa); Kotlin
  `licenses_screen_names_each_bundled_list_licence`, `licenses_screen_without_list_licences_points_to_release`.
- [ ] **Paso 2: Verlas fallar:** `python3 -m unittest discover -s scripts` y JUnit local.
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts`, Kotlin local y, en CI, una ejecución de
  `lists.yml` en modo de prueba (`--dry-run`). El abogado deja escrita su confirmación del paquete de fuente por
  release del APK (en el dictamen de la Tarea 19 o en una nota fechada en `docs/legal/dictamenes/`).
- [ ] **Paso 5: Commit** `feat(lists): per-list output licence and corresponding source assets`.

---

### Task 14: Datos propios del comprobador

**Spec:** §11 bis.4, §11 bis.5, §13.4 (lista propia de parámetros); fichas de la Tarea 1 (método). Skills:
`desarrollo-movil-senior`; investigación con herramientas web (opus); el abogado lee el resultado.

**Ficheros:** crear `data/marcas.json`, `data/acortadores.txt`, `data/alojamientos.txt`,
`data/alojamientos-exactos.txt`, `data/no-precaucion.txt`, `data/parametros-de-rastreo.txt`; `.github/workflows/lists.yml`
(`--own-exact hosting=data/alojamientos-exactos.txt`); test `core/crates/korin-core/tests/check_brands_data.rs`;
`scripts/check_spdx_headers.py` (`EXCEPTIONS`: `Apache-2.0` para los cinco de texto; `marcas.json` no admite cabecera y su licencia va en `NOTICE` y en el registro), `scripts/test_data_files.py`,
`android/app/build.gradle.kts` (dos tareas de copia, byte a byte, como `trackers.json`: activos `marcas.json` y
`parametros-de-rastreo.txt`); crear `docs/legal/datos-propios-comprobador.md` (URL y fecha de cada entrada).

**Interfaces (Produces):** los activos `marcas.json` y `parametros-de-rastreo.txt`, que lee la Tarea 20; los ficheros
`--own`/`--caution-exclude` de la Tarea 11.

Contenido: unas **40** marcas (los bancos y servicios más suplantados en España, más correo, paquetería, redes
sociales y tiendas globales), cada una con tokens y solo dominios oficiales comprobados en su propia web; los
acortadores principales (p. ej. `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `cutt.ly`, `rebrand.ly`,
`t.ly`) y alojamientos (p. ej. `github.io`, `netlify.app`, `vercel.app`, `pages.dev`, `web.app`, `firebaseapp.com`),
cada uno con la página del proveedor y fecha; parámetros solo si la documentación del propio fabricante los describe
(`utm_*`, `fbclid`, `gclid`, `dclid`, `gbraid`, `wbraid`, `msclkid`, `mc_cid`, `mc_eid`, `igshid`, `yclid`, `ttclid`,
`twclid`, `li_fat_id`, …).
**Sitios exactos de contenido de usuario (`data/alojamientos-exactos.txt`, §63.5.1, R-128):** un host por línea donde
cualquiera puede publicar páginas bajo una ruta del host propio de una plataforma grande, cada uno con la página del
propio proveedor que lo muestra (URL y fecha) en `datos-propios-comprobador.md`; candidatos a comprobar:
`sites.google.com`, `docs.google.com`, `drive.google.com`, `forms.gle`, `script.google.com`, `storage.googleapis.com`,
`raw.githubusercontent.com`, `gist.github.com`, `gist.githubusercontent.com`, `forms.office.com`, `onedrive.live.com`,
`1drv.ms`. Uno sin página propia que lo pruebe no entra; un host que también es la web principal de la marca (p. ej.
`dropbox.com`) no entra (daría «Precaución» en la web oficial); los que publican por subdominio (`*.sharepoint.com`,
`*.wixsite.com`, `*.notion.site`) van a `data/alojamientos.txt`.

- [ ] **Paso 1: Pruebas que fallan** (`test_data_files.py`): `brands_validate_with_core_rules` (mismas reglas que
  `parse_brands`), `every_brand_entry_has_a_checked_source`, `no_brand_domain_is_in_a_bundled_danger_list`,
  `own_lists_are_normalised_domains`, `params_have_vendor_sources`, `own_data_has_apache_header`,
  `every_exact_hosting_entry_has_a_provider_page`; Rust `no_official_brand_domain_raises_a_brand_signal`
  (`check_brands_data.rs`, con el `data/marcas.json` real por `include_str!`: para cada marca y cada dominio oficial,
  `https://<dominio>/` y `https://www.<dominio>/` ⇒ ni `brand_in_domain` ni `confusable_brand` de ninguna marca;
  §63.5.6).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Escribir los datos** y el registro de fuentes de cada entrada.
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts`; el abogado lee `datos-propios-comprobador.md`
  y las marcas (uso referencial, ningún logotipo).
- [ ] **Paso 5: Commit** `feat(data): own brand, shortener, hosting and tracking parameter lists (Apache-2.0)`.

---

### Task 15: Fuentes del comprobador

**Spec:** §6, §13.1; fichas `shadowwhisperer-urlshortener`, `-dynamic`, `-free`, `peterdavehello-shorteners`,
`publicsuffix-list`, `et-open-phishing` (Tarea 1). Skills: `desarrollo-movil-senior`; abogado para la condición (i) de
ET.

**Ficheros:** `data/sources.json`, `NOTICE` (si la Tarea 1 no lo dejó completo), `scripts/test_data_files.py`, crear
`scripts/cross_check_sources.py` y `scripts/test_cross_check_sources.py`.

**Interfaces:**
- Consumes: la adenda de C0.2 (Tarea 1 Paso 0; sin ella no se añade nada), tipos y formatos de T11–T12,
  `attribution_url` y licencias de T13, datos propios de T14.
- Produces (para las Tareas 16 y 17):
```python
PROTECTED_SETS = ("never-block", "brand-official", "app-and-system")
def cross(entries_by_source: dict[str, set[str]], never_block: set[str], brand_official: set[str],
          app_and_system: set[str]) -> list[tuple[str, str, str]]   # (source id, name, set) — a name equal to or under a protected one
APP_AND_SYSTEM_HOSTS: tuple[str, ...]   # hosts the app's list updater fetches from + Android connectivity/NTP/update hosts, each with a source comment
```
- Produces: seis entradas nuevas en `data/sources.json`: tres `domains` de ShadowWhisperer (`shorteners`, `hosting`,
  `hosting`), `peterdavehello-shorteners` (`shorteners`, `CC-BY-SA-4.0`), `publicsuffix-list` (`psl`, `MPL-2.0`,
  `max_bytes` 1 MiB) y `et-open-phishing` (`phishing`, `suricata-et`, `BSD-3-Clause`), cada una con `min_entries` y
  `max_skipped_ratio` medidos.

- [ ] **Paso 1: Prueba que falla:** `checker_sources_present_with_fichas` (cada id tiene su ficha y su `legal`), y que
  `shorteners`/`hosting`/`psl` no tienen fuentes de otro tipo; `cross_reports_never_block_brand_and_app_hosts` y
  `cross_reports_subdomain_of_protected_name` (`test_cross_check_sources.py`); `no_out_of_v1_source_in_sources_json`
  (ningún id `netapi-compromised`, `scamsniffer-domains`, `adguard-*-firstparty`, `echap-stalkerware-websites`).
- [ ] **Paso 2: Ejecutar `korin build` en local** sobre las descargas reales (scratchpad) y anotar `entries`/`skipped`
  por fuente. Para ET: la lista de dominios con su `sid` va al abogado (condición (i)) y se mide el solapamiento con
  las otras fuentes de phishing; la fuente no se añade hasta su visto bueno. `cross_check_sources.py` sobre
  `et-open-phishing`: un cruce no vacío va al director antes de seguir.
- [ ] **Paso 3: Añadir** las entradas.
- [ ] **Paso 4: Verificar** scripts y, en CI, `lists.yml` en modo de prueba con las 23 fuentes: verde, licencias por
  lista correctas y asset de fuente de `shorteners` (CC-BY-SA) y `psl` (MPL).
- [ ] **Paso 5: Commit** `feat(lists): shortener, hosting, public suffix and ET phishing sources`.

---

### Task 16: Fuentes de amenazas

**Spec:** §13.1; fichas `ublock-badware`, `zscaler-iocs`; adenda de C0.2 (Tarea 1 Paso 0). Skills:
`desarrollo-movil-senior`; abogado para la primera salida de Zscaler.

**Ficheros:** `data/sources.json`, `scripts/test_data_files.py`.

**Interfaces (Produces):** `ublock-badware` (`malware`, `adblock`, solo `||dominio^` sin `$`) **solo si** la adenda
de la Tarea 1 lo admite en `malware` frente a los textos del filtro y del comprobador (§63.1 nota 3); `zscaler-iocs`
(`hashes`, `hashes-text`, archivo `zip` con `members` limitados a los ficheros de campaña que fija la ficha). **No
entran (O1 y §63.1 nota 1):** `netapi-compromised`, `scamsniffer-domains` (fuera de la V1) y
`echap-stalkerware-websites` (la añade el Plan (ii)); `lists.yml` (paso Echap) no se toca.

- [ ] **Paso 1: Puerta.** La adenda de C0.2 está en el repositorio y dice, para `ublock-badware` y `zscaler-iocs`,
  si entran; una fuente que no admite no se añade.
- [ ] **Paso 2: Prueba que falla:** `threat_sources_present_with_fichas` (solo las admitidas por la adenda),
  `no_out_of_v1_source_in_sources_json` sigue verde.
- [ ] **Paso 3: Medir** (`korin build` local): `entries`/`skipped` y `scripts/cross_check_sources.py` (nunca bloquear,
  dominios oficiales de `data/marcas.json`, hosts de la app y del sistema); un cruce no vacío va al director antes de
  seguir. Zscaler: el abogado lee la lista de hashes extraída con el fichero de origen de cada uno.
- [ ] **Paso 4: Añadir** las entradas; verificar scripts y `lists.yml` en modo de prueba (asset de fuente de `malware`
  en GPL si entra `ublock-badware`).
- [ ] **Paso 5: Commit** `feat(lists): badware and Zscaler sources`.

---

### Task 17: Fuentes de anuncios y rastreo

**Spec:** §13.1; fichas `easylist`, `easyprivacy`, las cinco `adguard-*` sin `_firstparty`, `notrack-trackers`,
`jcoscia-evasive-ads`, `perflyst-smarttv`; adenda de C0.2 (Tarea 1 Paso 0). Skills: `desarrollo-movil-senior`.

**Ficheros:** `data/sources.json`, `data/never-block.txt` (solo si la medición lo exige), `scripts/test_data_files.py`;
consume `scripts/cross_check_sources.py` (Tarea 15).

**Interfaces (Produces):** EasyList (`ads`) y EasyPrivacy (`trackers`) con `adblock` (descarta toda regla con `$`,
ruta o `@@`), las **cinco** secciones AdGuard de servidores que no son `*_firstparty` (`adguard-base-adservers`,
`adguard-mobile-adservers`, `adguard-spanish-adservers` en `ads`; `adguard-tracking-servers`, `adguard-mobile-tracking`
en `trackers`; las tres `*_firstparty` quedan fuera de la V1, O1), `notrack-trackers` (`trackers`, `domains`:
el comentario `#Empresa` se descarta por la regla existente), `jcoscia-evasive-ads` (`ads`), `perflyst-smarttv`
(`trackers`).

- [ ] **Paso 1: Puerta.** La adenda de C0.2 admite cada fuente que se añade; las `*_firstparty` no entran (O1).
- [ ] **Paso 2: Prueba que falla:** `ads_tracker_sources_present_with_fichas`;
  `adguard_only_the_five_server_sections_no_firstparty`.
- [ ] **Paso 3: Medir y cruzar (§63.5.4, el mismo cruce que la Tarea 16):** `entries`/`skipped` por fuente y
  `scripts/cross_check_sources.py` de las entradas **nuevas** de `ads` y `trackers` contra nunca bloquear, los dominios
  oficiales de `data/marcas.json` y `APP_AND_SYSTEM_HOSTS`; **un cruce no vacío va al director** antes de seguir (no se
  resuelve en sitio). Revisar que SmartTV no bloquea actualizaciones de firmware (lo que lo haga va a
  `never-block.txt` con su motivo, tras el visto del director). Anotar las entradas totales de `ads` y `trackers`
  ampliados: son la entrada de la medición del filtro de la Tarea 24.
- [ ] **Paso 4: Añadir** las entradas; `lists.yml` en modo de prueba, verde, con `ads` y `trackers` en GPL-3.0-only y
  su asset de fuente.
- [ ] **Paso 5: Commit** `feat(lists): EasyList, EasyPrivacy, AdGuard server sections, NoTrack, jcoscia and SmartTV`.

---

### Task 18: Vigilante de licencias de las fuentes

**Spec:** §13.2 **con la decisión del titular O2 (2026-12-20), que la sustituye en un caso**; dictamen del director
§63.3; pendiente 5C-01; riesgos R-20 y R-131. Skills: `desarrollo-movil-senior` (CI); el abogado aprueba las huellas
iniciales y fija el número de días.

**Ficheros:** crear `scripts/licence_watch.py`, `scripts/test_licence_watch.py`, `docs/legal/huellas-de-licencias.json`,
`.github/workflows/licence-watch.yml`; `.github/workflows/lists.yml` (paso de puerta), `scripts/fetch_sources.py` y
`core/crates/korin-cli/src/build.rs` (`--hold <id>` y suelo por tipo; pruebas de `build.rs`), `scripts/publish_lists.py`
(asset `licence-check.json`, notas de la versión), `scripts/test_publish_lists.py`, `docs/legal/fuentes-de-datos.md`
(sección del vigilante, con los días del abogado), `README.md` (cómo recibir los avisos).

**Interfaces (Produces):**
```python
HOLD_AFTER_DAYS: int                                              # the lawyer's number (planner's proposal: 14)
def fingerprint(doc: bytes, extract: str | dict) -> str          # "whole" or {"start": "...", "end": "..."}
def last_verified(check_json: bytes | None, today: date) -> dict[str, date | None]  # None = never verified
def check(sources, prints, fetch, today, last_verified) -> Report  # changed, missing, unreachable, held (each with id and why)
```
```rust
// korin build: --hold <id> (repeatable). A held source is not built into its kind, is reported as `held` (not as a
// missing source to `check_previous_sources`, build.rs:1323-1340), and its floor still counts in its kind's floor:
// floor(kind) = max( Σ over every source of the kind in sources.json of max(min_entries, --source-min-entries),
//                    ceil(--min-ratio × entries of that kind in --previous) ).
// A kind with a held source and entries < floor(kind), or with every source held ⇒ left out of the manifest
// ("kind_withheld <kind> held=<ids> entries=<n> floor=<m>"), never published empty or gutted. Without any hold,
// today's fail-closed checks (build.rs:1323-1375) are unchanged.
```
`huellas-de-licencias.json`: `{"version":1,"sources":{"<id>":[{"url":…,"extract":"whole"|{"start":…,"end":…},
"sha256":…,"approved":"AAAA-MM-DD","by":"<dictamen>"}]}}`; toda fuente de `data/sources.json` tiene al menos una huella
(prueba). Semanal (`schedule` y `workflow_dispatch`): una huella cambiada o un documento desaparecido (404/410) ⇒ job
rojo y una incidencia abierta o actualizada (`gh`, `issues: write` solo en ese job, acciones fijadas por SHA). En
`lists.yml`, cada día, antes de compilar: una fuente cambiada o desaparecida se **retiene** (`--hold`) y su incidencia
queda abierta hasta que el abogado aprueba la huella nueva en un commit.
**Fallo de red (O2, §63.3):** un fallo de red tras tres intentos no cuenta como cambio y solo avisa mientras la última
comprobación buena de esa fuente tenga **≤ `HOLD_AFTER_DAYS`** días; pasado ese plazo la fuente **se retiene hasta que
se revise** (incidencia abierta; la retención acaba con una comprobación buena o con el visto del abogado en un
commit). **Esto sustituye, para este caso, «avisa sin detener nada» de la spec §13.2 (decisión del titular O2,
2026-12-20); el motivo es legal (una comprobación de licencia no es un resultado de seguridad).** La última comprobación
buena sale del `licence-check.json` de la release anterior; ese fichero **ausente, ilegible, con JSON que no valida o
con una fecha posterior a hoy** ⇒ cada fuente cuenta como **nunca comprobada** (sin días de gracia).
**Suelo por tipo (§63.3.1):** ninguna retención publica un tipo vacío o mermado: con `--hold`, el `min_entries` de la
fuente retenida sigue en el suelo de su tipo; por debajo del suelo, o con todas sus fuentes retenidas, el tipo **no
se publica** (falta en el manifiesto nuevo; la app dice que falta esa lista, nunca «Sin coincidencias»).
**Avisos (§63.3.2):** las notas de la versión y la incidencia nombran **cada** fuente retenida (id, motivo: cambiada,
desaparecida o sin comprobar desde `AAAA-MM-DD`/nunca) y cada tipo no publicado.
**Días (§63.3.4):** el abogado fija `HOLD_AFTER_DAYS` en la sección del vigilante de `fuentes-de-datos.md`; 14 es la
propuesta del plan, no un valor dado.

- [ ] **Paso 1: Pruebas que fallan** con un servidor local (`127.0.0.1`, como `test_fetch_sources.py`), **la del
  suelo primero y en rojo antes de cualquier código de `--hold`**: Rust `every_source_of_a_kind_held_leaves_the_kind_out`
  (todas las de `phishing` retenidas ⇒ sin `phishing` en el manifiesto, nunca un `phishing` vacío firmado),
  `held_source_keeps_its_min_entries_in_the_kind_floor` (la grande retenida, la pequeña sola por debajo del suelo ⇒
  tipo fuera), `kind_at_floor_with_a_hold_is_published`; Python `changed_licence_turns_red_and_holds_source` (la
  autoprueba de R-20), `gone_document_is_a_change`, `network_failure_within_days_is_a_warning`,
  `network_failure_after_days_holds_until_reviewed`, `missing_licence_check_counts_as_never_verified`,
  `unreadable_licence_check_counts_as_never_verified`, `future_dated_licence_check_counts_as_never_verified`,
  `release_notes_name_each_held_source_and_withheld_kind`, `issue_names_each_held_source`,
  `section_extract_ignores_rest_of_readme`, `every_source_has_a_fingerprint`, `held_source_is_not_built`; Kotlin (si
  ninguna prueba del 5b lo fija ya, citarla por nombre si existe) `manifest_without_a_kind_leaves_it_missing_not_empty`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; huellas iniciales de las fuentes existentes y nuevas, aprobadas por el abogado; el
  abogado escribe `HOLD_AFTER_DAYS`.
- [ ] **Paso 4: Verificar** las puertas Rust, scripts; una ejecución manual del flujo semanal en CI.
- [ ] **Paso 5: Commit** `ci: weekly licence watch with fail-closed holds and a per-kind floor on the lists build`.

---

### Task 19: Textos del comprobador y lectura del abogado (puerta)

**Spec:** §2.4, §2.5, §4, §7 (textos), §11 bis.3 (Peligro, rectificación, «Tú permitiste…»), §11 bis.6 (consejos de
foto), §13.4 (botón y «no se ha podido limpiar»); textos neutros de cada ficha. Skills:
`abogado-digital:despacho-digital` (el abogado redacta y aprueba), `desarrollo-movil-senior`.

**Ficheros:** `android/app/src/main/res/values/strings.xml`, `android/app/src/main/res/values-es/strings.xml`, crear
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/check/CheckStringsTest.kt`, crear
`docs/legal/dictamenes/2026-12-xx-textos-del-comprobador.md` (fecha del día).

**Interfaces (Produces):** claves `check_*`: un texto por nivel, por cada `SignalCode` (`check_signal_<code>`), por cada
`IssueCode` (`check_issue_<code>`), por cada `QrKind` y por cada lectura del QR de la Tarea 21; `check_signal_unknown_danger`
y `check_signal_unknown_caution` (genéricos); `check_honest_limit`; `check_rectify` (cauce de rectificación adaptado a
dominios); `check_allowed_by_user`; `check_copy_clean_link`; `check_not_cleaned`; `check_lists_missing`;
`check_lists_old`; `check_qr_photo_tips`; `check_too_long`; `check_share_label` (etiqueta neutra del único destino de
«Compartir», que ya no es solo «Analizar archivo»); `check_process_text_label` («Comprobar con EgtKorin»).
Añadidos por el §63: `check_level_caution_incomplete` (encabezado de una «Precaución» de comprobación incompleta: lleva
literalmente «No se pudo comprobar del todo», §63.2); `check_signal_user_content_host` («en este sitio cualquiera puede
publicar páginas», o la redacción del abogado con ese sentido, §63.5.1); `check_qr_busy` (lectura del QR que esperó
demasiado detrás de un análisis de archivos: «No se pudo leer el QR ahora; inténtalo en un momento», Tarea 21).
**Textos por tipo (§63.1 nota 3):** un texto de `check_signal_list_phishing`/`check_signal_list_malware` cierto para
todas las fuentes de su tipo; el abogado comprueba en su dictamen, fuente por fuente, que el texto del tipo **y los
textos existentes del filtro** (`danger_title_phishing`, `danger_title_malware`, `danger_summary`,
`allow_danger_text_phishing`, `allow_danger_text_malware`, `shield_detail_protected`, registro de bloqueos) cumplen su
condición de redacción; una fuente que no la cumple sale de ese tipo (vuelve a la Tarea 16/17 y se quita).
**«Copiar enlace limpio» junto a «Precaución» (§63.1 nota 7):** el abogado dictamina si la palabra «limpio» puede ir
junto a un enlace «Precaución» completo; el resultado queda en `CheckTexts.COPY_CLEAN_ON_CAUTION` (Tarea 22) con la
cita del dictamen; **en la duda, `false`** (solo en «Sin coincidencias»).

- [ ] **Paso 1: Prueba que falla:** `CheckStringsTest`: `check_strings_never_accuse_or_reassure` (expresión de las
  Restricciones globales; solo `check_copy_clean_link` exenta), `every_code_has_a_text` (contra las listas de códigos
  del motor, copiadas en la prueba desde `docs/formats.md`), `every_check_string_in_both_languages`,
  `honest_limit_present`, `caution_incomplete_heading_says_not_fully_checked` (el valor en español contiene «No se pudo
  comprobar del todo»), `user_content_host_text_present`.
- [ ] **Paso 2: Verla fallar.**
- [ ] **Paso 3: El abogado redacta** y deja su dictamen; los textos se escriben tal cual.
- [ ] **Paso 4: Verificar** JUnit local y en CI.
- [ ] **Paso 5: Commit** `feat(android): link checker texts reviewed by counsel`.

---

### Task 20: `LinkChecker` — la comprobación en Kotlin

**Spec:** §5 (sin persistencia), §7 (Kotlin), §11 bis.3 (funciona aunque el antiphishing esté apagado). Skills:
`desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** crear `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/check/{LinkChecker.kt,CheckReport.kt}`,
`AppGraph.kt`; test `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/check/{LinkCheckerTest.kt,
CheckReportTest.kt}`.

**Interfaces:**
- Consumes: `nativeCheck*` (T10), `ActiveLists`/`CAUTION_KINDS` (T11), activos (T14), `ListsAge` (existente),
  `AllowedDomainDao` y `data/never-block.txt` (existentes, como `EngineConfig`).
- Produces:
```kotlin
enum class CheckLevel { DANGER, CAUTION, NO_MATCH, UNCHECKED, NOTHING_FOUND }
enum class Severity { DANGER, CAUTION }
data class CheckSignal(val code: String, val severity: Severity, val part: String)
data class CheckedLink(val text: String, val level: CheckLevel, val hostAscii: String?, val hostUnicode: String?,
    val registrable: String?, val signals: List<CheckSignal>, val issues: List<String>, val allowedByUser: Boolean,
    val cleanUrl: String?, val cleanRemoved: List<String>, val cleanStatus: String)
data class QrInfo(val kind: String, val fields: Map<String, String>)
data class CheckOutcome(val level: CheckLevel, val complete: Boolean, val issues: List<String>, val more: Int,
    val links: List<CheckedLink>, val qr: QrInfo?)
sealed interface CheckResult {
    data class Done(val outcome: CheckOutcome) : CheckResult
    data class Refused(val why: Refusal) : CheckResult
}
enum class Refusal { TOO_LONG, ENGINE_UNAVAILABLE, TIMED_OUT, FAILED }
class LinkChecker(/* native, lists store, allowlist source, assets, clock, dispatcher */) {
    suspend fun checkText(text: String): CheckResult
    suspend fun checkQr(payload: String): CheckResult
}
object CheckReportParser { fun parse(json: String, age: ListsAgeState): CheckOutcome }
enum class CheckHeading { DANGER, CAUTION, CAUTION_INCOMPLETE, NO_MATCH, UNCHECKED, NOTHING_FOUND }
fun CheckOutcome.heading(): CheckHeading                     // the result's heading
fun CheckOutcome.headingOf(link: CheckedLink): CheckHeading  // each link's heading
fun CheckOutcome.isCompleteFor(link: CheckedLink): Boolean   // outcome.issues and link.issues both empty
```
Cada llamada abre un contexto con las listas, la lista de permitidos y los activos **de ese momento**, comprueba y lo
cierra en `finally` (nada se reutiliza entre comprobaciones). En `Dispatchers.Default`, con espera de 3 000 + 2 000 ms.
`CheckReportParser`, que nunca confía en el informe: nivel desconocido, gravedad desconocida, JSON que no se lee ⇒
`UNCHECKED`; un `code` de señal desconocido con gravedad conocida se conserva (texto genérico de su gravedad); un
problema desconocido cuenta como problema; edad de listas distinta de `CURRENT` ⇒ problema `lists_old` y `NO_MATCH`
pasa a `UNCHECKED` (los niveles `DANGER`/`CAUTION` se mantienen). El texto nunca va a un log.
**Encabezado (§63.2):** `CAUTION` con `complete == false` ⇒ `CAUTION_INCOMPLETE` en `heading()`; un enlace `CAUTION`
con `!isCompleteFor(link)` ⇒ `CAUTION_INCOMPLETE` en `headingOf(link)`; `DANGER` sigue `DANGER` aunque falte algo; la
pantalla (Tarea 22) pinta solo `CheckHeading`, nunca `CheckLevel` directamente.

- [ ] **Paso 1: Pruebas que fallan:** `snapshot_without_caution_kinds_is_never_no_match` (Punto de revisión 3),
  `stale_lists_turn_no_match_into_unchecked`, `clock_skewed_lists_are_not_current`, `unknown_level_is_unchecked`,
  `unknown_severity_is_unchecked`, `unknown_signal_keeps_level`, `malformed_json_is_unchecked`,
  `context_is_closed_even_when_check_throws`, `lists_changed_between_checks_are_used` (segunda comprobación con otra
  generación ve la lista nueva), `works_with_antiphishing_switched_off`, `check_never_logs_input` (Robolectric
  `ShadowLog`: ninguna entrada contiene la marca del texto), `over_65536_bytes_is_refused_before_native`,
  `every_engine_code_has_a_kotlin_mapping` (R-04: la tabla de códigos de `docs/formats.md`, copiada en la prueba,
  frente a `CheckReportParser`); **§63.2**, todas con un acortador (señal de «Precaución») presente:
  `caution_with_each_missing_slot_is_caution_incomplete` (cada `ListSlot` ausente), `caution_with_old_lists_is_caution_incomplete`
  (cada `ListsAgeState` distinta de `CURRENT`), `caution_at_deadline_is_caution_incomplete` (`time_limit`),
  `caution_over_item_limit_is_caution_incomplete` (`too_many_items`), `caution_link_with_own_issue_is_incomplete_per_link`,
  `danger_from_incomplete_check_stays_danger`, `complete_caution_is_plain_caution`.
- [ ] **Paso 2: Verlas fallar** (JUnit local con un doble de `KorinNativeApi`).
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** Kotlin local; CI.
- [ ] **Paso 5: Commit** `feat(android): per-check native context with fail-closed report parsing`.

---

### Task 21: Lectura del QR en el proceso aislado (ZXing)

**Spec:** §5 (imagen, ZXing, límites, excepciones), §8 (ZXing), §11 bis.6. Skills: `desarrollo-movil-senior`,
`seguridad-criptografia-movil`.

**Ficheros:** `android/gradle/libs.versions.toml`, `android/app/build.gradle.kts` (ZXing `core`, versión de la Tarea 0),
`android/app/src/main/aidl/io/github/egt17baa/egtkorin/analyzer/IFileAnalyzer.aidl`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/analyzer/{FileAnalyzerService.kt,AnalyzerProcess.kt,
AnalyzerClient.kt}`, crear `…/analyzer/QrImageDecoder.kt`, `…/check/QrReader.kt`; `LICENSES/third-party-android.txt`
(regenerado); tests `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/analyzer/QrImageDecoderTest.kt` (Robolectric,
imágenes fabricadas con ZXing `QRCodeWriter`, `@GraphicsMode(NATIVE)`), `…/check/QrReaderTest.kt`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/analyzer/AnalyzerClientTest.kt`,
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/core/KorinNativeHostTest.kt` (usa `ANALYZER_REPLY_VERSION`).

**Interfaces:**
- Consumes: `AnalyzerClient` y su vigilante (5b), `ProviderGate` (5b).
- Produces:
```aidl
byte[] decodeQr(in ParcelFileDescriptor fd, long budgetMs);   // ANALYZER_PROTOCOL 2
```
```kotlin
sealed interface QrRead {
    data class Text(val payload: String) : QrRead
    data object NoCode : QrRead
    data class Several(val count: Int) : QrRead
    data object Unreadable : QrRead
    data object TooLarge : QrRead
    data object TimedOut : QrRead
    data object Unavailable : QrRead
    data object Busy : QrRead          // waited QR_QUEUE_WAIT_MS behind a file analysis (§63.4)
}
const val QR_QUEUE_WAIT_MS = 5_000L     // AnalyzerClient: how long a QR read waits for the call lock
const val ANALYZER_REPLY_VERSION = 1    // = korin_core::scan::reply::PROTOCOL_VERSION (reply.rs:29); unchanged
class QrReader(/* analyzer client, content resolver, provider gate */) { suspend fun read(uri: Uri): QrRead }
object QrReplyParser { fun parse(reply: ByteArray): QrRead }
```
En `:analyzer`: lee el descriptor (solo lectura, abierto por la app) hasta 32 MiB a un `ByteBuffer`;
`ImageDecoder.decodeBitmap` con `ALLOCATOR_SOFTWARE`, `MEMORY_POLICY_LOW_RAM`, `setTargetSize` calculado en
`OnHeaderDecodedListener` para que el lado mayor sea ≤ 2 048 y `setOnPartialImageListener { false }`; luego
`QRCodeMultiReader` con `TRY_HARDER` y `ALSO_INVERTED`, solo `QR_CODE`. Respuesta: byte 0 = estado (`0` texto, `1`
ninguno, `2` varios + byte 1 = número, `3` ilegible, `4` demasiado grande, `5` plazo), y solo con `0`, el texto UTF-8
≤ 4 096 bytes. Toda excepción y `OutOfMemoryError` ⇒ `3`. En la app la respuesta no es fiable: `QrReplyParser` ⇒
`Unreadable` ante un estado desconocido, una longitud fuera de rango o UTF-8 inválido. Si el analizador no está
disponible ⇒ `Unavailable`; **nunca** se decodifica en el proceso de la app. Una imagen con varios QR distintos no
se adivina: `Several`.
**Llamadas en serie (§63.4):** `AnalyzerClient` hace **una llamada cada vez** (`Mutex`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/analyzer/AnalyzerClient.kt:48`, campo `mutex` en `:78`). Por
tanto un QR espera detrás de un análisis de archivo en curso (hasta 60 000 + 15 000 ms el de un archivo,
`FileScanEngine.ANALYZE_BUDGET_MS`; hasta 90 000 + 15 000 ms el de una app, `AppBudget.TIME_MS`), y un QR retrasa los
análisis de archivos hasta **10 000 + `ANALYZER_MARGIN_MS` (15 000) = 25 000 ms**. Para que la pantalla no espere eso,
`AnalyzerClient.decodeQr(fd, budgetMs, queueWaitMs = QR_QUEUE_WAIT_MS)` intenta tomar el `Mutex` como mucho
`QR_QUEUE_WAIT_MS`; si no lo consigue devuelve sin enlazar y `QrReader` da `Busy` (texto `check_qr_busy`, «no se pudo
leer»). **Cota de una lectura del QR desde el toque:** ≤ 5 000 (cola) + 10 000 (`CONNECT_TIMEOUT_MS`) + 10 000 (plazo)
+ 15 000 (margen) = **40 000 ms**; detrás de un análisis largo, `Busy` en ≤ **5 000 ms** (+ 1 000 ms de holgura en la
prueba). `Busy` no cuenta para la racha de `Unavailable` (`UNAVAILABLE_STREAK`) que pausa el analizador para los
archivos.
**Protocolo y versión (§63.4, R-99, R-100):** `ANALYZER_PROTOCOL` (`AnalyzerProcess.kt:11`, la versión de la interfaz
Binder que comprueba `protocolVersion()`) pasa de 1 a **2**; `ANALYZER_VERSION` del motor
(`core/crates/korin-core/src/scan/reply.rs:62`, hoy **4**) **no cambia**, así que ningún archivo guardado se vuelve a
leer. Hoy el `"v"` de las respuestas (`PROTOCOL_VERSION = 1`, `reply.rs:29`, comprobado en `reply.rs:822`) coincide
por casualidad con `ANALYZER_PROTOCOL` y `KorinNativeHostTest.kt:152-161` los confunde: la respuesta **no** cambia de
formato, así que esa prueba pasa a usar `ANALYZER_REPLY_VERSION` y `reply.rs` no se toca.

- [ ] **Paso 1: Pruebas que fallan:** `screenshot_qr_is_read`, `inverted_qr_screenshot_is_read`,
  `two_qr_codes_are_reported_not_guessed`, `huge_dimensions_are_downscaled_not_oom` (cabecera de 20 000 × 20 000),
  `truncated_png_is_unreadable`, `not_an_image_is_unreadable`, `file_over_32_mib_is_too_large`,
  `payload_over_4096_bytes_is_too_large`, `reply_parser_rejects_unknown_status_and_bad_utf8`,
  `analyzer_unavailable_never_decodes_in_app`, `own_provider_uri_is_refused`; **§63.4** (`AnalyzerClientTest`, con el
  `FakeBinder` existente): `qr_read_queued_behind_long_file_analysis_is_busy_within_bound` (un `analyzeFile` que no
  vuelve; `decodeQr` acaba en ≤ 6 000 ms de reloj de prueba con `Busy`, sin enlazar, y el análisis sigue),
  `file_analysis_after_qr_kills_analyzer_is_complete` (el `decodeQr` acaba en `Died`; el siguiente `analyzeFile`
  enlaza de nuevo y devuelve `Reply`), `busy_qr_does_not_count_towards_unavailable_pause`;
  `analyzer_protocol_2_keeps_analyzer_version_4` (JVM: `nativeAnalyzerVersion() == 4` y `ANALYZER_PROTOCOL == 2`),
  `reply_version_stays_1` (`ANALYZER_REPLY_VERSION == 1` y el motor sigue aceptando `"v":1`).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; ZXing solo en `implementation` del módulo `app`, sin ninguna clase de red ni de cámara.
- [ ] **Paso 4: Verificar** Kotlin local; en CI, licensee, verificación de dependencias y `reproducible`.
- [ ] **Paso 5: Commit** `feat(android): read QR images in the isolated analyzer with ZXing core`.

---

### Task 22: Pantalla «Comprobar enlace, mensaje o QR»

**Spec:** §2.1, §2.4, §2.5, §7 (pantalla), §11 bis.3, §11 bis.6, §12 (tema Aurora y cristal), §13.4. Skills:
`desarrollo-movil-senior`, `impeccable:impeccable` para el diseño visual.

**Ficheros:** `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/Navigation.kt` (`Route.Check`),
`…/ui/AppContent.kt`, `…/ui/home/HomeScreen.kt` (entrada), crear `…/ui/check/{CheckScreen.kt,CheckViewModel.kt,
CheckTexts.kt}`; tests `android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/check/{CheckScreenTest.kt,
CheckViewModelTest.kt}`.

**Interfaces:**
- Consumes: `LinkChecker` (T20), `QrReader` (T21), textos (T19).
- Produces: `Route.Check`; `@Composable fun CheckScreen(state: CheckUiState, actions: CheckActions)`;
  `class CheckViewModel(checker: LinkChecker, qr: QrReader) : ViewModel` con `fun checkText(text: String)`,
  `fun checkImage(uri: Uri)`, `fun copyClean(link: CheckedLink)`; `CheckUiState` solo en memoria (sin
  `SavedStateHandle`); `object CheckTexts { const val COPY_CLEAN_ON_CAUTION: Boolean /* counsel's ruling, Task 19;
  false in doubt */; fun showsCopyClean(outcome: CheckOutcome, link: CheckedLink): Boolean }`.

Entrada: un botón «Comprobar enlace, mensaje o QR» en Inicio, junto al módulo Antiphishing (el módulo es un
interruptor; la pantalla es una ruta propia). Pantalla: campo de texto (≤ 65 536 bytes), «Pegar» (lee el portapapeles
solo con ese toque), «Elegir imagen con QR» (`PickVisualMedia(ImageOnly)`), resultado con nivel, motivos, **dominio
registrable resaltado en ASCII** y su forma Unicode al lado si difiere, límite honesto siempre visible, «Tú permitiste
este dominio en el filtro» cuando toca, cauce de rectificación en «Peligro», «Análisis parcial» con sus motivos cuando
`complete` es falso, consejos de foto si el QR no se lee. El encabezado del resultado y el de cada enlace salen de
`CheckHeading` (Tarea 20): una «Precaución» incompleta se pinta con `check_level_caution_incomplete` («No se pudo
comprobar del todo» en el propio encabezado), nunca como «Precaución» a secas (§63.2). **«Copiar enlace limpio» (§63.1
nota 7):** solo en enlaces `cleaned` cuya comprobación **propia** es completa (`isCompleteFor(link)`) y cuyo
encabezado es `NO_MATCH`, o `CAUTION` (completa) **solo si** `CheckTexts.COPY_CLEAN_ON_CAUTION` (dictamen de la Tarea
19; por defecto `false`). Nunca en `DANGER`, `UNCHECKED`, `CAUTION_INCOMPLETE` ni en un enlace con problemas. Nunca un
botón «Abrir enlace» ni un texto pulsable con el enlace analizado.

- [ ] **Paso 1: Pruebas que fallan** (Robolectric/Compose): `danger_shows_list_wording_and_rectify`,
  `no_match_always_shows_honest_limit`, `unchecked_names_its_reasons`, `registrable_is_highlighted_in_ascii`,
  `no_open_link_action_anywhere` (ningún nodo con acción de clic contiene el texto analizado salvo el campo),
  `copy_clean_hidden_on_danger_and_unchecked`, `copy_clean_hidden_when_that_link_check_is_incomplete` (enlace
  `NO_MATCH` imposible con problemas: se fuerza un informe con un problema global y otro del enlace ⇒ sin botón),
  `copy_clean_on_caution_follows_counsel_flag` (con `COPY_CLEAN_ON_CAUTION` `false` ⇒ oculto; con `true` ⇒ visible solo
  si completa), `caution_incomplete_heading_is_never_plain_caution` (el nodo del encabezado contiene «No se pudo
  comprobar del todo»), `copy_clean_marks_clip_sensitive`, `paste_reads_clipboard_only_on_tap`,
  `state_is_not_saved` (recrear la actividad con proceso muerto ⇒ pantalla vacía), `nothing_written_to_room_or_files`
  (Room y `filesDir` iguales antes y después).
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** con los componentes de cristal existentes y accesibilidad (objetivos ≥ 48 dp, el nivel
  anunciado por TalkBack).
- [ ] **Paso 4: Verificar** Kotlin local; CI.
- [ ] **Paso 5: Commit** `feat(android): check screen for links, messages and QR images`.

---

### Task 23: Entradas del sistema: compartir y «Comprobar con EgtKorin»

**Spec:** §2.1, §5 (entradas exportadas), §7 (actividad de entrada), §11 bis.1 (un solo destino de compartir; una
imagen pregunta). Skills: `desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** `android/app/src/main/AndroidManifest.xml`, `android/expected-exported.txt`,
`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/files/ShareActivity.kt` (`ShareIntake`), crear
`…/ui/check/ProcessTextActivity.kt`, `docs/android.md` («Seguridad»); tests
`android/app/src/test/kotlin/io/github/egt17baa/egtkorin/ui/files/ShareIntakeTest.kt`,
`…/ui/check/ProcessTextActivityTest.kt`, `scripts/test_check_apk_manifest.py`.

**Interfaces:**
- Consumes: `CheckScreen`/`CheckViewModel` (T22).
- Produces:
```kotlin
sealed interface SharedInput {
    data class Files(val shared: SharedFiles) : SharedInput
    data class Text(val text: String) : SharedInput
    data class Image(val uri: Uri) : SharedInput   // the screen asks: «Analizar el archivo» or «Leer el QR»
    data object Nothing : SharedInput
}
object ShareIntake { fun read(intent: Intent?): SharedInput }
```
`SEND` con `EXTRA_STREAM` de imagen única ⇒ `Image`; con otros streams ⇒ `Files` (como hoy); sin stream y con
`EXTRA_TEXT` ⇒ `Text`; un texto de más de 65 536 bytes no se recorta: se muestra `check_too_long`. `ProcessTextActivity`:
exportada, `PROCESS_TEXT` con `mimeType="text/plain"`, etiqueta «Comprobar con EgtKorin», `excludeFromRecents`,
`taskAffinity=""`; `ShareActivity` pasa a la etiqueta `check_share_label`. Lee `EXTRA_PROCESS_TEXT` como `CharSequence` no fiable y **nunca** llama a `setResult` con texto
(ignora `EXTRA_PROCESS_TEXT_READONLY`: siempre solo lectura). Ninguna de las dos reenvía nada ni arranca otra cosa.

- [ ] **Paso 1: Pruebas que fallan:** `text_share_goes_to_checker`, `single_image_share_asks`,
  `files_share_unchanged`, `huge_shared_text_is_refused_off_main_thread` (Punto de revisión 4: 200 KiB ⇒
  `check_too_long`, sin trabajo en el hilo principal: `StrictMode` en la prueba), `hostile_extras_are_nothing`,
  `process_text_never_sets_a_result`, `process_text_reads_charsequence_spans_as_plain_text`,
  y en `test_check_apk_manifest.py` la línea nueva de `ProcessTextActivity`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; `expected-exported.txt` con la línea nueva comentada como las demás (revisión de
  seguridad).
- [ ] **Paso 4: Verificar** Kotlin local y `python3 -m unittest discover -s scripts`; CI (`check_apk_manifest.py`).
- [ ] **Paso 5: Commit** `feat(android): share text and selected text into the link checker`.

---

### Task 24: Emulador: el comprobador de punta a punta

**Spec:** §4, §5, §11 bis.3; riesgos R-22 (cero red), R-23, R-129, R-130; dictamen §63.4, §63.5.2, §63.5.3, §63.5.5.
Skills: `desarrollo-movil-senior`, `android-qa-libre:probar-android`.

**Ficheros:** crear `android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/check/{CheckEndToEndTest.kt,
QrEndToEndTest.kt,HostParityTest.kt,CheckCostTest.kt}`, `…/androidTest/…/filter/FilterCostTest.kt`, una carpeta de
listas de prueba firmadas con la clave de prueba (como la de los emuladores del 5b, por `-PlistsSnapshotDir`: la vía
**solo de pruebas** del §38.5, nunca la instantánea que se publica) con `phishing-ejemplo.test` y los tres tipos
nuevos; `scripts/make_big_test_lists.py` (+ `scripts/test_make_big_test_lists.py`), `.github/workflows/android.yml`
(pasar la carpeta y las listas grandes; las cinco filas de la matriz); `core/crates/korin-core/tests/data/host_corpus.tsv`
(la tabla fija de la Tarea 2, exportada para compartirla).

**Interfaces:** ninguna nueva en el producto (la app no gana WebView ni dependencia). Solo pruebas:
`make_big_test_lists.py --entries <n> --out <dir>` escribe listas sintéticas (`d<i>.big.test`) de `phishing` y
`malware`, y `ads`/`trackers` del tamaño de la Tarea 17, compiladas con `korin lists compile` y firmadas con la clave de
prueba; `n = ceil(1.5 × máx(entries de cada tipo en el manifiesto de la release de listas más reciente y en la ejecución
en seco de la Tarea 17))`, anotado en el informe.

- [ ] **Paso 1: Pruebas** (en las **cinco** versiones: 34, 35, 36, 37.0 y 37.2): `listed_domain_is_danger_end_to_end`,
  `shared_text_from_another_app_is_checked` (`am start` con `SEND`), `process_text_from_a_text_field`,
  `qr_screenshot_from_picker_is_read`, `hostile_images_never_crash` (enorme, truncada, no imagen, QR > 4 KiB),
  `checker_makes_no_dns_query` (con el resolvedor de prueba `scripts/e2e_dns_stub.py` del filtro activo: tras comprobar
  un dominio único, el stub no lo ha visto), `nothing_persisted_after_check` (Room, `filesDir`, `cacheDir` y logcat sin
  el dominio), `analyzer_killed_mid_qr_is_unreadable_not_a_crash`, `memory_of_one_check_is_bounded` (pico medido con
  `nativeHeapTakePeakBytes`, anotado).
- [ ] **Paso 2: QR y análisis de archivos en serie (§63.4):** `analyzer_killed_by_qr_next_file_analysis_is_complete`
  (una imagen que mata `:analyzer`, después un archivo de prueba por la cola real: su fila llega a completa con su
  resultado correcto, ninguna fila de archivo se pierde ni queda completa por error: filas de Room antes y después),
  `qr_behind_file_analysis_is_busy_within_bound` (`Busy` en ≤ 6 000 ms), y
  `analyzer_peak_memory_during_qr_decode_is_bounded` (imagen de 20 000 × 20 000 en cabecera y una de 32 MiB: pico de
  PSS de `:analyzer` muestreado con `dumpsys meminfo <pid>` cada 100 ms ≤ **128 MiB** sobre su reposo; anotado por
  versión).
- [ ] **Paso 3: Host frente al lector de Chromium (§63.5.2, R-129):** `HostParityTest.engine_host_equals_chromium_url_parser`:
  en el APK de pruebas, un `WebView` con `loadDataWithBaseURL(null, "<html></html>", …)` y sin red evalúa
  `new URL(x).hostname` (`evaluateJavascript`) para cada `x` de `host_corpus.tsv` más **2 000 mutaciones con semilla
  fija** (inserción de `\`, `@`, `%xx`, `。`, tabulador, salto de línea, mayúsculas, punto final, dígitos `0x`/octales;
  la semilla se imprime); solo `http`/`https`. Se compara con `items[0].host` del informe de `nativeCheckText` cuando el
  motor da un único elemento cuyo `text` es `x` (los demás se cuentan e imprimen, no se comparan); los dos rechazan ⇒
  igual; IPv6 se compara sin corchetes. **0 diferencias.** Una diferencia es **Importante** y va al director con el
  `x`, los dos hosts y la versión; no se arregla en sitio.
- [ ] **Paso 4: Listas de tamaño real (§63.5.3, R-130):** `CheckCostTest.open_and_one_check_with_big_lists_are_bounded`
  (listas de `n` entradas): `check_open` ≤ **2 000 ms**, la comprobación (el plazo de 3 000 ms no incluye la apertura,
  Tarea 10) termina sin `time_limit` y en ≤ **3 000 ms**, apertura + comprobación + cierre ≤ **5 000 ms** (la espera de
  la app), y el pico de memoria nativa (`Debug.getNativeHeapAllocatedSize` muestreado) ≤ **3 × bytes de las listas
  cargadas + 32 MiB**; mediana de 5 repeticiones, cada valor anotado por versión.
  `FilterCostTest.filter_load_with_enlarged_ads_and_trackers_is_bounded`: carga del motor del filtro con `ads` y
  `trackers` del tamaño medido en la Tarea 17 (y `phishing`/`malware` de tamaño `n`): ≤ **5 000 ms** hasta el primer
  `decide` y pico de memoria nativa ≤ **3 × bytes de las listas + 32 MiB**. Una cota superada **no se afloja en sitio**:
  va al director con las cifras.
- [ ] **Paso 5: Ejecutar** en CI (cinco versiones); un rojo se trata con `superpowers:systematic-debugging` antes de
  tocar nada.
- [ ] **Paso 6: Commit** `test(android): link checker end to end, host parity, cost with real-size lists`.

---

### Task 25: Revisión final de seguridad y legal, fuzz largo, tabla del invariante y pendientes

**Spec:** §5 (auditorías), toda; `arquitectura.md` (listas F y R, tabla del invariante); pendientes 5C-02 y R-24.
Skills: `auditoria-seguridad:auditoria-seguridad`, `ingeniero-movil-senior:auditoria-seguridad-movil`,
`doctor-rust-phd:revisar-codigo-rust`, `abogado-digital:despacho-digital`.

**Ficheros:** crear `docs/superpowers/plans/2026-12-19-pendientes-plan-5c.md`, `docs/legal/dictamenes/` (adenda del
abogado), `docs/release-gate.toml`, `docs/android.md` («Comprobaciones manuales pendientes»),
`docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md` (filas 5C-01, 5C-02, CORE-P06, P08, P09, P28 cerradas con
su evidencia), `scripts/test_docs_lists.py`.

- [ ] **Paso 1: Fuzz largo** de los objetivos nuevos (`check_url`, `psl_load`, `check_confusables`, `check_extract`,
  `check_data`, `check_clean`, `check_qr`, `jni_check`) y de `build_sources` y `manifest_verify` con `fuzz_seconds` 600.
- [ ] **Paso 2: Tabla del invariante:** cada sitio que produce un positivo (`Level::NoMatch` en `level_of`,
  `CheckReport.complete`, `CheckReportParser`, `CheckHeading` (una «Precaución» incompleta nunca a secas, §63.2), el
  texto «Sin coincidencias» en `CheckScreen`, `CleanOutcome::Cleaned` y la condición de «Copiar enlace limpio», la
  puerta del vigilante, el suelo por tipo con fuentes retenidas (§63.3), el verde de `lists.yml` con fuentes retenidas,
  `UserContentHost` frente a nunca bloquear (§63.5.1)) → por qué sus entradas son conocidas, actuales, completas y
  verificadas → la prueba que lo fija.
- [ ] **Paso 3: Lectura legal** de todos los textos `check_*`, de las fichas y de `NOTICE`; la pantalla «Licencias»
  muestra las atribuciones nuevas.
- [ ] **Paso 4: Pendientes:** fichero nuevo con una fila por cosa aparcada y su casa; 5C-02 re-comprobado (ninguna fila
  de las tablas de clasificación del 5b nombra el comprobador, o se cierra cada una); `release-gate.toml` gana el
  elemento «la instantánea del APK contiene `shorteners`, `hosting` y `psl`» (abierto hasta la primera publicación
  desde `main`) y el elemento «cada release del APK adjunta el `list-licences.json` y los paquetes de fuente
  (`source-<kind>-<16 hex>.tar.gz`) de las listas copyleft de su instantánea» (§63.1 nota 8); la lista manual del
  móvil: QR de fotos reales, «Compartir» desde WhatsApp, Gmail y el navegador, «Comprobar con EgtKorin» en Chrome y
  en Mensajes. En el informe al titular, en palabras llanas (§63.1 nota 9): «en un móvil real el comprobador dirá "No
  se pudo comprobar del todo" hasta las primeras listas publicadas desde `main` (V1)», y «la lista de webs de Echap
  entra con el Plan (ii)».
- [ ] **Paso 5:** CI en verde en las cinco versiones (34, 35, 36, 37.0, 37.2), o cada rojo juzgado por el director.
- [ ] **Paso 6: Commit** `fix: plan 5c security and legal review findings`.

---

Después de la Tarea 25: revisión final de la rama, una ola de correcciones y re-revisión; el director escribe las
listas F y R (funcionamiento y resistencia) con su evidencia. **Sin menú de ramas ni PR.**

**Orden de ejecución y dependencias.** En serie por defecto: 0 → 0b → 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11 →
12 → 13 → 14 → 15 → 16 → 17 → 18 → 19 → 20 → 21 → 22 → 23 → 24 → 25. **Arranque (§63):** 0, 2, 3, 4 y 5 ya pueden
empezar; 0b en cuanto el director lea esta enmienda (es la base de la Subida 1); 1 y de la 6 en adelante esperan a que
el director lea el diff de esta enmienda. Dos carriles posibles sin ficheros comunes: carril A (motor) 2–10 y después
11–12; carril B 1, 13, 14 (en ese orden; tocan `scripts/`, `data/`, `NOTICE`, `docs/legal/`). Dependencias que el
orden respeta: 0b antes de cualquier otro commit de documentos o del arnés del 5c; 3 antes de 5 y 7; 6 antes de 7–10;
10 antes de 11 (los dos tocan `korin-jni`); 11 antes de 12 y 18 (`build.rs`); 1 (con su Paso 0, la adenda de C0.2)
antes de 13–17 y de **toda** entrada nueva de `data/sources.json`; 13 y 14 antes de 15–17; 15 antes de 16 y 17
(`cross_check_sources.py`); 17 antes de 24 (tamaño de `ads`/`trackers`); 7 antes de 19 (códigos fijos); 10, 11, 14 y 19
antes de 20; 0 antes de 21; 19, 20 y 21 antes de 22; 22 antes de 23; 15 y 23 antes de 24.

## Plan de subidas (§63.6: el menor número de ejecuciones de la matriz)

Push solo lo hace el controlador. Cada subida arranca `core`, `scripts`/listas y `android` (cinco versiones); una
subida que **no** toca `android/`, `core/` ni un activo que la app copia (`data/never-block.txt`, `data/marcas.json`,
`data/parametros-de-rastreo.txt`) cancela por id su ejecución de `android` y lo dice en el registro.

| Subida | Contenido | Matriz | Puerta |
|---|---|---|---|
| 1 | merge de `fin4` (Tarea 0b Paso 1), límite 12 (0b Paso 2), o-3 (0b Pasos 3–7), Tareas 0, 2, 3, 4, 5 (solo motor) | sí (la **primera** del 5c) | **`nonutf8-nd` verde desde la CI en 34 o en 35** (§61.1; un rojo reabre R-108); `core` y `fuzz-smoke` verdes; el resto de filas juzgadas como en el 5b (R-126) |
| 2 | Tareas 1, 6–14 (adenda, motor, JNI, tipos nuevos, lectores, licencia por lista, datos propios) | sí | `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible` y las cinco versiones (o rojos juzgados) |
| 3 | Tareas 15–18 (fuentes y vigilante: `data/sources.json`, `scripts/`, flujos) | no (cancelada por id) si no cambia ningún activo de la app; si Tarea 17 toca `never-block.txt`, sí | `scripts`, `lists.yml --dry-run` verde, flujo semanal manual |
| 4 | Tareas 19–24 (textos, app, QR, pantalla, entradas, emulador) | sí | las cinco versiones con las pruebas de la Tarea 24 (incluidas paridad de host y costes) |
| 5 | Tarea 25 y la ola de correcciones | sí | CI final en las cinco versiones; lista F/R del director |

Una subida solo de documentos entre medias (p. ej. una adenda del abogado suelta) cancela por id su `android`.

## Autorrevisión

- **Cobertura:** §2.1 entradas → T22, T23; §2.2 extracción y 20 → T5, T10; §2.3 lista → T6, T7; señales de engaño →
  T4, T7; QR no enlace → T9; §2.4 niveles, motivos, dominio real → T7, T19, T22; §2.5 límite honesto → T19, T22; §2.6
  analizadores → T7 (`analyzer_contract_…`); §3 no objetivos → restricciones, T22 (sin abrir), T24 (sin red), T21 (sin
  cámara); §4 anti-objetivos → restricciones, T19, T22, T24; §5 seguridad → T2–T10 (motor, fuzz), T21 (imagen), T23
  (entradas), T20/T22/T24 (sin persistencia); §6 fuentes → T1, T11, T14–T17; §7 Rust → T2–T10, Kotlin → T20–T23; §8
  dependencias → T0, T2, T21; §10 confusables → T1, T4; §11 bis.1 → T10, T23; §11 bis.2 → T6; §11 bis.3 → T6, T10,
  T19, T22; §11 bis.4 → T11, T14; §11 bis.5 → T14; §11 bis.6 → T19, T21, T22; §12 → T4 (confusables), T10 (formato),
  T7 (señales), T22 (visual); §13.1 → T1, T11–T17 (menos las tres de O1 y la entrada de Echap `websites`, Plan (ii));
  §13.2 → T18 (con la sustitución de O2); §13.3 → T1; §13.4 → T6, T8, T14, T19, T22. Deuda: 5C-01 → T18; 5C-02 → T25;
  CORE-P06/P08/P09 → T10; CORE-P28 → T11; límite 12 y o-3 (ORD-4405) → T0b. No entra (sin decisión): el dictamen
  opcional de Unit 42 (§13.3) y el punto 2 y 3 de §13.4 (Plan 6/V2 y V3).
- **Dictamen §63:** notas 1–10 y requisitos A–H, cada uno en la tarea que dicen las Notas al director; R-127 → T1
  Paso 0, T15–T17; R-128 → T6, T7, T11, T14, T19; R-129 → T24 Paso 3; R-130 → T10, T24 Paso 4; R-131 → T18.
- **Tipos:** `DomainSet::matches_exact_entry` (T6) en T7; `SignalCode::UserContentHost` (T7) en T19, T20;
  `cross` (T15) en T16, T17; `CheckHeading`/`isCompleteFor` (T20) en T22; `QrRead.Busy`/`QR_QUEUE_WAIT_MS` (T21) en
  T19, T22, T24; `CheckTexts.COPY_CLEAN_ON_CAUTION` (T22, valor del dictamen de T19);
  `CheckLimits`/`ParsedUrl`/`Host` (T2) en T5, T7, T8, T10; `PublicSuffixes` (T3) en T5, T6, T7, T11;
  `skeleton`/`is_mixed_script` (T4) en T7; `CheckLists`/`ListSlot`/`TrackingParams`/`Brand` (T6) en T7–T10;
  `SignalCode`/`IssueCode`/`Level` (T7) en T9, T10, T19; `CleanOutcome` (T8) en T10; `QrSummary` (T9) en T10;
  `nativeCheck*` (T10) en T20; `CAUTION_KINDS` (T11) en T20; `QrRead` (T21) en T22; `CheckResult`/`CheckOutcome`
  (T20) en T22; `SharedInput` (T23) usa `SharedFiles` existente.
- **Puntos de revisión:** cada uno con su prueba en la tarea dueña (T2 y T24, T5, T20, T23/T5, T21, T7/T11).
- **Proporción:** firmas, reglas, valores y nombres de prueba; ningún cuerpo de función.
