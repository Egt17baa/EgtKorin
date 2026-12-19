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
CORE-P05 ya está cerrada). Riesgos: `.superpowers/director/registro-de-riesgos.md` (R-20 a R-24). Quien ejecute una
tarea lee también la sección de la spec y del dictamen que cita.

## Restricciones globales (Global Constraints)

- **Invariante 1 (titular, 2026-12-17), literal:** «Ningún resultado desconocido, antiguo, incompleto o no
  verificable puede convertirse en un resultado de seguridad positivo.» En el comprobador, los positivos son «Sin
  coincidencias», un nivel más bajo, la falta de aviso y «limpio». **«Sin coincidencias» solo sale si** hay al menos un
  enlace o dominio, cada uno pasó por todos los analizadores sin ningún problema (`issues` vacío), estaban cargadas las
  cinco listas (`phishing`, `malware`, `shorteners`, `hosting`, `psl`) y `marcas.json`, las
  listas tienen edad `ListsAgeState.CURRENT` en el momento de mostrarlo, no se llegó a ningún límite y no venció el
  plazo. Cualquier otra cosa es «No se pudo comprobar del todo» (`UNCHECKED`) con su motivo. Un acortador nunca es
  «Sin coincidencias» (es «Precaución»). Un código desconocido en el informe del motor (nivel, gravedad, problema)
  nunca baja el nivel: ver Tarea 20.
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
- **Revisión:** cada prompt de revisión lleva la lista adversarial de `arquitectura.md` (preguntas 0 a 6) y el
  revisor contesta cada una con sí/no y `fichero:línea`. Un informe que afirma un comportamiento lo hace con
  `fichero:línea` y la prueba que lo muestra.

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

## Notas al director (decisiones que este plan toma por defecto o deja en puerta)

1. **Echap `ioc.yaml`:** el 5c toma solo `websites` (lista `malware`). `packages` y `certificates` alimentan el
   antivirus de apps y tocan la seguridad de las víctimas (R-30): casa propuesta, el Plan (ii). Necesita resolución.
2. **C0.2 («resta de dominios populares que ya aplica el canal»):** esa resta no existe en el canal (solo
   `never-block`). NetAPI, ScamSniffer y las secciones `*_firstparty` de AdGuard quedan en puerta (Tareas 16 y 17)
   hasta que se decida: una fuente de popularidad nueva (aprobación del titular), o que el abogado acepte
   `never-block` más los dominios oficiales de `marcas.json` y la medición de cruces.
3. **Textos por fuente frente a listas por tipo:** KFL2 no guarda la fuente de cada entrada, así que «figura como sitio
   comprometido» (NetAPI) o «Riesgo, no malware» (uBlock badware) no se pueden decir por entrada. Por defecto, la
   Tarea 19 redacta un texto por tipo que sea cierto para todas sus fuentes; el abogado lo confirma.
4. **«Siempre con Permitir»** (condición (b) de `shadowwhisperer-urlshortener`) choca con la spec §11 bis.3 (el
   comprobador no bloquea, sin «Permitir»). Por defecto manda la spec.
5. **Vigilante de licencias:** «se detiene la publicación de esa lista» se lee como «se retiene esa fuente» (la lista
   del tipo se publica sin ella, lo que retira sus datos antes). Un fallo de red persistente choca con el
   Invariante 1: se retiene tras 14 días sin una comprobación buena (Tarea 18).
6. **QR en el proceso aislado:** la spec no fija el proceso; el plan decodifica en `:analyzer` (los códecs del sistema
   son código nativo frente a una imagen hostil) y nunca en el proceso de la app.
7. **«Copiar enlace limpio»:** se ofrece solo en enlaces que no son «Peligro» ni «No se pudo comprobar».
8. **Licencia por lista:** va en las notas de la release y en el asset de fuente, no en el manifiesto firmado.
9. **Primera publicación:** hasta que `lists.yml` publique desde `main` los tipos nuevos, la instantánea del APK no
   los trae y el comprobador dirá siempre «No se pudo comprobar del todo». El Plan 6 publica las listas antes de
   compilar la release (elemento nuevo de `release-gate.toml`, Tarea 25).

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
- [ ] **Paso 4: Fuentes sin formato confirmado.** Para NetAPI (`sinkholes=0`), Zscaler `threatlabz/iocs` y jcoscia,
  leer la descarga documentada y anotar URL exacta, formato y si pide cuenta o clave. **Una que pida cuenta, clave o
  registro se para** («necesita decisión del titular»: una clave sería un secreto del canal).
- [ ] **Paso 5: Commit** `chore: plan 5c pre-flight (idna, zxing, picker, unconfirmed source formats)`.

---

### Task 1: Registro legal de las fuentes, excepción de confusables y enmiendas del diseño

**Spec:** §6, §10 (confusables), §13.1, §13.3; dictamen de ampliación §3.1–§3.20, §5, §6, §10 y su decisión; dictamen
de revisión por licencia, fichas `shadowwhisperer-*`, `et-open-phishing`, `wikidata-p856`. Skills:
`abogado-digital:despacho-digital`, `abogado-digital:propiedad-intelectual-ia` (implementa el abogado, opus).

**Ficheros:** `docs/legal/fuentes-de-datos.md` (§1.1, §2, fichas nuevas, ficha `unit42-timely-threat-intel`),
`docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§1, §3.1, §4, §8.4, texto literal del dictamen §3.20),
`NOTICE`, crear `LICENSES/MPL-2.0.txt`, `LICENSES/CC-BY-SA-4.0.txt`, `LICENSES/Unicode-3.0.txt`.

**Interfaces (Produces):** una ficha por id, con el `id` que usará `data/sources.json`: `shadowwhisperer-urlshortener`,
`shadowwhisperer-dynamic`, `shadowwhisperer-free`, `peterdavehello-shorteners`, `publicsuffix-list`, `et-open-phishing`,
`netapi-compromised`, `ublock-badware`, `scamsniffer-domains`, `echap-stalkerware-websites`, `zscaler-iocs`,
`easylist`, `easyprivacy`, `adguard-base-adservers`, `adguard-base-adservers-firstparty`, `adguard-mobile-adservers`,
`adguard-spanish-adservers`, `adguard-spanish-adservers-firstparty`, `adguard-tracking-servers`,
`adguard-tracking-servers-firstparty`, `adguard-mobile-tracking`, `notrack-trackers`, `jcoscia-evasive-ads`,
`perflyst-smarttv`; y `unicode-confusables` (excepción nominativa Unicode-3.0, solo `confusables.txt`). Cada ficha da
URL de descarga exacta, URL y fecha de la licencia, `kind`, atribución literal para `NOTICE`, frase de modificación,
regla de retirada, `attribution_url` cuando el host no es GitHub, y el texto neutro del dictamen.

- [ ] **Paso 1: Fichas.** Pegar las del dictamen de revisión (cuatro) y redactar las del dictamen de ampliación con
  sus condiciones, más las filas del §2. Echap: la ficha de `echap-stalkerware-websites` cubre **solo** `websites`
  (los campos `packages` y `certificates` no entran en el 5c: ver la nota al director).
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
impl DomainSet { pub fn matches_proper_parent(&self, q: &str) -> Option<u8>; }  // only parents with ≥ 2 labels, either kind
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

- [ ] **Paso 1: Pruebas que fallan:** `proper_parent_never_matches_self` (`duckdns.org` no; `x.duckdns.org` sí),
  `danger_uses_filter_rules` (entrada exacta no alcanza subdominios; sufijo sí), `never_block_overrides_like_the_filter`,
  `user_allow_does_not_hide_danger` (sigue `Phishing`, y `allow_depth_for` lo marca), `plain_user_allow_is_not_for_phishing`,
  `brands_reject_short_token`, `brands_reject_unknown_field`, `params_prefix_and_exact`, `unreadable_list_is_missing_not_empty`,
  y las pruebas existentes de `dns_engine` y `filter` sin cambios.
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
    Punycode, MixedScript, ConfusableBrand, BrandInDomain, Shortener, Hosting, ManySubdomains, LongHost,
    QrWifiOpen, QrWifiWeak, QrPremiumNumber }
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
(`hosting.matches_proper_parent`). **Un analizador que necesita una lista ausente añade `ListMissing`/`ListUnreadable`
de esa lista y no calla.** `level_of`: algún `Danger` ⇒ `Danger`; si no, algún `Caution` ⇒ `Caution`; si no, algún
problema ⇒ `Unchecked`; si no, sin elementos ⇒ `Empty`; si no, `NoMatch`. El registrable resaltado es
`psl.registrable(host)`; sin PSL es el host entero y el problema `ListMissing(Psl)`.

- [ ] **Paso 1: Pruebas que fallan:** una por código con su caso mínimo (p. ej. `userinfo_signal_on_at_before_host`,
  `brand_on_foreign_domain` con la marca de prueba `ejemplo` y dominio oficial `ejemplo.test`,
  `brand_official_subdomain_is_silent`, `hosting_only_on_subdomains`, `shortener_is_caution_never_no_match`);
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

- [ ] **Paso 1: Pruebas que fallan:** `phishing_list_hit_is_danger_with_registrable`, `allowed_by_user_keeps_danger`,
  `missing_list_report_is_incomplete_never_nomatch`, `time_limit_marks_remaining_items`,
  `more_than_twenty_is_incomplete`, `text_over_limit_is_limit_error`, `report_json_round_trips_schema` (cada clave del
  esquema, nada más), `qr_wifi_report_has_no_password`, `five_contexts_is_limit`, `close_twice_is_ok`,
  `panic_in_check_becomes_internal_exception` (JVM, `--features jvm-test`),
  `lone_surrogate_text_is_an_error_not_a_panic` (JVM: cadena Java con un sustituto suelto), `allow_over_10000_is_limit`
  (CORE-P09).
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
  hosting=<fichero> --caution-exclude <fichero>`.

**Compatibilidad hacia delante:** un tipo desconocido en un manifiesto firmado no invalida la firma ni el manifiesto:
el motor lo cuenta en `ignored` y la app no lo descarga ni lo instala (nunca cuenta como lista instalada). Las
entradas propias (`data/acortadores.txt`, `data/alojamientos.txt`) entran en su tipo como fuente
`{"name":"EgtKorin (lista propia)","license":"Apache-2.0"}` y tienen preferencia; `data/no-precaucion.txt` (`<tipo>
<dominio>` por línea) quita de `shorteners`/`hosting` lo que una fuente ajena trae por error. Los tipos de
«Precaución» no pasan por la lista de nunca bloquear (no bloquean nada) y **nunca** entran en el `configJson` del
filtro.

- [ ] **Paso 1: Pruebas que fallan:** Rust `manifest_with_unknown_kind_verifies_and_ignores_it`,
  `psl_format_builds_kps1`, `own_shorteners_are_kept_and_excluded_names_dropped`, `caution_kinds_skip_never_block`,
  `csv_comment_rows_are_counted` (CORE-P28: una fila CSV con `#` cuenta en `skipped`); Python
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

**Interfaces (Produces):** formatos de fuente `json-array`, `echap-websites`, `suricata-et`, `hashes-text`, y el que
la Tarea 0 Paso 4 fije para NetAPI si ninguno de los existentes vale (sin crates nuevos).

Reglas: `json-array` = un *array* JSON de cadenas (dominios), nada más (ScamSniffer). `echap-websites` = lectura por
líneas de `ioc.yaml` que toma solo los elementos `- <dominio>` bajo una clave `websites:` y descarta todo campo de
texto libre (no es un analizador YAML general). `suricata-et`: solo `sid` en 2000000–2099999; sin `reference:url`, o
solo hacia `proofpoint.com` o `emergingthreats.net`; `msg` sin `Observed by`, `@`, `h/t`, `compromised` ni
`legitimate`; `updated_at` (`AAAA_MM_DD`) dentro de los 18 meses anteriores a la fecha de compilación (sin fecha ⇒
fuera); y solo dos formas: `dns.query; content:"<n>"; … bsize:<len(n)>;` o `tls.sni; content:"<n>"; … bsize:<len(n)>;`
⇒ entrada exacta, y `dns.query; dotprefix; content:".<n>"; … endswith;` (o `tls.sni`) ⇒ entrada de sufijo; cualquier
otra regla se cuenta en `skipped`. `hashes-text`: una línea aporta un hash solo si, recortada y sin `- `, `* ` ni `,`
finales, es exactamente un token de 64 hexadecimales; una línea que contiene `legit` (sin distinguir mayúsculas) se
descarta.

- [ ] **Paso 1: Pruebas que fallan** con ficheros fabricados: `json_array_rejects_non_strings`,
  `echap_websites_ignores_packages_and_free_text`, `et_rule_out_of_sid_range_is_skipped`,
  `et_third_party_reference_is_skipped`, `et_rule_older_than_18_months_is_skipped`, `et_bsize_rule_is_exact`,
  `et_dotprefix_endswith_rule_is_suffix`, `et_partial_content_is_skipped`, `hashes_text_needs_a_whole_token`,
  `hashes_text_drops_legit_lines`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar** y documentar cada formato.
- [ ] **Paso 4: Verificar** las puertas Rust y scripts; `cd core/fuzz && cargo +nightly check --bins`.
- [ ] **Paso 5: Commit** `feat(cli): json-array, echap-websites, suricata-et and hashes-text source readers`.

---

### Task 13: Licencia por lista compilada y oferta de fuente

**Spec:** §13.1 («sistema de listas con licencia por lista», «oferta de código fuente»); dictamen de ampliación §5,
§6.1–§6.4; decisión 6. Skills: `desarrollo-movil-senior`; `abogado-digital:propiedad-intelectual-ia` revisa.

**Ficheros:** `scripts/{check_notice_covers.py,publish_lists.py,fetch_sources.py,test_data_files.py}`,
`data/sources.json` (campo nuevo), `.github/workflows/lists.yml`, `docs/formats.md` («sources.json», «Publicación»);
pruebas `scripts/test_check_notice_covers.py`, `scripts/test_publish_lists.py`, `scripts/test_fetch_sources.py`,
`scripts/test_data_files.py`.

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
tiene su asset, y el paso «Echap in both lists» admite **expresamente** `echap-stalkerware-websites` (cuenta exacta).

- [ ] **Paso 1: Pruebas que fallan:** `non_github_source_without_attribution_url_fails`,
  `cc_by_sa_3_is_rejected`, `nc_and_nd_are_rejected`, `output_licence_table` (cada fila del §5),
  `mpl_outside_psl_is_an_error`, `copyleft_list_gets_source_bundle`, `source_bundle_is_reproducible` (dos llamadas,
  mismos bytes), `release_body_names_each_list_licence`, `stale_source_assets_are_removed`,
  `psl_source_url_is_exactly_publicsuffix_org`.
- [ ] **Paso 2: Verlas fallar:** `python3 -m unittest discover -s scripts`.
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** `python3 -m unittest discover -s scripts` y, en CI, una ejecución de `lists.yml` en modo
  de prueba (`--dry-run`).
- [ ] **Paso 5: Commit** `feat(lists): per-list output licence and corresponding source assets`.

---

### Task 14: Datos propios del comprobador

**Spec:** §11 bis.4, §11 bis.5, §13.4 (lista propia de parámetros); fichas de la Tarea 1 (método). Skills:
`desarrollo-movil-senior`; investigación con herramientas web (opus); el abogado lee el resultado.

**Ficheros:** crear `data/marcas.json`, `data/acortadores.txt`, `data/alojamientos.txt`, `data/no-precaucion.txt`,
`data/parametros-de-rastreo.txt`; `scripts/check_spdx_headers.py` (`EXCEPTIONS`: `Apache-2.0` para los cuatro de
texto; `marcas.json` no admite cabecera y su licencia va en `NOTICE` y en el registro), `scripts/test_data_files.py`,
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

- [ ] **Paso 1: Pruebas que fallan** (`test_data_files.py`): `brands_validate_with_core_rules` (mismas reglas que
  `parse_brands`), `every_brand_entry_has_a_checked_source`, `no_brand_domain_is_in_a_bundled_danger_list`,
  `own_lists_are_normalised_domains`, `params_have_vendor_sources`, `own_data_has_apache_header`.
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

**Ficheros:** `data/sources.json`, `NOTICE` (si la Tarea 1 no lo dejó completo), `scripts/test_data_files.py`.

**Interfaces:**
- Consumes: tipos y formatos de T11–T12, `attribution_url` y licencias de T13, datos propios de T14.
- Produces: seis entradas nuevas en `data/sources.json`: tres `domains` de ShadowWhisperer (`shorteners`, `hosting`,
  `hosting`), `peterdavehello-shorteners` (`shorteners`, `CC-BY-SA-4.0`), `publicsuffix-list` (`psl`, `MPL-2.0`,
  `max_bytes` 1 MiB) y `et-open-phishing` (`phishing`, `suricata-et`, `BSD-3-Clause`), cada una con `min_entries` y
  `max_skipped_ratio` medidos.

- [ ] **Paso 1: Prueba que falla:** `checker_sources_present_with_fichas` (cada id tiene su ficha y su `legal`), y que
  `shorteners`/`hosting`/`psl` no tienen fuentes de otro tipo.
- [ ] **Paso 2: Ejecutar `korin build` en local** sobre las descargas reales (scratchpad) y anotar `entries`/`skipped`
  por fuente. Para ET: la lista de dominios con su `sid` va al abogado (condición (i)) y se mide el solapamiento con
  las otras fuentes de phishing; la fuente no se añade hasta su visto bueno.
- [ ] **Paso 3: Añadir** las entradas.
- [ ] **Paso 4: Verificar** scripts y, en CI, `lists.yml` en modo de prueba con las 23 fuentes: verde, licencias por
  lista correctas y asset de fuente de `shorteners` (CC-BY-SA) y `psl` (MPL).
- [ ] **Paso 5: Commit** `feat(lists): shortener, hosting, public suffix and ET phishing sources`.

---

### Task 16: Fuentes de amenazas

**Spec:** §13.1; fichas `netapi-compromised`, `ublock-badware`, `scamsniffer-domains`, `echap-stalkerware-websites`,
`zscaler-iocs`. Skills: `desarrollo-movil-senior`; abogado para la primera salida de Zscaler.

**Ficheros:** `data/sources.json`, `.github/workflows/lists.yml` (paso Echap), `scripts/test_data_files.py`.

**Interfaces (Produces):** `netapi-compromised` (`malware`), `ublock-badware` (`malware`, `adblock`, solo `||dominio^`
sin `$`; su texto de «Riesgo» depende de la nota al director sobre textos por tipo), `scamsniffer-domains` (`phishing`, `json-array`), `echap-stalkerware-websites` (`malware`,
`echap-websites`; sigue la puerta de seguridad de víctimas de Echap: no se publica desde `main` mientras esté
abierta), `zscaler-iocs` (`hashes`, `hashes-text`, archivo `zip` con `members` limitados a los ficheros de campaña que
fija la ficha).

- [ ] **Paso 1: Puerta.** Si el director no ha resuelto C0.2 («resta de dominios populares», que hoy no existe en el
  canal; ver la nota al director), `netapi-compromised` y `scamsniffer-domains` **no entran**; las otras tres siguen.
  Si NetAPI pide cuenta o clave (Tarea 0), tampoco entra.
- [ ] **Paso 2: Prueba que falla:** `threat_sources_present_with_fichas`; `echap_sources_counted_exactly`.
- [ ] **Paso 3: Medir** (`korin build` local): `entries`/`skipped`, cruce con `never-block` y con los dominios oficiales
  de `data/marcas.json` (un cruce no vacío se lleva al director antes de seguir). Zscaler: el abogado lee la lista de
  hashes extraída con el fichero de origen de cada uno.
- [ ] **Paso 4: Añadir** las entradas; verificar scripts y `lists.yml` en modo de prueba (asset de fuente de
  `phishing` y `malware` en GPL).
- [ ] **Paso 5: Commit** `feat(lists): badware, scam, compromised-site, Echap website and Zscaler sources`.

---

### Task 17: Fuentes de anuncios y rastreo

**Spec:** §13.1; fichas `easylist`, `easyprivacy`, las ocho `adguard-*`, `notrack-trackers`, `jcoscia-evasive-ads`,
`perflyst-smarttv`. Skills: `desarrollo-movil-senior`.

**Ficheros:** `data/sources.json`, `data/never-block.txt` (solo si la medición lo exige), `scripts/test_data_files.py`.

**Interfaces (Produces):** EasyList (`ads`) y EasyPrivacy (`trackers`) con `adblock` (descarta toda regla con `$`,
ruta o `@@`), las ocho secciones AdGuard del dictamen §3.20 con su tipo, `notrack-trackers` (`trackers`, `domains`:
el comentario `#Empresa` se descarta por la regla existente), `jcoscia-evasive-ads` (`ads`), `perflyst-smarttv`
(`trackers`).

- [ ] **Paso 1: Puerta.** Las secciones `*_firstparty` de AdGuard dependen de la misma resolución de C0.2 que la
  Tarea 16.
- [ ] **Paso 2: Prueba que falla:** `ads_tracker_sources_present_with_fichas`; `adguard_only_the_eight_sections`.
- [ ] **Paso 3: Medir** y revisar que SmartTV no bloquea actualizaciones de firmware (lo que lo haga va a
  `never-block.txt` con su motivo).
- [ ] **Paso 4: Añadir** las entradas; `lists.yml` en modo de prueba, verde, con `ads` y `trackers` en GPL-3.0-only y
  su asset de fuente.
- [ ] **Paso 5: Commit** `feat(lists): EasyList, EasyPrivacy, AdGuard server sections, NoTrack, jcoscia and SmartTV`.

---

### Task 18: Vigilante de licencias de las fuentes

**Spec:** §13.2; pendiente 5C-01; riesgo R-20. Skills: `desarrollo-movil-senior` (CI); el abogado aprueba las huellas
iniciales.

**Ficheros:** crear `scripts/licence_watch.py`, `scripts/test_licence_watch.py`, `docs/legal/huellas-de-licencias.json`,
`.github/workflows/licence-watch.yml`; `.github/workflows/lists.yml` (paso de puerta), `scripts/fetch_sources.py` y
`core/crates/korin-cli/src/build.rs` (`--hold <id>`), `scripts/publish_lists.py` (asset `licence-check.json`),
`docs/legal/fuentes-de-datos.md` (sección del vigilante), `README.md` (cómo recibir los avisos).

**Interfaces (Produces):**
```python
def fingerprint(doc: bytes, extract: str | dict) -> str          # "whole" or {"start": "...", "end": "..."}
def check(sources, prints, fetch, today, last_verified) -> Report  # changed, missing, unreachable, held
```
`huellas-de-licencias.json`: `{"version":1,"sources":{"<id>":[{"url":…,"extract":"whole"|{"start":…,"end":…},
"sha256":…,"approved":"AAAA-MM-DD","by":"<dictamen>"}]}}`; toda fuente de `data/sources.json` tiene al menos una huella
(prueba). Semanal (`schedule` y `workflow_dispatch`): una huella cambiada o un documento desaparecido (404/410) ⇒ job
rojo y una incidencia abierta o actualizada (`gh`, `issues: write` solo en ese job, acciones fijadas por SHA). En
`lists.yml`, cada día, antes de compilar: una fuente cambiada o desaparecida se **retiene** (`--hold`) y su incidencia
queda abierta hasta que el abogado aprueba la huella nueva en un commit. Un fallo de red tras tres intentos no cuenta
como cambio mientras la última comprobación buena de esa fuente (`licence-check.json` del release anterior) tenga
**≤ 14 días**; después, la fuente se retiene (Invariante 1: nada sin verificar queda verde para siempre).

- [ ] **Paso 1: Pruebas que fallan** con un servidor local (`127.0.0.1`, como `test_fetch_sources.py`):
  `changed_licence_turns_red_and_holds_source` (la autoprueba de R-20), `gone_document_is_a_change`,
  `network_failure_within_14_days_is_a_warning`, `network_failure_after_14_days_holds`,
  `section_extract_ignores_rest_of_readme`, `every_source_has_a_fingerprint`, `held_source_is_not_built`.
- [ ] **Paso 2: Verlas fallar.**
- [ ] **Paso 3: Implementar**; huellas iniciales de las fuentes existentes y nuevas, aprobadas por el abogado.
- [ ] **Paso 4: Verificar** scripts; una ejecución manual del flujo semanal en CI.
- [ ] **Paso 5: Commit** `ci: weekly licence watch with fail-closed holds on the lists build`.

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

- [ ] **Paso 1: Prueba que falla:** `CheckStringsTest`: `check_strings_never_accuse_or_reassure` (expresión de las
  Restricciones globales; solo `check_copy_clean_link` exenta), `every_code_has_a_text` (contra las listas de códigos
  del motor, copiadas en la prueba desde `docs/formats.md`), `every_check_string_in_both_languages`,
  `honest_limit_present`.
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
```
Cada llamada abre un contexto con las listas, la lista de permitidos y los activos **de ese momento**, comprueba y lo
cierra en `finally` (nada se reutiliza entre comprobaciones). En `Dispatchers.Default`, con espera de 3 000 + 2 000 ms.
`CheckReportParser`, que nunca confía en el informe: nivel desconocido, gravedad desconocida, JSON que no se lee ⇒
`UNCHECKED`; un `code` de señal desconocido con gravedad conocida se conserva (texto genérico de su gravedad); un
problema desconocido cuenta como problema; edad de listas distinta de `CURRENT` ⇒ problema `lists_old` y `NO_MATCH`
pasa a `UNCHECKED` (los niveles `DANGER`/`CAUTION` se mantienen). El texto nunca va a un log.

- [ ] **Paso 1: Pruebas que fallan:** `snapshot_without_caution_kinds_is_never_no_match` (Punto de revisión 3),
  `stale_lists_turn_no_match_into_unchecked`, `clock_skewed_lists_are_not_current`, `unknown_level_is_unchecked`,
  `unknown_severity_is_unchecked`, `unknown_signal_keeps_level`, `malformed_json_is_unchecked`,
  `context_is_closed_even_when_check_throws`, `lists_changed_between_checks_are_used` (segunda comprobación con otra
  generación ve la lista nueva), `works_with_antiphishing_switched_off`, `check_never_logs_input` (Robolectric
  `ShadowLog`: ninguna entrada contiene la marca del texto), `over_65536_bytes_is_refused_before_native`.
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
imágenes fabricadas con ZXing `QRCodeWriter`, `@GraphicsMode(NATIVE)`), `…/check/QrReaderTest.kt`.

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
}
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

- [ ] **Paso 1: Pruebas que fallan:** `screenshot_qr_is_read`, `inverted_qr_screenshot_is_read`,
  `two_qr_codes_are_reported_not_guessed`, `huge_dimensions_are_downscaled_not_oom` (cabecera de 20 000 × 20 000),
  `truncated_png_is_unreadable`, `not_an_image_is_unreadable`, `file_over_32_mib_is_too_large`,
  `payload_over_4096_bytes_is_too_large`, `reply_parser_rejects_unknown_status_and_bad_utf8`,
  `analyzer_unavailable_never_decodes_in_app`, `own_provider_uri_is_refused`.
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
  `SavedStateHandle`).

Entrada: un botón «Comprobar enlace, mensaje o QR» en Inicio, junto al módulo Antiphishing (el módulo es un
interruptor; la pantalla es una ruta propia). Pantalla: campo de texto (≤ 65 536 bytes), «Pegar» (lee el portapapeles
solo con ese toque), «Elegir imagen con QR» (`PickVisualMedia(ImageOnly)`), resultado con nivel, motivos, **dominio
registrable resaltado en ASCII** y su forma Unicode al lado si difiere, límite honesto siempre visible, «Tú permitiste
este dominio en el filtro» cuando toca, cauce de rectificación en «Peligro», «Análisis parcial» con sus motivos cuando
`complete` es falso, consejos de foto si el QR no se lee. «Copiar enlace limpio» solo en enlaces `cleaned` cuyo nivel
no es `DANGER` ni `UNCHECKED` (ver nota al director). Nunca un botón «Abrir enlace» ni un texto pulsable con el enlace
analizado.

- [ ] **Paso 1: Pruebas que fallan** (Robolectric/Compose): `danger_shows_list_wording_and_rectify`,
  `no_match_always_shows_honest_limit`, `unchecked_names_its_reasons`, `registrable_is_highlighted_in_ascii`,
  `no_open_link_action_anywhere` (ningún nodo con acción de clic contiene el texto analizado salvo el campo),
  `copy_clean_hidden_on_danger_and_unchecked`, `copy_clean_marks_clip_sensitive`, `paste_reads_clipboard_only_on_tap`,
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

**Spec:** §4, §5, §11 bis.3; riesgos R-22 (cero red) y R-23. Skills: `desarrollo-movil-senior`,
`android-qa-libre:probar-android`.

**Ficheros:** crear `android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/check/{CheckEndToEndTest.kt,
QrEndToEndTest.kt}`, una carpeta de listas de prueba firmadas con la clave de prueba (como la de los emuladores del
5b, por `-PlistsSnapshotDir`) con `phishing-ejemplo.test` y los tres tipos nuevos; `.github/workflows/android.yml` si
hay que pasarla.

**Interfaces:** ninguna nueva.

- [ ] **Paso 1: Pruebas** (en los tres emuladores obligatorios): `listed_domain_is_danger_end_to_end`,
  `shared_text_from_another_app_is_checked` (`am start` con `SEND`), `process_text_from_a_text_field`,
  `qr_screenshot_from_picker_is_read`, `hostile_images_never_crash` (enorme, truncada, no imagen, QR > 4 KiB),
  `checker_makes_no_dns_query` (con el resolvedor de prueba `scripts/e2e_dns_stub.py` del filtro activo: tras comprobar
  un dominio único, el stub no lo ha visto), `nothing_persisted_after_check` (Room, `filesDir`, `cacheDir` y logcat sin
  el dominio), `analyzer_killed_mid_qr_is_unreadable_not_a_crash`, `memory_of_one_check_is_bounded` (pico medido con
  `nativeHeapTakePeakBytes`, anotado).
- [ ] **Paso 2: Ejecutar** en CI; un rojo se trata con `superpowers:systematic-debugging` antes de tocar nada.
- [ ] **Paso 3: Commit** `test(android): link checker end to end on the emulators`.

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
  `CheckReport.complete`, `CheckReportParser`, el texto «Sin coincidencias» en `CheckScreen`, `CleanOutcome::Cleaned`, la
  puerta del vigilante, el verde de `lists.yml` con fuentes retenidas) → por qué sus entradas son conocidas, actuales,
  completas y verificadas → la prueba que lo fija.
- [ ] **Paso 3: Lectura legal** de todos los textos `check_*`, de las fichas y de `NOTICE`; la pantalla «Licencias»
  muestra las atribuciones nuevas.
- [ ] **Paso 4: Pendientes:** fichero nuevo con una fila por cosa aparcada y su casa; 5C-02 re-comprobado (ninguna fila
  de las tablas de clasificación del 5b nombra el comprobador, o se cierra cada una); `release-gate.toml` gana el
  elemento «la instantánea del APK contiene `shorteners`, `hosting` y `psl`» (abierto hasta la primera publicación
  desde `main`); la lista manual del móvil: QR de fotos reales, «Compartir» desde WhatsApp, Gmail y el navegador,
  «Comprobar con EgtKorin» en Chrome y en Mensajes.
- [ ] **Paso 5:** CI en verde.
- [ ] **Paso 6: Commit** `fix: plan 5c security and legal review findings`.

---

Después de la Tarea 25: revisión final de la rama, una ola de correcciones y re-revisión; el director escribe las
listas F y R (funcionamiento y resistencia) con su evidencia. **Sin menú de ramas ni PR.**

**Orden de ejecución y dependencias.** En serie por defecto: 0 → 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11 → 12 →
13 → 14 → 15 → 16 → 17 → 18 → 19 → 20 → 21 → 22 → 23 → 24 → 25. Dos carriles posibles sin ficheros comunes: carril A
(motor) 2–10 y después 11–12; carril B 1, 13, 14 (en ese orden; tocan `scripts/`, `data/`, `NOTICE`, `docs/legal/`).
Dependencias que el orden respeta: 3 antes de 5 y 7; 6 antes de 7–10; 10 antes de 11 (los dos tocan `korin-jni`);
11 antes de 12 y 18 (`build.rs`); 1 antes de 13–17 (fichas); 13 y 14 antes de 15–17; 7 antes de 19 (códigos fijos);
10, 11, 14 y 19 antes de 20; 0 antes de 21; 19, 20 y 21 antes de 22; 22 antes de 23; 15 y 23 antes de 24.

## Autorrevisión

- **Cobertura:** §2.1 entradas → T22, T23; §2.2 extracción y 20 → T5, T10; §2.3 lista → T6, T7; señales de engaño →
  T4, T7; QR no enlace → T9; §2.4 niveles, motivos, dominio real → T7, T19, T22; §2.5 límite honesto → T19, T22; §2.6
  analizadores → T7 (`analyzer_contract_…`); §3 no objetivos → restricciones, T22 (sin abrir), T24 (sin red), T21 (sin
  cámara); §4 anti-objetivos → restricciones, T19, T22, T24; §5 seguridad → T2–T10 (motor, fuzz), T21 (imagen), T23
  (entradas), T20/T22/T24 (sin persistencia); §6 fuentes → T1, T11, T14–T17; §7 Rust → T2–T10, Kotlin → T20–T23; §8
  dependencias → T0, T2, T21; §10 confusables → T1, T4; §11 bis.1 → T10, T23; §11 bis.2 → T6; §11 bis.3 → T6, T10,
  T19, T22; §11 bis.4 → T11, T14; §11 bis.5 → T14; §11 bis.6 → T19, T21, T22; §12 → T4 (confusables), T10 (formato),
  T7 (señales), T22 (visual); §13.1 → T1, T11–T17; §13.2 → T18; §13.3 → T1; §13.4 → T6, T8, T14, T19, T22. Deuda:
  5C-01 → T18; 5C-02 → T25; CORE-P06/P08/P09 → T10; CORE-P28 → T11. No entra (sin decisión): el dictamen opcional de
  Unit 42 (§13.3) y el punto 2 y 3 de §13.4 (Plan 6/V2 y V3).
- **Tipos:** `CheckLimits`/`ParsedUrl`/`Host` (T2) en T5, T7, T8, T10; `PublicSuffixes` (T3) en T5, T6, T7, T11;
  `skeleton`/`is_mixed_script` (T4) en T7; `CheckLists`/`ListSlot`/`TrackingParams`/`Brand` (T6) en T7–T10;
  `SignalCode`/`IssueCode`/`Level` (T7) en T9, T10, T19; `CleanOutcome` (T8) en T10; `QrSummary` (T9) en T10;
  `nativeCheck*` (T10) en T20; `CAUTION_KINDS` (T11) en T20; `QrRead` (T21) en T22; `CheckResult`/`CheckOutcome`
  (T20) en T22; `SharedInput` (T23) usa `SharedFiles` existente.
- **Puntos de revisión:** cada uno con su prueba en la tarea dueña (T2, T5, T20, T23/T5, T21).
- **Proporción:** firmas, reglas, valores y nombres de prueba; ningún cuerpo de función.
