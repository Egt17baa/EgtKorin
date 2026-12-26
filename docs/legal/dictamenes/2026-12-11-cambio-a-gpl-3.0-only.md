<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Cambio de licencia del proyecto de Apache-2.0 a GPL-3.0-only

- **Emisor:** abogado digital del proyecto. Es un borrador profesional y no sustituye la firma de un
  abogado colegiado.
- **Fecha de referencia del análisis y de todas las consultas:** 2026-12-11. Código revisado: `bcb89e1`
  (rama `claude/android-antimalware-app-mzchz4`); `main` público en `5fb3eb0` (2026-12-06).
- **Destinatario:** Egt17baa, titular de EgtKorin (app Android gratuita y sin ánimo de lucro; repositorio
  público `Egt17baa/EgtKorin`; APK firmada en GitHub Releases, sin Google Play).
- **Decisión del titular que se analiza:** cambiar la licencia del proyecto de Apache-2.0 a **GPL-3.0-only**
  y actualizar todo lo afectado.
- **Orden permanente del titular:** «no quiero que me demanden». Ante la duda, se rechaza.
- **Antecedentes:** `LICENSE`, `NOTICE`, `README.md`, `data/sources.json`, `docs/legal/fuentes-de-datos.md`,
  `docs/legal/firmas-de-rastreadores.md`, los siete dictámenes de `docs/legal/dictamenes/` (2026-12-06 a
  2026-12-11), §1, §4, §5 y §10 de `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`,
  `core/deny.toml`, `core/fuzz/deny.toml`, `scripts/check_direct_licenses.py`, `.github/workflows/*.yml`, la
  pantalla «Licencias» (`android/app/src/main/.../ui/settings/`) y la tarea `copyNotice` de
  `android/app/build.gradle.kts`.

## 1. Conclusión

**Favorable con condiciones.** El titular puede cambiar la licencia él solo, y todo lo que hoy se distribuye
es compatible con GPL-3.0-only. Pero el cambio no se reduce a sustituir `LICENSE`: la GPLv3 pide que la APK
lleve el texto de la licencia y los «Avisos legales apropiados», y que cada APK publicada indique dónde está su
código fuente. Además, hay que tocar `cargo-deny`, que hoy rechazaría las crates propias con la licencia nueva.

| Cuestión | Respuesta |
|---|---|
| ¿Puede el titular cambiar la licencia solo? | **Sí.** No hay contribuciones de terceros. Lo generado por Claude es del titular, o no es de nadie (§4.1) |
| ¿Qué pasa con lo ya publicado con Apache-2.0? | **Sigue con Apache-2.0 para siempre** (concesión «irrevocable», §2 de Apache-2.0). No se puede retirar. No hay ninguna APK publicada todavía, solo la release de listas `lists-current` (§4.2) |
| Dependencias Rust y Gradle que llegan a la APK | **Todas compatibles** (MIT, Apache-2.0, BSD-3, Zlib, Unicode-3.0, CC0/Unlicense en disyunción) (§4.3) |
| Herramientas de prueba y compilación (JUnit EPL-1.0, libfuzzer-sys NCSA, JNA, r-efi) | **Sin problema.** No se distribuyen. NCSA, además, es compatible (§4.3) |
| Fuentes de datos de `data/sources.json` | **Todas siguen siendo aptas.** Son ficheros separados («agregado», §5 de la GPLv3). CERT Polska y CC-BY-4.0, además, son compatibles. `norwegianlist` (Dandelicence) sigue sin distribuirse (§4.4) |
| Datos propios (`data/`) | **Recomiendo que sigan con Apache-2.0** (opción A, §4.5). Es una decisión del titular |
| Cambios obligatorios | `LICENSE`, cabeceras SPDX, `Cargo.toml`, `deny.toml`, `NOTICE`, `README.md`, la pantalla «Licencias» con el texto de la GPL, las notas de la release con el código fuente, y notas fechadas en el diseño y en el plan 5b (§5) |
| Hallazgo previo (no lo causa la GPL) | La APK no lleva hoy el texto de Apache-2.0 ni los avisos MIT, BSD-3 y Unicode de sus librerías. Al sustituir `LICENSE` por la GPL, el texto de Apache-2.0 desaparecería del todo. **Hay que corregirlo antes de la primera APK publicada** (§4.8) |
| Nueva política de datos | Se pueden admitir también CC-BY-SA-4.0, GPL-3.0, LGPL y MPL-2.0, con condiciones. Siguen fuera GPL-2.0-only, AGPL, ODbL, NC, ND, CC-BY-SA-3.0 o anteriores, y las condiciones de uso restrictivas (§6) |

## 2. Hechos verificados

1. **Licencia actual.** `LICENSE` contiene Apache-2.0 (201 líneas). La creó el titular en el *commit*
   inicial `0349999` (2026-12-04). `NOTICE` empieza con «Copyright 2026 EgtKorin contributors / Licensed under
   the Apache License, Version 2.0». `core/Cargo.toml` tiene `license = "Apache-2.0"` (heredado por
   `korin-core`, `korin-cli` y `korin-jni` con `license.workspace = true`), y `core/fuzz/Cargo.toml` tiene
   `license = "Apache-2.0"`. La API de GitHub muestra el repositorio como `public`, con licencia `Apache-2.0`,
   **0 forks** y rama por defecto `main`.
2. **Cabeceras SPDX.** Hay **473 ficheros** con `SPDX-License-Identifier: Apache-2.0` en sus tres primeras
   líneas: `.github` 6, `android` 341, `core` 94, `scripts` 31 y `data` 1 (`data/hashes-allow.txt`). Además,
   la cadena aparece en: `android/gradlew` (línea 18) y `android/gradlew.bat` (línea 16), que son ficheros
   **de Gradle** («Copyright 2015 the original author or authors»); el texto que genera
   `scripts/fetch_snapshot.py:170` (cabecera de `android/lists-snapshot.lock`); la aserción de
   `scripts/test_data_files.py:326`; y documentos de planes y reglas ya cerrados
   (`docs/superpowers/handoff/sdd-plan-3|4/*-rules.md`, `docs/superpowers/plans/2026-12-04-plan-1-nucleo-rust.md`).
3. **Autoría.** Según `git log` a fecha de hoy, hay 462 *commits* de «Claude &lt;noreply@anthropic.com&gt;»
   (el encargo hablaba de 454; la cifra ha crecido con los *commits* de hoy) y 4 de «Egt17baa»: el *commit*
   inicial y las tres fusiones de las PR #1 a #3, abiertas y fusionadas por Egt17baa. La API de
   colaboradores de GitHub da `claude` 128 y `Egt17baa` 4 en `main`. **No hay ningún tercero**: ni *commits*,
   ni PR, ni *forks*.
4. **Publicaciones.** Solo existe la release `lists-current` (2026-12-04), con listas `.kfl`/`.khs`,
   `manifest.json`, `manifest.sig` y `NOTICE.txt`. **No hay ninguna etiqueta `v*` ni APK publicada.** La APK
   «prueba» se sube como artefacto de Actions (`android.yml`, job `prueba`), con `versionName`
   `0.0.0-prueba.<sha>`.
5. **APK.** `copyNotice` copia `NOTICE` a los *assets*, y la CI lo compara byte a byte (`android.yml`,
   líneas 358 y 1224). La pantalla «Licencias» (`LicensesScreen.kt`, `Notice.kt`) muestra `NOTICE` por
   secciones. **No se copia `LICENSE` a la APK**, ni ningún texto completo de Apache-2.0 o MIT.
6. **Dependencias Rust que llegan a la `.so`** (`cargo tree -p korin-jni --target aarch64-linux-android -e
   normal`): todas son MIT, Apache-2.0 o una disyunción que las incluye, salvo `zlib-rs` (Zlib) y
   `unicode-ident` («(MIT OR Apache-2.0) AND Unicode-3.0»). Entre las disyunciones están
   `constant_time_eq` (CC0-1.0 OR MIT-0 OR Apache-2.0), `memchr` (Unlicense OR MIT) y `rustix`/`linux-raw-sys`
   (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT). Las *proc-macros* (`serde_derive`, `thiserror-impl`,
   `jni-macros`, `zeroize_derive`; MIT/Apache) solo se ejecutan al compilar. En el `Cargo.lock` completo
   aparecen también `r-efi` (MIT OR Apache-2.0 OR LGPL-2.1-or-later; solo para UEFI, vía `getrandom` y
   `tempfile` de `proptest`), `borsh-derive` (Apache-2.0), `nix`, `winnow` y `cfg_aliases` (MIT). Ninguna de
   ellas entra en la `.so` de Android.
7. **Workspace de *fuzzing*** (`core/fuzz`, `publish = false`, solo en la CI): `libfuzzer-sys`
   («(MIT OR Apache-2.0) AND NCSA»; excepción nominativa del 2026-12-08). Depende por ruta de `korin-core` y
   `korin-jni`.
8. **Gradle (APK de release):** AndroidX/Compose, Kotlin stdlib y coroutines, Guava (`listenablefuture`),
   JSpecify, Haze, Room, DataStore, WorkManager, Okio y atomicfu, todos Apache-2.0, y el *runtime lite* de
   Protocol Buffers (BSD-3-Clause), según `NOTICE` y `docs/android.md`. La puerta `licensee`
   (`build.gradle.kts:640`) admite solo licencias permisivas. **Solo en pruebas:** JUnit 4 (EPL-1.0). **Solo al
   compilar:** JNA (LGPL-2.1-or-later OR Apache-2.0, usada bajo Apache), ktlint, detekt, KSP y el
   compilador de Room. No he ejecutado `:app:licensee` (escribiría en `app/build`); me baso en `NOTICE`, que
   dice haberse generado con esa tarea.
9. **El motor exige la licencia de los datos propios.** `korin-core/src/scan/trackers.rs:107` rechaza un
   `trackers.json` cuyo `license` no sea exactamente `"Apache-2.0"`. `korin-cli/src/build.rs:23` fija
   `OWN_LICENSE = "Apache-2.0"` para las listas propias del manifiesto, y unos cuarenta *tests* y *fixtures*
   repiten `"license":"Apache-2.0"`. `docs/formats.md:390` dice que es «la licencia del proyecto». El cliente
   Android **no** valida la licencia de las fuentes del manifiesto: solo la muestra (`BundledLists.kt:197`).
10. **Datos propios:** `data/lists/ads.txt`, `data/lists/trackers.txt` y `data/never-block.txt` dicen
    «License: Apache-2.0 (see LICENSE)». `data/hashes-allow.txt` tiene cabecera SPDX Apache-2.0, y lo
    comprueba `test_data_files.py`. `data/trackers.json` tiene `"license": "Apache-2.0"`.

## 3. Normativa y fuentes primarias (todas consultadas el 2026-12-11)

- **GPLv3**, texto oficial: <https://www.gnu.org/licenses/gpl-3.0.txt> (674 líneas; SHA-256
  `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`). He usado §0 («Appropriate Legal
  Notices»), §1 («Corresponding Source», «System Libraries»), §2, §4, §5(d), el último párrafo de §5
  («aggregate»), §6(d), §7, §14 y §15 a §17.
- **Lista de licencias de la FSF:** <https://www.gnu.org/licenses/license-list.html>. Entradas: Apache 2.0
  («compatible with version 3 of the GNU GPL… not compatible with GPL version 2»), Expat, ISC, Modified BSD,
  FreeBSD, License of ZLib, NCSA, Unicode («compatible with all versions of the GPL»), Unlicense, CC0, Zero-clause
  BSD, CPL y EPL 1.0/2.0 (incompatibles), LGPLv2.1 y LGPLv3 (compatibles con GPLv3), MPL-2.0 (compatible vía
  §3.3), AGPLv3 (no convertible, pero combinable por módulos), GPLv2 («not compatible with GPLv3»), ODbL
  («incompatible with the GNU GPL»), CC BY 4.0 («compatible with all versions of the GNU GPL»), CC BY-SA 4.0
  («one-way compatible with the GNU GPL version 3»), CC BY-NC y CC BY-ND.
- **GPL FAQ:** <https://www.gnu.org/licenses/gpl-faq.html>, entradas `#DeveloperViolate`,
  `#ReleaseUnderGPLAndNF`, `#CanDeveloperThirdParty`, `#MereAggregation`, `#SourceAndBinaryOnDifferentSites`,
  `#NoticeInSourceFile`, `#LicenseCopyOnly`, `#v3InternationalDisclaimers`, `#v2v3Compatibility` y
  `#AssignCopyright`.
- **Apache Software Foundation:** <https://www.apache.org/licenses/GPL-compatibility.html> («Apache 2 software
  can therefore be included in GPLv3 projects»).
- **Creative Commons:**
  <https://creativecommons.org/share-your-work/licensing-considerations/compatible-licenses/> (GPLv3 se
  declaró «BY-SA–Compatible License» para la 4.0 el 8 de octubre de 2015; solo en una dirección; la BY-SA 3.0
  no tiene ninguna licencia ajena compatible) y
  <https://wiki.creativecommons.org/wiki/ShareAlike_compatibility:_GPLv3> (quien aplique la GPLv3 a una
  adaptación BY-SA debe poder ofrecer la fuente; atribución y marcado).
- **SPDX License List 3.29.0** (<https://spdx.org/licenses/licenses.json>): `GPL-3.0-only` vigente; `GPL-3.0`
  obsoleto. No hay que usar `GPL-3.0` a secas.
- **Texto de Apache-2.0** en el `LICENSE` actual: §2 (concesión «perpetual… irrevocable»), §4(a) (dar copia
  de la licencia) y §4(d) (`NOTICE`).
- **Condiciones de Anthropic:** Consumer Terms (vigentes desde el 8 de octubre de 2025),
  <https://www.anthropic.com/legal/consumer-terms>, §4: «we assign to you all of our right, title, and
  interest—if any—in Outputs». Commercial Terms (17 de junio de 2025),
  <https://www.anthropic.com/legal/commercial-terms>, §B: «Anthropic hereby assigns to Customer its right,
  title and interest (if any) in and to Outputs».
- **España:**
  - TRLPI (<https://www.boe.es/buscar/act.php?id=BOE-A-1996-8930>): art. 5.1 (autor es la persona natural),
    art. 6.2 (seudónimo), art. 7 (obra en colaboración), art. 96.1 y 96.2 (programa de ordenador; originalidad
    como «creación intelectual propia de su autor»; incluye la documentación preparatoria) y art. 97.1.
  - Código Civil, art. 1102 (<https://www.boe.es/buscar/act.php?id=BOE-A-1889-4763>): la responsabilidad por
    dolo no se puede renunciar.
  - TRLGDCU (<https://www.boe.es/buscar/act.php?id=BOE-A-2007-20555>): art. 59.4, art. 86 y **art. 114.2.h)**.
    Este último excluye del régimen de conformidad «el programa (software) ofrecido por el empresario bajo una
    licencia libre y de código abierto, cuando el consumidor o usuario no pague ningún precio» y los datos se
    traten solo para seguridad, compatibilidad o interoperabilidad.
- **Directiva (UE) 2024/2853** (responsabilidad por productos defectuosos; texto del DOUE servido por el BOE,
  <https://www.boe.es/doue/2024/2853/L00001-00022.pdf>): art. 2.1 (productos introducidos en el mercado
  después del 9 de diciembre de 2026), **art. 2.2** («no es de aplicación a los programas informáticos libres
  y de código abierto que se desarrollen o suministren fuera del contexto de una actividad comercial»),
  considerandos 14 y 15, y art. 22 (transposición a más tardar el 9 de diciembre de 2026). **El estado de la
  transposición española queda pendiente de verificar a fecha de hoy.**

  **Nota (2026-12-26).** Leído el texto de la Directiva (UE) 2024/2853 que publica el BOE (DOUE-L-2024-81701) y su
  corrección de errores (DOUE-L-2026-80661, de 7 de mayo de 2026). El art. 2.2 excluye el software libre desarrollado o
  suministrado fuera de una actividad comercial. Con la corrección, el art. 2.1 se aplica a los productos introducidos en
  el mercado o puestos en servicio después del 8 de diciembre de 2026. Las conclusiones no cambian.

- **Componentes previstos:** crates.io API (`arti-client` 0.49.0 «MIT OR Apache-2.0»; `tor-proto` igual;
  `boringtun` 0.7.1 «BSD-3-Clause»; `gotatun` 0.11.0 «MPL-2.0»; `defguard_wireguard_rs` 0.12.7 «Apache-2.0»);
  <https://git.zx2c4.com/wireguard-go/plain/LICENSE> (MIT);
  <https://git.zx2c4.com/wireguard-android/plain/COPYING> (Apache-2.0);
  <https://git.zx2c4.com/wireguard-tools/plain/COPYING> (GPL v2);
  <https://git.zx2c4.com/wireguard-linux/plain/COPYING> («GPL-2.0 WITH Linux-syscall-note»);
  <https://www.wireguard.com/trademark-policy/> («"WireGuard" and the "WireGuard" logo are registered
  trademarks of Jason A. Donenfeld»); Google Open Source Blog, 2 de abril de 2026,
  <https://opensource.googleblog.com/2026/03/gemma-4-expanding-the-gemmaverse-with-apache-20.html> («Gemma 4
  models are the first in the Gemmaverse to be released under the OSI-approved Apache 2.0 license»).
- **Datos:** <https://cert.pl/en/warning-list/> («Data usage policy», sin cambios respecto a la ficha del
  2026-12-04); <https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LICENSE.md> (Dandelicence 1.4).
- **cargo-deny:** <https://embarkstudios.github.io/cargo-deny/checks/licenses/cfg.html> (campos `exceptions` y
  `private`).
- **Developer Certificate of Origin 1.1:** <https://developercertificate.org/>.

No he podido leer en EUR-Lex (devuelve 202 sin contenido a clientes automáticos). El texto de la Directiva
2024/2853 se ha leído en la copia del DOUE que publica el BOE.

## 4. Análisis

### 4.1 Titularidad: ¿puede el titular cambiar la licencia solo?

**Sí.** Para cambiar la licencia hay que ser titular de los derechos de explotación de **todo** lo que se
licencia, o tener permiso de quien lo sea. Hay tres tipos de material:

1. **Lo que escribió el titular** (el *commit* inicial, sus decisiones de diseño y las especificaciones que
   aprobó): es suyo (arts. 5.1 y 97.1 TRLPI). Firma con seudónimo, y el art. 6.2 TRLPI le permite ejercer los
   derechos así mientras no revele su identidad.
2. **Lo que generó Claude por encargo del titular** (casi todo el código). Caben dos lecturas, y las dos
   llevan al mismo resultado:
   - **(a)** La intervención humana (dirección, especificaciones, selección, revisión y fusión de cada PR) basta
     para que haya «creación intelectual propia» del titular (art. 96.2 TRLPI; criterio de originalidad de
     TJUE C-5/08 *Infopaq* y C-145/10 *Painer*). En ese caso el autor y titular es Egt17baa.
   - **(b)** No basta. Entonces esa parte no es obra protegida y no tiene titular: nadie puede oponerse a la
     nueva licencia, porque no hay derechos que oponer.

   En ningún caso es titular Claude: el autor tiene que ser una persona natural (art. 5.1 TRLPI). Tampoco lo es
   Anthropic: sus condiciones le **ceden** al usuario los derechos que pudiera tener sobre los resultados
   (Consumer Terms §4; Commercial Terms §B, según cuál sea el contrato del titular). La identidad «Claude
   &lt;noreply@anthropic.com&gt;» de los *commits* y la cuenta `claude` de GitHub **no indican un coautor**:
   solo dicen qué herramienta escribió el *commit*.
3. **Material de terceros incorporado:** las dependencias (se usan bajo su licencia, §4.3), los datos (§4.4) y
   `gradlew`/`gradlew.bat` (Gradle, Apache-2.0). El cambio de licencia **no los toca**: conservan la suya.

**No hay coautores** (art. 7 TRLPI), ni *commits* o PR de terceros, ni *forks*. Por tanto, no hace falta el
consentimiento de nadie, ni un CLA retroactivo, ni reescribir nada.

**Matiz de la lectura (b).** Si una parte del código no fuera obra protegida, la GPL no se podría hacer valer
frente a quien la copiara para un producto cerrado. Esto **no crea riesgo de demanda para el titular**: solo
debilita el *copyleft* que busca. La documentación del proceso (especificaciones, planes, revisiones y
dictámenes en el repositorio) refuerza la lectura (a).

**Recomendación de forma.** El acto de licenciar es del titular. El *commit* del cambio debe ir en una PR
**abierta o fusionada por Egt17baa** con una frase como esta: «Como único titular de los derechos de
EgtKorin, cambio la licencia del proyecto a GPL-3.0-only desde este *commit*». Mejor aún si el *commit* lleva
`Signed-off-by: Egt17baa`. Así queda constancia de la voluntad del titular, que no se deduce de un *commit*
firmado por la herramienta.

### 4.2 Efecto sobre lo ya publicado con Apache-2.0

- **No se puede revocar.** Apache-2.0 §2 concede una licencia «perpetual, worldwide, non-exclusive,
  no-charge, royalty-free, irrevocable». Quien haya obtenido (u obtenga en el futuro, desde el historial
  público de git) cualquier versión anterior al *commit* del cambio puede usarla, modificarla y redistribuirla
  **con Apache-2.0**, incluso en un producto cerrado. Es la consecuencia aceptada de todo cambio de licencia
  (GPL FAQ `#ReleaseUnderGPLAndNF` y `#CanDeveloperThirdParty`, aplicables por analogía).
- **Alcance real hoy:** el historial de `main` y de las ramas públicas hasta el *commit* del cambio, y la
  release `lists-current` (sus datos y su `NOTICE.txt`). **No hay ninguna APK publicada**, así que el momento
  es el mejor posible: la primera APK (`v*`) saldrá ya con GPL-3.0-only.
- **No hay que reescribir el historial.** Además de innecesario, sería contraproducente, porque borraría la
  prueba de autoría. Recomiendo marcar el último *commit* con Apache-2.0 con una etiqueta anotada
  (p. ej. `apache-2.0-final`) y citarla en `README.md` y `NOTICE`. Es una decisión del titular.
- **Ramas abiertas y *worktrees*** (`.worktrees/t26` y las de los subagentes): todo lo que se fusione
  **después** del cambio entra con GPL-3.0-only. Un fichero nuevo con cabecera Apache-2.0 que llegue tarde
  quedaría con la licencia equivocada. Lo evita la comprobación de cabeceras del §5.3.

### 4.3 Compatibilidad de las dependencias

Regla: con GPLv3 se puede combinar código cuya licencia sea compatible con GPLv3 (FSF). Lo que **no se
distribuye** (pruebas, *fuzzing*, herramientas de compilación) no forma parte de la obra que se transmite, y la
GPL no lo alcanza (§2: ejecutar y modificar en privado no es «propagar»; §1: las herramientas generales
usadas sin modificar quedan fuera de la «Corresponding Source»). Apache-2.0 es compatible con GPLv3 pero **no
con GPLv2**. Por eso hay que elegir v3, y por eso `-only` no causa ningún problema con Apache.

**A. Lo que se distribuye dentro de la APK**

| Componente | Licencia (SPDX) | Se usa bajo | ¿Compatible con GPL-3.0-only? | Fuente |
|---|---|---|---|---|
| ~45 crates MIT/Apache (`sha2`, `serde`, `jni`, `thiserror`, `flate2`, `hex`, `getrandom`, `indexmap`…) | MIT OR Apache-2.0 (y variantes `A/B`) | cualquiera de las dos | **Sí** | FSF: Expat, Apache 2.0 |
| `zip`, `bytes`, `combine`, `ed25519-compact`, `ct-codecs`, `zmij` | MIT | MIT | **Sí** | FSF: Expat |
| `rustix`, `linux-raw-sys` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT o Apache-2.0 | **Sí** | FSF |
| `memchr` | Unlicense OR MIT | MIT | **Sí** | FSF: Unlicense y Expat |
| `constant_time_eq` | CC0-1.0 OR MIT-0 OR Apache-2.0 | Apache-2.0 | **Sí** | FSF: Apache 2.0 (CC0 también) |
| `zlib-rs` | Zlib | Zlib | **Sí** | FSF: «License of ZLib» |
| `unicode-ident` | (MIT OR Apache-2.0) AND Unicode-3.0 | MIT + Unicode | **Sí** | FSF: Unicode («all versions of the GPL») |
| AndroidX, Compose, Room, DataStore, WorkManager, Kotlin stdlib y coroutines, Guava `listenablefuture`, JSpecify, Haze, Okio, atomicfu | Apache-2.0 | Apache-2.0 | **Sí** (solo v3) | FSF; ASF |
| Protocol Buffers *lite* (vía DataStore) | BSD-3-Clause | BSD-3 | **Sí** | FSF: Modified BSD |
| Marco de Android (`android.jar`, ART) | — | no se incluye | «System Libraries» (§1) | GPLv3 §1 |

**B. Lo que no se distribuye**

| Componente | Licencia | Dónde | ¿Problema con GPL-3.0-only? |
|---|---|---|---|
| JUnit 4 | EPL-1.0 (**incompatible** con la GPL según la FSF) | `testImplementation` y APK de pruebas instrumentadas, que no se publica | **No.** No se distribuye ni forma parte de la APK. La excepción nominativa del 2026-12-04 sigue bastando. **Condición:** nunca publicar el APK de `androidTest` |
| `libfuzzer-sys` | (MIT OR Apache-2.0) AND NCSA | `core/fuzz`, solo en la CI | **No.** No se distribuye, y NCSA es compatible de todos modos (FSF: NCSA) |
| `proptest`, `tempfile`, `rand`, `rusty-fork`, `wait-timeout` | MIT OR Apache-2.0 | `dev-dependencies` | No |
| `r-efi` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | solo UEFI (vía `getrandom` de `tempfile`) | No. No se compila para Android, y si se compilara se usaría MIT |
| `java-locator`, `libloading` (ISC), `walkdir`, `same-file`, `winapi-util` | MIT/Apache, ISC, Unlicense OR MIT | característica `jvm-test` y *build script* de `jni` | No |
| JNA | LGPL-2.1-or-later OR Apache-2.0 | *classpath* de ktlint | No (y se usa bajo Apache) |
| `cargo-ndk`, AGP, KSP, compilador de Room, detekt, ktlint, licensee, Gradle | Apache-2.0 / MIT | herramientas | No. Son herramientas generales usadas sin modificar (§1 GPLv3) |
| `android/gradlew`, `gradlew.bat`, `gradle-wrapper.jar` | Apache-2.0 (Gradle) | en el repositorio | **No**, pero **no se relicencian**: son de Gradle y se quedan como están |

**Ningún componente es GPL-2.0-only, LGPL-2.1-only, EPL, CDDL ni AGPL en lo distribuido.** La condición de
«solo en pruebas/compilación» **sí** elimina el problema de JUnit (EPL): la incompatibilidad solo importa
cuando se combinan y transmiten las dos obras, y aquí no se transmite JUnit.

**Política de dependencias.** No recomiendo cambiarla con esta decisión. Las directas siguen siendo
MIT/Apache, y las indirectas también BSD-2/3, ISC, Zlib, 0BSD y Unicode-3.0. Que el proyecto sea GPL no
obliga a admitir dependencias *copyleft*, y mantenerlas fuera conserva la opción de volver a una licencia
permisiva. Las licencias que la GPL-3.0-only **permitiría** sin incompatibilidad (LGPL-3.0, LGPL-2.1, MPL-2.0
sin el aviso «Incompatible With Secondary Licenses», GPL-3.0-only y GPL-3.0-or-later, GPL-2.0-or-later usada
bajo v3) quedan para **decisión nominativa** caso por caso (§7.4, V2). **Siguen prohibidas:** GPL-2.0-only,
AGPL, EPL, CDDL, SSPL, BUSL y cualquier licencia NC.

### 4.4 Compatibilidad de las fuentes de datos

**Encaje.** Las listas compiladas (`.kfl`, `.khs`) y `trackers.json` son **ficheros de datos separados** que el
motor lee. No son código enlazado. La GPLv3, §5 (último párrafo), llama a esto **«aggregate»**: «Inclusion of a
covered work in an aggregate does not cause this License to apply to the other parts of the aggregate». La
FAQ (`#MereAggregation`) aplica el mismo criterio. Por eso el cambio de licencia **no cambia ningún veredicto**
de `fuentes-de-datos.md`. Aun así, como se pidió, compruebo cada fuente frente a una distribución dentro de una
APK y de un repositorio GPL-3.0-only.

| `id` | Licencia | ¿Cabe junto a un programa GPL-3.0-only? | ¿Compatible si un día se combinara con código GPL? | Condiciones (sin cambios) |
|---|---|---|---|---|
| `shadowwhisperer-ads`, `-tracking`, `-scam`, `-malware` | Unlicense | Sí (agregado) | Sí (FSF: Unlicense) | Las de su ficha |
| `anudeep-adservers`, `perflyst-android-tracking`, `perflyst-session-replay`, `durablenapkin-scam`, `infinitytec-scams`, `nocoin`, `adguard-cname-trackers` | MIT | Sí | Sí (Expat) | Aviso MIT en `NOTICE` |
| `cert-polska` | `LicenseRef-CERT-Polska-Warning-List` («any purpose, including commercial»; sin aval; sin logotipos) | Sí | Sí. Sus condiciones son del tipo de §7(c) a §7(e) de la GPLv3 (no dar a entender aval; no usar nombres) y no restringen más | Excepción nominativa del 2026-12-04, intacta |
| `eset-malware-ioc` | BSD-2-Clause | Sí | Sí (FreeBSD license) | Texto completo en `NOTICE` |
| `talos-iocs` | CC0-1.0 | Sí | Sí (CC0) | Atribución de cortesía |
| `echap-stalkerware-hashes`, `echap-stalkerware-domains` | CC-BY-4.0 | Sí | Sí (FSF: CC BY 4.0, «compatible with all versions of the GNU GPL») | Atribución, nota de modificación, sin aval, sin medidas que restrinjan |
| `norwegianlist` | `LicenseRef-Dandelicence` (1.4) | **No se distribuye**: solo se descarga en la CI para restar | **No** (sus cláusulas 4, 7 y 8 añaden obligaciones que la GPL no admite) | Sigue «solo para restar; nunca se publica». **No debe entrar nunca en la APK, en el repositorio ni en una release** |
| Listas propias (`data/lists/*.txt`, `never-block.txt`, `hashes-allow.txt`, `trackers.json`) | Apache-2.0 hoy | Sí | Sí | Ver §4.5 |

Los LicenseRef: el de CERT Polska es compatible (no tiene compartir igual ni restricciones de uso; su política
seguía igual hoy). El de Dandelicence no lo es, y por eso no se distribuye nada de ella, igual que antes.

### 4.5 Datos propios: ¿GPL-3.0-only o Apache-2.0?

Es una **decisión del titular** (decisión 2). Hay dos opciones:

- **Opción A (la que recomiendo): el código pasa a GPL-3.0-only y los datos propios siguen con Apache-2.0.**
  1. Las listas `.kfl` se compilan **mezclando** datos propios y de terceros, y se publican en `lists-current`.
     Si los datos propios fueran GPL, cada `.kfl` sería «object code» de una obra GPL, y quien la
     redistribuyera tendría que ofrecer su «Corresponding Source»: los ficheros de texto de entrada de esa
     compilación, incluidos los de terceros tal como se descargaron. Es una carga innecesaria para unas listas
     que otros bloqueadores podrían querer reutilizar.
  2. No hay que tocar el motor (`trackers.rs:107`, `OWN_LICENSE`), ni unos cuarenta *tests*, ni `docs/formats.md`,
     ni `test_data_files.py`. Tampoco se rompe la compatibilidad de un `trackers.json` con un motor anterior.
  3. Las licencias de los datos no cambian, así que ninguna ficha de `fuentes-de-datos.md` necesita revisarse.

  **Coste:** hay que decirlo claramente (`README.md` y `NOTICE`) y conservar el texto de Apache-2.0 en
  `LICENSES/Apache-2.0.txt`, porque `LICENSE` ya no lo tendrá. Los ficheros de datos que dicen «see LICENSE»
  deben apuntar ahí.
- **Opción B: todo GPL-3.0-only, también los datos.** Hay que cambiar `trackers.rs:107` (aceptar
  `"GPL-3.0-only"`), `OWN_LICENSE`, todas las *fixtures*, `docs/formats.md` (§`sources.json`, §listas propias y
  §`trackers.json`), `test_data_files.py:326`, `data/hashes-allow.txt` y las cabeceras de `data/`. Además, cada
  release de listas tendría que adjuntar las entradas de texto de esa compilación como fuente correspondiente.
  Es coherente, pero es más trabajo y más carga, y no protege más al titular.

Con cualquiera de las dos, el titular no queda expuesto: es el titular de sus datos y no está obligado por su
propia licencia (GPL FAQ `#DeveloperViolate`).

### 4.6 Obligaciones de la GPLv3 al distribuir la APK

El titular, como único autor, **no está obligado por su propia GPL** (FAQ `#DeveloperViolate`). Aun así,
recomiendo cumplirla como si lo estuviera, por tres razones. (1) En cuanto acepte una contribución de un
tercero (§7.3), sí lo estará respecto a ella. (2) F-Droid y los usuarios lo esperan. (3) Quien redistribuya la
APK necesita que la cadena esté completa. En concreto:

1. **Copia de la licencia con el programa** (§4 y §6). La APK debe llevar el texto de la GPLv3. Hoy solo lleva
   `NOTICE`. → Nuevo *asset* `LICENSE`, copiado byte a byte como `NOTICE` y comprobado en la CI.
2. **«Appropriate Legal Notices» en la interfaz** (§0 y §5(d)). Un elemento visible del menú (Ajustes ⇒
   «Licencias», que ya existe; un elemento destacado de un menú cumple, según §0) debe mostrar: (1) el aviso
   de copyright, (2) que **no hay garantía**, (3) que se puede redistribuir con la GPL y (4) cómo ver la
   licencia. → La cabecera nueva de `NOTICE` (§5.4.2) cubre (1) a (3), y la pantalla debe ofrecer el texto
   completo de la GPL (4).
3. **Código fuente correspondiente de cada APK** (§6(d) y FAQ `#SourceAndBinaryOnDifferentSites`). Se ofrece
   desde el mismo sitio que la APK y sin coste, con «clear directions next to the object code», mientras se
   distribuya esa APK. → En cada release `vX.Y.Z`: (a) en las notas, el enlace a la etiqueta; (b) un
   `EgtKorin-X.Y.Z-source.tar.gz` generado con `git archive` desde la etiqueta, con su `.sha256` (GitHub ya
   genera «Source code», pero un archivo propio sobrevive aunque cambie la forma en que GitHub sirve los
   archivos); (c) `LICENSE.txt` y `NOTICE.txt` adjuntos; y (d) **no borrar nunca** las etiquetas `v*`
   publicadas. Las crates y los artefactos Maven fijados por `Cargo.lock` y `verification-metadata.xml` son
   programas libres disponibles en general. **No es necesario** incluirlos en el archivo (§1). La instantánea de
   listas es un agregado: basta con que las notas identifiquen su `manifest.json` (ya lo hacen). Para las APK
   «prueba» (artefactos de Actions), `versionName` lleva el *commit*, y la pantalla «Licencias» indicará el
   repositorio. Con eso basta.
4. **«Installation Information»** (§6, últimos párrafos). Solo se exige cuando la obra se transmite en o con un
   «User Product» (un dispositivo). Una APK que se descarga por separado no lo es. No hay que publicar la clave
   de firma.
5. **Marcar las versiones modificadas** (§5(a)). Obliga a quien modifique, no al titular. Lo refuerza el
   término adicional (c) del §4.7.

### 4.7 Términos adicionales del §7

El §7 permite que el titular añada a **su** material solo los términos de los apartados (a) a (f). Cualquier
otro sería una «further restriction» que el destinatario puede eliminar. Recomiendo añadir **(b), (c), (d) y
(e)**, y **no** añadir (a) ni (f):

- **(b) Conservar los avisos:** `NOTICE` (incluidos los avisos de terceros y las atribuciones de datos) y los
  avisos que muestra la pantalla «Licencias». Por esta vía se conservan, con la GPL, los avisos `NOTICE` de los
  componentes Apache-2.0 que exige su §4(d).
- **(c) No falsear el origen y marcar las versiones modificadas.** Es el riesgo propio de un antimalware: que
  alguien publique una versión con *malware* presentándola como «EgtKorin».
- **(d) No usar «Egt17baa» ni «EgtKorin» para promocionar versiones modificadas.**
- **(e) No conceder derechos de marca sobre «EgtKorin».**
- **No (a):** la exención de §15 a §17 ya se adapta a la ley local por §17 (FAQ
  `#v3InternationalDisclaimers`). Una exención propia en español va mejor en el «Aviso legal» (Plan 6), que es
  un texto informativo y no una condición de la licencia (§7.1).
- **No (f):** una indemnidad no aporta nada a un proyecto gratuito y asusta a los colaboradores.

**Dónde van.** El §7 exige poner «in the relevant source files, a statement of the additional terms… or a
notice indicating where to find the applicable terms». Por eso los términos van en `NOTICE`, y cada fichero
fuente lleva una segunda línea en la cabecera que remite a él (§5.4.1). **`LICENSE` no se toca**: debe ser el
texto literal de la GNU, para que GitHub y las herramientas lo identifiquen y nadie pueda alegar que se ha
modificado la licencia.

Las atribuciones de **datos de terceros** no son términos del §7 del titular: las exige la licencia de cada
fuente (MIT, BSD-2, CC-BY-4.0), que se sigue aplicando por separado. Se mencionan en (b) solo para que nadie
borre `NOTICE`.

### 4.8 Hallazgo previo (importante): faltan avisos de terceros en la APK

No lo causa la GPL, pero el cambio lo agrava:

- **Apache-2.0 §4(a)** obliga a dar «a copy of this License» a quien recibe la obra. La APK incluye AndroidX,
  Kotlin, Haze y otras librerías Apache-2.0, y solo lleva `NOTICE`, que dice «Licensed under the Apache
  License, Version 2.0» sin el texto. Hasta hoy, el texto de Apache-2.0 al menos estaba en el `LICENSE` del
  repositorio. **Al sustituirlo por la GPL, desaparece de todas partes.**
- **MIT** («the above copyright notice and this permission notice shall be included in all copies or
  substantial portions»). `NOTICE` reproduce el aviso MIT **solo para las listas de datos**. Para las crates MIT
  que se enlazan en la `.so` (`zip`, `bytes`, `combine`, `ed25519-compact`, `ct-codecs`, `zmij`, y las
  MIT/Apache usadas bajo MIT) no hay ni el *copyright* de cada autor ni el texto.
- **BSD-3-Clause** (Protocol Buffers) y **Unicode-3.0** (`unicode-ident`) exigen reproducir el *copyright*, las
  condiciones y la exención en la documentación de la distribución binaria. `NOTICE` solo da el nombre.

**Corrección necesaria antes de la primera APK publicada:** (1) `LICENSES/Apache-2.0.txt` con el texto
literal (<https://www.apache.org/licenses/LICENSE-2.0.txt>), como *asset* de la APK y mostrado en «Licencias»;
(2) un fichero de licencias de terceros con el *copyright* y el texto de cada licencia de lo que entra en la
APK (para Rust, una herramienta como `cargo-about`, que habría que aprobar como herramienta de compilación;
para Gradle, la salida de `licensee`), copiado como *asset* y mostrado en «Licencias». El riesgo real de una
reclamación es bajo (los autores MIT y Apache rara vez demandan, y se puede subsanar), pero la orden del
titular es no correr riesgos evitables.

## 5. Cambios obligatorios: lista de control por fichero

### 5.1 Cómo distinguir las menciones propias de Apache-2.0 de las de terceros

Una mención de «Apache-2.0» es **del proyecto** (se cambia) solo si cumple **todas** estas condiciones:

1. Describe un fichero o artefacto **escrito por EgtKorin**. La cabecera SPDX de las líneas 1 a 3, el campo
   `license` de un `Cargo.toml` del *workspace* o la cabecera de `NOTICE` son del proyecto.
2. No está en una lista de licencias **permitidas** para dependencias o datos (`deny.toml` `allow`,
   `licensee { allow(...) }`, `USABLE` de `check_direct_licenses.py`, la política del §5 del diseño). Esas listas
   hablan de **terceros**.
3. No acompaña al nombre de un componente ajeno («`thiserror` (MIT OR Apache-2.0)», «Room… Apache-2.0», tablas de
   `docs/android.md`, comentarios de `libs.versions.toml`, `sdk-versions.properties`,
   `korin-core/Cargo.toml:25`, las secciones de terceros de `NOTICE`).
4. No está en `android/gradlew`, `android/gradlew.bat` ni `gradle/wrapper/` (son de Gradle).
5. **Con la opción A**, tampoco son del código las menciones de la **licencia de los datos propios**:
   `data/*`, `"license":"Apache-2.0"` en `trackers.json` y sus *fixtures*, `OWN_LICENSE`, `trackers.rs:107` y
   `docs/formats.md:162,231,379,390`. Esas se quedan como están, salvo el puntero «see LICENSE».

En caso de duda, **no se cambia** y se pregunta al abogado.

### 5.2 Lista de control

Se marca cada punto cuando el cambio está hecho y comprobado. Las rutas son relativas a la raíz. Hay que
excluir siempre `.worktrees/`, `target/`, `build/`, `core/fuzz/target/` y `.superpowers/`, salvo donde se
indique otra cosa.

**Licencia y avisos**

- [ ] **`LICENSE`**: sustituir el contenido entero por el texto **literal** de
  <https://www.gnu.org/licenses/gpl-3.0.txt>, descargado y comprobado (674 líneas; SHA-256
  `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986` a 2026-12-11). Sin añadir ni quitar nada,
  incluido el apéndice «How to Apply These Terms». La opción «-only» **no** se expresa en `LICENSE`, sino en
  `NOTICE`, `README.md` y las cabeceras.
- [ ] **`LICENSES/Apache-2.0.txt`** (nuevo): el texto literal de Apache-2.0 (el `LICENSE` actual lo es). Sirve
  para los datos propios (opción A) y para las dependencias Apache (§4.8).
- [ ] **`NOTICE`**: sustituir **solo las cuatro primeras líneas** («EgtKorin / Copyright 2026 EgtKorin
  contributors / (vacía) / Licensed under the Apache License, Version 2.0.») por la cabecera del §5.4.2, y añadir
  la sección «Additional terms (GNU GPL version 3, section 7)» del §5.4.3 **antes de** «Third-party notices».
  **No tocar** nada de «Third-party notices», «Development only», «Data» ni los textos MIT, BSD y CC-BY: son
  avisos de terceros, y la GPLv3 §7(b) permite (y Apache §4(d) exige) conservarlos. En «Data», la línea
  «EgtKorin own lists (…) - Apache-2.0, written by the project.» se queda como está con la opción A. Con la
  opción B pasa a GPL-3.0-only. Mantener el formato de títulos subrayados que lee `Notice.kt`.
- [ ] **`README.md`**: añadir la sección «Licencia» del §5.4.4 (hoy no existe). La línea 2 dice «Anti»: parece
  un resto del *commit* inicial y conviene revisarla.

**Cabeceras SPDX (código y configuración)**

- [ ] Los **472 ficheros** con `SPDX-License-Identifier: Apache-2.0` en sus tres primeras líneas, **salvo
  `data/hashes-allow.txt`** con la opción A: sustituir esa línea por las dos líneas del §5.4.1, con el
  comentario de cada lenguaje (`//` en Rust, Kotlin y `.kts`; `#` en Python, shell, YAML, TOML y
  `.properties`; `<!-- … -->` en XML). Si el fichero empieza con *shebang*, la cabecera va en la línea 2. Lista
  reproducible: `git grep -l "SPDX-License-Identifier: Apache-2.0"`, filtrada a las tres primeras líneas, sin
  `android/gradlew`, `android/gradlew.bat` ni `data/`.
- [ ] **`scripts/fetch_snapshot.py:170`**: la cabecera que escribe en `android/lists-snapshot.lock` pasa a
  GPL-3.0-only. Regenerar o editar la cabecera del `.lock` versionado para que coincida, y comprobar
  `scripts/test_fetch_snapshot.py`.
- [ ] **No tocar** `android/gradlew`, `android/gradlew.bat` ni `android/gradle/wrapper/*`.
- [ ] **No tocar** `scripts/test_data_files.py:326` ni `data/hashes-allow.txt` (opción A). Con la opción B se
  cambian los dos.

**Rust**

- [ ] `core/Cargo.toml`: `license = "GPL-3.0-only"`.
- [ ] `core/fuzz/Cargo.toml`: `license = "GPL-3.0-only"`.
- [ ] `core/deny.toml`: **no** añadir `GPL-3.0-only` a `allow`, porque entonces podría entrar en silencio una
  crate GPL de terceros. Añadir excepciones por crate para las crates propias:
  `exceptions = [{ crate = "korin-core", allow = ["GPL-3.0-only"] }, { crate = "korin-cli", allow =
  ["GPL-3.0-only"] }, { crate = "korin-jni", allow = ["GPL-3.0-only"] }]`, con un comentario que remita a este
  dictamen. Sin esto, `cargo deny check` fallará en la CI (`core.yml`), porque `korin-core` y `korin-cli` no son
  `publish = false` y cargo-deny comprueba también las crates del *workspace*.
- [ ] `core/fuzz/deny.toml`: lo mismo para `korin-core-fuzz`, `korin-core` y `korin-jni`. Conservar la
  excepción de `libfuzzer-sys` (NCSA).
- [ ] **Comprobación:** ejecutar `cargo deny check` en `core` y `cargo deny check licenses` en `core/fuzz` (en
  verde), y una prueba negativa local, sin *commit*: una dependencia ficticia con licencia GPL-3.0-only debe
  **fallar**.
- [ ] **No tocar** `scripts/check_direct_licenses.py` (`USABLE = {"MIT", "Apache-2.0"}`) ni
  `scripts/test_check_direct_licenses.py`, que comprueba que `GPL-3.0` se rechaza en una dependencia directa.
  Son la política de **terceros**, y el *script* ya excluye los miembros del *workspace*.
- [ ] Opción A: **no tocar** `korin-core/src/scan/trackers.rs:107`, `korin-cli/src/build.rs:23` ni las
  *fixtures* `"license":"Apache-2.0"`. Opción B: cambiarlos todos y añadir una prueba de que `"Apache-2.0"` se
  sigue aceptando durante la transición, si el titular lo quiere.

**Android**

- [ ] `android/app/build.gradle.kts`: nueva tarea `copyLicense` (igual que `copyNotice`) que copie `LICENSE` a
  los *assets* como `LICENSE`, y `LICENSES/Apache-2.0.txt` como `LICENSES/Apache-2.0.txt`. Más adelante, el
  fichero de licencias de terceros del §4.8.
- [ ] `licensee { … }`: **no tocar** (es la política de terceros).
- [ ] Pantalla «Licencias» (`LicensesScreen.kt`, `LicensesViewModel.kt`, `Notice.kt`): mostrar, en este orden,
  (1) la cabecera de `NOTICE` (copyright, sin garantía, GPL-3.0-only, código fuente), (2) un acceso al **texto
  completo de la GNU GPL v3** (*asset* `LICENSE`), (3) los términos del §7, (4) los avisos de terceros y (5) el
  texto de Apache-2.0. Mostrar también `versionName` y el enlace al código fuente de esa versión
  (`https://github.com/Egt17baa/EgtKorin/tree/v<versionName>` en las *releases*; para «prueba», el *commit*).
  Leer los *assets* con el mismo límite y la misma decodificación estricta que `NOTICE`.
- [ ] `res/values/strings.xml` y `res/values-es/strings.xml`: reescribir `licenses_intro` y añadir las cadenas
  nuevas (borrador en el §5.4.5). Pasan por la **puerta legal de textos** antes de fusionar.
- [ ] *Tests*: `NoticeTest`, `LicensesViewModelTest`, `LicensesScreenTest`, `SettingsScreenTest` y uno nuevo
  para el *asset* `LICENSE`. Las *fixtures* «Third-party notices / thiserror (MIT OR Apache-2.0)» describen
  terceros y no se cambian.

**CI y publicación**

- [ ] `.github/workflows/android.yml`: añadir, junto a «NOTICE asset is the repository NOTICE» (líneas 358 y
  1224), los pasos `unzip -p "$apk" assets/LICENSE | cmp - LICENSE` y lo mismo para
  `LICENSES/Apache-2.0.txt`, en la APK de release y en la de prueba.
- [ ] `.github/workflows/release.yml` (líneas 529 a 532): añadir a las notas «Licencia: GPL-3.0-only. Código
  fuente correspondiente: https://github.com/Egt17baa/EgtKorin/tree/$TAG y el archivo
  EgtKorin-$VERSION_NAME-source.tar.gz adjunto». Generar el archivo con `git archive --format=tar.gz
  --prefix=EgtKorin-$VERSION_NAME/ "$TAG"` y su `.sha256`, y adjuntar también `LICENSE` como `LICENSE.txt` y
  `NOTICE` como `NOTICE.txt`.
- [ ] Nueva comprobación de la CI (p. ej. `scripts/check_spdx_headers.py` con su prueba, en `core.yml` o
  `android.yml`): todo fichero versionado con cabecera SPDX en las líneas 1 a 3 debe decir `GPL-3.0-only`,
  salvo una lista cerrada de excepciones (`data/hashes-allow.txt` con la opción A; `android/gradlew` y
  `android/gradlew.bat` no la tienen en esas líneas). Así ninguna rama atrasada mete una cabecera Apache.
- [ ] `scripts/publish_lists.py` y `lists.yml`: no necesitan cambios (adjuntan `NOTICE.txt` si cambia, y lo
  hará). Con la opción B habría que adjuntar la fuente de cada compilación.
- [ ] **No tocar** `core.yml:129-143` (cargo-deny y `check_direct_licenses.py`) ni el paso `:app:licensee`:
  comprueban licencias de **terceros**.

**Datos (opción A)**

- [ ] `data/lists/ads.txt`, `data/lists/trackers.txt` y `data/never-block.txt`: cambiar «(see LICENSE)» por
  «(see LICENSES/Apache-2.0.txt)».
- [ ] `data/hashes-allow.txt`, `data/trackers.json` y `data/sources.json`: sin cambios.

**Documentación (notas fechadas, sin reescribir)**

- [ ] `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`: añadir una «Nota 2026-12-11 (decisión del
  titular)», con el formato que ya usa ese documento, en §1 («100 % de código abierto y con licencias
  permisivas»), en los principios («Código abierto: … Apache-2.0»), en §4 (anti-objetivo «Incluir cualquier
  componente GPL…»: aclarar que se refiere a **componentes de terceros** y que sigue vigente), en §5
  («Código propio: Apache-2.0» ⇒ GPL-3.0-only; datos propios según la decisión 2) y en §10 (puntos 2 y 7:
  `LICENSE` es GPL-3.0; la limitación de responsabilidad se basa en §15 a §17 de la GPLv3, no en las cláusulas 7
  y 8 de Apache).
- [ ] `docs/superpowers/plans/2026-12-10-plan-5b-antimalware-de-archivos.md:102` (plan en curso): nota fechada
  «desde el 2026-12-11, cabecera `GPL-3.0-only` + línea del §7». Los planes cerrados y las reglas de
  `docs/superpowers/handoff/` se quedan como historia.
- [ ] un documento privado y `common-rules.md`
  (no versionados, pero los leen los subagentes): regla de cabecera nueva.
- [ ] `docs/legal/fuentes-de-datos.md`: nota fechada en la línea 3 («Proyecto: EgtKorin (Apache-2.0)» ⇒
  «código GPL-3.0-only desde 2026-12-11; datos propios Apache-2.0») y remisión a este dictamen en el §1.1.
- [ ] `docs/legal/dictamenes/*.md` anteriores: **no se editan**. Describen el estado en su fecha. Este dictamen
  es su adenda. Se guarda como `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`.
- [ ] `docs/android.md`: describir el *asset* `LICENSE` y las comprobaciones nuevas en «Pantalla "Licencias"» y
  en «Publicar». `docs/formats.md`: con la opción A, sin cambios; si se quiere, aclarar en la línea 390 «la
  licencia de los datos propios». Con la opción B, cambiar las líneas 162, 231, 379 y 390.

**Forma del cambio**

- [ ] Un único *commit* (o una PR) dedicado, abierto o fusionado por **Egt17baa** con la declaración del §4.1.
- [ ] Antes, la etiqueta anotada `apache-2.0-final` en el último *commit* con Apache-2.0 (si el titular la
  quiere), y su *hash* en `NOTICE` y `README.md`.

### 5.3 Comprobación final

`git grep -n "Apache" -- . ':!*.lock'`: cada resultado debe entrar en alguna de las categorías del §5.1
(terceros, Gradle o datos propios con la opción A). `git grep -c "GPL-3.0-only"` debe cubrir los 472 ficheros.
`cargo deny check` y `:app:licensee` deben pasar en verde. La APK de release debe llevar `assets/NOTICE`,
`assets/LICENSE` y `assets/LICENSES/Apache-2.0.txt`, idénticos a los del repositorio. Por último, una lectura
del abogado de `NOTICE`, `README.md` y las cadenas `licenses_*` antes de fusionar.

### 5.4 Textos propuestos

**5.4.1 Cabecera de cada fichero fuente** (ejemplo en Rust y Kotlin):

```
// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
```

**5.4.2 Cabecera de `NOTICE`** (sustituye a las cuatro primeras líneas; los corchetes se rellenan al
aplicarla):

```
EgtKorin
Copyright (C) 2026 Egt17baa

EgtKorin is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, version 3 of the License only (SPDX: GPL-3.0-only).

EgtKorin is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See sections 15 to 17 of the GNU General Public License.

You should have received a copy of the GNU General Public License along with
EgtKorin (the file LICENSE, also shown in the app under Settings > Licences).
If not, see <https://www.gnu.org/licenses/gpl-3.0.html>.

Source code: https://github.com/Egt17baa/EgtKorin. The Corresponding Source of
each app release vX.Y.Z is its tag and the source archive attached to it.

Versions published before 2026-12-11 (up to commit [hash], tag
apache-2.0-final) were released under the Apache License, Version 2.0, and
remain available under it.

The project's own data files (data/lists/*.txt, data/never-block.txt,
data/hashes-allow.txt, data/trackers.json) are licensed under the Apache
License, Version 2.0 (LICENSES/Apache-2.0.txt), not under the GPL. The text of
the Apache License 2.0, which also applies to the Apache-licensed components
listed below, is in LICENSES/Apache-2.0.txt.
```

(Con la opción B se suprime el penúltimo párrafo y se deja solo la última frase.)

**5.4.3 Términos adicionales** (sección nueva de `NOTICE`):

```
Additional terms (GNU GPL version 3, section 7)
-----------------------------------------------
These terms supplement the GNU GPL version 3 for the material written for
EgtKorin by its copyright holder, as allowed by section 7 of that License:

(b) Every copy and every modified version must keep this NOTICE file intact,
    including the third-party notices and the data source attributions, and
    must keep showing them in the app's Appropriate Legal Notices.
(c) The origin of the material must not be misrepresented: a modified version
    must be marked in a reasonable way as different from the original and must
    not be presented as EgtKorin as released by Egt17baa.
(d) The names "Egt17baa" and "EgtKorin" may not be used for publicity purposes
    to promote or endorse a modified version without prior written permission.
(e) No rights are granted under trademark law to use the name "EgtKorin" or
    its logos.
```

**5.4.4 Sección «Licencia» de `README.md`:**

```markdown
## Licencia

EgtKorin es software libre: puedes redistribuirlo y modificarlo según la Licencia Pública General de
GNU **versión 3 únicamente** (`GPL-3.0-only`), publicada por la Free Software Foundation. Se distribuye
**sin ninguna garantía** (secciones 15 a 17 de [`LICENSE`](LICENSE)). Los términos adicionales del
artículo 7 de la GPLv3 y los avisos de terceros están en [`NOTICE`](NOTICE).

- El código fuente de cada APK publicada es el de su etiqueta `vX.Y.Z` y el archivo de fuentes adjunto a
  esa *release*.
- Las versiones anteriores al 11 de diciembre de 2026 (hasta el *commit* `[hash]`, etiqueta
  `apache-2.0-final`) se publicaron con licencia Apache-2.0 y siguen disponibles con ella.
- Los ficheros de datos propios (`data/lists/`, `data/never-block.txt`, `data/hashes-allow.txt`,
  `data/trackers.json`) siguen con licencia Apache-2.0 ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)).
  Las listas de terceros conservan su licencia: ver `NOTICE` y
  [fuentes-de-datos.md](docs/legal/fuentes-de-datos.md).
- La GPL no da derechos sobre el nombre «EgtKorin». Una versión modificada debe indicar que lo es.
```

**5.4.5 Cadenas de la app** (borrador para la puerta legal de textos):

- `licenses_intro` (es): «EgtKorin es software libre con la Licencia Pública General de GNU, versión 3
  (GPL-3.0-only), y se ofrece sin ninguna garantía. Aquí están su aviso legal (NOTICE), el texto completo de la
  licencia y las licencias y avisos del código y de las fuentes de datos que usa. Puedes seleccionar y copiar
  el texto.» (en): «EgtKorin is free software under the GNU General Public License, version 3
  (GPL-3.0-only), and comes with no warranty. Here are its legal notice (NOTICE), the full text of the licence,
  and the licences and notices of the code and data sources it uses. You can select and copy the text.»
- `licenses_gpl_open` (es): «Licencia de EgtKorin (GNU GPL v3)». (en): «EgtKorin licence (GNU GPL v3)».
- `licenses_source` (es): «Código fuente de esta versión: %1$s». (en): «Source code of this version: %1$s».

## 6. Política de licencias de datos con GPL-3.0-only

**Qué cambia de verdad.** Los datos se distribuyen como ficheros separados (agregado), así que el cambio del
código **no obliga** a cambiar la política. Lo que sí cambia es que las licencias *copyleft* compatibles con
GPLv3 ya no pueden «contaminar» un código que ya es *copyleft*. El riesgo que queda está en las **listas
compiladas**: si mezclan datos *copyleft*, el resultado lleva ese *copyleft*, con obligaciones de fuente y
atribución para quien lo distribuya. Ese «quien» es el titular, que respecto a datos **ajenos sí está
obligado**.

**Pasan a ser admisibles, con condiciones:**

| Licencia | Base | Condiciones |
|---|---|---|
| CC-BY-SA-4.0 (solo la internacional 4.0) | CC: GPLv3 es «BY-SA–Compatible License» para la 4.0, solo en una dirección | (1) Las listas compiladas que la incluyan se licencian **en su conjunto** con CC-BY-SA-4.0 o con GPL-3.0-only (indicarlo en el manifiesto y en `NOTICE`). (2) Si se elige GPL-3.0-only, cada release de listas adjunta la **fuente** (los ficheros de texto de entrada de esa compilación tal como se descargaron), porque el wiki de CC exige poder ofrecerla. (3) Atribución completa, nota de modificación, enlace a la licencia y retirada del crédito si se pide, como CC-BY-4.0. (4) Nunca dentro del código ni de `trackers.json` (mantener el compartir igual en las listas) |
| GPL-3.0-only, GPL-3.0-or-later, GPL-2.0-or-later (usada bajo v3) | FSF | Las listas compiladas que la incluyan pasan a GPL-3.0-only, y su release adjunta la fuente (como arriba). Se conservan los avisos de *copyright* y de licencia de la fuente en `NOTICE` |
| LGPL-3.0, LGPL-2.1 (-only o -or-later) | FSF: compatibles con GPLv3 | Lo mismo que GPL (en datos no hay «enlace» que aproveche la excepción LGPL) |
| MPL-2.0 sin «Incompatible With Secondary Licenses» (Anexo B) | FSF: §3.3 de la MPL | Lo de GPL, y además el fichero original sigue disponible con MPL-2.0 (publicarlo tal cual en la fuente adjunta) |

**Siguen excluidas:**

- GPL-2.0-only (FSF: incompatible con GPLv3).
- AGPL-3.0: solo es combinable por módulos y no se puede convertir a GPL. No vale la pena.
- ODbL (FSF: «incompatible with the GNU GPL»; también εxodus).
- Cualquier cláusula NC o ND (no son libres).
- CC-BY-SA-3.0 y anteriores, y las versiones adaptadas a un país (CC: sin licencias compatibles).
- EPL, CDDL, EUPL y cualquier otra no listada: necesitan decisión nominativa.
- Licencias propias con obligaciones añadidas (p. ej. Dandelicence).
- Cualquier fuente cuyas **condiciones de uso** prohíban la descarga automatizada, el uso comercial o la
  redistribución, o reserven la minería de datos (art. 4 de la Directiva 2019/790).

Las condiciones de la lista de control de 12 puntos (dictamen del 2026-12-10, §6) y la regla *nemo dat* siguen
igual.

**Precondición técnica.** Ninguna fuente CC-BY-SA, GPL, LGPL o MPL entra en `data/sources.json` hasta que
`publish_lists.py` pueda (a) marcar la licencia resultante de cada lista y (b) adjuntar la fuente de esa
compilación. Hasta entonces, la ampliación queda aprobada en la política pero sin efecto práctico.

**Texto propuesto para la viñeta «Datos (listas y bases)» del §5 del diseño v1** (añadir al final de la
viñeta actual, sin borrar lo anterior):

```markdown
    **Ampliación del 2026-12-11 (decisión del titular, tras el cambio del código a
    GPL-3.0-only):** se admiten también CC-BY-SA-4.0 (solo la versión internacional
    4.0), GPL-3.0-only, GPL-3.0-or-later, GPL-2.0-or-later (usada bajo la versión 3),
    LGPL-2.1 y LGPL-3.0, y MPL-2.0 sin el aviso «Incompatible With Secondary
    Licenses», con estas condiciones: (1) los datos se distribuyen solo como
    listas compiladas separadas, nunca dentro del código ni de `trackers.json`;
    (2) toda lista compilada que los incluya se licencia en su conjunto con
    GPL-3.0-only (o con CC-BY-SA-4.0 si solo hay datos CC-BY-SA y permisivos), y
    así consta en el manifiesto, en `NOTICE` y en las notas de la release; (3)
    cada release de esas listas adjunta su fuente (los ficheros de entrada tal
    como se descargaron) y, en MPL-2.0, el fichero original con su licencia; (4)
    la atribución y los avisos que exija cada licencia van en `NOTICE`, en la
    pantalla «Licencias» y en `README.md`. Ninguna de estas fuentes entra en
    `data/sources.json` hasta que `publish_lists.py` cumpla (2) y (3). **Siguen
    excluidas:** GPL-2.0-only, AGPL, ODbL, EPL, CDDL, CC-BY-SA-3.0 o anteriores y
    versiones adaptadas a un país, cualquier cláusula NC o ND, las licencias
    propias con obligaciones añadidas y las condiciones de uso que prohíban la
    descarga automatizada, el uso comercial o la redistribución. Cada fuente
    sigue necesitando su ficha y el veredicto del abogado. Dictamen:
    `docs/legal/dictamenes/2026-12-11-cambio-a-gpl-3.0-only.md`, §6.
```

**Mi recomendación**, dada la orden «ante la duda, se rechaza»: aprobar la viñeta, pero no incorporar ninguna
fuente *copyleft* en la v1. Hoy no hace falta ninguna, y la precondición técnica tiene un coste. La viñeta sirve
para que una fuente así no se rechace de forma automática en el futuro.

## 7. Riesgos y recomendaciones

### 7.1 Exención de garantía y de responsabilidad (§15 a §17) en Derecho español

- **El §15 y el §16** excluyen la garantía y la responsabilidad «to the extent permitted by applicable law»
  (§15) y «unless required by applicable law» (§16). **El §17** pide al juez que aplique la ley local más
  próxima a una renuncia total, salvo que haya precio.
- **Límites en España:** (1) la responsabilidad por dolo no se puede renunciar (art. 1102 CC). (2) Frente a
  consumidores, las cláusulas que excluyen la responsabilidad por daños, muerte o lesiones son abusivas
  (art. 86 TRLGDCU), aunque el régimen de conformidad de contenidos digitales **no se aplica** al software
  libre gratuito (art. 114.2.h) TRLGDCU), y EgtKorin no recoge datos personales (art. 59.4 TRLGDCU). (3) La
  responsabilidad por productos defectuosos de la Directiva 2024/2853 **no se aplica** al software libre que
  se desarrolla o suministra fuera de una actividad comercial (art. 2.2 y considerando 14). EgtKorin es
  gratuito, no tiene publicidad, donaciones ni datos, y encaja ahí. Si algún día cobrara, o aceptara
  donaciones o patrocinios que lo convirtieran en actividad comercial, habría que revisarlo. **La ley española
  de transposición está pendiente de verificar.**
- **Conclusión:** el riesgo es **bajo** y no cambia respecto a Apache-2.0 (§7 y §8 de Apache tienen el mismo
  alcance). **Recomendación:** el «Aviso legal» del Plan 6 debe decir en español que la app se ofrece «tal
  cual», sin garantía de detectar todo, y con la responsabilidad limitada **en la medida en que la ley lo
  permita**. Debe salvar expresamente el dolo y los derechos irrenunciables de los consumidores, y debe
  basarse en §15 a §17 de la GPLv3, no en Apache. No conviene añadirlo como término del §7(a) (ver §4.7).

### 7.2 Marca «EgtKorin»

La GPL no protege el nombre. El término (e) solo **no concede** derechos de marca, y no los crea. Hoy
«EgtKorin» es un signo **no registrado**. En España, el signo no registrado tiene una protección débil: las
acciones de competencia desleal por confusión o imitación (arts. 6 y 11 de la Ley 3/1991; referencia por
confirmar en su redacción vigente) y la notoriedad. Con una app antimalware, el riesgo realista es que alguien
publique una versión con *malware* con el mismo nombre. Para mitigarlo, de menor a mayor coste: (1) los
términos (c), (d) y (e) del §4.7; (2) la huella del certificado de firma publicada en el `README.md` (ya
existe); (3) una búsqueda de anterioridades (TMview, OEPM, EUIPO) antes de la primera APK, para no ser el
**demandado** si el nombre choca con una marca anterior en las clases 9 y 42; (4) si el titular quiere, el
registro como marca española o de la UE. Las decisiones (3) y (4) son del titular. Mi recomendación mínima es
la búsqueda (3).

### 7.3 Contribuciones futuras: ¿DCO o no?

- Hoy no hay terceros. Cuando lleguen, su código entrará con GPL-3.0-only («inbound = outbound»). El titular
  **ya no podrá** volver a cambiar la licencia ni ofrecer otra para esa parte sin su consentimiento.
- **Recomiendo el DCO 1.1** (<https://developercertificate.org/>): una línea `Signed-off-by` en cada *commit*
  y una comprobación en la CI. Certifica el origen y el derecho a contribuir sin ceder derechos. Es ligero y
  coherente con un proyecto pequeño. Atención: el apartado (d) del DCO dice que el registro de la firma
  (nombre y correo) se conserva para siempre. Hay que avisar de ello en `CONTRIBUTING.md` y admitir
  seudónimos, igual que hace el titular.
- **Un CLA con cesión** (como el de la FSF, FAQ `#AssignCopyright`) facilita hacer valer la licencia y la
  reversibilidad, pero ahuyenta a los colaboradores y exige un contrato por escrito (art. 45 TRLPI) con datos
  personales. **No lo recomiendo** para este proyecto.
- **Contribuciones generadas con IA por terceros:** pedir en `CONTRIBUTING.md` que se declare, y aplicar la
  regla «no copiar a nadie».
- Las decisiones son del titular: DCO sí o no, y si se admiten contribuciones externas.

### 7.4 Componentes previstos

- **V2, WireGuard.**
  - `wireguard-go` (MIT), `boringtun` (BSD-3-Clause) y la librería `wireguard-android` (Apache-2.0) son
    compatibles con GPL-3.0-only.
  - **Atención:** `wireguard-android` compila también `libwg.so` y `libwg-quick.so` desde `wireguard-tools`,
    cuyo `COPYING` es **GPL v2**. Si fuera GPL-2.0-only, sería **incompatible** con GPL-3.0-only. Hay que
    verificar la licencia de cada fichero antes de usarlo, o no usar esa parte (el *backend* en espacio de
    usuario no la necesita).
  - El módulo de Linux es GPL-2.0 y no se distribuye.
  - `gotatun` (MPL-2.0) es compatible por el §3.3 de la MPL, pero hoy lo excluye la política de dependencias:
    necesita decisión nominativa.
  - **Marca:** «WireGuard» es una marca registrada de Jason A. Donenfeld, y su política prohíbe usarla en el
    nombre del producto o para sugerir «similarity, compatibility, or relatedness». Ningún texto de la app ni
    de la tienda debe usarla sin autorización escrita.
- **V2, Arti** (Tor en Rust): `arti-client` y `tor-proto` 0.49.0 son «MIT OR Apache-2.0», compatibles. Habrá
  que pasar todo su árbol de dependencias por `cargo deny` cuando se integre: es grande y puede traer otras
  licencias. «Tor» también es una marca (no lo he verificado hoy).
- **V3, Gemma 4:** Apache-2.0 según Google (2 de abril de 2026). Es compatible con GPLv3, y los pesos son
  además un agregado de datos. **Condiciones:** comprobar la licencia del *checkpoint* concreto (tarjeta y
  `LICENSE` en Hugging Face; había una queja de que faltaba el fichero), no usar versiones cuantizadas de
  terceros sin revisar su licencia, conservar el `NOTICE` de Apache, y hacer un análisis propio del
  Reglamento (UE) 2024/1689 cuando se diseñe la v3.

### 7.5 Matriz de riesgos

| Riesgo | Prob. | Impacto | Mitigación |
|---|---|---|---|
| Un tercero usa una versión anterior con Apache-2.0 en un producto cerrado | Media | Bajo (pérdida de *copyleft*, sin responsabilidad) | Inevitable; etiqueta `apache-2.0-final` |
| Parte del código sin protección por ser generado por IA, y GPL no exigible sobre ella | Media | Bajo | Documentar la intervención humana (ya hecho en especificaciones y PR) |
| `cargo deny` falla tras el cambio y alguien añade `GPL-3.0-only` a `allow` global | Media | Medio (entraría una crate GPL de terceros sin revisar) | Excepciones por crate (§5.2) |
| APK sin el texto de la GPL ni el de Apache, o sin los avisos MIT, BSD y Unicode | **Alta hoy** | Medio | §4.6 y §4.8 antes de la primera `v*` |
| Rama atrasada con cabecera Apache-2.0 | Media | Bajo | Comprobación SPDX en la CI |
| Versión con *malware* que usa el nombre «EgtKorin» | Baja | Alto (reputación) | Términos (c) a (e), huella del certificado, búsqueda o registro de marca |
| Componente GPL-2.0-only en la v2 (`wireguard-tools`) | Media | Alto (incompatibilidad) | Verificación por fichero o no usarlo; `cargo deny` y `licensee` |
| Reclamación por daños del antimalware | Baja | Medio | §15 a §17, aviso legal español, art. 2.2 de la Directiva 2024/2853 y art. 114.2.h) TRLGDCU |

## 8. Límites

- Análisis según el Derecho español y de la UE y las licencias citadas, leídas el 2026-12-11. No es un
  dictamen de Derecho de EE. UU. (registro de *copyright* de resultados de IA) ni de otros países.
- No he ejecutado `cargo deny` (no está instalado aquí) ni `:app:licensee` (escribiría en el repositorio). La
  lista Gradle sale de `NOTICE` y `docs/android.md`. La afirmación de que cargo-deny comprueba las crates del
  *workspace* se basa en su documentación (existe el campo `private` para ignorarlas), y el implementador debe
  confirmarla con la prueba del §5.2.
- No he leído la licencia fichero por fichero de `wireguard-tools`, ni las de Gemma 4 en Hugging Face, ni he
  buscado anterioridades de «EgtKorin».
- Pendiente de verificar a fecha de hoy: la transposición española de la Directiva 2024/2853 y la redacción
  vigente de los arts. 6 y 11 de la Ley 3/1991.
- No he editado ni versionado nada del repositorio. Este dictamen es el único fichero escrito.

## 9. Resumen para el titular

Puedes pasar EgtKorin a GPL-3.0-only tú solo: no hay nadie más con derechos sobre el código, y Anthropic te
cede los suyos, si los tuviera. Lo publicado hasta hoy sigue con Apache-2.0 y no se puede retirar, pero aún no
hay ninguna APK publicada, así que es buen momento. Todas las librerías y fuentes de datos que usas son
compatibles. JUnit (EPL) y libFuzzer solo se usan en pruebas y no cuentan. No basta con cambiar `LICENSE`: la
APK debe llevar el texto de la GPL y mostrarlo en «Licencias», cada release debe enlazar su código fuente, y hay
que ajustar `cargo-deny` sin abrir la puerta a otras crates GPL. Te recomiendo dejar tus listas de datos con
Apache-2.0 y añadir a `NOTICE` cuatro términos del art. 7 que protegen el nombre frente a copias con
*malware*. Además, hay que corregir antes de la primera APK un fallo que ya existía: faltan en la APK los
textos de Apache y los avisos MIT, BSD y Unicode de las librerías.

## 10. Decisiones que corresponden al titular

1. **Confirmar el cambio a GPL-3.0-only** y hacerlo con una PR abierta o fusionada por ti (Egt17baa), con la
   declaración del §4.1.
2. **Datos propios:** opción A (siguen con Apache-2.0, **recomendada**) u opción B (todo GPL-3.0-only).
3. **Términos adicionales del §7:** añadir (b), (c), (d) y (e) (**recomendado**), solo algunos, o ninguno. Si
   añades alguno, va la segunda línea de cabecera en cada fichero.
4. **Titular que figura en el copyright:** «Egt17baa» (**recomendado**) o «EgtKorin contributors».
5. **Etiqueta `apache-2.0-final`** en el último *commit* con Apache-2.0, y su mención en `README.md` y `NOTICE`.
6. **Nueva política de datos del §6:** aprobar la viñeta (CC-BY-SA-4.0, GPL-3.0, LGPL, MPL-2.0 con condiciones
   y precondición técnica), aprobarla solo en parte, o mantener la actual.
7. **Avisos de terceros en la APK (§4.8):** aprobar el método. Para Rust, por ejemplo `cargo-about`, que
   necesita tu aprobación como herramienta de compilación nueva.
8. **Contribuciones externas:** admitirlas o no y, si se admiten, DCO (**recomendado**) o CLA.
9. **Marca «EgtKorin»:** solo la búsqueda de anterioridades (**recomendada**), o también el registro (OEPM o
   EUIPO).
10. **Mención de la autoría asistida por IA** en `README.md` o `CONTRIBUTING.md` (opcional; la recomiendo por
    transparencia).

## Decisiones del titular (2026-12-11)

Declaración del titular, en sus palabras: «GPL-3.0-only, hazlo tú». Como único titular de los derechos sobre el código de EgtKorin, Egt17baa decide cambiar la licencia del proyecto de Apache-2.0 a GPL-3.0-only. Esta declaración se repetirá en la descripción de la PR final a main, que fusiona el propio titular.

1. Cambio a GPL-3.0-only: confirmado. Se aplica en la rama de trabajo y llega a main con la PR final de la v1, abierta para que la fusione el titular.
2. Datos propios (`data/`): opción A, siguen con Apache-2.0.
3. Términos adicionales del art. 7 en NOTICE: (b), (c), (d) y (e). Sin (a) ni (f).
4. Titular del copyright: «Egt17baa».
5. Etiqueta `apache-2.0-final` en el último commit con Apache-2.0, mencionada en README y NOTICE: sí.
6. Nueva política de datos: ampliación aprobada (CC-BY-SA-4.0, GPL-3.0-only, GPL-3.0-or-later, LGPL-3.0 y MPL-2.0, con las condiciones de este dictamen). Condición previa: `publish_lists.py` adjunta la fuente de cada lista compilada. Cada fuente nueva sigue necesitando la aprobación del titular.
7. Textos completos de licencias de terceros en la APK: herramienta `cargo-about` aprobada (solo compilación).
8. Contribuciones externas: no se admiten por ahora.
9. Marca «EgtKorin»: solo búsqueda de anterioridades; sin registro por ahora.
10. Autoría asistida por IA: se menciona en README.

## Adenda (2026-12-11): proyecto gratuito y sin ánimo de lucro

El titular confirma que EgtKorin es, en principio, gratuito y sin ánimo de lucro, y que no tiene publicidad ni
donaciones. **No cambia ninguna recomendación y refuerza tres conclusiones:**

1. **Responsabilidad.** El riesgo sigue siendo bajo. EgtKorin queda dentro de la exclusión del software libre
   ajeno a una actividad comercial (art. 2.2 Directiva 2024/2853) y de la del art. 114.2.h) TRLGDCU (§7.1).
   Si algún día se aceptan donaciones, patrocinios o pagos, hay que revisarlo.
2. **Marca.** Es dudoso que haya «uso en el tráfico económico» del signo, así que el riesgo de marca también es
   bajo (dictamen no publicado, `docs/legal/fuentes-de-datos.md` §10.7).
3. **Datos con licencias no comerciales (NC) o sin obras derivadas (ND).** Siguen excluidos, aunque el proyecto
   no tenga ánimo de lucro. La GPLv3 (§10) prohíbe imponer restricciones adicionales a los destinatarios, que
   pueden redistribuir con fines comerciales. Además, las condiciones NC y ND no son libres (FSF) y no se pueden
   trasladar a quien recibe la APK o las listas.

## Adenda — lectura de los textos (2026-12-11)

He leído los textos de la rama `gpl` (*worktree* `.worktrees/gpl`, *commit* `2e1e30d`) antes de que se
fusione. Los he comparado con este dictamen, con las decisiones del titular y con la regla «en caso de duda,
se rechaza». Ningún texto usa «KORIN» solo como nombre.

- `korin-core`, `korin-jni` y los demás nombres internos de los *crates* aparecen en `NOTICE`, pero son
  identificadores técnicos, no uso como marca.
- Se cambiarán cuando el titular cambie el nombre del proyecto.

### Precondición que no se cumple todavía: la etiqueta `apache-2.0-final`

`NOTICE` y `README.md` afirman que existe la etiqueta `apache-2.0-final` en el *commit*
`bcb89e110c0800fb78c78894eea5e7210205d1a2ff1d67da559957f1c60990e4`. He comprobado lo siguiente:

- El *commit* existe. Es el padre del primer *commit* del cambio de licencia, y su `LICENSE` es la Apache 2.0.
- El repositorio usa SHA-256, así que un *hash* de 64 caracteres es correcto.
- **La etiqueta no existe**, ni en local ni en `origin`. Solo existe `lists-current`.

Hay que **crear y publicar la etiqueta** `apache-2.0-final` en ese *commit* **antes** de fusionar (decisión 5
del titular). Si no, los dos textos afirman un hecho falso.

### 1. `NOTICE`

- **Cabecera GPL:** OK.
  - Es el aviso estándar de la FSF, adaptado a «version 3 only».
  - Remite a las secciones 15 a 17.
  - Dice dónde está la fuente correspondiente (la etiqueta y el archivo adjunto de cada `vX.Y.Z`).
  - Separa las versiones Apache anteriores y los datos propios Apache.
- **Términos (c), (d) y (e):** OK. Coinciden con el §5.4.3 y con la decisión 3 del titular.
- **Término (b): cambiar.** Exigir el fichero `NOTICE` «intact» a toda versión modificada va más allá de
  lo que permite el §7(b), que solo autoriza a exigir que se conserven avisos «razonables».
  - Con ese texto, quien quite una dependencia no podría quitar su aviso, y quien añada otra no podría
    añadir el suyo.
  - Un término que excede el §7 es una «further restriction» que el destinatario puede eliminar (§7,
    párrafo 4). Eso debilitaría el término entero.
  - El error estaba ya en mi propuesta del §5.4.3. Lo corrijo aquí.

  **Actual:**

  ```
  (b) Every copy and every modified version must keep this NOTICE file intact,
      including the third-party notices and the data source attributions, and
      must keep showing them in the app's Appropriate Legal Notices.
  ```

  **Sustituir por:**

  ```
  (b) Every copy and every modified version must preserve, in this NOTICE file
      and in the app's Appropriate Legal Notices, the copyright notice, these
      additional terms, and the third-party notices and data source
      attributions that apply to the material it contains. Notices may be
      added.
  ```

### 2. `README.md`

- **Línea 2, «App antimalware para Android.»:** OK. Es descriptiva y no promete eficacia.
- **Sección «Licencia»:** OK. Coincide con el §5.4.4. Las salvedades son la etiqueta pendiente (ver arriba)
  y la frase sobre el nombre, que es correcta (§7(e)).
- **Frase de proyecto sin ánimo de lucro (es/en):** OK. «En principio» evita prometerlo para siempre.
- **«Por ahora no se aceptan contribuciones externas»:** OK. Coincide con la decisión 8.
- **Línea de la IA: cambiar.** «Se escribe con ayuda de IA» se queda corto frente a los hechos: 462 de los
  466 *commits* son de Claude. Además, «bajo la revisión del titular» afirma una revisión de todo el código
  que no consta. La mención de «Claude» y de «Anthropic» es un uso descriptivo admisible (art. 37 LM), pero
  conviene descartar expresamente que Anthropic respalde el proyecto.

  **Actual:**

  > El código de EgtKorin se escribe con ayuda de IA (Claude, de Anthropic), bajo la dirección y la revisión
  > del titular, Egt17baa.

  **Sustituir por:**

  > La mayor parte del código de EgtKorin la genera una IA (Claude, de Anthropic) por encargo y bajo la
  > dirección del titular, Egt17baa, que decide qué se publica. Anthropic no patrocina ni respalda este
  > proyecto.

### 3. Pantalla «Licencias» y cadenas `licenses_*`

- **Orden:** OK. Coincide con el §5.2.
  1. Cabecera de `NOTICE`, con la versión y el enlace a la fuente de esa versión.
  2. Texto completo de la GPL v3.
  3. Resto de `NOTICE`: términos del §7, avisos de terceros y datos.
  4. Texto de la Apache 2.0.
  5. Licencias de terceros de Rust.
  6. Licencias de terceros de Android.
  - El texto se puede seleccionar y no se resume.
- **Enlace a la fuente:** OK. `sourceUrl` apunta a la etiqueta `vX.Y.Z` en una *release*, al *commit* en una
  compilación de prueba y, en otro caso, al repositorio.
- **Títulos** (`licenses_gpl_open`, `licenses_apache_title`, `licenses_rust_title`,
  `licenses_android_title`, `licenses_version`, `licenses_source`, etc.): OK.
- **`licenses_intro`: cambiar.** «Sin ninguna garantía», sin más matiz, promete una exclusión que la ley
  española no admite en todos los casos (art. 1102 CC; §15 y §16 de la GPL: «to the extent permitted by
  applicable law»). Hay que recoger ese límite.
  - **`values/strings.xml`. Actual:** «EgtKorin is free software under the GNU General Public License,
    version 3 (GPL-3.0-only), and comes with no warranty. Here are…»
    **Sustituir por:** «EgtKorin is free software under the GNU General Public License, version 3
    (GPL-3.0-only), and comes with no warranty, to the extent permitted by applicable law (sections 15 and 16
    of the licence). Here are…» El resto no cambia.
  - **`values-es/strings.xml`. Actual:** «EgtKorin es software libre con la Licencia Pública General de GNU,
    versión 3 (GPL-3.0-only), y se ofrece sin ninguna garantía. Aquí están…»
    **Sustituir por:** «EgtKorin es software libre con la Licencia Pública General de GNU, versión 3
    (GPL-3.0-only), y se ofrece sin ninguna garantía, en la medida en que lo permita la ley aplicable
    (secciones 15 y 16 de la licencia). Aquí están…» El resto no cambia.

### 4. Notas de la *release* (`.github/workflows/release.yml`)

**OK.** El texto es «Licencia: GPL-3.0-only (LICENSE.txt; términos adicionales y avisos de terceros en
NOTICE.txt). Código fuente correspondiente: https://github.com/…/tree/<etiqueta> y el archivo … adjunto
(SHA-256 …)». Cumple el §6(d):

- la fuente correspondiente se ofrece desde el mismo lugar que la APK;
- el archivo se genera con `git archive` del *commit* compilado, y no hay `export-ignore` que excluya nada;
- se adjuntan `LICENSE.txt` y `NOTICE.txt`.

Sigue vigente la regla de **no borrar nunca** las etiquetas `v*` ni los archivos de fuentes de las
*release* publicadas.
