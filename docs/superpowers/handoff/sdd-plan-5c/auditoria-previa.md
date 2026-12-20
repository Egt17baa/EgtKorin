<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# Plan 5c, tarea 0: auditoría previa (dependencias, ganchos y fuentes sin confirmar)

Fecha: 2026-12-20. Base: `1f375ae`. Toolchain del repositorio: Rust 1.100.1. Todo el trabajo de prueba se hizo
fuera del repositorio (scratchpad); **no se añade ninguna dependencia al repositorio** en esta tarea.

## Candidatas «necesita aprobación del usuario»

**Ninguna dependencia nueva fuera de las aprobadas** (`idna` y `com.google.zxing:core`, spec §8 y §10). Las
indirectas de `idna` tienen todas licencias de la lista permitida para indirectas.

**Fuentes que esperan una decisión del titular:** ninguna por cuenta, clave o registro. NetAPI queda **fuera de la
V1 por decisión del titular (2026-12-20)** y no se ha investigado.

## Resumen de valores fijados

| Qué | Valor |
|---|---|
| `idna` | **1.1.0** (`idna = "=1.1.0"`), checksum del índice `3b0875f23caa03898994f6ddc501886a45c7d3d62d04d2d90788d47be1b1e4de` |
| `idna_adapter` (indirecta, por defecto) | **1.2.2**, checksum `cb68373c0d6620ef8105e855e7745e18b0d00d3bdb07fb532e434244cdb9a714` |
| `com.google.zxing:core` | **3.6.0**; JAR sha256 `79f35eddfe9d72b3a0c84324a712d6fd4c14263e34cff15cb2ab1f3fad6e5392`, POM sha256 `a884255d5a202f953692cf7a9df34f617fdd434890b807e6b9d20b3bb1a81105` (la entrada de `verification-metadata.xml` la genera la CI) |
| Photo Picker | `androidx.activity:activity` 1.13.0, ya dependencia (vía `activity-compose` 1.13.0): **sin artefacto nuevo** |
| Zscaler `threatlabz/iocs` | Público, sin cuenta ni clave; ver §4.1 |
| jcoscia `evasive-ads-blocklist` | Público, sin cuenta ni clave; ver §4.2 |

## 1. `idna`

### 1.1 Versión

**1.1.0 es la última estable**, según dos fuentes:

- crates.io, API `https://crates.io/api/v1/crates/idna`: `max_stable_version` = `newest_version` = `1.1.0`
  (publicada 2025-08-21, no retirada, `license` «MIT OR Apache-2.0», `rust_version` 1.57). Las anteriores: 1.0.3
  (2024-11-04), 1.0.2, 1.0.1, 1.0.0.
- Repositorio `servo/rust-url` (https://github.com/servo/rust-url/, leído con `git` anónimo): en `main`
  (`8bb36990f93d10646cd2326b47ba8a8e747a6775`, 2026-12-17) `idna/Cargo.toml` dice `version = "1.1.0"`,
  `license = "MIT OR Apache-2.0"`; el cambio a 1.1.0 entra en `91377f48bf35011d042aa5abef9e7f2a0a625aaa`
  («Bump versions (#1062)», 2025-08-21), la misma fecha que crates.io. Nota: el repositorio no tiene etiqueta
  `idna-v1.1.0` (la última de ese estilo es `idna-v1.0.3`); la coincidencia de versión y fecha entre `main` y
  crates.io es la segunda fuente.

Dependencias declaradas en `idna/Cargo.toml` de `main`: `utf8_iter` 1.0.4, `smallvec` 1.13.1 (`const_generics`),
`idna_adapter` "1"; features por defecto `std` y `compiled_data` (que activa `idna_adapter/compiled_data`).

`idna_adapter` (https://crates.io/api/v1/crates/idna_adapter; repositorio https://github.com/hsivonen/idna_adapter):
última estable **1.2.2** (2026-04-27, «Apache-2.0 OR MIT», `rust_version` 1.86). Es la que resuelve Cargo con
`idna_adapter = "1"` y usa ICU4X 2.x (`icu_normalizer` + `icu_properties`).

### 1.2 Árbol de indirectas (`cargo tree -e normal`)

Proyecto de prueba con solo `idna = "=1.1.0"` (features por defecto), Rust 1.100.1:

```
idna v1.1.0
├── idna_adapter v1.2.2
│   ├── icu_normalizer v2.4.0
│   │   ├── icu_collections v2.4.0
│   │   │   ├── displaydoc v0.2.7 (proc-macro)
│   │   │   │   ├── proc-macro2 v1.0.107
│   │   │   │   │   └── unicode-ident v1.0.27
│   │   │   │   ├── quote v1.0.47
│   │   │   │   └── syn v3.0.10
│   │   │   ├── potential_utf v0.1.6
│   │   │   │   └── zerovec v0.11.9
│   │   │   │       ├── yoke v0.8.4
│   │   │   │       │   ├── stable_deref_trait v1.2.1
│   │   │   │       │   ├── yoke-derive v0.8.4 (proc-macro) [+ synstructure v0.14.0]
│   │   │   │       │   └── zerofrom v0.1.8
│   │   │   │       │       └── zerofrom-derive v0.1.8 (proc-macro) [+ synstructure]
│   │   │   │       └── zerovec-derive v0.11.7 (proc-macro)
│   │   │   ├── utf8_iter v1.1.0
│   │   │   │   └── utf_types v1.0.0
│   │   │   ├── yoke, zerofrom, zerovec (*)
│   │   ├── icu_normalizer_data v2.4.0
│   │   ├── icu_provider v2.4.0
│   │   │   ├── icu_locale_core v2.4.0
│   │   │   │   ├── litemap v0.8.3
│   │   │   │   ├── tinystr v0.8.5
│   │   │   │   ├── writeable v0.6.4
│   │   │   │   └── zerovec (*)
│   │   │   ├── writeable v0.6.4
│   │   │   ├── zerotrie v0.2.5
│   │   │   └── yoke, zerofrom, zerovec (*)
│   │   ├── smallvec v1.16.7
│   │   └── zerovec (*)
│   └── icu_properties v2.4.0
│       ├── icu_collections, icu_locale_core, icu_provider, zerotrie, zerovec (*)
│       └── icu_properties_data v2.4.0
├── smallvec v1.16.7
└── utf8_iter v1.1.0 (*)
```

Añadido a una copia del espacio de trabajo `core/` (en el scratchpad), Cargo bloquea **26 paquetes nuevos**; no
cambia la versión de ningún paquete que ya estaba en `core/Cargo.lock` (el diff del lock solo tiene inserciones).
`syn` 3.0.10, `proc-macro2`, `quote` y `unicode-ident` ya estaban.

### 1.3 Licencias (contra spec v1 §5 y `core/deny.toml`)

Licencias leídas de `cargo metadata` (campo `license` de cada crate publicado):

| Crate | Versión | Licencia | Encaje |
|---|---|---|---|
| idna | 1.1.0 | MIT OR Apache-2.0 | directa: MIT/Apache |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | indirecta permitida |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | permitida |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | permitida |
| smallvec | 1.16.7 | MIT OR Apache-2.0 | permitida |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | permitida |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | permitida (solo compilación, proc-macro) |
| synstructure | 0.14.0 | MIT | permitida (solo compilación) |
| icu_collections, icu_locale_core, icu_normalizer, icu_normalizer_data, icu_properties, icu_properties_data, icu_provider | 2.4.0 | Unicode-3.0 | indirecta permitida (spec v1 §5; spec 5c §8) |
| litemap 0.8.3, potential_utf 0.1.6, tinystr 0.8.5, writeable 0.6.4, yoke 0.8.4, yoke-derive 0.8.4, zerofrom 0.1.8, zerofrom-derive 0.1.8, zerotrie 0.2.5, zerovec 0.11.9, zerovec-derive 0.11.7 | — | Unicode-3.0 | indirecta permitida |

Ninguna fuera de la lista: no hay candidata «necesita aprobación del usuario».

**`cargo-deny` 0.22.3** (instalado solo en el scratchpad, no en el repositorio) sobre la copia de `core/` con
`idna`: `advisories ok, bans ok, licenses ok, sources ok`. Los avisos son los mismos que en la base sin `idna`
(duplicado `syn` 2/3 ya existente y licencias permitidas no encontradas); `idna` no añade ninguno.

**RustSec** (`rustsec/advisory-db`, `c5d0516f42507460e57f18636b3dccc07e4344cb`, 2026-12-19): avisos sobre crates del
árbol, todos corregidos en las versiones resueltas: `idna` RUSTSEC-2024-0421 (corregido ≥ 1.0.0), `smallvec`
RUSTSEC-2018-0003/2018-0018/2019-0009/2019-0012/2021-0003 (corregido ≥ 1.6.1), `zerovec` RUSTSEC-2024-0347
(≥ 0.10.4) y `zerovec-derive` RUSTSEC-2024-0346 (≥ 0.10.3). Ningún aviso `unmaintained` ni `unsound` vigente.

**MSRV:** la más alta del árbol es 1.88 (ICU4X 2.4.0); el espacio de trabajo exige 1.100. Sin problema.

Para la Tarea 2: `core/about.toml` ya acepta Unicode-3.0, así que `LICENSES/third-party-rust.txt` se regenera sin
tocar la configuración; `core/fuzz/Cargo.lock` también recibirá el árbol.

### 1.4 Tamaño en `libkorin_jni.so` (arm64, release)

Método: NDK r30 fijado (`android-ndk-r30-linux.zip`, sha256 `753611f4…4df2`, el de `android/sdk-versions.properties`),
`cargo ndk 4.1.2 -t arm64-v8a --platform 34 build --release -p korin-jni` con `core/.cargo/config.toml` (16 KB). Para
que el enlazador no descarte `idna` por no usarse, la copia «después» añade a `korin-jni` una función de prueba
`extern "C"` que llama a `idna::domain_to_ascii` (solo en el scratchpad).

| | Antes | Con `idna` | Diferencia |
|---|---|---|---|
| `.so` tal como sale de cargo-ndk | 2 437 288 B | 2 628 304 B | **+191 016 B (≈ +187 KiB)** |
| Tras `llvm-strip --strip-all` (lo que hace AGP al empaquetar) | 1 658 128 B | 1 823 840 B | **+165 712 B (≈ +162 KiB)** |
| `gzip -9` de la versión sin símbolos (orientativo de la APK) | 816 374 B | 885 374 B | +69 000 B (≈ +67 KiB) |

Es casi todo datos de normalización y propiedades Unicode de ICU4X (`compiled_data`). Por ABI; las tres ABIs
suman unas tres veces eso. Alternativa no evaluada (la spec pide la opción por defecto): fijar `idna_adapter` a
1.1 (backend `unicode-rs`) sería más pequeño pero cambia de árbol y de licencias; no se propone.

## 2. ZXing (`com.google.zxing:core`)

### 2.1 Versión

**3.6.0 es la última estable**, según dos fuentes:

- Maven Central, `https://repo1.maven.org/maven2/com/google/zxing/core/maven-metadata.xml`: `<latest>3.6.0</latest>`,
  `<release>3.6.0</release>`, `lastUpdated` 20261219235253. Anteriores: 3.5.4, 3.5.3…
- Repositorio `zxing/zxing` (https://github.com/zxing/zxing): etiqueta `zxing-3.6.0`
  (`c3c55cb37fc53ed4da1790d09e58a6f889f1000d`, commit `438c36208697bc18759c287beab582d2288ebc21`,
  «[maven-release-plugin] prepare release zxing-3.6.0», 2026-12-19); `core/pom.xml` de la etiqueta:
  `<version>3.6.0</version>`. La API de releases de GitHub y la página
  https://github.com/zxing/zxing/releases/tag/zxing-3.6.0 no se pudieron leer desde este entorno (403 del proxy);
  la etiqueta se leyó con `git` anónimo, como en la auditoría del Plan 5b.

**Aviso:** 3.6.0 salió **ayer** (2026-12-19). Frente a 3.5.4 (2025-11-11) trae unas 120 confirmaciones, muchas de
robustez del decodificador (p. ej. «Handle NaN moduleSize in QR Detector», «Fix Tier 3 bugs in core
ECI/QR/DM/MultiFormat/MaxiCode», «Validate … RGBLuminanceSource dimensions against negative/overflow»). Se
recomienda 3.6.0; la comprobación de «última estable» se repite antes de la Tarea 21 por si sale un 3.6.1.

**Plan B:** 3.5.4 (2025-11-11, etiqueta `zxing-3.5.4`, también en Maven Central), si en la Tarea 21 aparece una
regresión en 3.6.0. Si sale un 3.6.1, se audita igual que aquí (dos fuentes, licencia, dependencias, API del §2.3)
antes de fijarlo. En los dos casos la Tarea 21 vuelve a comprobar la API del §2.3 en la versión elegida.

### 2.2 Licencia y dependencias

- Apache-2.0: `LICENSE` de la etiqueta («Apache License, Version 2.0, January 2004»); `zxing-parent-3.6.0.pom`
  declara «The Apache Software License, Version 2.0»; el `MANIFEST.MF` del JAR, `Bundle-License` igual.
- **Ninguna dependencia transitiva**: `core-3.6.0.pom` solo tiene `junit` con `<scope>test</scope>`; no hay
  `.module` de Gradle publicado (404), así que Gradle usa el POM.
- Artefactos descargados de Maven Central; el SHA-1 calculado coincide con el `.sha1` publicado
  (JAR `3edf055e…8b50`, POM `ea2563a5…6dc6`). Los sha256 están en el resumen; la entrada definitiva de
  `verification-metadata.xml` la genera la CI.
- Bytecode Java 8 (major 52; `Java-Version: 8` en el manifiesto): compatible con D8/minSdk 34.
- El repositorio zxing/zxing tiene un `NOTICE` (avisos de Barcode4J y otros); el JAR no lleva `META-INF/LICENSE` ni
  `NOTICE`. Para `NOTICE` del proyecto: copiar el aviso Apache-2.0 de ZXing y revisar si el `NOTICE` del
  repositorio de ZXing aplica a `core` (Tarea 21, abogado).

### 2.3 API pedida por el plan

Comprobado en el código de la etiqueta y con `javap` sobre el JAR publicado:

- `com.google.zxing.DecodeHintType.ALSO_INVERTED` existe («If true, also tries to decode as inverted image»).
- `com.google.zxing.multi.qrcode.QRCodeMultiReader` existe: `public Result[] decodeMultiple(BinaryBitmap)` y
  `decodeMultiple(BinaryBitmap, Map<DecodeHintType,?>)`.

**Hallazgo para la Tarea 21:** `ALSO_INVERTED` **solo lo atiende `MultiFormatReader`** (`MultiFormatReader.java`,
líneas 181–193: repite los lectores con `image.invert()`). `QRCodeMultiReader.decodeMultiple` pasa los `hints` al
detector y al decodificador, pero **no** prueba la imagen invertida. Y `BinaryBitmap.invert()` es de paquete (no
pública). Para leer QR invertidos con `QRCodeMultiReader` hay que hacer una segunda pasada a mano con
`BinaryBitmap(HybridBinarizer(source.invert()))`: `LuminanceSource.invert()` es pública y es lo que usa
`BinaryBitmap.invert()` por dentro, así que es la opción más simple. También vale
`BinaryBitmap(HybridBinarizer(InvertedLuminanceSource(source)))` (`InvertedLuminanceSource` es pública). Esto no
añade dependencias; es un cambio de diseño de la Tarea 21 que se lleva al director.

## 3. Photo Picker

`ActivityResultContracts.PickVisualMedia` está en `androidx.activity:activity` **1.13.0**, que ya es dependencia
(el `.module` de `activity-compose` 1.13.0 de https://dl.google.com/android/maven2/ pide `activity` 1.13.0; las
dos están en `android/gradle/verification-metadata.xml`):

- `activity-1.13.0.aar` descargado de Google Maven: sha256 `bd4f19a5…7ee1`, **el mismo** que fija
  `verification-metadata.xml`.
- `javap` sobre su `classes.jar`: clase `androidx.activity.result.contract.ActivityResultContracts$PickVisualMedia`
  (con `ImageOnly`, `isPhotoPickerAvailable(Context)`), y `androidx.activity.result.PickVisualMediaRequest`.
- `rememberLauncherForActivityResult` está en `activity-compose` 1.13.0 (`androidx/activity/compose/ActivityResultRegistryKt`).
- El manifiesto de `activity` 1.13.0 no declara permisos. Con minSdk 34 el selector del sistema
  (`MediaStore.ACTION_PICK_IMAGES`) está siempre disponible: sin permiso de almacenamiento.

**Sin artefacto nuevo.**

## 4. Fuentes sin formato confirmado

**NetAPI** (`sinkholes=0`): **fuera de la V1 por decisión del titular (2026-12-20)**. No se ha investigado.

### 4.1 Zscaler ThreatLabz IOCs

- Repositorio: https://github.com/threatlabz/iocs, rama por defecto `main`, último commit
  `8c01e81246110265aa99994bf9aa77fa59554317` (2026-10-29). Público: **sin cuenta, clave ni registro**.
- Licencia: `LICENSE` MIT, «Copyright (c) 2022 Zscaler ThreatLabz» (igual que el dictamen §3.15).
- Descarga documentada: el README no documenta ninguna descarga (solo enlaza Twitter y el blog). Las vías son las
  de GitHub:
  - archivo completo: `https://github.com/threatlabz/iocs/archive/refs/heads/main.zip` (el mismo patrón que
    `eset-malware-ioc` y `talos-iocs` en `data/sources.json`). **No se pudo descargar desde este entorno** (403 del
    proxy de la sesión para ese repositorio, igual con `codeload.github.com`); es una limitación del entorno, no de
    la fuente. La CI debe comprobar la estructura del zip (directorio raíz `iocs-main/`).
  - ficheros sueltos: `https://raw.githubusercontent.com/threatlabz/iocs/main/<campaña>/hashes.txt` (se probó
    `purecrypter/hashes.txt` en el commit fijado: 200, `text/plain`).
- Formato (leído con `git` anónimo, 57 entradas en la raíz, una carpeta por campaña): 109 `.txt`, 3 `.csv`,
  3 `.json`, YARA, y un `.php` y un `.hta` de muestra (no se descargan: quedan fuera de `members`).
  - **Todos los SHA-256 del repositorio (239 únicos) están en ficheros `*/hashes.txt`**: 20 de los 32 `hashes.txt`.
    Los otros 12 solo tienen MD5 o texto (p. ej. `apt36`, `havoc`, `sms_phishing`, `warhawk`) y no aportan nada.
  - 16 de los 20 son un SHA-256 por línea. Los otros: `bruteratel` y `nokoyawa` con líneas de título o `#`
    comentarios; `pryntstealer` es CSV con cabecera `SHA256,Malware`; `xenomorph` mezcla 20 MD5 y 2 SHA-256.
  - Ningún SHA-256 va dentro de una línea de texto que no sea CSV.
- Encaje con el canal: el formato existente `hashes` (`korin_core::hashset::parse_hash_lines`: ignora `#` y vacías,
  toma el primer campo de 64 hex de cada línea separada por comas y cuenta el resto como `skipped`) lee los 20
  ficheros tal cual. Propuesta para la Tarea 16: `archive: "zip"` y `members` con **los 20 ficheros útiles de forma
  explícita** (rutas dentro de la carpeta de campaña del zip):
  `ares/hashes.txt`, `blackbasta/hashes.txt`, `blackbyte/hashes.txt`, `bruteratel/hashes.txt`,
  `conti/hashes.txt`, `doppelpaymer/hashes.txt`, `dreambus/hashes.txt`, `emotet/hashes.txt`,
  `industrialspy/hashes.txt`, `mystic_stealer/hashes.txt`, `nokoyawa/hashes.txt`, `pikabot/hashes.txt`,
  `privateloader/hashes.txt`, `pryntstealer/hashes.txt`, `purecrypter/hashes.txt`, `qakbot/hashes.txt`,
  `raccoon/hashes.txt`, `trigona/hashes.txt`, `xenomorph/hashes.txt`, `zloader/hashes.txt`.
  Hay que comprobar si `members` admite una lista o solo un patrón. Opción B: el patrón `*/hashes.txt`. Lee los
  mismos 239 SHA-256, pero también abre los 12 ficheros sin SHA-256, y sus líneas MD5 o de texto inflan `skipped`
  en cada actualización. Los 20 MD5 de `xenomorph` inflan `skipped` en las dos opciones. Hay que comprobar además si
  el patrón de `members` cruza `/`. Por último, valorar si el formato nuevo `hashes-text` del plan sigue haciendo
  falta. Las URL, dominios y enlaces de Play del repositorio **no** entran (dictamen
  §3.15).

### 4.2 jcoscia evasive-ads-blocklist

- Repositorio: https://codeberg.org/jcoscia/evasive-ads-blocklist, rama `main`, último commit
  `12b832b599c5301f15f205d2abb543c3be27cf42` (2026-12-19 19:05:57 −05:00, «Adding new Adcash domains»). Público:
  **sin cuenta, clave ni registro**.
- Licencia: `LICENSE` = «Creative Commons Legal Code / CC0 1.0 Universal» (igual que el dictamen §3.7).
- Descarga: el README no da URL de descarga ni formato (dice que se actualiza «rapidly and automatically» con
  scripts y cron, que usa las *warninglists* de MISP y que hoy solo sigue Adcash). Ficheros:
  - `adcash.txt` en la raíz: **la lista**. URL: `https://codeberg.org/jcoscia/evasive-ads-blocklist/raw/branch/main/adcash.txt`.
    Formato: **un dominio por línea**, sin cabecera, sin comentarios, sin prefijo de hosts ni sintaxis adblock
    (p. ej. `rapidadexchange.com`, `usrpubtrck.com`, `orgbxuduuaoje.website`). Tamaño 186 750 B (API de Codeberg,
    blob `5a19ceae8f84a481b9a87020d05c8ef9be53dc46`). **Recuento: solo una estimación, «del orden de 9 000»
    dominios**, sacada del tamaño (unos 20 B por línea). No se contó: Codeberg no deja descargar el fichero desde
    este entorno, y WebFetch lo devuelve resumido y cortado a 100 000 caracteres, así que no da un recuento
    fiable. **La Tarea 17 no debe usar esta cifra para fijar límites** (`min_entries`, `max_bytes` u otros): tiene
    que medirla con `korin build` sobre la descarga real. Encaja en el formato existente `domains`.
  - `hosts/adcash.txt`: 44 B, solo «# This file intentionally left blank for now». **No usar.**
- **Codeberg bloquea la IP de este entorno** para `git` y HTTP directo (429, «Your IP address has been blocked by
  Codeberg»); los datos de arriba se leyeron con WebFetch (la página del repositorio, `raw/branch/main/…` y la API
  `api/v1/repos/…/contents`). Riesgo para la Tarea 17 y para `lists.yml`: si la CI de GitHub también recibe 429, la
  fuente falla cerrada. La Tarea 17 debe probar la descarga en la CI antes de darla por buena; el dictamen (§3.7)
  ya pide como máximo una descarga al día y admitir `codeberg.org` de forma explícita.

## 5. Lo que tiene que mostrar la CI (tareas posteriores)

- Tarea 2: `cargo deny` verde con `idna` (comprobado aquí con 0.22.3) y `LICENSES/third-party-rust.txt`
  regenerado con las crates Unicode-3.0.
- Tarea 21: regeneración de `verification-metadata.xml` con `com.google.zxing:core` 3.6.0 y los sha256 de la tabla.
- Tareas 16 y 17: descarga real de Zscaler (zip) y de jcoscia (Codeberg) desde la CI.
