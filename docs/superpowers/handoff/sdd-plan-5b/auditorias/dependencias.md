# Tarea 29 (Plan 5b) - Auditoría de dependencias y cadena de suministro (1f7269a..96e1f4b)

Recuento: Crítico 0, Importante 0, Menor 3.

Alcance: `git diff 1f7269a..96e1f4b` sobre `android/gradle/libs.versions.toml`, `android/gradle/verification-metadata.xml`,
`android/build.gradle.kts`, `android/app/build.gradle.kts` (dependencias, `buildFeatures`, Robolectric),
`android/settings.gradle.kts`, `android/sdk-versions.properties`, `android/advisory-exceptions.txt`, `core/Cargo.lock`,
`core/fuzz/Cargo.lock`, los `Cargo.toml`, `core/deny.toml` y `.github/workflows/*` (acciones e instalaciones nuevas).
HEAD `96e1f4b`. Método del agente `revisor-dependencias` (CVE, librerías obsoletas o abandonadas), aplicado aquí mismo.

## Qué cambió en el plan
- **Dependencias de ejecución (las que van en el APK): ninguna.** `libs.versions.toml` solo cambia
  `ktlintGradle 14.2.0 → 15.0.0` (herramienta de build). En `app/build.gradle.kts` no hay ninguna `implementation` nueva;
  solo `aidl = true` (generador de AGP, sin artefacto nuevo) y desaparece la imagen Robolectric `android-all-instrumented
  8.0.0_r4` al subir `minSdk` a 34.
- **Build:** ktlint-gradle 15.0.0 trae clikt 5.0.3, colormath 3.6.0, mordant 3.0.1 (y sus variantes `-jvm`, `-ffm`,
  `-graal-ffi`, `-jna`) y JNA 5.14.0; se van sarif4k 0.5.0 y kotlin-logging 5.1.0.
- **Rust:** `core/Cargo.lock` y `core/fuzz/Cargo.lock` **sin cambios** en el rango. Solo cambian los `Cargo.toml`: la
  feature `test-hooks` (solo para el `.so` de debug), cuatro objetivos de fuzz nuevos y la licencia de los crates propios
  (GPL-3.0-only, permitida en `deny.toml` solo para esos tres crates por nombre).
- **Herramientas de CI:** `cargo-about 0.9.3` (`core.yml:152-153`, `cargo install --locked --version` fijada en
  `sdk-versions.properties`). Ninguna acción de GitHub con SHA nuevo: solo usos nuevos de `actions/upload-artifact@cf430e0…`
  (v7.0.2) y `actions/download-artifact@9000827…` (v8.0.2), que ya estaban fijadas.

## Qué se ejecutó y qué no
- Ejecutado hoy (2026-12-12):
  - `python3 scripts/gradle-advisories.py` contra OSV: 636 componentes Gradle (versión exacta, con las raíces KMP: el
    DEP-5a-01 está corregido), 10 acciones. Resultado `ok`: 4 avisos, todos con excepción vigente (los 3 de
    `logback-core 1.3.16`, LOW, y `kotlin-gradle-plugin 2.2.10`, MODERATE, versión que pierde la resolución frente a
    2.5.0 y no se ejecuta), hasta el 2027-03-08. Ninguno es de una librería del APK.
  - `cargo-deny 0.22.3 --all-features --locked check advisories bans licenses sources` en `core/`: todo `ok`; `check
    advisories` en `core/fuzz`: `ok`. Base RustSec local del 2026-12-11 09:57 +01:00 (no pude confirmar que fuera la
    última publicada).
  - Segunda fuente de los pins nuevos de `verification-metadata.xml`: 27 sha256 añadidos en el rango, descargados de
    Maven Central y del Gradle Plugin Portal: **27/27 coinciden** (8 jars de clikt/colormath/mordant, que el metadata
    nombra por el `url` del `.module`, comprobados con el fichero real de ese `url`).
  - Versión actual de las librerías de ejecución (Google Maven / Maven Central): room 2.8.5, work 2.12.0, datastore 1.3.0,
    lifecycle 2.11.1, activity-compose 1.13.0, compose-bom 2026.12.00, coroutines 1.11.0, haze 2.2.0. Todas son la última
    estable: ninguna obsoleta.
  - crates.io: `cargo-about` 0.9.3 es la última (2026-10-26), sin versiones retiradas y MIT OR Apache-2.0; OSV no tiene
    avisos. `cargo-ndk` 4.1.2 es la última.
- No ejecutado:
  - Gradle (`./gradlew :app:dependencies --configuration releaseRuntimeClasspath`): la afirmación «ninguna dependencia de
    ejecución nueva» sale del diff y del `verification-metadata.xml`, no del árbol resuelto.
  - NVD y OWASP Dependency-Check (sin configurar en el repositorio; no consulté NVD directamente). La fuente de CVE fue
    OSV (que incluye GHSA y RustSec).
  - No revisé con RustSec el árbol de dependencias de `cargo-about` (ver DEP-5b-03).

## Hallazgos

### Menor
- **DEP-5b-01** (Menor, `android/gradle/libs.versions.toml:18`): `ktlintGradle = "15.0.0"`, pero el Gradle Plugin Portal ya
  publica **15.0.1** (`maven-metadata.xml`, `<release>15.0.1</release>`, `lastUpdated` 2026-12-10 15:20). La auditoría
  previa vio la etiqueta `v15.0.1` en GitHub cuando aún no estaba en el Portal. Es una herramienta de build, no está en el
  APK y OSV no tiene avisos para 15.0.0. Riesgo: deriva de mantenimiento, nada más. Arreglo: subir a 15.0.1 en el
  mantenimiento del Plan 6, regenerar `verification-metadata.xml` y verificar los pins con la segunda fuente.
- **DEP-5b-02** (Menor, `android/gradle/verification-metadata.xml`, componentes `net.java.dev.jna:jna:5.14.0`,
  `com.github.ajalt.mordant:*:3.0.1`, `com.github.ajalt.clikt:*:5.0.3`, `com.github.ajalt.colormath:*:3.6.0`): ktlint-gradle
  15 trae versiones viejas. Las actuales son JNA 5.19.1, mordant 3.1.1, clikt 5.2.1 y colormath 3.7.1. JNA carga código nativo dentro del
  daemon de Gradle. Hoy OSV no tiene avisos para ninguna, y solo corren en el build (lint), nunca en el APK. Escenario: una
  vulnerabilidad futura de JNA 5.14 se ejecutaría en el runner de CI con permisos `contents: read`. El script semanal de
  avisos ya consulta estas coordenadas, así que avisaría. Arreglo: ninguno urgente; si sale un aviso, forzar con una
  restricción en la configuración de ktlint, o subir ktlint-gradle cuando las actualice.
- **DEP-5b-03** (Menor, `.github/workflows/core.yml:146-153`): `cargo-about 0.9.3` se instala con `cargo install --locked` y se
  ejecuta sobre el código fuente para generar `LICENSES/third-party-rust.txt`. Los checksums de crates.io protegen la
  descarga, pero ningún control de RustSec revisa su árbol de dependencias (su `Cargo.lock` publicado): `cargo-deny` solo
  mira `core/` y `core/fuzz`. Es el mismo caso que `cargo-fuzz` y `cargo-ndk`, ya aceptados. Riesgo bajo: job sin
  secretos y salida comprobada por diff. Arreglo (opcional): un `cargo deny check advisories` sobre el `Cargo.lock` del
  crate `cargo-about` descargado, o anotarlo en `docs/android.md` como limitación conocida, junto a DEP-5a-03.

## Arrastrados del Plan 5a (estado hoy)
- DEP-5a-01 (raíces KMP no consultadas): **corregido** (636 componentes consultados, antes 407).
- DEP-5a-02 (rangos GIT con `versions`): **corregido** (`scripts/gradle-advisories.py:525`, `:572`).
- DEP-5a-04 (`verify-signatures=false`, `verification-metadata.xml:5`): sigue abierto; la decisión es cerrarlo antes de la
  primera `v*` (Plan 6). Mitigado en este plan: los 27 pins nuevos coinciden con la segunda fuente.
- DEP-5a-06 (cargo-deny-action descarga un binario sin hash): sigue abierto; cuatro usos en `core.yml:131`, `:138`,
  `:311`, `:317`.
- Excepciones de logback: siguen justificadas (no hay 1.3.x corregida; ktlint 1.8.0 exige 1.3.16), con caducidad
  2027-03-08 y motivo ampliado (DEP-5a-07 atendido).

## Tabla de dependencias nuevas o cambiadas

| Componente | Versión | Dónde | Licencia | Avisos (OSV, hoy) | Última | Estado |
|---|---|---|---|---|---|---|
| org.jlleitschuh.gradle:ktlint-gradle | 15.0.0 | build (lint) | MIT | ninguno | 15.0.1 | DEP-5b-01 |
| com.github.ajalt.clikt:clikt-core(-jvm), clikt(-jvm) | 5.0.3 | build (transitiva de ktlint-gradle) | Apache-2.0 | ninguno | 5.2.1 | DEP-5b-02 |
| com.github.ajalt.mordant:mordant* (8 módulos) | 3.0.1 | build (transitiva) | Apache-2.0 | ninguno | 3.1.1 | DEP-5b-02 |
| com.github.ajalt.colormath:colormath(-jvm) | 3.6.0 | build (transitiva) | MIT | ninguno | 3.7.1 | DEP-5b-02 |
| net.java.dev.jna:jna | 5.14.0 | build (transitiva) | LGPL-2.1-or-later OR Apache-2.0 | ninguno | 5.19.1 | DEP-5b-02 |
| cargo-about | 0.9.3 | CI (core.yml) | MIT OR Apache-2.0 | ninguno | 0.9.3 | DEP-5b-03 |
| (eliminadas) sarif4k 0.5.0, kotlin-logging 5.1.0, ktlint-gradle 14.2.0, android-all-instrumented 8.0.0_r4 | — | build/test | — | — | — | sin hallazgo |

Las licencias de la tabla son las que declaran los POM y crates.io. Ninguna es copyleft fuerte en el APK, porque ninguna
entra en el APK.
