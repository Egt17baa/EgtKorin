# Tarea 8 — Auditoría de dependencias (revisor-dependencias, sonnet). Copiado por el coordinador del informe devuelto.
No ejecutó Gradle, cargo deny ni cargo audit: ninguna CVE verificada.
Recuento: C0 I4 M6.
IMPORTANT
- DEP-001: android/gradle/verification-metadata.xml verify-signatures=false, sin trusted-keys; 604 sha256 TOFU. Arreglo: firmas con trusted-keys (androidx, kotlin, jetbrains) o contrastar diffs de verification-metadata.yml con segunda fuente.
- DEP-002: acciones sin fijar a SHA: lists.yml:234 upload-artifact@v4, :286 download-artifact@v4 (flujo que firma/publica); core.yml:31,:90 dtolnay/rust-toolchain@stable/@nightly; :41,:122 EmbarkStudios/cargo-deny-action@v2. Minor asociado: core.yml:92 `cargo install cargo-fuzz --locked` sin versión.
- DEP-003: sin escaneo de vulnerabilidades Gradle; core.yml solo `cargo deny check advisories` (sin licenses/bans/sources). Arreglo: OWASP dependency-check sobre releaseRuntimeClasspath y cargo deny check completo.
- DEP-004 (sospechoso): haze 2.2.0 arrastra org.jetbrains.compose.* 1.12.2, org.jetbrains.androidx.lifecycle 2.11.0, savedstate 1.3.6 junto a androidx compose BOM 2026.12.00 / lifecycle 2.11.1: posibles clases duplicadas / peso. Arreglo: revisar releaseRuntimeClasspath.
MINOR
- DEP-005: junit EPL-1.0 sin excepción en licensee de app/build.gradle.kts; nada comprueba que no llega a releaseRuntimeClasspath.
- DEP-006: detekt 1.23.8 antiguo frente a Kotlin 2.5.0.
- DEP-007: Cargo.lock duplica cpufeatures 0.2.17/0.3.1 y syn 2/3; multiple-versions=warn.
- DEP-008: jni 0.22.4 trae walkdir, java-locator, libloading: confirmar con cargo tree --target aarch64-linux-android que no entran en la .so.
- DEP-009: bcprov-jdk18on 1.80.2/1.86 solo herramientas de build (AGP/lint); no en APK. Sin security-crypto/SQLCipher/Room/DataStore.
- DEP-010: deps de build antiguas (protobuf-java 3.25.5, guava 33.4.0-jre, httpcomponents), solo build.
Sin hallazgos: wrapper 9.9.3 con distributionSha256Sum + wrapper-validation; android.yml y release.yml fijadas por SHA.
