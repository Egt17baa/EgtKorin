// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

/**
 * The full licence texts shipped as APK assets next to `NOTICE`, byte for byte (Gradle task `copyNotice`; CI compares
 * each with `cmp`), in the order the licences screen shows them after the NOTICE header (dictamen
 * 2026-12-11-cambio-a-gpl-3.0-only, sections 4.6 and 4.8).
 */
enum class LegalDocumentKind(
    val asset: String,
) {
    /** The GNU GPL v3 text, EgtKorin's licence (GPLv3 sections 4 and 6: a copy goes with the program). */
    GPL("LICENSE"),

    /** The Apache License 2.0 text: the project's own data files and the Apache-licensed libraries. */
    APACHE("LICENSES/Apache-2.0.txt"),

    /** Copyright notices and licence texts of the crates in the Rust engine (cargo-about). */
    RUST("LICENSES/third-party-rust.txt"),

    /** Copyright notices and licence texts of the Android libraries in the APK (licensee report). */
    ANDROID("LICENSES/third-party-android.txt"),
}

/** One full licence text: its [sections], or null when the asset could not be read (logged; the screen says so). */
data class LegalDocument(
    val kind: LegalDocumentKind,
    val sections: List<NoticeSection>?,
)

/** The repository of EgtKorin's source code. */
const val SOURCE_REPOSITORY = "https://github.com/Egt17baa/EgtKorin"

private val releaseVersion = Regex("""\d{1,9}\.\d{1,2}\.\d{1,2}""")
private val pruebaVersion = Regex("""0\.0\.0-prueba\.([0-9a-f]{7,64})""")

/**
 * Where the Corresponding Source of this build is (GPLv3 section 6(d)): the tag `vX.Y.Z` of a release, the commit of a
 * "prueba" build (`0.0.0-prueba.<sha>`), and otherwise (local builds) the repository itself.
 */
fun sourceUrl(versionName: String): String =
    when {
        releaseVersion.matches(versionName) -> {
            "$SOURCE_REPOSITORY/tree/v$versionName"
        }

        else -> {
            pruebaVersion.matchEntire(versionName)?.let { "$SOURCE_REPOSITORY/tree/${it.groupValues[1]}" }
                ?: SOURCE_REPOSITORY
        }
    }
