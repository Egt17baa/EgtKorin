// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson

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

    /** The Mozilla Public License 2.0 text: the Public Suffix List (Plan 5c Task 13 Step 3b). */
    MPL("LICENSES/MPL-2.0.txt"),

    /** The CC BY-SA 4.0 text: lists that include CC BY-SA 4.0 data. */
    CC_BY_SA("LICENSES/CC-BY-SA-4.0.txt"),

    /** The Unicode License v3 text: the Unicode data in the engine (confusable letters). */
    UNICODE("LICENSES/Unicode-3.0.txt"),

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
fun sourceUrl(versionName: String): String = atThisBuild(versionName, "tree")

/** [what] at the tag or the commit that a build was made from; a local one has neither: the repository. */
private fun atThisBuild(
    versionName: String,
    what: String,
    path: String = "",
): String {
    val prueba = pruebaVersion.matchEntire(versionName)?.groupValues?.get(1)
    val revision = if (releaseVersion.matches(versionName)) "v$versionName" else prueba
    return if (revision == null) SOURCE_REPOSITORY else "$SOURCE_REPOSITORY/$what/$revision$path"
}

/** The two documents about the app that are only in the repository, each in Spanish and in English. */
enum class LegalPage(
    val path: String,
    val label: Int,
) {
    NOTICE("docs/legal/aviso-legal.md", R.string.legal_notice_open),
    PRIVACY("docs/legal/privacidad.md", R.string.privacy_policy_open),
}

/**
 * Where [page] is as it was for this build, at the same place as its source code ([sourceUrl]): what a later version
 * says is not what this one does. Of a local build, the repository.
 */
fun legalPageUrl(
    versionName: String,
    page: LegalPage,
): String = atThisBuild(versionName, "blob", "/${page.path}")

/**
 * The release of this version, which attaches the source asset of each copyleft list bundled in its APK (fuentes de
 * datos §10.8, I-4): only for a release `X.Y.Z`; other builds are not published as a release.
 */
fun releaseUrl(versionName: String): String? =
    if (releaseVersion.matches(versionName)) "$SOURCE_REPOSITORY/releases/tag/v$versionName" else null

/** The release of the lists themselves, which had the source of each copyleft list when this build took it. */
const val LISTS_RELEASE_URL = "$SOURCE_REPOSITORY/releases/tag/lists-current"

/** The asset next to the lists snapshot that names the licence of each bundled list (Gradle `fetchListsSnapshot`). */
const val LIST_LICENCES_ASSET = "list-licences.json"

/** The output licence of one bundled list, and whether it comes with its source. */
data class ListLicence(
    val kind: String,
    val license: String,
    val hasSource: Boolean,
)

private val listKind = Regex("[a-z]{1,16}")

/**
 * The output licences scripts/publish_lists.py can produce (output_licence, table of §5), each with whether it is
 * copyleft (then its source is attached). MPL-2.0 is only the psl list.
 */
private val producibleLicences =
    mapOf("Apache-2.0" to false, "GPL-3.0-only" to true, "CC-BY-SA-4.0" to true, "MPL-2.0" to true)
private const val PSL_KIND = "psl"

private fun producible(
    kind: String,
    license: String,
    hasSource: Boolean,
): Boolean = producibleLicences[license] == hasSource && (license == "MPL-2.0") == (kind == PSL_KIND)

/**
 * The lists of `list-licences.json` (scripts/publish_lists.py; legal information, not a security result; the build
 * checked it against the signed manifest), sorted by kind, or null when it is not that document or names a licence
 * the project cannot produce: then the screen says it cannot verify the licence rather than guess.
 */
fun parseListLicences(text: String): List<ListLicence>? =
    try {
        listLicences(MiniJson.parse(text))
    } catch (_: JsonException) {
        null
    }

private fun listLicences(doc: Any?): List<ListLicence> {
    val root = doc as? Map<*, *>
    val lists = root?.get("lists") as? Map<*, *>
    if (root?.get("format") != 1L || lists == null) throw JsonException("not a list-licences document")
    return lists.entries
        .map { (kind, row) ->
            val fields = row as? Map<*, *>
            val license = fields?.get("license") as? String
            val source = fields?.get("source")
            val valid =
                kind is String && listKind.matches(kind) && license != null &&
                    (source == null || source is Map<*, *>) && producible(kind, license, source != null)
            if (!valid) throw JsonException("list")
            ListLicence(kind as String, license!!, source != null)
        }.sortedBy { it.kind }
}
