// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small reader per line and sentence that names a list's sources.

package io.github.egt17baa.egtkorin.lists

import android.content.res.Resources
import androidx.annotation.StringRes
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.Formats
import java.io.File
import java.io.IOException

/** The installed list of known malware samples (`hashes`): the one a known match comes from. */
const val HASHES_KIND = "hashes"

/**
 * The `name` of each source of the list [kind] in the signed manifest of the installed generation [installed], in the
 * manifest's order (Plan 5c Tasks 23b and 22, R-144): what a sentence may name as that list's sources. That manifest
 * is the one verified when the generation was committed, kept beside its lists; it is read again here, and the entry
 * counts only if it names the very file [installed] uses for [kind].
 *
 * Empty when nothing is known: no installed generation, no list of [kind], a manifest that cannot be read or parsed,
 * an entry without sources, or any source without a readable name. Then a sentence takes its form without sources;
 * a source is never guessed or taken from anywhere else (the bundled snapshot included). Reads a file: off the main
 * thread.
 */
fun manifestSources(
    installed: ActiveLists?,
    kind: String,
): List<String> {
    val file = installed?.files?.get(kind) ?: return emptyList()
    return sourcesIn(File(file.parentFile, ListFileNames.MANIFEST), kind, file)
}

/**
 * Where a list the DNS filter or the link checker loaded comes from (FP-7 round 2, director §121.1): the source
 * [names] its signed manifest gives and that manifest's date ([dateUnix]).
 */
data class ListOrigin(
    val names: List<String>,
    val dateUnix: Long,
)

/**
 * The [ListOrigin] of the list of [kind] in [installed]. For a copy kept for a withheld kind ([ActiveLists.kept]): the
 * sources and the `generated_at` of the signed manifest kept with it (`kept-<kind>.manifest.json`,
 * [ActiveLists.keptAt]), never those of the active generation; null if that date is not known (then no line is
 * written: the active generation's date would be another list's). A withheld kind without its copy (dropped, stale
 * or never there; review m-r2-1): null too, for the same reason. Otherwise, the active generation's own
 * ([manifestSources], with [ActiveLists.generatedAtUnix]), as before. Reads a file: off the main thread.
 */
fun listOrigin(
    installed: ActiveLists,
    kind: String?,
): ListOrigin? {
    val copy = kind?.let { installed.kept[it] }
    return if (kind != null && copy == null && kind in installed.withheld.orEmpty()) {
        null
    } else if (kind == null || copy == null) {
        ListOrigin(kind?.let { manifestSources(installed, it) }.orEmpty(), installed.generatedAtUnix)
    } else {
        installed.keptAt[kind]?.let { at ->
            ListOrigin(sourcesIn(File(copy.parentFile, ListFileNames.keptManifest(kind)), kind, copy), at)
        }
    }
}

/** The source names [manifest] gives for its one entry of [kind] naming [file]; empty if none can be read. */
private fun sourcesIn(
    manifest: File,
    kind: String,
    file: File,
): List<String> =
    try {
        sourcesOf(String(readFileBounded(manifest, MAX_MANIFEST_BYTES), Charsets.UTF_8), kind, file.name)
    } catch (_: IOException) {
        emptyList()
    } catch (_: JsonException) {
        emptyList()
    }

/**
 * The installed `hashes` list the app and file modules match with: only a list the installed generation's signed
 * manifest names ([ActiveLists.files]), never the copy kept for a withheld kind ([ActiveLists.kept]; FP-7 fix round 1,
 * C-1, Invariant 1). Null: no hash list, and the modules say so.
 */
fun ActiveLists?.hashesFile(): File? = this?.files?.get(HASHES_KIND)

/** The `generated_at` of [hashesFile]'s generation: the date a hash match is made with. Null without one. */
fun ActiveLists?.hashesListAt(): Long? = this?.takeIf { HASHES_KIND in it.files }?.generatedAtUnix

/** The sources a known match names: [manifestSources] of the installed `hashes` list. */
fun knownMatchSources(installed: ActiveLists?): List<String> = manifestSources(installed, HASHES_KIND)

/**
 * The installed hash list's generation ([listAt], its `generated_at`; null: no `hashes` list installed) and the
 * sources its signed manifest names ([names]).
 */
data class HashSources(
    val listAt: Long? = null,
    val names: List<String> = emptyList(),
) {
    /**
     * The sources a match may name (review M-4): [names] only when the match was made with this very generation
     * ([matchedAt], the row's `hashesListAtUnix`); a match of another generation, or of an unknown one, names none,
     * and its sentence takes the form without sources. Never the sources of a list the match did not come from.
     */
    fun forMatchAt(matchedAt: Long?): List<String> {
        val same = matchedAt != null && matchedAt == listAt
        return if (same) names else emptyList()
    }
}

/** [HashSources] of the installed generation [installed]. Reads a file: off the main thread. */
fun hashSources(installed: ActiveLists?): HashSources {
    val listAt = installed.hashesListAt()
    return HashSources(listAt, knownMatchSources(installed))
}

/**
 * [names] as one phrase, the way lane L §4.11 joins them: «, » between them and, before the last one, «y» in Spanish
 * or «and» in English, with no comma before it: «ESET», «ESET y Echap», «ESET, Cisco Talos y Echap».
 */
fun joinSourceNames(
    names: List<String>,
    spanish: Boolean,
): String {
    if (names.size < 2) return names.joinToString("")
    val and = if (spanish) " y " else " and "
    return names.dropLast(1).joinToString(", ") + and + names.last()
}

/**
 * A known-match sentence (lane L §4.11): [withSources], «… (fuentes de la lista: %1$s)», with [names] joined
 * ([joinSourceNames]); with no names, [withoutSources], the sentence without the parenthesis. The joining word follows
 * the language the sentence itself resolved to (values-es or values), not a locale guessed apart from it.
 */
fun knownMatchSentence(
    res: Resources,
    @StringRes withSources: Int,
    @StringRes withoutSources: Int,
    names: List<String>,
): String {
    if (names.isEmpty()) return res.getString(withoutSources)
    val spanish = SPANISH_MARK in res.getString(withSources)
    return res.getString(withSources, joinSourceNames(names, spanish))
}

/**
 * The line that follows a «Peligro» or a block notice (Plan 5c Tasks 22 and 23c, opinion 2026-12-20 §5):
 * `check_list_sources`, the sources of the list [kind] joined ([joinSourceNames]) and that list's date, or, with no
 * readable name (or [kind] unknown), `check_list_sources_date_only`; both from [listOrigin], so a kept copy's line
 * takes its own manifest's sources and date (FP-7 round 2). Null when no generation is installed, or a kept copy's
 * date is not known: there is no date to give. Reads a file: off the main thread.
 */
fun listSourcesLine(
    res: Resources,
    installed: ActiveLists?,
    kind: String?,
): String? {
    val origin = installed?.let { listOrigin(it, kind) } ?: return null
    return sourcesLine(res, origin.names, origin.dateUnix)
}

/**
 * [listSourcesLine] from source [names] already read and the date of the generation they belong to ([generatedAtUnix]):
 * the check screen names the generation the check ran with, not the one installed now (review of Task 22, M-1).
 */
fun sourcesLine(
    res: Resources,
    names: List<String>,
    generatedAtUnix: Long,
): String {
    val date = Formats.date(generatedAtUnix)
    val spanish = res.getString(R.string.check_list_sources).contains(SPANISH_MARK, ignoreCase = true)
    return if (names.isEmpty()) {
        res.getString(R.string.check_list_sources_date_only, date)
    } else {
        res.getString(R.string.check_list_sources, joinSourceNames(names, spanish), date)
    }
}

/** The source names of the one entry of [kind] whose file is [fileName]; empty unless every name is readable. */
private fun sourcesOf(
    json: String,
    kind: String,
    fileName: String,
): List<String> {
    val entries =
        ((MiniJson.parse(json) as? Map<*, *>)?.get("lists") as? List<*>)
            .orEmpty()
            .mapNotNull { it as? Map<*, *> }
            .filter { it["kind"] == kind }
    val sources = entries.singleOrNull()?.takeIf { it["file"] == fileName }?.get("sources") as? List<*>
    val names = sources.orEmpty().map { ((it as? Map<*, *>)?.get("name") as? String)?.trim() }
    return if (names.all { !it.isNullOrEmpty() }) names.filterNotNull() else emptyList()
}

private const val MAX_MANIFEST_BYTES = 1 shl 20

/**
 * Only the Spanish forms say «fuentes de la lista» (values-es: the two sentences of lane L §4.11 and, capitalised,
 * `check_list_sources`).
 */
private const val SPANISH_MARK = "fuentes de la lista"
