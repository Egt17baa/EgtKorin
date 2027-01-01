// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small reader per line and sentence that names a list's sources.

package io.github.egt17baa.egtkorin.lists

import android.content.res.Resources
import androidx.annotation.StringRes
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.ListsAge
import java.io.File
import java.io.IOException

/** The installed list of known malware samples (`hashes`): the one a known match comes from. */
const val HASHES_KIND = "hashes"

/** The installed list of apps used to watch somebody in secret (`stalkerware`): hashes, matched on their own. */
const val STALKERWARE_KIND = "stalkerware"

/**
 * The `name` of each source of the list [kind] in the signed manifest of the installed generation [installed], in the
 * manifest's order (Plan 5c Tasks 23b and 22): what a sentence may name as that list's sources. That manifest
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
): List<String> = licensedSources(installed, kind).map { it.name }

/** A source of a list and its [licence]; null: the manifest gives none that can be read. */
data class LicensedSource(
    val name: String,
    val licence: String?,
)

/** [manifestSources], each one with its licence. Reads a file: off the main thread. */
fun licensedSources(
    installed: ActiveLists?,
    kind: String,
): List<LicensedSource> {
    val file = installed?.files?.get(kind) ?: return emptyList()
    return sourcesIn(File(file.parentFile, ListFileNames.MANIFEST), kind, file)
}

/**
 * Where a list the DNS filter or the link checker loaded comes from (FP-7 round 2): the source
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
 * ([manifestSources], with [ActiveLists.dateOf]). Reads a file: off the main thread.
 */
fun listOrigin(
    installed: ActiveLists,
    kind: String?,
): ListOrigin? {
    val copy = kind?.let { installed.kept[it] }
    return if (kind != null && copy == null && kind in installed.withheld.orEmpty()) {
        null
    } else if (kind == null || copy == null) {
        val date = kind?.let(installed::dateOf) ?: installed.generatedAtUnix
        ListOrigin(kind?.let { manifestSources(installed, it) }.orEmpty(), date)
    } else {
        installed.keptAt[kind]?.let { at ->
            val kept = sourcesIn(File(copy.parentFile, ListFileNames.keptManifest(kind)), kind, copy)
            ListOrigin(kept.map { it.name }, at)
        }
    }
}

/** The sources [manifest] gives for its one entry of [kind] naming [file]; empty if none can be read. */
private fun sourcesIn(
    manifest: File,
    kind: String,
    file: File,
): List<LicensedSource> =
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

/** The date of [hashesFile] ([ActiveLists.dateOf]): the one a hash match is made with. Null without one. */
fun ActiveLists?.hashesListAt(): Long? = this?.takeIf { HASHES_KIND in it.files }?.dateOf(HASHES_KIND)

/** The installed `stalkerware` list, with the rule of [hashesFile]: never the copy kept for a withheld kind. */
fun ActiveLists?.stalkerwareFile(): File? = this?.files?.get(STALKERWARE_KIND)

/** The date of [stalkerwareFile] ([ActiveLists.dateOf]): the one a comparison is made with. Null without one. */
fun ActiveLists?.stalkerwareListAt(): Long? = this?.takeIf { STALKERWARE_KIND in it.files }?.dateOf(STALKERWARE_KIND)

/**
 * The stalkerware list as far as it is known now: the date of the one installed ([listAt]; null: none), whether that
 * one came out [whole] and, without one, whether the publication never had such a list ([unpublished]): it was not
 * withheld, refused or lost.
 */
data class StalkerwareList(
    val listAt: Long? = null,
    val unpublished: Boolean = false,
    val whole: ListWhole = ListWhole.NOT_KNOWN,
)

/** [StalkerwareList] of [installed]. Whatever the signed manifest is not known to say is not [unpublished]. */
fun stalkerwareList(installed: ActiveLists?): StalkerwareList {
    val named = installed?.named
    val withheld = installed?.withheld
    val absent = named != null && withheld != null && STALKERWARE_KIND !in named + withheld
    val listAt = installed.stalkerwareListAt()
    val whole = if (listAt == null) ListWhole.NOT_KNOWN else installed.wholeness(STALKERWARE_KIND)
    return StalkerwareList(listAt, absent, whole)
}

/** What a stored comparison with the `stalkerware` list says now ([comparedWith]). */
enum class Compared {
    /** In the list, whatever its date. */
    MATCH,

    /** Not in the list installed now, which is not old. */
    NONE,

    /** Nothing can be said: never read as [NONE]. */
    NOT_COMPARED,
}

/**
 * What a stored comparison is worth at [nowMs]: whether something [matched] (null: not compared), with the list of
 * [rowListAt], when the list installed is that of [installedListAt] (null: none). A match stays with any list, or with
 * none; [Compared.NONE] only for the very list installed now, and only while that one is not old
 * ([ListsAge.isOldList]: past its days, or dated after the clock).
 */
fun comparedWith(
    matched: Boolean?,
    rowListAt: Long?,
    installedListAt: Long?,
    nowMs: Long,
): Compared {
    val current = rowListAt != null && rowListAt == installedListAt && !ListsAge.isOldList(rowListAt, nowMs)
    return when {
        matched == true -> Compared.MATCH
        matched == false && current -> Compared.NONE
        else -> Compared.NOT_COMPARED
    }
}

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

/** [HashSources] of the installed `stalkerware` list of [installed]. Reads a file: off the main thread. */
fun stalkerwareSources(installed: ActiveLists?): HashSources =
    HashSources(installed.stalkerwareListAt(), manifestSources(installed, STALKERWARE_KIND))

/**
 * [names] as one phrase, the way counsel's text joins them: «, » between them and, before the last one, «y» in Spanish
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
 * A known-match sentence: [withSources], «… (fuentes de la lista: %1$s)», with [names] joined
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

/** [names] joined in the language of [res] ([joinSourceNames]), for a sentence of its own. */
fun joinedSources(
    res: Resources,
    names: List<String>,
): String = joinSourceNames(names, res.getString(R.string.check_list_sources).contains(SPANISH_MARK, ignoreCase = true))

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

/** The sources of the one entry of [kind] whose file is [fileName]; empty unless every name is readable. */
private fun sourcesOf(
    json: String,
    kind: String,
    fileName: String,
): List<LicensedSource> {
    val entries =
        ((MiniJson.parse(json) as? Map<*, *>)?.get("lists") as? List<*>)
            .orEmpty()
            .mapNotNull { it as? Map<*, *> }
            .filter { it["kind"] == kind }
    val sources = entries.singleOrNull()?.takeIf { it["file"] == fileName }?.get("sources") as? List<*>
    val read =
        sources.orEmpty().map { source ->
            val name = textIn(source, "name")
            name?.let { LicensedSource(it, textIn(source, "license")) }
        }
    return if (null !in read) read.filterNotNull() else emptyList()
}

/** The text [key] of [source], null when there is none or it is blank. */
private fun textIn(
    source: Any?,
    key: String,
): String? = ((source as? Map<*, *>)?.get(key) as? String)?.trim()?.ifEmpty { null }

private const val MAX_MANIFEST_BYTES = 1 shl 20

/**
 * Only the Spanish forms say «fuentes de la lista» (values-es: counsel's two sentences and, capitalised,
 * `check_list_sources`).
 */
private const val SPANISH_MARK = "fuentes de la lista"
