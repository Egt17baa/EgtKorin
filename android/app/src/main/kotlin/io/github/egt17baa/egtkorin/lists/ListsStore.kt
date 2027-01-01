// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.ui.ListsAge
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeParseException

/**
 * The «Precaución» list kinds (Plan 5c Task 11; spec §6): signals for the link checker, never a block. They are
 * installed, checked and loaded like the others, but never enter the filter's configuration ([io.github.egt17baa
 * .egtkorin.filter.EngineConfig] maps only its categories) and never go through never-block.
 */
val CAUTION_KINDS: Set<String> = setOf("shorteners", "hosting", "psl")

/** The installed generation of lists: its manifest's `generated_at` and one file per kind. */
data class ActiveLists(
    val generatedAtUnix: Long,
    /**
     * Kind to its verified file: `ads`, `trackers`, `phishing`, `malware`, `hashes` and the [CAUTION_KINDS]
     * `shorteners`, `hosting` and `psl`, and [STALKERWARE_KIND];
     * only the kinds this generation's signed manifest names (never one this
     * version does not know: [ListFileNames.KINDS]), so only lists of [generatedAtUnix]. Never a [kept] copy.
     */
    val files: Map<String, File>,
    /**
     * The kinds the generation's signed manifest names (FP-7), or null while that is not known: unknown, and so
     * never read as «absent by the manifest» (Invariant 1). Computed from the manifest, never from [files]: a list the
     * engine refused leaves [files] for the filter, never [named]. [FileListsStore] always gives it: from the pointer,
     * or [files]' kinds for a pointer written before FP-7.
     */
    val named: Set<String>? = null,
    /**
     * The kinds the channel withheld in that publication (FP-3, FP-7): a fault, never scope; or null while that is not
     * known. [FileListsStore] always gives it: from the pointer, or none for a pointer written before FP-7.
     */
    val withheld: Set<String>? = null,
    /**
     * FP-7 (T-WITHHELD-1, «may keep using the copy it downloaded for up to 7 days»): for a kind in [withheld], the
     * copy an earlier generation had, kept with the signed manifest that named it and verified against it with the
     * keys of now at every switch (fix round 1, I-1). Not a list of [generatedAtUnix]: only the DNS filter and the
     * link checker read it, and both count its kind as missing. The app and file modules never do (fix round 1,
     * C-1): for them a withheld `hashes` list is missing, as before FP-7.
     */
    val kept: Map<String, File> = emptyMap(),
    /**
     * FP-7 round 2: for a kind in [kept], the `generated_at` of the signed manifest kept with
     * that copy (`kept-<kind>.manifest.json`), never [generatedAtUnix]. A copy whose date could not be read has none
     * here: its age is unknown, so it is never used ([usableKept]) and its line names no date.
     */
    val keptAt: Map<String, Long> = emptyMap(),
    /**
     * The kinds of [named] this generation's signed manifest says came out with considerably less than usual
     * ([SignedManifest.incomplete]), or null while that is not known (a pointer written before it was kept): never
     * read as «none».
     */
    val incomplete: Set<String>? = null,
    /**
     * For a kind of [files] whose list is that of an earlier publication, the date of the first one that had it
     * ([SignedManifest.carried]): the age of that list, never [generatedAtUnix]. Any other is of [generatedAtUnix].
     */
    val carriedAt: Map<String, Long> = emptyMap(),
) {
    /** The date of the list of [kind] in [files] (not of a [kept] copy). */
    fun dateOf(kind: String): Long = carriedAt[kind] ?: generatedAtUnix

    /** The date of the oldest list of [kinds] in [files]; with none of them, [generatedAtUnix]. */
    fun oldestOf(kinds: Collection<String> = files.keys): Long {
        val dates = kinds.filter { it in files }.map(::dateOf)
        return dates.minOrNull() ?: generatedAtUnix
    }
}

/**
 * FP-7 round 2: the [ActiveLists.kept] copies whose own date ([ActiveLists.keptAt]) is current at
 * [nowMs] by the app's stale threshold ([ListsAge.isStale], [ListsAge.STALE_AFTER_SECONDS]). Past it, with no date or
 * with one after the clock, a copy is not used; its kind (withheld) is a fault either way.
 */
fun ActiveLists.usableKept(nowMs: Long): Map<String, File> = kept.filterKeys { !ListsAge.isStale(keptAt[it], nowMs) }

/**
 * The lists the DNS filter and the link checker load at [nowMs]: [ActiveLists.files] and the kept copies still
 * current ([usableKept]; FP-7). Only those two read the kept copies, and both count a withheld kind as missing. Never
 * for the app or file modules.
 */
fun ActiveLists.withKept(nowMs: Long): Map<String, File> = files + usableKept(nowMs)

/**
 * Called after the active lists changed: a new generation was installed, or none is left (the lists of a
 * revoked key were dropped and nothing could replace them: [active] is then null). The filter reloads.
 */
fun interface OnListsChanged {
    fun onListsChanged(active: ActiveLists?)
}

/** [generation], whose signed manifest verified with the key set of fingerprint [keys], and its copies that did too. */
data class Vouched(
    val generation: File,
    val keys: String,
    /** The kinds of its [ActiveLists.kept] that verified: no other kept copy counts. */
    val kept: Set<String>,
)

/** The directory of this generation; null if it has no file. */
internal fun ActiveLists.directory(): File? = (files + kept).values.firstOrNull()?.parentFile

/**
 * Generations of verified lists on disk. A generation is a directory that is never modified once
 * committed; a pointer file names the active one and is the only thing that changes when switching.
 * Callers serialise all writes (one [ListsUpdater] per process does).
 */
@Suppress("TooManyFunctions") // What is installed, and the steps that change it.
interface ListsStore {
    /** The active generation, or null before any has been committed (or if its files are gone). */
    fun active(): ActiveLists?

    /**
     * A new, empty staging directory in the store (no-backup storage). Clears leftovers of interrupted
     * runs and every generation but the active one: this is the only place an old generation is deleted.
     */
    fun stageDir(): File

    /**
     * Makes the fully verified [stage] the active generation. [stage] holds `manifest.json`,
     * `manifest.sig` and one list per kind named `<kind>-<16 hex>.kfl` (`.khs` for the two of hashes, `.kps` for
     * `psl`), nothing else. Everything is flushed to disk before the pointer is replaced (atomic rename + fsync), so a
     * crash at any point leaves either the old or the new generation active. The previous generation
     * is kept on disk until the next [stageDir] (the next update run), so whoever still reads the old
     * [ActiveLists] files (Task 9's filter, until it reloads) never sees them vanish mid-switch. Throws
     * [IOException] (the previous generation then stays active).
     *
     * [verifiedWithKeys] is [ListsKeys.fingerprint] of the key set that verified the manifest, kept in the
     * pointer so that a later key revocation can be noticed (CRY-007).
     *
     * [named] and [withheld] (FP-7) are the kinds the signed manifest names in its lists and in `withheld`, kept in
     * the pointer for [ActiveLists]: [named] null means the kinds of the lists in [stage] (for callers that install
     * a manifest without `withheld`). A list in [stage] must be of a kind in one of them: a kind in [withheld] only
     * for the copy the previous generation had (FP-7), and then with the signed manifest that named it,
     * [ListFileNames.keptManifest] and [ListFileNames.keptSignature] (fix round 1, I-1). The two never share a kind.
     *
     * [incomplete]: the [named] kinds the signed manifest says came out incomplete, or null if the caller does not
     * know ([ActiveLists.incomplete] is then null too). [carried]: the [named] kinds whose list is that of an earlier
     * publication, with its date ([ActiveLists.carriedAt]).
     */
    @Suppress("LongParameterList") // One argument per line of the pointer it writes.
    fun commit(
        stage: File,
        generatedAtUnix: Long,
        verifiedWithKeys: String,
        named: Set<String>? = null,
        withheld: Set<String> = emptySet(),
        incomplete: Set<String>? = null,
        carried: Map<String, Long> = emptyMap(),
    )

    /**
     * `generated_at` recorded by the last [commit] (the anti-rollback floor), or null if nothing was ever
     * committed. Read from the pointer, so it stays even if the generation's files were lost ([active] is
     * then null and the same generation may be installed again, never an older one). Throws [IOException]
     * if a pointer exists but cannot be read or is corrupt: that is not "nothing installed" (CRY-008).
     */
    fun installedGeneratedAtUnix(): Long?

    /**
     * The date to show for the installed lists and to tell their age by: that of the oldest of them
     * ([ActiveLists.carriedAt]), never a newer one. Null and throws as [installedGeneratedAtUnix].
     */
    fun installedListsAtUnix(): Long? = installedGeneratedAtUnix()

    /**
     * Fingerprint of the key set the pointer's generation was verified with, or null if nothing is
     * installed or the pointer predates the record (format 1). Throws [IOException] like
     * [installedGeneratedAtUnix].
     */
    fun verifiedWithKeys(): String?

    /**
     * The generation that [revalidate] last saw verify with the keys of now in this process, in memory only: it counts
     * ([trusted]) even if the pointer could not be written. Null: none.
     */
    var vouched: Vouched?

    /** Records that the active generation verified with [keys] again (same generation, same floor). */
    fun markVerified(keys: String)

    /**
     * Deletes the pointer and every generation and staging directory: the next install starts from the
     * bundled snapshot, with no anti-rollback floor. Used when the key that verified the installed lists
     * was revoked (CRY-007).
     */
    fun reset()

    /** A pointer exists but cannot be read or decoded (CRY-008); false if it reads or there is none. */
    fun pointerUnreadable(): Boolean

    /** Every committed generation directory (`gen-*`) on disk, whatever the pointer says. */
    fun generations(): List<File>

    /**
     * Rewrites the pointer (temporary file, fsync, atomic rename) to name [generation], one of
     * [generations], with its [generatedAtUnix], its list file names [lists], [verifiedWithKeys] and, as in [commit],
     * the [named], [withheld], [incomplete] and [carried] kinds of its signed manifest.
     * Replaces whatever is in the pointer's place, an unreadable file or even a directory. Only for the
     * recovery of an unreadable pointer, after the generation verified ([recoverPointer]). Throws
     * [IOException].
     */
    @Suppress("LongParameterList") // One argument per line of the pointer it writes.
    fun repoint(
        generation: File,
        generatedAtUnix: Long,
        lists: List<String>,
        verifiedWithKeys: String,
        named: Set<String>? = null,
        withheld: Set<String> = emptySet(),
        incomplete: Set<String>? = null,
        carried: Map<String, Long> = emptyMap(),
    )
}

/** The list file names the store accepts, as `korin manifest check` enforces before signing. */
internal object ListFileNames {
    /** Every list kind this version installs, each with its file extension (docs/formats.md). */
    private val EXTENSIONS: Map<String, String> =
        mapOf(
            "ads" to "kfl",
            "trackers" to "kfl",
            "phishing" to "kfl",
            "malware" to "kfl",
            "hashes" to "khs",
            "shorteners" to "kfl",
            "hosting" to "kfl",
            "psl" to "kps",
            STALKERWARE_KIND to "khs",
        )

    /** The kinds this version knows; a signed entry of any other kind is ignored whole. */
    val KINDS: Set<String> = EXTENSIONS.keys

    private val LIST = Regex("^([a-z]+)-[0-9a-f]{16}\\.(kfl|khs|kps)$")
    const val MANIFEST = "manifest.json"
    const val SIGNATURE = "manifest.sig"
    private const val PREFIX_HEX = 16
    private val KEPT = Regex("^kept-([a-z]+)\\.manifest\\.(json|sig)$")

    /** FP-7 fix round 1, I-1: the signed manifest that named the copy kept for withheld [kind]. */
    fun keptManifest(kind: String): String = "kept-$kind.$MANIFEST"

    /** The signature of [keptManifest]. */
    fun keptSignature(kind: String): String = "kept-$kind.$SIGNATURE"

    /** The kind of [keptManifest] or [keptSignature] file [name], or null if it is neither. */
    fun keptKindOf(name: String): String? =
        KEPT
            .matchEntire(name)
            ?.groupValues
            ?.get(1)
            ?.takeIf { it in KINDS }

    /** The kind of list file [name], or null if [name] is not a list file name of a known kind. */
    fun kindOf(name: String): String? {
        val m = LIST.matchEntire(name) ?: return null
        val kind = m.groupValues[1]
        return kind.takeIf { EXTENSIONS[it] == m.groupValues[2] }
    }

    /** The only name a list of [kind] (one of [KINDS]) with content hash [sha256Hex] may have. */
    fun expected(
        kind: String,
        sha256Hex: String,
    ): String = "$kind-${sha256Hex.take(PREFIX_HEX)}.${EXTENSIONS[kind] ?: "kfl"}"
}

/**
 * [ListsStore] in [root] (the app passes `noBackupFilesDir/lists`, so nothing here is ever backed up
 * or transferred: CRY-003). Layout: `gen-<random>/` generations, `stage-<random>/` staging
 * directories and the pointer file `active`.
 */
@Suppress("TooManyFunctions") // The pointer helpers are small and private; the interface is what is public.
class FileListsStore(
    private val root: File,
) : ListsStore {
    private val random = SecureRandom()

    @Volatile
    override var vouched: Vouched? = null

    override fun active(): ActiveLists? {
        val pointer = (readPointer() as? PointerRead.Ok)?.pointer ?: return null
        val dir = File(root, pointer.generation)
        // decode() admits only list names with a kind, so orEmpty() never applies.
        val all = pointer.lists.associateBy({ ListFileNames.kindOf(it).orEmpty() }, { File(dir, it) })
        // A pointer written before FP-7 has no record: its manifest named exactly its lists and withheld none.
        val named = pointer.named ?: all.keys
        val withheld = pointer.withheld.orEmpty()
        // FP-7 fix round 1, C-1: a withheld kind's kept copy is never one of the generation's lists.
        val (kept, files) = all.entries.partition { it.key in withheld }
        val present = all.values.all { it.isFile }
        return if (present) {
            ActiveLists(
                pointer.generatedAtUnix,
                files.associate { it.toPair() },
                named,
                withheld,
                kept.associate { it.toPair() },
                kept.mapNotNull { (kind, copy) -> keptGeneratedAt(copy, kind)?.let { kind to it } }.toMap(),
                pointer.scope?.incomplete,
                pointer.scope?.carried.orEmpty(),
            )
        } else {
            null
        }
    }

    override fun installedGeneratedAtUnix(): Long? = pointerOrNull()?.generatedAtUnix

    override fun installedListsAtUnix(): Long? =
        pointerOrNull()?.let {
            (
                it.scope
                    ?.carried
                    .orEmpty()
                    .values + it.generatedAtUnix
            ).min()
        }

    override fun verifiedWithKeys(): String? = pointerOrNull()?.keys

    @Synchronized
    override fun markVerified(keys: String) {
        val pointer = pointerOrNull() ?: return
        writePointer(pointer.copy(keys = keys))
    }

    @Synchronized
    override fun reset() {
        File(root, POINTER).delete()
        File(root, POINTER_TMP).delete()
        root.listFiles()?.forEach {
            if (it.name.startsWith(GEN_PREFIX) || it.name.startsWith(STAGE_PREFIX)) it.deleteRecursively()
        }
    }

    override fun pointerUnreadable(): Boolean = readPointer() == PointerRead.Unreadable

    override fun generations(): List<File> =
        root
            .listFiles()
            .orEmpty()
            .filter { it.isDirectory && Pointer.isGeneration(it.name) }
            .sortedBy { it.name }

    @Synchronized
    override fun repoint(
        generation: File,
        generatedAtUnix: Long,
        lists: List<String>,
        verifiedWithKeys: String,
        named: Set<String>?,
        withheld: Set<String>,
        incomplete: Set<String>?,
        carried: Map<String, Long>,
    ) {
        val ours = generation.parentFile?.canonicalFile == root.canonicalFile && Pointer.isGeneration(generation.name)
        if (!ours) fail("not a generation of this store")
        val scope = Scope.of(lists, named, withheld, incomplete, carried)
        val pointer = Pointer(generation.name, generatedAtUnix, lists.sorted(), verifiedWithKeys, scope)
        val encoded = pointer.encode()
        if (Pointer.decode(encoded) != pointer || lists.any { !File(generation, it).isFile }) fail("invalid generation")
        val old = File(root, POINTER)
        if (old.isDirectory && !old.deleteRecursively()) fail("cannot remove the unreadable pointer")
        writePointer(pointer)
    }

    /** The pointer, or null if there is none; throws [IOException] if it exists but is unreadable or corrupt. */
    private fun pointerOrNull(): Pointer? =
        when (val read = readPointer()) {
            PointerRead.Missing -> null
            PointerRead.Unreadable -> fail("the pointer file of the lists is unreadable")
            is PointerRead.Ok -> read.pointer
        }

    @Synchronized
    override fun stageDir(): File {
        if (!root.isDirectory && !root.mkdirs()) fail("cannot create the lists directory")
        // With a pointer that cannot be read, which generation is active is unknown: keep them all (CRY-008).
        val read = readPointer()
        val keepAll = read == PointerRead.Unreadable
        val keep = (read as? PointerRead.Ok)?.pointer?.generation
        root.listFiles()?.forEach {
            val oldGeneration = it.name.startsWith(GEN_PREFIX) && it.name != keep && !keepAll
            if (it.name.startsWith(STAGE_PREFIX) || oldGeneration) it.deleteRecursively()
        }
        val stage = File(root, STAGE_PREFIX + token())
        if (!stage.mkdir()) fail("cannot create a staging directory")
        return stage
    }

    @Synchronized
    override fun commit(
        stage: File,
        generatedAtUnix: Long,
        verifiedWithKeys: String,
        named: Set<String>?,
        withheld: Set<String>,
        incomplete: Set<String>?,
        carried: Map<String, Long>,
    ) {
        val names = checkedStage(stage)
        val lists = names.filter { ListFileNames.kindOf(it) != null }
        val scope = Scope.of(lists, named, withheld, incomplete, carried)
        checkKept(names, lists, scope.withheld)
        names.forEach { syncFile(File(stage, it)) }
        val generation = File(root, GEN_PREFIX + token())
        move(stage, generation)
        syncDir(generation)
        syncDir(root)
        writePointer(Pointer(generation.name, generatedAtUnix, lists, verifiedWithKeys, scope))
    }

    /**
     * What the generation's signed manifest names and withholds (FP-7). Refused ([IOException]) unless every list is
     * of a kind in one of them, they share no kind, and all are kinds this version knows. [incomplete]: the named kinds
     * that came out incomplete, all of them in [named]; null while that is not known. [carried]: the named kinds whose
     * list is of an earlier publication, with its date.
     */
    private data class Scope(
        val named: Set<String>,
        val withheld: Set<String>,
        val incomplete: Set<String>?,
        val carried: Map<String, Long> = emptyMap(),
    ) {
        companion object {
            @Suppress("LongParameterList") // One argument per line of the pointer.
            fun of(
                lists: List<String>,
                named: Set<String>?,
                withheld: Set<String>,
                incomplete: Set<String>?,
                carried: Map<String, Long>,
            ): Scope {
                val kinds = lists.map { ListFileNames.kindOf(it) ?: fail("not a list file: $it") }.toSet()
                val scope = Scope(named ?: (kinds - withheld), withheld, incomplete, carried)
                if (!scope.valid(kinds)) fail("the lists do not match the manifest's kinds")
                return scope
            }
        }

        fun valid(kinds: Set<String>): Boolean =
            named.all { it in ListFileNames.KINDS } &&
                withheld.all { it in ListFileNames.KINDS } &&
                (named intersect withheld).isEmpty() &&
                kinds.all { it in named || it in withheld } &&
                named.containsAll(incomplete.orEmpty()) &&
                named.containsAll(carried.keys)
    }

    /**
     * FP-7 fix round 1, I-1: every list of a [withheld] kind comes with the signed manifest and signature that named
     * it, and there is no such file for any other kind. Refused ([IOException]) otherwise.
     */
    private fun checkKept(
        names: List<String>,
        lists: List<String>,
        withheld: Set<String>,
    ) {
        val keptKinds = lists.mapNotNull { ListFileNames.kindOf(it) }.filter { it in withheld }.toSet()
        val signed = keptKinds.flatMap { listOf(ListFileNames.keptManifest(it), ListFileNames.keptSignature(it)) }
        val extra = names.filter { ListFileNames.keptKindOf(it) != null }
        if (extra.toSet() != signed.toSet()) fail("a kept list without the signed manifest that named it")
    }

    /** The names in [stage], which must be one of ours and hold exactly what [commit] documents. */
    private fun checkedStage(stage: File): List<String> {
        val ours = stage.parentFile?.canonicalFile == root.canonicalFile && stage.name.startsWith(STAGE_PREFIX)
        if (!ours) fail("not a staging directory of this store")
        val names = stage.list()?.sorted() ?: fail("cannot list the staging directory")
        val kinds =
            names
                .filter { it != ListFileNames.MANIFEST && it != ListFileNames.SIGNATURE }
                .filter { ListFileNames.keptKindOf(it) == null }
                .map { ListFileNames.kindOf(it) ?: fail("unexpected file in stage: $it") }
        if (kinds.toSet().size != kinds.size) fail("two lists of the same kind in stage")
        if (ListFileNames.MANIFEST !in names || ListFileNames.SIGNATURE !in names) fail("stage without manifest")
        return names
    }

    private fun token(): String {
        val bytes = ByteArray(TOKEN_BYTES)
        random.nextBytes(bytes)
        return bytes.toHexString()
    }

    /** Replaces the pointer: temporary file, fsync, atomic rename, fsync of the directory. */
    private fun writePointer(pointer: Pointer) {
        val tmp = File(root, POINTER_TMP)
        FileOutputStream(tmp).use { out ->
            out.write(pointer.encode().toByteArray(Charsets.US_ASCII))
            out.fd.sync()
        }
        move(tmp, File(root, POINTER))
        syncDir(root)
    }

    /** Absent (nothing installed yet) is told apart from present but unreadable, too long or corrupt. */
    private fun readPointer(): PointerRead {
        val file = File(root, POINTER)
        val bytes =
            try {
                if (file.exists()) file.inputStream().use { readBounded(it, MAX_POINTER_BYTES) } else null
            } catch (_: IOException) {
                return PointerRead.Unreadable
            }
        val pointer = bytes?.let { Pointer.decode(it.toString(Charsets.US_ASCII)) }
        return when {
            bytes == null -> PointerRead.Missing
            pointer == null -> PointerRead.Unreadable
            else -> PointerRead.Ok(pointer)
        }
    }

    private sealed interface PointerRead {
        data object Missing : PointerRead

        data object Unreadable : PointerRead

        data class Ok(
            val pointer: Pointer,
        ) : PointerRead
    }

    private data class Pointer(
        val generation: String,
        val generatedAtUnix: Long,
        val lists: List<String>,
        /** [ListsKeys.fingerprint] of the key set that verified this generation; null in format 1. */
        val keys: String?,
        /**
         * What the signed manifest names and withholds (FP-7, format 3), and which lists came out incomplete (format
         * 4, null in format 3) or are of an earlier date (format 5, only if some is); null in formats 1 and 2.
         */
        val scope: Scope? = null,
    ) {
        val named: Set<String>? get() = scope?.named
        val withheld: Set<String>? get() = scope?.withheld

        fun encode(): String =
            buildString {
                val magic =
                    when {
                        keys == null -> MAGIC_V1
                        scope == null -> MAGIC_V2
                        scope.carried.isNotEmpty() -> MAGIC_V5
                        scope.incomplete == null -> MAGIC_V3
                        else -> MAGIC
                    }
                append(magic).append('\n')
                append("generation=").append(generation).append('\n')
                append("generated_at=").append(generatedAtUnix).append('\n')
                lists.forEach { append("list=").append(it).append('\n') }
                keys?.let { append("keys=").append(it).append('\n') }
                scope?.let {
                    append("named=").append(it.named.sorted().joinToString(",")).append('\n')
                    append("withheld=").append(it.withheld.sorted().joinToString(",")).append('\n')
                    it.incomplete?.let { kinds ->
                        append("incomplete=").append(kinds.sorted().joinToString(",")).append('\n')
                    }
                    it.carried.toSortedMap().forEach { (kind, at) -> append("carried=$kind:$at\n") }
                }
            }

        companion object {
            private val GENERATION = Regex("^$GEN_PREFIX[0-9a-f]{${TOKEN_BYTES * 2}}$")

            fun isGeneration(name: String): Boolean = GENERATION.matches(name)

            private val KEY_SET = Regex("^[0-9a-f]{64}$")

            private val NAMES =
                setOf("generation", "generated_at", "list", "keys", "named", "withheld", "incomplete", "carried")
            private val CARRIED = Regex("^([a-z]+):(0|-?[1-9][0-9]{0,17})$")

            /** The `carried` lines, each a kind of its own with its date; null if one is not. */
            private fun carriedOf(fields: List<Pair<String, String>>): Map<String, Long>? {
                val lines = fields.filter { it.first == "carried" }.map { CARRIED.matchEntire(it.second) }
                val read = lines.mapNotNull { line -> line?.let { it.groupValues[1] to it.groupValues[2].toLong() } }
                return read.toMap().takeIf { it.size == lines.size }
            }

            /** The value of a line of kinds: known ones, comma-separated, each once; empty is none. */
            private fun kindSet(value: String?): Set<String>? {
                val parts = value?.split(',')?.filter { it.isNotEmpty() } ?: return null
                val ok = parts.all { it in ListFileNames.KINDS } && parts.toSet().size == parts.size
                return if (ok && value == parts.joinToString(",")) parts.toSet() else null
            }

            /**
             * The `named` and `withheld` lines, each exactly once and readable, with the `incomplete` one if it is
             * there and readable, and the `carried` ones; null otherwise.
             */
            private fun scopeOf(fields: List<Pair<String, String>>): Scope? {
                val named = kindSet(fields.singleOrNull { it.first == "named" }?.second)
                val withheld = kindSet(fields.singleOrNull { it.first == "withheld" }?.second)
                val incomplete = kindSet(fields.singleOrNull { it.first == "incomplete" }?.second)
                val carried = carriedOf(fields)
                val readable = named != null && withheld != null && carried != null
                return if (readable) Scope(named, withheld, incomplete, carried) else null
            }

            /**
             * Format 1 has no keys line, format 2 exactly one, format 3 (FP-7) also one `named` and one `withheld`
             * line that agree with its [kinds], format 4 also one `incomplete` line, of named kinds (an older reader
             * sees a newer file as invalid). A format 3 file does not say that nothing came out incomplete.
             */
            private fun formatOk(
                magic: String?,
                fields: List<Pair<String, String>>,
                kinds: Set<String>,
            ): Boolean {
                val keyLines = fields.filter { it.first == "keys" }
                val keys = keyLines.singleOrNull()?.second
                val keysOk = keys != null && KEY_SET.matches(keys)
                val noScope = fields.none { it.first == "named" || it.first == "withheld" }
                val marks = fields.count { it.first == "incomplete" }
                val scope = scopeOf(fields)?.takeIf { keysOk && it.valid(kinds) }
                return when (magic) {
                    MAGIC_V1 -> keyLines.isEmpty() && noScope && marks == 0
                    MAGIC_V2 -> keysOk && noScope && marks == 0
                    MAGIC_V3 -> scope != null && marks == 0
                    MAGIC -> scope?.incomplete != null
                    else -> false
                }
            }

            /** Format 5 is format 3 or 4 with one `carried` line or more: which one. Null: no other has any. */
            private fun withoutCarried(
                magic: String?,
                fields: List<Pair<String, String>>,
            ): String? {
                val lines = fields.map { it.first }
                return when {
                    ("carried" in lines) != (magic == MAGIC_V5) -> null
                    magic != MAGIC_V5 -> magic
                    "incomplete" in lines -> MAGIC
                    else -> MAGIC_V3
                }
            }

            /** Strict: anything unexpected means "no valid pointer". */
            fun decode(text: String): Pointer? {
                val lines = text.split('\n').dropLastWhile { it.isEmpty() }
                val fields = lines.drop(1).map { it.substringBefore('=', "") to it.substringAfter('=', "") }
                val generation = fields.singleOrNull { it.first == "generation" }?.second
                val generatedAt = fields.singleOrNull { it.first == "generated_at" }?.second?.toLongOrNull()
                val lists = fields.filter { it.first == "list" }.map { it.second }
                val keys = fields.singleOrNull { it.first == "keys" }?.second
                val kinds = lists.map(ListFileNames::kindOf)
                val scope = scopeOf(fields)
                val valid =
                    formatOk(withoutCarried(lines.firstOrNull(), fields), fields, kinds.filterNotNull().toSet()) &&
                        fields.all { it.first in NAMES } &&
                        null !in kinds &&
                        kinds.toSet().size == kinds.size &&
                        GENERATION.matches(generation.orEmpty())
                val newest = scope?.carried.orEmpty().maxOfOrNull { it.value }
                val dated = generatedAt != null && (newest == null || newest < generatedAt)
                return if (valid && generation != null && dated) {
                    Pointer(generation, generatedAt, lists, keys, scope)
                } else {
                    null
                }
            }
        }
    }

    private companion object {
        const val GEN_PREFIX = "gen-"
        const val STAGE_PREFIX = "stage-"
        const val POINTER = "active"
        const val POINTER_TMP = "active.tmp"
        const val MAGIC_V1 = "egtkorin-lists 1"
        const val MAGIC_V2 = "egtkorin-lists 2"
        const val MAGIC_V3 = "egtkorin-lists 3"
        const val MAGIC = "egtkorin-lists 4"
        const val MAGIC_V5 = "egtkorin-lists 5"
        const val TOKEN_BYTES = 8
        const val MAX_POINTER_BYTES = 4096

        fun fail(message: String): Nothing = throw IOException(message)

        fun move(
            from: File,
            to: File,
        ) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        }

        fun syncFile(file: File) {
            FileChannel.open(file.toPath(), StandardOpenOption.WRITE).use { it.force(true) }
        }

        /** Best effort: not every file system lets a directory be opened for fsync. */
        fun syncDir(dir: File) {
            try {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
            } catch (_: IOException) {
                // The rename itself is atomic; only its durability across a power cut depends on this.
            }
        }
    }
}

/**
 * FP-7 round 2: the date (Unix seconds) that the signed manifest kept beside [copy] gives to its list of
 * [kind] ([ListFileNames.keptManifest], the one it was verified against at its switch): the one in `carried` if that
 * list was already an earlier publication's, else its `generated_at`; null if it cannot be read or is not exactly
 * `YYYY-MM-DDTHH:MM:SSZ` (docs/formats.md, «Manifiesto firmado»). Reads a file.
 */
internal fun keptGeneratedAt(
    copy: File,
    kind: String,
): Long? =
    try {
        val manifest = File(copy.parentFile, ListFileNames.keptManifest(kind))
        val root = MiniJson.parse(String(readFileBounded(manifest, MAX_KEPT_MANIFEST_BYTES), Charsets.UTF_8))
        val carried = ((root as? Map<*, *>)?.get("carried") as? List<*>).orEmpty().map { it as? Map<*, *> }
        val own = carried.firstOrNull { it?.get("kind") == kind }
        val at = (own ?: root as? Map<*, *>)?.get("generated_at") as? String
        at?.takeIf { GENERATED_AT.matches(it) }?.let { Instant.parse(it).epochSecond }
    } catch (_: IOException) {
        null
    } catch (_: JsonException) {
        null
    } catch (_: DateTimeParseException) {
        null
    }

private val GENERATED_AT = Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$")

private const val MAX_KEPT_MANIFEST_BYTES = 1 shl 20
