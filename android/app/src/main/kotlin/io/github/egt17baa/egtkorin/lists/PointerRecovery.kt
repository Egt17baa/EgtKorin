// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.io.File
import java.io.IOException

/** Outcome of [recoverPointer]. */
internal sealed interface PointerRecovery {
    /** The pointer names the newest generation that verified again, with its `generated_at` as the floor. */
    data class Repointed(
        val generatedAtUnix: Long,
    ) : PointerRecovery

    /** No generation verified: the store was emptied; the bundled snapshot is installed next. */
    data object Reset : PointerRecovery

    /**
     * A generation whose signed manifest verifies says the floor is [floorUnix], but no intact generation
     * reaches it (one of its lists no longer verifies). Nothing was changed: an older generation is never
     * chosen, as that would lower the floor (re-review N2). Only lists at least that new may be installed.
     */
    data class Blocked(
        val floorUnix: Long,
    ) : PointerRecovery

    /** Nothing was changed: the engine is missing, or a generation could not be read (try again later). */
    data object Inconclusive : PointerRecovery
}

/**
 * Rebuilds an unreadable pointer (CRY-008, final review I7) from what is on disk, without ever lowering the
 * anti-rollback floor (re-review N2). Every `gen-*` directory is verified from scratch with the current
 * [publicKeys]: its `manifest.json` and `manifest.sig`, then the signed name, size and SHA-256 of each list.
 * The floor is the newest `generated_at` among the generations whose signed manifest verifies, intact or
 * not. Then:
 * - a generation cannot be read (a storage error: its age is unknown): nothing is touched, [Inconclusive];
 * - a generation does not verify with them: whatever comes of the others, [onRevoked] is told, since the pointer may
 *   have named that one;
 * - no manifest verifies (nothing on disk is trusted with the current keys): [onRevoked] is told, the
 *   store is reset, [Reset], and the caller installs the bundled snapshot;
 * - the newest intact generation reaches the floor: the pointer is rewritten to it, atomically and with
 *   fsync, [Repointed];
 * - otherwise (the newest signed generation lost a list): nothing is touched, [Blocked] with the floor.
 */
internal fun ListsStore.recoverPointer(
    native: KorinNativeApi,
    publicKeys: List<String>,
    onRevoked: OnListsRevoked,
    read: (File, Int) -> ByteArray = ::readFileBounded,
): PointerRecovery {
    if (!native.isEngineAvailable()) return PointerRecovery.Inconclusive
    var unreadable = false
    var refused = false
    val signed =
        generations().mapNotNull { dir ->
            try {
                checkedGeneration(native, publicKeys, dir, read).also { if (it == null) refused = true }
            } catch (_: IOException) {
                unreadable = true
                null
            }
        }
    val floor = signed.maxOfOrNull { it.manifest.generatedAtUnix }
    // Which generation the pointer named is not known: it may be the one refused, and results be stamped with its date.
    if (!unreadable && (refused || floor == null)) onRevoked.onListsRevoked(null)
    val best = signed.filter { it.intact }.maxByOrNull { it.manifest.generatedAtUnix }
    return when {
        unreadable -> {
            PointerRecovery.Inconclusive
        }

        floor == null -> {
            reset()
            PointerRecovery.Reset
        }

        best != null && best.manifest.generatedAtUnix >= floor -> {
            val manifest = best.manifest
            val keys = ListsKeys.fingerprint(publicKeys)
            // FP-7: the signed manifest says what it names and withholds. A copy kept for a withheld kind comes back
            // only if it verifies against the signed manifest kept with it (fix round 1, I-1); otherwise it is left
            // out, fail closed: that kind stays a fault.
            val kept = manifest.withheld.mapNotNull { keptCopyIn(native, publicKeys, best.dir, it, read) }
            val files = manifest.lists.map { it.file } + kept.map { it.name }
            val at = manifest.generatedAtUnix
            val (named, withheld) = manifest.named to manifest.withheld
            repoint(best.dir, at, files, keys, named, withheld, manifest.incomplete, manifest.carried)
            PointerRecovery.Repointed(at)
        }

        else -> {
            PointerRecovery.Blocked(floor)
        }
    }
}

/**
 * The copy kept in [dir] for withheld [kind] if it verifies ([keptCopyVerifies]); null if there is none, it does not,
 * or it could not be checked now (then it is left out: fail closed).
 */
private fun keptCopyIn(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
    kind: String,
    read: (File, Int) -> ByteArray,
): File? {
    val copy = dir.listFiles().orEmpty().singleOrNull { ListFileNames.kindOf(it.name) == kind } ?: return null
    return try {
        copy.takeIf { keptCopyVerifies(native, publicKeys, kind, it, read) }
    } catch (_: IOException) {
        null
    }
}

/**
 * FP-7 fix round 1, I-1: whether [file], the copy kept for withheld [kind], is still the list a signed manifest named:
 * the [ListFileNames.keptManifest] and [ListFileNames.keptSignature] next to it verify with [publicKeys] (the keys of
 * now), name a [kind] list called [file]'s name, and [file] has its signed size and SHA-256. False on any verdict
 * against them (a bad or missing signature, another key, another file, other bytes); throws [IOException] if a file
 * cannot be read or the engine failed for a reason that is not a verdict.
 */
internal fun keptCopyVerifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    kind: String,
    file: File,
    read: (File, Int) -> ByteArray = ::readFileBounded,
): Boolean {
    val manifestFile = File(file.parentFile, ListFileNames.keptManifest(kind))
    val sigFile = File(file.parentFile, ListFileNames.keptSignature(kind))
    val manifest = verifiedManifest(native, publicKeys, manifestFile, sigFile, read)
    val list = manifest?.lists?.singleOrNull { it.kind == kind && it.file == file.name }
    val fits = list != null && file.isFile && file.length() == list.size && list.size <= MAX_LIST_BYTES
    return fits && native.checks(list, file)
}

/**
 * Whether these lists are still one whole generation that verifies with [publicKeys] (re-review N6): their
 * directory's signed manifest verifies, has their `generated_at`, names exactly these files, and each still
 * matches it. False on any read error or without the engine. Reads every list: off the main thread.
 */
fun ActiveLists.stillVerifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
): Boolean {
    val dir =
        files.values
            .map { it.parentFile }
            .distinct()
            .singleOrNull()
    val checked =
        try {
            val usable = dir?.takeIf { native.isEngineAvailable() }
            usable?.let { checkedGeneration(native, publicKeys, it, ::readFileBounded) }
        } catch (_: IOException) {
            null
        }
    val names =
        checked
            ?.manifest
            ?.lists
            ?.map { it.file }
            ?.toSet()
    val sameGeneration = checked?.manifest?.generatedAtUnix == generatedAtUnix
    val whole = checked?.intact == true && sameGeneration && names == files.values.map { it.name }.toSet()
    // FP-7 fix round 1, I-1: a kept copy is trusted only while it verifies against the manifest kept with it.
    return whole && keptStillVerify(native, publicKeys)
}

private fun ActiveLists.keptStillVerify(
    native: KorinNativeApi,
    publicKeys: List<String>,
): Boolean =
    try {
        kept.all { (kind, file) -> keptCopyVerifies(native, publicKeys, kind, file) }
    } catch (_: IOException) {
        false
    }

/** A generation whose signed manifest verifies; [intact]: every list it names verifies too. */
private class CheckedGeneration(
    val dir: File,
    val manifest: SignedManifest,
    val intact: Boolean,
)

/**
 * [dir]'s verified manifest, and whether its lists match it; null if the manifest itself does not verify
 * (bad signature, malformed, missing). Throws [IOException] if a file that is there cannot be read.
 */
private fun checkedGeneration(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
    read: (File, Int) -> ByteArray,
): CheckedGeneration? {
    val manifest =
        verifiedManifest(
            native,
            publicKeys,
            File(dir, ListFileNames.MANIFEST),
            File(dir, ListFileNames.SIGNATURE),
            read,
        ) ?: return null
    val intact =
        manifest.lists.all { list ->
            val file = File(dir, list.file)
            val fits = file.isFile && file.length() == list.size && list.size <= MAX_LIST_BYTES
            fits && native.checks(list, file)
        }
    return CheckedGeneration(dir, manifest, intact)
}

/**
 * [manifestFile] if it is there and its signature [sigFile] verifies with [publicKeys]; null if not. Only a refusal of
 * the manifest itself ([KorinErrorKind.judgesInput]: content or a limit) is a bad signature. Any other failure
 * (storage, memory, a panic, a bad argument, an unknown code) says nothing about the generation: it is thrown as an
 * [IOException], the recovery is then inconclusive, and the store, its generations and its floor stay untouched
 * (Task 8 review; Task 26 fix round 1, I1).
 */
internal fun verifiedManifest(
    native: KorinNativeApi,
    publicKeys: List<String>,
    manifestFile: File,
    sigFile: File,
    read: (File, Int) -> ByteArray,
): SignedManifest? {
    val complete = manifestFile.isFile && sigFile.isFile && manifestFile.length() <= MAX_MANIFEST_BYTES
    if (!complete || sigFile.length() != SIGNATURE_BYTES.toLong()) return null
    return try {
        val sig = read(sigFile, SIGNATURE_BYTES)
        val bytes = read(manifestFile, MAX_MANIFEST_BYTES)
        SignedManifest.parse(native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, bytes))
    } catch (e: KorinException) {
        if (e.transient) throw IOException("manifest check did not finish")
        null
    } catch (_: JsonException) {
        null
    }
}

/**
 * Whether [file] matches [list]; throws [IOException] if it cannot be read ([checkListAt]) or the check failed for any
 * reason that is not a verdict on the file ([KorinErrorKind.judgesInput]): it may still match.
 */
private fun KorinNativeApi.checks(
    list: SignedList,
    file: File,
): Boolean =
    try {
        checkListAt(list, file)
        true
    } catch (e: KorinException) {
        if (e.transient) throw IOException("list check did not finish")
        false
    }

/** Not a verdict on the file (storage, memory, a panic, a bad argument, an unknown code): worth another try. */
private val KorinException.transient: Boolean
    get() = !kind.judgesInput

/**
 * Checks [file] against the signed size and SHA-256 of [list] by its path: the engine reads it in chunks, never
 * through the Java heap (final review M7). A file the engine cannot open or read
 * ([KorinNativeApi.nativeCheckListFileAt] with kind [KorinErrorKind.IO], spec 5b §6: by the kind, never by the text)
 * is a storage error, rethrown as an [IOException] as a failed read was before (15c review I1). Any other
 * [KorinException] is rethrown as is: a file that does not match, as before (the load step of [ListsUpdater] tells
 * [KorinErrorKind.MEMORY] apart). The engine's message may name the path: it is not logged and not kept as a cause.
 */
internal fun KorinNativeApi.checkListAt(
    list: SignedList,
    file: File,
) {
    try {
        nativeCheckListFileAt(list.sha256, list.size, file.absolutePath)
    } catch (e: KorinException) {
        if (e.kind == KorinErrorKind.IO) throw IOException("list file cannot be read")
        throw e
    }
}

private const val MAX_MANIFEST_BYTES = 1 shl 20
private const val SIGNATURE_BYTES = 64
private const val MAX_LIST_BYTES = 64L shl 20
