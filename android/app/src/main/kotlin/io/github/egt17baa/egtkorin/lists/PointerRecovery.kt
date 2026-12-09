// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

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
 * - no manifest verifies (nothing on disk is trusted with the current keys): the store is reset, [Reset],
 *   and the caller installs the bundled snapshot;
 * - the newest intact generation reaches the floor: the pointer is rewritten to it, atomically and with
 *   fsync, [Repointed];
 * - otherwise (the newest signed generation lost a list): nothing is touched, [Blocked] with the floor.
 */
internal fun ListsStore.recoverPointer(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray = ::readFileBounded,
): PointerRecovery {
    if (!native.isEngineAvailable()) return PointerRecovery.Inconclusive
    var unreadable = false
    val signed =
        generations().mapNotNull { dir ->
            try {
                checkedGeneration(native, publicKeys, dir, read)
            } catch (_: IOException) {
                unreadable = true
                null
            }
        }
    val floor = signed.maxOfOrNull { it.manifest.generatedAtUnix }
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
            repoint(best.dir, manifest.generatedAtUnix, manifest.lists.map { it.file }, keys)
            PointerRecovery.Repointed(manifest.generatedAtUnix)
        }

        else -> {
            PointerRecovery.Blocked(floor)
        }
    }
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
    return checked?.intact == true && sameGeneration && names == files.values.map { it.name }.toSet()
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
    val manifest = verifiedManifest(native, publicKeys, dir, read) ?: return null
    val intact =
        manifest.lists.all { list ->
            val file = File(dir, list.file)
            val fits = file.isFile && file.length() == list.size && list.size <= MAX_LIST_BYTES
            fits && native.checks(list, file)
        }
    return CheckedGeneration(dir, manifest, intact)
}

/** [dir]'s manifest if it is there and its signature verifies with [publicKeys]; null if not. */
private fun verifiedManifest(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
    read: (File, Int) -> ByteArray,
): SignedManifest? {
    val manifestFile = File(dir, ListFileNames.MANIFEST)
    val sigFile = File(dir, ListFileNames.SIGNATURE)
    val complete = manifestFile.isFile && sigFile.isFile && manifestFile.length() <= MAX_MANIFEST_BYTES
    if (!complete || sigFile.length() != SIGNATURE_BYTES.toLong()) return null
    return try {
        val sig = read(sigFile, SIGNATURE_BYTES)
        val bytes = read(manifestFile, MAX_MANIFEST_BYTES)
        SignedManifest.parse(native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, bytes))
    } catch (_: KorinException) {
        null
    } catch (_: JsonException) {
        null
    }
}

/** Whether [file] matches [list]; throws [IOException] if it cannot be read ([checkListAt]). */
private fun KorinNativeApi.checks(
    list: SignedList,
    file: File,
): Boolean =
    try {
        checkListAt(list, file)
        true
    } catch (_: KorinException) {
        false
    }

/**
 * Checks [file] against the signed size and SHA-256 of [list] by its path: the engine reads it in chunks, never
 * through the Java heap (final review M7). An engine that cannot open the file answers `cannot read list …`, and
 * one whose read fails after the open answers `read error: …` ([KorinNativeApi.nativeCheckListFileAt]): both are
 * storage errors, rethrown as an [IOException] as a failed read was before (15c review I1). Any other
 * [KorinException] is a file that does not match, as before. The engine's message may name the path: it is not
 * logged and not kept as a cause.
 */
internal fun KorinNativeApi.checkListAt(
    list: SignedList,
    file: File,
) {
    try {
        nativeCheckListFileAt(list.sha256, list.size, file.absolutePath)
    } catch (e: KorinException) {
        val message = e.message.orEmpty()
        if (STORAGE_ERRORS.any(message::startsWith)) throw IOException("list file cannot be read")
        throw e
    }
}

/** The engine's messages for a list it could not read (`check_list_path`), as opposed to one that does not match. */
private val STORAGE_ERRORS = listOf("cannot read list", "read error")

private const val MAX_MANIFEST_BYTES = 1 shl 20
private const val SIGNATURE_BYTES = 64
private const val MAX_LIST_BYTES = 64L shl 20
