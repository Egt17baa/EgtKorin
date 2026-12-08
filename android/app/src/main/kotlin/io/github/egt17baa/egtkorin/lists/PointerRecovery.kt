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

    /** Nothing was changed: the engine is missing, or a generation could not be read (try again later). */
    data object Inconclusive : PointerRecovery
}

/**
 * Rebuilds an unreadable pointer (CRY-008, final review I7) from what is on disk: every `gen-*` directory
 * is verified from scratch with the current [publicKeys] (its `manifest.json` and `manifest.sig`, then the
 * signed name, size and SHA-256 of each list), and the pointer is rewritten, atomically and with fsync, to
 * the newest one that verifies, with that generation's `generated_at` as the anti-rollback floor. A
 * generation is never trusted on less than that, so nothing unsigned or revoked is reinstated, and the
 * floor is the newest `generated_at` that is still provably installed. If none verifies the store is
 * reset; the caller then installs the bundled snapshot, which raises the floor to it if it is newer. If a
 * generation cannot be read (a transient storage error) and none verified, nothing is touched.
 */
internal fun ListsStore.recoverPointer(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray = ::readFileBounded,
): PointerRecovery {
    if (!native.isEngineAvailable()) return PointerRecovery.Inconclusive
    var unreadable = false
    val verified =
        generations().mapNotNull { dir ->
            try {
                verifiedGeneration(native, publicKeys, dir, read)
            } catch (_: IOException) {
                unreadable = true
                null
            }
        }
    val best = verified.maxByOrNull { it.second.generatedAtUnix }
    return when {
        best != null -> {
            val (dir, manifest) = best
            repoint(dir, manifest.generatedAtUnix, manifest.lists.map { it.file }, ListsKeys.fingerprint(publicKeys))
            PointerRecovery.Repointed(manifest.generatedAtUnix)
        }
        unreadable -> PointerRecovery.Inconclusive
        else -> {
            reset()
            PointerRecovery.Reset
        }
    }
}

/**
 * [dir] and its manifest if everything in it verifies; null if it does not (bad signature, malformed,
 * a list missing or not matching the signed size and hash). Throws [IOException] if a file that is there
 * cannot be read.
 */
private fun verifiedGeneration(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
    read: (File, Int) -> ByteArray,
): Pair<File, SignedManifest>? {
    val manifestFile = File(dir, ListFileNames.MANIFEST)
    val sigFile = File(dir, ListFileNames.SIGNATURE)
    val complete = manifestFile.isFile && sigFile.isFile && manifestFile.length() <= MAX_MANIFEST_BYTES
    if (!complete || sigFile.length() != SIGNATURE_BYTES.toLong()) return null
    return try {
        val sig = read(sigFile, SIGNATURE_BYTES)
        val info = native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, read(manifestFile, MAX_MANIFEST_BYTES))
        val manifest = SignedManifest.parse(info)
        val intact =
            manifest.lists.all { list ->
                val file = File(dir, list.file)
                val fits = file.isFile && file.length() == list.size && list.size <= MAX_LIST_BYTES
                fits && native.checks(list, read(file, list.size.toInt()))
            }
        if (intact) dir to manifest else null
    } catch (_: KorinException) {
        null
    } catch (_: JsonException) {
        null
    }
}

private fun KorinNativeApi.checks(
    list: SignedList,
    bytes: ByteArray,
): Boolean =
    try {
        nativeCheckListFile(list.sha256, list.size, bytes)
        true
    } catch (_: KorinException) {
        false
    }

private const val MAX_MANIFEST_BYTES = 1 shl 20
private const val SIGNATURE_BYTES = 64
private const val MAX_LIST_BYTES = 64L shl 20
