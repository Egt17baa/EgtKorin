// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.io.File
import java.io.IOException

/**
 * Makes the installed lists as trustworthy as the keys the app trusts now (CRY-007, `docs/claves.md` §1.9).
 *
 * The pointer records the [ListsKeys.fingerprint] of the key set that verified the active generation.
 * If it is not the current one (a key was revoked, or the pointer predates the record), the generation's
 * own `manifest.json` and `manifest.sig` are verified again with [publicKeys]: if they still verify, the
 * pointer is rewritten with the current fingerprint; if not, the generation was signed with a key that is
 * no longer trusted and [ListsStore.reset] drops it, together with its anti-rollback floor (a floor set by
 * a revoked key must not block the manifest of the new key), once [onRevoked] was told. The next install starts
 * from the bundled snapshot. Nothing is dropped if the engine is not available (it cannot verify then).
 *
 * FP-7 fix round 1, I-1: a copy kept for a withheld kind ([ActiveLists.kept]) is verified again too, against the
 * signed manifest kept with it ([keptCopyVerifies]). One that no longer verifies is dropped from the pointer (the
 * same generation and floor, the current fingerprint): fail closed, its kind stays a fault.
 *
 * A pointer that does not say which lists came out incomplete ([ActiveLists.incomplete] null: written before that
 * was kept) takes it from the same signed manifest, whatever its keys ([learnIncomplete]).
 *
 * Throws [IOException] if the pointer is unreadable, or if a file of the generation is there but cannot be
 * read right now (nothing is changed then; the caller reports a storage failure).
 */
internal fun ListsStore.revalidate(
    native: KorinNativeApi,
    publicKeys: List<String>,
    onRevoked: OnListsRevoked = OnListsRevoked { },
    read: (File, Int) -> ByteArray = ::readFileBounded,
) {
    val current = ListsKeys.fingerprint(publicKeys)
    if (verifiedWithKeys() != current) {
        val installed = installedGeneratedAtUnix()
        if (installed == null || !native.isEngineAvailable()) return
        if (stillVerifies(native, publicKeys, read)) {
            keepVerifiedCopies(native, publicKeys, current, read)
        } else {
            onRevoked.onListsRevoked(installed)
            reset()
        }
    }
    learnIncomplete(native, publicKeys, current, read)
}

/**
 * Rewrites a pointer that does not say which lists came out incomplete with what the signed manifest beside them says,
 * once it verifies with [publicKeys] and is of that very generation. Anything else changes nothing and stops nothing:
 * the lists stay, what is missing in them stays not known (null, never «none»), and the next run tries again.
 */
private fun ListsStore.learnIncomplete(
    native: KorinNativeApi,
    publicKeys: List<String>,
    current: String,
    read: (File, Int) -> ByteArray,
) {
    val active = active()?.takeIf { it.incomplete == null && native.isEngineAvailable() }
    val lists = active?.let { it.files + it.kept }.orEmpty().values
    val dir = lists.firstOrNull()?.parentFile
    if (active == null || dir == null) return
    try {
        val manifestFile = File(dir, ListFileNames.MANIFEST)
        val manifest = verifiedManifest(native, publicKeys, manifestFile, File(dir, ListFileNames.SIGNATURE), read)
        val at = active.generatedAtUnix
        if (manifest != null && manifest.generatedAtUnix == at) {
            // The pointer's scope stays as it was: a kind that is not in it (not known then) is not marked either. Only
            // of the stalkerware list is it said now too, or it would read as one that never was published.
            val second = setOf(STALKERWARE_KIND)
            val named = active.named.orEmpty() + (manifest.named intersect second)
            val withheld = active.withheld.orEmpty() + (manifest.withheld intersect second)
            val incomplete = manifest.incomplete intersect named
            repoint(dir, at, lists.map { it.name }, current, named, withheld, incomplete)
        }
    } catch (_: IOException) {
        // Not read or not written now: still not known.
    }
}

/**
 * Records [current] for the active generation, dropping from its pointer each kept copy that no longer verifies
 * ([keptCopyVerifies]; FP-7 fix round 1, I-1): fail closed, its kind stays a fault.
 */
private fun ListsStore.keepVerifiedCopies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    current: String,
    read: (File, Int) -> ByteArray,
) {
    val active = active()
    val stale =
        active
            ?.kept
            .orEmpty()
            .filter { (kind, file) -> !keptCopyVerifies(native, publicKeys, kind, file, read) }
    if (active == null || stale.isEmpty()) {
        markVerified(current)
    } else {
        val dir = checkNotNull((active.files + active.kept).values.first().parentFile)
        val lists = (active.files + active.kept - stale.keys).values.map { it.name }
        val withheld = active.withheld.orEmpty()
        repoint(dir, active.generatedAtUnix, lists, current, active.named, withheld, active.incomplete)
    }
}

private fun ListsStore.stillVerifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray,
): Boolean {
    val first = active()?.let { it.files + it.kept }?.values?.firstOrNull()
    val dir = first?.parentFile
    return dir != null && verifies(native, publicKeys, dir, read)
}

/**
 * False only if [dir]'s manifest can never verify with [publicKeys] again: the engine refuses its signature or content
 * (a [KorinException] that judges the input, `KorinErrorKind.judgesInput`), or the manifest or its signature is missing
 * or of an impossible size. A file that is there but cannot be read right now, or an engine failure that is not a
 * verdict on the manifest (storage, memory, a bad argument, a panic), throws [IOException]: a transient error is not a
 * revocation (final review M1; Task 26's rule), so the caller changes nothing and reports a retryable storage failure.
 */
private fun verifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
    read: (File, Int) -> ByteArray,
): Boolean {
    val manifestFile = File(dir, ListFileNames.MANIFEST)
    val sigFile = File(dir, ListFileNames.SIGNATURE)
    val complete = manifestFile.isFile && sigFile.isFile && manifestFile.length() <= MAX_MANIFEST_BYTES
    if (!complete || sigFile.length() != SIGNATURE_BYTES.toLong()) return false
    val manifest = read(manifestFile, MAX_MANIFEST_BYTES)
    val sig = read(sigFile, SIGNATURE_BYTES)
    return try {
        native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, manifest)
        true
    } catch (e: KorinException) {
        if (!e.kind.judgesInput) throw IOException("manifest not checked now: ${e.kind}", e)
        false
    }
}

internal fun readFileBounded(
    file: File,
    maxBytes: Int,
): ByteArray = file.inputStream().use { readBounded(it, maxBytes) }

private const val MAX_MANIFEST_BYTES = 1 shl 20
private const val SIGNATURE_BYTES = 64
