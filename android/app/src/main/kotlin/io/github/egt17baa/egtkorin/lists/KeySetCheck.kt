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
 * a revoked key must not block the manifest of the new key). The next install starts from the bundled
 * snapshot. Nothing is dropped if the engine is not available (it cannot verify then).
 *
 * Throws [IOException] if the pointer is unreadable, or if a file of the generation is there but cannot be
 * read right now (nothing is changed then; the caller reports a storage failure).
 */
internal fun ListsStore.revalidate(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray = ::readFileBounded,
) {
    val current = ListsKeys.fingerprint(publicKeys)
    if (verifiedWithKeys() == current) return
    if (installedGeneratedAtUnix() == null || !native.isEngineAvailable()) return
    if (stillVerifies(native, publicKeys, read)) markVerified(current) else reset()
}

private fun ListsStore.stillVerifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    read: (File, Int) -> ByteArray,
): Boolean {
    val first = active()?.files?.values?.firstOrNull()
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
