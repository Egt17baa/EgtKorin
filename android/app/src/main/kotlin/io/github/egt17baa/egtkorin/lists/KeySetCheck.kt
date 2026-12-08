// SPDX-License-Identifier: Apache-2.0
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
 * Throws [IOException] if the pointer is unreadable (the caller reports a storage failure).
 */
internal fun ListsStore.revalidate(
    native: KorinNativeApi,
    publicKeys: List<String>,
) {
    val current = ListsKeys.fingerprint(publicKeys)
    if (verifiedWithKeys() == current) return
    if (installedGeneratedAtUnix() == null || !native.isEngineAvailable()) return
    if (stillVerifies(native, publicKeys)) markVerified(current) else reset()
}

private fun ListsStore.stillVerifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
): Boolean {
    val first = active()?.files?.values?.firstOrNull()
    val dir = first?.parentFile
    return dir != null && verifies(native, publicKeys, dir)
}

private fun verifies(
    native: KorinNativeApi,
    publicKeys: List<String>,
    dir: File,
): Boolean =
    try {
        val manifest = File(dir, ListFileNames.MANIFEST).inputStream().use { readBounded(it, MAX_MANIFEST_BYTES) }
        val sig = File(dir, ListFileNames.SIGNATURE).inputStream().use { readBounded(it, SIGNATURE_BYTES) }
        native.nativeVerifyManifest(publicKeys.toTypedArray(), sig, manifest)
        true
    } catch (_: KorinException) {
        false
    } catch (_: IOException) {
        false // cannot be verified: not trusted
    }

private const val MAX_MANIFEST_BYTES = 1 shl 20
private const val SIGNATURE_BYTES = 64
