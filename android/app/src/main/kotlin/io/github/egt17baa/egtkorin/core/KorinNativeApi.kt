// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * What the app needs from the native engine, so production code can use [KorinNative] and tests a
 * double. Methods throw [KorinException] on every failure.
 */
interface KorinNativeApi {
    /** True when `libkorin_jni.so` is loaded (and so the other methods can be called). */
    fun isEngineAvailable(): Boolean

    /** Verifies the Ed25519 signature of [manifest] and returns the manifest info as JSON. */
    fun nativeVerifyManifest(
        publicHex: String,
        sig: ByteArray,
        manifest: ByteArray,
    ): String

    /** Returns normally only if [bytes] has exactly [size] bytes and the SHA-256 [sha256Hex]. */
    fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    )
}
