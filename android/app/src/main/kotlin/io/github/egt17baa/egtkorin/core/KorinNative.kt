// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * Raw JNI entry points of `libkorin_jni.so` (contract: docs/formats.md, "Interfaz JNI").
 * No `@JvmStatic`: these are instance methods of the singleton, as the native symbols expect.
 * Call [NativeLoader.ensureLoaded] first. Every failure is a [KorinException].
 */
object KorinNative {
    external fun nativeVersion(): String

    external fun nativeVerifyManifest(
        publicHex: String,
        sig: ByteArray,
        manifest: ByteArray,
    ): String

    external fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    )
}
