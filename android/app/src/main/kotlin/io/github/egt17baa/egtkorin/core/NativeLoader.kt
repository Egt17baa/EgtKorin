// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * Loads `libkorin_jni.so` once. The outcome, success or failure, is cached: a failed load is never
 * retried, so callers can ask as often as they like without looping on a missing library.
 * The library is resolved by the system loader from the APK's own native libs (no custom paths).
 */
class NativeLoader(
    private val load: (String) -> Unit = { System.loadLibrary(it) },
) {
    private val outcome: Result<Unit> by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        try {
            load(LIBRARY_NAME)
            Result.success(Unit)
        } catch (e: UnsatisfiedLinkError) {
            Result.failure(e)
        } catch (e: SecurityException) {
            Result.failure(e)
        }
    }

    fun ensureLoaded(): Result<Unit> = outcome

    private companion object {
        const val LIBRARY_NAME = "korin_jni"
    }
}
