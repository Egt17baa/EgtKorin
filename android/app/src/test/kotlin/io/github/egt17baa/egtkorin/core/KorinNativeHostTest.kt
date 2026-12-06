// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File

/**
 * Loads the real host build of `libkorin_jni.so` (built by the `buildHostKorinJni` Gradle task from
 * `core/`) to prove that the Kotlin `external fun` declarations match the Rust symbols.
 * It never skips: a missing library is a failure with instructions.
 */
class KorinNativeHostTest {
    @Before
    fun libraryLoads() {
        val dir = System.getProperty("korin.jni.libdir").orEmpty()
        val lib = File(dir, "libkorin_jni.so")
        if (dir.isEmpty() || !lib.isFile) {
            fail(
                "Host libkorin_jni.so not found at '$lib'. Build it first: " +
                    "(cd core && cargo build -p korin-jni --release --locked), or run the tests " +
                    "through Gradle, which does it (task buildHostKorinJni).",
            )
        }
        val result = NativeLoader().ensureLoaded()
        assertTrue("could not load korin_jni: ${result.exceptionOrNull()}", result.isSuccess)
    }

    @Test
    fun `nativeVersion returns the workspace version`() {
        assertEquals("0.1.0", KorinNative.nativeVersion())
    }

    @Test
    fun `a bad signature length is reported as KorinException`() {
        val publicHex = "00".repeat(32)
        try {
            KorinNative.nativeVerifyManifest(arrayOf(publicHex), ByteArray(3), ByteArray(10))
            fail("expected KorinException")
        } catch (e: KorinException) {
            assertTrue(e.message.orEmpty().isNotEmpty())
        }
    }

    @Test
    fun `an unknown filter handle is reported as KorinException`() {
        try {
            KorinNative.nativeFilterStatus(0L)
            fail("expected KorinException")
        } catch (e: KorinException) {
            assertEquals("unknown filter handle", e.message)
        }
    }

    @Test
    fun `a list file that does not exist is rejected with KorinException`() {
        try {
            KorinNative.nativeValidateListFile("ads", "/nonexistent/egtkorin/ads.kfl")
            fail("expected KorinException")
        } catch (e: KorinException) {
            assertTrue(e.message.orEmpty().startsWith("cannot read list"))
        }
    }

    @Test
    fun `a file whose size differs from the manifest is rejected with KorinException`() {
        try {
            KorinNative.nativeCheckListFile("00".repeat(32), 5L, ByteArray(3))
            fail("expected KorinException")
        } catch (e: KorinException) {
            assertEquals("file size does not match manifest", e.message)
        }
    }
}
