// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

import io.github.egt17baa.egtkorin.apps.sha256SelfCheck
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

    @Test
    fun `the app scan entry points bind and report errors as KorinException`() {
        fun thrown(block: () -> Unit): String? =
            try {
                block()
                null
            } catch (e: KorinException) {
                e.message
            }
        val trackers =
            """{"format":1,"license":"Apache-2.0","trackers":[{"id":"fake","name":"Fake",""" +
                """"category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"""
        val scan = KorinNative.nativeScanOpen(trackers, null)
        assertTrue(scan > 0)
        try {
            val json = KorinNative.nativeScanApp(scan, arrayOf("/nonexistent/egtkorin/base.apk"), false)
            assertEquals(
                """{"hashes":false,"files":[{"sha256":null,"size":0,"known":false,"issue":"unreadable"}],""" +
                    """"trackers":[],"tracker_issues":[]}""",
                json,
            )
            assertEquals(
                "scan has no hash list",
                thrown { KorinNative.nativeMatchHashes(scan, arrayOf(ByteArray(32))) },
            )
            assertEquals("path must be absolute", thrown { KorinNative.nativeScanApp(scan, arrayOf("a.apk"), true) })
        } finally {
            KorinNative.nativeScanClose(scan)
        }
        KorinNative.nativeScanClose(scan) // idempotent
        assertEquals("unknown scan handle", thrown { KorinNative.nativeScanClose(0L) })
        assertEquals(
            "unknown scan handle",
            thrown { KorinNative.nativeMatchHashes(0L, emptyArray()) },
        )
        assertEquals(
            "invalid trackers: unexpected license \"MIT\"",
            thrown { KorinNative.nativeScanOpen(trackers.replace("Apache-2.0", "MIT"), null) },
        )
        val empty = File.createTempFile("korin", ".kfl")
        try {
            assertEquals(
                "file size does not match manifest",
                thrown { KorinNative.nativeCheckListFileAt("00".repeat(32), 5L, empty.path) },
            )
        } finally {
            empty.delete()
        }
    }

    @Test
    fun sha256_self_check_passes_on_the_real_engine() {
        assertTrue("the engine's SHA-256 failed its known answers", sha256SelfCheck(KorinNative))
    }
}
