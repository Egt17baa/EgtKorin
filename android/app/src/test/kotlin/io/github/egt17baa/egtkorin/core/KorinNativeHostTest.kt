// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

import io.github.egt17baa.egtkorin.analyzer.ANALYZER_PROTOCOL
import io.github.egt17baa.egtkorin.analyzer.ANALYZER_REPLY_VERSION
import io.github.egt17baa.egtkorin.apps.AppBudget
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
            val json = KorinNative.nativeHashApp(scan, arrayOf("/nonexistent/egtkorin/base.apk"), HASH_BUDGET_MS)
            assertEquals(
                """{"hashes":false,"files":[{"sha256":null,"size":0,"known":false,"issue":"unreadable"}]}""",
                json,
            )
            assertEquals(
                "scan has no hash list",
                thrown { KorinNative.nativeMatchHashes(scan, arrayOf(ByteArray(32))) },
            )
            assertEquals(
                "path must be absolute",
                thrown { KorinNative.nativeHashApp(scan, arrayOf("a.apk"), HASH_BUDGET_MS) },
            )
            assertEquals(
                "budget out of range",
                thrown { KorinNative.nativeHashApp(scan, arrayOf("/a.apk"), 0L) },
            )
            assertEquals("need 1 to 64 fds", thrown { KorinNative.nativeAnalyzeAppFds(scan, IntArray(0), 1L, 1L) })
            assertEquals("invalid fd", thrown { KorinNative.nativeAnalyzeAppFds(scan, intArrayOf(-1), 1L, 1L) })
        } finally {
            KorinNative.nativeScanClose(scan)
        }
        KorinNative.nativeScanClose(scan) // idempotent
        assertEquals("unknown scan handle", thrown { KorinNative.nativeScanClose(0L) })
        assertEquals(
            "unknown scan handle",
            thrown { KorinNative.nativeMatchHashes(0L, emptyArray()) },
        )
        val current = KorinNative.nativeAnalyzerVersion()
        assertEquals(ENGINE_ANALYZER_VERSION, current)
        val reply = """{"v":1,"kind":"app","analyzer":$current,"trackers":["fake"],"issues":[],"dex_bytes":7}"""
        assertEquals(reply, KorinNative.nativeParseAnalysis(reply.toByteArray(), "app"))
        assertEquals(
            "unknown reply kind",
            thrown { KorinNative.nativeParseAnalysis(reply.toByteArray(), "dex") },
        )
        val newer = reply.replace("\"analyzer\":$current", "\"analyzer\":${current + 1}").toByteArray()
        assertEquals("analyzer version mismatch", thrown { KorinNative.nativeParseAnalysis(newer, "app") })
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
    fun `the checker entry points bind and report errors as KorinException`() {
        fun thrown(block: () -> Unit): Pair<String?, KorinErrorKind>? =
            try {
                block()
                null
            } catch (e: KorinException) {
                e.message to e.kind
            }
        val config =
            """{"lists":{"phishing":null,"malware":null,"shorteners":null,"hosting":null,"psl":null},""" +
                """"brands":null,"params":null,"allow":[],"never_block":[]}"""
        val check = KorinNative.nativeCheckOpen(config)
        assertTrue(check > 0)
        try {
            val report = KorinNative.nativeCheckText(check, "mira https://tienda.example/", 3000L)
            assertTrue(report, report.startsWith("""{"version":1,"level":"unchecked","complete":false"""))
            val qr = KorinNative.nativeCheckQr(check, "WIFI:S:Casa;T:WPA;P:Secreto-123;;", 3000L)
            assertTrue(qr, qr.contains(""""kind":"wifi"""") && !qr.contains("Secreto-123"))
            assertEquals(
                "budget out of range" to KorinErrorKind.LIMIT,
                thrown { KorinNative.nativeCheckText(check, "x", 0L) },
            )
            assertEquals(
                "text is not valid UTF-16" to KorinErrorKind.CONTENT,
                thrown { KorinNative.nativeCheckText(check, "a\uD800", 3000L) },
            )
        } finally {
            KorinNative.nativeCheckClose(check)
        }
        KorinNative.nativeCheckClose(check) // idempotent
        assertEquals(
            "unknown check handle" to KorinErrorKind.ARGUMENT,
            thrown { KorinNative.nativeCheckQr(check, "x", 3000L) },
        )
        assertEquals(KorinErrorKind.CONTENT, thrown { KorinNative.nativeCheckOpen("{}") }?.second)
    }

    @Test
    fun analyzer_protocol_4_goes_with_analyzer_version_6() {
        // Two numbers, each with its own changes: the QR codes to choose among took the Binder interface to 4, and the
        // photos, videos, sounds and fonts known by their first bytes took the engine's analysis to 6, so the stored
        // files are read again.
        assertEquals(4, ANALYZER_PROTOCOL)
        assertEquals(6, KorinNative.nativeAnalyzerVersion())
    }

    @Test
    fun reply_version_stays_1() {
        // No getter: the engine accepts a reply of ANALYZER_REPLY_VERSION and refuses the next one. It is not
        // ANALYZER_PROTOCOL (the Binder interface's version), which only matched it by chance until Task 21.
        assertEquals(1, ANALYZER_REPLY_VERSION)
        val current = KorinNative.nativeAnalyzerVersion()
        val reply =
            """{"v":$ANALYZER_REPLY_VERSION,"kind":"app","analyzer":$current,""" +
                """"trackers":[],"issues":[],"dex_bytes":0}"""
        assertEquals(reply, KorinNative.nativeParseAnalysis(reply.toByteArray(), "app"))
        val next = reply.replace("\"v\":$ANALYZER_REPLY_VERSION", "\"v\":${ANALYZER_REPLY_VERSION + 1}").toByteArray()
        try {
            KorinNative.nativeParseAnalysis(next, "app")
            fail("a reply of version ${ANALYZER_REPLY_VERSION + 1} was accepted")
        } catch (e: KorinException) {
            assertEquals("unsupported protocol version", e.message)
        }
    }

    @Test
    fun sha256_self_check_passes_on_the_real_engine() {
        assertTrue("the engine's SHA-256 failed its known answers", sha256SelfCheck(KorinNative))
    }
}

/** The budget `AppScanner` gives one app's hash step: the whole time of one app. */
private const val HASH_BUDGET_MS = AppBudget.TIME_MS
