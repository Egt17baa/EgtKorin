// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest

class ScanEngineTest {
    private val trackersJson = """{"format":1,"license":"Apache-2.0","trackers":[]}"""
    private val hashes: File = File.createTempFile("hashes", ".khs").apply { writeBytes(ByteArray(8)) }
    private val hashA = "0123456789abcdef".repeat(4)

    @After
    fun deleteHashes() {
        hashes.delete()
    }

    /**
     * Records what reaches the engine; [scanResult] is the JSON `nativeScanApp` returns (or throws).
     * `nativeCheckListFile` is a real check ([realCheck]); [checkAnswer] turns its verdict into the double's answer.
     */
    private class FakeNative(
        var available: Boolean = true,
        var scanResult: () -> String = { "" },
    ) : NoFilterNative() {
        val events = mutableListOf<String>()
        var checkAnswer: (matches: Boolean) -> Boolean = { it }
        val opened = mutableListOf<Pair<String, String?>>()
        val scans = mutableListOf<Pair<List<String>, Boolean>>()
        val matchBatches = mutableListOf<Int>()
        val closed = mutableListOf<Long>()
        var matchResult: (Array<ByteArray>) -> BooleanArray =
            { arr -> BooleanArray(arr.size) { arr[it][0] == 1.toByte() } }

        override fun isEngineAvailable(): Boolean {
            events += "available"
            return available
        }

        override fun nativeVerifyManifest(
            publicKeysHex: Array<String>,
            sig: ByteArray,
            manifest: ByteArray,
        ): String = throw UnsupportedOperationException()

        override fun nativeCheckListFile(
            sha256Hex: String,
            size: Long,
            bytes: ByteArray,
        ) {
            events += "check"
            val matches = realCheck(sha256Hex, size, bytes)
            if (!checkAnswer(matches)) throw KorinException("file hash does not match manifest")
        }

        override fun nativeScanOpen(
            trackersJson: String,
            hashesPath: String?,
        ): Long {
            events += "open"
            opened += trackersJson to hashesPath
            return HANDLE
        }

        override fun nativeScanApp(
            scan: Long,
            paths: Array<String>,
            fullAnalysis: Boolean,
        ): String {
            assertEquals(HANDLE, scan)
            scans += paths.toList() to fullAnalysis
            return scanResult()
        }

        override fun nativeMatchHashes(
            scan: Long,
            hashes: Array<ByteArray>,
        ): BooleanArray {
            assertEquals(HANDLE, scan)
            matchBatches += hashes.size
            return matchResult(hashes)
        }

        override fun nativeScanClose(scan: Long) {
            closed += scan
        }

        companion object {
            const val HANDLE = 7L
        }
    }

    private fun engine(
        native: FakeNative,
        hashesFile: () -> File? = { hashes },
    ) = NativeScanEngine(native, TrackerSignatures { ByteArrayInputStream(trackersJson.toByteArray()) }, hashesFile)

    private fun file(
        sha: String? = "\"$hashA\"",
        size: String = "10",
        known: String = "false",
        issue: String = "null",
    ) = """{"sha256":$sha,"size":$size,"known":$known,"issue":$issue}"""

    private fun result(
        vararg files: String,
        hashes: String = "true",
        trackers: String = "[]",
        issues: String = "[]",
    ) = """{"hashes":$hashes,"files":[${files.joinToString(",")}],"trackers":$trackers,"tracker_issues":$issues}"""

    private fun failureOfScan(
        native: FakeNative,
        paths: List<String> = listOf("/data/app/x/base.apk"),
    ): ScanFailure {
        try {
            engine(native).open().use { it.scan(paths, true) }
        } catch (e: Exception) {
            return failureOf(e)
        }
        fail("expected the scan to fail")
        throw AssertionError()
    }

    @Test
    fun `open_passes_trackers_and_hash_list - the absolute path of the active hashes file`() {
        val native = FakeNative()
        engine(native).open().close()
        assertEquals(listOf(trackersJson to hashes.absolutePath), native.opened)
    }

    @Test
    fun `full_analysis_flag_reaches_native - and the paths in order`() {
        val native = FakeNative(scanResult = { result(file(), file()) })
        val paths = listOf("/data/app/x/base.apk", "/data/app/x/split_config.arm64_v8a.apk")
        engine(native).open().use {
            it.scan(paths, true)
            it.scan(paths, false)
        }
        assertEquals(listOf(paths to true, paths to false), native.scans)
    }

    @Test
    fun `native_json_parsed_strictly - a well-formed result keeps the engine's values verbatim`() {
        val native =
            FakeNative(
                scanResult = {
                    result(
                        file(known = "true", size = "4294967296"),
                        file(sha = "null", size = "0", issue = "\"unreadable\""),
                        hashes = "true",
                        trackers = """["admob","sentry"]""",
                        issues = """["dex_invalid","new_code"]""",
                    )
                },
            )
        val scan = engine(native).open().use { it.scan(listOf("/a/base.apk", "/a/split.apk"), true) }
        assertEquals(
            NativeScan(
                hashesLoaded = true,
                files = listOf(FileScan(hashA, 4_294_967_296L, true, null), FileScan(null, 0, false, "unreadable")),
                trackers = listOf("admob", "sentry"),
                trackerIssues = listOf("dex_invalid", "new_code"),
            ),
            scan,
        )
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(scan, null, null, true))
    }

    @Test
    fun `native_json_parsed_strictly - unknown fields, wrong types and inconsistent values are engine errors`() {
        val bad =
            listOf(
                "not json",
                "[]",
                result(file()).replace("}]", ",\"extra\":1}]"),
                result(file()).dropLast(1) + ",\"extra\":1}",
                result(file()).replace(",\"tracker_issues\":[]", ""),
                result(file(), hashes = "1"),
                result(file(), hashes = "null"),
                result(file(size = "\"10\"")),
                result(file(size = "-1")),
                result(file(size = "1.5")),
                result(file(known = "0")),
                result(file(issue = "3")),
                result(file(sha = "\"${hashA.uppercase()}\"")),
                result(file(sha = "\"${hashA.dropLast(1)}\"")),
                result(file(sha = "7")),
                result(file(), trackers = "[1]"),
                result(file(), trackers = "\"admob\""),
                result(file(), issues = "[null]"),
                result(file(sha = "null")), // no hash and no issue
                result(file(issue = "\"unreadable\"")), // a hash and an issue
                result(file(sha = "null", issue = "\"unreadable\"", known = "true")),
                result(file(known = "true"), hashes = "false"),
                result(file(), file()), // two results for one path
                result(),
                result(file()) + " x",
            )
        for (json in bad) {
            assertEquals(json, ScanFailure.ENGINE_ERROR, failureOfScan(FakeNative(scanResult = { json })))
        }
    }

    @Test
    fun `engine_exception_is_failed - a native error is ENGINE_ERROR and the app FAILED`() {
        val native = FakeNative(scanResult = { throw KorinException("unknown scan handle") })
        val failure = failureOfScan(native)
        assertEquals(ScanFailure.ENGINE_ERROR, failure)
        assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, Verdicts.decide(null, null, failure, true))
        assertEquals(ScanFailure.ENGINE_ERROR, failureOf(KorinException("too many scan contexts")))
        assertEquals(ScanFailure.ENGINE_ERROR, failureOf(IOException("malformed trackers.json")))
        assertEquals(ScanFailure.ENGINE_ERROR, failureOf(IllegalStateException("anything else")))
    }

    @Test
    fun `engine_exception_is_failed - a library that is not loaded is ENGINE_UNAVAILABLE`() {
        val native = FakeNative(available = false)
        val e = assertThrows(ScanEngineException::class.java) { engine(native).open() }
        assertEquals(ScanFailure.ENGINE_UNAVAILABLE, failureOf(e))
        assertTrue(native.opened.isEmpty())
        val unlinked = FakeNative(scanResult = { throw UnsatisfiedLinkError("nativeScanApp") })
        assertEquals(ScanFailure.ENGINE_UNAVAILABLE, failureOfScan(unlinked))
        assertEquals(ScanFailure.ENGINE_UNAVAILABLE, failureOf(NoClassDefFoundError("KorinNative")))
        assertEquals(listOf(FakeNative.HANDLE), unlinked.closed)
    }

    @Test
    fun `no_hash_list_is_failed - no active hashes file means NO_HASH_LIST, before any context is opened`() {
        val native = FakeNative()
        for (file in listOf<File?>(null, File(hashes.parentFile, "missing-${System.nanoTime()}"))) {
            val e = assertThrows(ScanEngineException::class.java) { engine(native) { file }.open() }
            assertEquals(ScanFailure.NO_HASH_LIST, failureOf(e))
        }
        assertTrue(native.opened.isEmpty())
        val decided = Verdicts.decide(null, null, ScanFailure.NO_HASH_LIST, true)
        assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, decided)
    }

    @Test
    fun `no_paths_is_failed - an empty path list never reaches the engine and is PACKAGE_UNREADABLE`() {
        val native = FakeNative(scanResult = { result() })
        assertEquals(ScanFailure.PACKAGE_UNREADABLE, failureOfScan(native, paths = emptyList()))
        assertTrue(native.scans.isEmpty())
        assertEquals(listOf(FakeNative.HANDLE), native.closed)
    }

    @Test
    fun `session_closed_on_exception - use closes the context once, whatever happens`() {
        val native = FakeNative(scanResult = { throw KorinException("boom") })
        assertThrows(KorinException::class.java) {
            engine(native).open().use { it.scan(listOf("/a/base.apk"), true) }
        }
        assertEquals(listOf(FakeNative.HANDLE), native.closed)

        val parseFail = FakeNative(scanResult = { "{}" })
        assertThrows(ScanEngineException::class.java) {
            engine(parseFail).open().use { it.scan(listOf("/a/base.apk"), true) }
        }
        assertEquals(listOf(FakeNative.HANDLE), parseFail.closed)
    }

    @Test
    fun `session_closed_on_exception - closing twice closes the context once and a closed session refuses work`() {
        val native = FakeNative(scanResult = { result(file()) })
        val session = engine(native).open()
        session.close()
        session.close()
        assertEquals(listOf(FakeNative.HANDLE), native.closed)
        val e = assertThrows(ScanEngineException::class.java) { session.scan(listOf("/a/base.apk"), true) }
        assertEquals(ScanFailure.ENGINE_ERROR, e.failure)
        assertThrows(ScanEngineException::class.java) { session.match(listOf(ByteArray(32))) }
        assertTrue(native.scans.isEmpty())
    }

    @Test
    fun `session_closed_on_exception - a failing native close never masks the result`() {
        val native =
            object : NoFilterNative() {
                override fun isEngineAvailable() = true

                override fun nativeVerifyManifest(
                    publicKeysHex: Array<String>,
                    sig: ByteArray,
                    manifest: ByteArray,
                ): String = throw UnsupportedOperationException()

                override fun nativeCheckListFile(
                    sha256Hex: String,
                    size: Long,
                    bytes: ByteArray,
                ) {
                    if (!realCheck(sha256Hex, size, bytes)) throw KorinException("file hash does not match manifest")
                }

                override fun nativeScanOpen(
                    trackersJson: String,
                    hashesPath: String?,
                ) = 3L

                override fun nativeScanApp(
                    scan: Long,
                    paths: Array<String>,
                    fullAnalysis: Boolean,
                ) = result(file())

                override fun nativeScanClose(scan: Long): Unit = throw KorinException("unknown scan handle")
            }
        val scan =
            NativeScanEngine(native, TrackerSignatures { ByteArrayInputStream(trackersJson.toByteArray()) }) { hashes }
                .open()
                .use { it.scan(listOf("/a/base.apk"), false) }
        assertEquals(1, scan.files.size)
    }

    @Test
    fun `match_compares_raw_bytes - in order, in batches the engine accepts`() {
        val native = FakeNative()
        val hit = ByteArray(32).also { it[0] = 1 }
        val miss = ByteArray(32)
        val input = List(200_001) { if (it % 3 == 0) hit else miss }
        val out = engine(native).open().use { it.match(input) }
        assertEquals(listOf(200_000, 1), native.matchBatches)
        assertArrayEquals(BooleanArray(input.size) { it % 3 == 0 }, out)
        assertEquals(0, engine(native).open().use { it.match(emptyList()) }.size)
        assertEquals(listOf(200_000, 1), native.matchBatches)
    }

    @Test
    fun `match_compares_raw_bytes - an answer of the wrong length is an engine error`() {
        val native = FakeNative().apply { matchResult = { BooleanArray(0) } }
        val e =
            assertThrows(ScanEngineException::class.java) {
                engine(native).open().use { it.match(listOf(ByteArray(32))) }
            }
        assertEquals(ScanFailure.ENGINE_ERROR, e.failure)
    }

    @Test
    fun open_refuses_an_engine_that_accepts_a_wrong_hash() {
        val native = FakeNative().apply { checkAnswer = { true } }
        val e = assertThrows(ScanEngineException::class.java) { engine(native).open() }
        assertEquals(ScanFailure.ENGINE_UNAVAILABLE, e.failure)
        assertEquals("engine SHA-256 self-check failed", e.message)
        assertTrue(native.opened.isEmpty())
    }

    @Test
    fun open_refuses_an_engine_that_rejects_the_right_hash() {
        val native = FakeNative().apply { checkAnswer = { false } }
        val e = assertThrows(ScanEngineException::class.java) { engine(native).open() }
        assertEquals(ScanFailure.ENGINE_UNAVAILABLE, e.failure)
        assertEquals("engine SHA-256 self-check failed", e.message)
        assertTrue(native.opened.isEmpty())
    }

    @Test
    fun self_check_runs_before_the_context_opens() {
        // The known answer is FIPS 180-4's two-block example; checked here, not trusted.
        val message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".toByteArray(Charsets.US_ASCII)
        assertEquals(56, message.size)
        assertEquals(
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            digestHex(message),
        )
        val native = FakeNative()
        engine(native) {
            native.events += "hashes"
            hashes
        }.open().close()
        assertEquals(listOf("available", "check", "check", "hashes", "open"), native.events)
    }

    @Test
    fun `failure_of_scan_engine_exception - keeps its own failure`() {
        val e = ScanEngineException(ScanFailure.NO_HASH_LIST, "x")
        assertSame(ScanFailure.NO_HASH_LIST, failureOf(e))
        assertFalse(e.message.isNullOrEmpty())
    }
}

private fun digestHex(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

/** What the engine's `nativeCheckListFile` checks: the size, then the SHA-256 (lowercase hex). */
private fun realCheck(
    sha256Hex: String,
    size: Long,
    bytes: ByteArray,
): Boolean = size == bytes.size.toLong() && sha256Hex == digestHex(bytes)
