// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.core.ENGINE_ANALYZER_VERSION
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The file scan engine (Plan 5b Task 14) over real read-only descriptors on temporary files, a double of the native
 * engine (its reply validator returns the reply as the engine would re-serialise it) and a fake [Analyzer]. A
 * "pipe" is a descriptor the [FileOpening] double says cannot seek.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileScanEngineTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cache: File by lazy { tmp.newFolder("cache") }
    private val opened = mutableListOf<ParcelFileDescriptor>()

    @After
    fun closeAll() {
        opened.forEach {
            try {
                it.close()
            } catch (_: IOException) {
                // Already closed.
            }
        }
    }

    // --- The native double ---

    private var hashesLoaded = true
    private val knownHashes = mutableSetOf<String>()
    private val nameFlags = mutableMapOf<String, Int>()
    private val hashedFds = mutableListOf<Int>()
    private val hashBudgets = mutableListOf<Long>()
    private val scanOpens = mutableListOf<String?>()
    private val matched = mutableListOf<List<String>>()
    private var hashFailure: KorinException? = null
    private var parseFailure: KorinException? = null
    private var engineAvailable = true
    private var hashJson: String? = null
    private var nameFailure: KorinException? = null

    private fun sha(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** What the double hashes for a descriptor: the bytes behind it, read here from its path. */
    private val contentOf = mutableMapOf<Int, ByteArray>()

    private val native =
        object : NoFilterNative() {
            override fun isEngineAvailable(): Boolean = engineAvailable

            override fun nativeVerifyManifest(
                publicKeysHex: Array<String>,
                sig: ByteArray,
                manifest: ByteArray,
            ): String = error("not used")

            /** The SHA-256 self-check goes through here: a real digest. */
            override fun nativeCheckListFile(
                sha256Hex: String,
                size: Long,
                bytes: ByteArray,
            ) {
                if (sha(bytes) != sha256Hex || bytes.size.toLong() != size) throw KorinException("content", "bad")
            }

            override fun nativeScanOpen(
                trackersJson: String,
                hashesPath: String?,
            ): Long {
                scanOpens += hashesPath
                return scanOpens.size.toLong()
            }

            override fun nativeHashFd(
                scan: Long,
                fd: Int,
                budgetMs: Long,
            ): String {
                hashFailure?.let { throw it }
                hashJson?.let { return it }
                hashedFds += fd
                hashBudgets += budgetMs
                val bytes = contentOf[fd] ?: error("descriptor $fd not known to the test")
                val hex = sha(bytes)
                val loaded = scanOpens.last() != null
                val known = loaded && hex in knownHashes
                return """{"hashes":$loaded,"sha256":"$hex","size":${bytes.size},"known":$known,"issue":null}"""
            }

            override fun nativeNameFindings(name: String): Int {
                nameFailure?.let { throw it }
                return nameFlags[name] ?: 0
            }

            override fun nativeParseAnalysis(
                reply: ByteArray,
                kind: String,
            ): String {
                assertEquals("file", kind)
                parseFailure?.let { throw it }
                val text = String(reply)
                if (!text.startsWith("{")) throw KorinException("content", "invalid reply JSON")
                return text
            }

            override fun nativeMatchHashes(
                scan: Long,
                hashes: Array<ByteArray>,
            ): BooleanArray {
                val hex = hashes.map { h -> h.joinToString("") { "%02x".format(it) } }
                matched += hex
                return BooleanArray(hex.size) { hex[it] in knownHashes }
            }

            override fun nativeScanClose(scan: Long) = Unit
        }

    // --- The analyzer double ---

    private val analyzed = mutableListOf<ParcelFileDescriptor>()
    private val analyzedBytes = mutableListOf<ByteArray>()
    private val analyzeBudgets = mutableListOf<Long>()
    private var answer: AnalyzerOutcome = reply()

    private val analyzer =
        object : Analyzer {
            override suspend fun analyzeFile(
                fd: ParcelFileDescriptor,
                budgetMs: Long,
            ): AnalyzerOutcome {
                analyzed += fd
                analyzeBudgets += budgetMs
                analyzedBytes += contentOf[fd.fd] ?: ByteArray(0)
                return answer
            }

            override suspend fun analyzeAppFiles(
                fds: List<ParcelFileDescriptor>,
                budgetMs: Long,
                dexBudgetBytes: Long,
            ): AnalyzerOutcome = error("not used")

            override fun release() = Unit

            override fun releaseIfIdle() {
                idleReleases++
            }
        }
    private var idleReleases = 0

    // --- The opening double ---

    private val pipes = mutableSetOf<ParcelFileDescriptor>()
    private val uriFiles = mutableMapOf<Uri, File>()
    private val declared = mutableMapOf<Uri, Long>()
    private val uriOpens = mutableListOf<Uri>()
    private val pipeUris = mutableSetOf<Uri>()

    private fun track(
        pfd: ParcelFileDescriptor,
        file: File,
    ): ParcelFileDescriptor {
        opened += pfd
        contentOf[pfd.fd] = file.readBytes()
        return pfd
    }

    private val opening =
        object : FileOpening {
            override fun openPath(file: File): ParcelFileDescriptor =
                track(ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY), file)

            override fun openUri(uri: Uri): ParcelFileDescriptor {
                uriOpens += uri
                val file = uriFiles.getValue(uri)
                val pfd = track(ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY), file)
                if (uri in pipeUris) pipes += pfd
                return pfd
            }

            override fun identity(pfd: ParcelFileDescriptor): FileIdentity? =
                if (pfd in pipes) null else FileIdentity(1, pfd.fd.toLong(), pfd.statSize, 0)

            override fun seekable(pfd: ParcelFileDescriptor): Boolean = pfd !in pipes

            override fun declaredSize(uri: Uri): Long? = declared[uri]

            override fun displayName(uri: Uri): String? = "picked.bin"

            override fun awaitReadable(
                pfd: ParcelFileDescriptor,
                timeoutMs: Int,
            ): Boolean {
                waits.incrementAndGet()
                waited.countDown()
                if (slowMs > 0) Thread.sleep(slowMs)
                if (!stalled) return true
                Thread.sleep(minOf(timeoutMs, 5).toLong())
                return false
            }

            override fun checkError(pfd: ParcelFileDescriptor) {
                pipeError?.let { throw it }
            }
        }

    /** A provider that sends, but slowly: every wait for data takes this long before the data comes. */
    @Volatile
    private var slowMs = 0L

    /** A provider that never writes: every wait times out. */
    @Volatile
    private var stalled = false
    private val waits = AtomicInteger()
    private val waited = CountDownLatch(1)

    /** What `checkError` reports once the pipe ended: the provider died or closed with an error. */
    private var pipeError: IOException? = null

    private var identityOverride: ((ParcelFileDescriptor) -> FileIdentity?)? = null

    private fun engine(
        hashes: String? = "/lists/hashes.khs",
        trackers: Set<String> = setOf("ads"),
        cap: Long = 1024,
        copyBudgetMs: Long = 60_000,
    ): NativeFileScanEngine {
        val open =
            identityOverride?.let { override ->
                object : FileOpening by opening {
                    override fun identity(pfd: ParcelFileDescriptor): FileIdentity? = override(pfd)
                }
            } ?: opening
        return NativeFileScanEngine(
            native = native,
            trackersJson = { "{}" },
            hashesPath = { hashes },
            analyzer = analyzer,
            cacheDir = cache,
            trackerIds = { trackers },
            opening = open,
            structureCap = cap,
            copyBudgetMs = copyBudgetMs,
        )
    }

    private fun file(
        name: String,
        bytes: ByteArray,
    ): File = File(tmp.root, name).apply { writeBytes(bytes) }

    private fun picked(
        bytes: ByteArray,
        pipe: Boolean,
        size: Long? = null,
    ): Uri {
        val uri = Uri.parse("content://docs/${uriFiles.size}")
        uriFiles[uri] = file("picked-${uriFiles.size}", bytes)
        if (pipe) pipeUris += uri
        size?.let { declared[uri] = it }
        return uri
    }

    private fun reply(
        format: String = "other",
        findings: String = "[]",
        entries: String = "[]",
        apk: String = "null",
        issues: String = "[]",
    ): AnalyzerOutcome.Reply =
        AnalyzerOutcome.Reply(
            (
                """{"v":1,"kind":"file","analyzer":$ENGINE_ANALYZER_VERSION,""" +
                    """"format":"$format","findings":$findings,"entries":$entries,""" +
                    """"apk":$apk,"issues":$issues}"""
            ).toByteArray(),
        )

    private fun scanPath(
        engine: NativeFileScanEngine,
        f: File,
    ): FileScanOutcome = runBlocking { engine.open(FileSource.Path(f)).use { engine.scan(it) } }

    private fun hashOf(f: File): FileHash {
        val engine = engine()
        return runBlocking { engine.open(FileSource.Path(f)).use { engine.hash(it) } }
    }

    // --- Tests ---

    /** Task 16 (2), carried in Task 19: the queue going idle lets the analyzer go too, if no call uses it. */
    @Test
    fun release_context_lets_an_idle_analyzer_go() {
        val e = engine()

        e.releaseContext()

        assertEquals(1, idleReleases)
    }

    @Test
    fun plain_jpeg_goes_to_analyzer_and_is_complete() {
        val jpeg = file("photo.jpg", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte()))
        val out = scanPath(engine(), jpeg)

        assertEquals(1, analyzed.size)
        assertEquals(listOf(60_000L), analyzeBudgets)
        assertEquals(listOf(120_000L), hashBudgets)
        assertEquals("other", out.analysis?.format)
        assertNull(out.analyzerFailure)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.COMPLETE, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
    }

    @Test
    fun hash_step_never_calls_the_analyzer() {
        val f = file("a.zip", "PK".toByteArray())
        val engine = engine()
        val hash =
            runBlocking {
                engine.open(FileSource.Path(f)).use { engine.hash(it) }
            }
        assertTrue(analyzed.isEmpty())
        assertEquals(sha("PK".toByteArray()), hash.sha256)
        assertEquals(2L, hash.size)
        assertTrue(hash.hashesLoaded)
        assertNull(hash.hashIssue)
    }

    @Test
    fun scan_equals_hash_then_analyze() {
        val f = file("a.pdf", "%PDF-".toByteArray())
        nameFlags["a.pdf"] = 0
        answer = reply(format = "pdf", findings = """[{"code":"pdf_javascript","path":""}]""")
        val e1 = engine()
        val whole = runBlocking { e1.open(FileSource.Path(f)).use { e1.scan(it) } }
        val e2 = engine()
        val split = runBlocking { e2.open(FileSource.Path(f)).use { e2.analyze(it, e2.hash(it)) } }
        assertEquals(whole, split)
    }

    @Test
    fun own_file_path_maps_to_null() {
        answer = reply(format = "pdf", findings = """[{"code":"pdf_javascript","path":""}]""")
        val out = scanPath(engine(), file("doc.pdf", "%PDF-".toByteArray()))
        assertEquals(listOf(FileFinding("pdf_javascript", null)), out.analysis?.findings)
        assertEquals(FileVerdict.RISK, FileVerdicts.decide(out).verdict)
    }

    @Test
    fun no_hash_list_is_partial() {
        val out = scanPath(engine(hashes = null), file("a.txt", "hello".toByteArray()))
        assertEquals(listOf<String?>(null), scanOpens)
        assertFalse(out.hash.hashesLoaded)
        assertFalse(out.hash.known)
        assertEquals(sha("hello".toByteArray()), out.hash.sha256)
        assertEquals(1, analyzed.size) // The analysis runs all the same [S6].
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(listOf("no_hash_list"), d.issues)
    }

    @Test
    fun structure_over_256mib_is_partial() {
        val f = file("big.bin", ByteArray(16))
        identityOverride = { FileIdentity(1, 1, 256L * 1024 * 1024 + 1, 0) }
        // The hash read the whole opened size (the file here only stands for it).
        hashJson = """{"hashes":true,"sha256":"${"ab".repeat(32)}","size":${256L * 1024 * 1024 + 1},""" +
            """"known":false,"issue":null}"""
        val out = scanPath(engine(cap = 256L * 1024 * 1024), f)
        assertTrue(analyzed.isEmpty())
        assertEquals(listOf("structure_too_large"), out.analysis?.issues)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
    }

    @Test
    fun pipe_copied_to_cache_and_deleted() {
        val bytes = "PK\u0003\u0004 a zip".toByteArray()
        val uri = picked(bytes, pipe = true, size = bytes.size.toLong())
        val engine = engine()
        val file = runBlocking { engine.open(FileSource.Picked(uri)) }
        val temp = file.temp
        assertTrue(temp != null && temp.isFile && temp.parentFile == cache && temp.name.startsWith("scan-"))
        assertArrayEquals(bytes, temp!!.readBytes())
        assertFalse(file.pfd in pipes)
        assertEquals("picked.bin", file.displayName)
        contentOf[file.pfd.fd] = temp.readBytes()
        runBlocking { engine.scan(file) }
        assertEquals(1, analyzed.size)
        assertSame(file.pfd, analyzed.single())
        file.close()
        assertFalse(temp.exists())
    }

    @Test
    fun pipe_shorter_than_declared_is_refused() {
        val uri = picked("short".toByteArray(), pipe = true, size = 100)
        val engine = engine()
        try {
            runBlocking { engine.open(FileSource.Picked(uri)) }
            fail("a pipe that ended before its declared size was taken as the whole file")
        } catch (_: IOException) {
            // Expected: the provider gave fewer bytes than it declared.
        }
        assertTrue(cache.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun pipe_over_cap_rehashed_by_reopening_and_partial() {
        val bytes = ByteArray(2048) { it.toByte() }
        val uri = picked(bytes, pipe = true)
        val engine = engine(cap = 1024)
        val out =
            runBlocking {
                engine.open(FileSource.Picked(uri)).use { file ->
                    assertTrue(file.streamOnly)
                    assertNull(file.temp)
                    assertTrue(file.pfd in pipes)
                    engine.scan(file).also { assertEquals(file.pfd.fd, hashedFds.single()) }
                }
            }
        assertEquals(listOf(uri, uri), uriOpens)
        assertTrue(cache.listFiles().orEmpty().isEmpty())
        assertTrue(analyzed.isEmpty())
        assertEquals(sha(bytes), out.hash.sha256)
        assertEquals(listOf("structure_too_large"), out.analysis?.issues)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
    }

    @Test
    fun reopened_pipe_shorter_than_declared_has_no_hash() {
        val bytes = ByteArray(2048) { it.toByte() }
        val uri = picked(bytes, pipe = true, size = 4096)
        val engine = engine(cap = 1024)
        val hash = runBlocking { engine.open(FileSource.Picked(uri)).use { engine.hash(it) } }
        assertNull(hash.sha256)
        assertEquals("unreadable", hash.hashIssue)
        assertFalse(hash.known)
    }

    @Test
    fun analyzer_gets_the_read_only_fd_that_was_hashed() {
        val f = file("a.zip", "PK".toByteArray())
        val engine = engine()
        runBlocking {
            engine.open(FileSource.Path(f)).use { file ->
                engine.scan(file)
                assertSame(file.pfd, analyzed.single())
                assertEquals(file.pfd.fd, hashedFds.single())
            }
        }
    }

    @Test
    fun entry_hashes_matched_in_app_process() {
        val bad = "11".repeat(32)
        val good = "22".repeat(32)
        knownHashes += bad
        answer =
            reply(
                format = "zip",
                entries = """[{"path":"a/evil.exe","sha256":"$bad"},{"path":"b.txt","sha256":"$good"}]""",
            )
        val out = scanPath(engine(), file("a.zip", "PK".toByteArray()))
        assertEquals(listOf(listOf(bad, good)), matched)
        assertEquals(listOf("a/evil.exe"), out.knownEntries)
        assertEquals(FileVerdict.KNOWN_MALWARE, FileVerdicts.decide(out).verdict)
    }

    @Test
    fun entry_hashes_not_matched_without_a_list() {
        answer = reply(format = "zip", entries = """[{"path":"b.txt","sha256":"${"22".repeat(32)}"}]""")
        val out = scanPath(engine(hashes = null), file("a.zip", "PK".toByteArray()))
        assertTrue(matched.isEmpty())
        assertEquals(FileStatus.PARTIAL, FileVerdicts.decide(out).status)
    }

    @Test
    fun foreign_tracker_id_is_invalid_reply() {
        val apk =
            """{"package":"com.x","permissions":[],"accessibility_service":false,"notification_listener":false,""" +
                """"device_admin":false,"launcher":true,"trackers":["not-ours"]}"""
        answer = reply(format = "apk", apk = apk)
        val out = scanPath(engine(trackers = setOf("ads")), file("a.apk", "PK".toByteArray()))
        assertNull(out.analysis)
        assertEquals("invalid_reply", out.analyzerFailure)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
    }

    @Test
    fun dropper_apk_reply_is_high_risk() {
        val apk =
            """{"package":"com.x","permissions":["android.permission.REQUEST_INSTALL_PACKAGES"],""" +
                """"accessibility_service":false,"notification_listener":false,"device_admin":false,""" +
                """"launcher":false,"trackers":["ads"]}"""
        answer = reply(format = "apk", apk = apk)
        val out = scanPath(engine(), file("a.apk", "PK".toByteArray()))
        val d = FileVerdicts.decide(out)
        assertEquals(FileVerdict.RISK, d.verdict)
        assertEquals(listOf(FileFinding("apk_high_risk", null)), d.findings)
        assertEquals(FileStatus.COMPLETE, d.status)
    }

    @Test
    fun invalid_reply_is_failed() {
        answer = AnalyzerOutcome.Reply("garbage".toByteArray())
        val out = scanPath(engine(), file("a.zip", "PK".toByteArray()))
        assertEquals("invalid_reply", out.analyzerFailure)
        assertEquals(FileVerdict.UNSCANNED, FileVerdicts.decide(out).verdict)
    }

    @Test
    fun a_reply_with_an_app_only_code_is_invalid() {
        answer = reply(issues = """["analyzer_died"]""")
        assertEquals("invalid_reply", scanPath(engine(), file("a", "x".toByteArray())).analyzerFailure)
        answer = reply(findings = """[{"code":"apk_high_risk","path":""}]""")
        assertEquals("invalid_reply", scanPath(engine(), file("b", "x".toByteArray())).analyzerFailure)
    }

    @Test
    fun a_memory_failure_of_the_validator_is_not_an_invalid_reply() {
        parseFailure = KorinException("memory", "out of memory")
        val out = scanPath(engine(), file("a", "x".toByteArray()))
        assertEquals("engine_unavailable", out.analyzerFailure)
        assertEquals(FileVerdict.UNSCANNED, FileVerdicts.decide(out).verdict)
    }

    @Test
    fun analyzer_outcomes_map_to_their_issue() {
        val cases =
            mapOf(
                AnalyzerOutcome.Died to "analyzer_died",
                AnalyzerOutcome.TimedOut to "analyzer_timeout",
                AnalyzerOutcome.Unavailable to "analyzer_unavailable",
            )
        for ((outcome, issue) in cases) {
            answer = outcome
            val out = scanPath(engine(), file("f-$issue", "x".toByteArray()))
            assertEquals(issue, out.analyzerFailure)
            assertNull(out.analysis)
            val d = FileVerdicts.decide(out)
            assertEquals(issue, FileVerdict.UNSCANNED, d.verdict)
        }
    }

    @Test
    fun known_file_survives_analyzer_death() {
        val bytes = "evil".toByteArray()
        knownHashes += sha(bytes)
        answer = AnalyzerOutcome.Died
        val out = scanPath(engine(), file("evil.bin", bytes))
        assertTrue(out.hash.known)
        val d = FileVerdicts.decide(out)
        assertEquals(FileVerdict.KNOWN_MALWARE, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
    }

    @Test
    fun hash_engine_failure_is_never_a_hash() {
        hashFailure = KorinException("internal", "panic")
        val hash = hashOf(file("a", "x".toByteArray()))
        assertNull(hash.sha256)
        assertFalse(hash.known)
        assertEquals("engine_unavailable", hash.hashIssue)

        hashFailure = KorinException("io", "read error")
        val io = hashOf(file("b", "x".toByteArray()))
        assertEquals("unreadable", io.hashIssue)
        assertEquals(KorinErrorKind.IO, hashFailure?.kind)
    }

    @Test
    fun name_rule_uses_the_display_name() {
        nameFlags["factura.pdf.exe"] = 1
        val out = scanPath(engine(), file("factura.pdf.exe", "MZ".toByteArray()))
        assertEquals(1, out.hash.nameFlags)
        assertEquals(listOf(FileFinding("double_extension", null)), FileVerdicts.decide(out).findings)
    }

    @Test
    fun temp_deleted_on_exception() {
        val uri = picked(ByteArray(100), pipe = true, size = 100)
        // The copy is written whole, then opening it read-only fails: the temp file must not stay behind.
        val failing =
            object : FileOpening by opening {
                override fun openPath(file: File): ParcelFileDescriptor = throw IOException("cannot open the copy")
            }
        val engine =
            NativeFileScanEngine(
                native = native,
                trackersJson = { "{}" },
                hashesPath = { null },
                analyzer = analyzer,
                cacheDir = cache,
                trackerIds = { emptySet() },
                opening = failing,
                structureCap = 1024,
            )
        try {
            runBlocking { engine.open(FileSource.Picked(uri)) }
            fail("the failure was not reported")
        } catch (_: IOException) {
            // Expected.
        }
        assertTrue(cache.listFiles().orEmpty().isEmpty())
        assertTrue(opened.all { it.isClosed() })
    }

    private fun ParcelFileDescriptor.isClosed(): Boolean =
        try {
            fd
            false
        } catch (_: IllegalStateException) {
            true
        }

    /**
     * CI cycle 4 of Tasks 27+28 (fail-open): the hash read fewer bytes than the descriptor's size when it was opened
     * (a file being written, or a cache that showed it short). What it read is never the file's hash, and an analysis
     * that could not read the file either is «not analysed», never «no match».
     */
    @Test
    fun hash_short_of_the_opened_size_is_no_hash_and_unscanned() {
        val f = file("short.bin", "EGTKORIN".toByteArray())
        identityOverride = { FileIdentity(1, 1, 24, 0) }
        answer = reply(issues = """["unreadable"]""")
        val out = scanPath(engine(), f)
        assertNull(out.hash.sha256)
        assertEquals("unreadable", out.hash.hashIssue)
        assertFalse(out.hash.known)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
    }

    @Test
    fun hash_of_the_whole_opened_size_is_kept() {
        val bytes = "EGTKORIN".toByteArray()
        val f = file("whole.bin", bytes)
        identityOverride = { FileIdentity(1, 1, bytes.size.toLong(), 0) }
        val out = scanPath(engine(), f)
        assertNotNull(out.hash.sha256)
        assertNull(out.hash.hashIssue)
    }

    @Test
    fun path_identity_is_the_descriptors() {
        val f = file("a.bin", "x".toByteArray())
        val engine = engine()
        runBlocking {
            engine.open(FileSource.Path(f)).use { file ->
                assertEquals(FileIdentity(1, file.pfd.fd.toLong(), 1, 0), file.identity)
                assertEquals("a.bin", file.displayName)
                assertNull(file.temp)
            }
        }
    }

    // --- Fix round 1 (review I-1, I-2, I-3, M-1) ---

    @Test
    fun unreadable_hash_with_a_list_claims_no_missing_list() {
        hashFailure = KorinException("io", "read error")
        val out = scanPath(engine(), file("a.bin", "x".toByteArray()))
        assertTrue(out.hash.hashesLoaded)
        val d = FileVerdicts.decide(out)
        assertFalse(d.issues.toString(), "no_hash_list" in d.issues)
        assertEquals(listOf("unreadable"), d.issues)
    }

    @Test
    fun engine_down_over_256mib_is_failed() {
        engineAvailable = false
        nameFailure = KorinException("internal", "not loaded")
        identityOverride = { FileIdentity(1, 1, 256L * 1024 * 1024 + 1, 0) }
        val d = FileVerdicts.decide(scanPath(engine(cap = 256L * 1024 * 1024), file("big.bin", ByteArray(16))))
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
    }

    @Test
    fun unreadable_over_256mib_is_failed() {
        hashFailure = KorinException("io", "read error")
        identityOverride = { FileIdentity(1, 1, 256L * 1024 * 1024 + 1, 0) }
        val d = FileVerdicts.decide(scanPath(engine(cap = 256L * 1024 * 1024), file("big.bin", ByteArray(16))))
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
    }

    private val tooLargeHash = """{"hashes":true,"sha256":null,"size":0,"known":false,"issue":"too_large"}"""

    @Test
    fun over_4gib_with_name_rule_is_partial() {
        hashJson = tooLargeHash
        identityOverride = { FileIdentity(1, 1, 5L shl 30, 0) }
        val d = FileVerdicts.decide(scanPath(engine(cap = 256L * 1024 * 1024), file("huge.iso", ByteArray(16))))
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(listOf("too_large", "structure_too_large"), d.issues)
    }

    @Test
    fun over_4gib_without_name_rule_is_failed() {
        hashJson = tooLargeHash
        nameFailure = KorinException("internal", "panic")
        identityOverride = { FileIdentity(1, 1, 5L shl 30, 0) }
        val out = scanPath(engine(cap = 256L * 1024 * 1024), file("huge.iso", ByteArray(16)))
        assertFalse(out.hash.nameRuleRan)
        assertEquals("too_large", out.hash.hashIssue)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
        assertTrue(d.issues.toString(), "engine_unavailable" in d.issues)
    }

    @Test
    fun stalled_pipe_copy_times_out() {
        stalled = true
        val uri = picked(ByteArray(100), pipe = true)
        val engine = engine(copyBudgetMs = 100)
        try {
            runBlocking { engine.open(FileSource.Picked(uri)) }
            fail("a stalled provider was not stopped by the copy's deadline")
        } catch (_: IOException) {
            // Expected.
        }
        assertTrue(waits.get() > 0)
        assertTrue(cache.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun cancelling_open_stops_a_stalled_copy() {
        stalled = true
        val uri = picked(ByteArray(100), pipe = true)
        val engine = engine(copyBudgetMs = 60_000)
        runBlocking {
            val job = async(Dispatchers.Default) { engine.open(FileSource.Picked(uri)) }
            assertTrue("the copy never waited on the pipe", waited.await(5, TimeUnit.SECONDS))
            job.cancel()
            try {
                withTimeout(5_000) { job.await() }
                fail("a cancelled copy went on")
            } catch (e: CancellationException) {
                assertTrue(job.isCancelled)
                assertFalse(e.toString(), e is kotlinx.coroutines.TimeoutCancellationException)
            }
        }
        assertTrue(cache.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun provider_error_at_the_end_is_refused() {
        pipeError = IOException("provider died")
        val uri = picked("PK partial".toByteArray(), pipe = true)
        try {
            runBlocking { engine().open(FileSource.Picked(uri)) }
            fail("a pipe whose provider failed was taken as the whole file")
        } catch (_: IOException) {
            // Expected.
        }
        assertTrue(cache.listFiles().orEmpty().isEmpty())
    }

    // --- Task 16 (carries of the Task 14 review: O-2, inactivity deadline) ---

    @Test
    fun truncated_stream_only_pipe_stores_no_hash() {
        // No declared size, past the cap: copied, dropped, opened again and hashed in order (stream only).
        val uri = picked(ByteArray(2048) { 7 }, pipe = true)
        val engine = engine(cap = 1024)
        runBlocking {
            engine.open(FileSource.Picked(uri)).use { file ->
                assertTrue(file.streamOnly)
                // The provider died while the hash read it: what was read is not the file.
                pipeError = IOException("provider died")
                val hash = engine.hash(file)
                assertNull("a truncated pipe's hash was stored as the file's", hash.sha256)
                assertEquals("unreadable", hash.hashIssue)
                assertFalse(hash.known)
            }
        }
    }

    @Test
    fun slow_pipe_that_keeps_sending_is_copied() {
        // Each wait takes 40 ms and the deadline is 100 ms of silence: the whole copy takes longer than 100 ms.
        slowMs = 40
        val bytes = ByteArray(5 * 64 * 1024) { (it % 251).toByte() }
        val uri = picked(bytes, pipe = true)
        val engine = engine(cap = 1024L * 1024, copyBudgetMs = 100)
        runBlocking {
            engine.open(FileSource.Picked(uri)).use { file ->
                assertFalse(file.streamOnly)
                assertEquals(bytes.size.toLong(), file.temp?.length())
            }
        }
    }

    @Test
    fun stored_hashes_matched_on_the_engine_context() {
        val a = "aa".repeat(32)
        val b = "bb".repeat(32)
        knownHashes += b
        val engine = engine()
        assertEquals(listOf(false, true), runBlocking { engine.knownHashes(listOf(a, b)) })
        assertEquals(listOf(listOf(a, b)), matched)
        // Without a list nothing is claimed either way.
        assertNull(runBlocking { engine(hashes = null).knownHashes(listOf(a)) })
        // A value that is not a SHA-256 is never matched and never «not known».
        assertNull(runBlocking { engine.knownHashes(listOf("zz")) })
    }
}
