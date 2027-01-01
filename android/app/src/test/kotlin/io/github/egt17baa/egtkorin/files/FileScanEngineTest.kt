// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import android.os.Process
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeaths
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.apps.NativeScan
import io.github.egt17baa.egtkorin.apps.ScanSession
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.core.ENGINE_ANALYZER_VERSION
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * The file scan engine (Plan 5b Task 14) over real read-only descriptors on temporary files, a double of the native
 * engine (its reply validator returns the reply as the engine would re-serialise it) and a fake [Analyzer]. A picked
 * document is never opened by the engine (final review m1): `PickedScansTest` covers its staged copy.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One double of the engine and of the analyzer for every step.
class FileScanEngineTest {
    @get:Rule
    val tmp = TemporaryFolder()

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

    /** The names the name rule was given, in order. */
    private val names = mutableListOf<String>()
    private val hashedFds = mutableListOf<Int>()
    private val hashBudgets = mutableListOf<Long>()
    private val scanOpens = mutableListOf<String?>()
    private val matched = mutableListOf<List<String>>()
    private var hashFailure: KorinException? = null
    private var parseFailure: KorinException? = null
    private var engineAvailable = true
    private var hashJson: String? = null
    private var matchPriority: Int? = null
    private val parsedCursors = mutableListOf<String>()
    private val askedPages = mutableListOf<Triple<String, Long, Long>>()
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

            override fun nativeParsePage(
                reply: ByteArray,
                cursor: String,
            ): String {
                parsedCursors += cursor
                parseFailure?.let { throw it }
                return String(reply)
            }

            override fun nativeNameFindings(name: String): Int {
                nameFailure?.let { throw it }
                names += name
                // The engine's bound (engine lane, item 20): longer is its LIMIT error.
                check(name.length <= NAME_BOUND) { "name too long" }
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
                matchPriority = Process.getThreadPriority(0)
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

            override suspend fun analyzeFilePage(
                fd: ParcelFileDescriptor,
                cursor: String,
                pageMs: Long,
                budgetMs: Long,
            ): AnalyzerOutcome {
                askedPages += Triple(cursor, pageMs, budgetMs)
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

    private fun track(
        pfd: ParcelFileDescriptor,
        file: File,
    ): ParcelFileDescriptor {
        opened += pfd
        contentOf[pfd.fd] = if (file.length() > MAX_READ) ByteArray(0) else file.readBytes()
        return pfd
    }

    private val opening =
        object : FileOpening {
            override fun openPath(file: File): ParcelFileDescriptor =
                track(ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY), file)

            override fun identity(pfd: ParcelFileDescriptor): FileIdentity? {
                val inode = pfd.fd.toLong()
                return FileIdentity(1, inode, pfd.statSize, 0)
            }
        }

    private var identityOverride: ((ParcelFileDescriptor) -> FileIdentity?)? = null

    private fun engine(
        hashes: String? = "/lists/hashes.khs",
        trackers: Set<String> = setOf("ads"),
        cap: Long = 1024,
        second: StalkerwareMatcher? = null,
        deaths: AnalyzerDeaths = AnalyzerDeaths { AnalyzerDeath.OTHER },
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
            trackerIds = { trackers },
            opening = open,
            structureCap = cap,
            stalkerware = second,
            deaths = deaths,
        )
    }

    private fun file(
        name: String,
        bytes: ByteArray,
    ): File = File(tmp.root, name).apply { writeBytes(bytes) }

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

    private fun pageReply(
        format: String = "zip",
        entries: String = "[]",
        issues: String = "[]",
        next: String = "null",
        findings: String = "[]",
    ) = AnalyzerOutcome.Reply(
        (
            """{"v":1,"kind":"page","analyzer":$ENGINE_ANALYZER_VERSION,""" +
                """"format":"$format","findings":$findings,"entries":$entries,""" +
                """"apk":null,"issues":$issues,"next":$next}"""
        ).toByteArray(),
    )

    /** The page of [cursor] of a file of the large kind. */
    private fun page(
        cursor: String,
        second: StalkerwareMatcher? = null,
        hashes: String? = "/lists/hashes.khs",
    ): FilePage {
        val engine = engine(hashes = hashes, second = second)
        val f = file("a.zip", "PK".toByteArray())
        return runBlocking {
            engine.open(FileSource.Path(f)).use { engine.page(it, engine.hash(it), cursor, 3_000, 800_000) }
        }
    }

    private fun scanPath(
        engine: NativeFileScanEngine,
        f: File,
    ): FileScanOutcome = runBlocking { engine.open(FileSource.Path(f)).use { engine.scan(it) } }

    private fun hashOf(f: File): FileHash {
        val engine = engine()
        return runBlocking { engine.open(FileSource.Path(f)).use { engine.hash(it) } }
    }

    // --- Tests ---

    /** A hash that is known already: the file is not read, and the list and the name rule are asked all the same. */
    @Test
    fun a_kept_hash_is_matched_and_named_without_reading_the_file() {
        val f = file("invoice.pdf.exe", "content".toByteArray())
        val whole = hashOf(f)
        hashedFds.clear()

        fun kept(
            size: Long = f.length(),
            list: String? = "/lists/hashes.khs",
        ): FileHash? {
            val engine = engine(hashes = list)
            return runBlocking { engine.open(FileSource.Path(f)).use { engine.hashKept(it, whole.sha256!!, size) } }
        }
        assertEquals(whole, kept())
        knownHashes += whole.sha256!!
        assertEquals(true, kept()?.known)
        assertNull("another size than the file's", kept(size = f.length() + 1))
        nameFailure = KorinException("internal", "made up")
        assertEquals("never «no name finding»", false, kept()?.nameRuleRan)
        assertTrue("read", hashedFds.isEmpty())
        nameFailure = null
        assertNull("no list to ask: read as usual", kept(list = null))
    }

    /** A large picked document, hashed by who read it: matched and named, and never said to be read inside. */
    @Test
    fun a_hash_read_elsewhere_is_matched_named_and_left_partial() {
        val sha = "ab".repeat(32)
        knownHashes += sha
        val e = engine()
        val hash = runBlocking { e.hashRead("invoice.pdf.exe", sha, 9) }
        assertEquals(listOf(sha, 9L, null), listOf(hash.sha256, hash.size, hash.hashIssue))
        assertTrue(hash.known && hash.hashesLoaded && hash.nameRuleRan)
        assertEquals(hashOf(file("invoice.pdf.exe", "x".toByteArray())).nameFlags, hash.nameFlags)
        assertFalse(runBlocking { engine(hashes = null).hashRead("a", sha, 9) }.hashesLoaded)
        val out = runBlocking { e.hashOnly(hash) }
        assertEquals(listOf("structure_too_large"), out.analysis?.issues)
        assertEquals(FileStatus.PARTIAL, FileVerdicts.decide(out).status)
        assertTrue("nothing was opened", analyzed.isEmpty())
    }

    /** A file of over 4 GiB: read whole or no hash, and matched with the list as any other. */
    @Test
    fun the_hash_of_a_file_of_any_size_is_of_all_its_bytes() {
        val f = file("huge.iso", "content".toByteArray())
        val e = engine()
        knownHashes += sha("content".toByteArray())
        val hash = runBlocking { e.open(FileSource.Path(f)).use { e.hashLarge(it) } }
        assertEquals(sha("content".toByteArray()), hash.sha256)
        assertTrue(hash.known && hash.nameRuleRan)
        assertEquals(f.length(), hash.size)
        assertEquals(Process.THREAD_PRIORITY_BACKGROUND, matchPriority)
        val unlisted = engine(hashes = null)
        val none = runBlocking { unlisted.open(FileSource.Path(f)).use { unlisted.hashLarge(it) } }
        assertEquals(hash.copy(hashesLoaded = false, known = false), none)

        identityOverride = { FileIdentity(1, 1, 99, 0) }
        val cut = engine()
        val short = runBlocking { cut.open(FileSource.Path(f)).use { cut.hashLarge(it) } }
        assertNull("another size than the one it was opened with", short.sha256)
        assertFalse(short.known)
        assertEquals("unreadable", short.hashIssue)
    }

    /** It may be many minutes of work: nobody has to wait for its end to leave it. */
    @Test
    fun the_hash_of_a_file_of_any_size_stops_when_it_is_cancelled() =
        runBlocking {
            val f = tmp.newFile("huge.iso")
            RandomAccessFile(f, "rw").use { it.setLength(1L shl 40) }
            val e = engine()
            e.open(FileSource.Path(f)).use { file ->
                val hashing = async(Dispatchers.Default) { e.hashLarge(file) }
                delay(300)
                assertTrue(hashing.isActive)
                withTimeout(5_000) { hashing.cancelAndJoin() }
                assertTrue(hashing.isCancelled)
                assertTrue("the file is as it was", file.pfd.fileDescriptor.valid())
            }
        }

    @Test
    fun the_hash_of_a_file_of_any_size_has_its_time() {
        val f = file("huge.iso", ByteArray(3 * 1024 * 1024) { it.toByte() })
        FileInputStream(f).use { input ->
            var parts = 0
            var now = 0L

            fun read(budgetMs: Long) = LargeHash.of(input.fd, budgetMs, { now++ * 1_000_000 }) { parts++ }
            assertNull("no hash of a part", read(3))
            assertEquals(3, parts)
            val whole = checkNotNull(read(1_000))
            assertEquals(sha(f.readBytes()) to f.length(), whole.sha256 to whole.size)
            assertEquals("its offset is where it was", 0L, input.channel.position())
        }
        assertThrows(IOException::class.java) {
            val dir = ParcelFileDescriptor.open(f.parentFile, ParcelFileDescriptor.MODE_READ_ONLY)
            dir.use { LargeHash.of(it.fileDescriptor, 1_000) {} }
        }
    }

    /** One page: its cursor and budgets as they came, its reply checked with the same cursor, its entries matched. */
    @Test
    fun a_page_is_checked_with_its_cursor_and_its_entries_are_matched() {
        val bad = "11".repeat(32)
        knownHashes += bad
        answer = pageReply(entries = """[{"path":"evil.exe","sha256":"$bad"}]""", next = "\"2:b\"")
        val page = page("1:a")
        assertEquals(listOf(Triple("1:a", 3_000L, 800_000L)), askedPages)
        assertEquals(listOf("1:a"), parsedCursors)
        assertEquals("2:b", page.next)
        assertFalse(page.changed)
        assertEquals(listOf("evil.exe"), page.scan.knownEntries)
        assertEquals(FileVerdict.KNOWN_MALWARE, FileVerdicts.decide(page.scan).verdict)
    }

    /** A page that did not come, or that cannot be believed, says so and has no next. */
    @Test
    fun a_page_that_failed_has_its_reason_and_no_next() {
        val outcomes =
            mapOf(
                AnalyzerOutcome.Died to "analyzer_died",
                AnalyzerOutcome.TimedOut to "analyzer_timeout",
                AnalyzerOutcome.Unavailable to "analyzer_unavailable",
                AnalyzerOutcome.Reply("no".toByteArray()) to "invalid_reply",
                reply() to "invalid_reply",
            )
        for ((outcome, issue) in outcomes) {
            answer = outcome
            val page = page("1:a")
            assertEquals(issue, page.scan.analyzerFailure)
            assertNull(issue, page.scan.analysis)
            assertNull(issue, page.next)
            assertFalse(issue, page.changed)
        }
        answer = pageReply()
        assertEquals("engine_unavailable", runBlocking { deadEnginePage() }.scan.analyzerFailure)
    }

    private suspend fun deadEnginePage(): FilePage {
        val engine = engine()
        val f = file("b.zip", "PK".toByteArray())
        return engine.open(FileSource.Path(f)).use {
            val hash = engine.hash(it)
            engine.releaseContext()
            engineAvailable = false
            engine.page(it, hash, "", 3_000, 900_000)
        }
    }

    /** The analyzer says that the file is not the one of the page before: nothing of that page counts. */
    @Test
    fun a_page_of_a_changed_file_is_no_analysis() {
        answer = pageReply(issues = """["changed"]""")
        val page = page("1:a")
        assertTrue(page.changed)
        assertNull(page.scan.analysis)
        assertNull(page.next)
    }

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

    private val largeSize = 256L * 1024 * 1024 + 1

    /** What is said of a file of [size], which stands for a large one (the file here is small). */
    private fun large(
        outcome: AnalyzerOutcome? = null,
        size: Long = largeSize,
        copy: Boolean = false,
        second: StalkerwareMatcher? = null,
    ): FileScanOutcome {
        identityOverride = { FileIdentity(1, 1, size, 0) }
        hashJson =
            if (size > 4L shl 30) {
                tooLargeHash
            } else {
                """{"hashes":true,"sha256":"${"ab".repeat(32)}","size":$size,"known":false,"issue":null}"""
            }
        outcome?.let { answer = it }
        val engine = engine(cap = 256L * 1024 * 1024, second = second)
        val f = file("big.bin", ByteArray(16))
        return runBlocking {
            engine.open(FileSource.Path(f)).use { opened ->
                val asked = if (copy) OpenedFile(opened.pfd, opened.identity, opened.displayName, f) else opened
                engine.analyze(asked, engine.hash(asked))
            }
        }
    }

    /** A picked or shared one is a private copy, which has no turn to wait for. */
    @Test
    fun structure_over_256mib_is_partial() {
        val out = large(copy = true)
        assertTrue(analyzed.isEmpty() && askedPages.isEmpty())
        assertEquals(listOf("structure_too_large"), out.analysis?.issues)
        assertNull(out.waiting)
        val d = FileVerdicts.decide(out)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
    }

    /** A video ends at its first look: only its hash counts, and it waits for nothing. */
    @Test
    fun a_large_video_is_only_compared_by_its_hash() {
        val out = large(pageReply(format = "video", issues = """["hash_only_format"]"""))
        assertEquals("as short as a page can be", listOf(Triple("", 1L, 3_000L)), askedPages)
        assertTrue("not as an ordinary file", analyzed.isEmpty())
        assertNull(out.waiting)
        val d = FileVerdicts.decide(out)
        assertEquals(listOf("large_media_hash_only"), d.issues)
        assertEquals(FileStatus.PARTIAL to FileVerdict.NO_MATCH, d.status to d.verdict)
        val rar = large(pageReply(format = "rar", issues = """["hash_only_format"]"""))
        assertEquals(listOf("hash_only_format"), FileVerdicts.decide(rar).issues)
    }

    /** Any other waits for the page after the one it was looked at with; that page counts already. */
    @Test
    fun a_large_archive_waits_for_its_next_page() {
        val entry = """[{"path":"a","sha256":"${"cd".repeat(32)}"}]"""
        val next = "1:256:0:1:0:${"0".repeat(64)}"
        val out = large(pageReply(entries = entry, next = "\"$next\""))
        assertEquals(next, out.waiting)
        assertEquals(1, out.analysis?.entries?.size)
        val d = FileVerdicts.decide(out)
        assertEquals(listOf("large_waiting"), d.issues)
        assertEquals(FileStatus.PARTIAL to FileVerdict.NO_MATCH, d.status to d.verdict)
        // Nothing found in a part is nothing said of the file.
        val part = large(pageReply(entries = entry, next = "\"$next\""), second = second()).stalkerware
        assertEquals(StalkerwareFileAnswer(5, own = false, entries = emptyList(), whole = false), part)
        val bad = large(pageReply(findings = """[{"code":"embedded_executable","path":"a"}]""", next = "\"$next\""))
        assertEquals(FileVerdict.RISK, FileVerdicts.decide(bad).verdict)
    }

    /** A look that did not end says nothing of the file, and never that it was analysed. */
    @Test
    fun a_look_at_a_large_file_that_does_not_end_leaves_it_waiting_from_its_start() {
        val cut = pageReply(issues = """["time_limit"]""")
        val looks =
            mapOf(
                cut to null,
                AnalyzerOutcome.Died to "analyzer_died",
                AnalyzerOutcome.TimedOut to "analyzer_timeout",
                AnalyzerOutcome.Unavailable to "analyzer_unavailable",
            )
        for ((outcome, failure) in looks) {
            val out = large(outcome)
            assertEquals("", out.waiting)
            assertEquals(failure, out.analyzerFailure)
            val d = FileVerdicts.decide(out)
            assertEquals(listOf("large_waiting"), d.issues)
            assertEquals(FileStatus.PARTIAL to FileVerdict.NO_MATCH, d.status to d.verdict)
        }
        val wrong = large(AnalyzerOutcome.Reply("{}".toByteArray()))
        assertNull(wrong.waiting)
        assertEquals(FileVerdict.UNSCANNED, FileVerdicts.decide(wrong).verdict)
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
    fun a_reply_with_this_code_is_refused() {
        answer = reply(findings = """[{"code":"stalkerware_list_match","path":""}]""")
        val out = scanPath(engine(), file("a", "x".toByteArray()))
        assertEquals("invalid_reply", out.analyzerFailure)
        assertTrue(FileVerdicts.decide(out).findings.isEmpty())
    }

    // --- The stalkerware list ---

    private val listed = mutableSetOf<String>()
    private var secondFails = false

    /** The app's one matcher, over a session of the test. */
    private fun second() =
        StalkerwareMatcher({
            object : ScanSession {
                override fun hash(
                    paths: List<String>,
                    budgetMs: Long,
                ): NativeScan = error("not used")

                override fun match(hashes: List<ByteArray>): BooleanArray {
                    if (secondFails) throw IOException("no answer")
                    return BooleanArray(hashes.size) { i -> hashes[i].joinToString("") { "%02x".format(it) } in listed }
                }

                override fun close() {
                    secondCloses++
                }
            }
        }) { 5L }

    private var secondCloses = 0

    @Test
    fun the_file_and_its_entries_are_compared_with_the_second_list() {
        val f = file("a.zip", "PK".toByteArray())
        val inner = "cd".repeat(32)
        answer = reply(format = "zip", entries = """[{"path":"x","sha256":"$inner"},{"path":"y","sha256":"$OTHER"}]""")
        listed += listOf(sha("PK".toByteArray()), inner)
        val out = scanPath(engine(second = second()), f)
        assertEquals(StalkerwareFileAnswer(5, own = true, entries = listOf("x"), whole = true), out.stalkerware)
        val d = FileVerdicts.decide(out)
        assertEquals(FileVerdict.RISK, d.verdict)
        assertEquals(FileStatus.COMPLETE, d.status)
        assertEquals(listOf(null, "x").map { FileFinding("stalkerware_list_match", it) }, d.findings)

        knownHashes += sha("PK".toByteArray())
        assertEquals(FileVerdict.KNOWN_MALWARE, FileVerdicts.decide(scanPath(engine(second = second()), f)).verdict)
    }

    /** Whatever the analysis could not do, what is known of the hash is said; and only a whole one denies. */
    @Test
    fun an_analysis_cut_or_failed_still_compares_the_hash_and_is_not_whole() {
        val f = file("a.zip", ByteArray(20) { 1 })
        val cut = reply(format = "zip", issues = """["entries"]""")
        val cases = listOf(cut to 1024L, AnalyzerOutcome.Died to 1024L, AnalyzerOutcome.Died to 10L, reply() to 10L)
        for ((analyzed, cap) in cases) {
            answer = analyzed
            listed.clear()
            val none = scanPath(engine(cap = cap, second = second()), f).stalkerware
            assertEquals(StalkerwareFileAnswer(5, own = false, entries = emptyList(), whole = false), none)
            assertNull("only a match says something", none?.stamp)
            listed += sha(f.readBytes())
            val out = scanPath(engine(cap = cap, second = second()), f)
            assertEquals(5L, out.stalkerware?.stamp)
            assertEquals(FileVerdict.RISK, FileVerdicts.decide(out).verdict)
            assertEquals(FileStatus.PARTIAL, FileVerdicts.decide(out).status)
        }
    }

    /** Who ended the analyzer is asked only when it died, from before the call; a page and a file alike. */
    @Test
    fun a_death_is_told_with_who_did_it() {
        val asked = mutableListOf<Long>()
        val deaths =
            AnalyzerDeaths {
                asked += it
                AnalyzerDeath.KILLED
            }
        val f = file("a.zip", ByteArray(20) { 1 })
        val before = System.currentTimeMillis()
        answer = AnalyzerOutcome.Died
        val out = scanPath(engine(deaths = deaths), f)
        assertEquals("analyzer_died" to AnalyzerDeath.KILLED, out.analyzerFailure to out.death)
        assertTrue(asked.single() in before..System.currentTimeMillis())
        val page =
            runBlocking {
                val e = engine(deaths = deaths)
                e.open(FileSource.Path(f)).use { e.page(it, e.hash(it), "", 1_000, 1_000) }
            }
        assertEquals("analyzer_died" to AnalyzerDeath.KILLED, page.scan.analyzerFailure to page.scan.death)
        assertEquals(2, asked.size)
        for (other in listOf(AnalyzerOutcome.TimedOut, AnalyzerOutcome.Unavailable, reply())) {
            answer = other
            assertNull(scanPath(engine(deaths = deaths), f).death)
        }
        assertEquals(2, asked.size)
    }

    /** That there is no malware list, or that a format is only hashed, takes nothing from this comparison. */
    @Test
    fun a_missing_malware_list_does_not_stop_this_one() {
        answer = reply(issues = """["hash_only_format"]""")
        val out = scanPath(engine(hashes = null, second = second()), file("a.rar", "x".toByteArray()))
        assertEquals(5L, out.stalkerware?.stamp)
        secondFails = true
        val failed = scanPath(engine(second = second()), file("b.rar", "x".toByteArray()))
        assertNull("no answer: not compared", failed.stalkerware)
        assertEquals(FileVerdict.NO_MATCH, FileVerdicts.decide(failed).verdict)
        val empty = scanPath(engine(second = second().also { secondFails = false }), file("c", ByteArray(0)))
        assertNull("nothing was read", empty.stalkerware)
    }

    @Test
    fun the_context_of_the_second_list_goes_when_the_engine_is_let_go() {
        val e = engine(second = second())
        scanPath(e, file("a", "x".toByteArray()))
        assertEquals(0, secondCloses)
        e.releaseContext()
        assertEquals(1, secondCloses)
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

    /** The display name [name] over the bytes of [f], as a picked document's provider may give it. */
    private fun hashNamed(
        f: File,
        name: String,
    ): FileScanOutcome {
        val engine = engine()
        val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
        return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), name, null).use { opened ->
            runBlocking { engine.scan(opened) }
        }
    }

    /**
     * Final wave item 20: a long display name goes to the name rule whole (up to the engine's 4096 units), so a double
     * extension at its end is seen.
     */
    @Test
    fun a_long_name_goes_to_the_name_rule_whole() {
        val name = "a".repeat(1_492) + ".pdf.apk"
        assertEquals(1_500, name.length)
        nameFlags[name] = 1
        val out = hashNamed(file("x.bin", "MZ".toByteArray()), name)
        assertEquals(listOf(name), names)
        assertEquals(listOf(FileFinding("double_extension", null)), FileVerdicts.decide(out).findings)
        assertTrue("result_limit" !in FileVerdicts.decide(out).issues)
    }

    /**
     * Item 20: a name over the engine's bound keeps its tail (the extensions) and the result says it is incomplete
     * (`result_limit`: the name was shortened), never complete.
     */
    @Test
    fun a_name_over_the_bound_keeps_its_tail_and_is_partial() {
        val name = "b".repeat(4_992) + ".pdf.apk"
        val tail = name.takeLast(4_096)
        nameFlags[tail] = 1
        val out = hashNamed(file("x.bin", "MZ".toByteArray()), name)
        assertEquals(listOf(tail), names)
        val d = FileVerdicts.decide(out)
        assertEquals(listOf(FileFinding("double_extension", null)), d.findings)
        assertTrue("result_limit" in d.issues)
        assertEquals(FileStatus.PARTIAL, d.status)
    }

    /** Item 20: a tail never starts with half of a surrogate pair. */
    @Test
    fun a_cut_name_never_starts_with_half_a_character() {
        // 4096 units from the end fall on the second half of a pair.
        val name = "c".repeat(100) + "\uD83D\uDE00".repeat(2_044) + "x.pdf.apk"
        assertTrue(name[name.length - 4_096].isLowSurrogate())
        hashNamed(file("x.bin", "MZ".toByteArray()), name)
        val sent = names.single()
        assertTrue(sent.length <= 4_096 && name.endsWith(sent) && !sent.first().isLowSurrogate())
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

    /** A scan cancelled as it opens a file: the engine is the only one that knows of the descriptor. */
    @Test
    fun file_opened_as_its_scan_is_cancelled_is_closed() =
        runBlocking {
            lateinit var scan: Job
            identityOverride = { pfd ->
                scan.cancel()
                FileIdentity(1, 1, pfd.statSize, 0)
            }
            val source = FileSource.Path(file("a.bin", ByteArray(16)))
            scan = launch(start = CoroutineStart.LAZY) { engine().open(source) }
            scan.join()

            assertTrue(scan.isCancelled)
            assertFalse("still open", opened.single().fileDescriptor.valid())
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
        assertEquals(listOf("large_not_compared"), d.issues)
        assertTrue("not even looked at", analyzed.isEmpty() && askedPages.isEmpty())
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

    private companion object {
        /** The engine's display-name bound, in UTF-16 units (engine lane, item 20). */
        const val NAME_BOUND = 4_096
        const val MAX_READ = 16L * 1024 * 1024
        val OTHER = "ef".repeat(32)
    }
}
