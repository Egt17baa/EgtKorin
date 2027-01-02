// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.AnalyzerDeath
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.data.EntryHashes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LargeFileProgressEntity
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.without
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.security.MessageDigest

/**
 * The lane of the large files with the real queue, over small files whose size is told as a large one, and a double of
 * the engine that reads the pages that each test writes.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One test per rule of the lane, with their doubles.
class LargeFileLaneTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private lateinit var shared: File
    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val quarantined = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private val results = FakeFileScanDao(cutter)
    private val rows = FakeFileRows(results)
    private val engine = PagedEngine()
    private var listAt: Long? = LIST_AT
    private val withdrawals = ListWithdrawals()
    private var version = VERSION
    private var now = NOW
    private var elapsed = 0L

    /** Whether the files are in a volume whose dates and numbers can be believed. */
    private var emulated = true

    /** What the phone allows, asked before each step. */
    private var allows: () -> Boolean = { true }
    private val alerted = mutableListOf<String>()

    @Before
    fun setUp() {
        shared = tmp.newFolder("storage")
    }

    // --- Doubles ---

    /** What one page says: [entries] by number, and the rest as the analyzer gives it. */
    @Suppress("LongParameterList") // Each test names the one it is about.
    private class Said(
        val entries: IntRange = IntRange.EMPTY,
        val next: String? = null,
        val issues: List<String> = emptyList(),
        val findings: List<String> = emptyList(),
        val failure: String? = null,
        val changed: Boolean = false,
        val death: AnalyzerDeath? = null,
        /** How long it takes. */
        val takesMs: Long = 1_000,
    )

    private class Asked(
        val file: String,
        val cursor: String,
        val pageMs: Long,
        val budgetMs: Long,
    )

    private inner class PagedEngine : FileScanEngine {
        /** Above what each file has, per name: a large one by default. */
        val extra = mutableMapOf<String, Long>()
        val known = mutableSetOf<String>()

        /** Per file name and cursor, what the page says each time (the last one repeats). */
        val pages = mutableMapOf<String, MutableMap<String, MutableList<Said>>>()
        val asked = mutableListOf<Asked>()

        /** What the queue sees of a file when it first looks at it; null: that it waits from its first page. */
        val looks = mutableMapOf<String, FileScanOutcome>()
        val opens = mutableListOf<String>()
        val hashes = mutableListOf<String>()
        val largeHashes = mutableListOf<String>()

        /** Why the hash of a file of over 4 GiB is not read, by name. */
        val largeIssue = mutableMapOf<String, String>()

        /** Runs while a page is read, before it answers. */
        var during: suspend (Asked) -> Unit = {}
        var releases = 0

        /** The files it was asked to look at, as any other file. */
        val looked = mutableListOf<String>()

        /** Whether it can compare hashes that it is given. */
        var answers = true

        /** How long the hash of any other file takes. */
        var hashTakesMs = 0L

        /** Runs while a file of over 4 GiB is hashed. */
        var hashing: suspend () -> Unit = {}

        /** The hashes in the stalkerware list. */
        val listed = mutableSetOf<String>()
        var listedAt = LIST_AT

        private val paths = mutableMapOf<ParcelFileDescriptor, File>()

        override suspend fun open(source: FileSource.Path): OpenedFile {
            opens += source.file.name
            if (!source.file.isFile) throw FileNotFoundException("gone")
            val pfd = ParcelFileDescriptor.open(source.file, ParcelFileDescriptor.MODE_READ_ONLY)
            paths[pfd] = source.file
            return OpenedFile(pfd, identityOf(source.file), source.file.name, null)
        }

        override fun identity(file: OpenedFile): FileIdentity? = identityOf(paths.getValue(file.pfd))

        private fun told(
            file: OpenedFile,
            sha: String?,
            issue: String?,
        ) = FileHash(
            hashesLoaded = listAt != null,
            sha256 = sha,
            size = if (sha == null) 0 else file.identity!!.size,
            hashIssue = issue,
            known = listAt != null && sha in known,
            nameFlags = 0,
            nameRuleRan = true,
        )

        override suspend fun hash(file: OpenedFile): FileHash {
            hashes += file.displayName
            elapsed += hashTakesMs
            if (file.identity!!.size > FOUR_GIB) return told(file, null, "too_large")
            return told(file, sha(paths.getValue(file.pfd).readBytes()), null)
        }

        override suspend fun hashKept(
            file: OpenedFile,
            sha256: String,
            size: Long,
        ): FileHash? = told(file, sha256, null).takeIf { listAt != null && size == file.identity!!.size }

        override suspend fun hashLarge(file: OpenedFile): FileHash {
            largeHashes += file.displayName
            elapsed += 1_000
            hashing()
            val issue = largeIssue[file.displayName]
            return told(file, if (issue == null) sha(paths.getValue(file.pfd).readBytes()) else null, issue)
        }

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ): FileScanOutcome {
            looked += file.displayName
            val look = looks[file.displayName]?.takeIf { hash.sha256 != null }
            return when {
                look != null -> look.copy(hash = hash)
                file.identity!!.size > EntryHashes.LARGE_FILE_BYTES -> waits(hash)
                else -> FileScanOutcome(hash, analysis(Said()), null, emptyList(), null)
            }
        }

        private fun waits(hash: FileHash) = FileScanOutcome(hash, null, null, emptyList(), null, waiting = "")

        override suspend fun page(
            file: OpenedFile,
            hash: FileHash,
            cursor: String,
            pageMs: Long,
            budgetMs: Long,
        ): FilePage {
            val ask = Asked(file.displayName, cursor, pageMs, budgetMs)
            asked += ask
            during(ask)
            val answers = pages.getValue(file.displayName).getValue(cursor)
            val said = if (answers.size > 1) answers.removeAt(0) else answers[0]
            elapsed += said.takesMs
            if (said.failure != null || said.changed) {
                val scan = FileScanOutcome(hash, null, said.failure, emptyList(), null, death = said.death)
                return FilePage(scan, null, said.changed)
            }
            val analysis = analysis(said)
            val inList = analysis.entries.filter { it.second in known }.map { it.first }
            return FilePage(FileScanOutcome(hash, analysis, null, inList, null), said.next, changed = false)
        }

        override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? {
            if (listAt == null || !answers) return null
            return sha256s.map { it in known }
        }

        override fun stalkerwareListAt(): Long? = listedAt.takeIf { listed.isNotEmpty() }

        override suspend fun stalkerwareMatch(sha256s: List<String>): StalkerwareMatcher.Answer =
            StalkerwareMatcher.Answer(
                listedAt,
                sha256s.map {
                    it in listed
                },
            )

        override fun releaseContext() {
            releases++
        }
    }

    private fun analysis(said: Said) =
        ParsedAnalysis(
            format = "zip",
            findings = said.findings.map { FileFinding(it, "in") },
            entries = said.entries.map { "e$it" to entry(it) },
            apk = null,
            issues = said.issues,
        )

    private fun identityOf(file: File): FileIdentity? =
        FakeQuarantineFs.identityOf(file)?.let {
            it.copy(size = it.size + (engine.extra[file.name] ?: LARGE))
        }

    /** The quarantine sees the same sizes. */
    private val largeFs =
        object : QuarantineFs by fs {
            override fun identity(path: File): FileIdentity? =
                fs.identity(path)?.let { it.copy(size = it.size + (engine.extra[path.name] ?: LARGE)) }
        }

    private val settings =
        object : SettingsRepository {
            override val settings: Flow<Settings> = flowOf(Settings(filesEnabled = true))

            override suspend fun update(transform: (Settings) -> Settings) = Unit
        }

    private val queue by lazy {
        FileScanQueue(
            engine = engine,
            results = results,
            rows = rows,
            quarantine =
                Quarantine(
                    dir = File(tmp.root, "nobackup/quarantine"),
                    dao = quarantined,
                    restored = restored,
                    fs = largeFs,
                    results = results,
                    sharedRoots = { listOf(shared) },
                    access = StorageAccess { true },
                    notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
                    saveAsUnsettled = { false },
                    clock = { now },
                    ids = { "id" },
                    restoredSuffix = { "restaurado" },
                ),
            restored = restored,
            alerts =
                FileAlertSink { row, _ ->
                    row?.let { alerted += it.verdict.name }
                    Published.POSTED
                },
            settings = settings,
            access = StorageAccess { true },
            hashesListAt = { listAt },
            analyzerVersion = { version },
            clock = { now },
            emulated = { emulated },
            wallMs = { System.currentTimeMillis() + HOUR_MS },
            roots = { listOf(shared) },
            stamp = ::identityOf,
            mayLook = { true },
            withdrawals = withdrawals,
        )
    }

    /** A new one each time, as after the death of the process. */
    private fun lane(rows: FileRows = this.rows) =
        LargeFileLane(
            queue = queue,
            engine = engine,
            results = results,
            rows = rows,
            mayRun = { allows() },
            hashesListAt = { listAt },
            analyzerVersion = { version },
            clock = { now },
            elapsedMs = { elapsed },
            emulated = { emulated },
            watchMs = 1,
        )

    private fun turn() = runBlocking { lane().run() }

    private fun offer(vararg files: File) = runBlocking { queue.scanPaths(files.map { it.path }, ScanCause.PERIODIC) }

    /** A file told as a large one, seen by the queue. */
    private fun large(
        name: String,
        extra: Long = LARGE,
        vararg pages: Pair<String, Said>,
    ): File {
        engine.extra[name] = extra
        engine.pages[name] = pages.associateTo(mutableMapOf()) { (at, said) -> at to mutableListOf(said) }
        return File(shared, name).apply { writeText("content of $name") }.also { offer(it) }
    }

    private fun zip(
        name: String,
        vararg pages: Pair<String, Said>,
    ): File = large(name, LARGE, *pages)

    private fun row(file: File): FileScanResultEntity? = results.rows.value[file.path]

    private fun place(file: File) = rows.places[file.path]

    private fun cursors(name: String) = engine.asked.filter { it.file == name }.map { it.cursor }

    private fun stored(file: File) = rows.storedFor(file.path, row(file)!!.sha256!!)?.map(EntryHashes::hex)?.toSet()

    /** Lets [n] steps through, and then nothing more. */
    private fun only(n: Int) {
        var left = n
        allows = { left-- > 0 }
    }

    // --- Its turn ---

    /** Seen: hashed and compared, and no more. */
    @Test
    fun a_large_file_waits_and_is_read_to_its_last_page_in_its_turn() {
        val f =
            zip(
                "a.zip",
                "" to Said(1..2, next = "2"),
                "2" to Said(3..3, next = "3"),
                "3" to Said(4..5),
            )
        val waits = row(f)!!
        assertEquals(FileVerdict.NO_MATCH to FileStatus.PARTIAL, waits.verdict to waits.status)
        assertEquals(listOf("large_waiting"), waits.issues)
        assertTrue(engine.asked.isEmpty())
        offer(f)
        assertEquals("not hashed again", listOf("a.zip"), engine.hashes)

        only(2)
        now += 5_000
        turn()
        val half = row(f)!!
        assertEquals("never complete before the last page", FileStatus.PARTIAL, half.status)
        assertEquals(listOf("large_waiting"), half.issues)
        assertEquals(3, half.entries)
        assertEquals((1..3).map(::entry).toSet(), stored(f))
        assertEquals("3", place(f)?.cursor)
        assertEquals(2, place(f)?.pages)
        assertEquals("its wait counts from when it was seen", waits.scannedAtMs, half.scannedAtMs)

        // The process died: it goes on where it was.
        allows = { true }
        turn()
        assertEquals(listOf("", "2", "3"), cursors("a.zip"))
        val end = row(f)!!
        assertEquals(FileVerdict.NO_MATCH to FileStatus.COMPLETE, end.verdict to end.status)
        assertEquals(emptyList<String>(), end.issues)
        assertEquals(5, end.entries)
        assertEquals((1..5).map(::entry).toSet(), stored(f))
        assertEquals(now, end.scannedAtMs)
        assertNull("nothing more to read", place(f))
        assertTrue(engine.asked.all { it.pageMs == 3_000L })
        turn()
        assertEquals(3, engine.asked.size)
    }

    /** One reason in one page, whichever it is, and the whole is never complete. */
    @Test
    fun a_reason_in_any_page_stays_to_the_end() {
        val f = zip("a.zip", "" to Said(1..1, next = "1", issues = listOf("entry_size")), "1" to Said(2..2))
        turn()
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertEquals(listOf("entry_size"), row(f)!!.issues)
        assertNull(place(f))
    }

    /** What a page finds is known, and alerted, as soon as it is read; the rest of the file is read all the same. */
    @Test
    fun a_risk_is_seen_at_once_and_stays() {
        val f =
            zip(
                "a.zip",
                "" to Said(1..1, next = "1", findings = listOf("embedded_executable")),
                "1" to Said(2..2, next = "2"),
                "2" to Said(3..3),
            )
        only(1)
        turn()
        assertEquals(FileVerdict.RISK, row(f)!!.verdict)
        assertEquals(listOf("RISK"), alerted)
        assertTrue(FileLimits.waits(row(f)!!))
        allows = { true }
        turn()
        assertEquals(FileVerdict.RISK to FileStatus.COMPLETE, row(f)!!.verdict to row(f)!!.status)
        assertEquals("told once", listOf("RISK"), alerted)
    }

    @Test
    fun known_malware_inside_moves_the_file_from_whatever_page_it_is_in() {
        engine.known += entry(3)
        val f = zip("a.zip", "" to Said(1..2, next = "2"), "2" to Said(3..4, next = "4"), "4" to Said(5..5))
        turn()
        assertFalse(f.exists())
        assertNull(row(f))
        assertEquals(1, quarantined.rows.value.size)
        assertEquals("nothing more of it is read", listOf("", "2"), cursors("a.zip"))
    }

    // --- What the phone can take ---

    @Test
    fun nothing_is_read_while_the_phone_cannot_and_a_page_is_the_most_that_goes_on() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        allows = { false }
        turn()
        assertTrue(engine.asked.isEmpty())
        var plugged = true
        allows = { plugged }
        engine.during = { plugged = false }
        turn()
        assertEquals(listOf(""), cursors("a.zip"))
        assertEquals("1", place(f)?.cursor)
    }

    /** One file to its end and then the next; the one begun goes first. */
    @Test
    fun one_file_at_a_time() {
        zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        zip("b.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        zip("0.zip", "" to Said(1..1))
        allows = { true }
        turn()
        assertEquals(listOf("a.zip", "a.zip", "0.zip", "b.zip", "b.zip"), engine.asked.map { it.file })
    }

    @Test
    fun two_runs_at_once_are_one() =
        runBlocking {
            zip("a.zip", "" to Said(1..1))
            val lane = lane()
            engine.during = {
                lane.run()
                assertEquals(1, engine.asked.size)
            }
            lane.run()
            assertEquals(1, engine.asked.size)
        }

    /** A page holds nothing of the queue: what arrives while it is read does not wait for the file. */
    @Test
    fun a_new_file_goes_before_the_next_page() {
        zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        val fresh = File(shared, "new.txt").apply { writeText("x") }
        engine.extra["new.txt"] = 0
        engine.during = { if (it.cursor.isEmpty()) queue.scanPaths(listOf(fresh.path), ScanCause.PERIODIC) }
        val before = engine.releases
        turn()
        assertEquals(FileStatus.COMPLETE, row(fresh)?.status)
        assertEquals(listOf("", "1"), cursors("a.zip"))
        assertTrue("the analyzer is let go after each page", engine.releases - before >= 3)
    }

    // --- How it ends without its last page ---

    @Test
    fun two_deaths_in_the_same_page_end_it_and_the_rest_goes_on() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(failure = "analyzer_died"))
        val other = zip("b.zip", "" to Said(1..1))
        turn()
        assertEquals("the run stops", listOf("", "1"), cursors("a.zip"))
        assertTrue("not the file's end yet", FileLimits.waits(row(f)!!))
        assertEquals(1, place(f)?.deaths)
        turn()
        assertEquals(listOf("", "1", "1"), cursors("a.zip"))
        val end = row(f)!!
        assertEquals(FileVerdict.NO_MATCH to FileStatus.PARTIAL, end.verdict to end.status)
        assertEquals(listOf("analyzer_died"), end.issues)
        assertEquals("what was read stays", 1, stored(f)?.size)
        turn()
        offer(f)
        turn()
        assertEquals("never read again", 3, cursors("a.zip").size)

        // The app died too, before it could write the end: it does not begin that page a third time.
        val c = zip("c.zip", "" to Said(1..1))
        rows.places[c.path] = place(c)!!.copy(deaths = 2)
        turn()
        assertEquals(listOf("analyzer_died"), row(c)!!.issues)
        assertTrue(cursors("c.zip").isEmpty())
        assertEquals(FileStatus.COMPLETE, row(other)!!.status)
    }

    /** Both kinds of death count the same; the reason says that Android did it only if it did it both times. */
    @Test
    fun two_deaths_end_it_whoever_did_it() {
        fun dead(death: AnalyzerDeath) = Said(failure = "analyzer_died", death = death)
        val kinds =
            mapOf(
                listOf(AnalyzerDeath.KILLED, AnalyzerDeath.KILLED) to "analyzer_killed",
                listOf(AnalyzerDeath.KILLED, AnalyzerDeath.OTHER) to "analyzer_died",
                listOf(AnalyzerDeath.OTHER, AnalyzerDeath.KILLED) to "analyzer_died",
                listOf(AnalyzerDeath.UNKNOWN, AnalyzerDeath.UNKNOWN) to "analyzer_died",
            )
        for ((i, kind) in kinds.entries.withIndex()) {
            val f = zip("$i.zip")
            engine.pages["$i.zip"] = mutableMapOf("" to kind.key.mapTo(mutableListOf(), ::dead))
            turn()
            turn()
            assertEquals("${kind.key}", listOf(kind.value), row(f)!!.issues)
            assertEquals(2, cursors("$i.zip").size)
            now += 30 * 24 * HOUR_MS
            offer(f)
            turn()
            assertEquals("never again", 2, cursors("$i.zip").size)
        }
    }

    /** One death in each of two pages is not the same page twice. */
    @Test
    fun a_page_that_is_read_forgets_its_death() {
        val f = zip("a.zip")
        val dead = Said(failure = "analyzer_died")
        engine.pages["a.zip"] =
            mutableMapOf("" to mutableListOf(dead, Said(1..1, next = "1")), "1" to mutableListOf(dead, Said(2..2)))
        repeat(3) { turn() }
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
    }

    @Test
    fun a_page_that_hangs_or_answers_wrong_ends_it() {
        for (failure in listOf("analyzer_timeout", "invalid_reply")) {
            val f = zip("$failure.zip", "" to Said(failure = failure))
            turn()
            assertEquals(listOf(failure), row(f)!!.issues)
            assertEquals(FileStatus.PARTIAL, row(f)!!.status)
            assertNull(place(f))
        }
    }

    @Test
    fun an_analyzer_that_is_not_there_changes_nothing() {
        for (failure in listOf("analyzer_unavailable", "engine_unavailable")) {
            val f = zip("$failure.zip", "" to Said(failure = failure))
            turn()
            assertTrue(FileLimits.waits(row(f)!!))
            assertEquals(0, place(f)?.deaths)
            f.delete()
            runBlocking { results.delete(listOf(f.path)) }
        }
    }

    /** All its pages together have 15 minutes, and each is told what is left. */
    @Test
    fun a_file_has_fifteen_minutes() {
        val minutes = 60_000L
        val f = zip("a.zip")
        engine.pages["a.zip"] =
            (0..9).associateTo(mutableMapOf()) { n ->
                val at = if (n == 0) "" else "$n"
                at to mutableListOf(Said(n..n, next = "${n + 1}", takesMs = 4 * minutes))
            }
        repeat(9) { turn() }
        assertEquals(listOf(15L, 11L, 7L, 3L), engine.asked.map { it.budgetMs / minutes })
        assertEquals(listOf("time_limit"), row(f)!!.issues)
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertNull(place(f))
    }

    /** A page is counted before it is asked for, so one that nobody lives to count is counted too. */
    @Test
    fun a_page_cut_short_has_taken_its_time() =
        runBlocking {
            val f = zip("a.zip", "" to Said(1..1))
            val begun = CompletableDeferred<Long?>()
            engine.during = {
                begun.complete(place(f)?.spentMs)
                elapsed += 2_500
                awaitCancellation()
            }
            val run = launch { lane().run() }
            assertEquals(60_000L, begun.await())
            run.cancelAndJoin()
            assertEquals(2_500L, place(f)?.spentMs)
            assertEquals("not a death", 0, place(f)?.deaths)
        }

    /** The limits of a file are kept here too, even if the analyzer does not. */
    @Test
    fun more_entries_or_findings_than_a_file_may_have_end_it() {
        val many = zip("a.zip", "" to Said(1..9_999, next = "1"), "1" to Said(10_000..10_001, next = "2"))
        turn()
        assertEquals(listOf("entries") to FileStatus.PARTIAL, row(many)!!.issues to row(many)!!.status)
        assertEquals(10_000 to 10_000, row(many)!!.entries to stored(many)!!.size)
        assertNull("not read any more", place(many))

        val exact = zip("b.zip", "" to Said(1..9_999, next = "1"), "1" to Said(10_000..10_000))
        turn()
        assertEquals(FileStatus.COMPLETE, row(exact)!!.status)

        fun found(
            name: String,
            n: Int,
            path: String,
        ): FileScanResultEntity {
            val page = analysis(Said())
            val all = List(n) { FileFinding("embedded_executable", "$path$it") }
            val scan = FileScanOutcome(hashOf(name), page.copy(findings = all), null, emptyList(), null)
            val was = row(exact)!!.copy(findings = listOf(FileFinding("embedded_executable", "before")))
            return LargeFileRules.joined(was, scan, "2", first = false, LIST_AT)
        }
        val over = found("c", 1_000, "")
        assertEquals(listOf("findings_cap") to 1_000, over.issues to over.findings.size)
        assertEquals(FileVerdict.RISK to FileStatus.PARTIAL, over.verdict to over.status)
        assertEquals(listOf("large_waiting"), found("c", 999, "").issues)
        val long = found("c", 999, "p".repeat(4_000))
        assertEquals("what a row can hold", listOf("findings_cap"), long.issues)
        assertEquals(66, long.findings.size)
    }

    private fun hashOf(name: String) =
        FileHash(
            hashesLoaded = true,
            sha256 = sha(name.toByteArray()),
            size = LARGE,
            hashIssue = null,
            known = false,
            nameFlags = 0,
            nameRuleRan = true,
        )

    /** Unplugged, hot or saving battery: a page that would run on is left at once, and is no death. */
    @Test
    fun a_page_is_left_when_the_phone_cannot_go_on() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        allows = { true }
        engine.during = {
            elapsed += 2_500
            allows = { false }
            awaitCancellation()
        }
        turn()
        assertEquals(listOf("", "1"), cursors("a.zip"))
        val at = place(f)!!
        assertEquals(Triple("1", 0, false), Triple(at.cursor, at.deaths, at.killed))
        assertEquals("its time was taken", 3_500L, at.spentMs)
        assertEquals(listOf("large_waiting"), row(f)!!.issues)
        engine.during = {}
        allows = { true }
        turn()
        assertEquals(listOf("", "1", "1"), cursors("a.zip"))
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
    }

    // --- Over 4 GiB ---

    /** The same of a hash, which is not one of its starts, however many times. */
    @Test
    fun over_4_gib_a_hash_is_left_when_the_phone_cannot_go_on() =
        runBlocking {
            val f = large("v.iso", FOUR_GIB)
            engine.looks["v.iso"] = look("structure_too_large")
            val before = place(f)
            repeat(4) {
                allows = { true }
                engine.hashing = {
                    assertEquals("counted while it is read", 1, place(f)?.deaths)
                    allows = { false }
                    awaitCancellation()
                }
                turn()
                assertEquals(before?.copy(cuts = it + 1, cutAtMs = now), place(f))
                now += DAY_MS
            }
            // Android stops the turn, or the person does.
            allows = { true }
            val begun = CompletableDeferred<Unit>()
            engine.hashing = {
                begun.complete(Unit)
                awaitCancellation()
            }
            val disk =
                object : FileRows by rows {
                    override suspend fun setProgress(
                        was: LargeFileProgressEntity,
                        now: LargeFileProgressEntity,
                    ): Boolean {
                        // A write that waits for its turn, as the database's.
                        yield()
                        return rows.setProgress(was, now)
                    }
                }
            val run = launch { lane(disk).run() }
            begun.await()
            run.cancelAndJoin()
            assertEquals(before?.copy(cuts = 5, cutAtMs = now), place(f))
            assertEquals(listOf("large_not_compared"), row(f)!!.issues)

            engine.hashing = {}
            now += DAY_MS
            turn()
            assertEquals(6, engine.largeHashes.size)
            assertNotNull(row(f)!!.sha256)
        }

    /**
     * Cut three times in a row, it is tried once a day at most, and goes on saying that it was not compared; the others
     * do not wait for it, and when the person asks for it, it is read.
     */
    @Test
    fun over_4_gib_a_hash_that_is_always_cut_is_tried_once_a_day() {
        val f = large("v.iso", FOUR_GIB)
        engine.looks["v.iso"] = look("structure_too_large")
        engine.hashing = {
            elapsed += 60_000L
            allows = { false }
            awaitCancellation()
        }

        fun tries(): Int {
            allows = { true }
            turn()
            return engine.largeHashes.size
        }
        assertEquals(listOf(1, 2, 3, 3, 3), List(5) { tries() })
        assertEquals(listOf("large_not_compared") to FileStatus.PARTIAL, row(f)!!.issues to row(f)!!.status)
        assertTrue(FileLimits.waits(row(f)!!))
        val other = zip("a.zip", "" to Said(1..2))
        allows = { true }
        turn()
        assertEquals("another one", FileStatus.COMPLETE, row(other)!!.status)
        now += DAY_MS - 1
        assertEquals(3, tries())
        now += 1
        assertEquals("one more", listOf(4, 4), List(2) { tries() })
        now -= 1
        assertEquals("the clock was set back: how long it was is not known", 5, tries())
        assertEquals("it was read whole by none", 0, place(f)?.deaths)

        // The person asks, and leaves it: that is not one more.
        val cut = place(f)
        allows = { true }
        runBlocking { assertFalse(lane().look(f.path, { allows() }) {}) }
        assertEquals(6, engine.largeHashes.size)
        assertEquals(cut, place(f))
        engine.hashing = {}
        allows = { true }
        runBlocking { assertTrue(lane().look(f.path, { allows() }) {}) }
        assertNotNull(row(f)!!.sha256)
    }

    /** Only the ones in a row count. */
    @Test
    fun over_4_gib_a_hash_that_was_read_to_an_error_begins_its_cuts_again() {
        val f = large("v.iso", FOUR_GIB)
        val cut: suspend () -> Unit = {
            allows = { false }
            awaitCancellation()
        }
        engine.hashing = cut
        repeat(2) {
            allows = { true }
            turn()
        }
        engine.hashing = {}
        engine.largeIssue["v.iso"] = "unreadable"
        allows = { true }
        turn()
        assertEquals(0 to 1, place(f)?.let { it.cuts to it.deaths })
    }

    /** One that fills the turn that Android gives and is cut each time has an end too. */
    @Test
    fun over_4_gib_a_hash_that_no_turn_is_enough_for_ends() {
        val f = large("v.iso", FOUR_GIB)
        engine.hashing = {
            elapsed += 9 * 60_000L
            allows = { false }
            awaitCancellation()
        }
        repeat(3) {
            assertTrue(FileLimits.waits(row(f)!!))
            allows = { true }
            turn()
        }
        allows = { true }
        turn()
        assertEquals(3, engine.largeHashes.size)
        assertEquals(listOf("too_large") to FileStatus.PARTIAL, row(f)!!.issues to row(f)!!.status)
    }

    @Test
    fun over_4_gib_the_lane_reads_the_hash() {
        val sha = sha("content of v.mp4".toByteArray())
        val f = large("v.mp4", FOUR_GIB)
        assertEquals(listOf("large_not_compared"), row(f)!!.issues)
        assertEquals(FileVerdict.NO_MATCH to FileStatus.PARTIAL, row(f)!!.verdict to row(f)!!.status)
        assertNull(row(f)!!.sha256)
        engine.looks["v.mp4"] = look("large_media_hash_only")
        turn()
        assertEquals(listOf("v.mp4"), engine.largeHashes)
        assertEquals(sha, row(f)!!.sha256)
        assertEquals(listOf("large_media_hash_only"), row(f)!!.issues)
        assertNull(place(f))
        offer(f)
        turn()
        assertEquals("once", 1, engine.largeHashes.size)
    }

    /**
     * It may take the 10 minutes that Android gives to a turn, so it is never begun after something else: one goes
     * first in each turn, and the rest after it.
     */
    @Test
    fun over_4_gib_a_hash_only_begins_with_a_turn() {
        val half = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        val (f, g) = listOf("v.iso", "w.iso").map { large(it, FOUR_GIB) }
        for (name in listOf("v.iso", "w.iso")) engine.looks[name] = look("structure_too_large")
        allows = { true }
        turn()
        assertEquals("one, and the first", listOf("v.iso"), engine.largeHashes)
        assertEquals("the rest does not wait for the other", FileStatus.COMPLETE, row(half)!!.status)
        assertNotNull(row(f)!!.sha256)
        assertEquals("not begun", 0, place(g)?.deaths)

        val next = zip("b.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        assertEquals("nothing before it", listOf("v.iso", "w.iso"), engine.largeHashes)
        assertEquals(0, place(next)?.pages)
    }

    @Test
    fun over_4_gib_a_known_file_is_moved() {
        engine.known += sha("content of v.iso".toByteArray())
        engine.extra["v.iso"] = FOUR_GIB
        val f = large("v.iso", FOUR_GIB)
        engine.looks["v.iso"] = look("structure_too_large")
        turn()
        assertFalse(f.exists())
        assertNull(row(f))
    }

    /** Its move failed: a later look, which cannot hash it, does not forget what it is. */
    @Test
    fun over_4_gib_bad_news_is_not_lost() {
        engine.known += sha("content of v.iso".toByteArray())
        val f = large("v.iso", FOUR_GIB)
        engine.looks["v.iso"] = look("structure_too_large")
        fs.copyFailure = FsFailure.NO_SPACE
        turn()
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)!!.verdict)
        assertNotNull(row(f)!!.moveFailure)
        now += HOUR_MS
        offer(f)
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f)!!.verdict)
        listAt = null
        now += HOUR_MS
        offer(f)
        assertEquals("with no list to ask", FileVerdict.KNOWN_MALWARE, row(f)!!.verdict)
        assertEquals(1, engine.largeHashes.size)
    }

    @Test
    fun over_4_gib_a_hash_that_does_not_end_is_said() {
        val f = large("v.iso", FOUR_GIB)
        engine.largeIssue["v.iso"] = "time_limit"
        turn()
        assertEquals(listOf("too_large"), row(f)!!.issues)
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertNull(place(f))

        // The phone is switched off in the middle, each night.
        val g = large("w.iso", FOUR_GIB)
        rows.places[g.path] = place(g)!!.copy(deaths = 3)
        turn()
        assertEquals(listOf("too_large"), row(g)!!.issues)
        assertEquals("not begun again", listOf("v.iso"), engine.largeHashes)
    }

    @Test
    fun over_4_gib_a_file_that_cannot_be_read_is_a_failure_after_three_nights() {
        val f = large("v.iso", FOUR_GIB)
        engine.largeIssue["v.iso"] = "unreadable"
        repeat(2) { turn() }
        assertTrue(FileLimits.waits(row(f)!!))
        turn()
        assertEquals(FileVerdict.UNSCANNED to FileStatus.FAILED, row(f)!!.verdict to row(f)!!.status)
        assertEquals(listOf("unreadable"), row(f)!!.issues)
        offer(f)
        turn()
        assertEquals(3, engine.largeHashes.size)

        val g = large("w.iso", FOUR_GIB)
        engine.largeIssue["w.iso"] = "engine_unavailable"
        repeat(5) { turn() }
        assertTrue("that is not the file's", FileLimits.waits(row(g)!!))
    }

    // --- The file it began ---

    private fun write(
        file: File,
        text: String,
    ) {
        file.writeText(text)
        // Two writes within the same tick have the same dates.
        file.setLastModified(file.lastModified() + 1_000 * ++writes)
    }

    private var writes = 0

    /** Another content before a page: nothing of it is read as if it were the old one; it is read from its start. */
    @Test
    fun a_file_that_changed_is_begun_again_once() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2, next = "2"), "2" to Said(3..3))
        only(1)
        turn()
        write(f, "other bytes")
        allows = { true }
        turn()
        assertEquals("looked at again", listOf(""), cursors("a.zip"))
        only(1)
        turn()
        assertEquals("from its start", listOf("", ""), cursors("a.zip"))
        assertEquals(sha("other bytes".toByteArray()), row(f)!!.sha256)
        assertEquals(1, place(f)?.restarts)
        assertEquals("only what this one has", setOf(entry(1)), stored(f))

        write(f, "and others")
        only(1)
        turn()
        assertEquals("no page more", 2, cursors("a.zip").size)
        val end = row(f)!!
        assertEquals(FileVerdict.NO_MATCH to FileStatus.PARTIAL, end.verdict to end.status)
        assertEquals(listOf("changed"), end.issues)
        assertEquals(sha("and others".toByteArray()), end.sha256)
        assertNull(place(f))
        allows = { true }
        turn()
        offer(f)
        assertEquals(2, cursors("a.zip").size)
    }

    /** It changed while the page was read: what that page says is of no file, not even bad news. */
    @Test
    fun a_page_of_a_file_that_changed_meanwhile_says_nothing() {
        val f = zip("a.zip", "" to Said(1..1, next = "1", findings = listOf("embedded_executable")))
        engine.during = { write(f, "other bytes ${engine.asked.size}") }
        turn()
        val seen = row(f)!!
        assertEquals(FileVerdict.NO_MATCH, seen.verdict)
        assertEquals(0, seen.entries)
        turn()
        assertEquals(listOf("changed"), row(f)!!.issues)
        assertEquals(listOf("", ""), cursors("a.zip"))
        assertTrue(alerted.isEmpty())
    }

    /** The same when it is the analyzer that says so, whatever the dates say. */
    @Test
    fun a_page_that_says_that_the_file_changed_begins_it_again_once() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(changed = true))
        turn()
        assertEquals(listOf("", "1"), cursors("a.zip"))
        assertEquals(1 to "", place(f)?.let { it.restarts to it.cursor })
        turn()
        assertEquals(listOf("", "1", "", "1"), cursors("a.zip"))
        assertEquals(listOf("changed"), row(f)!!.issues)
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertNull(place(f))
    }

    /** Another date, or another number, with the same bytes: it goes on where it was, however many times. */
    @Test
    fun the_same_bytes_go_on_at_their_page() {
        val f =
            zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2, next = "2"), "2" to Said(3..3))
        repeat(3) {
            only(1)
            turn()
            if (it < 2) write(f, "content of a.zip")
            turn()
            allows = { true }
            if (it < 2) turn()
        }
        assertEquals(listOf("", "1", "2"), cursors("a.zip"))
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
        assertEquals(3, row(f)!!.entries)
    }

    private fun anotherDevice(f: File) {
        val stored = row(f)!!
        results.rows.value += f.path to stored.copy(dev = stored.dev!! + 1)
    }

    /** A reboot may give the phone's storage another number: its next page comes at once, and in a card it does not. */
    @Test
    fun another_device_number_begins_no_page_again_on_the_phone_s_storage() {
        for (on in listOf(true, false)) {
            emulated = on
            val f = zip("$on.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2, next = "2"), "2" to Said(3..3))
            only(1)
            turn()
            anotherDevice(f)
            only(1)
            turn()
            assertEquals("emulated=$on", if (on) listOf("", "1") else listOf(""), cursors("$on.zip"))
            allows = { true }
            turn()
        }
    }

    /** Over 4 GiB the hash of known malware that could not be moved is kept too. */
    @Test
    fun over_4_gib_another_device_number_loses_no_hash_on_the_phone_s_storage() {
        for (on in listOf(true, false)) {
            emulated = on
            val sha = sha("content of $on.iso".toByteArray())
            engine.known += sha
            val f = large("$on.iso", FOUR_GIB)
            engine.looks["$on.iso"] = look("structure_too_large")
            fs.copyFailure = FsFailure.NO_SPACE
            turn()
            assertEquals(FileVerdict.KNOWN_MALWARE, row(f)!!.verdict)
            anotherDevice(f)
            now += HOUR_MS
            offer(f)
            assertEquals("emulated=$on", sha.takeIf { on }, row(f)!!.sha256)
        }
    }

    /** Each time its date changes it is hashed again, which is time of this file too: it ends, and never complete. */
    @Test
    fun a_file_whose_date_never_stays_ends() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        allows = { true }
        engine.hashTakesMs = 5 * 60_000L
        repeat(6) {
            write(f, "content of a.zip")
            turn()
        }
        assertEquals(listOf("time_limit") to FileStatus.PARTIAL, row(f)!!.issues to row(f)!!.status)
        assertEquals(FileVerdict.NO_MATCH, row(f)!!.verdict)
        assertEquals("three times of five minutes", 4, engine.hashes.size)
        assertEquals(listOf(""), cursors("a.zip"))
        assertNull(place(f))
    }

    /** In a memory card two contents may have the same dates: it is complete only if it still has the bytes it had. */
    @Test
    fun in_a_card_a_file_is_hashed_again_before_it_is_complete() {
        emulated = false
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        turn()
        assertEquals("once, at its end", listOf("a.zip"), engine.largeHashes)
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)

        val cut = zip("b.zip", "" to Said(1..1, issues = listOf("total")))
        turn()
        assertEquals("not for one that is not", listOf("a.zip"), engine.largeHashes)
        assertEquals(listOf("total"), row(cut)!!.issues)

        // Other bytes, the same size and the same dates, before the last page.
        fun swap(
            file: File,
            text: String,
        ) {
            val at = file.lastModified()
            file.writeText(text)
            file.setLastModified(at)
        }
        val g = zip("c.zip", "" to Said(3..3, next = "1"), "1" to Said(4..4))
        engine.during = { if (it.cursor == "1") swap(g, "CONTENT of c.zip") }
        only(2)
        turn()
        assertEquals("begun again", 1 to "", place(g)?.let { it.restarts to it.cursor })
        assertEquals(listOf("large_waiting"), row(g)!!.issues)
        assertEquals(sha("CONTENT of c.zip".toByteArray()), row(g)!!.sha256)
        engine.during = { if (it.cursor == "1") swap(g, "cONTENT of c.zip") }
        allows = { true }
        turn()
        assertEquals(listOf("changed") to FileStatus.PARTIAL, row(g)!!.issues to row(g)!!.status)
        assertEquals(listOf("", "1", "", "1"), cursors("c.zip"))
    }

    /** Without a list it is not complete yet, and the list that comes later does not open it: so it is hashed now. */
    @Test
    fun in_a_card_a_file_that_only_waits_for_a_list_is_hashed_again_too() {
        emulated = false
        listAt = null
        val f = zip("a.zip", "" to Said(1..1, issues = listOf("no_hash_list")))
        turn()
        assertEquals(listOf("no_hash_list"), row(f)!!.issues)
        assertEquals(listOf("a.zip"), engine.largeHashes)
    }

    /** It cannot be hashed again: what was read stays, and it is not complete. */
    @Test
    fun in_a_card_a_file_that_cannot_be_hashed_again_is_not_complete() {
        emulated = false
        for (issue in listOf("unreadable", "time_limit", "engine_unavailable")) {
            val f = zip("$issue.zip", "" to Said(1..2))
            engine.largeIssue["$issue.zip"] = issue
            turn()
            assertEquals(listOf(issue) to FileStatus.PARTIAL, row(f)!!.issues to row(f)!!.status)
            assertEquals(FileVerdict.NO_MATCH to 2, row(f)!!.verdict to row(f)!!.entries)
            assertNull(place(f))
        }
        // The phone cannot go on meanwhile: the last page is for the next turn.
        val f = zip("a.zip", "" to Said(1..2))
        engine.hashing = {
            allows = { false }
            awaitCancellation()
        }
        turn()
        assertEquals(listOf("large_waiting"), row(f)!!.issues)
        assertEquals("" to 0, place(f)?.let { it.cursor to it.deaths })
    }

    @Test
    fun over_4_gib_a_file_that_changes_while_it_is_hashed_is_begun_again_once() {
        val f = large("v.iso", FOUR_GIB)
        engine.looks["v.iso"] = look("structure_too_large")
        engine.hashing = { write(f, "other bytes ${engine.largeHashes.size}") }
        turn()
        assertNull("the hash of no file", row(f)!!.sha256)
        assertEquals(1, place(f)?.restarts)
        turn()
        assertEquals(listOf("changed"), row(f)!!.issues)
        assertNull(row(f)!!.sha256)
        assertEquals(2, engine.largeHashes.size)
        turn()
        assertEquals(2, engine.largeHashes.size)
    }

    // --- A new list ---

    /** What was read is compared with the new list, and the file is not opened: neither half read nor at its end. */
    @Test
    fun a_new_list_is_compared_with_what_was_read_without_opening_the_file() {
        val cut = zip("b.zip", "" to Said(4..5, issues = listOf("total")))
        turn()
        val half = zip("a.zip", "" to Said(1..2, next = "2"), "2" to Said(3..3))
        only(1)
        turn()
        val at = place(half)
        assertEquals("2", at?.cursor)
        engine.opens.clear()

        listAt = LIST_AT + 5
        runBlocking { queue.rematchStored() }
        assertEquals(emptyList<String>(), engine.opens)
        for (f in listOf(half, cut)) {
            assertEquals(LIST_AT + 5, row(f)!!.hashesListAtUnix)
            assertEquals(FileVerdict.NO_MATCH to FileStatus.PARTIAL, row(f)!!.verdict to row(f)!!.status)
        }
        assertEquals(at, place(half))
        assertEquals(listOf("total"), row(cut)!!.issues)
    }

    /** One of what was read is in the new list: the file is moved, without reading inside it again. */
    @Test
    fun what_was_read_and_is_in_the_new_list_moves_the_file() {
        val f = zip("a.zip", "" to Said(1..2, next = "2"), "2" to Said(3..3))
        only(1)
        turn()
        engine.looked.clear()
        listAt = LIST_AT + 5
        engine.known += entry(2)
        runBlocking { queue.rematchStored() }
        assertFalse(f.exists())
        assertNull(row(f))
        assertEquals(1, quarantined.rows.value.size)
        assertEquals("not looked at again", emptyList<String>(), engine.looked)
        assertEquals(listOf(""), cursors("a.zip"))
    }

    /** Read with no list at all: once there is one, that reason goes, and only that one. */
    @Test
    fun a_first_list_takes_away_only_the_want_of_a_list() {
        listAt = null
        val whole = zip("a.zip", "" to Said(1..2))
        val cut = zip("b.zip", "" to Said(3..4, issues = listOf("total")))
        turn()
        val waits = zip("c.zip", "" to Said(5..5))
        assertEquals(listOf("no_hash_list"), row(whole)!!.issues)
        assertEquals(listOf("no_hash_list", "total"), row(cut)!!.issues)
        assertEquals(listOf("no_hash_list", "large_waiting"), row(waits)!!.issues)
        engine.opens.clear()

        listAt = LIST_AT
        now += HOUR_MS
        runBlocking { queue.rematchStored() }
        assertEquals(emptyList<String>(), row(whole)!!.issues)
        assertEquals(FileStatus.COMPLETE, row(whole)!!.status)
        assertEquals(setOf(entry(1), entry(2)), stored(whole))
        assertEquals(listOf("total") to FileStatus.PARTIAL, row(cut)!!.issues to row(cut)!!.status)
        assertEquals(listOf("large_waiting") to FileStatus.PARTIAL, row(waits)!!.issues to row(waits)!!.status)
        assertNotNull(place(waits))
        for (f in listOf(whole, cut, waits)) assertEquals(LIST_AT, row(f)!!.hashesListAtUnix)
        offer(File(shared, "none"))
        assertEquals(emptyList<String>(), engine.opens - "none")
    }

    /** The list does not answer: nothing says that the file was compared with it. */
    @Test
    fun a_list_that_does_not_answer_takes_nothing_away() {
        listAt = null
        val f = zip("a.zip", "" to Said(1..2))
        turn()
        listAt = LIST_AT
        engine.answers = false
        runBlocking { queue.rematchStored() }
        assertEquals(listOf("no_hash_list"), row(f)!!.issues)
        assertNull(row(f)!!.hashesListAtUnix)
        offer(f)
        assertEquals(listOf("no_hash_list"), row(f)!!.issues)
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertNull(row(f)!!.hashesListAtUnix)
    }

    /**
     * A page was not compared, and then neither was it when the file, with another date, was hashed again: that its
     * name could be looked at says nothing of what is inside.
     */
    @Test
    fun what_a_page_could_not_compare_stays_until_it_is_compared() {
        fun read(name: String): File {
            val f =
                zip(
                    name,
                    "" to Said(1..1, next = "1", issues = listOf("engine_unavailable")),
                    "1" to Said(2..2),
                )
            only(1)
            turn()
            assertNull("compared with no list", row(f)!!.hashesListAtUnix)
            write(f, "content of $name")
            return f
        }
        val f = read("a.zip")
        engine.answers = false
        offer(f)
        assertEquals("hashed again", 2, engine.hashes.count { it == "a.zip" })
        engine.answers = true
        allows = { true }
        turn()
        assertEquals(listOf("", "1"), cursors("a.zip"))
        assertEquals(FileStatus.PARTIAL, row(f)!!.status)
        assertEquals(listOf("engine_unavailable"), row(f)!!.issues)

        // Compared now with all that was read: that reason goes.
        val g = read("b.zip")
        offer(g)
        allows = { true }
        turn()
        assertEquals(listOf("", "1"), cursors("b.zip"))
        assertEquals(FileStatus.COMPLETE to LIST_AT, row(g)!!.status to row(g)!!.hashesListAtUnix)
    }

    /** What is inside a file read in part counts for the list of spy apps too, but its absence says nothing. */
    @Test
    fun the_other_list_looks_at_what_was_read() {
        val f = zip("a.zip", "" to Said(1..2, next = "2"), "2" to Said(3..3))
        only(1)
        turn()
        engine.opens.clear()
        engine.listed += entry(3)
        runBlocking { queue.rematchStored() }
        assertEquals(FileVerdict.NO_MATCH, row(f)!!.verdict)
        assertNull("not compared whole", row(f)!!.stalkerwareListAtUnix)

        engine.listed += entry(2)
        engine.listedAt++
        runBlocking { queue.rematchStored() }
        assertEquals(FileVerdict.RISK, row(f)!!.verdict)
        assertEquals(1, place(f)?.pages)
        assertEquals(emptyList<String>(), engine.opens)
    }

    /** Stored before there were pages: it was not read inside, so it is looked at again. */
    @Test
    fun a_row_from_before_there_were_pages_is_looked_at_again() {
        val f = zip("a.zip", "" to Said(1..1))
        val old = row(f)!!.copy(issues = listOf("structure_too_large"), skippable = false)
        runBlocking { rows.write(old, null) }
        offer(f)
        assertEquals(listOf("large_waiting"), row(f)!!.issues)
    }

    // --- When the person asks ---

    private fun look(
        file: File,
        mayGoOn: () -> Boolean = { true },
        examined: (Int) -> Unit = {},
    ) = runBlocking { lane().look(file.path, mayGoOn, examined) }

    /** «Mirar ahora»: that file, to its end, with nobody asking whether the phone is charging. */
    @Test
    fun the_file_that_is_asked_for_is_read_to_its_end() {
        allows = { false }
        val other = zip("a.zip", "" to Said(1..1))
        val f = zip("b.zip", "" to Said(1..2, next = "2"), "2" to Said(3..3, next = "3"), "3" to Said(4..4))
        val examined = mutableListOf<Int>()
        assertTrue(look(f, examined = examined::add))
        assertEquals(listOf(0, 2, 3), examined)
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
        assertTrue("and no other", FileLimits.waits(row(other)!!))
        assertEquals(emptyList<String>(), cursors("a.zip"))

        val big = large("v.iso", FOUR_GIB, "" to Said(5..5))
        assertTrue(look(big))
        assertEquals(listOf("v.iso"), engine.largeHashes)
        assertEquals(FileStatus.COMPLETE, row(big)!!.status)
        assertTrue("nothing to read", look(File(shared, "gone.zip")))
    }

    /** Left half way, it goes on from there in its turn; and one that cannot be read does not hold the person. */
    @Test
    fun the_file_that_is_asked_for_goes_on_where_it_was_left() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        var left = 1
        assertFalse(look(f, mayGoOn = { left-- > 0 }))
        assertEquals("1", place(f)?.cursor)
        engine.during = { awaitCancellation() }
        left = 1
        assertFalse("in the middle of a page too", look(f, mayGoOn = { left-- > 0 }))
        engine.during = {}
        turn()
        assertEquals(listOf("", "1", "1"), cursors("a.zip"))
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)

        val g = zip("b.zip", "" to Said(1..1))
        g.delete()
        assertFalse(look(g))
        val h = zip("c.zip", "" to Said(failure = "analyzer_died"))
        assertFalse(look(h))
        assertEquals("once", 1, cursors("c.zip").size)
    }

    /** The lane is busy with another one: it gives way, in the middle of its page, and loses nothing. */
    @Test
    fun the_lane_gives_way_to_the_file_that_is_asked_for() =
        runBlocking {
            val long = zip("a.zip", "" to Said(1..1))
            val f = zip("b.zip", "" to Said(2..2))
            val begun = CompletableDeferred<Unit>()
            engine.during = {
                if (it.file == "a.zip") {
                    begun.complete(Unit)
                    awaitCancellation()
                }
            }
            val lane = lane()
            val turn = launch { lane.run() }
            begun.await()
            assertTrue(lane.look(f.path, { true }, {}))
            turn.join()
            assertEquals(FileStatus.COMPLETE, row(f)!!.status)
            assertEquals("" to 0, place(long)?.let { it.cursor to it.deaths })
        }

    // --- With the rest of the app ---

    /** Written again meanwhile: what the page says is of another row. */
    @Test
    fun a_page_of_a_row_that_changed_meanwhile_is_dropped() {
        val f = zip("a.zip", "" to Said(1..1))
        val other = row(f)!!.copy(sha256 = entry(9), status = FileStatus.COMPLETE, issues = emptyList())
        engine.during = { rows.write(other, null) }
        turn()
        assertEquals(other, row(f))
        assertNull(place(f))
    }

    /** The same, in the moment between the end of the page and its turn to be written. */
    @Test
    fun a_page_waiting_to_be_written_gives_way_to_a_newer_row() {
        val f = zip("a.zip", "" to Said(1..1))
        val other = row(f)!!.copy(sha256 = entry(9), status = FileStatus.COMPLETE, issues = emptyList())
        val late =
            object : FileRows by rows {
                override suspend fun setProgress(
                    was: LargeFileProgressEntity,
                    now: LargeFileProgressEntity,
                ): Boolean =
                    rows.setProgress(was, now).also {
                        if (engine.asked.isNotEmpty()) rows.write(other, null)
                    }
            }
        runBlocking { lane(late).run() }
        assertEquals(1, engine.asked.size)
        assertEquals(other, row(f))
    }

    /** A new list while a page is read: the row stays stamped with the older one, and all of it is matched later. */
    @Test
    fun a_page_compared_with_an_older_list_never_passes_for_compared_with_the_new_one() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        engine.during = {
            if (it.cursor == "1") {
                listAt = LIST_AT + 1
                results.setHashesListAt(f.path, row(f)!!.sha256!!, LIST_AT + 1)
            }
        }
        turn()
        assertEquals(LIST_AT, row(f)!!.hashesListAtUnix)

        // And the other way: the pages before were not compared with the list of this one.
        listAt = LIST_AT
        val g = zip("b.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        engine.during = { listAt = LIST_AT + 1 }
        turn()
        assertEquals(FileStatus.COMPLETE, row(g)!!.status)
        assertEquals(LIST_AT, row(g)!!.hashesListAtUnix)
    }

    /** The lists are withdrawn, and what is stored is forgotten as Room does it; [then] are there instead. */
    private fun withdrawLists(then: Long?) =
        withdrawals.withdraw(LIST_AT) { at ->
            results.rows.value = results.rows.value.mapValues { (_, r) -> r.without(at) }
            listAt = then
        }

    /**
     * Withdrawn while a page is read, with the older lists of now there at once and the row matched with them: the page
     * was compared with the ones that went, so the file is not compared yet. In the lane, and when the person asks.
     */
    @Test
    fun a_page_read_while_the_lists_are_withdrawn_never_passes_for_compared() {
        val runs = listOf<suspend (File) -> Unit>({ lane().run() }, { lane().look(it.path, { allows() }) {} })
        for ((i, run) in runs.withIndex()) {
            listAt = LIST_AT
            val f = zip("a$i.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
            engine.during = {
                if (it.cursor == "1") {
                    withdrawLists(then = LIST_AT - 9)
                    queue.rematchStored()
                    assertEquals("the page before is", LIST_AT - 9, row(f)!!.hashesListAtUnix)
                }
            }
            runBlocking { run(f) }
            assertEquals(FileStatus.COMPLETE to FileVerdict.NO_MATCH, row(f)!!.status to row(f)!!.verdict)
            assertNull("$i", row(f)!!.hashesListAtUnix)
            runBlocking { queue.rematchStored() }
            assertEquals("compared whole with the list of now", LIST_AT - 9, row(f)!!.hashesListAtUnix)
        }
    }

    /** The row is read, the lists go, and the same row is written for something else: an end, or other bytes. */
    @Test
    fun a_row_read_before_the_lists_are_withdrawn_is_not_written_with_their_date() {
        val late =
            object : FileRows by rows {
                var armed = false

                /** The row was read just before this, in the same turn. */
                override suspend fun progressOf(path: String): LargeFileProgressEntity? {
                    val at = rows.progressOf(path)
                    if (armed) withdrawLists(then = null).also { armed = false }
                    return at
                }
            }
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        // The page ends well, and the lists go once its row was read again to be joined.
        engine.during = { late.armed = it.cursor == "1" }
        runBlocking { lane(late).run() }
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
        assertNull(row(f)!!.hashesListAtUnix)
    }

    /** Between two pages: what the first one compared counts no more, whatever list the second one has. */
    @Test
    fun lists_withdrawn_between_two_pages_leave_the_file_not_compared() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        withdrawLists(then = LIST_AT - 9)
        allows = { true }
        turn()
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
        assertNull(row(f)!!.hashesListAtUnix)
        runBlocking { queue.rematchStored() }
        assertEquals("compared whole with the list of now", LIST_AT - 9, row(f)!!.hashesListAtUnix)
    }

    /** What the other list says is written in the row, and the file stays at its page. */
    @Test
    fun the_row_written_for_something_else_keeps_its_page() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        val at = place(f)
        engine.listed += sha("content of a.zip".toByteArray())
        runBlocking { queue.rematchStored() }
        assertEquals(FileVerdict.RISK, row(f)!!.verdict)
        assertEquals(at, place(f))
        assertEquals(1, stored(f)?.size)
        allows = { true }
        turn()
        assertEquals(listOf("", "1"), cursors("a.zip"))
    }

    /** A cursor is only good for the analyzer that gave it. */
    @Test
    fun another_analyzer_begins_again() {
        val f = zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        only(1)
        turn()
        version++
        allows = { true }
        turn()
        turn()
        assertEquals(listOf("", "", "1"), cursors("a.zip"))
        assertEquals(2, row(f)!!.entries)
        assertEquals(version, row(f)!!.analyzerVersion)
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
    }

    @Test
    fun a_file_that_is_not_there_waits_and_does_not_stop_the_others() {
        zip("a.zip", "" to Said(1..1)).delete()
        val f = zip("b.zip", "" to Said(1..1))
        turn()
        assertEquals(FileStatus.COMPLETE, row(f)!!.status)
    }

    // --- When ---

    private class Windows : IdleWindows {
        var at: Long? = null

        override suspend fun last() = at

        override suspend fun seen(atMs: Long) {
            at = atMs
        }
    }

    /** Charging alone is enough after three days without the phone idle too, and not before. */
    @Test
    fun after_three_days_without_an_idle_window_charging_is_enough() {
        val windows = Windows()
        val turns = LargeFileTurns(lane(), windows, { now })

        fun charging() = runBlocking { turns.run(idle = false) }
        charging()
        assertNull("nothing waits, nothing counts", windows.at)
        zip("a.zip", "" to Said(1..1, next = "1"), "1" to Said(2..2))
        charging()
        assertEquals("the days count from here", NOW, windows.at)
        now += THREE_DAYS - 1
        charging()
        assertTrue(engine.asked.isEmpty())
        now += 1
        only(1)
        charging()
        assertEquals(1, engine.asked.size)

        // An idle window, and it counts again.
        only(0)
        runBlocking { turns.run(idle = true) }
        assertEquals(now, windows.at)
        allows = { true }
        charging()
        assertEquals(1, engine.asked.size)
        // A clock set back does not make it wait for longer.
        now -= THREE_DAYS
        charging()
        assertEquals(2, engine.asked.size)
    }

    private fun look(issue: String): FileScanOutcome {
        val said = analysis(Said(issues = listOf(issue)))
        return FileScanOutcome(NONE, said, null, emptyList(), null)
    }

    private companion object {
        const val VERSION = 7
        const val LIST_AT = 1_700_000_000L
        const val NOW = 1_800_000_000_000L
        const val HOUR_MS = 3_600_000L
        const val DAY_MS = 24 * HOUR_MS
        const val THREE_DAYS = 3 * 24 * HOUR_MS
        const val LARGE = EntryHashes.LARGE_FILE_BYTES
        const val FOUR_GIB = 4L shl 30
        val NONE = FileHash(true, null, 0, null, false, 0, nameRuleRan = true)

        fun entry(i: Int): String = "%064x".format(i)

        fun sha(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
