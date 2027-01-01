// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.storedRow
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
import java.security.MessageDigest
import java.util.Collections

/** The stored files against the stalkerware list: pointed out, never moved, and compared without reading them. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileStalkerwareTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private lateinit var shared: File
    private val cutter = Cutter()
    private val results = FakeFileScanDao(cutter)
    private val rows = FakeFileRows(results)
    private val held = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private val published = mutableListOf<FileScanResultEntity>()

    /** Alerts told outside a pass: each of those sounds. */
    private var loose = 0
    private var inBatch = false
    private var posting = Published.POSTED
    private val engine = Engine()
    private var version = 7
    private var malwareAt: Long? = 1L

    @Before
    fun setUp() {
        shared = tmp.newFolder("storage")
    }

    @After
    fun closeAll() = engine.closeAll()

    /** Real hashes, a scripted analysis and two lists. */
    private inner class Engine : FileScanEngine {
        val malware = mutableSetOf<String>()

        /** The stalkerware list; [listAt] null: none. */
        val listed = mutableSetOf<String>()
        var listAt: Long? = null

        /** Set: a comparison gives no answer, or that of another list. */
        var answers: (StalkerwareMatcher.Answer) -> StalkerwareMatcher.Answer? = { it }

        /** Set: the analyzer fails with this for every file. */
        var failing: String? = null

        /** Runs when a file is opened. */
        var onOpen: (String) -> Unit = {}

        /** By file name: its entries, its rule findings and its issues. */
        val entries = mutableMapOf<String, List<String>>()
        val findings = mutableMapOf<String, List<FileFinding>>()
        val issues = mutableMapOf<String, List<String>>()

        /** The file names read, in order, and the hashes asked for in each comparison of stored ones. */
        val reads: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val asked = mutableListOf<List<String>>()
        private val open = mutableListOf<OpenedFile>()
        private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()

        override suspend fun open(source: FileSource.Path): OpenedFile {
            val f = source.file
            reads += f.name
            onOpen(f.name)
            val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
            pathOf[pfd] = f
            return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), f.name, null).also { open += it }
        }

        override fun identity(file: OpenedFile): FileIdentity? = FakeQuarantineFs.identityOf(pathOf.getValue(file.pfd))

        override suspend fun hash(file: OpenedFile): FileHash {
            val f = pathOf.getValue(file.pfd)
            val hex = sha(f)
            return FileHash(malwareAt != null, hex, f.length(), null, hex in malware, 0, nameRuleRan = true)
        }

        @Suppress("ReturnCount") // No analyzer, no list: each its own answer.
        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ): FileScanOutcome {
            val name = file.displayName
            failing?.let { return FileScanOutcome(hash, null, it, emptyList(), null) }
            val inside = entries[name].orEmpty().mapIndexed { i, hex -> "e$i" to hex }
            val analysis =
                ParsedAnalysis("other", findings[name].orEmpty(), inside, null, issues[name].orEmpty())
            val scan = FileScanOutcome(hash, analysis, null, emptyList(), null)
            val at = listAt ?: return scan
            val own = hash.sha256 in listed
            val which = inside.filter { it.second in listed }.map { it.first }
            val read = StalkerwareFileAnswer(at, own, which, StalkerwareFileAnswer.readWhole(scan))
            val answered = answers(StalkerwareMatcher.Answer(at, listOf(own))) != null
            return if (answered) scan.copy(stalkerware = read) else scan
        }

        override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? {
            val known = sha256s.map { it in malware }
            return known.takeIf { malwareAt != null }
        }

        override fun stalkerwareListAt(): Long? = listAt

        override suspend fun stalkerwareMatch(sha256s: List<String>): StalkerwareMatcher.Answer? {
            asked += sha256s
            val at = listAt ?: return null
            return answers(StalkerwareMatcher.Answer(at, sha256s.map { it in listed }))
        }

        fun closeAll() = open.forEach { it.close() }
    }

    private fun quarantine() =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = held,
            restored = restored,
            fs = FakeQuarantineFs(cutter),
            results = results,
            sharedRoots = { listOf(shared) },
            access = StorageAccess { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { NOW },
            ids = { "id" },
            restoredSuffix = { "restaurado" },
        )

    private val on =
        object : SettingsRepository {
            override val settings = flowOf(Settings(filesEnabled = true))

            override suspend fun update(transform: (Settings) -> Settings) = Unit
        }

    /** A process: another one remembers nothing of what this one tried. */
    private fun process(dispatcher: CoroutineDispatcher = Dispatchers.IO) =
        FileScanQueue(
            engine = engine,
            results = results,
            rows = rows,
            quarantine = quarantine(),
            restored = restored,
            alerts =
                object : FileAlertSink {
                    override fun publish(
                        row: FileScanResultEntity?,
                        quarantined: QuarantineEntity?,
                    ): Published {
                        row?.let { published += it }
                        if (!inBatch) loose++
                        return if (row != null && FileAlertKind.of(row) == null) Published.RETIRED else posting
                    }

                    override suspend fun <T> batch(block: suspend () -> T): T {
                        inBatch = true
                        return try {
                            block()
                        } finally {
                            inBatch = false
                        }
                    }
                },
            settings = on,
            dispatcher = dispatcher,
            access = StorageAccess { true },
            hashesListAt = { malwareAt },
            analyzerVersion = { version },
            clock = { NOW },
            privateDirs = { emptyList() },
            emulated = { false },
            wallMs = { System.currentTimeMillis() + 3_600_000 },
            roots = { listOf(shared) },
        )

    private var queue: FileScanQueue? = null
    private val q get() = queue ?: process().also { queue = it }

    private fun file(name: String) = File(shared, name).also { it.writeText("content of $name") }

    private fun sha(f: File): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(f.readBytes())
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun scan(f: File): PassResult = runBlocking { q.scanPaths(listOf(f.path), ScanCause.WATCH) }

    /** What a new list, of either kind, makes the queue do. */
    private fun newList() {
        engine.reads.clear()
        engine.asked.clear()
        published.clear()
        runBlocking { q.rematchStored() }
    }

    private fun install(
        at: Long,
        vararg hashes: String,
    ) {
        engine.listAt = at
        engine.listed.clear()
        engine.listed += hashes
    }

    private fun row(f: File) = results.rows.value.getValue(f.path)

    private fun change(
        f: File,
        to: (FileScanResultEntity) -> FileScanResultEntity,
    ) {
        results.rows.value = results.rows.value + (f.path to to(row(f)))
    }

    private fun assertInPlace(f: File) {
        assertTrue("in its place", f.isFile)
        assertTrue("nothing in the quarantine", held.rows.value.isEmpty())
    }

    @Test
    fun match_is_a_risk_and_the_file_is_never_moved() {
        val f = file("a.apk")
        install(5, sha(f))
        scan(f)
        assertEquals(FileVerdict.RISK, row(f).verdict)
        assertEquals(FileStatus.COMPLETE, row(f).status)
        assertEquals(listOf(FileFinding(LISTED, null)), row(f).findings)
        assertEquals(5L, row(f).stalkerwareListAtUnix)
        assertEquals("STALKERWARE_LIST", row(f).alertedKind)
        assertEquals("one alert", 1, published.size)
        install(6, sha(f))
        newList()
        assertEquals("a newer list that says the same: no other", 0, published.size)
        assertEquals(6L, row(f).stalkerwareListAtUnix)
        assertInPlace(f)
    }

    /** The alerts are told with the mark what was told of this content: nothing, when it is another. */
    @Test
    fun alerts_are_told_whether_this_content_was_alerted() {
        val other = FileFinding("embedded_apk", null)
        val f = file("a.docm")
        engine.findings["a.docm"] = listOf(other)
        install(5)
        scan(f)
        assertEquals("RISK", row(f).alertedKind)
        install(6, sha(f))
        newList()
        assertEquals("the same content", listOf("RISK"), published.map { it.alertedKind })
        assertEquals("STALKERWARE_LIST", row(f).alertedKind)

        val second = file("b.docm")
        engine.findings["b.docm"] = listOf(other)
        scan(second)
        published.clear()
        second.writeText("another content")
        engine.listed += sha(second)
        scan(second)
        assertEquals("another content", listOf(null), published.map { it.alertedKind })
        assertEquals("STALKERWARE_LIST", row(second).alertedKind)
    }

    /** Until the alert of another content is up the mark is none, in the list or not: the next sweep asks the same. */
    @Test
    fun the_mark_of_what_was_there_before_does_not_stay_while_another_content_is_told() {
        val marks =
            listOf("a.docm", "b.docm").map { name ->
                val f = file(name)
                engine.findings[name] = listOf(FileFinding("embedded_apk", null))
                install(5)
                posting = Published.POSTED
                scan(f)
                assertEquals("RISK", row(f).alertedKind)
                f.writeText("another content of $name")
                if (name == "b.docm") engine.listed += sha(f)
                posting = Published.NOTHING
                scan(f)
                assertEquals(name == "b.docm", FileAlertKind.of(row(f)) == FileAlertKind.STALKERWARE_LIST)
                row(f).alertedKind
            }
        assertEquals(listOf(null, null), marks)
    }

    @Test
    fun match_of_an_entry_says_which() {
        val f = file("a.zip")
        engine.entries["a.zip"] = listOf(hex(1), hex(2))
        install(5, hex(2))
        scan(f)
        assertEquals(listOf(FileFinding(LISTED, "e1")), row(f).findings)
        assertInPlace(f)
    }

    @Test
    fun file_in_both_lists_follows_the_malware_rule() {
        val f = file("a.apk")
        engine.malware += sha(f)
        install(5, sha(f))
        scan(f)
        assertFalse("moved, as any known malware", f.exists())
        assertEquals(1, held.rows.value.size)
        assertEquals(
            QuarantineReason.KNOWN_MALWARE,
            held.rows.value.values
                .single()
                .reason,
        )
        assertEquals(
            "and what the other list said goes with it",
            listOf(FileFinding(LISTED, null)),
            held.rows.value.values
                .single()
                .findings
                .filter(::isListed),
        )
    }

    @Test
    fun a_known_match_that_stays_in_its_place_keeps_its_verdict() {
        val f = file("a.apk")
        scan(f)
        change(f) { it.copy(verdict = FileVerdict.KNOWN_MALWARE, alertedKind = "NOT_MOVED") }
        install(5, sha(f))
        newList()
        assertEquals(FileVerdict.KNOWN_MALWARE, row(f).verdict)
        assertEquals(listOf(LISTED), row(f).findings.map { it.code })
        assertEquals(0, published.size)
    }

    @Test
    fun not_compared_when_the_list_or_the_entries_are_missing() {
        val none = file("none.bin")
        scan(none)
        assertNull("no list", row(none).stalkerwareListAtUnix)
        val cut = file("cut.zip")
        engine.entries["cut.zip"] = listOf(hex(1))
        engine.issues["cut.zip"] = listOf("entries")
        install(5)
        scan(cut)
        assertNull("not every entry", row(cut).stalkerwareListAtUnix)
        val silent = file("silent.bin")
        engine.answers = { null }
        scan(silent)
        assertNull("no answer", row(silent).stalkerwareListAtUnix)
        assertTrue(
            results.rows.value.values
                .all { it.verdict == FileVerdict.NO_MATCH && it.findings.isEmpty() },
        )
    }

    @Test
    fun new_list_compares_stored_hashes_and_entries_without_reading() {
        val own = file("own.bin")
        val inside = file("inside.zip")
        val clean = file("clean.zip")
        engine.entries[inside.name] = listOf(hex(1), hex(2))
        engine.entries[clean.name] = listOf(hex(3))
        listOf(own, inside, clean).forEach { scan(it) }
        install(5, sha(own), hex(2))
        newList()
        assertEquals("no file read", emptyList<String>(), engine.reads)
        assertEquals(FileVerdict.RISK, row(own).verdict)
        assertEquals(FileVerdict.RISK, row(inside).verdict)
        assertEquals(listOf(FileFinding(LISTED, null)), row(inside).findings)
        assertEquals(FileVerdict.NO_MATCH, row(clean).verdict)
        assertEquals(listOf(5L, 5L, 5L), listOf(own, inside, clean).map { row(it).stalkerwareListAtUnix })
        assertEquals(setOf(own.path, inside.path), published.map { it.path }.toSet())
        assertEquals("only the first of a pass sounds", 0, loose)
        assertEquals("the entries stay stored", 2, rows.storedFor(inside.path, sha(inside))?.size)
        listOf(own, inside, clean).forEach { assertInPlace(it) }
        newList()
        assertEquals("all done: nothing is asked again", 0, engine.asked.size)
    }

    /** An analysis with no malware list stores no entries, so its archives are read; the rest is not. */
    @Test
    fun with_no_malware_list_the_stored_files_are_compared_too() {
        malwareAt = null
        val own = file("own.bin")
        val clean = file("clean.bin")
        val inside = file("inside.zip")
        engine.entries[inside.name] = listOf(hex(1), hex(2))
        listOf(own, clean, inside).forEach { scan(it) }
        install(5, sha(own), hex(2))
        newList()
        assertEquals(listOf(inside.name), engine.reads)
        assertEquals(listOf(FileFinding(LISTED, "e1")), row(inside).findings)
        assertEquals(FileVerdict.RISK, row(own).verdict)
        assertEquals(FileVerdict.NO_MATCH, row(clean).verdict)
        assertEquals(listOf(5L, 5L, 5L), listOf(own, clean, inside).map { row(it).stalkerwareListAtUnix })
    }

    @Test
    fun container_without_stored_entries_is_read_again() {
        val f = file("a.zip")
        engine.entries["a.zip"] = listOf(hex(1), hex(2))
        scan(f)
        rows.lists.clear()
        install(5, hex(2))
        newList()
        assertEquals(listOf("a.zip"), engine.reads)
        assertEquals(listOf(FileFinding(LISTED, "e1")), row(f).findings)
        assertInPlace(f)
    }

    /** Whatever the read leaves, it is done once for each list while the app runs. */
    @Test
    fun a_container_is_read_once_for_each_list() {
        val f = file("a.zip")
        engine.entries["a.zip"] = listOf(hex(1))
        scan(f)
        rows.lists.clear()
        engine.listAt = 5
        engine.answers = { answer -> answer.takeIf { engine.reads.isEmpty() } }
        newList()
        assertEquals(listOf("a.zip"), engine.reads)
        assertNull(row(f).stalkerwareListAtUnix)
        rows.lists.clear()
        newList()
        assertEquals("not again", emptyList<String>(), engine.reads)
        engine.listAt = 6
        newList()
        assertEquals("a new list, once more", listOf("a.zip"), engine.reads)
    }

    /** Its own hash is all there is to compare: no file is read for more, and it is not asked for at every pass. */
    @Test
    fun a_file_not_analysed_whole_is_compared_by_its_own_hash_once() {
        val f = file("cut.zip")
        engine.entries["cut.zip"] = listOf(hex(1))
        engine.issues["cut.zip"] = listOf("entries")
        scan(f)
        engine.listAt = 5
        newList()
        assertEquals(emptyList<String>(), engine.reads)
        assertEquals(1, engine.asked.size)
        assertNull("not compared whole", row(f).stalkerwareListAtUnix)
        newList()
        assertEquals(0, engine.asked.size)
        install(6, sha(f))
        newList()
        assertEquals(FileVerdict.RISK, row(f).verdict)
        assertEquals(FileStatus.PARTIAL, row(f).status)
    }

    /** After a change of keys the phone may be back to an older list: what a newer one marked waits for the next. */
    @Test
    fun a_list_older_than_the_one_of_a_match_does_not_withdraw_it() {
        val f = file("only.bin")
        install(5, sha(f))
        scan(f)
        val marked = row(f)
        install(4)
        newList()
        newList()
        assertEquals(marked, row(f))
        assertEquals("asked once for that list", 0, engine.asked.size)

        scan(f)
        assertEquals(marked.findings to 5L, row(f).findings to row(f).stalkerwareListAtUnix)

        install(5)
        change(f) { it.copy(stalkerwareListAtUnix = 4) }
        newList()
        assertEquals(FileVerdict.NO_MATCH, row(f).verdict)
    }

    @Test
    fun withdrawn_match_leaves_the_other_findings() {
        val only = file("only.bin")
        val both = file("both.docm")
        engine.findings["both.docm"] = listOf(embedded)
        install(5, sha(only), sha(both))
        scan(only)
        scan(both)
        assertEquals(listOf(embedded.code, LISTED), row(both).findings.map { it.code })
        install(6)
        newList()
        assertEquals(FileVerdict.NO_MATCH, row(only).verdict)
        assertEquals(FileStatus.COMPLETE, row(only).status)
        assertEquals(emptyList<FileFinding>(), row(only).findings)
        assertEquals(FileVerdict.RISK, row(both).verdict)
        assertEquals(listOf(embedded), row(both).findings)
        assertEquals("the file already alerted is not told again", listOf(only.path), published.map { it.path })
        assertNull("its alert went", row(only).alertedKind)
    }

    @Test
    fun failed_comparison_keeps_the_finding_of_the_same_bytes() {
        val f = file("a.bin")
        install(5, sha(f))
        scan(f)
        install(6)
        for (other in listOf(null, 4L)) {
            engine.answers = { answer -> other?.let { StalkerwareMatcher.Answer(it, answer.known) } }
            newList()
            assertEquals(FileVerdict.RISK, row(f).verdict)
            assertEquals("the date of the list that said it", 5L, row(f).stalkerwareListAtUnix)
        }
        // Read again whole, with no answer of the list: the same bytes keep what it said, and their status.
        engine.answers = { null }
        version = 8
        scan(f)
        assertEquals("read again", 8, row(f).analyzerVersion)
        assertEquals(FileVerdict.RISK, row(f).verdict)
        assertEquals(FileStatus.COMPLETE, row(f).status)
        assertEquals(5L, row(f).stalkerwareListAtUnix)
        // Other bytes keep nothing.
        f.writeText("another content, longer")
        scan(f)
        assertEquals(FileVerdict.NO_MATCH, row(f).verdict)
        assertNull(row(f).stalkerwareListAtUnix)
    }

    /** A comparison that stops in the middle keeps what it had and is taken up by the next pass. */
    @Test
    fun entries_not_answered_are_left_for_the_next_pass() {
        val f = file("a.zip")
        engine.entries["a.zip"] = listOf(hex(1))
        scan(f)
        install(5, hex(1))
        engine.answers = { answer -> answer.takeIf { engine.asked.size == 1 } }
        newList()
        assertEquals(FileVerdict.NO_MATCH, row(f).verdict)
        assertNull(row(f).stalkerwareListAtUnix)
        engine.answers = { it }
        newList()
        assertEquals(FileVerdict.RISK, row(f).verdict)
    }

    /** Compared by its own hash only, then analysed with no answer: it is asked for again, by its entries. */
    @Test
    fun a_file_analysed_after_its_own_hash_was_compared_is_asked_for_again() {
        val f = file("a.zip")
        engine.entries["a.zip"] = listOf(hex(1))
        engine.failing = "analyzer_error"
        scan(f)
        assertEquals(FileStatus.FAILED, row(f).status)
        install(5, hex(1))
        newList()
        assertEquals("its own hash is not there", listOf(listOf(sha(f))), engine.asked)
        engine.failing = null
        engine.answers = { null }
        version = 8
        scan(f)
        assertEquals(FileStatus.COMPLETE, row(f).status)
        assertNull(row(f).stalkerwareListAtUnix)
        engine.answers = { it }
        newList()
        assertEquals(FileVerdict.RISK, row(f).verdict)
        assertEquals(5L, row(f).stalkerwareListAtUnix)
        assertInPlace(f)
    }

    @Test
    fun a_file_that_could_not_be_analysed_and_is_in_the_list_is_partial() {
        val f = file("a.bin")
        engine.failing = "analyzer_error"
        scan(f)
        assertEquals(FileStatus.FAILED, row(f).status)
        install(5, sha(f))
        newList()
        assertEquals(FileVerdict.RISK, row(f).verdict)
        assertEquals(FileStatus.PARTIAL, row(f).status)
    }

    /** The row is of other bytes by the time that the list answers: what it said is not of them. */
    @Test
    fun an_answer_for_bytes_that_are_no_longer_there_is_dropped() {
        val old = file("old.bin")
        val listed = file("listed.bin")
        install(5, sha(old))
        scan(old)
        engine.listAt = null
        scan(listed)
        install(6, sha(listed))
        engine.answers = { answer ->
            for (f in listOf(old, listed)) change(f) { it.copy(sha256 = hex(9)) }
            answer
        }
        newList()
        assertEquals("not a match of the new bytes", FileVerdict.NO_MATCH, row(listed).verdict)
        assertEquals("nor withdrawn from them", FileVerdict.RISK, row(old).verdict)
        assertEquals(listOf(null, 5L), listOf(listed, old).map { row(it).stalkerwareListAtUnix })
        assertEquals(0, published.size)
    }

    /** Four archives whose entries are not stored, with a list that has never seen them. */
    private fun archivesToRead(): List<File> {
        val all = (1..4).map { file("a$it.zip") }
        all.forEach { engine.entries[it.name] = listOf(hex(1)) }
        all.forEach { scan(it) }
        rows.lists.clear()
        install(5)
        return all
    }

    @Test
    fun archives_are_not_read_on_after_three_deaths_of_the_analyzer() {
        archivesToRead()
        engine.failing = "analyzer_died"
        newList()
        assertEquals(3, engine.reads.size)
    }

    @Test
    fun archives_are_not_read_while_the_analyzer_is_away() {
        archivesToRead()
        engine.failing = "analyzer_unavailable"
        newList()
        assertEquals(1, engine.reads.size)
    }

    @Test
    fun a_new_download_goes_before_the_archives_that_are_left() {
        val archives = archivesToRead()
        engine.reads.clear()
        val scheduler = TestCoroutineScheduler()
        val drained = process(StandardTestDispatcher(scheduler))
        val first = file("first.bin")
        val later = file("later.bin")
        engine.onOpen = { if (it == archives[0].name) assertTrue(drained.offer(later.path)) }
        assertTrue(drained.offer(first.path))
        scheduler.advanceUntilIdle()
        assertEquals(listOf(first.name, archives[0].name, later.name), engine.reads)
    }

    // --- What an analysis keeps of the row before it ---

    private val embedded = FileFinding("embedded_apk", null)

    /** A row about the same bytes as any other of these. */
    private fun rowOf(
        verdict: FileVerdict,
        status: FileStatus,
        listAt: Long?,
        vararg findings: FileFinding,
    ) = storedRow("/a.docm", verdict, status).copy(findings = findings.toList(), stalkerwareListAtUnix = listAt)

    @Test
    fun a_withdrawn_match_does_not_come_back_with_another_risk() {
        val before = rowOf(FileVerdict.RISK, FileStatus.COMPLETE, 5, embedded, FileFinding(LISTED, null))
        val now = rowOf(FileVerdict.NO_MATCH, FileStatus.PARTIAL, 6)
        val row = FileScanRules.carried(before, now)
        assertEquals("the risk of its own stays", listOf(embedded), row.findings)
        assertEquals(FileVerdict.RISK, row.verdict)
        assertEquals(6L, row.stalkerwareListAtUnix)
    }

    @Test
    fun an_older_list_does_not_withdraw_the_match_of_a_newer_one() {
        val before = rowOf(FileVerdict.RISK, FileStatus.COMPLETE, 5, FileFinding(LISTED, null))
        for ((asked, kept) in listOf(4L to true, 5L to false, 6L to false)) {
            val row = FileScanRules.carried(before, rowOf(FileVerdict.NO_MATCH, FileStatus.COMPLETE, asked))
            assertEquals("$asked", if (kept) FileVerdict.RISK else FileVerdict.NO_MATCH, row.verdict)
            assertEquals("$asked", kept, row.findings.any(::isListed))
            assertEquals("$asked", if (kept) 5L else asked, row.stalkerwareListAtUnix)
        }
    }

    private companion object {
        const val LISTED = "stalkerware_list_match"
        const val NOW = 1_790_000_000_000L

        fun hex(i: Int): String = "%064x".format(i)
    }
}
