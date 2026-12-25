// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.core.ENGINE_ANALYZER_VERSION
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.READ_EMPTY
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.FileTexts
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest

/**
 * Director decisions-7 §42.1 (P-1, Invariant 1). **Rule A, the floor:** a read of 0 bytes never gives «Sin
 * coincidencias», in any process, by any path: where §33.2's step 1 does not apply it is the neutral row (no match,
 * partial, the declared limit `read_empty` alone), whatever the gate knows. **Rule B:** an empty read never improves
 * a row that is failed, unscanned or bad news. The real [FileScanQueue] over real files, each gate a «process» of its
 * own: a new [LookGate] is what a restart leaves.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class EmptyReadFloorTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var root: File
    private val results = FakeFileScanDao(Cutter())
    private val restored = FakeRestoredFileDao(Cutter())
    private val opened = mutableListOf<OpenedFile>()
    private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()

    /** Every alert the queue asked for. */
    private val alerted = mutableListOf<String>()

    /** Every file the engine hashed, by name: a read. */
    private val hashed = mutableListOf<String>()

    private var version = VERSION

    /** The wall time this boot started at, as the queue is told (null: unknown). */
    private var bootedAt: Long? = null

    /** What the analyzer answers: null, an analysis; else that failure (`analyzer_unavailable`, `analyzer_died`). */
    private var failure: String? = null

    /** Runs inside each analysis, with the file: a writer at work while it is read. */
    private var duringAnalysis: ((File) -> Unit)? = null

    @Before
    fun setUp() {
        root = tmp.newFolder("storage")
    }

    @After
    fun closeAll() = opened.forEach { it.close() }

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile {
                val f = source.file
                val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
                pathOf[pfd] = f
                return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), f.name, null).also { opened += it }
            }

            override fun identity(file: OpenedFile): FileIdentity? =
                FakeQuarantineFs.identityOf(
                    pathOf.getValue(file.pfd),
                )

            override suspend fun hash(file: OpenedFile): FileHash {
                val f = pathOf.getValue(file.pfd)
                hashed += f.name
                val bytes = f.readBytes()
                val hex = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                return FileHash(true, hex, bytes.size.toLong(), null, false, 0, true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                duringAnalysis?.invoke(pathOf.getValue(file.pfd))
                val analysis = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
                return FileScanOutcome(hash, analysis.takeIf { failure == null }, failure, emptyList(), null)
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean> = sha256s.map { false }
        }

    private val settings = MutableStateFlow(Settings(filesEnabled = true))

    private val repository =
        object : SettingsRepository {
            override val settings: Flow<Settings> = this@EmptyReadFloorTest.settings

            override suspend fun update(transform: (Settings) -> Settings) {
                this@EmptyReadFloorTest.settings.value = transform(this@EmptyReadFloorTest.settings.value)
            }
        }

    /** A process's gate: what it heard is in memory only, so a new one has heard nothing. */
    private fun process() = LookGate(xMs = 3_000, elapsedMs = { 0L }, wallMs = { NOW }, folderMtimeMs = { 0L })

    private fun queue(gate: LookGate): FileScanQueue {
        val cutter = Cutter()
        val quarantine =
            Quarantine(
                dir = File(tmp.root, "nobackup/quarantine"),
                dao = FakeQuarantineDao(cutter),
                restored = restored,
                fs = FakeQuarantineFs(cutter),
                results = results,
                sharedRoots = { listOf(root) },
                notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
                saveAsUnsettled = { false },
                clock = { NOW },
                ids = { "id" },
                restoredSuffix = { "restaurado" },
            )
        return FileScanQueue(
            engine = engine,
            results = results,
            quarantine = quarantine,
            restored = restored,
            alerts = { row, _ -> Published.POSTED.also { alerted += row?.path.orEmpty() } },
            settings = repository,
            access = StorageAccess { true },
            hashesListAt = { LIST_AT },
            analyzerVersion = { version },
            clock = { NOW },
            emulated = { true },
            written = gate::mayHaveBeenWritten,
            looked = gate::read,
            firstLook = gate.arrivals::firstLook,
            vouched = gate::vouchesNew,
            bootedAtMs = { bootedAt },
        )
    }

    private fun scan(
        gate: LookGate,
        f: File,
    ) = runBlocking { queue(gate).scanPaths(listOf(f.path), ScanCause.WATCH) }

    private fun empty(name: String): File =
        File(root, "Download/$name")
            .apply { parentFile!!.mkdirs() }
            .apply { createNewFile() }

    private fun row(f: File): FileScanResultEntity = results.rows.value.getValue(f.path)

    /** The neutral row of §42.1: «Leído vacío» (§43.4), a declared limit, never a positive. */
    private fun assertNeutral(f: File) {
        val row = row(f)
        assertEquals(FileVerdict.NO_MATCH, row.verdict)
        assertEquals("never complete", FileStatus.PARTIAL, row.status)
        assertEquals(listOf(READ_EMPTY), row.issues)
        assertTrue("a declared limit: it does not hold the module", FileLimits.declaredOnly(row.issues))
        assertFalse("it backs no positive", FileLimits.backsPositive(row))
        assertTrue("a read of 0 bytes and nothing else", FileLimits.readEmpty(row))
        // Decisions-7 §43.4 (D-4): its own title, never «Análisis parcial» nor «Sin coincidencias».
        val title = FileTexts.verdictTitle(row.verdict, row.status, FileLimits.readEmpty(row))
        assertEquals(R.string.files_verdict_read_empty, title)
        assertEquals(
            "its note is what was read, never the «Sin coincidencias» note",
            R.string.files_issue_read_empty,
            FileTexts.verdictNote(row.verdict, row.status, readEmpty = true),
        )
        assertEquals(R.string.files_issue_read_empty, FileTexts.issueText(row.issues.single()))
        assertFalse(FileTexts.pendingAgain(row, version))
        assertNull("it merits no alert", FileAlertKind.of(row))
    }

    // ---- Rule A ----

    @Test
    fun a_zero_byte_read_nobody_heard_is_the_neutral_row_never_complete_and_raises_no_alert() {
        val f = empty("silent.bin")

        scan(process(), f)

        assertNeutral(f)
        assertEquals("no alert", emptyList<String>(), alerted)
    }

    @Test
    fun a_name_the_gate_vouches_unwritten_read_empty_is_the_neutral_row() {
        val f = empty("created-and-closed.bin")
        val gate = process()
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.event(f.path, LookGate.Seen.CLOSED)
        assertFalse("the gate vouches it unwritten", gate.mayHaveBeenWritten(f.path))

        scan(gate, f)

        assertNeutral(f)
    }

    @Test
    fun the_neutral_row_is_settled_by_a_read_with_bytes() {
        val f = empty("later.bin")
        val gate = process()
        scan(gate, f)
        assertNeutral(f)

        f.writeText("payload")
        scan(gate, f)

        assertEquals(FileStatus.COMPLETE, row(f).status)
        assertEquals(FileVerdict.NO_MATCH, row(f).verdict)
        assertEquals(emptyList<String>(), row(f).issues)
    }

    @Test
    fun a_complete_row_whose_file_is_later_read_empty_and_unheard_becomes_the_neutral_row() {
        val f = empty("truncated.bin").apply { writeText("payload") }
        scan(process(), f)
        assertEquals(FileStatus.COMPLETE, row(f).status)

        f.writeBytes(ByteArray(0))
        scan(process(), f)

        assertNeutral(f)
    }

    // ---- Rule B ----

    /** P-1 as the run showed it: step 1's failure row, the process restarts, the file still reads empty. */
    @Test
    fun a_failure_row_then_a_new_process_and_zero_bytes_is_still_the_failure_row_then_bytes_are_analysed() {
        val f = empty("f-00050.txt")
        val first = process()
        first.event(f.path, LookGate.Seen.CREATED)
        first.event(f.path, LookGate.Seen.MODIFIED)
        scan(first, f)
        assertEquals(FileStatus.FAILED, row(f).status)

        // A new process: its gate heard nothing of this name.
        val second = process()
        assertFalse(second.mayHaveBeenWritten(f.path))
        scan(second, f)
        scan(second, f)

        assertEquals(FileStatus.FAILED, row(f).status)
        assertEquals(FileVerdict.UNSCANNED, row(f).verdict)
        assertEquals(listOf(FileScanRules.NOT_READ), row(f).issues)
        assertNull(row(f).sha256)

        // Android hands it over whole: a read with bytes settles it.
        f.writeText("the 32 bytes that were on the disk")
        scan(second, f)

        assertEquals(FileStatus.COMPLETE, row(f).status)
        assertEquals(FileVerdict.NO_MATCH, row(f).verdict)
        assertEquals(f.length(), row(f).size)
    }

    private fun stored(
        f: File,
        verdict: FileVerdict,
        status: FileStatus,
        issues: List<String> = emptyList(),
        findings: List<FileFinding> = emptyList(),
    ): FileScanResultEntity {
        val row =
            FileScanResultEntity(
                path = f.path,
                size = 7,
                mtimeMs = 1,
                sha256 = "ab".repeat(32),
                verdict = verdict,
                status = status,
                findings = findings,
                issues = issues,
                entries = 0,
                analyzerVersion = version,
                hashesListAtUnix = LIST_AT,
                scannedAtMs = NOW,
                moveFailure = null,
                alertedKind = null,
            )
        runBlocking { results.upsert(row) }
        return row
    }

    @Test
    fun an_empty_read_never_replaces_bad_news_an_unscanned_row_or_a_failure() {
        val risk = listOf(FileFinding("office_macro", null))
        val rows =
            listOf(
                stored(empty("risk.doc"), FileVerdict.RISK, FileStatus.COMPLETE, findings = risk),
                stored(empty("known.bin"), FileVerdict.KNOWN_MALWARE, FileStatus.COMPLETE)
                    .copy(moveFailure = MoveFailure.OTHER, shortReads = FileScanRules.MOVE_RETRIES + 1)
                    .also { runBlocking { results.upsert(it) } },
                stored(empty("cut.bin"), FileVerdict.UNSCANNED, FileStatus.HASHED),
                stored(empty("died.bin"), FileVerdict.UNSCANNED, FileStatus.FAILED, listOf("analyzer_died")),
                stored(empty("limit.zip"), FileVerdict.NO_MATCH, FileStatus.PARTIAL, listOf("time_limit")),
                stored(empty("unknown.zip"), FileVerdict.NO_MATCH, FileStatus.PARTIAL, listOf("a_code_not_known")),
            )

        for (before in rows) {
            scan(process(), File(before.path))

            assertEquals(before.path, before, results.rows.value[before.path])
        }
        assertEquals("no alert", emptyList<String>(), alerted)
    }

    // ---- §43.2: Rule B restated. A kept row with no bad news yields in three cases, and only these ----

    /** The row of step 1 for [f]: a `MODIFY` heard by [gate] and a read of 0 bytes. */
    private fun failureRow(
        gate: LookGate,
        f: File,
    ) {
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.event(f.path, LookGate.Seen.MODIFIED)
        scan(gate, f)
        assertEquals(FileStatus.FAILED, row(f).status)
        assertEquals(listOf(FileScanRules.NOT_READ), row(f).issues)
    }

    /** Case 1 (review I-1, probe 1): an empty file touched while it is scanned, no earlier row. */
    @Test
    fun an_empty_file_touched_while_it_is_scanned_ends_as_the_neutral_row() {
        val f = empty("touched.bin")
        var touches = 0
        duringAnalysis = { if (touches++ == 0) assertTrue(it.setLastModified(it.lastModified() + TEN_S)) }

        scan(process(), f)

        assertEquals("read twice", 2, hashed.size)
        assertNeutral(f)
    }

    /** Case 1 (review I-1, probe 2): the analyzer away on an empty file leaves a cut row; the next read ends it. */
    @Test
    fun an_empty_file_read_while_the_analyzer_is_away_is_the_neutral_row_once_it_is_back() {
        val f = empty("paused.bin")
        val gate = process()
        failure = "analyzer_unavailable"
        scan(gate, f)
        assertEquals(FileStatus.HASHED, row(f).status)
        assertEquals(EMPTY_SHA, row(f).sha256)

        failure = null
        scan(gate, f)

        assertNeutral(f)
    }

    /** Case 1 (review I-1): the analyzer died on an empty file; the next pass ends it. */
    @Test
    fun an_empty_file_the_analyzer_died_on_is_the_neutral_row_at_the_next_pass() {
        val f = empty("died-on.bin")
        failure = "analyzer_died"
        scan(process(), f)
        assertEquals(FileStatus.FAILED, row(f).status)
        assertEquals(EMPTY_SHA, row(f).sha256)

        failure = null
        scan(process(), f)

        assertNeutral(f)
    }

    /** Case 2 (review I-2): step 1's row, the file deleted, a new empty file created and closed, all heard. */
    @Test
    fun a_failure_row_then_a_new_empty_file_whose_create_the_gate_heard_is_the_neutral_row() {
        val f = empty("lock")
        val gate = process()
        failureRow(gate, f)
        assertTrue(f.delete())
        gate.event(f.path, LookGate.Seen.ENDED)
        assertTrue(f.createNewFile())
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.event(f.path, LookGate.Seen.CLOSED)

        scan(gate, f)

        assertNeutral(f)
    }

    /** Case 2 holds for both tries of one scan: the new file is touched while it is read. */
    @Test
    fun a_vouched_new_empty_file_touched_while_it_is_scanned_is_still_the_neutral_row() {
        val f = empty("lock-touched")
        val gate = process()
        failureRow(gate, f)
        gate.event(f.path, LookGate.Seen.ENDED)
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.event(f.path, LookGate.Seen.CLOSED)
        var touches = 0
        duringAnalysis = { if (touches++ == 0) assertTrue(it.setLastModified(it.lastModified() + TEN_S)) }
        hashed.clear()

        scan(gate, f)

        assertEquals("read twice", 2, hashed.size)
        assertNeutral(f)
    }

    /** Case 2, held open: a `CREATE` heard and nothing since (a full pass looks such a name up once). */
    @Test
    fun a_failure_row_then_a_create_heard_and_nothing_since_is_the_neutral_row() {
        val f = empty("open.bin")
        val gate = process()
        failureRow(gate, f)
        gate.event(f.path, LookGate.Seen.ENDED)
        gate.event(f.path, LookGate.Seen.CREATED)

        scan(gate, f)

        assertNeutral(f)
    }

    /** Case 2 needs the gate's word: a gap, a doubted name or a move in takes it away, and the row stays. */
    @Test
    fun a_failure_row_stays_when_the_gate_cannot_vouch_the_new_file() {
        val gap = empty("gap.bin")
        val doubted = empty("doubted.bin")
        val movedIn = empty("moved-in.bin")
        val unheard = empty("unheard.bin")
        val gate = process()
        listOf(gap, doubted, movedIn, unheard).forEach { failureRow(gate, it) }
        listOf(gap, doubted, movedIn, unheard).forEach { gate.event(it.path, LookGate.Seen.ENDED) }
        gate.event(gap.path, LookGate.Seen.CREATED)
        gate.gapAll()
        gate.event(gap.path, LookGate.Seen.CLOSED)
        gate.event(doubted.path, LookGate.Seen.CREATED)
        gate.event(doubted.path, LookGate.Seen.CLOSED)
        gate.arrivals.doubt(doubted.path)
        gate.event(movedIn.path, LookGate.Seen.MOVED_IN)

        for (f in listOf(gap, doubted, movedIn, unheard)) {
            scan(gate, f)

            assertEquals(f.name, FileStatus.FAILED, row(f).status)
            assertEquals(f.name, listOf(FileScanRules.NOT_READ), row(f).issues)
        }
    }

    /**
     * Re-review m-2 of §43: «no gap» holds after the close too. A gap that comes once the new file is closed (a kernel
     * overflow before the close's look), everywhere or under its folder, may have lost a `MODIFY`: the row stays.
     */
    @Test
    fun a_failure_row_stays_when_a_gap_comes_after_the_new_files_close() {
        val all = empty("gap-all.bin")
        val under = File(root, "Music/gap-under.bin").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        val everywhere = process()
        val inFolder = process()
        failureRow(everywhere, all)
        failureRow(inFolder, under)
        for ((gate, f) in listOf(everywhere to all, inFolder to under)) {
            gate.event(f.path, LookGate.Seen.ENDED)
            gate.event(f.path, LookGate.Seen.CREATED)
            gate.event(f.path, LookGate.Seen.CLOSED)
        }
        everywhere.gapAll()
        inFolder.gapUnder(under.parentFile!!)

        for ((gate, f) in listOf(everywhere to all, inFolder to under)) {
            scan(gate, f)

            assertEquals(f.name, FileStatus.FAILED, row(f).status)
            assertEquals(f.name, listOf(FileScanRules.NOT_READ), row(f).issues)
        }
    }

    /**
     * Re-review m-4 of §43 (probe S): a name the 15-minute check settled after a gap is unwritten again, but the gate
     * does not vouch it new: a `MODIFY` may have been lost in the gap. The row stays, until a new `CREATE` is heard.
     */
    @Test
    fun a_name_settled_after_a_gap_is_not_vouched_until_a_new_create_is_heard() {
        val f = empty("settled.bin")
        val gate = process()
        failureRow(gate, f)
        gate.event(f.path, LookGate.Seen.ENDED)
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.gapAll()
        gate.settle(f.path, 0L)
        assertTrue("read empty: unwritten again", gate.unwritten(f.path))
        assertFalse(gate.vouchesNew(f.path))
        gate.event(f.path, LookGate.Seen.CLOSED)
        assertFalse("closed, still not vouched", gate.vouchesNew(f.path))

        scan(gate, f)

        assertEquals(FileStatus.FAILED, row(f).status)
        assertEquals(listOf(FileScanRules.NOT_READ), row(f).issues)

        gate.event(f.path, LookGate.Seen.ENDED)
        gate.event(f.path, LookGate.Seen.CREATED)
        gate.event(f.path, LookGate.Seen.CLOSED)
        scan(gate, f)

        assertNeutral(f)
    }

    /** Cases 2 and 3: the gate forgot the `CREATE` (a new process) ⇒ kept; then a new boot ⇒ the neutral row. */
    @Test
    fun a_failure_row_is_kept_once_the_gate_forgot_the_create_and_yields_after_a_new_boot() {
        val f = empty("lock-2")
        val first = process()
        failureRow(first, f)
        first.event(f.path, LookGate.Seen.ENDED)
        first.event(f.path, LookGate.Seen.CREATED)
        first.event(f.path, LookGate.Seen.CLOSED)

        // A new process: the CREATE is forgotten. The boot is the one the row was stored in.
        val second = process()
        bootedAt = NOW - TEN_S
        scan(second, f)
        assertEquals(FileStatus.FAILED, row(f).status)
        // A boot of unknown time vouches nothing either.
        bootedAt = null
        scan(second, f)
        assertEquals(FileStatus.FAILED, row(f).status)

        // The phone restarted: the row is from before this boot.
        bootedAt = NOW + TEN_S
        scan(process(), f)

        assertNeutral(f)
    }

    /** Case 3 for every row with no bad news that an empty read otherwise keeps. */
    @Test
    fun a_cut_a_failed_or_a_held_row_stored_before_this_boot_yields_to_an_empty_read() {
        val rows =
            listOf(
                stored(empty("cut.bin"), FileVerdict.UNSCANNED, FileStatus.HASHED),
                stored(empty("died.bin"), FileVerdict.UNSCANNED, FileStatus.FAILED, listOf("analyzer_died")),
                stored(empty("limit.zip"), FileVerdict.NO_MATCH, FileStatus.PARTIAL, listOf("time_limit")),
            )
        bootedAt = NOW + TEN_S

        for (before in rows) {
            val f = File(before.path)
            scan(process(), f)

            assertNeutral(f)
        }
    }

    /** Bad news always stays: with the empty hash (1), with the gate's word (2), from before this boot (3). */
    @Test
    fun bad_news_stays_in_all_three_cases() {
        val risk = listOf(FileFinding("double_extension", null))
        val gate = process()
        val emptyHash =
            stored(empty("a.pdf.exe"), FileVerdict.RISK, FileStatus.PARTIAL, listOf(READ_EMPTY), risk)
                .copy(sha256 = EMPTY_SHA, size = 0)
                .also { runBlocking { results.upsert(it) } }
        val vouched = stored(empty("vouched.doc"), FileVerdict.RISK, FileStatus.COMPLETE, findings = risk)
        gate.event(vouched.path, LookGate.Seen.CREATED)
        gate.event(vouched.path, LookGate.Seen.CLOSED)
        val known =
            stored(empty("known.bin"), FileVerdict.KNOWN_MALWARE, FileStatus.COMPLETE)
                .copy(moveFailure = MoveFailure.OTHER, shortReads = FileScanRules.MOVE_RETRIES + 1)
                .also { runBlocking { results.upsert(it) } }
        bootedAt = NOW + TEN_S

        for (before in listOf(emptyHash, vouched, known)) {
            scan(gate, File(before.path))

            assertEquals(before.path, before.verdict, results.rows.value[before.path]?.verdict)
            assertEquals(before.path, before.findings, results.rows.value[before.path]?.findings)
        }
    }

    /** Review m-1: each empty read Rule B keeps step 1's row at is counted, so its own retries stay bounded. */
    @Test
    fun each_kept_empty_read_of_step_ones_row_is_counted_as_one_more_short_read() {
        val f = empty("counted.txt")
        failureRow(process(), f)
        assertEquals(1, row(f).shortReads)

        val second = process()
        scan(second, f)
        assertEquals(2, row(f).shortReads)
        scan(second, f)

        assertEquals(3, row(f).shortReads)
        assertEquals(FileStatus.FAILED, row(f).status)
    }

    /**
     * Review m-2: the row judged is the one stored now, not only the one read before the scan. A file with bytes on
     * the first try, emptied while it is analysed: the second try reads 0 bytes, and the cut row of the first try (the
     * hash of its bytes) knows more than that read; it stays, to be read again.
     */
    @Test
    fun a_file_emptied_while_it_is_scanned_keeps_the_cut_row_of_the_bytes_it_had() {
        val f = empty("emptied.bin").apply { writeText("payload") }
        var runs = 0
        duringAnalysis = { if (runs++ == 0) it.writeBytes(ByteArray(0)) }

        scan(process(), f)

        assertEquals("read twice", 2, hashed.size)
        assertEquals(FileStatus.HASHED, row(f).status)
        assertNotEquals(EMPTY_SHA, row(f).sha256)
        assertEquals(7L, row(f).size)
    }

    /**
     * Re-review m-1 of §43 (probe O): the gate's word «a new file, never written» ends at a read with bytes. A name
     * whose `CREATE` was heard and nothing since (`opened`) holds 7 bytes; the first try reads them, the file is
     * emptied while it is analysed, and the second try reads 0 bytes: the cut row of the bytes stays.
     */
    @Test
    fun a_name_whose_create_was_heard_read_with_bytes_then_emptied_keeps_the_cut_row_of_its_bytes() {
        val f = empty("opened-bytes.bin").apply { writeText("payload") }
        val gate = process()
        gate.event(f.path, LookGate.Seen.CREATED)
        var runs = 0
        duringAnalysis = { if (runs++ == 0) it.writeBytes(ByteArray(0)) }

        scan(gate, f)

        assertEquals("read twice", 2, hashed.size)
        assertEquals(FileStatus.HASHED, row(f).status)
        assertNotEquals(EMPTY_SHA, row(f).sha256)
        assertEquals(7L, row(f).size)
        assertFalse("bytes were read: no longer vouched new", gate.vouchesNew(f.path))
    }

    /**
     * Review m-3: an empty file unsteady on both tries keeps the final row of the same (empty) content, also a
     * «complete, size 0» one of the version before the floor. It keeps that version, so it is never a positive: it
     * waits for a read («pendiente») and is not skipped.
     */
    @Test
    fun an_old_complete_size_zero_row_kept_by_an_unsteady_read_is_still_pending_never_a_positive() {
        val f = empty("unsteady.bin")
        stored(f, FileVerdict.NO_MATCH, FileStatus.COMPLETE)
            .copy(sha256 = EMPTY_SHA, size = 0, analyzerVersion = VERSION_BEFORE_THE_FLOOR)
            .also { runBlocking { results.upsert(it) } }
        version = ENGINE_ANALYZER_VERSION
        var touches = 0L
        duringAnalysis = { assertTrue(it.setLastModified(it.lastModified() + TEN_S * ++touches)) }

        scan(process(), f)

        assertEquals("read twice", 2, hashed.size)
        assertEquals(VERSION_BEFORE_THE_FLOOR, row(f).analyzerVersion)
        assertTrue("it waits for a read, never «Sin coincidencias»", FileTexts.pendingAgain(row(f), version))
        assertFalse("never skipped", row(f).skippable)
    }

    /**
     * Re-review m-3 of §43 (`keptFinal`): a final row of an earlier boot, kept by an unsteady read of the same bytes in
     * this boot, is stamped by that read. Its content was read in this boot, so a later empty read in this boot (a
     * stale view of the mount) does not find it «stored before this boot»: the row stays.
     */
    @Test
    fun a_final_row_kept_by_an_unsteady_read_in_this_boot_is_not_from_before_this_boot() {
        val f = empty("kept.zip").apply { writeText("payload") }
        val sha = MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
        val before =
            stored(f, FileVerdict.NO_MATCH, FileStatus.PARTIAL, listOf("time_limit"))
                .copy(sha256 = sha, scannedAtMs = NOW - 2 * TEN_S)
                .also { runBlocking { results.upsert(it) } }
        bootedAt = NOW - TEN_S
        var touches = 0L
        duringAnalysis = { assertTrue(it.setLastModified(it.lastModified() + TEN_S * ++touches)) }
        scan(process(), f)
        assertEquals("read twice", 2, hashed.size)
        assertEquals("the same row, kept", before.issues, row(f).issues)
        assertEquals("stamped by this boot's read", NOW, row(f).scannedAtMs)

        duringAnalysis = null
        f.writeBytes(ByteArray(0))
        scan(process(), f)

        assertEquals(FileStatus.PARTIAL, row(f).status)
        assertEquals(listOf("time_limit"), row(f).issues)
        assertEquals(sha, row(f).sha256)
    }

    /** Case 3's clock: this boot started the time since boot ago; a time since boot that is none is unknown. */
    @Test
    fun the_boot_time_is_the_wall_clock_less_the_time_since_boot() {
        assertEquals(NOW - TEN_S, BootTime.wallMs(NOW, TEN_S))
        assertNull(BootTime.wallMs(NOW, -1))
        val row = stored(empty("clock.bin"), FileVerdict.UNSCANNED, FileStatus.HASHED)
        assertFalse(FileScanRules.yieldsToEmptyRead(row, EMPTY_SHA, vouchedNew = false, bootedAtMs = null))
        assertFalse("stored at the boot's own instant", FileScanRules.yieldsToEmptyRead(row, EMPTY_SHA, false, NOW))
        assertTrue(FileScanRules.yieldsToEmptyRead(row, EMPTY_SHA, false, NOW + 1))
    }

    // ---- The version bump ----

    /** A row an older analyzer stored «complete» for a file read empty (P-1's residue on a phone) is read again. */
    @Test
    fun a_complete_size_zero_row_of_the_version_before_the_floor_is_read_again() {
        val f = empty("old-clean.bin")
        // The row as the analyzer before the floor wrote it: complete, size 0, the file's own identity, skippable.
        val gate = process()
        val id = FakeQuarantineFs.identityOf(f)!!
        val old =
            stored(f, FileVerdict.NO_MATCH, FileStatus.COMPLETE).copy(
                sha256 = EMPTY_SHA,
                size = 0,
                mtimeMs = id.mtimeMs,
                dev = id.dev,
                ino = id.ino,
                mtimeNs = id.mtimeNs,
                ctimeNs = id.ctimeNs,
                skippable = true,
                analyzerVersion = VERSION_BEFORE_THE_FLOOR,
            )
        runBlocking { results.upsert(old) }
        version = ENGINE_ANALYZER_VERSION

        scan(gate, f)

        assertEquals("read again", listOf(f.name), hashed)
        assertNeutral(f)
    }

    /** At one version the neutral row of an unchanged file is not read again at every pass. */
    @Test
    fun the_neutral_row_of_an_unchanged_file_is_not_read_again() {
        val f = empty("still-empty.bin")
        val gate = process()
        scan(gate, f)
        assertNeutral(f)
        // Read outside the racy window (the file's ctime is the test's own «now»): the row may be skipped.
        runBlocking { results.upsert(row(f).copy(skippable = true)) }
        hashed.clear()

        scan(gate, f)

        assertEquals("unchanged: not read again", emptyList<String>(), hashed)
        assertNeutral(f)
    }

    private companion object {
        const val NOW = 1_000_000L
        const val TEN_S = 10_000L
        const val LIST_AT = 900L
        const val VERSION = 7

        /** `ANALYZER_VERSION` of the engine that stored «complete, size 0» (decisions-7 §42.1). */
        const val VERSION_BEFORE_THE_FLOOR = 3
        const val EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
}
