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
                FakeQuarantineFs.identityOf(pathOf.getValue(file.pfd))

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
                val analysis = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
                return FileScanOutcome(hash, analysis, null, emptyList(), null)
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
        )
    }

    private fun scan(
        gate: LookGate,
        f: File,
    ) = runBlocking { queue(gate).scanPaths(listOf(f.path), ScanCause.WATCH) }

    private fun empty(name: String): File =
        File(root, "Download/$name").apply { parentFile!!.mkdirs() }.apply { createNewFile() }

    private fun row(f: File): FileScanResultEntity = results.rows.value.getValue(f.path)

    /** The neutral row of §42.1: listed as «Análisis parcial», a declared limit, never a positive. */
    private fun assertNeutral(f: File) {
        val row = row(f)
        assertEquals(FileVerdict.NO_MATCH, row.verdict)
        assertEquals("never complete", FileStatus.PARTIAL, row.status)
        assertEquals(listOf(READ_EMPTY), row.issues)
        assertTrue("a declared limit: it does not hold the module", FileLimits.declaredOnly(row.issues))
        assertFalse("it backs no positive", FileLimits.backsPositive(row))
        assertNotEquals(R.string.files_verdict_no_match, FileTexts.verdictTitle(row.verdict, row.status))
        assertEquals(R.string.files_verdict_partial, FileTexts.verdictTitle(row.verdict, row.status))
        assertNull("no «Sin coincidencias» note", FileTexts.verdictNote(row.verdict, row.status))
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
        const val LIST_AT = 900L
        const val VERSION = 7

        /** `ANALYZER_VERSION` of the engine that stored «complete, size 0» (decisions-7 §42.1). */
        const val VERSION_BEFORE_THE_FLOOR = 3
        const val EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
}
