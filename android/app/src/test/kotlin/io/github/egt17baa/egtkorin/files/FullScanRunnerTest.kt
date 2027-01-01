// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.HASH_ONLY_FORMAT
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.READ_EMPTY
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.FilesGap
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.filesModule
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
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
import java.util.Collections
import kotlin.coroutines.cancellation.CancellationException

/**
 * The full file scan (spec Plan 5b §5.5; Task 20): [FullScanRunner] over real folders, the real [FileScanQueue] with
 * a double of the engine (the real SHA-256; an analysis that finds a risk in a file named `risky*`), in-memory tables
 * and an in-memory cursor.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One test per rule of the full scan, with their doubles.
class FullScanRunnerTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val names = FakeByteNames()

    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private lateinit var root: File
    private lateinit var results: FakeFileScanDao
    private lateinit var engine: Engine
    private val cursor = MemoryCursor()
    private val settings = MutableStateFlow(Settings(filesEnabled = true))

    @Volatile private var granted = true
    private var now = NOW

    /** The analyzer's version now; null: unreadable. */
    private var version: Int? = VERSION

    /** Files the engine cannot open (a residual kind). */
    private val unopenable = mutableSetOf<String>()

    /** The roots of the walk now (a volume away is not one). */
    private var roots: () -> List<File> = { listOf(root) }

    @Before
    fun setUp() {
        root = tmp.newFolder("storage")
        results = FakeFileScanDao(Cutter())
        engine = Engine()
    }

    @After
    fun closeAll() = engine.closeAll()

    // --- Doubles ---

    private fun sha(f: File): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(f.readBytes())
        return digest.joinToString("") { "%02x".format(it) }
    }

    private inner class Engine : FileScanEngine {
        /** The files, by name, whose hash is in the list of known malware. */
        val known = mutableSetOf<String>()

        val analysed: MutableList<String> = Collections.synchronizedList(mutableListOf())

        /** Runs inside [analyze], by file name. */
        val during = mutableMapOf<String, () -> Unit>()

        /** Milliseconds each analysis takes on the test clock. */
        var tookMs = 0L
        private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()
        private val open = mutableListOf<OpenedFile>()

        /** Every open, by name (an empty-open name is read once per pass). */
        val opened: MutableList<String> = Collections.synchronizedList(mutableListOf())

        override suspend fun open(source: FileSource.Path): OpenedFile {
            val f = source.file
            opened += f.name
            if (!f.isFile || f.name in unopenable) throw FileNotFoundException(f.path)
            val pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
            pathOf[pfd] = f
            return OpenedFile(pfd, FakeQuarantineFs.identityOf(f), f.name, null).also { open += it }
        }

        override fun identity(file: OpenedFile): FileIdentity? = FakeQuarantineFs.identityOf(pathOf.getValue(file.pfd))

        /** Every file hashed (off an emulated volume, each file a pass reaches). */
        val hashed: MutableList<String> = Collections.synchronizedList(mutableListOf())

        override suspend fun hash(file: OpenedFile): FileHash {
            val f = pathOf.getValue(file.pfd)
            hashed += f.name
            return FileHash(true, sha(f), f.length(), null, f.name in known, 0, true)
        }

        override suspend fun analyze(
            file: OpenedFile,
            hash: FileHash,
        ): FileScanOutcome {
            analysed += pathOf.getValue(file.pfd).path.removePrefix(root.path + "/")
            now += tookMs
            during[file.displayName]?.invoke()
            val findings = if (file.displayName.startsWith("risky")) listOf(MACRO) else emptyList()
            val analysis = ParsedAnalysis("other", findings, emptyList(), null, emptyList())
            return FileScanOutcome(hash, analysis, null, emptyList(), null)
        }

        override suspend fun knownHashes(sha256s: List<String>): List<Boolean> = sha256s.map { false }

        fun closeAll() = open.forEach { it.close() }
    }

    private class MemoryCursor : FullScanCursorStore {
        @Volatile var value = FullScanCursor()
        val writes: MutableList<FullScanCursor> = Collections.synchronizedList(mutableListOf())

        override suspend fun read() = value

        override suspend fun write(c: FullScanCursor) {
            value = c
            writes += c
        }
    }

    private val settingsRepo =
        object : SettingsRepository {
            override val settings: Flow<Settings> = this@FullScanRunnerTest.settings

            override suspend fun update(transform: (Settings) -> Settings) {
                this@FullScanRunnerTest.settings.value = transform(this@FullScanRunnerTest.settings.value)
            }
        }

    private val restored = FakeRestoredFileDao(Cutter())
    private val held = FakeQuarantineDao(Cutter())

    private fun queue(): FileScanQueue {
        val cutter = Cutter()
        return FileScanQueue(
            engine = engine,
            results = results,
            quarantine =
                Quarantine(
                    dir = File(tmp.root, "nobackup/quarantine"),
                    dao = held,
                    restored = restored,
                    fs = FakeQuarantineFs(cutter),
                    results = results,
                    sharedRoots = { listOf(root) },
                    access = StorageAccess { true },
                    notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
                    saveAsUnsettled = { false },
                    clock = { now },
                    ids = { "moved" },
                    restoredSuffix = { "restaurado" },
                ),
            restored = restored,
            alerts = { _, _ -> Published.POSTED },
            settings = settingsRepo,
            access = StorageAccess { granted },
            hashesListAt = { LIST_AT },
            analyzerVersion = { checkNotNull(version) { "no version" } },
            clock = { now },
            stamp = FakeQuarantineFs::identityOf,
        )
    }

    /**
     * The three readers whose list of names forgets a row, as the app makes them: a folder that failed half way was
     * not read, or a danger that is still there would leave the screen.
     */
    @Test
    fun a_list_cut_half_way_is_no_list_for_those_who_forget_rows() {
        val runner = FullScanRunner(walker(), queue(), results, restored, StorageAccess { true }, cursor, { now })
        val recovery = RecoveryScan({ emptyList() }, results, restored, FileOffers { true }, StorageAccess { true })
        val folder = tmp.newFolder("read").also { File(it, "a").writeText("a") }
        for (reader in listOf(queue(), recovery, runner)) {
            val field = reader.javaClass.getDeclaredField("listDir").apply { isAccessible = true }

            @Suppress("UNCHECKED_CAST") // Its type in the three.
            val names = field.get(reader) as (File) -> List<String>?
            assertEquals(listOf("a"), names(folder))
            assertNull(reader.javaClass.simpleName, names(CutFolder("a")))
        }
        assertNull(FullScanWalker.boundedList(CutFolder("a"), 2))
    }

    private fun runner(
        walker: FullScanWalker = walker(),
        listDir: (File) -> List<String>? = { it.list()?.toList() },
        batch: Int = 2,
    ) = FullScanRunner(
        walker,
        queue(),
        results,
        restored,
        StorageAccess { granted },
        cursor,
        { now },
        listDir,
        batch,
        analyzerVersion = { version },
    )

    private fun walker(
        maxFiles: Int = 200_000,
        maxDepth: Int = 32,
        listDir: (File) -> Array<String>? = { it.list() },
        looks: LookGate = quietLooks(),
    ) = FullScanWalker(
        { roots() },
        { FullScanRoots.excluded(roots(), emptyList()) },
        maxDepth = maxDepth,
        maxFiles = maxFiles,
        listDir = listDir,
        looks = looks,
    )

    private fun file(rel: String): File {
        val f = File(root, rel)
        f.parentFile!!.mkdirs()
        f.writeText("content of $rel")
        return f
    }

    /** A row of a file scanned an hour ago. */
    private fun row(path: String) =
        FileScanResultEntity(
            path = path,
            size = 1,
            mtimeMs = 1,
            sha256 = "0".repeat(64),
            verdict = FileVerdict.NO_MATCH,
            status = FileStatus.COMPLETE,
            findings = emptyList(),
            issues = emptyList(),
            entries = 0,
            analyzerVersion = VERSION,
            hashesListAtUnix = LIST_AT,
            scannedAtMs = NOW - HOUR_MS,
            moveFailure = null,
            alertedKind = null,
        )

    private fun stored(vararg rows: FileScanResultEntity) {
        results.rows.value = results.rows.value + rows.associateBy { it.path }
    }

    private fun gone(rel: String) = row("${root.path}/$rel")

    // --- What the quarantine left half way ---

    /** The row of a held file whose restore to [target] was cut in [state], by a process that is gone. */
    private fun cutRestore(
        target: File,
        state: QuarantineState,
    ) = QuarantineEntity(
        id = "cut",
        storedName = "cut.q",
        originalName = target.name,
        originalDir = target.parent,
        origin = QuarantineOrigin.PATH,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = emptyList(),
        sha256 = sha(target),
        size = target.length(),
        state = state,
        restoreTarget = target.path,
        restoreDev = 1,
        restoreIno = 1,
        alertedKind = null,
    )

    /**
     * The process died in the middle of a restore and nobody opens the quarantine: the full scan reads what was left
     * in Download, known malware and whole, and never ends «complete, nothing found».
     */
    @Test
    fun a_full_scan_finds_the_known_malware_that_a_cut_restore_left() {
        file("Download/a.txt")
        val left = file("Download/evil.apk")
        engine.known += left.name
        runBlocking { held.upsert(cutRestore(left, QuarantineState.RESTORING)) }

        val outcome = runBlocking { runner().run(FullScanKind.MANUAL) }

        assertEquals(2, outcome.examined)
        assertEquals("found, and moved by the usual road", 1, outcome.found)
        assertTrue(outcome.completed)
        assertFalse(left.exists())
        assertEquals(QuarantineState.HELD, held.rows.value["moved"]?.state)
    }

    /** The rows are looked at by pages: those of every page go with their files, and only those. */
    @Test
    fun every_file_that_is_gone_is_forgotten_however_many() {
        file("a.txt")
        val many = 2 * FileScanDao.ROWS_A_PAGE + 1
        val like = row("${root.path}/gone.txt")
        results.rows.value = List(many) { like.copy(path = "${root.path}/gone-$it.txt") }.associateBy { it.path }

        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }

        assertEquals(many, outcome.forgotten)
        assertEquals(setOf("${root.path}/a.txt"), results.rows.value.keys)
    }

    /** A temporary name is skipped by rule: it is not counted as a file that was looked at. */
    @Test
    fun a_file_skipped_is_not_counted_as_examined() {
        file("Download/a.txt")
        file("Download/b.crdownload")
        val outcome = runBlocking { runner().run(FullScanKind.MANUAL) }
        assertEquals(1, outcome.examined)
        assertEquals(1, cursor.value.examined)
        assertEquals(listOf("Download/a.txt"), engine.analysed)
    }

    // --- A new analyzer version ---

    /** The analyzer versions of the stored rows that would back a positive ([FileLimits.backsPositive]). */
    private fun positiveVersions(): Set<Int> =
        results.rows.value.values
            .filter(FileLimits::backsPositive)
            .map { it.analyzerVersion }
            .toSet()

    /**
     * V3: after a complete full pass at the current version no row that could back a positive carries another: each
     * was read again (complete or a declared limit alone), or forgotten with its file.
     */
    @Test
    fun v3_after_a_complete_pass_at_a_new_version_no_positive_row_has_another_version() {
        file("a.txt")
        file("Download/b.pdf")
        val gone = file("Music/gone.mp3")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        val apk = row("${root.path}/Download/app.apk")
        stored(apk.copy(status = FileStatus.PARTIAL, issues = listOf(HASH_ONLY_FORMAT)))
        File(root, "Download/app.apk").writeText("an apk")
        assertEquals(setOf(VERSION), positiveVersions())

        gone.delete()
        version = VERSION + 1
        now += HOUR_MS
        engine.analysed.clear()
        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }

        assertTrue(outcome.completed)
        assertEquals(setOf("a.txt", "Download/app.apk", "Download/b.pdf"), engine.analysed.toSet())
        assertEquals(setOf(VERSION + 1), positiveVersions())
        assertNull("forgotten with its file", results.rows.value[gone.path])
    }

    /**
     * A full pass, weekly or manual, reads a name read empty and open once, and ends complete; it is
     * never skipped in silence.
     */
    @Test
    fun a_full_pass_reads_an_empty_open_name_once_and_ends_complete() {
        file("a.txt")
        val held = File(root, "Download/held.bin").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        val looks = quietLooks()
        looks.event(held.path, LookGate.Seen.CREATED)
        assertTrue(looks.unwritten(held.path))

        for (kind in FullScanKind.entries) {
            engine.opened.clear()
            val outcome = runBlocking { runner(walker(looks = looks)).run(kind) }

            assertTrue("$kind", outcome.completed)
            assertEquals("$kind: ${engine.opened}", 1, engine.opened.count { it == "held.bin" })
            assertNotNull("$kind", results.rows.value[held.path])
            now += HOUR_MS
        }
    }

    /**
     * A full pass over files read empty ends complete (the neutral row is no stop), stores no
     * «Sin coincidencias» for them, and a later pass ends complete again.
     */
    @Test
    fun a_full_pass_over_files_read_empty_ends_complete_and_stores_no_positive_for_them() {
        file("a.txt")
        val empties =
            listOf("Download/e1.bin", "Download/e2.txt", "Pictures/.nomedia").map { rel ->
                File(root, rel).apply { parentFile!!.mkdirs() }.apply { createNewFile() }
            }

        for (kind in FullScanKind.entries) {
            val outcome = runBlocking { runner().run(kind) }

            assertTrue("$kind", outcome.completed)
            assertEquals("$kind", 0, outcome.found)
            for (f in empties) {
                val row = results.rows.value.getValue(f.path)
                assertEquals("$kind ${f.name}", FileStatus.PARTIAL, row.status)
                assertEquals("$kind ${f.name}", listOf(READ_EMPTY), row.issues)
                assertFalse("$kind ${f.name}", FileLimits.backsPositive(row))
            }
            now += HOUR_MS
        }
        assertNotNull("the first complete pass counts as done", cursor.value.initialDoneMs)
    }

    /**
     * V3 turned round: a file the walk reaches but cannot open is not silent: its old «Sin
     * coincidencias» becomes a failure row (the existing unreadable class), so no row of the old version is left and
     * the «analizador actualizado» gap ends; the module is held by the failure's own gap until the file opens or goes.
     */
    @Test
    fun v3_an_unopenable_file_ends_as_a_failure_row_and_the_version_gap_ends() {
        file("locked.pdf")
        file("a.txt")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)

        unopenable += "locked.pdf"
        version = VERSION + 1
        now += HOUR_MS
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)

        val locked = results.rows.value.getValue("${root.path}/locked.pdf")
        assertEquals(FileVerdict.UNSCANNED, locked.verdict)
        assertEquals(FileStatus.FAILED, locked.status)
        assertEquals(setOf(VERSION + 1), positiveVersions())
    }

    /** A pass whose every open fails reads nothing, and the module does not protect on it. */
    @Test
    fun a_pass_whose_every_open_fails_holds_the_module() {
        file("a.txt")
        file("b/c.txt")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertNull(moduleGap())

        unopenable += listOf("a.txt", "c.txt")
        now += HOUR_MS
        runBlocking { runner().run(FullScanKind.WEEKLY) }

        assertTrue(
            results.rows.value.values
                .all { it.status == FileStatus.FAILED },
        )
        assertEquals(FilesGap.SOME_UNANALYSED, moduleGap())
    }

    /** The file module's analysis gap over the stored rows and the cursor now (the checks' clocks aside). */
    private fun moduleGap(): FilesGap? =
        runBlocking {
            val sources =
                FilesSources(
                    settings = flowOf(Settings(filesEnabled = true)),
                    access = flowOf(true),
                    cursor = flowOf(cursor.value),
                    groups = { results.observeGroups(it?.roots) },
                    hashListAt = flowOf(LIST_AT),
                    hashListWhole = flowOf(ListWhole.WHOLE),
                    analyzerVersion = flowOf(version),
                    canPost = { true },
                    clock = flowOf(null),
                )
            val state =
                filesModule(sources, emptyFlow()) { _, _ -> }
                    .first { !it.listPending && it.settingRead && it.initialFullDone }
            state.gap.takeUnless { it == FilesGap.WEEKLY_OVERDUE || it == FilesGap.PERIODIC_OVERDUE }
        }

    /** V4: a complete pass that ran wholly at one version records it; one that did not, or was cut, does not. */
    @Test
    fun v4_only_a_complete_pass_wholly_at_one_version_records_that_version() {
        file("a.txt")
        file("b.txt")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertEquals(VERSION, cursor.value.completeVersion)

        // The app updated half way through a pass: that pass does not record the new version.
        version = VERSION + 1
        now += HOUR_MS
        engine.during["a.txt"] = { version = VERSION + 2 }
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertEquals(VERSION, cursor.value.completeVersion)
        engine.during.clear()

        // A pass cut by a cap records nothing either.
        now += HOUR_MS
        assertFalse(runBlocking { runner(walker(maxFiles = 1)).run(FullScanKind.WEEKLY) }.completed)
        assertEquals(VERSION, cursor.value.completeVersion)

        // A version that cannot be read is recorded as nothing.
        version = null
        now += HOUR_MS
        runBlocking { runner().run(FullScanKind.WEEKLY) }
        assertEquals(VERSION, cursor.value.completeVersion)
    }

    /**
     * V4: while a row that would back a positive is of another version, and no complete pass ran at the current one,
     * the full pass is brought forward; V5: once it ran, a second pass at the same version reads nothing on account
     * of the version, and nothing is brought forward again (no loop), even with a residual row left.
     */
    @Test
    fun v4_the_pass_is_brought_forward_until_a_complete_pass_at_the_current_version_and_v5_no_loop() {
        file("a.txt")
        file("b.txt")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertFalse("nothing old", FullScanCatchUp.due(cursor.value, VERSION, oldPositives = false))
        // Re-review-2 m-4 (M16): nothing old, no pass brought forward, even with no pass known at this version.
        assertFalse("nothing old, no pass known", FullScanCatchUp.due(FullScanCursor(), VERSION, oldPositives = false))

        version = VERSION + 1
        assertTrue("brought forward", FullScanCatchUp.due(cursor.value, version, oldPositives = true))
        assertFalse("unknown version", FullScanCatchUp.due(cursor.value, null, oldPositives = true))

        now += HOUR_MS
        engine.analysed.clear()
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertEquals(2, engine.analysed.size)
        assertFalse("not again", FullScanCatchUp.due(cursor.value, version, oldPositives = true))

        now += HOUR_MS
        engine.analysed.clear()
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertEquals("V5: nothing read again", emptyList<String>(), engine.analysed.toList())
    }

    // --- Re-review-2 m-3 and m-4: the brought-forward pass as the app runs it ---

    private var enqueued = 0
    private var filesOn = true

    private fun catchUp(runner: FullScanRunner = runner()) =
        FullScanCatchUpRun(runner, results, cursor, { version }, { filesOn }, { enqueued++ })

    /** Two files read at [VERSION], then the app updated: their rows would back a positive at another version. */
    private fun updated() {
        file("a.txt")
        file("b.txt")
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        version = VERSION + 1
        now += HOUR_MS
        engine.analysed.clear()
    }

    /** m-4: the 15-minute check brings the pass forward only while it is due, with the module on and a version. */
    @Test
    fun the_periodic_check_brings_the_pass_forward_only_while_it_is_due() {
        updated()
        filesOn = false
        runBlocking { catchUp().afterPeriodicCheck() }
        assertEquals("module off", 0, enqueued)
        filesOn = true
        version = null
        runBlocking { catchUp().afterPeriodicCheck() }
        assertEquals("version unknown", 0, enqueued)
        version = VERSION + 1
        runBlocking { catchUp().afterPeriodicCheck() }
        assertEquals(1, enqueued)

        assertTrue(runBlocking { catchUp().run() })
        assertEquals(2, engine.analysed.size)
        runBlocking { catchUp().afterPeriodicCheck() }
        assertEquals("not again", 1, enqueued)
        assertTrue("nothing due: finished, no pass", runBlocking { catchUp().run() })
        assertEquals(2, engine.analysed.size)
    }

    /** m-3: a pass that cannot complete (a cap) at the current version is not brought forward at every window. */
    @Test
    fun a_pass_cut_by_a_cap_at_the_current_version_is_not_brought_forward_again() {
        updated()
        assertFalse(runBlocking { runner(walker(maxFiles = 1)).run(FullScanKind.WEEKLY) }.completed)
        assertEquals("a row past the cap is still old", setOf(VERSION, VERSION + 1), positiveVersions())

        runBlocking { catchUp(runner(walker(maxFiles = 1))).afterPeriodicCheck() }

        assertEquals(0, enqueued)
    }

    /** m-3: a brought-forward run that waited for the weekly pass's lock runs no second pass once that one ended. */
    @Test
    fun a_catch_up_that_waited_for_the_weekly_pass_runs_no_second_pass() {
        updated()
        engine.hashed.clear()
        val shared = runner()
        val inPass = CompletableDeferred<Unit>()
        val go = CompletableDeferred<Unit>()
        engine.during["a.txt"] = {
            inPass.complete(Unit)
            runBlocking { go.await() }
        }
        runBlocking {
            val weekly = async(Dispatchers.IO) { shared.run(FullScanKind.WEEKLY) }
            inPass.await()
            val early = async(Dispatchers.IO) { catchUp(shared).run() }
            delay(200)
            go.complete(Unit)
            assertTrue(weekly.await().completed)
            assertTrue(early.await())
        }
        assertEquals("one pass", listOf("a.txt", "b.txt"), engine.analysed.toList())
        assertEquals("one walk", listOf("a.txt", "b.txt"), engine.hashed.toList())
    }

    // --- Tests ---

    @Test
    fun interrupted_pass_resumes_from_cursor() {
        listOf("a.txt", "b/c.txt", "b/risky.doc", "d.txt", "e.txt").forEach(::file)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val first = runner()
        // Stopped by WorkManager (unplugged, screen on) right after `b/risky.doc`.
        lateinit var job: Deferred<FullScanOutcome>
        engine.during["risky.doc"] = { job.cancel() }
        job = scope.async(start = CoroutineStart.LAZY) { first.run(FullScanKind.WEEKLY) }
        job.start()
        val ended = runBlocking { runCatching { job.await() } }
        assertTrue("$ended ${engine.analysed}", ended.exceptionOrNull() is CancellationException)
        assertEquals(listOf("a.txt", "b/c.txt", "b/risky.doc"), engine.analysed.toList())
        val saved = cursor.value
        assertEquals("${root.path}/b/risky.doc", saved.lastPath)
        assertEquals(3, saved.examined)
        assertEquals(1, saved.found)
        assertEquals(NOW, saved.passStartedMs)
        assertNull(saved.lastDoneMs)
        // Saved after each file, in the walk's order.
        assertEquals(
            listOf("a.txt", "b/c.txt", "b/risky.doc").map { "${root.path}/$it" },
            cursor.writes.mapNotNull { it.lastPath }.distinct(),
        )

        // The next run, of either kind, goes on after the last file done, in the same pass.
        engine.during.clear()
        now += HOUR_MS
        val outcome = runBlocking { runner().run(FullScanKind.MANUAL) }
        assertEquals(listOf("a.txt", "b/c.txt", "b/risky.doc", "d.txt", "e.txt"), engine.analysed.toList())
        assertEquals(5, outcome.examined)
        assertEquals(1, outcome.found)
        assertTrue(outcome.completed)
        assertFalse(outcome.truncated)
        val done = cursor.value
        assertNull(done.passStartedMs)
        assertNull(done.lastPath)
        assertEquals(now, done.lastDoneMs)
        assertEquals(1, done.lastFound)
        scope.cancel()
    }

    @Test
    fun stopped_run_keeps_the_pass_incomplete() {
        // Review I1: a folder the first run could not list (or that was too deep), then a stop further on.
        for ((name, firstWalker) in listOf(
            "unlisted" to walker(listDir = { if (it.name == "b") null else it.list() }),
            "too deep" to walker(maxDepth = 1),
        )) {
            tmp.root.listFiles()!!.forEach { it.deleteRecursively() }
            root = tmp.newFolder("storage")
            listOf("a.txt", "b/deeper/x.txt", "c.txt", "d.txt", "e.txt").forEach(::file)
            results.rows.value = emptyMap()
            stored(gone("gone.txt"))
            cursor.value = FullScanCursor()
            engine.analysed.clear()
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            lateinit var job: Deferred<FullScanOutcome>
            engine.during["d.txt"] = { job.cancel() }
            job = scope.async(start = CoroutineStart.LAZY) { runner(firstWalker, batch = 1).run(FullScanKind.WEEKLY) }
            job.start()
            assertTrue(name, runBlocking { runCatching { job.await() } }.exceptionOrNull() is CancellationException)
            engine.during.clear()

            // The next run resumes after `d.txt` and never sees that folder again: the pass is still not complete.
            val outcome = runBlocking { runner(walker()).run(FullScanKind.WEEKLY) }
            assertFalse(name, outcome.completed)
            assertEquals(name, 0, outcome.forgotten)
            assertNull(name, cursor.value.initialDoneMs)
            assertTrue(name, "${root.path}/gone.txt" in results.rows.value)
            assertTrue(name, cursor.value.truncated || cursor.value.unlisted)
            scope.cancel()
        }
    }

    @Test
    fun first_full_pass_records_initial_done() {
        file("a.txt")
        val first = runBlocking { runner().run(FullScanKind.WEEKLY) }
        assertTrue(first.completed)
        assertEquals(NOW, cursor.value.initialDoneMs)
        assertEquals(NOW, cursor.value.lastDoneMs)

        // A later pass starts from the top, and keeps the first one's time.
        now += HOUR_MS
        file("b.txt")
        val second = runBlocking { runner().run(FullScanKind.MANUAL) }
        assertTrue(second.completed)
        assertEquals(2, second.examined)
        assertEquals(NOW, cursor.value.initialDoneMs)
        assertEquals(NOW + HOUR_MS, cursor.value.lastDoneMs)
        // The unchanged file is not read again (spec §5.5, «Qué se salta»).
        assertEquals(listOf("a.txt", "b.txt"), engine.analysed.toList())

        // Without access nothing is read and nothing is written.
        granted = false
        val writes = cursor.writes.size
        val none = runBlocking { runner().run(FullScanKind.WEEKLY) }
        assertEquals(FullScanOutcome(0, 0, 0, false, false, 0.0), none)
        assertEquals(writes, cursor.writes.size)
    }

    /**
     * Audit K-2: a row stamped while the clock was a year ahead is of an unknown time once the clock is set right; its
     * file gone, it is forgotten. A row stamped during the pass (a moment ahead of its start) still is not.
     */
    @Test
    fun full_pass_forgets_a_row_stamped_by_a_clock_far_ahead() {
        file("keep.txt")
        val ahead = gone("ahead.txt").copy(scannedAtMs = NOW + YEAR_MS)
        val during = gone("during.txt").copy(scannedAtMs = NOW + MINUTE_MS)
        stored(ahead, during)

        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }

        assertTrue(outcome.completed)
        assertEquals(1, outcome.forgotten)
        assertTrue(during.path in results.rows.value)
        assertFalse(ahead.path in results.rows.value)
    }

    @Test
    fun full_pass_forgets_rows_of_gone_files() {
        file("keep.txt")
        file("dir/kept.txt")
        val outside = File(tmp.root, "elsewhere/x.txt").path
        stored(
            gone("gone.txt"),
            gone("dir/gone.txt"),
            gone("removed-dir/gone.txt"),
            // Under a folder the walk never enters, or outside the roots: never forgotten.
            gone("Android/data/com.other/gone.bin"),
            row(outside),
        )
        // Audit M1: a restore of a file whose absence is established goes with its row; another stays.
        val restore = { p: String -> runBlocking { restored.put(RestoredFileEntity(p, "a".repeat(64), 1)) } }
        restore("${root.path}/gone.txt")
        restore("${root.path}/keep.txt")
        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }
        assertTrue(outcome.completed)
        assertNull(restored.rows["${root.path}/gone.txt"])
        assertTrue("${root.path}/keep.txt" in restored.rows)
        assertEquals(3, outcome.forgotten)
        assertEquals(
            setOf("keep.txt", "dir/kept.txt", "Android/data/com.other/gone.bin").map { "${root.path}/$it" }.toSet() +
                outside,
            results.rows.value.keys,
        )
    }

    @Test
    fun pass_that_lost_access_forgets_nothing() {
        listOf("a.txt", "b.txt", "c.txt", "d.txt").forEach(::file)
        stored(gone("gone.txt"))
        // The access is withdrawn half way: the run stops, the pass waits, nothing is forgotten.
        engine.during["b.txt"] = { granted = false }
        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }
        assertFalse(outcome.completed)
        assertEquals(0, outcome.forgotten)
        assertEquals(2, outcome.examined)
        assertTrue("${root.path}/gone.txt" in results.rows.value)
        assertEquals("${root.path}/b.txt", cursor.value.lastPath)
        assertNotNull(cursor.value.passStartedMs)
        assertNull(cursor.value.initialDoneMs)

        // A volume (here, a folder) that cannot be listed half way: the pass ends, but is not complete.
        granted = true
        engine.during.clear()
        file("sd/x.txt")
        cursor.value = FullScanCursor()
        val sdGone = walker(listDir = { if (it.name == "sd") null else it.list() })
        val lost = runBlocking { runner(sdGone).run(FullScanKind.WEEKLY) }
        assertFalse(lost.completed)
        assertFalse(lost.truncated)
        assertEquals(0, lost.forgotten)
        assertTrue("${root.path}/gone.txt" in results.rows.value)
        assertTrue(cursor.value.unlisted)
        assertNull(cursor.value.initialDoneMs)
        assertNotNull(cursor.value.lastDoneMs)
    }

    @Test
    fun unreadable_parent_forgets_nothing() {
        file("dir/here.txt")
        file("other/here.txt")
        stored(gone("dir/gone.txt"), gone("other/gone.txt"))
        val dir = File(root, "dir")
        // The walk lists `dir`, but it cannot be listed when the pass forgets: its row stays.
        val unreadable = runner(listDir = { if (it == dir) null else it.list()?.toList() })
        val outcome = runBlocking { unreadable.run(FullScanKind.WEEKLY) }
        assertTrue(outcome.completed)
        assertEquals(1, outcome.forgotten)
        assertTrue("${root.path}/dir/gone.txt" in results.rows.value)
        assertFalse("${root.path}/other/gone.txt" in results.rows.value)
    }

    /**
     * Review I-2: only a complete pass sets the time the weekly freshness is judged by; a truncated pass after it moves
     * the «last pass» time, never the «last complete pass» one.
     */
    @Test
    fun only_a_complete_pass_records_the_last_complete_time() {
        listOf("a.txt", "b.txt").forEach(::file)
        assertTrue(runBlocking { runner().run(FullScanKind.WEEKLY) }.completed)
        assertEquals(NOW, cursor.value.lastCompleteMs)

        now += 8 * 24 * HOUR_MS
        file("c.txt")
        val cut = runBlocking { runner(walker(maxFiles = 2)).run(FullScanKind.WEEKLY) }

        assertTrue(cut.truncated)
        assertEquals(now, cursor.value.lastDoneMs)
        assertEquals(NOW, cursor.value.lastCompleteMs)
    }

    /**
     * Review N3: a pass that took days is as fresh as its start, not its end: the weekly freshness is stamped with the
     * time the pass started.
     */
    @Test
    fun a_pass_resumed_days_later_is_stamped_with_its_start() {
        listOf("a.txt", "b.txt").forEach(::file)
        cursor.value = FullScanCursor(passStartedMs = NOW, lastPath = "${root.path}/a.txt", examined = 1)
        now = NOW + 6 * 24 * HOUR_MS

        val outcome = runBlocking { runner().run(FullScanKind.WEEKLY) }

        assertTrue(outcome.completed)
        assertEquals(now, cursor.value.lastDoneMs)
        assertEquals(NOW, cursor.value.lastCompleteMs)
    }

    @Test
    fun truncated_pass_forgets_nothing() {
        listOf("a.txt", "b.txt", "c.txt").forEach(::file)
        stored(gone("gone.txt"))
        val outcome = runBlocking { runner(walker(maxFiles = 2)).run(FullScanKind.WEEKLY) }
        assertTrue(outcome.truncated)
        assertFalse(outcome.completed)
        assertEquals(0, outcome.forgotten)
        assertEquals(2, outcome.examined)
        assertTrue("${root.path}/gone.txt" in results.rows.value)
        assertTrue(cursor.value.truncated)
        assertNull(cursor.value.initialDoneMs)
        assertEquals(NOW, cursor.value.lastDoneMs)

        // The cap is per pass: a pass resumed after one file still stops at two.
        cursor.value = FullScanCursor(passStartedMs = NOW, lastPath = "${root.path}/a.txt", examined = 1)
        val writes = cursor.writes.size
        val resumed = runBlocking { runner(walker(maxFiles = 2)).run(FullScanKind.WEEKLY) }
        assertEquals(
            listOf("${root.path}/b.txt"),
            cursor.writes
                .drop(writes)
                .mapNotNull { it.lastPath }
                .distinct(),
        )
        assertTrue(resumed.truncated)
        assertEquals(2, resumed.examined)
    }

    @Test
    fun outcome_reports_files_per_second() {
        listOf("a.txt", "b.txt", "c.txt", "d.txt").forEach(::file)
        engine.tookMs = 500
        val runner = runner()
        val outcome = runBlocking { runner.run(FullScanKind.MANUAL) }
        // Four files in two seconds of this run.
        assertEquals(2.0, outcome.filesPerSecond, 1e-9)
        // The count the manual scan's notification shows.
        assertEquals(4, runner.examined.value)
    }

    @Test
    fun cursor_lives_in_its_data_store() {
        val file = File(tmp.root, "datastore/file_scan.preferences_pb")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val store = DataStoreFullScanCursor(PreferenceDataStoreFactory.create(scope = scope) { file })
        runBlocking {
            assertEquals(FullScanCursor(), store.read())
            val c =
                FullScanCursor(NOW, "${root.path}/a.txt", 3, 1, NOW - 1, 2, NOW - 2, truncated = true)
                    .copy(lastCompleteMs = NOW - 3, passVersion = VERSION + 1, completeVersion = VERSION)
                    .copy(endedVersion = VERSION + 2)
            store.write(c.copy(unlisted = true))
            assertTrue(store.read().unlisted)
            store.write(c)
            assertEquals(c, store.read())
            store.write(c.copy(passStartedMs = null, lastPath = null))
            assertEquals(c.copy(passStartedMs = null, lastPath = null), store.read())
        }
        scope.cancel()
    }

    private companion object {
        const val NOW = 1_700_000_000_000L
        const val LIST_AT = 1_700_000_000L
        const val HOUR_MS = 3_600_000L
        const val MINUTE_MS = 60_000L
        const val YEAR_MS = 365 * 24 * HOUR_MS
        const val VERSION = 7
        val MACRO = FileFinding("office_macro", "word/vbaProject.bin")
    }
}
