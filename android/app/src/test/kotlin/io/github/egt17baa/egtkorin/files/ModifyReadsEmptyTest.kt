// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.READ_EMPTY
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
 * Detection (b) step 1: a name with a `MODIFY` heard whose look reads size 0 is a
 * contradiction. It never ends «complete»: it ends as the unreadable failure row (no hash, `unreadable`, the existing
 * retries), and a later look that reads bytes settles it. A zero-byte file nobody wrote to (no `MODIFY` heard) is
 * not that failure; by Rule A (the floor) it is not «complete» either: the neutral row `read_empty`
 * ([EmptyReadFloorTest]).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ModifyReadsEmptyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var root: File
    private val results = FakeFileScanDao(Cutter())
    private val restored = FakeRestoredFileDao(Cutter())

    /** The process's gate, as the queue reads it by default (the app passes nothing). */
    private val looks = LookGate.process
    private val opened = mutableListOf<OpenedFile>()
    private val pathOf = mutableMapOf<ParcelFileDescriptor, File>()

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
                val bytes = pathOf.getValue(file.pfd).readBytes()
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
            override val settings: Flow<Settings> = this@ModifyReadsEmptyTest.settings

            override suspend fun update(transform: (Settings) -> Settings) {
                this@ModifyReadsEmptyTest.settings.value = transform(this@ModifyReadsEmptyTest.settings.value)
            }
        }

    private fun quarantine(cutter: Cutter) =
        Quarantine(
            dir = File(tmp.root, "nobackup/quarantine"),
            dao = FakeQuarantineDao(cutter),
            restored = restored,
            fs = FakeQuarantineFs(cutter),
            results = results,
            sharedRoots = { listOf(root) },
            access = StorageAccess { true },
            notices = QuarantineNotices(File(tmp.root, "nobackup/notices")) {},
            saveAsUnsettled = { false },
            clock = { NOW },
            ids = { "id" },
            restoredSuffix = { "restaurado" },
        )

    /** The queue as the app wires it: the process's gate, by the queue's defaults, but for the quiet time. */
    private fun queue(): FileScanQueue {
        val cutter = Cutter()
        return FileScanQueue(
            engine = engine,
            results = results,
            quarantine = quarantine(cutter),
            restored = restored,
            alerts = { _, _ -> Published.POSTED },
            settings = repository,
            access = StorageAccess { true },
            hashesListAt = { LIST_AT },
            analyzerVersion = { VERSION },
            clock = { NOW },
            // The watch offers a path once its quiet time is over; the tests do not wait for it.
            mayLook = { true },
        )
    }

    /** The queue told by a gate of the test's own, [gate]. */
    private fun queue(gate: LookGate): FileScanQueue = queue(gate::mayHaveBeenWritten, gate::read)

    private fun queue(
        written: (String) -> Boolean,
        looked: (String, Long) -> Unit,
        firstLook: (String) -> Boolean = LookGate.process.arrivals::firstLook,
    ): FileScanQueue {
        val cutter = Cutter()
        return FileScanQueue(
            engine = engine,
            results = results,
            quarantine = quarantine(cutter),
            restored = restored,
            alerts = { _, _ -> Published.POSTED },
            settings = repository,
            access = StorageAccess { true },
            hashesListAt = { LIST_AT },
            analyzerVersion = { VERSION },
            clock = { NOW },
            written = written,
            looked = looked,
            firstLook = firstLook,
            numbered = { numbered },
            mayLook = { true },
        )
    }

    /** Whether the device's number tells the files apart where they are: not on the phone's storage. */
    private var numbered = true

    /** The queue told by [gate], its arrivals included. */
    private fun twinQueue(gate: LookGate): FileScanQueue =
        queue(
            gate::mayHaveBeenWritten,
            gate::read,
            gate.arrivals::firstLook,
        )

    /** How many times [q] said one file cannot explain an arrival ([FileScanQueue.unexplained]) while [block] ran. */
    private fun unexplained(
        q: FileScanQueue,
        block: suspend () -> Unit,
    ): Int =
        runBlocking {
            var n = 0
            val seen = launch(start = CoroutineStart.UNDISPATCHED) { q.unexplained.collect { n++ } }
            block()
            yield()
            seen.cancel()
            n
        }

    /** A twin's row, stored by a look before any event on its name. */
    private fun twinRow(q: FileScanQueue): File {
        val twin = File(root, "Download/x-twin.txt").apply { parentFile!!.mkdirs() }.apply { writeText("clean\n") }
        val losses = unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) }
        assertEquals("the twin's row is stored with no loss", 0, losses)
        assertEquals(FileStatus.COMPLETE, runBlocking { results.get(twin.path) }?.status)
        return twin
    }

    /**
     * The reviewer's case: a twin's row, then `CREATE`, `MODIFY` and `CLOSE_WRITE` on its
     * name, and the look finds the same stamp (the other entry, unreadable, is not what opens): one file cannot
     * explain that arrival, a loss.
     */
    @Test
    fun a_twin_row_then_create_modify_close_with_the_same_stamp_is_a_loss() {
        val gate = quietLooks()
        val q = twinQueue(gate)
        val twin = twinRow(q)
        gate.event(twin.path, LookGate.Seen.CREATED)
        gate.event(twin.path, LookGate.Seen.MODIFIED)
        gate.event(twin.path, LookGate.Seen.CLOSED)

        assertEquals(1, unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) })
        val later = unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) }
        assertEquals("used up: a later look is no new arrival", 0, later)
    }

    /** After a reboot that gives the phone's storage another number, the row of an unchanged file still has the old. */
    @Test
    fun a_loss_is_heard_though_the_phone_s_storage_has_another_device_number() {
        for (card in listOf(false, true)) {
            numbered = card
            val gate = quietLooks()
            val q = twinQueue(gate)
            val twin = twinRow(q)
            runBlocking { results.upsert(results.get(twin.path)!!.let { it.copy(dev = it.dev!! + 1) }) }
            gate.event(twin.path, LookGate.Seen.CREATED)
            val losses = unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) }
            assertEquals("in a card: $card", if (card) 0 else 1, losses)
        }
    }

    /** The twin touched in the same instant (a new mtime and ctime, the same inode) is still a loss. */
    @Test
    fun the_twin_touched_in_the_same_instant_is_still_a_loss() {
        val gate = quietLooks()
        val q = twinQueue(gate)
        val twin = twinRow(q)
        gate.event(twin.path, LookGate.Seen.CREATED)
        assertTrue(twin.setLastModified(twin.lastModified() - HOUR_MS))

        assertEquals(1, unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) })
    }

    /** A rename over a file (`MOVED_TO`, another inode) is explained by one file: no loss. */
    @Test
    fun a_rename_over_a_file_with_a_new_inode_is_no_loss() {
        val gate = quietLooks()
        val q = twinQueue(gate)
        val twin = twinRow(q)
        val other = File(twin.parentFile, "other.tmp").apply { writeText("another file\n") }
        java.nio.file.Files
            .move(other.toPath(), twin.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        gate.event(other.path, LookGate.Seen.ENDED)
        gate.event(twin.path, LookGate.Seen.MOVED_IN)

        assertEquals(0, unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) })
    }

    /** A `CREATE` after a heard `DELETE` may reuse the inode: one file explains it, no loss. */
    @Test
    fun a_create_after_a_heard_delete_is_no_loss_whatever_its_inode() {
        val gate = quietLooks()
        val q = twinQueue(gate)
        val twin = twinRow(q)
        gate.event(twin.path, LookGate.Seen.ENDED)
        gate.event(twin.path, LookGate.Seen.CREATED)

        assertEquals(0, unexplained(q) { q.scanPaths(listOf(twin.path), ScanCause.WATCH) })
    }

    private fun scan(f: File) = runBlocking { queue().scanPaths(listOf(f.path), ScanCause.WATCH) }

    /** Review I-2: the queue's open of a path is traced as a lookup, before it is made. */
    @Test
    fun the_queues_open_is_traced_as_a_lookup() {
        val f = File(root, "Download/opened-by-the-queue.txt").apply { parentFile!!.mkdirs() }
        f.writeText("x\n")
        scan(f)
        assertTrue(TestHooks.traced("rt8 lookup open path=${f.path}"))
    }

    @Test
    fun a_modify_heard_and_a_look_that_reads_zero_is_a_failure_row_never_complete() {
        val f = File(root, "Download/drop.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        looks.event(f.path, LookGate.Seen.CREATED)
        looks.event(f.path, LookGate.Seen.MODIFIED)

        scan(f)

        val row = results.rows.value.getValue(f.path)
        assertEquals(FileStatus.FAILED, row.status)
        assertEquals(listOf(FileScanRules.NOT_READ), row.issues)
        assertEquals(null, row.sha256)

        // A later look that reads bytes settles it.
        f.writeText("payload")
        scan(f)

        assertEquals(
            FileStatus.COMPLETE,
            results.rows.value
                .getValue(f.path)
                .status,
        )
        assertEquals(
            FileVerdict.NO_MATCH,
            results.rows.value
                .getValue(f.path)
                .verdict,
        )
    }

    @Test
    fun a_zero_byte_file_nobody_wrote_to_is_the_neutral_row_not_a_failure() {
        val f = File(root, "Download/.nomedia").apply { parentFile!!.mkdirs() }.apply { createNewFile() }

        scan(f)

        assertNeutralRow(f)
    }

    /**
     * A name created and closed with no `MODIFY` and no gap, whose close's look reads
     * bytes, breaks the premise on that device: counted ([LookGate.premiseBrokenUnder], read by the matrix per way of
     * writing).
     */
    @Test
    fun a_close_whose_look_reads_bytes_with_no_modify_and_no_gap_is_counted() {
        val dir = File(root, "Download/bare").apply { mkdirs() }
        val f = File(dir, "silent.bin").apply { writeText("payload") }
        looks.event(f.path, LookGate.Seen.CREATED)
        looks.event(f.path, LookGate.Seen.CLOSED)

        scan(f)

        assertEquals(1, looks.premiseBrokenUnder(dir.path))
        assertEquals(
            FileStatus.COMPLETE,
            results.rows.value
                .getValue(f.path)
                .status,
        )
    }

    @Test
    fun a_close_after_a_modify_or_an_empty_close_or_a_gap_breaks_nothing() {
        val dir = File(root, "Download/fine").apply { mkdirs() }
        val written = File(dir, "written.bin").apply { writeText("payload") }
        looks.event(written.path, LookGate.Seen.CREATED)
        looks.event(written.path, LookGate.Seen.MODIFIED)
        looks.event(written.path, LookGate.Seen.CLOSED)
        val empty = File(dir, "empty.bin").apply { createNewFile() }
        looks.event(empty.path, LookGate.Seen.CREATED)
        looks.event(empty.path, LookGate.Seen.CLOSED)
        val gap = File(dir, "gap.bin").apply { writeText("payload") }
        looks.event(gap.path, LookGate.Seen.CREATED)
        looks.gapUnder(dir)
        looks.event(gap.path, LookGate.Seen.CLOSED)

        listOf(written, empty, gap).forEach(::scan)

        assertEquals(0, looks.premiseBrokenUnder(dir.path))
    }

    // ---- Review I-2: a MODIFY heard is never forgotten by a gap; eviction never yields «complete» ----

    private var wall = NOW

    private fun gate() = LookGate(xMs = 3_000, elapsedMs = { 0L }, wallMs = { wall }, folderMtimeMs = { 0L })

    private fun scanWith(
        gate: LookGate,
        f: File,
    ) = runBlocking { queue(gate).scanPaths(listOf(f.path), ScanCause.WATCH) }

    /** A watcher of [download] on [gate], its observers kept by folder. */
    private fun watcher(
        download: File,
        gate: LookGate,
        observers: MutableMap<File, (Int, String?) -> Unit>,
    ) = FileWatcher(
        listOf(WatchedRoot(download, 2)),
        { dir, callback ->
            observers[dir] = callback
            Stoppable {}
        },
        onPath = {},
        access = StorageAccess { true },
        looks = gate,
        later = { _, block -> block() },
    )

    /** Rule A: not step 1's failure, and never «complete»: no match, partial, `read_empty` alone. */
    private fun assertNeutralRow(f: File) {
        val row = results.rows.value.getValue(f.path)
        assertEquals(FileVerdict.NO_MATCH, row.verdict)
        assertEquals(FileStatus.PARTIAL, row.status)
        assertEquals(listOf(READ_EMPTY), row.issues)
    }

    private fun assertFailedRow(f: File) {
        val row = results.rows.value.getValue(f.path)
        assertEquals(FileStatus.FAILED, row.status)
        assertEquals(listOf(FileScanRules.NOT_READ), row.issues)
    }

    @Test
    fun a_modify_heard_then_a_burst_then_a_zero_byte_read_is_a_failure_row() {
        val download = File(root, "Download").apply { mkdirs() }
        val f = File(download, "burst.com").apply { createNewFile() }
        val g = gate()
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        watcher(download, g, observers).start()
        val on = observers.getValue(download)
        on(FileObserver.CREATE, f.name)
        on(FileObserver.MODIFY, f.name)
        // A drained full queue: events back to back, each its own name (a kernel gap: gapAll).
        repeat(FileWatcher.BURST_EVENTS) { on(FileObserver.ATTRIB, "other-$it") }

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun a_modify_heard_then_a_stop_and_a_start_then_a_zero_byte_read_is_a_failure_row() {
        val download = File(root, "Download").apply { mkdirs() }
        val f = File(download, "stop.com").apply { createNewFile() }
        val g = gate()
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        val w = watcher(download, g, observers)
        w.start()
        observers.getValue(download)(FileObserver.CREATE, f.name)
        observers.getValue(download)(FileObserver.MODIFY, f.name)
        w.stop()
        w.start()

        scanWith(g, f)

        assertFailedRow(f)
    }

    /** [count] other names in [dir] modified one after another, one ms of wall time apart. */
    private fun others(
        g: LookGate,
        dir: File,
        count: Int = LookGate.MAX_NAMES,
        seen: LookGate.Seen = LookGate.Seen.MODIFIED,
    ) = repeat(count) {
        wall++
        g.event(File(dir, "other-$it").path, seen)
    }

    /** [LookGate.MAX_NAMES] other names modified after [f], one ms of wall time apart: [f] is pushed out. */
    private fun pushOut(
        g: LookGate,
        f: File,
    ) {
        g.event(f.path, LookGate.Seen.CREATED)
        g.event(f.path, LookGate.Seen.MODIFIED)
        others(g, f.parentFile!!)
        assertFalse(g.written(f.path))
        assertEquals(1, g.writtenEvicted)
    }

    @Test
    fun a_modify_heard_then_4096_other_modifies_then_a_zero_byte_read_is_a_failure_row() {
        val f = File(root, "Download/evicted.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        f.setLastModified(NOW)
        val g = gate()
        pushOut(g, f)

        scanWith(g, f)

        assertFailedRow(f)
    }

    // ---- Re-review I-1: a name pushed out of `written` is kept by name, not by a span of time ----

    @Test
    fun a_long_lived_writer_pushed_out_does_not_make_an_empty_nomedia_in_its_life_a_failure_row() {
        val dir = File(root, "Pictures/x").apply { mkdirs() }
        val log = File(dir, "app.log")
        val g = gate()
        g.event(log.path, LookGate.Seen.CREATED)
        g.event(log.path, LookGate.Seen.MODIFIED)
        wall = NOW + DAY_MS
        g.event(log.path, LookGate.Seen.MODIFIED)
        others(g, dir)
        assertEquals(1, g.writtenEvicted)
        // The reviewer's probe: nobody heard of it; its mtime is inside the writer's life.
        val nomedia = File(dir, ".nomedia").apply { createNewFile() }
        nomedia.setLastModified(NOW + DAY_MS / 2)

        scanWith(g, nomedia)

        assertNeutralRow(nomedia)
    }

    @Test
    fun a_pushed_out_written_name_read_empty_is_a_failure_row_whatever_its_mtime() {
        val f = File(root, "Download/later.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        val g = gate()
        pushOut(g, f)
        // Truncated an hour after anything the gate heard (its MODIFY at NOW): outside every span.
        f.setLastModified(NOW + HOUR_MS)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun a_pushed_out_name_whose_delete_was_heard_then_a_new_empty_file_is_the_neutral_row() {
        val f = File(root, "Download/again.com").apply { parentFile!!.mkdirs() }
        val g = gate()
        pushOut(g, f)
        g.event(f.path, LookGate.Seen.ENDED)
        f.createNewFile()
        f.setLastModified(NOW)

        scanWith(g, f)

        assertNeutralRow(f)
    }

    @Test
    fun a_listing_without_a_pushed_out_name_does_not_end_it() {
        val f = File(root, "Download/listed.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        val g = gate()
        pushOut(g, f)
        // The gate no longer knows when it heard the name, so a listing cannot end it (m-3's rule).
        g.listed(f.parentFile!!, emptyList(), sinceMs = Long.MAX_VALUE)
        f.setLastModified(NOW + HOUR_MS)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun past_the_by_name_bound_the_span_still_makes_a_zero_byte_read_a_failure_row() {
        val f = File(root, "Download/far.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }
        f.setLastModified(NOW)
        val g = gate()
        pushOut(g, f)
        others(g, File(root, "Music"), EvictedNames.CAPACITY)
        assertEquals(1, g.pastNameBound)

        scanWith(g, f)

        assertFailedRow(f)
    }

    // ---- Re-review fr36 I-2: past the by-name bound every span is open at its start ----

    /** Enough names after [f]'s to push it out of its mark and then past the by-name set's bound. */
    private fun pastTheBound(
        g: LookGate,
        seen: LookGate.Seen = LookGate.Seen.MODIFIED,
    ) {
        others(g, File(root, "Music"), LookGate.MAX_NAMES + EvictedNames.CAPACITY + 1, seen)
        assertTrue(g.pastNameBound > 0)
    }

    private fun emptyAt(
        name: String,
        mtime: Long,
    ): File =
        File(root, "Download/$name").apply {
            parentFile!!.mkdirs()
            createNewFile()
            setLastModified(mtime)
        }

    @Test
    fun a_moved_in_name_past_the_bound_whose_mtime_is_before_the_move_is_a_failure_row() {
        val f = emptyAt("moved.apk", NOW - TEN_S)
        val g = gate()
        g.event(f.path, LookGate.Seen.MOVED_IN)
        pastTheBound(g, LookGate.Seen.MOVED_IN)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun a_written_name_with_no_create_heard_past_the_bound_with_an_old_mtime_is_a_failure_row() {
        val f = emptyAt("nocreate.com", NOW - LONG_BEFORE_MS)
        val g = gate()
        g.event(f.path, LookGate.Seen.MODIFIED)
        pastTheBound(g)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun a_written_name_whose_create_was_handled_late_past_the_bound_is_a_failure_row() {
        // The file was made ten seconds before its CREATE was handled (a flood delayed the handler).
        val f = emptyAt("late.com", NOW - TEN_S)
        val g = gate()
        g.event(f.path, LookGate.Seen.CREATED)
        g.event(f.path, LookGate.Seen.MODIFIED)
        pastTheBound(g)

        scanWith(g, f)

        assertFailedRow(f)
    }

    /**
     * Past the by-name bound the mtime is not consulted at all: an empty file nobody heard of, changed later
     * than every time the gate saw (a clock ahead, or a file made after the push-out), is still «may have been
     * written».
     */
    @Test
    fun past_the_bound_an_unheard_empty_file_with_an_mtime_later_than_every_time_seen_is_a_failure_row() {
        val g = gate()
        pastTheBound(g)
        val f = emptyAt("ahead.com", NOW + HOUR_MS)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun an_empty_file_known_unwritten_past_the_bound_is_still_the_neutral_row() {
        val f = emptyAt("unwritten.txt", NOW - TEN_S)
        val g = gate()
        g.event(f.path, LookGate.Seen.CREATED)
        pastTheBound(g)

        scanWith(g, f)

        assertNeutralRow(f)
    }

    // ---- Re-review I-2: a file that arrives by a move «may have been written»; no pairing ----

    /** A watcher of `Download` on a gate of the test's own; the folder's observer and the gate. */
    private fun watched(): Triple<File, (Int, String?) -> Unit, LookGate> {
        val download = File(root, "Download").apply { mkdirs() }
        val g = gate()
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        watcher(download, g, observers).start()
        return Triple(download, observers.getValue(download), g)
    }

    @Test
    fun a_modify_then_a_rename_then_a_zero_byte_read_of_the_new_name_is_a_failure_row() {
        val (download, on, g) = watched()
        val b = File(download, "a.apk").apply { createNewFile() }
        on(FileObserver.CREATE, "a.part")
        on(FileObserver.MODIFY, "a.part")
        on(FileObserver.MOVED_FROM, "a.part")
        on(FileObserver.MOVED_TO, b.name)

        scanWith(g, b)

        assertFailedRow(b)
    }

    /** The IS_PENDING shape (facts run 50299719437): CREATE, CLOSE_WRITE, MOVED_FROM on `.pending-…`, MOVED_TO. */
    @Test
    fun a_pending_item_published_then_read_empty_is_a_failure_row() {
        val (download, on, g) = watched()
        val published = File(download, "pm-00001.txt").apply { createNewFile() }
        val pending = ".pending-1734567890-pm-00001.txt"
        on(FileObserver.CREATE, pending)
        on(FileObserver.CLOSE_WRITE, pending)
        on(FileObserver.MOVED_FROM, pending)
        on(FileObserver.MOVED_TO, published.name)

        scanWith(g, published)

        assertFailedRow(published)
    }

    @Test
    fun a_move_in_with_no_move_out_heard_read_empty_is_a_failure_row() {
        val (download, on, g) = watched()
        val f = File(download, "from-elsewhere.bin").apply { createNewFile() }
        on(FileObserver.MOVED_TO, f.name)

        scanWith(g, f)

        assertFailedRow(f)
    }

    @Test
    fun a_moved_in_file_read_with_bytes_is_normal_and_a_delete_then_an_empty_new_file_is_the_neutral_row() {
        val (download, on, g) = watched()
        val f = File(download, "doc.pdf").apply { writeText("payload") }
        on(FileObserver.MOVED_TO, f.name)
        scanWith(g, f)
        assertEquals(
            FileStatus.COMPLETE,
            results.rows.value
                .getValue(f.path)
                .status,
        )

        f.delete()
        on(FileObserver.DELETE, f.name)
        f.createNewFile()
        on(FileObserver.CREATE, f.name)
        on(FileObserver.CLOSE_WRITE, f.name)
        scanWith(g, f)

        assertNeutralRow(f)
        assertEquals(
            0L,
            results.rows.value
                .getValue(f.path)
                .size,
        )
    }

    /** Review I-2 (Q0): a gate that cannot be read is «may have been written»: a zero-byte read is never complete. */
    @Test
    fun a_gate_that_cannot_be_read_never_lets_a_zero_byte_read_end_complete() {
        val f = File(root, "Download/unknown.com").apply { parentFile!!.mkdirs() }.apply { createNewFile() }

        runBlocking {
            queue({ _ -> error("gate broken") }, { _, _ -> }).scanPaths(listOf(f.path), ScanCause.WATCH)
        }

        assertFailedRow(f)
    }

    private companion object {
        const val HOUR_MS = 3_600_000L
        const val DAY_MS = 24 * HOUR_MS
        const val TEN_S = 10_000L
        const val LONG_BEFORE_MS = 900_000L
        const val NOW = 1_000_000L
        const val LIST_AT = 900L
        const val VERSION = 7
    }
}
