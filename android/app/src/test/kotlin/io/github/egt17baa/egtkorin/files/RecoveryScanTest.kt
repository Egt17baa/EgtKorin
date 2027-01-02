// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Task 18: the recovery scan queues what is new or changed under the watched folders and forgets only the rows of
 * files whose absence is established [S22] (spec Plan 5b §5.4, «Si el sistema mata el servicio»).
 */
class RecoveryScanTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val names = FakeByteNames()

    private lateinit var download: File
    private val results = FakeFileScanDao(Cutter())
    private val restored = FakeRestoredFileDao(Cutter())
    private val offered = mutableListOf<String>()
    private var accepts = true
    private var grants = ArrayDeque<Boolean>()
    private var granted = true
    private val unreadable = mutableSetOf<File>()
    private val unstampable = mutableSetOf<File>()
    private val entries = mutableMapOf<File, EntryType>()

    /** Names a folder's listing returns besides its real entries. */
    private val extraNames = mutableMapOf<File, List<String>>()

    /** Names a folder's next listing only returns besides its real entries. */
    private val extraOnce = mutableMapOf<File, List<String>>()

    /** Folders listed once, then never again (EIO under load at the second listing), with how often listed so far. */
    private val secondFails = mutableMapOf<File, Int>()
    private var listAt: Long? = LIST_AT
    private var onOffer: (String) -> Unit = {}
    private var emulatedVolume = true

    /** The gate every pass of a test shares (a doubt outlives a pass); null: a new quiet one per pass. */
    private var gate: LookGate? = null

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private val access = StorageAccess { grants.removeFirstOrNull() ?: granted }

    private fun recovery(roots: List<WatchedRoot> = listOf(WatchedRoot(download, 2))) =
        RecoveryScan(
            roots = { roots },
            results = results,
            restored = restored,
            queue = { path -> accepts.also { if (it) offered += path }.also { onOffer(path) } },
            access = access,
            stamp = { path ->
                val f = names.behind(path.path) ?: path
                if (f.isFile && f !in unstampable) FakeQuarantineFs.identityOf(f) else null
            },
            listDir = { d ->
                if (d in unreadable || (d in secondFails && secondFails.merge(d, 1, Int::plus)!! > 1)) {
                    null
                } else {
                    d
                        .list()
                        ?.toList()
                        ?.plus(extraNames[d].orEmpty())
                        ?.plus(extraOnce.remove(d).orEmpty())
                }
            },
            hashesListAt = { listAt },
            emulated = { emulatedVolume },
            entry = { f -> entries[f] ?: FileStamps.entry(f) },
            looks = gate ?: quietLooks(),
        )

    private fun file(
        rel: String,
        content: String = "content of $rel",
    ): File = File(download, rel).apply { parentFile!!.mkdirs() }.also { it.writeText(content) }

    @Suppress("LongParameterList") // The row's columns a test sets.
    private fun stored(
        f: File,
        size: Long = f.length(),
        mtime: Long = f.lastModified(),
        entries: Int = 0,
        listAt: Long? = LIST_AT,
        identity: FileIdentity? = FakeQuarantineFs.identityOf(f),
        skippable: Boolean = identity != null,
    ) = runBlocking {
        results.upsert(
            FileScanResultEntity(
                path = f.path,
                size = size,
                mtimeMs = mtime,
                dev = identity?.dev,
                ino = identity?.ino,
                mtimeNs = identity?.mtimeNs,
                ctimeNs = identity?.ctimeNs,
                skippable = skippable,
                sha256 = "a".repeat(64),
                verdict = FileVerdict.NO_MATCH,
                status = FileStatus.COMPLETE,
                findings = emptyList(),
                issues = emptyList(),
                entries = entries,
                analyzerVersion = 7,
                hashesListAtUnix = listAt,
                scannedAtMs = 1,
                moveFailure = null,
                alertedKind = null,
            ),
        )
    }

    private fun run() = runBlocking { recovery().run() }

    private fun row(f: File) = results.rows.value[f.path]

    /** Audit K-2: a row stamped by a clock a year ahead has an unknown time; its file gone, it is forgotten. */
    @Test
    fun recovery_forgets_a_row_stamped_by_a_clock_far_ahead() {
        val gone = file("gone.pdf").also { stored(it) }
        val row = row(gone)!!
        val ahead = row.copy(scannedAtMs = System.currentTimeMillis() + YEAR_MS)
        results.rows.value = results.rows.value + (gone.path to ahead)
        gone.delete()

        assertEquals(1, run().forgotten)
        assertNull(row(gone))
    }

    @Test
    fun recovery_queues_new_changed_and_old_dated_files() {
        val fresh = file("new.pdf")
        val same = file("same.pdf").also { stored(it) }
        val grown = file("grown.pdf").also { stored(it, size = 1) }
        // Extracted from an archive: an old date, but not the one stored.
        val oldDated = file("sub/old.zip").also { stored(it) }
        oldDated.setLastModified(1_000_000L)
        val deep = file("a/b/deep.apk")
        val tooDeep = file("a/b/c/far.apk")

        val result = run()

        assertEquals(
            listOf(fresh, grown, oldDated, deep).map { it.path }.sorted(),
            offered.sorted(),
        )
        assertEquals(4, result.queued)
        assertTrue(same.path !in offered && tooDeep.path !in offered)
    }

    /**
     * Audit R-1/I1: the recovery decides «unchanged» as the queue does ([FileIdentities.sameFile]): the same size and
     * mtime with a new ctime (a file written and its date set back) is offered.
     */
    @Test
    fun same_size_and_mtime_with_a_new_ctime_is_offered() {
        val f = file("same.pdf")
        check(f.setLastModified(DATE_MS))
        stored(f)
        Thread.sleep(SETTLE_MS)
        f.writeText(f.readText().uppercase())
        check(f.setLastModified(DATE_MS))
        assertEquals(row(f)!!.mtimeNs, FakeQuarantineFs.identityOf(f)!!.mtimeNs)

        run()

        assertEquals(listOf(f.path), offered)
    }

    /**
     * Audit R-1/I1 (review-ra I-1): another file under the same name, size, mtime and ctime (another inode) is
     * offered. Only the inode differs from the stored row, so the test fails if it is dropped from
     * [FileIdentities.sameFile]; with all equal, or only another device number (a reboot), the file is not offered.
     */
    @Test
    fun another_inode_with_the_same_size_and_date_is_offered() {
        val f = file("same.pdf")
        val id = FakeQuarantineFs.identityOf(f)!!
        stored(f, identity = id)
        run()
        assertTrue("all five equal: unchanged, not offered: $offered", offered.isEmpty())

        stored(f, identity = id.copy(dev = id.dev + 1))
        run()
        assertTrue("another device number only: $offered", offered.isEmpty())

        stored(f, identity = id.copy(ino = id.ino + 1))
        run()
        assertEquals(listOf(f.path), offered)
    }

    /** Audit R-1/I1: a row without its identity (a version-4 row, a restore of old) is always offered. */
    @Test
    fun a_row_without_identity_is_offered() {
        val f = file("same.pdf").also { stored(it, identity = null) }

        run()

        assertEquals(listOf(f.path), offered)
    }

    /** Audit R-1/I1 and CRY-024: off an emulated volume, or on one that cannot be told, nothing counts as unchanged. */
    @Test
    fun off_an_emulated_volume_every_file_is_offered() {
        val f = file("same.pdf").also { stored(it) }
        emulatedVolume = false

        run()

        assertEquals(listOf(f.path), offered)
    }

    @Test
    fun container_compared_with_an_older_list_is_queued() {
        // Task 16's note: a container not compared with the list of now is scanned again only when offered.
        val sealed = file("ok.zip").also { stored(it, entries = 2) }
        val stale = file("stale.zip").also { stored(it, entries = 2, listAt = LIST_AT - 1) }

        run()

        assertEquals(listOf(stale.path), offered)
        assertTrue(sealed.path !in offered)
    }

    /** The folders past what is watched in real time: the 15-minute check walks them as the watched ones. */
    @Test
    fun the_check_reaches_the_folders_past_the_real_time_limit() {
        val dirs = (1..WatchedFolders.MAX_DIRS + 6).map { "d%02d".format(it) }
        val late = dirs.map { file("$it/new.pdf").path }

        run()

        assertEquals(late.sorted(), offered.sorted())
    }

    @Test
    fun recovery_deletes_rows_of_files_gone_or_renamed() {
        // Review point 2: a file deleted, one renamed, one moved away, and a folder deleted with its file.
        val gone = file("gone.pdf").also { stored(it) }
        val renamed = file("old-name.pdf").also { stored(it) }
        val folder = file("dir/inside.pdf").also { stored(it) }
        val kept = file("kept.pdf").also { stored(it) }
        // Audit M1: the restores of the files whose absence is established go with their rows; the others stay.
        listOf(gone, kept).forEach { restored.rows[it.path] = RestoredFileEntity(it.path, "a".repeat(64), 1) }
        gone.delete()
        val newName = File(download, "new-name.pdf")
        renamed.renameTo(newName)
        folder.delete()
        folder.parentFile!!.delete()

        val result = run()

        assertNull(row(gone))
        assertNull(row(renamed))
        assertNull(row(folder))
        assertNotNull(row(kept))
        assertNull(restored.rows[gone.path])
        assertNotNull(restored.rows[kept.path])
        assertEquals(3, result.forgotten)
        assertEquals(listOf(newName.path), offered)
    }

    @Test
    fun row_written_after_the_walk_survives_forget() {
        // Review I2 [S22]: a file that arrives after its folder was listed, and whose row the queue writes before the
        // forget step, is present: its row must not be forgotten on the strength of the older listing.
        file("new.pdf")
        var late: File? = null
        onOffer = {
            if (late == null) late = file("late.pdf").also { f -> stored(f) }
        }

        val result = run()

        assertNotNull(row(late!!))
        assertEquals(0, result.forgotten)
    }

    @Test
    fun recovery_that_lost_access_forgets_nothing() {
        val gone = file("gone.pdf").also { stored(it) }
        gone.delete()
        // Granted when the scan starts, withdrawn half way (a listing of a folder without access reads as empty).
        grants = ArrayDeque(listOf(true))
        granted = false

        val result = run()

        assertNotNull(row(gone))
        assertEquals(0, result.forgotten)

        // And with no access at all nothing is read, queued or forgotten.
        file("new.pdf")
        val none = run()
        assertEquals(RecoveryResult(0, 0, unread = 1), none)
        assertNotNull(row(gone))
    }

    /**
     * A pass that could not read everything is not a complete pass, so it cannot end a
     * loss. A folder (or a root) that cannot be listed, or access lost by the end, counts as unread.
     */
    @Test
    fun a_pass_that_could_not_list_a_folder_or_lost_access_is_unread() {
        file("a.pdf")
        assertEquals(0, run().unread)

        unreadable += file("locked/b.pdf").parentFile!!
        assertEquals(1, run().unread)

        unreadable.clear()
        unreadable += download
        assertEquals(1, run().unread)

        unreadable.clear()
        grants = ArrayDeque(listOf(true))
        granted = false
        assertTrue(run().unread > 0)
    }

    /**
     * Review C-1 (Invariant 1): an entry the pass could not stamp is read without following a link. A regular
     * file there, a folder, or an entry whose type cannot be read was not compared: unread, so the pass is not clean.
     * A dangling link or a name gone since the listing is silent.
     */
    @Test
    fun an_entry_that_does_not_stamp_is_unread_unless_gone_or_a_link() {
        val there = file("there.apk")
        assertEquals(0, run().unread)

        unstampable += there
        offered.clear()
        assertEquals("a regular file that does not stamp", 1, run().unread)
        assertTrue(there.path !in offered)

        unstampable.clear()
        java.nio.file.Files
            .createSymbolicLink(File(download, "dangling").toPath(), File(download, "nowhere").toPath())
        assertEquals("a dangling link", 0, run().unread)
        there.delete()
        entries[there] = EntryType.GONE
        assertEquals("gone", 0, run().unread)

        // A folder whose type cannot be read hides its whole subtree: unread, never «a file with no stamp».
        val sub = file("sub/inner.apk").parentFile!!
        entries[sub] = EntryType.UNKNOWN
        assertEquals("a folder of unknown type", 1, run().unread)
    }

    /**
     * Rereview I-1: an entry whose type read fails for real (not through the injected type): its
     * `lstat` fails with ENOTDIR (a child of a regular file), so it is unknown, never gone: unread.
     */
    @Test
    fun an_entry_whose_lstat_really_fails_is_unread() {
        val regular = file("plain.apk")
        assertEquals(0, run().unread)

        extraNames[download] = listOf("plain.apk/child")
        val result = run()

        assertEquals("an entry whose lstat fails is unread", 1, result.unread)
        assertEquals(EntryType.UNKNOWN, FileStamps.entry(File(regular, "child")))
    }

    /**
     * Rereview m-3: a name the listing returns but `lstat` calls gone is a contradiction, not an
     * absence (a name this process cannot address, such as bytes that are not UTF-8, would be skipped for good). The
     * folder is listed once more: still listed ⇒ unknown, so unread; gone between the two looks ⇒ gone.
     */
    @Test
    fun a_listed_name_lstat_calls_gone_is_listed_again() {
        file("real.apk")
        extraNames[download] = listOf("unaddressable.apk")
        assertEquals("still listed: unknown, never gone", 1, run().unread)

        extraNames.clear()
        extraOnce[download] = listOf("vanished.apk")
        assertEquals("gone between the two looks", 0, run().unread)
    }

    /**
     * The file of a name that is not text is offered by its bytes, once it changed; what its listing says counts unread
     * all the same: the watch does not know what happens to it.
     */
    @Test
    fun a_file_whose_name_is_not_text_is_offered_by_its_bytes() {
        val odd = names.file(download, "ff2e61706b", file("../elsewhere.apk"))
        names.folder(download, "fe")
        extraNames[download] = listOf("\uFFFD.apk")
        assertEquals(1, run().unread)
        assertEquals(listOf(odd.path), offered)

        // A name that may not be looked up now could be the same file.
        offered.clear()
        file("busy.apk")
        gate = quietLooks().apply { event(File(download, "busy.apk").path, LookGate.Seen.CREATED) }
        run()
        assertEquals(emptyList<String>(), offered)
    }

    /**
     * Two entries with the same name in one listing count one unread (one of them
     * is not the file it names: on Android 14/15 a name that is not UTF-8 is listed as a valid-looking one, which may
     * be another file's); the file the name opens is still compared. Two equal names that do not open count one too.
     */
    @Test
    fun two_equal_names_in_one_listing_count_one_unread() {
        val real = file("real.apk")
        extraNames[download] = listOf("real.apk")

        val result = run()

        assertEquals("one of the two is not the file it names", 1, result.unread)
        assertEquals(listOf(real.path), offered)
        assertTrue(TestHooks.traced("rt8 rs unread type=DUPLICATE path=${real.path}"))

        extraNames[download] = listOf("unaddressable.apk", "unaddressable.apk")
        assertEquals("two equal names that do not open: one unread", 1, run().unread)
    }

    /**
     * D-6: the doubt of a name listed twice lives in memory only (`Arrivals.doubted`,
     * through the gate), and a process restart loses it. It is rebuilt, not lost: the recovery of the new process's
     * start, with a gate that has heard and doubted nothing, lists the folder, finds the two equal names and counts
     * the name unread again (so the watch stays delayed), although its file has a stored row and is not changed. The
     * new gate doubts it from then on, and only a later listing that has it once settles it.
     */
    @Test
    fun a_new_process_counts_a_folder_with_two_equal_names_unread_at_its_start() {
        var now = 1_000L
        val before = quietLooks { now }
        gate = before
        val real = file("real.apk")
        stored(real)
        extraNames[download] = listOf("real.apk")
        assertEquals("listed twice", 1, run().unread)
        assertTrue(before.arrivals.doubtful(real.path))

        // The process restarts: a new gate, nothing heard, nothing doubted. The folder still lists the name twice.
        now += 1
        val after = quietLooks { now }
        gate = after
        assertFalse("a new process has doubted nothing yet", after.arrivals.doubtful(real.path))
        val start = run()

        assertEquals("the start's recovery counts it again", 1, start.unread)
        assertTrue("the new gate doubts it from its own listing", after.arrivals.doubtful(real.path))
        assertTrue("an unchanged file with a row is not offered; it is still counted", offered.isEmpty())
        assertEquals("its row is kept", FileStatus.COMPLETE, row(real)?.status)

        // Still listed twice: unread at every pass. Listed once by a later listing: settled.
        now += 1
        assertEquals(1, run().unread)
        extraNames.clear()
        now += 1
        assertEquals("listed once, and it opened", 0, run().unread)
        assertFalse(after.arrivals.doubtful(real.path))
    }

    /**
     * A name a listing counted unread or duplicate is settled only by a listing that
     * finds it once and opens it, or does not find it. A later pass that lists it once but may not look it up (a
     * `MODIFY` inside the quiet time) settles nothing: it still counts unread. Then one that looks and opens it does.
     */
    @Test
    fun a_doubted_name_listed_once_and_not_looked_at_is_still_unread() {
        var now = 1_000L
        val looks = quietLooks { now }
        gate = looks
        val real = file("real.apk")
        extraNames[download] = listOf("real.apk")
        assertEquals("listed twice", 1, run().unread)
        assertTrue("the entry that opens does not settle a name listed twice", looks.arrivals.doubtful(real.path))

        extraNames.clear()
        now += 1
        looks.event(real.path, LookGate.Seen.MODIFIED)
        assertEquals("listed once, not looked at: not settled", 1, run().unread)
        assertTrue(TestHooks.traced("rt8 rs unread type=DOUBTED path=${real.path}"))

        now += LookGate.X_MS
        assertEquals("listed once, and it opened", 0, run().unread)
        now += 1
        looks.event(real.path, LookGate.Seen.MODIFIED)
        assertEquals("settled: not looked at is no longer unread", 0, run().unread)
    }

    /**
     * A listing that did not start after the doubt (here the same instant) may not have had the other
     * entry: the name it has once, and that opens, is not settled and still counts unread; a later one settles it.
     */
    @Test
    fun a_doubted_name_that_opens_in_a_listing_not_after_the_doubt_is_still_unread() {
        var now = 1_000L
        gate = quietLooks { now }
        file("real.apk")
        extraNames[download] = listOf("real.apk")
        assertEquals("listed twice", 1, run().unread)

        extraNames.clear()
        assertEquals("the same instant: not settled", 1, run().unread)
        now += 1
        assertEquals("a later listing: settled", 0, run().unread)
    }

    /** A later listing without the name settles it (none there). */
    @Test
    fun a_doubted_name_a_later_listing_lacks_is_settled() {
        var now = 1_000L
        val looks = quietLooks { now }
        gate = looks
        extraNames[download] = listOf("unaddressable.apk")
        assertEquals(1, run().unread)
        val path = File(download, "unaddressable.apk").path
        assertTrue(looks.arrivals.doubtful(path))

        extraNames.clear()
        now += 1
        assertEquals(0, run().unread)
        assertTrue("a listing without it", !looks.arrivals.doubtful(path))
    }

    /**
     * Rereview I-1: a name the listing returns but `lstat` calls gone, whose folder then fails to
     * list again, is unknown, never gone: unread.
     */
    @Test
    fun a_listed_name_gone_whose_folder_fails_to_list_again_is_unread() {
        file("real.apk")
        extraOnce[download] = listOf("unaddressable.apk")
        secondFails[download] = 0

        assertEquals("the second listing failed: unknown, never gone", 1, run().unread)
        assertEquals("listed twice", 2, secondFails[download])
    }

    /**
     * Rereview m-2: an entry a pass could not read is named, at each such pass, in the debug trace
     * (its path, never in a release log), so a file that never stamps can be found.
     */
    @Test
    fun an_unread_entry_is_traced_with_its_path_at_each_pass() {
        val there = file("never-stamps.apk")
        unstampable += there
        val sub = file("sub/inner.apk").parentFile!!
        entries[sub] = EntryType.UNKNOWN

        repeat(2) { pass ->
            run()
            assertTrue("pass $pass", TestHooks.traced("rt8 rs unread type=REGULAR path=${there.path}"))
            assertTrue("pass $pass", TestHooks.traced("rt8 rs unread type=UNKNOWN path=${sub.path}"))
        }
    }

    @Test
    fun recovery_unreadable_parent_forgets_nothing() {
        // [S22]: a folder that cannot be listed (permission denied, an I/O error) says nothing about its files.
        val inside = file("locked/a.pdf").also { stored(it) }
        unreadable += inside.parentFile!!
        // A root that is not mounted or cannot be listed: nothing under it is forgotten either.
        val sd = File(tmp.root, "sdcard/Download")
        val onSd = File(sd, "b.pdf")
        stored(onSd, size = 1, mtime = 1)

        val result = runBlocking { recovery(listOf(WatchedRoot(download, 2), WatchedRoot(sd, 0))).run() }

        assertNotNull(row(inside))
        assertNotNull(results.rows.value[onSd.path])
        assertEquals(0, result.forgotten)
    }

    @Test
    fun restored_file_not_rescanned() {
        // The restore writes the row with the restored file's stamp [S10]: nothing to queue.
        val back = file("evil (restaurado).apk").also { stored(it) }

        run()

        assertTrue(back.path !in offered)
    }

    @Test
    fun absence_needs_access_a_listed_parent_and_no_such_name() {
        val f = File(download, "x.pdf")
        val listed: (File) -> List<String>? = { d -> d.list()?.toList() }

        assertTrue(Absence.established(f, StorageAccess { true }, listed))
        assertEquals(false, Absence.established(f, StorageAccess { false }, listed))
        assertEquals(false, Absence.established(f, StorageAccess { true }) { null })
        // Present in another case (shared storage ignores case): not absent.
        assertEquals(false, Absence.established(f, StorageAccess { true }) { listOf("X.PDF") })
        assertEquals(false, Absence.established(f, StorageAccess { error("app op unreadable") }, listed))
    }

    @Test
    fun a_full_queue_counts_only_what_it_took() {
        file("a.pdf")
        accepts = false

        assertEquals(0, run().queued)
    }

    private companion object {
        const val LIST_AT = 1_700_000_000L
        const val DATE_MS = 1_600_000_000_000L
        const val SETTLE_MS = 20L
        const val YEAR_MS = 365L * 24 * 3_600_000
    }
}
