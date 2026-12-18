// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Director decisions-7 §25.3.3 and .4 for the recovery scan (start, loss, MediaStore, the 15-minute check): the names
 * of a folder that changed within X are looked up X after its listing, never before; a file whose first look read it
 * empty, with no close since, is looked up only by the periodic check.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookRecoveryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val results = FakeFileScanDao(Cutter())
    private val offered = mutableListOf<String>()

    /** Every lookup (`lstat` for the type, `stat` for the stamp) with the virtual time it was made at. */
    private val looked = mutableListOf<Pair<Long, File>>()
    private var listedAt = -1L
    private var folderMtime = 0L

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun TestScope.recovery(
        looks: LookGate,
        periodic: Boolean = false,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = results,
        restored = FakeRestoredFileDao(Cutter()),
        queue = { path -> true.also { offered += path } },
        access = StorageAccess { true },
        stamp = { f ->
            looked += testScheduler.currentTime to f
            if (f.isFile) FakeQuarantineFs.identityOf(f) else null
        },
        listDir = { d ->
            if (listedAt < 0) listedAt = testScheduler.currentTime
            d.list()?.toList()
        },
        entry = { f ->
            looked += testScheduler.currentTime to f
            FileStamps.entry(f)
        },
        looks = looks,
        periodic = periodic,
    )

    private fun TestScope.gate() =
        LookGate(
            xMs = 3_000,
            elapsedMs = { testScheduler.currentTime },
            wallMs = { 1_000_000L },
            folderMtimeMs = { folderMtime },
        )

    @Test
    fun the_names_of_a_folder_changed_within_x_are_looked_up_x_after_its_listing() =
        runTest {
            folderMtime = 1_000_000L
            val f = File(download, "new.bin").apply { writeText("being written") }

            recovery(gate()).run()

            assertTrue(
                "looked up before X: $looked",
                looked.isNotEmpty() && looked.all { it.first >= listedAt + 3_000 },
            )
            assertEquals(listOf(f.path), offered)
        }

    @Test
    fun the_names_of_a_quiet_folder_are_looked_up_at_once() =
        runTest {
            File(download, "old.bin").writeText("there for long")

            recovery(gate()).run()

            assertEquals(0L, looked.first().first)
        }

    @Test
    fun an_empty_open_file_is_looked_up_by_the_periodic_check_only() =
        runTest {
            val f = File(download, "open.bin").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)
            looks.readEmptyOpen(f.path)

            val result = recovery(looks).run()

            assertTrue("looked up: $looked", looked.none { it.second == f })
            assertTrue(offered.isEmpty())
            assertEquals("not unread: the periodic check takes it", 0, result.unread)

            recovery(looks, periodic = true).run()

            assertEquals(listOf(f.path), offered)
        }

    /**
     * Review I-1 (look): an empty read by a recovery is recorded like the debouncer's, so no later recovery looks the
     * file up again and none offers it (the queue would open it twice); the periodic check still looks and offers it.
     */
    @Test
    fun an_empty_read_by_a_recovery_is_not_looked_up_again_before_the_periodic_check() =
        runTest {
            val f = File(download, "slow.pdf").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)

            recovery(looks).run()
            assertTrue("looked up once by this pass: $looked", looked.any { it.second == f })
            assertTrue("an empty read is not offered: $offered", offered.isEmpty())
            looked.clear()

            recovery(looks).run()
            assertTrue("looked up again: $looked", looked.none { it.second == f })
            assertTrue(offered.isEmpty())

            recovery(looks, periodic = true).run()
            assertEquals(listOf(f.path), offered)
        }

    /**
     * Director decisions-7 §31.1 (NI-1, option (a)): a name is empty-open only when this process saw its CREATE and no
     * CLOSE_WRITE, MOVED_TO or DELETE since. Its CREATE and no close: a recovery that reads it empty puts the watch
     * behind and does not offer it.
     */
    @Test
    fun a_create_with_no_close_then_a_recovery_reads_zero_is_behind() =
        runTest {
            val f = File(download, "held.pdf").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)

            recovery(looks).run()

            assertEquals("behind", 1, looks.emptyOpenNow.value)
            assertTrue("not offered: $offered", offered.isEmpty())
        }

    /** §31.1: closed since its CREATE, a zero-byte file read by a recovery is a normal row, offered; not behind. */
    @Test
    fun a_close_then_a_recovery_reads_zero_is_not_behind_and_a_normal_row() =
        runTest {
            val f = File(download, "done.pdf").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)
            looks.event(f.path, LookGate.Seen.ENDED)

            recovery(looks).run()

            assertEquals("not behind", 0, looks.emptyOpenNow.value)
            assertEquals(listOf(f.path), offered)
        }

    /** §31.1: its CREATE and no close, still empty at the periodic check: still behind (the check offers it). */
    @Test
    fun still_empty_at_the_periodic_check_with_no_close_is_still_behind() =
        runTest {
            val f = File(download, "still.pdf").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)

            recovery(looks).run()
            recovery(looks, periodic = true).run()
            recovery(looks, periodic = true).run()

            assertEquals("still behind", 1, looks.emptyOpenNow.value)
        }

    @Test
    fun the_zero_row_trace_looks_up_no_name_of_a_folder_changed_within_x() =
        runTest {
            val scan = recovery(gate())
            scan.run()
            val f = File(download, "z.bin").apply { writeText("being written") }
            results.upsert(zeroRow(f.path))
            folderMtime = 1_000_000L
            looked.clear()

            scan.traceZeroRows()

            assertTrue("looked up: $looked", looked.none { it.second == f })

            folderMtime = 0L
            scan.traceZeroRows()

            assertEquals(listOf(f), looked.map { it.second })
        }

    private fun zeroRow(path: String) =
        FileScanResultEntity(
            path = path,
            size = 0,
            mtimeMs = 1,
            sha256 = null,
            verdict = FileVerdict.NO_MATCH,
            status = FileStatus.COMPLETE,
            findings = emptyList(),
            issues = emptyList(),
            entries = 0,
            analyzerVersion = 1,
            hashesListAtUnix = null,
            scannedAtMs = 0,
            moveFailure = null,
            alertedKind = null,
        )
}
