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
 * Director decisions-7 §25.3.4 and §33.1 for the recovery scan (start, loss, MediaStore, the 15-minute check): the
 * names of a folder that changed within X are looked up X after its listing, never before; a file created and never
 * written is looked up only by the periodic check; a name with a MODIFY within the quiet time by none.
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

    /**
     * Director decisions-7 §33.1, §35.1: a file whose CREATE was heard, never written nor closed, is empty by the
     * kernel's word: no recovery looks it up (nor counts it unread), the periodic check included (m-4); its close lets
     * them.
     */
    @Test
    fun a_file_created_and_never_written_is_looked_up_by_no_recovery_until_its_close() =
        runTest {
            val f = File(download, "open.bin").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)

            val result = recovery(looks).run()
            recovery(looks, periodic = true).run()

            assertTrue("looked up: $looked", looked.none { it.second == f })
            assertTrue(offered.isEmpty())
            assertEquals("not unread: empty by the kernel's word", 0, result.unread)

            looks.event(f.path, LookGate.Seen.CLOSED)
            recovery(looks).run()

            assertEquals(listOf(f.path), offered)
        }

    /** §33.1: a recovery, periodic or not, skips a name with a MODIFY within the quiet time; the watch reads it. */
    @Test
    fun a_name_modified_within_the_quiet_time_is_not_looked_up_by_a_recovery() =
        runTest {
            val f = File(download, "busy.pdf").apply { writeText("half") }
            // The folder's own event does not make the recovery wait (m-6): only the MODIFY rule is tried here.
            val looks =
                LookGate(
                    xMs = 3_000,
                    elapsedMs = { testScheduler.currentTime },
                    wallMs = { 1_000_000L },
                    folderMtimeMs = { folderMtime },
                    eventsWait = false,
                )
            looks.event(f.path, LookGate.Seen.CREATED)
            looks.event(f.path, LookGate.Seen.MODIFIED)

            recovery(looks).run()
            recovery(looks, periodic = true).run()

            assertTrue("looked up: $looked", looked.none { it.second == f })
            assertTrue(offered.isEmpty())
        }

    /**
     * §31.1, §36.2: moved in since its CREATE (a MOVED_TO reaches the gate), the file is offered by a recovery and is
     * «may have been written»: its zero-byte read is §19.1's failure row (ModifyReadsEmptyTest), no longer a normal
     * row.
     */
    @Test
    fun a_move_in_is_offered_by_a_recovery_and_may_have_been_written() =
        runTest {
            val f = File(download, "done.pdf").apply { createNewFile() }
            val looks = gate()
            looks.event(f.path, LookGate.Seen.CREATED)
            looks.event(f.path, LookGate.Seen.MOVED_IN)

            recovery(looks).run()

            assertEquals(listOf(f.path), offered)
            assertTrue(looks.mayHaveBeenWritten(f.path, null))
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
