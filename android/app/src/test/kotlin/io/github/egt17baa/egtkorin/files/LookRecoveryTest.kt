// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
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
        results = FakeFileScanDao(Cutter()),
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

            assertTrue("looked up before X: $looked", looked.isNotEmpty() && looked.all { it.first >= listedAt + 3_000 })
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
            looks.readEmptyOpen(f.path)

            val result = recovery(looks).run()

            assertTrue("looked up: $looked", looked.none { it.second == f })
            assertTrue(offered.isEmpty())
            assertEquals("not unread: the periodic check takes it", 0, result.unread)

            recovery(looks, periodic = true).run()

            assertEquals(listOf(f.path), offered)
        }
}
