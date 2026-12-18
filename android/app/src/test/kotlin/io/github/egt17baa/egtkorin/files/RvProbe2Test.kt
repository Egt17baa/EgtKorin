// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The re-review's probe of NI-1 (`rereview-look-1.md`; director decisions-7 §31.1), kept as a test: a closed zero-byte
 * `.nomedia` and `a.pdf` in a quiet folder, read by one recovery and then two periodic checks, never hold the watch
 * behind. Red before §31.1 (`afterRecovery=1 … expected:<0> but was:<1>`): every empty read was taken as empty-open.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RvProbe2Test {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun TestScope.recovery(
        download: File,
        looks: LookGate,
        periodic: Boolean,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = { true },
        access = StorageAccess { true },
        stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
        listDir = { d -> d.list()?.toList() },
        entry = { f -> FileStamps.entry(f) },
        looks = looks,
        periodic = periodic,
    )

    @Test
    fun closed_empty_files_never_hold_the_watch_behind() =
        runTest {
            val download = tmp.newFolder("storage", "Download")
            File(download, ".nomedia").createNewFile()
            File(download, "a.pdf").createNewFile()
            val looks =
                LookGate(
                    xMs = 3_000,
                    elapsedMs = { testScheduler.currentTime },
                    wallMs = { 1_000_000L },
                    folderMtimeMs = { 0L },
                )

            recovery(download, looks, periodic = false).run()
            val afterRecovery = looks.emptyOpenNow.value
            recovery(download, looks, periodic = true).run()
            recovery(download, looks, periodic = true).run()

            assertEquals("afterRecovery=$afterRecovery afterTwoPeriodic", 0, looks.emptyOpenNow.value)
        }
}
