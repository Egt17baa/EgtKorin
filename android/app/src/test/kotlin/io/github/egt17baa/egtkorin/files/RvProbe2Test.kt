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
 * The re-review's probe of NI-1 (`rereview-look-1.md`; director decisions-7 §31.1), kept as a test, as §33.1 now
 * says: a zero-byte `.nomedia` and `a.pdf` the gate heard nothing of, in a quiet folder, are ordinary names (their
 * row is §42.1's neutral one), offered by one recovery (§33.1 removed the «behind» state the probe was about).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RvProbe2Test {
    @get:Rule
    val tmp = TemporaryFolder()

    private val offered = mutableListOf<String>()

    private fun TestScope.recovery(
        download: File,
        looks: LookGate,
        periodic: Boolean,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = {
            offered += it
            true
        },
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

            assertEquals(setOf(".nomedia", "a.pdf"), offered.map { File(it).name }.toSet())
        }
}
