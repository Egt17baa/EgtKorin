// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Re-review 1 of look, m-A (F10): the periodic check's listing ends «behind» for an empty-open name its folder no
 * longer has (director decisions-7 §28.1 step 1, `LookGate.listed`, `RecoveryScan.noteListed`). The name went while no
 * event was heard: nothing else would ever end it. Red with either call removed.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookListedGoneTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun recovery(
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
    fun an_empty_open_name_gone_from_the_periodic_listing_is_no_longer_behind() =
        runTest {
            val download = tmp.newFolder("storage", "Download")
            val looks = quietLooks()
            val file = File(download, "a.apk").apply { createNewFile() }
            looks.event(file.path, LookGate.Seen.CREATED)
            recovery(download, looks, periodic = false).run()
            assertEquals("read empty and open", 1, looks.emptyOpenNow.value)

            // Gone with no event heard (the watch not running then).
            file.delete()
            recovery(download, looks, periodic = true).run()

            assertEquals("gone from the listing", 0, looks.emptyOpenNow.value)
        }
}
