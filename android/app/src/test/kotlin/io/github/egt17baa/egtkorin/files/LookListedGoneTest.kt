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
 * Re-review 1 of look, m-A (F10), as director decisions-7 §32.1 now says: a listing that no longer has a name the gate
 * knew of (here: created and never written, so no walk looks it up) forgets it (`LookGate.listed`,
 * `RecoveryScan.noteListed`). The name went while no event was heard: a later file at that name, also unheard, is then
 * read. Red with either call removed.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookListedGoneTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun recovery(
        download: File,
        looks: LookGate,
        offered: MutableList<String>,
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
    )

    @Test
    fun a_name_gone_from_a_listing_is_forgotten_and_a_later_file_there_is_read() =
        runTest {
            val download = tmp.newFolder("storage", "Download")
            val looks = quietLooks()
            val offered = mutableListOf<String>()
            val file = File(download, "a.apk").apply { createNewFile() }
            looks.event(file.path, LookGate.Seen.CREATED)
            recovery(download, looks, offered).run()
            assertEquals("created, never written: not looked up", emptyList<String>(), offered)

            // Gone with no event heard (the watch not running then): the listing forgets it.
            file.delete()
            recovery(download, looks, offered).run()
            // Another file at that name, written, still unheard.
            file.writeText("payload")
            recovery(download, looks, offered).run()

            assertEquals(listOf(file.path), offered)
        }
}
