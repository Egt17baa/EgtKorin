// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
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
            var clock = 0L
            val looks = quietLooks { clock }
            val offered = mutableListOf<String>()
            val file = File(download, "a.apk").apply { createNewFile() }
            looks.event(file.path, LookGate.Seen.CREATED)
            // Re-review m-3: a listing forgets only what was heard before it started.
            clock = 1L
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

    /** Re-review m-3: a name created while its folder is read is not in that listing, and is not forgotten as gone. */
    @Test
    fun a_name_created_while_its_folder_is_listed_is_not_forgotten() =
        runTest {
            val download = tmp.newFolder("storage", "Download")
            val looks = quietLooks()
            val made = File(download, "new.bin")
            RecoveryScan(
                roots = { listOf(WatchedRoot(download, 2)) },
                results = FakeFileScanDao(Cutter()),
                restored = FakeRestoredFileDao(Cutter()),
                queue = { true },
                access = StorageAccess { true },
                stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
                listDir = { d ->
                    val names = d.list()?.toList()
                    // Created (and heard) after the folder was read, before the pass tells the gate of the listing.
                    if (d == download && !made.exists()) {
                        made.createNewFile()
                        looks.event(made.path, LookGate.Seen.CREATED)
                    }
                    names
                },
                entry = { f -> FileStamps.entry(f) },
                looks = looks,
            ).run()

            assertTrue("still unwritten", looks.unwritten(made.path))
        }

    /** §36.4 m-4: the listings' starts are kept for the running pass only, not for every folder ever listed. */
    @Test
    fun the_listing_starts_are_cleared_at_the_start_of_each_pass() =
        runTest {
            val download = tmp.newFolder("storage", "Download")
            val sub = File(download, "sub").apply { mkdirs() }
            val scan = recovery(download, quietLooks(), mutableListOf())
            scan.run()
            assertEquals("Download and sub", 2, scan.listingsKept)

            assertTrue(sub.delete())
            scan.run()

            assertEquals("only Download", 1, scan.listingsKept)
        }
}
