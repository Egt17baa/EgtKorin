// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes

/**
 * Director decisions-7 §25.3.4 for the weekly pass and «Análisis completo»: the walk does not look up the names of a
 * folder that changed within X before X after its listing; the names of a folder quiet for X are looked up at once.
 */
class LookFullScanTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private var elapsed = 0L

    /** Each lookup, with the clock at the time. */
    private val looked = mutableListOf<Pair<String, Long>>()

    private fun walker(
        root: File,
        folderMtime: Long,
        looks: LookGate =
            LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { 1_000_000L }, folderMtimeMs = { folderMtime }),
    ) = FullScanWalker(
        { listOf(root) },
        { emptyList() },
        readAttributes = {
            looked += it.name to elapsed
            Files.readAttributes(it.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        },
        looks = looks,
        sleep = { elapsed += it },
    )

    @Test
    fun a_folder_changed_within_x_has_its_names_looked_up_x_after_its_listing() {
        val root = tmp.newFolder("storage")
        File(root, "new.bin").writeText("being written")
        File(root, "sub").mkdir()
        File(root, "sub/inner.bin").writeText("x")

        val files = walker(root, folderMtime = 1_000_000L).walk(null).toList()

        assertEquals(listOf("new.bin", "inner.bin"), files.map { it.name })
        // Root listed at 0: its names at 3 000; «sub» listed at 3 000: its name at 6 000.
        assertEquals(listOf("new.bin" to 3_000L, "sub" to 3_000L, "inner.bin" to 6_000L), looked)
    }

    @Test
    fun a_folder_quiet_for_x_has_its_names_looked_up_at_once() {
        val root = tmp.newFolder("storage")
        File(root, "old.bin").writeText("x")

        val files = walker(root, folderMtime = 1_000_000L - 3_000L).walk(null).toList()

        assertEquals(listOf("old.bin"), files.map { it.name })
        assertEquals(listOf("old.bin" to 0L), looked)
        assertTrue(elapsed == 0L)
    }

    /**
     * Decisions-7 §30.3 (c9adc81 changed): a full pass, weekly or manual, looks at a name read empty and open once per
     * pass. A pass that skips a file it knows is there has not read everything, and «pass complete» is a positive
     * (Invariant 1); one lookup per pass is not timed by the writer.
     */
    @Test
    fun a_full_pass_looks_up_an_empty_open_name_once() {
        val root = tmp.newFolder("storage")
        val held = File(root, "held.bin").apply { createNewFile() }
        File(root, "old.bin").writeText("x")
        val looks =
            LookGate(
                xMs = 3_000,
                elapsedMs = { elapsed },
                wallMs = { 1_000_000L },
                folderMtimeMs = { 0L },
                // The CREATE heard here is about [held]'s being open (§31.1), not about the folder's quiet (m-6).
                eventsWait = false,
            )
        // §33.1: created and never written (the look round's «empty open» name is now this one).
        looks.event(held.path, LookGate.Seen.CREATED)
        assertTrue(looks.unwritten(held.path))

        val files = walker(root, folderMtime = 0L, looks = looks).walk(null).toList()

        assertEquals(listOf("held.bin", "old.bin"), files.map { it.name })
        assertEquals(listOf("held.bin" to 0L, "old.bin" to 0L), looked)
    }
}
