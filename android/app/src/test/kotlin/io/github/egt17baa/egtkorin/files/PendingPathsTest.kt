// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** Audit D-1: what the watch offers is scanned by risk first, so a flood of junk cannot hold a payload back. */
class PendingPathsTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** For the order only: a path ending in `.apk` is urgent, the rest bulk. */
    private val byName = PendingPaths(urgent = { it.endsWith(".apk") })

    @Test
    fun apk_offered_after_ten_thousand_files_is_in_the_first_batch() {
        repeat(9_999) { assertTrue(byName.add("/storage/Download/junk/f$it.txt")) }
        assertTrue(byName.add("/storage/Download/zzz.apk"))

        val first = byName.take(64)

        assertEquals("/storage/Download/zzz.apk", first.first())
        assertEquals(10_000 - 64, byName.size)
    }

    @Test
    fun a_full_bulk_never_refuses_an_urgent_path() {
        val small = PendingPaths(maxBulk = 3, maxUrgent = 2, urgent = { it.endsWith(".apk") || it.endsWith(".zip") })
        repeat(3) { assertTrue(small.add("/d/f$it.txt")) }

        assertFalse(small.add("/d/one-more.txt"))
        assertTrue(small.add("/d/a.apk"))
        assertTrue(small.add("/d/b.zip"))
        assertFalse(small.add("/d/c.apk"))
        // Already waiting is taken, whatever the room.
        assertTrue(small.add("/d/f0.txt"))
        assertEquals(5, small.size)
    }

    /** Review m6: a name alone promotes nothing (junk named `.zip` is bulk); only a real container's first bytes do. */
    @Test
    fun a_risky_name_without_a_container_is_not_urgent() {
        val junk = File(tmp.root, "junk.zip").apply { writeText("not an archive") }
        val apk = File(tmp.root, "x.apk").apply { writeText("not an apk") }

        assertFalse(FilePriority.urgent(junk.path))
        assertFalse(FilePriority.urgent(apk.path))
    }

    /** Review m6: what a pass did not reach goes back to the line it came from, without reading any file again. */
    @Test
    fun put_back_keeps_each_path_in_its_line_without_reading_it() {
        var reads = 0
        val lines =
            PendingPaths(urgent = {
                reads++
                false
            })
        assertTrue(lines.add("/d/payload", isUrgent = true))
        assertTrue(lines.add("/d/junk", isUrgent = false))

        val taken = lines.take(2)
        assertTrue(lines.add("/d/later", isUrgent = false))
        lines.putBack(taken)

        assertEquals(0, reads)
        assertEquals(listOf("/d/payload", "/d/junk", "/d/later"), lines.take(3))
    }

    /** Review m6: a full urgent line does not refuse a path: it waits in the bulk instead. */
    @Test
    fun a_full_urgent_line_hands_a_path_to_the_bulk() {
        val small = PendingPaths(maxBulk = 3, maxUrgent = 1)
        assertTrue(small.add("/d/a", isUrgent = true))
        assertTrue(small.add("/d/b", isUrgent = true))

        assertEquals(2, small.size)
        assertEquals(listOf("/d/a", "/d/b"), small.take(2))
    }

    @Test
    fun risky_contents_are_urgent() {
        // A payload with a harmless name is told by its first bytes: a ZIP (an APK), an ELF, a DEX.
        val zip = File(tmp.root, "photo.jpg").apply { writeBytes(byteArrayOf(0x50, 0x4b, 0x03, 0x04, 0, 0)) }
        val elf = File(tmp.root, "readme.txt").apply { writeBytes(byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2)) }
        val dex = File(tmp.root, "data.bin").apply { writeBytes("dex\n035\u0000".toByteArray()) }
        val text = File(tmp.root, "plain.txt").apply { writeText("hello") }
        assertTrue(FilePriority.urgent(zip.path))
        assertTrue(FilePriority.urgent(elf.path))
        assertTrue(FilePriority.urgent(dex.path))
        assertFalse(FilePriority.urgent(text.path))
        assertFalse("a file that cannot be read is not urgent", FilePriority.urgent(File(tmp.root, "gone").path))
    }
}
