// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/** The notices of the quarantine are kept until the user closes them. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QuarantineNoticesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val file by lazy { File(tmp.root, "private/notices") }
    private val synced = mutableListOf<String>()

    /** A process's store: nothing is remembered from another one. */
    private fun store() = QuarantineNotices(file) { synced += if (file.exists()) file.readText() else "" }

    private fun left(name: String) = store().tell(NoticeKind.LEFT_BEHIND, name)

    @Test
    fun what_is_told_is_kept_by_kind_and_once_until_closed() {
        val names = listOf("a.apk", "con espacio, ñ + % 100.pdf", "two\nlines", "left-behind b", "")
        names.forEach(::left)
        names.forEach(::left)
        store().tell(NoticeKind.STILL_IN_PLACE, "a.apk")
        assertEquals(Notices(Told(names), Told(listOf("a.apk"))), store().read())
        assertFalse("only the name is kept", tmp.root.path in file.readText())
        assertEquals("each one reached the disk whole", file.readText(), synced.last())
        assertEquals(names.size + 1, synced.size)

        left("new.apk")
        store().close(NoticeKind.LEFT_BEHIND, Told(names))
        assertEquals("told since the card was drawn", Told(listOf("new.apk")), store().read().leftBehind)
        store().close(NoticeKind.LEFT_BEHIND, Told(listOf("new.apk")))
        assertEquals(Notices(stillInPlace = Told(listOf("a.apk"))), store().read())
        store().close(NoticeKind.STILL_IN_PLACE, Told(listOf("a.apk")))
        assertEquals(Notices(), store().read())
        assertFalse(file.exists())
    }

    @Test
    fun past_the_bound_the_number_still_goes_up() {
        val names = (1..QuarantineNotices.MAX_NAMED).map { "$it.apk" }
        names.forEach(::left)
        left("one more.apk")
        store().tell(NoticeKind.STILL_IN_PLACE, "another.apk")
        left("and one.apk")
        left("1.apk")
        val said = store().read()
        assertEquals(Notices(Told(names, more = 2), Told(more = 1)), said)
        assertEquals(102, said.leftBehind.count)
        store().close(NoticeKind.LEFT_BEHIND, Told(names, more = 1))
        assertEquals("one was told since", Told(more = 1), store().read().leftBehind)
    }

    /** What can be read is said, a name that cannot is counted, and the next notice is kept with them. */
    @Test
    fun a_damaged_file_says_what_can_be_read() {
        file.parentFile!!.mkdirs()
        val lines = listOf("left-behind a.apk", "left-behind %zz", "nonsense", "", "left-behind+x", "still-in-place")
        file.writeBytes(lines.joinToString("\n").toByteArray() + byteArrayOf(0, -1, -2))
        assertEquals(Notices(Told(listOf("a.apk"), more = 2), Told(more = 1)), store().read())
        left("b.apk")
        assertEquals(Told(listOf("a.apk", "b.apk"), more = 2), store().read().leftBehind)
    }

    @Test
    fun a_file_that_cannot_be_read_or_written_never_crashes_a_read_and_a_notice_not_kept_throws() {
        assertTrue(file.mkdirs())
        File(file, "in the way").writeText("")
        assertEquals(Notices(), store().read())
        assertTrue(runCatching { left("a.apk") }.exceptionOrNull() is IOException)
        assertTrue(file.deleteRecursively())
        left("a.apk")
        // The process died, or the disk filled, while the next text was being written.
        File(file.path + DURABLE_TEMP).writeText("left-behind hal")
        assertEquals(Told(listOf("a.apk")), store().read().leftBehind)
    }
}
