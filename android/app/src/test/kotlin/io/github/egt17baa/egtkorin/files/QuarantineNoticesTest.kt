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
import java.net.URLEncoder
import java.nio.file.Files

/** What a card says of the files [names], each one told with its name as its key, and of [more]. */
internal fun toldOf(
    vararg names: String,
    more: Int = 0,
) = Told(names.map { NoticeFile(it, URLEncoder.encode(it, "UTF-8")) }, more)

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

    private fun left(
        name: String,
        key: String = name,
    ) = store().tell(NoticeKind.LEFT_BEHIND, name, key)

    @Test
    fun what_is_told_is_kept_by_kind_and_once_until_closed() {
        val names = listOf("a.apk", "con espacio, ñ + % 100.pdf", "two\nlines", "left-behind b", "")
        names.forEach(::left)
        names.forEach(::left)
        store().tell(NoticeKind.STILL_IN_PLACE, "a.apk", "a.apk")
        assertEquals(Notices(toldOf(*names.toTypedArray()), toldOf("a.apk")), store().read())
        assertEquals("each one reached the disk whole", file.readText(), synced.last())
        assertEquals(names.size + 1, synced.size)

        left("new.apk")
        store().close(NoticeKind.LEFT_BEHIND, toldOf(*names.toTypedArray()))
        assertEquals("told since the card was drawn", toldOf("new.apk"), store().read().leftBehind)
        store().close(NoticeKind.LEFT_BEHIND, toldOf("new.apk"))
        assertEquals(Notices(stillInPlace = toldOf("a.apk")), store().read())
        store().close(NoticeKind.STILL_IN_PLACE, toldOf("a.apk"))
        assertEquals(Notices(), store().read())
        assertFalse(file.exists())
    }

    /** The key, never the name, says whether two are the same; closing a card takes away only the file that it said. */
    @Test
    fun two_files_of_one_name_are_told_and_closed_apart() {
        left("a.apk", "/made up/one/a.apk")
        val card = store().read().leftBehind
        left("a.apk", "/made up/two/a.apk")
        left("renamed.apk", "/made up/one/a.apk")
        assertEquals(listOf("a.apk", "a.apk"), store().read().leftBehind.names)
        store().close(NoticeKind.LEFT_BEHIND, card)
        val rest = store().read().leftBehind
        assertEquals(listOf("a.apk"), rest.names)
        assertFalse("the other one", card.files.single() == rest.files.single())
        // The same file may be told of both kinds.
        store().tell(NoticeKind.STILL_IN_PLACE, "a.apk", "/made up/two/a.apk")
        assertEquals(1, store().read().stillInPlace.count)
        store().close(NoticeKind.LEFT_BEHIND, rest)
        assertEquals(listOf(0, 1), store().read().run { listOf(leftBehind.count, stillInPlace.count) })
    }

    @Test
    fun past_the_bound_the_number_still_goes_up() {
        val names = (1..QuarantineNotices.MAX_NAMED).map { "$it.apk" }
        names.forEach(::left)
        left("one more.apk")
        store().tell(NoticeKind.STILL_IN_PLACE, "another.apk", "another.apk")
        left("and one.apk")
        left("1.apk")
        val said = store().read()
        assertEquals(Notices(toldOf(*names.toTypedArray(), more = 2), Told(more = 1)), said)
        assertEquals(102, said.leftBehind.count)
        store().close(NoticeKind.LEFT_BEHIND, toldOf(*names.toTypedArray(), more = 1))
        assertEquals("one was told since", Told(more = 1), store().read().leftBehind)
    }

    /** What can be read is said, a name that cannot is counted, and the next notice is kept with them. */
    @Test
    fun a_damaged_file_says_what_can_be_read() {
        file.parentFile!!.mkdirs()
        val lines = listOf("left-behind a.apk", "left-behind %zz", "nonsense", "", "left-behind+x", "still-in-place")
        file.writeBytes(lines.joinToString("\n").toByteArray() + byteArrayOf(0, -1, -2))
        // Of the first form, which had no key.
        val old = NoticeFile("a.apk")
        assertEquals(Notices(Told(listOf(old), more = 2), Told(more = 1)), store().read())
        left("b.apk")
        assertEquals(Told(toldOf("b.apk").files.let { listOf(old) + it }, more = 2), store().read().leftBehind)
        store().close(NoticeKind.LEFT_BEHIND, Told(listOf(old), more = 2))
        assertEquals(toldOf("b.apk"), store().read().leftBehind)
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
        assertEquals(toldOf("a.apk"), store().read().leftBehind)
    }

    /** One read that fails: [act] runs then, and what the file held is back after it, unless it was written over. */
    private fun unreadable(act: () -> Unit) {
        val aside = File(file.path + ".aside")
        assertTrue(file.renameTo(aside))
        Files.createSymbolicLink(file.toPath(), tmp.newFolder().toPath())
        act()
        if (Files.isSymbolicLink(file.toPath())) {
            Files.delete(file.toPath())
            assertTrue(aside.renameTo(file))
        }
    }

    /** What is there and cannot be read may say anything: closing one card never takes the rest away unread. */
    @Test
    fun a_close_that_cannot_read_the_notices_throws_and_deletes_nothing() {
        left("a.apk")
        store().tell(NoticeKind.STILL_IN_PLACE, "b.apk", "b.apk")
        val before = store().read()
        unreadable {
            val closed = runCatching { store().close(NoticeKind.LEFT_BEHIND, before.leftBehind) }
            assertTrue("$closed", closed.exceptionOrNull() is IOException)
            assertTrue("nothing is deleted", Files.isSymbolicLink(file.toPath()))
        }
        assertEquals(before, store().read())
        store().close(NoticeKind.LEFT_BEHIND, before.leftBehind)
        assertEquals(Notices(stillInPlace = before.stillInPlace), store().read())
        store().close(NoticeKind.STILL_IN_PLACE, before.stillInPlace)
        store().close(NoticeKind.STILL_IN_PLACE, before.stillInPlace)
        assertFalse("no file: nothing is kept, and nothing throws", file.exists())
    }

    /** The next notice starts the file over, and says that there may have been others. */
    @Test
    fun a_notice_told_over_an_unreadable_file_says_that_there_may_be_more() {
        left("a.apk")
        unreadable { store().tell(NoticeKind.STILL_IN_PLACE, "b.apk", "b.apk") }
        val said = store().read()
        assertEquals("one without a name", listOf(0, 1), said.leftBehind.run { listOf(names.size, more) })
        assertEquals(listOf("b.apk"), said.stillInPlace.names)
        assertEquals(0, said.stillInPlace.more)
    }
}
