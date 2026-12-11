// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

class NoticeTest {
    private fun notice(text: String) = Notice { ByteArrayInputStream(text.toByteArray()) }

    @Test
    fun `notice_asset_read_once_and_bounded - one open for any number of calls, and a long file throws`() {
        var opened = 0
        val notice =
            Notice {
                opened++
                ByteArrayInputStream("EgtKorin\n".toByteArray())
            }
        assertEquals("EgtKorin\n", notice.text())
        notice.sections()
        notice.text()
        assertEquals(1, opened)

        val limit = 256 * 1024
        assertEquals(limit, notice(" ".repeat(limit)).text().length)
        try {
            notice(" ".repeat(limit + 1)).text()
            fail("a NOTICE over 256 KiB must not be read")
        } catch (_: IOException) {
        }
    }

    @Test
    fun `missing_notice_throws - an asset that is not there is an IOException, not a crash of the reader`() {
        val notice = Notice { throw FileNotFoundException("NOTICE") }
        try {
            notice.text()
            fail("text() of a missing asset must throw")
        } catch (_: IOException) {
        }
        try {
            notice.sections()
            fail("sections() of a missing asset must throw")
        } catch (_: IOException) {
        }
    }

    @Test
    fun `sections_split_on_underlined_titles - the text before the first title is a section of its own`() {
        val text =
            "EgtKorin\nCopyright 2026\n\nThird-party notices\n-------------------\n- a (MIT)\n- b (ISC)\n\n" +
                "Data\n----\n- c\n"
        assertEquals(
            listOf(
                NoticeSection("", "EgtKorin\nCopyright 2026"),
                NoticeSection("Third-party notices", "- a (MIT)\n- b (ISC)"),
                NoticeSection("Data", "- c"),
            ),
            notice(text).sections(),
        )
    }

    @Test
    fun `sections handle CRLF, a dashed line that underlines nothing, and an empty file`() {
        assertEquals(
            listOf(NoticeSection("T", "x")),
            notice("T\r\n---\r\nx\r\n").sections(),
        )
        assertEquals(listOf(NoticeSection("", "---\ntext")), notice("---\ntext").sections())
        assertEquals(emptyList<NoticeSection>(), notice("").sections())
    }

    @Test
    fun `bundled_notice_has_eset_bsd_full_text - the repository NOTICE keeps the BSD-2-Clause notice and licence`() {
        val file =
            generateSequence(File("").absoluteFile) { it.parentFile }
                .map { File(it, "NOTICE") }
                .first { it.isFile }
        val text = Notice { file.inputStream() }.text()
        assertTrue(text.contains("ESET malware-ioc (BSD-2-Clause)"))
        assertTrue(text.contains("Copyright (c) 2014-2018 ESET spol. s r.o."))
        assertTrue(text.contains("Redistributions in binary form must reproduce"))
    }
}
