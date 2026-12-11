// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
        assertEquals(limit, notice("x".repeat(limit)).text().length)
        try {
            notice("x".repeat(limit + 1)).text()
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
    fun `sections handle CRLF and a dashed line that underlines nothing`() {
        assertEquals(
            listOf(NoticeSection("T", "x")),
            notice("T\r\n---\r\nx\r\n").sections(),
        )
        assertEquals(listOf(NoticeSection("", "---\ntext")), notice("---\ntext").sections())
    }

    @Test
    fun `empty_notice_is_unreadable - an empty or blank NOTICE throws, so the screen says it cannot be read`() {
        for (text in listOf("", " \n\n\t\r\n")) {
            assertUnreadable(notice(text))
        }
    }

    @Test
    fun `malformed_utf8_is_unreadable - a decoding error throws, never replacement characters`() {
        // A truncated two-byte sequence, a lone continuation byte, and an overlong encoding of '/'.
        for (bytes in listOf(
            byteArrayOf(0x41, 0xC3.toByte()),
            byteArrayOf(0x80.toByte(), 0x41),
            byteArrayOf(0xC0.toByte(), 0xAF.toByte()),
        )) {
            assertUnreadable(Notice { ByteArrayInputStream(bytes) })
        }
        // Valid multi-byte UTF-8 is read as it is.
        assertEquals("Écrit — ok\n", Notice { ByteArrayInputStream("Écrit — ok\n".toByteArray(Charsets.UTF_8)) }.text())
    }

    private fun assertUnreadable(notice: Notice) {
        try {
            notice.text()
            fail("text() must throw")
        } catch (_: IOException) {
        }
        try {
            notice.sections()
            fail("sections() must throw")
        } catch (_: IOException) {
        }
    }

    @Test
    fun `bundled_notice_sections_keep_every_line - sectioning the real NOTICE drops only blank and underline lines`() {
        val file = repositoryNotice()
        val kept =
            file
                .readText(Charsets.UTF_8)
                .split('\n')
                .filter { line -> line.isNotBlank() && !(line.length >= 3 && line.all { it == '-' }) }
        val sections = Notice { file.inputStream() }.sections()
        val shown =
            sections.flatMap { s ->
                val title = if (s.title.isEmpty()) emptyList() else listOf(s.title)
                title + s.body.split('\n').filter { it.isNotBlank() }
            }
        assertEquals(kept, shown)
        assertTrue(sections.any { it.body.contains("Redistributions in binary form must reproduce") })
    }

    private fun repositoryNotice(): File =
        generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "NOTICE") }
            .first { it.isFile }

    @Test
    fun `bundled_notice_has_echap_cc_by_credit - the repository NOTICE holds the whole Echap CC BY block`() {
        // The same string as ECHAP_NOTICE in scripts/test_data_files.py (Task 7c, director S7).
        val echap =
            "- Stalkerware Indicators of Compromise, by Echap (maintained by Julien Voisin and Tek) -\n" +
                "  https://github.com/AssoEchap/stalkerware-indicators - files samples.csv (SHA256 column) and\n" +
                "  generated/hosts - licensed under CC BY 4.0\n" +
                "  (https://creativecommons.org/licenses/by/4.0/). Provided \"as is\", without warranties; see\n" +
                "  the licence, section 5. The source states: \"there is no guarantee that it is accurate\".\n" +
                "  Modified by EgtKorin: entries normalised, deduplicated, filtered (EgtKorin allow-lists and\n" +
                "  corrections) and merged with other lists, then compiled to the EgtKorin binary list format.\n" +
                "  No cooperation, partnership or endorsement by Echap is implied.\n"
        val text = Notice { repositoryNotice().inputStream() }.text()
        assertTrue(text.contains(echap))
        assertTrue(text.indexOf(echap) > text.indexOf("ESET spol. s r.o."))
    }

    @Test
    fun `bundled_notice_has_eset_bsd_full_text - the repository NOTICE keeps the BSD-2-Clause notice and licence`() {
        val file = repositoryNotice()
        val text = Notice { file.inputStream() }.text()
        assertTrue(text.contains("ESET malware-ioc (BSD-2-Clause)"))
        assertTrue(text.contains("Copyright (c) 2014-2018 ESET spol. s r.o."))
        assertTrue(text.contains("Redistributions in binary form must reproduce"))
    }
}
