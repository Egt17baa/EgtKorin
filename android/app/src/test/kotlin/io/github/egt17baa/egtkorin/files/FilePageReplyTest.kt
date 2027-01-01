// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.lists.JsonException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The strict reader of a large file's page (docs/formats.md): what does not fit is refused, never read as clean. */
class FilePageReplyTest {
    private val sha = "ab".repeat(32)

    @Suppress("LongParameterList") // One per field of a page.
    private fun json(
        kind: String = "page",
        format: String = "zip",
        entries: String = "[]",
        apk: String = "null",
        issues: String = "[]",
        next: String? = "null",
        findings: String = "[]",
    ) = """{"v":1,"kind":"$kind","analyzer":5,"format":"$format","findings":$findings,"entries":$entries,""" +
        """"apk":$apk,"issues":$issues${next?.let { ""","next":$it""" }.orEmpty()}}"""

    private val apk =
        """{"package":"a.b","permissions":[],"accessibility_service":false,"notification_listener":false,""" +
            """"device_admin":false,"launcher":true,"trackers":[]}"""

    private fun refused(
        json: String,
        cursor: String = "1:a",
    ) {
        assertThrows(json, JsonException::class.java) { FileReplyJson.readPage(json, cursor) }
    }

    @Test
    fun a_page_says_what_it_read_and_where_the_next_one_starts() {
        val page = FileReplyJson.readPage(json(entries = """[{"path":"a","sha256":"$sha"}]""", next = "\"9:z\""), "")
        assertEquals("9:z", page.next)
        assertEquals(listOf("a" to sha), page.analysis.entries)
        assertNull(FileReplyJson.readPage(json(), "1:a").next)
    }

    @Test
    fun the_formats_known_by_their_first_bytes_are_read() {
        for (format in listOf("image", "video", "sound", "font")) {
            val json = json(format = format, issues = """["hash_only_format"]""")
            assertEquals(format, FileReplyJson.readPage(json, "").analysis.format)
            val whole = json(kind = "file", format = format, issues = """["hash_only_format"]""", next = null)
            assertEquals(format, FileReplyJson.read(whole).format)
            refused(json(format = format), "")
        }
    }

    /** The data of an APK come whole with the first page, and only with it. */
    @Test
    fun an_apk_gives_its_data_in_the_first_page_only() {
        val first = FileReplyJson.readPage(json(format = "apk", apk = apk), "").analysis
        assertEquals("a.b", first.apk?.packageName)
        assertNull(FileReplyJson.readPage(json(format = "apk"), "1:a").analysis.apk)
        refused(json(format = "apk"), "")
        refused(json(format = "apk", apk = apk), "1:a")
        refused(json(format = "zip", apk = apk), "")
    }

    @Test
    fun changed_comes_alone_and_never_first() {
        val changed = """["changed"]"""
        assertTrue(FileReplyJson.readPage(json(issues = changed), "1:a").changed)
        refused(json(issues = changed), "")
        refused(json(issues = """["changed","depth"]"""))
        refused(json(issues = changed, next = "\"2:b\""))
        refused(json(issues = changed, entries = """[{"path":"a","sha256":"$sha"}]"""))
        refused(json(issues = changed, findings = """[{"code":"office_macro","path":"a"}]"""))
        // Only a page can say it.
        val whole = json(kind = "file", issues = changed, next = null)
        assertThrows(JsonException::class.java) { FileReplyJson.read(whole) }
    }

    @Test
    fun anything_else_is_refused() {
        refused(json(kind = "file"))
        refused(json(next = null))
        refused(json(next = "7"))
        refused(json(next = "\"\""))
        refused(json(next = "\"${"c".repeat(401)}\""))
        refused(json(next = "\"1:a\""))
        refused(json(issues = """["analyzer_died"]"""))
        refused(json(issues = """["depth","depth"]"""))
        refused(json(format = "iso"))
        assertThrows(JsonException::class.java) { FileReplyJson.read(json(kind = "file")) }
    }
}
