// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LegalTextsTest {
    private val root: File =
        generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "NOTICE").isFile }

    @Test
    fun `license_assets_are_readable_and_keep_every_line - each repository text the APK ships, within the limit`() {
        for (kind in LegalDocumentKind.entries) {
            val file = File(root, kind.asset)
            val sections = Notice { file.inputStream() }.sections()
            val kept =
                file
                    .readText(Charsets.UTF_8)
                    .split('\n')
                    .filter { line -> line.isNotBlank() && !(line.length >= 3 && line.all { it == '-' }) }
                    .map { it.trimEnd() }
            val shown =
                sections.flatMap { s ->
                    val title = if (s.title.isEmpty()) emptyList() else listOf(s.title)
                    title +
                        s.body
                            .split('\n')
                            .filter { it.isNotBlank() }
                            .map { it.trimEnd() }
                }
            assertEquals(kind.asset, kept, shown)
        }
    }

    @Test
    fun `the GPL asset is the GNU GPL version 3 and the notice says GPL-3_0-only with the section 7 terms`() {
        val gpl = File(root, LegalDocumentKind.GPL.asset).readText()
        assertTrue(gpl.contains("GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007"))
        assertTrue(File(root, LegalDocumentKind.APACHE.asset).readText().contains("Apache License"))
        val notice = Notice { File(root, "NOTICE").inputStream() }.sections()
        assertEquals("", notice.first().title)
        assertTrue(notice.first().body.contains("version 3 of the License only (SPDX: GPL-3.0-only)"))
        assertTrue(notice.first().body.contains("WITHOUT ANY"))
        assertTrue(notice.any { it.title == "Additional terms (GNU GPL version 3, section 7)" })
    }

    @Test
    fun `list_licences_are_read_from_the_snapshot_file - kind, licence and whether a source asset is attached`() {
        val text =
            """{"format": 1, "lists": {
              "trackers": {"file": "trackers-cccccccccccccccc.kfl", "license": "GPL-3.0-only",
                           "source": {"name": "source-trackers-cccccccccccccccc.tar.gz", "sha256": "${"0".repeat(64)}"}},
              "ads": {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "license": "Apache-2.0", "source": null}}}"""
        assertEquals(
            listOf(ListLicence("ads", "Apache-2.0", false), ListLicence("trackers", "GPL-3.0-only", true)),
            parseListLicences(text),
        )
        for (bad in listOf(
            "",
            "[]",
            "{\"format\": 2, \"lists\": {}}",
            "{\"format\": 1}",
            "{\"format\": 1, \"lists\": {\"ads\": {\"file\": \"x\", \"source\": null}}}",
            "{\"format\": 1, \"lists\": {\"ads\": {\"file\": \"x\", \"license\": \"\u202eMIT\", \"source\": null}}}",
            "{\"format\": 1, \"lists\": {\"ads\": {\"file\": \"x\", \"license\": \"MIT\", \"source\": 5}}}",
            "{\"format\": 1, \"lists\": {\"a d\": {\"file\": \"x\", \"license\": \"MIT\", \"source\": null}}}",
            "not json",
        )) {
            assertEquals(bad, null, parseListLicences(bad))
        }
    }

    @Test
    fun `list_licences_are_only_the_licences_the_project_can_produce - anything else is unverified`() {
        val src = """{"name": "source-k-cccccccccccccccc.tar.gz", "sha256": "${"0".repeat(64)}"}"""

        fun doc(
            kind: String,
            license: String,
            source: String,
        ) = """{"format": 1, "lists": {"$kind": {"file": "x", "license": "$license", "source": $source}}}"""
        assertEquals(listOf(ListLicence("psl", "MPL-2.0", true)), parseListLicences(doc("psl", "MPL-2.0", src)))
        assertEquals(
            listOf(ListLicence("ads", "CC-BY-SA-4.0", true)),
            parseListLicences(doc("ads", "CC-BY-SA-4.0", src)),
        )
        for (bad in listOf(
            doc("ads", "MIT", "null"),
            doc("ads", "GPL-3.0-or-later", src),
            doc("ads", "CC-BY-SA-3.0", src),
            doc("ads", "GPL-3.0-only", "null"),
            doc("ads", "Apache-2.0", src),
            doc("ads", "MPL-2.0", src),
            doc("psl", "Apache-2.0", "null"),
        )) {
            assertEquals(bad, null, parseListLicences(bad))
        }
    }

    @Test
    fun `release_url_names_the_release_of_this_version_only_for_a_release`() {
        assertEquals("https://github.com/Egt17baa/EgtKorin/releases/tag/v1.2.3", releaseUrl("1.2.3"))
        for (other in listOf("0.0.0-dev", "", "1.2", "1.2.3-rc1", "0.0.0-prueba.0123456789ab")) {
            assertEquals(other, null, releaseUrl(other))
        }
    }

    @Test
    fun `source_url_names_the_tag_the_commit_or_the_repository`() {
        assertEquals("https://github.com/Egt17baa/EgtKorin/tree/v1.2.3", sourceUrl("1.2.3"))
        assertEquals(
            "https://github.com/Egt17baa/EgtKorin/tree/0123456789ab",
            sourceUrl("0.0.0-prueba.0123456789ab"),
        )
        for (other in listOf("0.0.0-dev", "", "1.2", "1.2.3-rc1", "0.0.0-prueba.XYZ", "0.0.0-prueba.ab/../x")) {
            assertEquals(other, SOURCE_REPOSITORY, sourceUrl(other))
        }
    }

    /** Of a release, its tag: the text of then. A build of no release has no tag, as with the source code. */
    @Test
    fun `legal_page_url_names_the_page_at_the_tag_the_commit_or_the_repository`() {
        assertEquals(
            listOf("docs/legal/aviso-legal.md", "docs/legal/privacidad.md"),
            LegalPage.entries.map { it.path },
        )
        for (page in LegalPage.entries) {
            assertTrue("${page.path} is there", File(root, page.path).isFile)
            val blob = "https://github.com/Egt17baa/EgtKorin/blob"
            assertEquals("$blob/v1.2.3/${page.path}", legalPageUrl("1.2.3", page))
            assertEquals("$blob/0123456789ab/${page.path}", legalPageUrl("0.0.0-prueba.0123456789ab", page))
            for (other in listOf("0.0.0-dev", "", "1.2", "1.2.3-rc1", "0.0.0-prueba.XYZ", "0.0.0-prueba.ab/../x")) {
                assertEquals(other, SOURCE_REPOSITORY, legalPageUrl(other, page))
            }
        }
    }

    @Test
    fun `paragraph_chunks_cut_long_texts_at_blank_lines_and_lose_nothing`() {
        assertEquals(listOf("short"), paragraphChunks("short"))
        val body = (1..50).joinToString("\n\n") { "paragraph $it " + "x".repeat(90) }
        val chunks = paragraphChunks(body, max = 500)
        assertTrue(chunks.size > 1)
        assertTrue(chunks.all { it.length <= 500 })
        assertEquals(body, chunks.joinToString("\n\n"))
        val long = "y".repeat(800)
        assertEquals(listOf("a", long, "b"), paragraphChunks("a\n\n$long\n\nb", max = 500))
    }
}
