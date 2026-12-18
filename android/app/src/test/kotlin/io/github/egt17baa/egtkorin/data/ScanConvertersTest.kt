// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import io.github.egt17baa.egtkorin.settings.FilterCategory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ScanConvertersTest {
    private val converters = ScanConverters()

    @Test
    fun `corrupt_cell_reads_as_empty - an unreadable JSON cell is an empty list, never an exception`() {
        for (json in listOf("", "{", "not json", "[{\"name\":1}]", "[1]", "{\"a\":1}", "[{\"name\":\"a\"}]")) {
            assertEquals(json, emptyList<ScannedFile>(), converters.jsonToFiles(json))
        }
        for (json in listOf("", "[", "{}", "nope")) {
            assertEquals(json, emptyList<String>(), converters.jsonToStrings(json))
        }
    }

    /**
     * Lane D step 0: an exception's categories. Read never throws and never widens: a corrupt cell lets nothing
     * through, a name this version does not know is dropped (a newer version's category is not granted here).
     */
    @Test
    fun `categories_roundtrip_and_never_widen - corrupt reads as none, unknown names are dropped`() {
        val all = FilterCategory.entries.toSet()
        assertEquals(all, converters.jsonToCategories(converters.categoriesToJson(all)))
        val adsAndTrackers = setOf(FilterCategory.TRACKERS, FilterCategory.ADS)
        assertEquals("[\"ADS\",\"TRACKERS\"]", converters.categoriesToJson(adsAndTrackers))
        for (json in listOf("", "[", "{}", "nope", "[1]", "[\"ads\"]")) {
            assertEquals(json, emptySet<FilterCategory>(), converters.jsonToCategories(json))
        }
        assertEquals(setOf(FilterCategory.MALWARE), converters.jsonToCategories("[\"MALWARE\",\"FUTURE\"]"))
    }

    @Test
    fun `valid_cells_roundtrip - files and strings survive the converters`() {
        val files =
            listOf(
                ScannedFile("base.apk", "ab".repeat(32), known = true, issue = null),
                ScannedFile("split.apk", null, known = false, issue = "unreadable"),
            )
        assertEquals(files, converters.jsonToFiles(converters.filesToJson(files)))
        assertEquals(listOf("a", "\"b\""), converters.jsonToStrings(converters.stringsToJson(listOf("a", "\"b\""))))
    }

    @Test
    fun `findings_roundtrip_and_corrupt_cell_reads_as_empty - a finding's path may be null`() {
        val findings = listOf(FileFinding("embedded_apk", "a/b.apk"), FileFinding("double_extension", null))
        assertEquals(findings, converters.jsonToFindings(converters.findingsToJson(findings)))
        assertEquals(emptyList<FileFinding>(), converters.jsonToFindings(converters.findingsToJson(emptyList())))
        for (json in listOf("", "{", "[1]", "[{\"path\":null}]", "{\"code\":\"x\"}")) {
            assertEquals(json, emptyList<FileFinding>(), converters.jsonToFindings(json))
        }
    }
}
