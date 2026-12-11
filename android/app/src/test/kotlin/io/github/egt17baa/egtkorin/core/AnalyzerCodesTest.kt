// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Spec Plan 5b [S16]: the app's copy of the code tables of docs/formats.md is the whole table, in its order. */
class AnalyzerCodesTest {
    /** One row of a code table: its code and its origin, from `| `code` | origin | meaning |`. */
    private data class Row(
        val code: String,
        val origin: String,
    )

    /** The rows of the table that follows the heading [heading] in docs/formats.md. */
    private fun table(heading: String): List<Row> {
        // Gradle runs unit tests in the module directory (android/app).
        val file = File("../../docs/formats.md")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val lines = file.readLines()
        val start = lines.indexOf(heading)
        assertTrue("no heading «$heading» in docs/formats.md", start >= 0)
        val row = Regex("""^\| `([a-z0-9_]+)` \| ([^|]+) \|""")
        return lines
            .drop(start + 1)
            .dropWhile { !it.startsWith("|") }
            .takeWhile { it.startsWith("|") }
            .mapNotNull { line -> row.find(line)?.let { Row(it.groupValues[1], it.groupValues[2].trim()) } }
    }

    @Test
    fun analyzer_codes_match_formats_table() {
        val issues = table("#### Códigos de `issues`")
        val findings = table("#### Códigos de hallazgos")
        assertTrue("issues table not found", issues.size >= MIN_ISSUES)

        assertEquals(issues.map { it.code }, AnalyzerCodes.ISSUES.toList())
        assertEquals(findings.map { it.code }, AnalyzerCodes.FINDINGS.toList())
        val queue = issues.filter { it.origin.startsWith("`nativeHashFd`") || it.origin.startsWith("cola de la app") }
        assertEquals(queue.map { it.code }, AnalyzerCodes.APP_QUEUE.toList())
    }

    @Test
    fun app_queue_codes_are_issues_and_launcher_unknown_is_one() {
        assertTrue(AnalyzerCodes.ISSUES.containsAll(AnalyzerCodes.APP_QUEUE))
        assertTrue("launcher_unknown" in AnalyzerCodes.ISSUES)
        assertTrue("apk_high_risk" in AnalyzerCodes.FINDINGS)
        assertTrue(AnalyzerCodes.ISSUES.none { it in AnalyzerCodes.FINDINGS })
    }

    private companion object {
        const val MIN_ISSUES = 20
    }
}
