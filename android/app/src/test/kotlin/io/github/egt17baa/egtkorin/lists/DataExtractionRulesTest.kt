// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** CRY-003: no stored data (settings, block log, exceptions, lists) may leave the device. */
class DataExtractionRulesTest {
    private val everyDomain =
        setOf(
            "root",
            "file",
            "database",
            "sharedpref",
            "external",
            "device_root",
            "device_file",
            "device_database",
            "device_sharedpref",
        )

    private fun parse(name: String): Element {
        // Gradle runs unit tests in the module directory (android/app).
        val file = File("src/main/res/xml/$name")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        return factory.newDocumentBuilder().parse(file).documentElement
    }

    private fun Element.children(tag: String): List<Element> =
        (0 until childNodes.length)
            .map { childNodes.item(it) }
            .filterIsInstance<Element>()
            .filter { it.tagName == tag }

    private fun assertExcludesEverything(
        section: Element,
        what: String,
    ) {
        assertTrue("$what must not include anything", section.children("include").isEmpty())
        val excluded =
            section
                .children("exclude")
                .filter { it.getAttribute("path") == "." }
                .map { it.getAttribute("domain") }
        assertEquals("$what must exclude every domain", everyDomain, excluded.toSet())
    }

    @Test
    fun data_extraction_rules_exclude_everything() {
        val root = parse("data_extraction_rules.xml")
        assertEquals("data-extraction-rules", root.tagName)
        for (tag in listOf("cloud-backup", "device-transfer")) {
            val sections = root.children(tag)
            assertEquals("exactly one <$tag>", 1, sections.size)
            assertExcludesEverything(sections.single(), tag)
        }
    }

    @Test
    fun full_backup_content_excludes_everything() {
        val root = parse("full_backup_content.xml")
        assertEquals("full-backup-content", root.tagName)
        assertExcludesEverything(root, "full-backup-content")
    }

    @Test
    fun manifest_keeps_backups_off_and_points_at_both_rule_files() {
        val app = parse("../../AndroidManifest.xml").children("application").single()
        assertEquals("false", app.getAttribute("android:allowBackup"))
        assertEquals("@xml/data_extraction_rules", app.getAttribute("android:dataExtractionRules"))
        assertEquals("@xml/full_backup_content", app.getAttribute("android:fullBackupContent"))
    }
}
