// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Spec 5b §6 M11 and the Task 12 review (m3): «en este proceso» means nothing to the user, and «cuando cierras la
 * app» is not true while the filter's VPN service keeps EgtKorin running after its screens are closed. What the app
 * keeps only in memory is said as what it is: it is cleared when Android closes EgtKorin.
 */
class ProcessWordingTest {
    private val process = Regex("""en este proceso|in this process""", RegexOption.IGNORE_CASE)

    /** Wording that ties the in-memory state to the user closing the app or opening it. */
    private val closeOrOpen =
        Regex("""cierras la app|close the app|se abrió la app|app was opened""", RegexOption.IGNORE_CASE)

    /** Every string of one `res/values*` directory, by name. Gradle runs unit tests in android/app. */
    private fun strings(dir: String): Map<String, String> {
        val file = File("src/main/res/$dir/strings.xml")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val nodes =
            factory
                .newDocumentBuilder()
                .parse(file)
                .documentElement
                .getElementsByTagName("string")
        return (0 until nodes.length)
            .map { nodes.item(it) as Element }
            .associate { it.getAttribute("name") to it.textContent }
    }

    @Test
    fun no_text_says_en_este_proceso() {
        for (dir in listOf("values", "values-es")) {
            for ((name, text) in strings(dir)) {
                assertTrue("$dir/$name: $text", process.find(text) == null)
            }
        }
        val doc = File("../../docs/android.md")
        assertTrue("missing ${doc.absolutePath}", doc.isFile)
        doc.readLines().forEachIndexed { i, line ->
            assertTrue("docs/android.md:${i + 1}: $line", process.find(line) == null)
        }
    }

    /**
     * Review S-m4 (CI I4): lists more than 7 days old may be old because publication is halted; the line promises no
     * update by itself, it only says where one can be tried.
     */
    @Test
    fun the_old_lists_line_promises_no_update() {
        val promise = Regex("""solas|by themselves|con conexión|when online""", RegexOption.IGNORE_CASE)
        for (dir in listOf("values", "values-es")) {
            for (name in listOf("lists_stale", "settings_lists_stale", "shield_lists_stale")) {
                val text = checkNotNull(strings(dir)[name]) { "$dir: no $name" }
                assertTrue("$dir/$name: $text", promise.find(text) == null)
            }
        }
    }

    @Test
    fun update_status_texts_are_true_while_the_vpn_keeps_the_app_running() {
        for (dir in listOf("values", "values-es")) {
            val all = strings(dir)
            for (name in listOf("settings_update_status_until_close", "settings_no_update")) {
                val text = checkNotNull(all[name]) { "$dir: no $name" }
                assertTrue("$dir/$name: $text", closeOrOpen.find(text) == null)
            }
        }
    }
}
