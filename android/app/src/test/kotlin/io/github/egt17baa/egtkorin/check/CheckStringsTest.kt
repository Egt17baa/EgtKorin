// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.lists.MiniJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import java.security.MessageDigest
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Plan 5c Task 19: the link checker's texts, as counsel read them (spec §2.4, §2.5, §4, §11 bis). They
 * never accuse or reassure, there is one for every code the engine can send, and they exist in English and Spanish.
 */
class CheckStringsTest {
    private val languages = listOf("values", "values-es")

    /** The words of the plan's global constraints on texts; only [COPY_CLEAN_LINK] may say «limpio» / «clean». */
    private val forbidden =
        Regex(
            """\b(virus|malicios[ao]s?|malicious|limpi[ao]s?|clean|segur[ao]s?|safe|sin peligro""" +
                """|es (una )?estafa|is a scam|es phishing|is phishing|es fraude|is fraud)\b""",
            setOf(RegexOption.IGNORE_CASE),
        )

    /** Every string of one `res/values*` directory, by name, as aapt reads it (`\'` is an apostrophe). */
    private fun all(dir: String): Map<String, String> {
        // Gradle runs unit tests in the module directory (android/app).
        val file = File("src/main/res/$dir/strings.xml")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val strings =
            factory
                .newDocumentBuilder()
                .parse(file)
                .documentElement
                .getElementsByTagName("string")
        return (0 until strings.length)
            .map { strings.item(it) as Element }
            .associate { it.getAttribute("name") to it.textContent.replace("\\'", "'") }
    }

    /** The checker's own strings: every `check_*` key and [PHISHING_SCOPE]. */
    private fun checkStrings(dir: String) =
        all(dir)
            .filterKeys { it.startsWith("check_") || it == PHISHING_SCOPE }
            .toSortedMap()

    @Test
    fun check_strings_never_accuse_or_reassure() {
        for (dir in languages) {
            val strings = checkStrings(dir)
            assertTrue("$dir: no checker strings", strings.size >= MIN_STRINGS)
            for ((name, text) in strings - COPY_CLEAN_LINK) {
                val found = forbidden.find(text)
                assertTrue("$dir/$name says «${found?.value}»: $text", found == null)
            }
        }
    }

    @Test
    fun forbidden_words_match_whole_words_only() {
        val allowed = listOf("Sin coincidencias", "seguridad", "unsafety", "cleaner", "la lista de phishing")
        val refused =
            listOf(
                "es seguro",
                "Enlace limpio",
                "it is safe",
                "Esto es una estafa",
                "This is a scam",
                "esto es phishing",
                "It is phishing",
                "es fraude",
                "is fraud",
                "sin peligro",
                "malicious link",
                "un virus",
            )

        allowed.forEach { assertTrue(it, forbidden.find(it) == null) }
        refused.forEach { assertTrue(it, forbidden.find(it) != null) }
    }

    /** Only the text the owner approved (§13.4) says «limpio», and it is the key the plan names. */
    @Test
    fun only_the_copy_button_says_clean() {
        assertEquals("Copiar enlace limpio", all("values-es")[COPY_CLEAN_LINK])
        assertEquals("Copy clean link", all("values")[COPY_CLEAN_LINK])
    }

    /** One text for every code of the engine's report (docs/formats.md), so the screen never shows a bare code. */
    @Test
    fun every_code_has_a_text() {
        val expected =
            LEVELS.values +
                (SIGNALS + MESSAGE_SIGNALS).map { "check_signal_$it" } +
                listOf("check_signal_unknown_danger", "check_signal_unknown_caution") +
                ISSUES.map(::issueKey) +
                LIST_SLOTS.map { "check_list_label_$it" } +
                listOf(
                    "check_issue_list_missing",
                    "check_issue_list_kept",
                    "check_issue_list_unreadable",
                    "check_issue_list_incomplete",
                    "check_issue_lists_not_known",
                    "check_issue_unknown",
                ) +
                QR_KINDS.map { "check_qr_kind_$it" } +
                QR_READS.mapNotNull(::qrReadKey)
        for (dir in languages) {
            val strings = checkStrings(dir)
            expected.forEach { assertTrue("$dir: missing $it", it in strings) }
        }
    }

    @Test
    fun every_check_string_in_both_languages() {
        val english = checkStrings("values")
        val spanish = checkStrings("values-es")

        assertEquals(english.keys.toList(), spanish.keys.toList())
        for ((name, text) in english) {
            assertTrue("$name is blank", text.isNotBlank())
            assertTrue("es:$name is blank", spanish.getValue(name).isNotBlank())
            // The same placeholders in both languages, or a format call breaks in one of them.
            assertEquals(name, placeholders(text), placeholders(spanish.getValue(name)))
        }
    }

    @Test
    fun honest_limit_present() {
        val spanish = all("values-es").getValue("check_honest_limit")
        val english = all("values").getValue("check_honest_limit")

        assertTrue(spanish, "no abre el enlace" in spanish && "no guarda lo que compruebas" in spanish)
        assertTrue(english, "does not open the link" in english && "does not keep what you" in english)
    }

    /** An incomplete «Precaución» says so in its own heading, never «Precaución» alone. */
    @Test
    fun caution_incomplete_heading_says_not_fully_checked() {
        assertTrue("No se pudo comprobar del todo" in all("values-es").getValue("check_level_caution_incomplete"))
        assertTrue("Could not be fully checked" in all("values").getValue("check_level_caution_incomplete"))
        assertEquals("No se pudo comprobar del todo", all("values-es")["check_level_unchecked"])
    }

    /** A host where anyone can publish pages has its own text, which judges no platform. */
    @Test
    fun user_content_host_text_present() {
        assertTrue("cualquiera puede publicar" in all("values-es").getValue("check_signal_user_content_host"))
        assertTrue("anyone can publish" in all("values").getValue("check_signal_user_content_host"))
    }

    /** Amendment 71: the seven camera texts of the plan, in both languages. */
    @Test
    fun camera_texts_present_in_both_languages() {
        for (dir in languages) {
            val strings = all(dir)
            CAMERA_KEYS.forEach { assertTrue("$dir: missing $it", !strings[it].isNullOrBlank()) }
        }
    }

    /** Amendment 71: the two fallback texts offer choosing an image with the code instead. */
    @Test
    fun camera_fallback_texts_offer_an_image() {
        for (key in listOf("check_qr_no_camera_permission", "check_qr_camera_failed")) {
            assertTrue(key, "elegir una imagen con el código" in all("values-es").getValue(key))
            assertTrue(key, "choose an image with the code" in all("values").getValue(key))
        }
    }

    /** Amendment 73: the message signal texts name no brand or body; the name only comes as `%1$s`. */
    @Test
    fun message_signal_texts_name_no_brand() {
        val brands = MiniJson.parse(File("../../data/marcas.json").readText()) as Map<*, *>
        val names =
            (brands["brands"] as List<*>).flatMap { brand ->
                listOf("tokens", "names", "names_cased").flatMap { (brand as Map<*, *>)[it] as? List<*> ?: emptyList() }
            }
        assertTrue("no brand names read", names.size >= MIN_BRAND_NAMES)
        for (dir in languages) {
            val strings = all(dir)
            for (code in MESSAGE_SIGNALS) {
                val text = strings.getValue("check_signal_$code")
                for (name in names) {
                    val word = Regex("""(?<!\p{L})${Regex.escape(name.toString())}(?!\p{L})""", RegexOption.IGNORE_CASE)
                    assertFalse("$dir/check_signal_$code names «$name»: $text", word.containsMatchIn(text))
                }
            }
        }
    }

    /** «Peligro» says source and date, and has a form with the date alone (never an invented source). */
    @Test
    fun list_sources_texts_present() {
        for (dir in languages) {
            val strings = all(dir)
            assertEquals(dir, listOf("%1\$s", "%2\$s"), placeholders(strings.getValue("check_list_sources")))
            assertEquals(dir, listOf("%1\$s"), placeholders(strings.getValue("check_list_sources_date_only")))
        }
    }

    /**
     * The scope of today's phishing list, with the comment that pins the phishing source ids right before it
     * (`phishing_scope_text_pins_phishing_sources` in scripts/test_data_files.py compares it with data/sources.json).
     */
    @Test
    fun phishing_scope_text_present() {
        for (dir in languages) {
            assertTrue(dir, !all(dir)[PHISHING_SCOPE].isNullOrBlank())
            val lines = File("src/main/res/$dir/strings.xml").readLines().map { it.trim() }
            val at = lines.indexOfFirst { it.startsWith("<string name=\"$PHISHING_SCOPE\">") }
            assertEquals(dir, "<!-- phishing_sources: cert-polska -->", lines.getOrNull(at - 1))
        }
        assertTrue("Polonia" in all("values-es").getValue(PHISHING_SCOPE))
        assertTrue("Poland" in all("values").getValue(PHISHING_SCOPE))
    }

    /**
     * Amendment 72: these values are byte for byte the ones counsel read (Annex A of
     * docs/legal/dictamenes/2026-12-20-textos-del-comprobador.md, which scripts/test_strings_annex.py compares key by
     * key). A change of one letter makes a text unread: it goes back to counsel, and only then does this digest change.
     */
    @Test
    fun check_texts_are_the_ones_counsel_read() {
        val digests =
            languages.associateWith { dir ->
                val canonical = checkStrings(dir).entries.joinToString("") { "${it.key}\t${it.value}\n" }
                MessageDigest
                    .getInstance("SHA-256")
                    .digest(canonical.toByteArray())
                    .joinToString("") { "%02x".format(it) }
            }
        assertEquals(COUNSEL_READ, digests)
    }

    private fun placeholders(text: String) =
        Regex("""%\d+\$[sd]""")
            .findAll(text)
            .map { it.value }
            .sorted()
            .toList()

    /** `list_missing:<slot>` and `list_unreadable:<slot>` are a template and a slot label. */
    private fun issueKey(code: String): String =
        when {
            code.startsWith("list_missing:") -> "check_issue_list_missing"
            code.startsWith("list_unreadable:") -> "check_issue_list_unreadable"
            else -> "check_issue_$code"
        }

    /** The text of each read of Task 21 ([QrRead]); exhaustive, so a new read without a text does not compile. */
    private fun qrReadKey(read: QrRead): String? =
        when (read) {
            is QrRead.Text -> null

            // its text is checked like any other input
            QrRead.NoCode -> "check_qr_no_code"

            is QrRead.Choice, is QrRead.Several -> "check_qr_several"

            QrRead.Unreadable -> "check_qr_unreadable"

            QrRead.TooLarge -> "check_qr_too_large"

            QrRead.TimedOut -> "check_qr_timed_out"

            QrRead.Unavailable -> "check_qr_unavailable"

            QrRead.Busy -> "check_qr_busy"

            QrRead.BusyLarge -> "check_qr_busy_large"
        }

    private companion object {
        const val MIN_STRINGS = 130
        const val MIN_BRAND_NAMES = 50
        const val PHISHING_SCOPE = "lists_phishing_scope"
        const val COPY_CLEAN_LINK = "check_copy_clean_link"

        /**
         * The two SHA-256 of the checker's strings as counsel read them (`name\tvalue\n`, sorted by name), with
         * `check_issue_list_kept` as counsel's opinion on lot 5c, point 9 (b), writes it, and
         * `check_issue_list_incomplete` and `check_issue_lists_not_known`, which Annex A adds with its note of
         * 2026-12-31, and `check_qr_busy_large` and `lists_phishing_scope`, with its note of 2027-01-01.
         */
        val COUNSEL_READ =
            mapOf(
                "values" to "76858943f24fd411520ac18aff447aa51180f7c5c8000b289cb2aa5479f2ac7f",
                "values-es" to "38d956db092a762ea90177e946de063e99cf68c7956ab86711f90450fd402b6b",
            )

        /** docs/formats.md § Niveles: the code and the key of its heading. */
        val LEVELS =
            mapOf(
                "danger" to "check_level_danger",
                "caution" to "check_level_caution",
                "unchecked" to "check_level_unchecked",
                "empty" to "check_level_nothing_found",
                "nomatch" to "check_level_no_match",
            )

        /** docs/formats.md § Señales, copied. */
        val SIGNALS =
            listOf(
                "list_phishing",
                "list_malware",
                "scheme_dangerous",
                "scheme_unknown",
                "http",
                "ip_host",
                "userinfo",
                "port",
                "punycode",
                "mixed_script",
                "confusable_brand",
                "brand_in_domain",
                "shortener",
                "hosting",
                "user_content_host",
                "many_subdomains",
                "long_host",
                "qr_wifi_open",
                "qr_wifi_weak",
                "qr_premium_number",
            )

        /**
         * Task 10b's three message signals (amendment 73), taken from the plan because docs/formats.md does not list
         * them yet. If `asks_action` is cut, its entry and its string leave in that same fix.
         */
        val MESSAGE_SIGNALS = listOf("brand_named_elsewhere", "brand_in_path", "asks_action")

        /** docs/formats.md § Problemas: the slots of `list_missing:` and `list_unreadable:`. */
        val LIST_SLOTS = listOf("phishing", "malware", "shorteners", "hosting", "psl", "brands", "params")

        /** docs/formats.md § Problemas, copied. */
        val ISSUES =
            LIST_SLOTS.map { "list_missing:$it" } +
                LIST_SLOTS.map { "list_unreadable:$it" } +
                listOf(
                    "too_many_items",
                    "link_too_long",
                    "bad_host",
                    "unparsable",
                    "time_limit",
                    "bare_domains_not_searched",
                    "wifi_password_holds_address",
                    "text_too_long",
                    "report_too_large",
                )

        /** docs/formats.md § Contenido de un QR, copied. */
        val QR_KINDS = listOf("url", "wifi", "contact", "sms", "tel", "email", "geo", "payment", "text")

        /** One of each read of Task 21. */
        val QR_READS =
            listOf(
                QrRead.Text(""),
                QrRead.NoCode,
                QrRead.Several(2),
                QrRead.Unreadable,
                QrRead.TooLarge,
                QrRead.TimedOut,
                QrRead.Unavailable,
                QrRead.Busy,
                QrRead.BusyLarge,
            )

        /** The seven camera keys of amendment 71. */
        val CAMERA_KEYS =
            listOf(
                "check_qr_scan",
                "check_qr_scan_prompt",
                "check_camera_rationale",
                "check_qr_no_camera_permission",
                "check_qr_camera_failed",
                "check_qr_not_read",
                "check_camera_privacy",
            )
    }
}
