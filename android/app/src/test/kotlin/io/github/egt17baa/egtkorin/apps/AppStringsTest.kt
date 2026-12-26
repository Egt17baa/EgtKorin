// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.ScanFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** Spec Plan 5a §4: the `apps_*` texts never accuse an app, and every one exists in English and Spanish. */
class AppStringsTest {
    private val languages = listOf("values", "values-es")

    /** Whole words only: «Seguridad» and «Antivirus» are allowed. */
    private val forbidden =
        Regex(
            """\b(virus|malicios[ao]s?|malicious|limpi[ao]s?|clean|segur[ao]s?|safe)\b""",
            setOf(RegexOption.IGNORE_CASE),
        )

    /** The `apps_*` strings of one `res/values*` directory, by name. */
    private fun appsStrings(dir: String): Map<String, String> {
        // Gradle runs unit tests in the module directory (android/app).
        val file = File("src/main/res/$dir/strings.xml")
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val root = factory.newDocumentBuilder().parse(file).documentElement
        val strings = root.getElementsByTagName("string")
        return (0 until strings.length)
            .map { strings.item(it) as Element }
            .filter { it.getAttribute("name").startsWith("apps_") }
            .associate { it.getAttribute("name") to it.textContent }
    }

    @Test
    fun strings_never_say_virus_or_malicious() {
        for (dir in languages) {
            for ((name, text) in appsStrings(dir)) {
                val found = forbidden.find(text)
                assertTrue("$dir/$name says «${found?.value}»: $text", found == null)
            }
        }
    }

    @Test
    fun forbidden_words_match_whole_words_only() {
        val allowed = listOf("Ajustes de seguridad", "Antivirus de apps", "Security settings", "unsafety", "cleaner")
        val refused = listOf("Esta app es segura", "app maliciosa", "Clean", "not safe", "un virus", "limpios")

        allowed.forEach { assertTrue(it, forbidden.find(it) == null) }
        refused.forEach { assertTrue(it, forbidden.find(it) != null) }
    }

    @Test
    fun every_apps_string_has_both_languages() {
        val english = appsStrings("values")
        val spanish = appsStrings("values-es")

        assertTrue("no apps_* strings", english.isNotEmpty())
        assertEquals(english.keys.sorted(), spanish.keys.sorted())
        val all = english + spanish.mapKeys { "es:${it.key}" }
        all.forEach { (name, text) -> assertTrue("$name is blank", text.isNotBlank()) }
    }

    /** Legal opinion of 2026-12-24: a new app is not always heard of at once, and a pause may leave one unchecked. */
    @Test
    fun the_limit_of_new_apps_is_the_opinions_text() {
        val spanish =
            "Con el filtro o la vigilancia de Descargas en tiempo real en marcha, EgtKorin suele " +
                "enterarse al momento de una app nueva, aunque no siempre. Si no se entera, la revisa cuando " +
                "abres EgtKorin o en la revisión de apps de cada 15 minutos, que Android puede retrasar. " +
                "Mientras el primer análisis de apps esté en pausa, alguna app nueva puede quedar sin " +
                "revisar hasta que lo reanudes."
        val english =
            "While the filter or the real-time watching of Downloads is running, EgtKorin usually finds " +
                "out about a new app at once, but not always. If it does not, it checks it when you open " +
                "EgtKorin or in the app check every 15 minutes, which Android may delay. While the first app " +
                "scan is paused, a new app may be left unchecked until you resume it."
        assertEquals(spanish, appsStrings("values-es")["apps_limits_new_app"])
        assertEquals(english, appsStrings("values")["apps_limits_new_app"])
    }

    /** Counsel's words, in the limits of the filter and of the app antivirus: one text, true of both. */
    @Test
    fun the_limit_of_other_profiles_is_the_opinions_text() {
        val spanish =
            "EgtKorin solo cubre el usuario o perfil del móvil en el que está instalado. No filtra las " +
                "conexiones ni analiza las apps y los archivos de los demás: por ejemplo, un perfil de trabajo, " +
                "un espacio privado u otro usuario."
        val english =
            "EgtKorin only covers the phone user or profile it is installed in. It does not filter the " +
                "connections or scan the apps and files of the others: for example, a work profile, a private " +
                "space or another user."
        for ((dir, text) in listOf("values-es" to spanish, "values" to english)) {
            val xml = File("src/main/res/$dir/strings.xml").readText()
            assertTrue(dir, "<string name=\"limits_profile\">$text</string>" in xml)
        }
    }

    @Test
    fun every_reason_and_level_has_a_text() {
        val english = appsStrings("values")
        val expected =
            RiskReason.entries.map { "apps_reason_${it.name.lowercase()}" } +
                RiskLevel.entries.map { "apps_risk_${it.name.lowercase()}" }

        expected.forEach { assertTrue("missing $it", it in english) }
    }

    @Test
    fun alert_texts_say_malware_only_for_the_hash_match() {
        for (dir in languages) {
            val alerts = appsStrings(dir).filterKeys { it.startsWith("apps_alert_") }
            assertTrue("$dir: no apps_alert_* strings", alerts.size >= ALERT_STRINGS)
            val saying = alerts.filterValues { it.contains("malware", ignoreCase = true) }.keys
            assertEquals(dir, setOf("apps_alert_malware_title"), saying)
        }
    }

    @Test
    fun known_malware_match_has_its_two_forms() {
        // Task 23b: the sources come from the installed manifest; without them, no parenthesis.
        assertEquals(
            "One of its files matches a sample in the known-malware list (list sources: %1\$s)",
            appsStrings("values")["apps_known_malware_match"],
        )
        assertEquals(
            "Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de la lista: %1\$s)",
            appsStrings("values-es")["apps_known_malware_match"],
        )
        assertEquals(
            "One of its files matches a sample in the known-malware list",
            appsStrings("values")["apps_known_malware_match_no_sources"],
        )
        assertEquals(
            "Uno de sus archivos coincide con una muestra de la lista de malware conocido",
            appsStrings("values-es")["apps_known_malware_match_no_sources"],
        )
    }

    /** Legal opinion 2026-12-09 (I1, M1, M4, M5, M6), the project's own M9: what EgtKorin observed, never a verdict. */
    @Test
    fun verdict_and_reason_texts_are_worded_as_what_egtkorin_observed() {
        val english = appsStrings("values")
        val spanish = appsStrings("values-es")
        val expected =
            mapOf(
                "apps_alert_malware_title" to
                    ("Known-malware match: %1\$s" to "Coincidencia con malware conocido: %1\$s"),
                "apps_verdict_known_malware" to ("Matches known malware" to "Coincide con malware conocido"),
                "apps_count_known_malware" to
                    ("Known-malware matches: %1\$d" to "Coincidencias con malware conocido: %1\$d"),
                "apps_shield_threat" to
                    (
                        "Attention: some apps match the known-malware list" to
                            "Atención: hay apps que coinciden con la lista de malware conocido"
                    ),
                "apps_reason_accessibility_declared" to
                    (
                        "Includes an accessibility service (reading the screen and tapping for you); " +
                            "EgtKorin does not see it switched on now" to
                            "Incluye un servicio de accesibilidad (leer la pantalla y pulsar por ti); " +
                            "EgtKorin no lo ve activo ahora"
                    ),
                "apps_reason_device_admin_declared" to
                    (
                        "Can be made a device admin app; EgtKorin does not see it active now" to
                            "Puede hacerse administradora del dispositivo; EgtKorin no la ve activa ahora"
                    ),
                "apps_reason_notification_access_declared" to
                    (
                        "Includes access to your notifications; EgtKorin does not see it switched on now" to
                            "Incluye un acceso a tus notificaciones; EgtKorin no lo ve activo ahora"
                    ),
                "apps_reason_device_admin_active" to
                    (
                        "Is a device admin app: depending on what it declares, it can lock the phone or erase its " +
                            "data, and its admin rights must be removed before it can be uninstalled" to
                            "Es administradora del dispositivo: según lo que declare, puede bloquear el móvil o " +
                            "borrar sus datos, y hay que retirarla antes de desinstalarla"
                    ),
                "apps_trusted_note" to
                    (
                        "You trust this app: you will get no risk alerts about it. If it matches known malware, " +
                            "EgtKorin will still show it." to
                            "Confías en esta app: no recibirás avisos de riesgo sobre ella. Si coincide con " +
                            "malware conocido, EgtKorin lo seguirá indicando."
                    ),
                "apps_reason_unknown_source" to
                    (
                        "EgtKorin could not confirm that a store it recognises installed it" to
                            "EgtKorin no ha podido comprobar que la instalara una tienda que reconoce"
                    ),
            )

        for ((name, texts) in expected) {
            assertEquals("values/$name", texts.first, english[name])
            assertEquals("values-es/$name", texts.second, spanish[name])
        }
    }

    /** Legal opinion 2026-12-09 M3: what the level is, in both languages. */
    @Test
    fun risk_level_note_is_the_opinions_text() {
        assertEquals(
            "The risk level is EgtKorin's estimate from the app's permissions, settings and origin. " +
                "It does not mean that the app misuses them.",
            // The XML file escapes the apostrophe for aapt; the DOM keeps the backslash.
            appsStrings("values")["apps_detail_risk_note"]?.replace("\\'", "'"),
        )
        assertEquals(
            "El nivel de riesgo es una estimación de EgtKorin según los permisos, el estado y el origen de la app. " +
                "No indica que la app haga un mal uso de ellos.",
            appsStrings("values-es")["apps_detail_risk_note"],
        )
    }

    @Test
    fun ui_texts_say_malware_only_where_allowed() {
        for (dir in languages) {
            val ui = appsStrings(dir).filterKeys { !it.startsWith("apps_alert_") }
            val saying = ui.filterValues { it.contains("malware", ignoreCase = true) }.keys
            assertEquals(dir, MAY_SAY_MALWARE, saying)
        }
    }

    /**
     * Task 29 (legal opinion C1 (i); its addendum §3 gives the text): «Antes de eliminar», in both languages, with its
     * help numbers, the emergency number first, and none of the wording counsel removed.
     */
    @Test
    fun before_removing_says_who_may_notice_the_evidence_and_where_to_get_help() {
        val wants =
            mapOf(
                "values-es" to
                    listOf(
                        "puede notar",
                        "112 o al número de emergencias de tu país",
                        "pide ayuda desde otro dispositivo de confianza",
                        "decide cómo cambiar tus contraseñas",
                        "puede borrar pruebas",
                        "pide consejo antes sobre cómo guardarlas",
                        "por teléfono funciona las 24 horas",
                        "600 000 016",
                        "Las llamadas y los mensajes pueden quedar",
                        "dudas de ciberseguridad",
                    ),
                "values" to
                    listOf(
                        "may notice",
                        "your local emergency number (112 in the EU)",
                        "ask for help from another device you trust",
                        "decide how to change your passwords",
                        "may erase evidence",
                        "first ask for advice on how to keep the evidence",
                        "its phone line is open 24 hours",
                        "600 000 016",
                        "Calls and messages may stay",
                        "cybersecurity questions",
                    ),
            )
        // Counsel's addendum: the 017 is not technical support (I-A); no screenshots before advice and no absolute
        // «the evidence disappears» (I-B); WhatsApp's hours are not given (M1).
        val removed =
            listOf(
                "ayuda técnica",
                "technical help",
                "desaparecen las pruebas",
                "removes the evidence",
                "guárdalas antes",
                "keep the evidence first",
            )
        for ((dir, parts) in wants) {
            val strings = appsStrings(dir)
            val text = checkNotNull(strings["apps_uninstall_safety"]) { "$dir: no apps_uninstall_safety" }
            for (part in parts + listOf("016", "017", "112")) assertTrue("$dir: «$part» in $text", part in text)
            for (part in removed) assertFalse("$dir: «$part» not in $text", part in text)
            assertTrue("$dir: 112 before 016", text.indexOf("112") < text.indexOf("016"))
            for (key in listOf("_title", "_confirm", "_cancel")) {
                val label = strings["apps_uninstall_safety$key"]
                assertTrue("$dir: apps_uninstall_safety$key", label?.isNotBlank() == true)
            }
        }
        assertEquals("Antes de eliminar", appsStrings("values-es")["apps_uninstall_safety_title"])
        assertEquals("Desinstalar de todos modos", appsStrings("values-es")["apps_uninstall_safety_confirm"])
        assertEquals("Cancelar", appsStrings("values-es")["apps_uninstall_safety_cancel"])
        // The same screen before a known match's system settings.
        assertEquals("Abrir ajustes de todos modos", appsStrings("values-es")["apps_settings_safety_confirm"])
        assertEquals("Open settings anyway", appsStrings("values")["apps_settings_safety_confirm"])
    }

    @Test
    fun no_text_says_the_phone_is_not_rooted() {
        val denial =
            Regex(
                """\b(no est[aá] rootead[oa]|sin root|not rooted|isn't rooted|is not rooted|no root)\b""",
                RegexOption.IGNORE_CASE,
            )
        for (dir in languages) {
            for ((name, text) in appsStrings(dir)) {
                assertTrue("$dir/$name: $text", denial.find(text) == null)
            }
        }
    }

    @Test
    fun tracker_texts_are_neutral() {
        val loaded = Regex("""(esp[ií]a|spy|spies|spying|ilegal|illegal)""", RegexOption.IGNORE_CASE)
        for (dir in languages) {
            for ((name, text) in appsStrings(dir)) {
                assertTrue("$dir/$name: $text", loaded.find(text) == null)
            }
        }
    }

    @Test
    fun every_failure_root_signal_and_tracker_category_has_a_text() {
        // Gradle runs unit tests in the module directory (android/app); the shipped document is the repository's.
        val categories =
            Regex(""""category"\s*:\s*"([a-z]+)"""")
                .findAll(File("../../data/trackers.json").readText())
                .map { it.groupValues[1] }
                .toSet()
        assertTrue("no categories read", categories.isNotEmpty())
        val expected =
            ScanFailure.entries.map { "apps_failure_${it.name.lowercase()}" } +
                RootSignal.entries.map { "apps_root_signal_${it.name.lowercase()}" } +
                categories.map { "apps_tracker_category_$it" }
        for (dir in languages) {
            val strings = appsStrings(dir)
            expected.forEach { assertTrue("$dir: missing $it", it in strings) }
        }
    }

    /** Task 12 (Plan 5b): mixed-script label, unreadable capabilities and the stopped tracker step. */
    @Test
    fun plan_5b_apps_texts_exist_and_say_only_what_is_known() {
        val spanish = appsStrings("values-es")
        val english = appsStrings("values")
        val names =
            listOf(
                "apps_label_mixed_scripts",
                "apps_capability_unknown_accessibility",
                "apps_capability_unknown_notification_access",
                "apps_capability_unknown_device_admin",
                "apps_tracker_step_stopped",
            )
        names.forEach {
            assertTrue("missing $it", it in english && it in spanish)
        }
        // «puede»: a mixed-script name is a flag, not a finding (opinion 2026-12-11).
        assertTrue("Puede hacerse" in spanish.getValue("apps_label_mixed_scripts"))
        assertTrue("can be done" in english.getValue("apps_label_mixed_scripts"))
        listOf("apps_capability_unknown_accessibility", "apps_capability_unknown_device_admin").forEach {
            assertTrue(spanish.getValue(it), spanish.getValue(it).startsWith("EgtKorin no pudo leer si"))
            assertTrue(english.getValue(it), english.getValue(it).startsWith("EgtKorin could not read whether"))
        }
        // D5-M8: the stopped tracker step names no cause (a slow connection with the analyser counts as a failure too).
        val cause =
            Regex(
                """conexi|red\b|lent[ao]|network|connection|slow|memoria|memory|plazo|timeout""",
                RegexOption.IGNORE_CASE,
            )
        listOf(spanish, english).forEach {
            val text = it.getValue("apps_tracker_step_stopped")
            assertTrue(text, cause.find(text) == null)
        }
        assertTrue("siguiente pasada" in spanish.getValue("apps_tracker_step_stopped"))
        assertTrue("next pass" in english.getValue("apps_tracker_step_stopped"))
    }

    private companion object {
        /** Channel, two titles, summary, public version, «Ver detalles» (Task 29: no «Desinstalar» on an alert). */
        const val ALERT_STRINGS = 6

        /**
         * Outside `apps_alert_*`, the only texts that may say «malware»: the exact hash match and what is built on it
         * (the verdict, its fixed sentence, the count and the shield), and «only compared with the known-malware list».
         */
        val MAY_SAY_MALWARE =
            setOf(
                "apps_known_malware_match",
                "apps_known_malware_match_no_sources",
                "apps_shield_threat",
                "apps_shield_threat_detail",
                "apps_count_known_malware",
                "apps_verdict_known_malware",
                "apps_verdict_not_rated",
                // Binding text (decisions E): a trusted app is still alerted on an exact known-malware match.
                "apps_trusted_note",
                // Task 29 (legal opinion C1): «Antes de eliminar» says what the match is, attributed to the list.
                "apps_uninstall_safety",
                // Review S-I2: they name the list itself (none installed, or not compared yet), never an app.
                "apps_shield_no_hash_list",
                "apps_shield_not_rematched",
            )
    }
}
