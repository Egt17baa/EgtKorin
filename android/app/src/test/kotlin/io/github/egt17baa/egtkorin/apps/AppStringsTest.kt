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
        val said = RiskReason.entries - RiskReason.PARENTAL_FROM_PLAY
        val expected =
            said.map { "apps_reason_${it.name.lowercase()}" } +
                RiskLevel.entries.map { "apps_risk_${it.name.lowercase()}" }

        for (dir in listOf("values", "values-es")) {
            val texts = appsStrings(dir)
            expected.forEach { assertTrue("missing $it in $dir", it in texts) }
            assertFalse("the declaration has no text of its own", "apps_reason_parental_from_play" in texts)
        }
    }

    @Test
    fun the_texts_of_the_chosen_apps_are_the_opinions() {
        val expected =
            mapOf(
                "keyboard_selected" to
                    (
                        "It is the keyboard you use: it can read what you type" to
                            "Es el teclado que usas: puede leer lo que escribes"
                    ),
                "autofill_selected" to
                    (
                        "It is the autofill service you use: it can see the data it fills in" to
                            "Es el servicio de autorrelleno que usas: puede ver los datos que rellena"
                    ),
                "default_sms_app" to
                    (
                        "It is your SMS app: it can read, receive and send your SMS" to
                            "Es tu app de SMS: puede leer, recibir y enviar tus SMS"
                    ),
                "declares_vpn" to
                    (
                        "Includes a VPN; EgtKorin does not know if it is connected" to
                            "Incluye una VPN; EgtKorin no sabe si está conectada"
                    ),
                "microphone" to ("Can use the microphone" to "Puede usar el micrófono"),
            )
        for ((name, texts) in expected) {
            assertEquals(texts.first, appsStrings("values")["apps_reason_$name"])
            assertEquals(texts.second, appsStrings("values-es")["apps_reason_$name"])
        }
    }

    @Test
    fun the_texts_of_a_choice_not_read_are_the_approved_ones() {
        val whether =
            mapOf(
                "sms_app" to ("your SMS app" to "tu app de SMS"),
                "keyboard" to ("your keyboard" to "tu teclado"),
                "autofill" to ("your autofill service" to "tu servicio de autorrelleno"),
            )
        for ((name, texts) in whether) {
            val key = "apps_capability_unknown_$name"
            assertEquals("Could not check whether it is ${texts.first}.", appsStrings("values")[key])
            assertEquals("No se pudo comprobar si es ${texts.second}.", appsStrings("values-es")[key])
        }
    }

    /** An app alert may be read by whoever can read notifications: no text of one says what was found. */
    @Test
    fun alert_texts_are_neutral() {
        val expected =
            mapOf(
                "apps_alert_channel" to ("App alerts" to "Avisos de apps"),
                "apps_alert_public" to ("EgtKorin alert about an app" to "Aviso de EgtKorin sobre una app"),
                "apps_alert_open" to ("Open EgtKorin to see the details." to "Abre EgtKorin para ver los detalles."),
                "apps_alert_summary" to
                    ("EgtKorin alerts about apps: %1\$d" to "Avisos de EgtKorin sobre apps: %1\$d"),
                "apps_alert_details" to ("View details" to "Ver detalles"),
            )

        val alerts = { dir: String -> appsStrings(dir).filterKeys { it.startsWith("apps_alert_") } }
        assertEquals(expected.mapValues { it.value.first }, alerts("values"))
        assertEquals(expected.mapValues { it.value.second }, alerts("values-es"))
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

    /** Said before it is done, as what would follow; what undoes it is the button's own label. */
    @Test
    fun the_question_before_trusting_says_what_follows_and_how_to_undo_it() {
        val spanish = appsStrings("values-es")
        val english = appsStrings("values")
        assertEquals(
            "Si confías en esta app, EgtKorin dejará de avisarte de su riesgo. Si coincide con malware conocido, te " +
                "lo seguirá indicando. Si la app pasa a estar firmada con otro certificado, la confianza dejará de " +
                "contar. Puedes quitarla cuando quieras con «${spanish["apps_action_untrust"]}».",
            spanish["apps_trust_confirm"],
        )
        assertEquals(
            "If you trust this app, EgtKorin will stop alerting you about its risk. If it matches known malware, " +
                "EgtKorin will still tell you. If the app gets signed with another certificate, the trust will no " +
                "longer count. You can remove it at any time with “${english["apps_action_untrust"]}”.",
            english["apps_trust_confirm"],
        )
    }

    /** Legal opinion 2026-12-09 (I1, M1, M4, M5, M6), the project's own M9: what EgtKorin observed, never a verdict. */
    @Test
    fun verdict_and_reason_texts_are_worded_as_what_egtkorin_observed() {
        val english = appsStrings("values")
        val spanish = appsStrings("values-es")
        val expected =
            mapOf(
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

    /** The warning before a step that can be noticed: counsel's words, whole, in both languages. */
    @Test
    fun the_safety_warning_is_the_opinions_text() {
        val spanish = appsStrings("values-es")
        val english = appsStrings("values")
        for ((name, texts) in SAFETY_WARNING) {
            assertEquals("values-es/$name", texts.first, spanish[name])
            assertEquals("values/$name", texts.second, english[name])
        }
        val warning = Regex("safety")
        assertEquals(SAFETY_WARNING.keys, spanish.keys.filter { warning.containsMatchIn(it) }.toSet())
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
            // Those that name the list an app matches by what that list is.
            for ((name, text) in appsStrings(dir) - ABOUT_THE_LIST) {
                assertTrue("$dir/$name: $text", loaded.find(text) == null)
            }
        }
    }

    /** Every text of the app, by name. */
    private fun everyText(dir: String): Map<String, String> =
        Regex("<string name=\"([^\"]+)\"[^>]*>(.*?)</string>", RegexOption.DOT_MATCHES_ALL)
            .findAll(File("src/main/res/$dir/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }

    /** What a list says is said as of that list; no text says it of the app or of the person. */
    @Test
    fun only_the_texts_of_the_list_say_what_the_list_is_of() {
        val spying = Regex("""esp[ií]a|\bspy\b|stalkerware""", RegexOption.IGNORE_CASE)
        val never =
            Regex(
                """echap|watchware|es una app esp[ií]a|app esp[ií]a detectada|te vigilan|es segur[ao]|""" +
                    """is a spy app|spy app detected|you are being watched|is safe""",
                RegexOption.IGNORE_CASE,
            )
        for (dir in languages) {
            val texts = everyText(dir)
            val apps = texts.filterValues { spying.containsMatchIn(it) }.keys
            assertEquals(dir, ABOUT_THE_LIST + FILES_ABOUT_THE_LIST, apps)
            for ((name, text) in texts) assertFalse("$dir/$name: $text", never.containsMatchIn(text))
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
        /** The `apps_*` texts about the list of apps used to watch somebody. */
        val ABOUT_THE_LIST =
            setOf(
                "apps_safety_first_listed",
                "apps_watch_listed_title",
                "apps_watch_listed_file",
                "apps_watch_listed_pair",
                "apps_watch_not_compared",
                "apps_watch_some_not_compared",
                "apps_watch_list_incomplete",
                "apps_watch_list_not_known",
                "apps_count_listed",
            )

        /** The others. */
        val FILES_ABOUT_THE_LIST =
            setOf(
                "files_finding_stalkerware_list_match",
                "files_not_compared_spy_apps",
                "licenses_kind_stalkerware",
            )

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
                "apps_trust_confirm",
                // The warning before removing a known match says what the match is, attributed to the list.
                "apps_safety_first_malware",
                // Review S-I2: they name the list itself (none installed, or not compared yet), never an app.
                "apps_shield_no_hash_list",
                "apps_shield_not_rematched",
                // The limits of that list, on the screen of the scanner.
                "apps_limits_list",
            )
    }
}

/** Each text of the warning, its buttons and its link: Spanish and English. */
private val SAFETY_WARNING =
    mapOf(
        "apps_uninstall_safety_title" to
            Pair(
                "Antes de eliminar",
                "Before you remove it",
            ),
        "apps_safety_title_settings" to
            Pair(
                "Antes de seguir",
                "Before you continue",
            ),
        "apps_safety_first_malware" to
            Pair(
                "Esta app coincide con la lista de malware conocido. Algunas apps de ese tipo sirven " +
                    "para vigilar a una persona sin que lo sepa.",
                "This app matches the known-malware list. Some apps of that kind are used to watch a " +
                    "person without their knowledge.",
            ),
        "apps_safety_first_parental" to
            Pair(
                "Esta app declara que es de control parental. EgtKorin no sabe si es verdad, quién la puso ni " +
                    "para qué se usa. Si eres menor, háblalo antes con un adulto en quien confíes.",
                "This app declares that it is for parental control. EgtKorin does not know whether that is true, " +
                    "who put it here or what it is used for. If you are under 18, talk first to an adult you trust.",
            ),
        "apps_safety_first_listed" to
            Pair(
                "Esta app coincide con una lista pública de apps espía.",
                "This app matches a public list of spy apps.",
            ),
        "apps_safety_first_other" to
            Pair(
                "EgtKorin no sabe quién instaló esta app ni para qué se usa.",
                "EgtKorin does not know who installed this app or what it is used for.",
            ),
        "apps_safety_emergency" to
            Pair(
                "En peligro inmediato, llama al 112 o al número de emergencias de tu país.",
                "If you are in immediate danger, call 112 or the emergency number of your country.",
            ),
        "apps_safety_notice" to
            Pair(
                "Si crees que alguien la puso para vigilarte, esa persona puede notar que la quitas " +
                    "o que cambias sus permisos. Si temes por tu seguridad, pide ayuda antes, desde un " +
                    "móvil u ordenador que esa persona no haya podido tocar.",
                "If you think someone put it there to watch you, that person may notice that you " +
                    "remove it or change its permissions. If you fear for your safety, ask for help " +
                    "first, from a phone or computer that person could not have had access to.",
            ),
        "apps_safety_evidence" to
            Pair(
                "Quitarla puede borrar pruebas. Si piensas denunciar, pide consejo antes sobre cómo " +
                    "guardarlas.",
                "Removing it may erase evidence. If you are thinking of reporting it, first ask for " +
                    "advice on how to keep the evidence.",
            ),
        "apps_safety_passwords" to
            Pair(
                "Cambiar tus contraseñas también se puede notar. Decide cuándo con quien te ayude y " +
                    "hazlo desde ese otro móvil u ordenador.",
                "Changing your passwords may also be noticed. Decide when with whoever is helping " +
                    "you, and do it from that other phone or computer.",
            ),
        "apps_safety_other_ways" to
            Pair(
                "Quitar la app no asegura que la vigilancia acabe: puede haber otras vías, como tus " +
                    "cuentas.",
                "Removing the app does not guarantee that the watching will stop: there may be other " +
                    "ways, such as your accounts.",
            ),
        "apps_safety_company" to
            Pair(
                "Si el móvil es de una empresa, consulta antes sus normas.",
                "If the phone belongs to a company, check its rules first.",
            ),
        "apps_safety_no_hurry" to
            Pair(
                "No tienes que decidirlo ahora.",
                "You do not have to decide now.",
            ),
        "apps_safety_anar" to
            Pair(
                "En España, si eres menor: ANAR, 900 20 20 10. Gratuito y confidencial.",
                "In Spain, if you are under 18: ANAR, 900 20 20 10. Free and confidential.",
            ),
        "apps_safety_calls" to
            Pair(
                "Las llamadas y los mensajes pueden quedar en el móvil desde el que los hagas: si " +
                    "puedes, usa otro.",
                "Calls and messages may stay on the phone you use to make them: if you can, use " +
                    "another one.",
            ),
        "apps_safety_keep" to
            Pair(
                "Mantener por ahora",
                "Keep it for now",
            ),
        "apps_uninstall_safety_confirm" to
            Pair(
                "Desinstalar de todos modos",
                "Uninstall anyway",
            ),
        "apps_settings_safety_confirm" to
            Pair(
                "Abrir ajustes de todos modos",
                "Open settings anyway",
            ),
        "apps_safety_link" to
            Pair(
                "¿Te preocupa quién puso esta app?",
                "Are you worried about who put this app here?",
            ),
    )
