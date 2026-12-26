// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.apps.undetermined
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.files.headings
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Decisions D10 to D12 on the details screen (Robolectric; `launch` is a recording fake, nothing is started). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class AppDetailScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val pkg = "com.example.app"
    private val launched = mutableListOf<Intent>()
    private val calls = mutableListOf<String>()
    private val none = ActiveCapabilities(emptySet(), emptySet(), emptySet())

    @Suppress("LongParameterList") // A default for every part of the state.
    private fun show(
        row: AppScanResultEntity?,
        trust: TrustedAppEntity? = null,
        capabilities: ActiveCapabilities? = none,
        trackers: Map<String, TrackerInfo>? = TRACKERS,
        enabled: Boolean = true,
        rescanning: Boolean = false,
        statePackage: String = pkg,
        unknown: List<AppCapability> = emptyList(),
        sources: HashSources = HashSources(),
    ) {
        val state =
            AppDetailState(
                packageName = statePackage,
                loaded = true,
                row = row,
                trustRow = trust,
                enabled = enabled,
                capabilities = capabilities,
                trackers = trackers,
                rescanning = rescanning,
                unknownCapabilities = unknown,
                matchSources = sources,
            )
        val actions =
            AppDetailActions(
                onTrust = { calls += "trust" },
                onUntrust = { calls += "untrust" },
                onRescan = { calls += "rescan" },
                onBack = { calls += "back" },
                launch = { launched += it },
            )
        rule.setContent { AuroraTheme { AppDetailScreen(state, pkg, actions) } }
    }

    /** [value] on screen: the lazy list is scrolled to it first (an item off screen is not composed yet). */
    private fun text(
        value: String,
        substring: Boolean = false,
    ): SemanticsNodeInteraction {
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(value, substring = substring))
        return rule.onNodeWithText(value, substring = substring).performScrollTo()
    }

    private fun absent(
        value: String,
        substring: Boolean = true,
    ) {
        val found = rule.onAllNodesWithText(value, substring = substring, ignoreCase = true).fetchSemanticsNodes()
        assertEquals(value, 0, found.size)
    }

    private fun button(value: String) = text(value).assertHeightIsAtLeast(48.dp)

    @Test
    fun no_origin_text_without_unknown_source_reason() {
        show(scanRow(pkg, verdict = AppVerdict.MEDIUM, reasons = listOf(RiskReason.SMS.name)))

        text("Puede leer, recibir o enviar SMS")
        absent("EgtKorin no ha podido comprobar que la instalara una tienda que reconoce")
        listOf("tienda", "instalador", "Play Store").forEach { absent(it) }
        // «origen» appears only in the fixed explanation of the risk level (legal opinion M3), never as an origin text.
        val origin = rule.onAllNodesWithText("origen", substring = true, ignoreCase = true).fetchSemanticsNodes()
        assertEquals("origen", 1, origin.size)
        text(riskNote, substring = true)
    }

    @Test
    fun `no_origin_text_without_unknown_source_reason - with it, the reason is the only origin text`() {
        show(scanRow(pkg, verdict = AppVerdict.MEDIUM, reasons = listOf(RiskReason.UNKNOWN_SOURCE.name, "GONE_REASON")))

        text("EgtKorin no ha podido comprobar que la instalara una tienda que reconoce")
        absent("GONE_REASON")
    }

    @Test
    fun known_malware_shows_the_sentence_with_the_installed_sources_file_and_hash() {
        val files =
            listOf(
                ScannedFile("base.apk", "ab12cd34", known = true, issue = null),
                ScannedFile("split_config.apk", "9999", known = false, issue = null),
            )
        val known = HashSources(LIST_AT, listOf("ESET"))
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE, files = files), sources = known)

        text("Coincide con malware conocido")
        // Task 23b: only the sources the installed hash list's manifest names.
        text("Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de la lista: ESET)")
        absent("Talos", substring = true)
        text("base.apk", substring = true)
        text("ab12cd34", substring = true)
        absent("split_config.apk")
        absent("Riesgo")
    }

    /** Review M-4: a match of another generation than the installed one, or of an unknown one, names no source. */
    @Test
    fun known_malware_of_another_generation_names_no_source() {
        show(knownRow(), sources = HashSources(LIST_AT + 1, listOf("ESET")))
        text(PLAIN_MATCH)
        absent("ESET", substring = true)
    }

    @Test
    fun known_malware_of_an_unknown_generation_names_no_source() {
        show(knownRow().copy(hashesListAtUnix = null), sources = HashSources(LIST_AT, listOf("ESET")))
        text(PLAIN_MATCH)
        absent("ESET", substring = true)
    }

    private fun knownRow() =
        scanRow(
            pkg,
            verdict = AppVerdict.KNOWN_MALWARE,
            files = listOf(ScannedFile("base.apk", "ab12cd34", known = true, issue = null)),
        )

    private val riskNote = "El nivel de riesgo es una estimación de EgtKorin"

    @Test
    fun `the risk level is explained for HIGH`() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH))
        text(riskNote, substring = true)
    }

    @Test
    fun `the risk level is explained for MEDIUM`() {
        show(scanRow(pkg, verdict = AppVerdict.MEDIUM))
        text(riskNote, substring = true)
    }

    @Test
    fun `the risk level is explained for LOW`() {
        show(scanRow(pkg, verdict = AppVerdict.LOW))
        text(riskNote, substring = true)
    }

    @Test
    fun `the risk level note is absent for a known match`() {
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE))
        absent(riskNote)
    }

    @Test
    fun `the risk level note is absent for not analysed`() {
        show(scanRow(pkg, verdict = AppVerdict.NOT_RATED))
        absent(riskNote)
    }

    @Test
    fun `the risk level note is absent for unscanned`() {
        show(scanRow(pkg, verdict = AppVerdict.UNSCANNED))
        absent(riskNote)
    }

    @Test
    fun `the risk level note is absent for a failed analysis even with a level stored`() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH, status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
        absent(riskNote)
    }

    /** Where a person worried about being watched reads the result: with any level, and with none. */
    private fun saysWatching(row: AppScanResultEntity) {
        show(row)
        text(WATCHING, substring = true)
    }

    @Test
    fun `the watching limit is said with HIGH`() = saysWatching(scanRow(pkg, verdict = AppVerdict.HIGH))

    @Test
    fun `the watching limit is said with MEDIUM`() = saysWatching(scanRow(pkg, verdict = AppVerdict.MEDIUM))

    @Test
    fun `the watching limit is said with LOW`() = saysWatching(scanRow(pkg, verdict = AppVerdict.LOW))

    @Test
    fun `the watching limit is said with no level`() = saysWatching(scanRow(pkg, verdict = AppVerdict.NOT_RATED))

    @Test
    fun `the watching limit is said with an undetermined risk`() =
        saysWatching(scanRow(pkg, verdict = AppVerdict.LOW, reasons = listOf("?" + RiskReason.SMS.name)))

    @Test
    fun `the watching limit is said with an incomplete analysis`() =
        saysWatching(
            scanRow(pkg, verdict = AppVerdict.LOW, status = ScanStatus.PARTIAL, failure = ScanFailure.TIME_LIMIT),
        )

    @Test
    fun `the watching limit is not said of a known match`() {
        show(knownRow())
        absent(WATCHING)
    }

    @Test
    fun `the watching limit is not said of a failed analysis`() {
        show(scanRow(pkg, verdict = AppVerdict.LOW, status = ScanStatus.FAILED, failure = ScanFailure.ENGINE_ERROR))
        absent(WATCHING)
    }

    @Test
    fun failed_app_never_shown_as_low() {
        show(
            scanRow(
                pkg,
                verdict = AppVerdict.LOW,
                status = ScanStatus.FAILED,
                failure = ScanFailure.ENGINE_ERROR,
                reasons = listOf(RiskReason.SMS.name),
            ),
        )

        text("No se pudo analizar: el motor de análisis falló")
        absent("Riesgo")
        absent("Puede leer, recibir o enviar SMS")
        absent("Confío en esta app")
    }

    @Test
    fun partial_app_says_incomplete() {
        show(scanRow(pkg, verdict = AppVerdict.MEDIUM, status = ScanStatus.PARTIAL, failure = ScanFailure.TIME_LIMIT))

        // The level is heard with «Análisis incompleto», in one heading.
        text("Riesgo medio · Análisis incompleto")
        text("Análisis incompleto: el análisis tardó demasiado")
    }

    @Test
    fun `partial_app_says_incomplete - without a failure, the trackers are the motive`() {
        show(scanRow(pkg, verdict = AppVerdict.NOT_RATED, status = ScanStatus.PARTIAL))

        text("Solo comparada con la lista de malware conocido · Análisis incompleto")
        text("Análisis incompleto: no se pudo revisar todo el código de la app en busca de rastreadores")
    }

    /** General audit A-I3: a LOW that an unreadable fact could raise is never shown as «Riesgo bajo». */
    @Test
    fun `an unknown risk fact is never shown as low risk`() {
        val reasons = listOf(RiskReason.SMS.name, "?" + RiskReason.ACCESSIBILITY_ACTIVE.name)
        show(scanRow(pkg, verdict = AppVerdict.LOW, status = ScanStatus.PARTIAL, reasons = reasons))

        text("Riesgo sin determinar · Análisis incompleto")
        absent("Riesgo bajo")
        absent(riskNote)
        text("Análisis incompleto: no se pudieron leer algunos datos de la app que deciden su nivel de riesgo")
        absent("Análisis incompleto: no se pudo revisar todo el código de la app en busca de rastreadores")
        text("Puede leer, recibir o enviar SMS")
    }

    @Test
    fun hashed_status_shown_as_incomplete() {
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE, status = ScanStatus.HASHED))

        text("Coincide con malware conocido")
        text("Análisis incompleto: no se pudo revisar todo el código de la app en busca de rastreadores")
    }

    @Test
    fun trust_button_hidden_for_known_malware() {
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE), trust = trustOf(pkg))

        absent("Confío en esta app")
        absent("Ya no confío")
        absent("Confías en esta app")
        absent("De confianza")
    }

    @Test
    fun `trust and untrust buttons call the view model`() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = "new"), trust = trustOf(pkg, "old"))

        text("otro certificado", substring = true)
        button("Confío en esta app").performClick()
        assertEquals(emptyList<String>(), calls) // CRY-020: a confirmation first
        rule.onNode(hasText("Confío en esta app") and hasAnyAncestor(isDialog())).performClick()
        button("Ya no confío").performClick()
        assertEquals(listOf("trust", "untrust"), calls)
    }

    @Test
    fun `a trusted app keeps its verdict and reasons, with the mark`() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH, reasons = listOf(RiskReason.SMS.name)), trust = trustOf(pkg))

        text("Riesgo alto")
        text("Puede leer, recibir o enviar SMS")
        text("De confianza")
        text("Confías en esta app", substring = true)
        absent("Confío en esta app")
    }

    @Test
    fun no_trust_without_a_signing_digest() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH, signingDigest = null))

        absent("Confío en esta app")
        text("certificado de la app", substring = true)
    }

    @Test
    fun uninstall_only_launches_the_system_dialog() {
        // An app that is not a known match: no «Antes de eliminar».
        show(scanRow(pkg, verdict = AppVerdict.HIGH))

        text("EgtKorin no desinstala nada por su cuenta: Android te pedirá que lo confirmes.")
        button("Desinstalar").performClick()

        assertEquals(1, launched.size)
        assertEquals(Intent.ACTION_DELETE, launched.single().action)
        assertEquals("package:$pkg", launched.single().dataString)
        assertEquals("nothing else is called", emptyList<String>(), calls)
    }

    @Test
    fun known_match_uninstall_asks_before_removing_and_only_the_explicit_choice_launches() {
        // Task 29 (legal opinion C1 (i)): «Antes de eliminar» before the system's dialog.
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE))

        button("Desinstalar").performClick()
        assertEquals("nothing launched before the choice", emptyList<Intent>(), launched)
        rule.onNode(hasText("Antes de eliminar") and hasAnyAncestor(isDialog())).assertExists()
        val parts =
            listOf(
                "puede notar que la desinstalas",
                "llama al 112 o al número de emergencias de tu país",
                "pide ayuda desde otro dispositivo de confianza",
                "decide cómo cambiar tus contraseñas",
                "Desinstalarla puede borrar pruebas",
                "pide consejo antes sobre cómo guardarlas",
                "016",
                "600 000 016",
                "Las llamadas y los mensajes pueden quedar en el móvil",
                "Para dudas de ciberseguridad, está el 017 de INCIBE",
            )
        for (part in parts) {
            rule.onNode(hasText(part, substring = true) and hasAnyAncestor(isDialog())).assertExists()
        }
        rule.onNode(hasText("Cancelar") and hasAnyAncestor(isDialog())).performClick()
        assertEquals("«Cancelar» launches nothing", emptyList<Intent>(), launched)
        absent("Antes de eliminar")

        button("Desinstalar").performClick()
        rule.onNode(hasText("Desinstalar de todos modos") and hasAnyAncestor(isDialog())).performClick()
        assertEquals(1, launched.size)
        assertEquals(Intent.ACTION_DELETE, launched.single().action)
        assertEquals("package:$pkg", launched.single().dataString)
        assertEquals("nothing else is called", emptyList<String>(), calls)
    }

    @Test
    @Config(qualifiers = "es-w640dp-h360dp-land", fontScale = 1.3f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE) // Real text measurement: lines wrap as on a device.
    fun `on a small landscape screen with large text the whole safety text can be scrolled to and read`() {
        // Task 29 review I1: Material 3's AlertDialog clips its text slot and does not scroll it. Every line, the help
        // numbers included (112 first, 016 and 017 last), must be reachable, not only «Desinstalar de todos modos».
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE))
        // The screen is a lazy list: on a short screen the button is composed only once scrolled to.
        rule.onNode(hasScrollAction()).performScrollToNode(hasText("Desinstalar"))
        button("Desinstalar").performClick()

        val body = rule.onNode(hasText("112", substring = true) and hasAnyAncestor(isDialog()))
        val layout = textLayout(body)
        val scroller = rule.onNode(hasScrollAction() and hasAnyAncestor(isDialog()))
        val text = layout.layoutInput.text.text
        val lineOf = { part: String -> layout.getLineForOffset(text.indexOf(part).also { assertTrue(part, it >= 0) }) }
        val shown = { line: Int ->
            val viewport = scroller.fetchSemanticsNode().boundsInRoot
            val top = body.fetchSemanticsNode().positionInRoot.y
            top + layout.getLineTop(line) >= viewport.top && top + layout.getLineBottom(line) <= viewport.bottom
        }
        val last = layout.lineCount - 1
        assertTrue("the «112» line is shown first", shown(lineOf("112")))
        assertFalse("on this screen the end of the text does not fit before scrolling", shown(last))

        scroller.performTouchInput { repeat(SWIPES) { swipeUp() } }
        for (part in listOf("600 000 016", "017 de INCIBE", "23:00")) assertTrue("«$part» reached", shown(lineOf(part)))
        assertTrue("the last line is reached", shown(last))
        body.assertIsDisplayed()
        rule.onNode(hasText("Cancelar") and hasAnyAncestor(isDialog())).assertIsDisplayed()
        rule.onNode(hasText("Desinstalar de todos modos") and hasAnyAncestor(isDialog())).assertIsDisplayed()

        scroller.performTouchInput { repeat(SWIPES) { swipeDown() } }
        assertTrue("and back to the «112» line", shown(lineOf("112")))
        assertEquals("nothing launched while reading", emptyList<Intent>(), launched)
    }

    private fun textLayout(node: SemanticsNodeInteraction): TextLayoutResult {
        val results = mutableListOf<TextLayoutResult>()
        node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(results) }
        return results.single()
    }

    @Test
    fun `open app settings launches the app's system settings`() {
        show(scanRow(pkg))

        button("Abrir ajustes de la app").performClick()

        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, launched.single().action)
        assertEquals("package:$pkg", launched.single().dataString)
        absent("Antes de eliminar")
    }

    @Test
    fun `known match app settings shows before you remove it first and only the explicit choice launches`() {
        // The system's app page can uninstall it, so a known match goes through the same
        // «Antes de eliminar» first, its text unchanged; only «Abrir ajustes de todos modos» opens the settings.
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE))

        button("Abrir ajustes de la app").performClick()
        assertEquals("nothing launched before the choice", emptyList<Intent>(), launched)
        rule.onNode(hasText("Antes de eliminar") and hasAnyAncestor(isDialog())).assertExists()
        for (part in listOf("puede notar que la desinstalas", "llama al 112", "017 de INCIBE")) {
            rule.onNode(hasText(part, substring = true) and hasAnyAncestor(isDialog())).assertExists()
        }
        absent("Desinstalar de todos modos")
        rule.onNode(hasText("Cancelar") and hasAnyAncestor(isDialog())).performClick()
        assertEquals("«Cancelar» launches nothing", emptyList<Intent>(), launched)
        absent("Antes de eliminar")

        button("Abrir ajustes de la app").performClick()
        rule.onNode(hasText("Abrir ajustes de todos modos") and hasAnyAncestor(isDialog())).performClick()
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, launched.single().action)
        assertEquals("package:$pkg", launched.single().dataString)
        assertEquals("nothing else is called", emptyList<String>(), calls)
    }

    @Test
    fun admin_active_detail_explains_and_links_security_settings() {
        val admin = ActiveCapabilities(emptySet(), setOf(pkg), emptySet())
        show(scanRow(pkg, verdict = AppVerdict.HIGH), capabilities = admin)

        text("administradora del dispositivo", substring = true)
        button("Abrir ajustes de seguridad").performClick()
        assertEquals(Settings.ACTION_SECURITY_SETTINGS, launched.single().action)
        button("Desinstalar")
    }

    @Test
    fun accessibility_active_links_its_settings() {
        val accessibility = ActiveCapabilities(setOf(pkg), emptySet(), emptySet())
        show(scanRow(pkg, verdict = AppVerdict.HIGH), capabilities = accessibility)

        text("servicio de accesibilidad", substring = true)
        button("Abrir ajustes de accesibilidad").performClick()
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, launched.single().action)
        absent("Abrir ajustes de seguridad")
    }

    @Test
    fun unknown_capabilities_show_no_block() {
        show(scanRow(pkg, verdict = AppVerdict.HIGH), capabilities = null)

        absent("administradora")
        absent("servicio de accesibilidad")
        absent("Abrir ajustes de seguridad")
        absent("Abrir ajustes de accesibilidad")
        button("Desinstalar")
    }

    @Test
    fun `rescan is offered on a failed or partial row with the module on`() {
        show(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.FILE_TOO_LARGE))

        button("Volver a analizar").performClick()
        assertEquals(listOf("rescan"), calls)
    }

    @Test
    fun `while the rescan waits, the line says so and the button is disabled`() {
        show(scanRow(pkg, status = ScanStatus.FAILED, failure = ScanFailure.FILE_TOO_LARGE), rescanning = true)

        text("En cola o analizando…")
        text("Volver a analizar").assertIsNotEnabled()
    }

    @Test
    fun `no rescan on a complete row or with the module off`() {
        show(scanRow(pkg, status = ScanStatus.PARTIAL), enabled = false)

        absent("Volver a analizar")
    }

    @Test
    fun missing_row_says_not_installed_or_not_analysed() {
        show(row = null)

        text("Esta app ya no está instalada o aún no se ha analizado", substring = true)
        button("Atrás").performClick()
        assertEquals(listOf("back"), calls)
        absent("Desinstalar")
    }

    @Test
    fun tracker_line_names_sdk_and_category() {
        val trackers = mapOf("admob" to TrackerInfo("Google AdMob", "ads"), "odd" to TrackerInfo("Odd Kit", "toys"))
        show(scanRow(pkg, trackers = listOf("admob", "odd", "gone")), trackers = trackers)

        text("SDK de Google AdMob (publicidad)")
        text("Odd Kit")
        text("gone")
    }

    @Test
    fun `tracker_line_names_sdk_and_category - an unreadable document shows the ids`() {
        show(scanRow(pkg, trackers = listOf("admob")), trackers = null)

        text("admob")
        absent("Google AdMob")
    }

    @Test
    fun tracker_block_always_carries_the_note() {
        show(scanRow(pkg, trackers = listOf("admob")))
        text("EgtKorin ha encontrado el código de estos SDK dentro de la app.", substring = true)
        text("No cambian el nivel de riesgo.", substring = true)
        text("la app puede llevar otros que no se muestran aquí.", substring = true)
    }

    @Test
    fun `no trackers, no block`() {
        show(scanRow(pkg))
        absent("EgtKorin ha encontrado el código de estos SDK")
    }

    @Test
    fun `the package name is shown as the system gives it`() {
        val name = "com.my_app.x1"
        val row = scanRow(name, label = "Banco Famoso")
        val state = AppDetailState(packageName = name, loaded = true, row = row, enabled = true)
        rule.setContent { AuroraTheme { AppDetailScreen(state, name, AppDetailActions()) } }

        text("Paquete: $name")
    }

    @Test
    fun `version and date of the analysis`() {
        show(scanRow(pkg))

        text("Versión 1.2 (12)")
        text("Analizada el", substring = true)
    }

    @Test
    fun `a state for another package is not shown`() {
        show(scanRow("com.example.other", verdict = AppVerdict.KNOWN_MALWARE), statePackage = "com.example.other")

        absent("Coincide con malware conocido")
        absent("Desinstalar")
    }

    private companion object {
        val TRACKERS = mapOf("admob" to TrackerInfo("Google AdMob", "ads"))
        const val PLAIN_MATCH = "Uno de sus archivos coincide con una muestra de la lista de malware conocido"
    }

    @Test
    fun known_malware_file_name_is_cleaned() {
        val raw = "evil\u202E" + "\n" + "x".repeat(60) + ".apk"
        val sha = "ab".repeat(32)
        val files = listOf(ScannedFile(raw, sha, known = true, issue = null))
        show(scanRow(pkg, verdict = AppVerdict.KNOWN_MALWARE, files = files))

        val shown =
            rule
                .onNodeWithText(sha, substring = true)
                .performScrollTo()
                .fetchSemanticsNode()
                .config[SemanticsProperties.Text]
                .joinToString("")
        val name = shown.removePrefix("Archivo ").substringBefore(", SHA-256:")
        assertFalse(shown, '\u202E' in shown)
        assertFalse(shown, '\n' in shown)
        assertTrue(name, name.codePointCount(0, name.length) <= 40)
        assertTrue("the hash is shown whole", shown.endsWith(sha))
    }

    @Test
    fun mixed_script_label_shows_neutral_line() {
        // «Pаypal» with a Cyrillic а (U+0430).
        show(scanRow(pkg, label = "P\u0430ypal"))

        text(pkg, substring = true)
        text(MIXED, substring = true)
    }

    @Test
    fun `mixed_script_label_shows_neutral_line - not for one alphabet per word`() {
        show(scanRow(pkg, label = "Telegram Телеграм"))

        absent(MIXED)
    }

    @Test
    fun unknown_capability_shows_could_not_read_line() {
        show(scanRow(pkg), unknown = listOf(AppCapability.ACCESSIBILITY, AppCapability.DEVICE_ADMIN))

        text(UNKNOWN_ACCESSIBILITY)
        text(UNKNOWN_ADMIN)
        absent(UNKNOWN_NOTIFICATIONS)
    }

    @Test
    fun `unknown_capability_shows_could_not_read_line - notification access`() {
        show(scanRow(pkg), unknown = listOf(AppCapability.NOTIFICATION_ACCESS))

        text(UNKNOWN_NOTIFICATIONS)
        absent(UNKNOWN_ACCESSIBILITY)
        absent(UNKNOWN_ADMIN)
    }

    @Test
    fun known_capabilities_show_no_line() {
        val all = ActiveCapabilities(setOf(pkg), setOf(pkg), setOf(pkg))
        show(scanRow(pkg, verdict = AppVerdict.HIGH), capabilities = all)

        absent("no pudo leer")
        text("Desinstalar")
    }

    /**
     * Every verdict × status: the first heading is the fixed screen title, never the label;
     * the verdict is the next one; a level (or «Riesgo sin determinar») on an analysis that is not COMPLETE is heard
     * with «Análisis incompleto» in the same heading; the label («Segura», chosen by the app's author) is never a
     * heading and is shown, framed as a name, after the verdict.
     */
    @Test
    fun every_verdict_and_status_heads_with_the_fixed_title_then_the_verdict() {
        val context = RuntimeEnvironment.getApplication()
        var current by mutableStateOf(AppDetailState())
        rule.setContent { AuroraTheme { AppDetailScreen(current, pkg, AppDetailActions()) } }
        val undetermined =
            scanRow(pkg, AppVerdict.NOT_RATED, reasons = listOf("?ACCESSIBILITY_ACTIVE")).copy(fullAnalysis = true)
        val rows =
            AppVerdict.entries.flatMap { verdict ->
                ScanStatus.entries.map { status -> scanRow(pkg, verdict, status) }
            } + ScanStatus.entries.map { undetermined.copy(status = it) }
        for (row in rows.map { it.copy(label = "Segura") }) {
            current = AppDetailState(packageName = pkg, loaded = true, row = row, enabled = true)
            rule.waitForIdle()
            val case = "${row.verdict}/${row.status}/${row.fullAnalysis}"
            val headings = rule.headings()
            assertEquals(case, "Detalles de la app", headings[0])
            assertTrue(case, headings.none { "Segura" in it })
            val title = context.getString(sheetTitle(row), context.getString(R.string.apps_failure_unknown))
            assertTrue(case + headings, headings[1].startsWith(title))
            val levels = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW)
            val rated = row.status != ScanStatus.FAILED && (row.verdict in levels || undetermined(row))
            if (rated && incomplete(row.status)) assertEquals(case, "$title · Análisis incompleto", headings[1])
            if (!incomplete(row.status)) assertEquals(case, title, headings[1])
            rule.onNodeWithText("Nombre de la app: Segura").performScrollTo().assertIsDisplayed()
        }
    }
}

/** The verdict heading's text on the sheet ([verdictTitle], a failure's own line, a known match's own title). */
private fun sheetTitle(row: AppScanResultEntity): Int =
    when {
        row.verdict == AppVerdict.KNOWN_MALWARE -> R.string.apps_verdict_known_malware
        row.status == ScanStatus.FAILED -> R.string.apps_verdict_failed
        else -> verdictTitle(appRow(row, null))
    }

/** Enough swipes to reach the end of the longest confirmation text. */
private const val SWIPES = 6

private const val WATCHING = "EgtKorin no reconoce todas las apps que sirven para vigilar a una persona."
private const val MIXED = "Este nombre mezcla letras de distintos alfabetos dentro de una palabra."
private const val UNKNOWN_ACCESSIBILITY =
    "EgtKorin no pudo leer si el servicio de accesibilidad de esta app está activado."
private const val UNKNOWN_NOTIFICATIONS =
    "EgtKorin no pudo leer si esta app tiene activado el acceso a tus notificaciones."
private const val UNKNOWN_ADMIN = "EgtKorin no pudo leer si esta app es administradora del dispositivo."
