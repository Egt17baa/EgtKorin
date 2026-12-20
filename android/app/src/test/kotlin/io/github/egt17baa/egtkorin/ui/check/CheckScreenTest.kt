// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.font.FontWeight
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckHeading
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckReportParser
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.CheckedLink
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.check.heading
import io.github.egt17baa.egtkorin.ui.check.CheckTexts.headingText
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.util.ReflectionHelpers
import org.robolectric.annotation.Config
import java.io.File

/** The screen «Comprobar enlace, mensaje o QR» as the user sees it (Plan 5c Task 22; Robolectric, Spanish). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val fakes = CheckFakes()
    private val activity get() = rule.activity

    private fun str(
        @StringRes id: Int,
        vararg args: Any,
    ): String = activity.getString(id, *args)

    private fun show(
        state: CheckUiState,
        actions: CheckActions = CheckActions(),
    ) = rule.setContent { AuroraTheme { CheckScreen(state, actions) } }

    private fun showResult(
        outcome: CheckOutcome,
        sources: ListSources = ListSources(),
        content: String? = null,
    ) = show(CheckUiState(view = CheckView.Result(outcome, sources, content)))

    private fun route(vm: CheckViewModel) = rule.setContent { AuroraTheme { CheckRoute(vm, ZxingLiveQrScan(), {}) } }

    private fun shown(text: String): Boolean =
        rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()

    private fun assertShown(text: String) = assertTrue("not shown: $text", shown(text))

    private fun assertNotShown(text: String) = assertFalse("shown: $text", shown(text))

    /** The top of the first node that shows [text]. */
    private fun top(text: String): Float =
        rule
            .onAllNodesWithText(text, substring = true)
            .fetchSemanticsNodes()
            .also { assertTrue("not shown: $text", it.isNotEmpty()) }
            .minOf { it.positionInRoot.y }

    private val levelHeadings =
        listOf(
            R.string.check_level_danger,
            R.string.check_level_caution,
            R.string.check_level_caution_incomplete,
            R.string.check_level_no_match,
            R.string.check_level_unchecked,
            R.string.check_level_nothing_found,
        )

    private fun assertNoLevelHeading() {
        for (id in levelHeadings) assertNotShown(str(id))
    }

    private val phishing = CheckSignal("list_phishing", Severity.DANGER, "")

    @Test
    fun danger_shows_list_wording_and_rectify() {
        showResult(outcome(CheckLevel.DANGER, signals = listOf(phishing)))

        assertShown(str(R.string.check_level_danger))
        assertShown(str(R.string.check_level_danger_detail))
        assertShown(str(R.string.check_signal_list_phishing))
        assertShown(str(R.string.check_rectify))
    }

    @Test
    fun no_match_always_shows_honest_limit() {
        showResult(outcome(CheckLevel.NO_MATCH))

        assertShown(str(R.string.check_level_no_match))
        assertShown(str(R.string.check_honest_limit))
    }

    @Test
    fun honest_limit_carries_phishing_scope() {
        show(CheckUiState())

        assertShown(str(R.string.check_honest_limit))
        assertShown(str(R.string.lists_phishing_scope))
        assertTrue(top(str(R.string.lists_phishing_scope)) > top(str(R.string.check_honest_limit)))
    }

    @Test
    fun unchecked_names_its_reasons() {
        val broken = link(level = CheckLevel.UNCHECKED, issues = listOf("bad_host"))
        showResult(
            outcome(
                CheckLevel.UNCHECKED,
                complete = false,
                issues = listOf("time_limit", "list_missing:phishing", "no_such_code"),
                links = listOf(broken),
            ),
        )

        assertShown(str(R.string.check_level_unchecked))
        assertShown(str(R.string.check_partial_heading))
        assertShown(str(R.string.check_issue_time_limit))
        assertShown(str(R.string.check_issue_bad_host))
        assertShown(str(R.string.check_issue_list_missing, str(R.string.check_list_label_phishing)))
        assertShown(str(R.string.check_issue_unknown))
    }

    @Test
    fun registrable_is_highlighted_in_ascii() {
        val host =
            link(host = "www.xn--pypal-4ve.test", hostUnicode = "www.pаypal.test", registrable = "xn--pypal-4ve.test")
        showResult(outcome(CheckLevel.CAUTION, links = listOf(host), signals = emptyList()))

        val line =
            rule
                .onNodeWithText(str(R.string.check_real_domain, "").trim(), substring = true)
                .fetchSemanticsNode()
                .config[SemanticsProperties.Text]
                .first()
        assertTrue(line.text, "xn--pypal-4ve.test" in line.text)
        val bold = line.spanStyles.filter { it.item.fontWeight == FontWeight.Bold }
        assertTrue(bold.any { "xn--pypal-4ve.test" in line.text.substring(it.start, it.end) })
        assertShown(str(R.string.check_unicode_form, "").trim())
        assertShown("www.pаypal.test")
    }

    @Test
    fun no_open_link_action_anywhere() {
        val text = "https://ejemplo.test/entrar?utm_source=x"
        val clean = link(text = text, cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/entrar")
        showResult(outcome(CheckLevel.NO_MATCH, links = listOf(clean)), content = text)

        assertNoClickableHolds("ejemplo.test")
    }

    @Test
    fun no_open_link_action_anywhere_in_a_live_result() {
        val text = "https://ejemplo.test/qr"
        fakes.qrResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH, links = listOf(link(text = text))), null)
        val vm = fakes.vm()
        route(vm)

        vm.onLiveScan(LiveQrResult.Text(text))
        rule.waitForIdle()

        assertShown(text)
        assertNoClickableHolds("ejemplo.test")
    }

    private fun assertNoClickableHolds(analysed: String) {
        val clickable = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnClick)).fetchSemanticsNodes()
        assertTrue(clickable.isNotEmpty())
        for (node in clickable.filterNot { SemanticsProperties.EditableText in it.config }) {
            assertFalse(labelOf(node), analysed in labelOf(node))
        }
    }

    private fun labelOf(node: SemanticsNode): String =
        node.config
            .getOrNull(SemanticsProperties.Text)
            .orEmpty()
            .joinToString(" ") + node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()

    @Test
    fun copy_clean_hidden_on_danger_and_unchecked() {
        val cleaned = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a")
        for (level in listOf(CheckLevel.DANGER, CheckLevel.UNCHECKED)) {
            val complete = level != CheckLevel.UNCHECKED
            val o = outcome(level, complete = complete, links = listOf(cleaned.copy(level = level)))
            assertFalse(CheckTexts.showsCopyClean(o, o.links.single()))
        }
        val danger = cleaned.copy(level = CheckLevel.DANGER, signals = listOf(phishing))
        showResult(outcome(CheckLevel.DANGER, links = listOf(danger)))

        assertNotShown(str(R.string.check_copy_clean_link))
    }

    @Test
    fun copy_clean_shown_on_a_complete_no_match() {
        val cleaned = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a", removed = listOf("utm_source"))
        showResult(outcome(CheckLevel.NO_MATCH, links = listOf(cleaned)))

        assertShown(str(R.string.check_copy_clean_link))
        assertShown("utm_source")
    }

    @Test
    fun copy_clean_hidden_when_that_link_check_is_incomplete() {
        // Impossible from the parser, forced here: a link that says «nomatch» and yet has issues, in a result with one.
        val forced = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a", issues = listOf("bad_host"))
        val o = outcome(CheckLevel.NO_MATCH, complete = false, issues = listOf("time_limit"), links = listOf(forced))
        assertFalse(CheckTexts.showsCopyClean(o, forced))
        assertFalse(CheckTexts.showsCopyClean(o.copy(issues = emptyList()), forced))
        assertFalse(CheckTexts.showsCopyClean(o, forced.copy(issues = emptyList())))

        showResult(o)

        assertNotShown(str(R.string.check_copy_clean_link))
    }

    @Test
    fun copy_clean_on_caution_follows_counsel_flag() {
        // Opinion of 2026-12-20, §6: false.
        assertFalse(CheckTexts.COPY_CLEAN_ON_CAUTION)
        val cleaned = link(level = CheckLevel.CAUTION, cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a")
        val complete = outcome(CheckLevel.CAUTION, links = listOf(cleaned))
        val incomplete = complete.copy(complete = false, issues = listOf("time_limit"))

        assertFalse(CheckTexts.showsCopyClean(complete, cleaned))
        assertFalse(CheckTexts.showsCopyClean(complete, cleaned, onCaution = false))
        assertTrue(CheckTexts.showsCopyClean(complete, cleaned, onCaution = true))
        assertFalse(CheckTexts.showsCopyClean(incomplete, cleaned, onCaution = true))
        assertFalse(CheckTexts.showsCopyClean(complete, cleaned.copy(cleanStatus = "unchanged"), onCaution = true))

        showResult(complete)
        assertNotShown(str(R.string.check_copy_clean_link))
    }

    @Test
    fun caution_incomplete_heading_is_never_plain_caution() {
        val o = outcome(CheckLevel.CAUTION, complete = false, issues = listOf("time_limit"))
        assertEquals(CheckHeading.CAUTION_INCOMPLETE, o.heading())
        showResult(o)

        val headings = rule.onAllNodes(isHeading()).fetchSemanticsNodes().map(::labelOf)
        val caution = headings.filter { str(R.string.check_level_caution) in it }
        assertTrue(headings.toString(), caution.isNotEmpty())
        for (heading in caution) assertTrue(heading, "No se pudo comprobar del todo" in heading)
        assertTrue(rule.onAllNodes(hasText(str(R.string.check_level_caution))).fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun copy_clean_marks_clip_sensitive() {
        val cleaned = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a")
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH, links = listOf(cleaned)), null)
        val vm = fakes.vm(copy = clipboardCopier(activity))
        vm.checkText("x")

        vm.copyClean(cleaned)

        val clip = activity.getSystemService(ClipboardManager::class.java).primaryClip
        assertNotNull(clip)
        assertEquals("https://ejemplo.test/a", clip!!.getItemAt(0).text.toString())
        assertTrue(clip.description.extras!!.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE))
    }

    @Test
    fun paste_reads_clipboard_only_on_tap() {
        val clipboard = activity.getSystemService(ClipboardManager::class.java)
        clipboard.setPrimaryClip(ClipData.newPlainText("", "https://pegado.test/x"))
        val vm = fakes.vm()
        route(vm)

        assertEquals("", vm.state.value.text)
        assertNotShown("pegado.test")

        rule.onNodeWithText(str(R.string.check_paste)).performClick()

        assertEquals("https://pegado.test/x", vm.state.value.text)
        assertTrue(fakes.calls.isEmpty())
    }

    @Test
    fun state_is_not_saved() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val before = fakes.vm()
        before.setText("https://guardado.test")
        before.checkText("https://guardado.test")
        var vm = before
        val tester = StateRestorationTester(rule)
        tester.setContent { AuroraTheme { CheckRoute(vm, ZxingLiveQrScan(), {}) } }
        assertShown("guardado.test")

        vm = fakes.vm() // the process died: its view model is a new one
        tester.emulateSavedInstanceStateRestore()

        assertNotShown("guardado.test")
        assertNoLevelHeading()
    }

    @Test
    fun nothing_written_to_room_or_files() {
        val before = snapshot()
        fakes.textResult =
            CheckResult.Done(outcome(CheckLevel.NO_MATCH, links = listOf(link(cleanStatus = "cleaned"))), null)
        fakes.qrResult = fakes.textResult
        fakes.read = QrRead.Text("https://ejemplo.test/qr")
        val vm = fakes.vm()
        route(vm)

        vm.setText("https://ejemplo.test/a")
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        vm.checkImage(Uri.parse("content://media/picked/1"))
        vm.onLiveScan(LiveQrResult.Text("https://ejemplo.test/qr"))
        rule.waitForIdle()

        assertEquals(before, snapshot())
    }

    /** Every file (path, size, time) under the app's files, no-backup files and databases. */
    private fun snapshot(): List<String> =
        listOf(activity.filesDir, activity.noBackupFilesDir, activity.getDatabasePath("x").parentFile!!)
            .flatMap { root -> root.walkTopDown().toList() }
            .filter(File::isFile)
            .map { "${it.path} ${it.length()} ${it.lastModified()}" }
            .sorted()

    @Test
    fun no_list_note_is_shown_under_every_heading() {
        val note = listOf(CheckReportParser.NO_LIST_MALWARE)
        val line = "Sin lista disponible: Webs de malware"
        assertEquals(line, str(R.string.shield_detail_no_list, str(R.string.module_malware_sites)))
        val cases =
            listOf(
                outcome(CheckLevel.DANGER, signals = listOf(phishing), notes = note),
                outcome(CheckLevel.CAUTION, notes = note),
                outcome(CheckLevel.CAUTION, complete = false, issues = listOf("time_limit"), notes = note),
                outcome(CheckLevel.NO_MATCH, notes = note),
                outcome(CheckLevel.UNCHECKED, complete = false, issues = listOf("time_limit"), notes = note),
            )
        assertEquals(
            listOf(
                CheckHeading.DANGER,
                CheckHeading.CAUTION,
                CheckHeading.CAUTION_INCOMPLETE,
                CheckHeading.NO_MATCH,
                CheckHeading.UNCHECKED,
            ),
            cases.map { it.heading() },
        )
        var shownState by mutableStateOf(CheckUiState())
        rule.setContent { AuroraTheme { CheckScreen(shownState, CheckActions()) } }
        for (case in cases) {
            shownState = CheckUiState(view = CheckView.Result(case, ListSources(), null))
            rule.waitForIdle()
            assertShown(line)
            val heading = str(headingText(case.heading()))
            val resultHeading =
                rule
                    .onAllNodes(isHeading())
                    .fetchSemanticsNodes()
                    .filter { heading in labelOf(it) }
                    .minOf { it.positionInRoot.y }
            assertTrue(top(line) > resultHeading)
        }
    }

    private fun withCamera(on: Boolean) =
        shadowOf(activity.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, on)

    private fun answerCamera(
        granted: Boolean,
        askAgain: Boolean,
    ) {
        val request = shadowOf(activity).lastRequestedPermission
        assertNotNull(request)
        shadowOf(activity.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, askAgain)
        if (granted) shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        val result = if (granted) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED
        val camera = arrayOf(Manifest.permission.CAMERA)
        @Suppress("DEPRECATION") // ComponentActivity hands it to the activity result registry.
        activity.onRequestPermissionsResult(request!!.requestCode, camera, intArrayOf(result))
        // What Android's own dispatch does after an answer: without it, the next request is answered at once, empty.
        ReflectionHelpers.setField(activity, "mHasCurrentPermissionsRequest", false)
        rule.waitForIdle()
    }

    private fun scanStarted(): Boolean {
        val shadow = shadowOf(activity)
        while (true) {
            val intent = shadow.nextStartedActivity ?: return false
            if (intent.component?.className == ScanCaptureActivity::class.java.name) return true
        }
    }

    @Test
    fun scan_button_absent_without_camera_feature() {
        withCamera(false)
        route(fakes.vm())

        assertNotShown(str(R.string.check_qr_scan))
        assertShown(str(R.string.check_pick_image))
    }

    @Test
    fun scan_button_present_with_a_camera() {
        withCamera(true)
        route(fakes.vm())

        assertShown(str(R.string.check_qr_scan))
    }

    @Test
    fun scan_tap_asks_camera_permission_before_the_scanner() {
        withCamera(true)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()

        val request = shadowOf(activity).lastRequestedPermission
        assertNotNull(request)
        assertEquals(listOf(Manifest.permission.CAMERA), request!!.requestedPermissions.toList())
        assertFalse(scanStarted())

        answerCamera(granted = true, askAgain = false)

        assertTrue(scanStarted())
    }

    @Test
    fun granted_camera_launches_the_scanner_at_once() {
        withCamera(true)
        shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()

        assertNull(shadowOf(activity).lastRequestedPermission)
        assertTrue(scanStarted())
    }

    @Test
    fun live_scan_is_launched_only_by_the_scan_button() {
        withCamera(true)
        shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val vm = fakes.vm()
        route(vm)
        rule.waitForIdle()
        assertFalse(scanStarted())

        vm.setText("https://ejemplo.test")
        rule.onNodeWithText(str(R.string.check_paste)).performClick()
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        rule.onNodeWithText(str(R.string.check_pick_image)).performClick()
        rule.waitForIdle()

        assertFalse(scanStarted())
        val scanners =
            rule
                .onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnClick))
                .fetchSemanticsNodes()
                .filter { str(R.string.check_qr_scan) in labelOf(it) }
        assertEquals(1, scanners.size)
    }

    @Test
    fun denied_permission_falls_back_to_picker() {
        withCamera(true)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = true)

        assertShown(str(R.string.check_qr_no_camera_permission))
        assertShown(str(R.string.check_pick_image))
        assertNoLevelHeading()
        assertFalse(scanStarted())
    }

    @Test
    fun permanently_denied_falls_back_without_asking_again() {
        withCamera(true)
        route(fakes.vm())
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = true)
        // Asked again after the explanation, and refused for good: Android no longer asks to explain.
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.onNodeWithText(str(R.string.check_camera_rationale_continue)).performClick()
        rule.waitForIdle()
        answerCamera(granted = false, askAgain = false)
        val first = shadowOf(activity).lastRequestedPermission

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.waitForIdle()

        assertSame(first, shadowOf(activity).lastRequestedPermission)
        assertShown(str(R.string.check_qr_no_camera_permission))
        assertFalse(scanStarted())
    }

    /** Review of Task 22, M-2: the system dialog closed without a choice: the button asks again, once per tap. */
    @Test
    fun dismissed_permission_dialog_can_be_asked_again_from_the_button() {
        withCamera(true)
        route(fakes.vm())
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = false)
        val first = shadowOf(activity).lastRequestedPermission
        assertShown(str(R.string.check_qr_no_camera_permission))

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.waitForIdle()

        val second = shadowOf(activity).lastRequestedPermission
        assertNotNull(second)
        assertTrue(first !== second)
        assertFalse(scanStarted())
    }

    @Test
    fun camera_error_falls_back_to_picker() {
        val vm = fakes.vm()
        route(vm)

        vm.onLiveScan(LiveQrResult.CameraError)
        rule.waitForIdle()

        assertShown(str(R.string.check_qr_camera_failed))
        assertShown(str(R.string.check_pick_image))
        assertNoLevelHeading()
    }

    @Test
    fun every_non_text_live_result_is_not_read_never_a_result() {
        var state by mutableStateOf(CheckUiState())
        rule.setContent { AuroraTheme { CheckScreen(state, CheckActions()) } }
        val expected =
            mapOf(
                LiveQrResult.Cancelled to R.string.check_qr_not_read,
                LiveQrResult.NoCamera to R.string.check_qr_not_read,
                LiveQrResult.NoPermission to R.string.check_qr_no_camera_permission,
                LiveQrResult.CameraError to R.string.check_qr_camera_failed,
                LiveQrResult.TooLarge to R.string.check_qr_too_large,
            )
        for ((result, text) in expected) {
            val vm = fakes.vm()
            vm.onLiveScan(result)
            state = vm.state.value
            rule.waitForIdle()

            assertShown(str(text))
            assertNoLevelHeading()
            assertNotShown("Sin coincidencias")
        }
        assertTrue(fakes.calls.isEmpty())
    }

    @Test
    fun live_result_shows_the_content_read() {
        val payload = "https://ejemplo.test/en-directo"
        fakes.qrResult =
            CheckResult.Done(
                outcome(CheckLevel.CAUTION, links = listOf(link(text = payload)), qr = QrInfo("url", emptyMap(), redacted = false)),
                null,
            )
        val vm = fakes.vm()
        route(vm)

        vm.onLiveScan(LiveQrResult.Text(payload))
        rule.waitForIdle()

        assertShown(str(R.string.check_content_read))
        assertShown(payload)
    }

    @Test
    fun image_result_shows_the_content_read() {
        val payload = "https://ejemplo.test/imagen"
        fakes.read = QrRead.Text(payload)
        fakes.qrResult =
            CheckResult.Done(
                outcome(CheckLevel.NO_MATCH, links = listOf(link(text = "x")), qr = QrInfo("url", emptyMap(), redacted = false)),
                null,
            )
        val vm = fakes.vm()
        route(vm)

        vm.checkImage(Uri.parse("content://media/picked/1"))
        rule.waitForIdle()

        assertShown(str(R.string.check_content_read))
        assertShown(payload)
        // Next to the level's heading: right below it.
        val heading = top(str(R.string.check_level_no_match))
        assertTrue(top(str(R.string.check_content_read)) > heading)
        assertTrue(top(payload) < top(str(R.string.check_honest_limit)))
    }

    @Test
    fun qr_clean_result_speaks_of_the_link_not_the_image() {
        val payload = "https://ejemplo.test/qr"
        val qr = QrInfo("url", emptyMap(), redacted = false)
        showResult(outcome(CheckLevel.NO_MATCH, links = listOf(link(text = payload)), qr = qr), content = payload)

        assertShown(str(R.string.check_level_no_match))
        val forbidden = Regex("""\b(segur[ao]s?|limpi[ao]s?|fiable|sin peligro)\b""", RegexOption.IGNORE_CASE)
        val texts =
            rule
                .onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.Text))
                .fetchSemanticsNodes()
                .map(::labelOf)
        for (text in texts) {
            val found = forbidden.find(text)?.value
            assertTrue("«$found» in: $text", found == null || "no hace el enlace más fiable" in text)
        }
        assertShown(payload)
    }

    /** Shows each result of [results] (outcome to content read) in turn on one screen, calling [check] after each. */
    private fun showEach(
        results: List<Pair<CheckOutcome, String>>,
        check: (String) -> Unit,
    ) {
        var state by mutableStateOf(CheckUiState())
        rule.setContent { AuroraTheme { CheckScreen(state, CheckActions()) } }
        for ((outcome, content) in results) {
            state = CheckUiState(view = CheckView.Result(outcome, ListSources(), content))
            rule.waitForIdle()
            check(content)
        }
    }

    /** Every text and description on screen, merged (what TalkBack reads) and unmerged (every node). */
    private fun everyLabel(): List<String> =
        listOf(true, false).flatMap { unmerged ->
            rule
                .onAllNodes(SemanticsMatcher("any") { true }, useUnmergedTree = unmerged)
                .fetchSemanticsNodes()
                .map(::labelOf)
        }

    /**
     * Review of Task 22, C-1: the engine said it redacted (a `WIFI` marker behind a hangul filler, which Java reads as
     * a letter): the raw content never shows, in no node and in nothing TalkBack reads.
     */
    @Test
    fun redacted_qr_never_shows_the_raw_content() {
        val qr = QrInfo("text", emptyMap(), redacted = true)
        val results =
            listOf('\u115F', '\u1160', '\u3164', '\uFFA0').map { filler ->
                outcome(CheckLevel.NOTHING_FOUND, links = emptyList(), qr = qr) to "W${filler}IFI:S:red;T:WPA;P:secreto;;"
            }
        showEach(results) { payload ->
            assertShown(str(R.string.check_content_read))
            assertShown(str(R.string.check_qr_wifi_password_hidden))
            val leaked = everyLabel().filter { "secreto" in it }
            assertTrue("$payload leaked: $leaked", leaked.isEmpty())
        }
    }

    /** Review of Task 22, I-1: with no word from the engine, the content read is shown and no password is spoken of. */
    @Test
    fun unredacted_qr_shows_its_content_even_with_wifi_letters() {
        val results =
            listOf("text" to "how I find it", "url" to "https://hotel.example/wifi-login").map { (kind, payload) ->
                val qr = QrInfo(kind, emptyMap(), redacted = false)
                outcome(CheckLevel.NO_MATCH, links = listOf(link(text = "x")), qr = qr) to payload
            }
        showEach(results) { payload ->
            assertShown(str(R.string.check_content_read))
            assertShown(payload)
            assertNotShown(str(R.string.check_qr_wifi_password_hidden))
        }
    }

    /** A wifi is never shown raw, whatever `redacted` says; nor is a content the engine said nothing of (no `qr`). */
    @Test
    fun wifi_kind_or_missing_qr_never_shows_the_raw_content() {
        val payload = "WIFI:S:red;T:WPA;P:secreto;;"
        val wifi = QrInfo("wifi", mapOf("ssid" to listOf("red")), redacted = false)
        val results =
            listOf(
                outcome(CheckLevel.NOTHING_FOUND, links = emptyList(), qr = wifi) to payload,
                outcome(CheckLevel.UNCHECKED, complete = false, links = emptyList(), qr = null) to payload,
            )
        showEach(results) {
            val leaked = everyLabel().filter { "secreto" in it }
            assertTrue("leaked: $leaked", leaked.isEmpty())
        }
        assertNotShown(str(R.string.check_content_read))
    }

    @Test
    fun wifi_password_address_issue_is_shown() {
        val password = "https://clave.example/p"
        val payload = "WIFI:S:red;T:WPA;P:$password;;"
        val qr = QrInfo("wifi", mapOf("ssid" to listOf("red"), "security" to listOf("WPA")), redacted = true)
        val wifi =
            outcome(
                CheckLevel.UNCHECKED,
                complete = false,
                issues = listOf("wifi_password_holds_address"),
                links = emptyList(),
                qr = qr,
            )
        fakes.qrResult = CheckResult.Done(wifi, null)
        fakes.read = QrRead.Text(payload)
        var state by mutableStateOf(CheckUiState())
        rule.setContent { AuroraTheme { CheckScreen(state, CheckActions()) } }

        val image = fakes.vm().also { it.checkImage(Uri.parse("content://media/picked/1")) }
        val live = fakes.vm().also { it.onLiveScan(LiveQrResult.Text(payload)) }
        for (vm in listOf(image, live)) {
            state = vm.state.value
            rule.waitForIdle()

            assertShown(str(R.string.check_partial_heading))
            assertShown(str(R.string.check_issue_wifi_password_holds_address))
            assertShown(str(R.string.check_qr_wifi_password_hidden))
            assertShown("red")
            assertNotShown("clave.example")
            assertNotShown(password)
        }
    }

    @Test
    fun signals_are_shown_in_the_fixed_order() {
        val engine =
            listOf(
                CheckSignal("shortener", Severity.CAUTION, ""),
                CheckSignal("asks_action", Severity.CAUTION, ""),
                CheckSignal("brand_in_path", Severity.CAUTION, "marcaruta"),
                CheckSignal("brand_named_elsewhere", Severity.CAUTION, "Marcanombrada"),
                CheckSignal("list_phishing", Severity.DANGER, ""),
            )
        assertEquals(
            listOf("list_phishing", "brand_named_elsewhere", "brand_in_path", "asks_action", "shortener"),
            CheckTexts.ordered(engine).map { it.code },
        )
        showResult(outcome(CheckLevel.DANGER, signals = engine))

        val shownOrder =
            listOf(
                str(R.string.check_signal_list_phishing),
                "Marcanombrada",
                "marcaruta",
                str(R.string.check_signal_asks_action),
                str(R.string.check_signal_shortener),
            ).map(::top)
        assertEquals(shownOrder.sorted(), shownOrder)
    }

    @Test
    fun unknown_signal_codes_go_last_in_engine_order() {
        val engine =
            listOf(
                CheckSignal("zz_new", Severity.CAUTION, ""),
                CheckSignal("http", Severity.CAUTION, ""),
                CheckSignal("asks_action", Severity.CAUTION, ""),
                CheckSignal("aa_new", Severity.DANGER, ""),
                CheckSignal("punycode", Severity.CAUTION, ""),
            )

        assertEquals(
            listOf("asks_action", "http", "punycode", "zz_new", "aa_new"),
            CheckTexts.ordered(engine).map { it.code },
        )
    }

    @Test
    fun asks_action_shows_one_sentence_whatever_its_part() {
        val asks = CheckSignal("asks_action", Severity.CAUTION, "paga tu deuda pendiente")
        showResult(outcome(CheckLevel.CAUTION, signals = listOf(asks)))

        assertEquals(
            1,
            rule
                .onAllNodesWithText(str(R.string.check_signal_asks_action), substring = true)
                .fetchSemanticsNodes()
                .size,
        )
        assertNotShown("paga tu deuda pendiente")
    }

    @Test
    fun danger_shows_list_sources_and_date() {
        val sources = ListSources(mapOf("phishing" to listOf("CERT Polska")), 1_766_188_800L)
        showResult(outcome(CheckLevel.DANGER, signals = listOf(phishing)), sources)

        val line = str(R.string.check_list_sources, "CERT Polska", Formats.date(1_766_188_800L))
        assertShown(line)
        assertTrue(top(line) > top(str(R.string.check_signal_list_phishing)))
    }

    @Test
    fun danger_without_sources_shows_date_only_and_still_danger() {
        showResult(outcome(CheckLevel.DANGER, signals = listOf(phishing)), ListSources(emptyMap(), 1_766_188_800L))

        assertShown(str(R.string.check_list_sources_date_only, Formats.date(1_766_188_800L)))
        assertNotShown("CERT")
        assertShown(str(R.string.check_level_danger))
    }

    @Test
    fun allowed_by_user_is_said_without_changing_the_level() {
        val allowed = link(level = CheckLevel.DANGER, signals = listOf(phishing), allowed = true)
        showResult(outcome(CheckLevel.DANGER, links = listOf(allowed)))

        assertShown(str(R.string.check_allowed_by_user))
        assertShown(str(R.string.check_level_danger))
    }

    @Test
    fun image_not_read_gives_photo_tips_and_no_level() {
        show(CheckUiState(view = CheckView.ImageNotRead(QrRead.NoCode)))

        assertShown(str(R.string.check_qr_no_code))
        assertShown(str(R.string.check_qr_photo_tips))
        assertNoLevelHeading()
    }

    @Test
    fun untrusted_text_is_escaped_and_isolated() {
        val shown = CheckTexts.untrusted("a\u202Eb\u0000c")

        assertTrue(shown.startsWith("\u2068") && shown.endsWith("\u2069"))
        assertFalse('\u202E' in shown.substring(1, shown.length - 1))
        assertFalse('\u0000' in shown)
        assertTrue("U+202E" in shown)
    }
}

/** A link as the parser gives it; by default a complete «Sin coincidencias» of `https://ejemplo.test/a`. */
@Suppress("LongParameterList")
internal fun link(
    text: String = "https://ejemplo.test/a",
    level: CheckLevel = CheckLevel.NO_MATCH,
    host: String? = "ejemplo.test",
    hostUnicode: String? = host,
    registrable: String? = "ejemplo.test",
    signals: List<CheckSignal> = emptyList(),
    issues: List<String> = emptyList(),
    allowed: Boolean = false,
    cleanUrl: String? = null,
    removed: List<String> = emptyList(),
    cleanStatus: String = "unchanged",
): CheckedLink =
    CheckedLink(text, level, host, hostUnicode, registrable, signals, issues, allowed, cleanUrl, removed, cleanStatus)

/** A result with [links] (by default one link of [level] carrying [signals]). */
@Suppress("LongParameterList")
internal fun outcome(
    level: CheckLevel,
    complete: Boolean = true,
    issues: List<String> = emptyList(),
    signals: List<CheckSignal> = emptyList(),
    links: List<CheckedLink> = listOf(link(level = level, signals = signals)),
    qr: QrInfo? = null,
    notes: List<String> = emptyList(),
): CheckOutcome = CheckOutcome(level, complete, issues, 0, links, qr, notes)
