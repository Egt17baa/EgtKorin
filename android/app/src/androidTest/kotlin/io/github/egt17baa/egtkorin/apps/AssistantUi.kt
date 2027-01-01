// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckUi
import io.github.egt17baa.egtkorin.check.ScreenNode
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.ui.SystemIntents
import io.github.egt17baa.egtkorin.ui.SystemScreenNotFound
import io.github.egt17baa.egtkorin.ui.SystemScreenRefused
import io.github.egt17baa.egtkorin.ui.SystemScreens
import io.github.egt17baa.egtkorin.ui.apps.RemovalActions
import io.github.egt17baa.egtkorin.ui.apps.RemovalRoute
import io.github.egt17baa.egtkorin.ui.apps.RemovalSources
import io.github.egt17baa.egtkorin.ui.apps.RemovalViewModel
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail

/**
 * The assistant that helps to remove an app, over the app's own activity and with the parts that `MainActivity` gives
 * it, and Android's screens that it opens. [openAssistant] puts it there for any app, whatever its level; the road from
 * the details of an app has a test of its own.
 */
internal class AssistantUi(
    test: String,
) {
    /** The activity in front, as Android lists it. */
    data class Front(
        val packageName: String,
        val activity: String,
    ) {
        override fun toString() = "$packageName/$activity"
    }

    val ui = CheckUi(test)
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val models = mutableListOf<RemovalViewModel>()

    init {
        // The assistant is only for services that are accessibility tools: what this one is explains an empty screen.
        val tool = instrumentation.uiAutomation.serviceInfo.isAccessibilityTool
        E2e.log("assistant read as an accessibility tool: $tool (API ${Build.VERSION.SDK_INT})")
    }

    /** `MainActivity`, alone in its task. */
    fun openApp(): MainActivity {
        E2e.wakeAndUnlock()
        val flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        val activity = instrumentation.startActivitySync(Intent(context, MainActivity::class.java).addFlags(flags))
        ui.track(activity)
        instrumentation.waitForIdleSync()
        return activity as MainActivity
    }

    /** The assistant for [packageName]. */
    fun openAssistant(packageName: String) {
        val activity = openApp()
        val sources = RemovalSources.of(context, graph.installedApps) { graph.db.appScans().get(it) }
        val model = RemovalViewModel(sources).also { models += it }
        instrumentation.runOnMainSync {
            val screens = screensOf(activity)
            activity.setContent {
                AuroraTheme {
                    val missing by screens.missing.collectAsStateWithLifecycle()
                    val refused by screens.refused.collectAsStateWithLifecycle()
                    if (missing) SystemScreenNotFound(screens.dismiss)
                    if (refused) SystemScreenRefused(screens.dismiss)
                    RemovalRoute(model, packageName, RemovalActions(launch = screens.open))
                }
            }
        }
        ui.find("the title of the assistant") { it.text == ui.string(R.string.removal_title) }
    }

    /** Opens [intent] as the app's screens do: resolved to a system app, from the app's activity. */
    fun openFromApp(intent: Intent) {
        val activity = openApp()
        instrumentation.runOnMainSync { screensOf(activity).open(intent) }
        awaitAndroid()
    }

    /** Taps the button of the step of autofill, and the one that goes on in its warning when there is one. */
    fun openAutofillStep() = openStep(R.string.removal_open_autofill)

    /** The same for the step whose button says [button]. */
    fun openStep(button: Int) {
        ui.click(button)
        val goOn = ui.string(R.string.apps_settings_safety_confirm)
        // Asked again while it is there: for its first moments on screen it does nothing.
        awaitAndroid { ui.nodes().firstOrNull { it.text == goOn }?.let(ui::clickNow) }
    }

    /** Waits for a screen that is not the app's, doing [meanwhile]; fails at once if the app says there was none. */
    private fun awaitAndroid(meanwhile: () -> Unit = {}) {
        val none = listOf(R.string.system_screen_not_found, R.string.system_screen_refused).map { ui.string(it) }
        E2e.waitUntil("a screen of Android", CheckUi.STEP_MS, CLICK_GAP_MS, diagnose = ui::diagnostics) {
            ui.nodes().firstOrNull { it.text in none }?.let { fail("the app says «${it.text}»") }
            val away = front().let { it != null && it.packageName != context.packageName }
            if (!away) meanwhile()
            away
        }
    }

    /**
     * The screen that has just opened for [intent] is of the app that the app's own resolution gives for it, one of
     * the system, and that app is still in front after [STAYS_MS]: nothing brought EgtKorin back. Logs which screen it
     * is, on which version, whether it says [label] and what else it says, as [what]; its texts.
     */
    fun assertSettingsStay(
        what: String,
        intent: Intent,
        label: String,
    ): List<String> {
        val resolved = checkNotNull(SystemIntents.resolve(context.packageManager, intent)?.component) { "no $intent" }
        val first = front()
        SystemClock.sleep(STAYS_MS)
        val then = front()
        val texts = if (then?.packageName == context.packageName) emptyList() else ui.texts()
        val names = if (texts.any { label in it }) "yes" else "no"
        E2e.log(
            "settings_screen what=$what sdk=${Build.VERSION.SDK_INT} opened=$first after_5s=$then " +
                "names_the_app=$names texts=$texts",
        )
        val inFront = then?.packageName
        assertEquals("in front after $STAYS_MS ms ($first, $then)", resolved.packageName, inFront)
        assertTrue("not an app of the system: $then", isSystem(resolved.packageName))
        return texts
    }

    /** Asked of Android here, not taken from the resolution under test. */
    private fun isSystem(name: String): Boolean {
        val info = context.packageManager.getApplicationInfo(name, PackageManager.ApplicationInfoFlags.of(0))
        return info.flags and ApplicationInfo.FLAG_SYSTEM != 0
    }

    /** Back from Android's screens to the app, one tap at a time. */
    fun back() {
        repeat(MAX_BACKS) {
            if (awaitApp(0)) return
            E2e.shell("input keyevent KEYCODE_BACK")
            if (awaitApp(BACK_MS)) return
        }
        fail("the app did not come back after $MAX_BACKS taps on back:\n${ui.diagnostics()}")
    }

    private fun awaitApp(timeoutMs: Long): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (front()?.packageName != context.packageName) {
            if (SystemClock.elapsedRealtime() >= deadline) return false
            SystemClock.sleep(POLL_MS)
        }
        return true
    }

    /** The assistant says [id], and none of [never]. */
    fun assertSays(
        id: Int,
        vararg never: Int,
    ) {
        ui.find("«${ui.string(id)}»") { it.text == ui.string(id) }
        val texts = ui.texts()
        assertTrue("«${ui.string(id)}» in $texts", ui.string(id) in texts)
        val wrong = never.map { ui.string(it) }.filter { it in texts }
        assertEquals("not said now", emptyList<String>(), wrong)
    }

    /**
     * The card of the step [title] says [result], or nothing of how it stands with null, and none of [never]. Each step
     * is a card, and its title is the last one above its words.
     */
    fun assertStepSays(
        title: Int,
        result: Int?,
        vararg never: Int,
    ) {
        val step = ui.string(title)
        val what = result?.let(ui::string)
        ui.find("the step «$step» with «$what»") { node ->
            if (what == null) node.text == step else node.text == what && stepOver(node, ui.nodes()) == step
        }
        val nodes = ui.nodes()
        val said = nodes.filter { it.text != null && stepOver(it, nodes) == step }.map { it.text }
        val wrong = never.map(ui::string).filter { it in said }
        assertEquals("the step «$step» says $said", emptyList<String>(), wrong)
    }

    private fun stepOver(
        node: ScreenNode,
        among: List<ScreenNode>,
    ): String? {
        val titles = STEP_TITLES.map(ui::string)
        val above = among.filter { it.text in titles && it.bounds.top <= node.bounds.top }
        return above.maxByOrNull { it.bounds.top }?.text
    }

    fun front(): Front? {
        val lines = E2e.resumedActivities().lines()
        val line = lines.firstOrNull { "topResumedActivity" in it } ?: lines.firstOrNull { "ActivityRecord{" in it }
        val (name, activity) = line?.let(COMPONENT::find)?.destructured ?: return null
        return Front(name, activity)
    }

    fun close() {
        models.forEach { it.close() }
        ui.close()
    }

    /** The same object that `MainActivity` makes for its own screens. */
    private fun screensOf(activity: MainActivity) =
        SystemScreens(
            resolve = { SystemIntents.resolve(activity.packageManager, it) },
            start = activity::startActivity,
            scope = activity.lifecycleScope,
        ).ui

    private companion object {
        const val STAYS_MS = 5_000L
        const val CLICK_GAP_MS = 1_000L
        const val BACK_MS = 5_000L
        const val POLL_MS = 250L
        const val MAX_BACKS = 5
        val STEP_TITLES =
            listOf(
                R.string.removal_step_admin,
                R.string.removal_step_accessibility,
                R.string.removal_step_notifications,
                R.string.removal_step_keyboard,
                R.string.removal_step_autofill,
                R.string.apps_action_uninstall,
            )
        val COMPONENT = Regex("""ActivityRecord\{[^}]* ([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)""")
    }
}
