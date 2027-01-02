// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.content.Intent
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.ComponentActivity
import androidx.lifecycle.ViewModelProvider
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.ui.check.CheckTexts
import io.github.egt17baa.egtkorin.ui.check.CheckView
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** One node of the active window, as an accessibility service reads it. */
internal class ScreenNode(
    val info: AccessibilityNodeInfo,
) {
    val text: String? = info.text?.toString()
    val description: String? = info.contentDescription?.toString()
    val id: String = info.viewIdResourceName.orEmpty()
    val bounds: Rect = Rect().also(info::getBoundsInScreen)
    val state: String = stateOf(info)
}

/** Where [info] is and what it says of itself, for a failure. */
@Suppress("DEPRECATION") // isChecked: what replaces it needs API 36.
private fun stateOf(info: AccessibilityNodeInfo): String =
    "${Rect().also(info::getBoundsInScreen)} selected=${info.isSelected} checkable=${info.isCheckable} " +
        "checked=${info.isChecked} enabled=${info.isEnabled} clickable=${info.isClickable}"

/** One [CheckUi.click]: the node [found], the one that holds it and was asked to click ([target]), and its answer. */
internal class Click(
    private val what: String,
    private val found: ScreenNode,
    private val target: AccessibilityNodeInfo?,
    /** [target]'s state before the click. */
    private val before: String?,
    /** What ACTION_CLICK returned; null when no node could be asked. */
    private val returned: Boolean?,
) {
    override fun toString(): String =
        "$what «${found.text ?: found.description}», ACTION_CLICK returned $returned" +
            (if (returned == true) "" else ", so tapped at its centre") +
            "; before: node ${found.state}; clicked node $before"

    /** The same two nodes read again now. */
    fun now(): String = "node ${again(found.info)}; clicked node ${target?.let(::again)}"

    private fun again(info: AccessibilityNodeInfo): String = if (info.refresh()) stateOf(info) else "gone"
}

/**
 * The checker's screen driven as a person does, through the accessibility tree (Plan 5c Task 24): the app opened, the
 * card tapped, the text typed, the button tapped, and what is on screen read from top to bottom. [test] names the test
 * for the guard on another package's «isn't responding» dialog ([E2e.ForeignAnrGuard]).
 */
@Suppress("TooManyFunctions") // One small step of a person's each.
internal class CheckUi(
    test: String,
) {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val automation = instrumentation.uiAutomation
    val context = checkNotNull(instrumentation.targetContext)
    private val opened = mutableListOf<Activity>()
    private val anr = E2e.ForeignAnrGuard(test)

    /** What the last [click] did, for a failure after it. */
    private var lastClick: Click? = null

    /** The waits of [awaitStill] that ended without two equal readings, for a failure after them. */
    private val neverStill = mutableListOf<String>()

    /** What the last [awaitAnswer] read, for its failure. */
    private var lastEnds = "no final state read"

    init {
        // The permission dialog's buttons and the photo picker are found by their view ids first.
        setServiceFlags(automation.serviceInfo.flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS)
    }

    fun string(
        id: Int,
        vararg args: Any,
    ): String = context.getString(id, *args)

    /** Runs [block] (a whole flow from an opened screen, so it may run twice) under the guard. */
    fun <T> flow(
        what: String,
        block: () -> T,
    ): T = anr.step(what) { block() }

    /** For the pass line: the dialog dismissed in this test, if any. */
    fun note(): String = anr.note()

    /** The app opened from the start and its card «Comprobar enlace, mensaje o QR» tapped. */
    fun openChecker() {
        E2e.wakeAndUnlock()
        val flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        opened += instrumentation.startActivitySync(Intent(context, MainActivity::class.java).addFlags(flags))
        instrumentation.waitForIdleSync()
        openCard()
    }

    /** «‹ Atrás» of the checker, to the app's home screen: the checker's model stays. */
    fun leaveChecker() = click("the checker's way back") { it.text == "‹ " + string(R.string.navigate_back) }

    /** The checker's card tapped on the app's home screen. */
    fun openCard() {
        click("the checker's card") { it.text?.startsWith(string(R.string.check_title)) == true }
        find("the checker's text field") { it.info.isEditable }
    }

    /** Types [text] in the field and taps «Comprobar»; the texts of the screen with its answer. */
    fun check(text: String): List<String> {
        val arguments = Bundle()
        arguments.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        val field = find("the checker's text field") { it.info.isEditable }
        assertTrue("text typed", field.info.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, arguments))
        E2e.waitUntil("the text in the field", STEP_MS) { nodes().any { it.info.isEditable && it.text == text } }
        click(R.string.check_run)
        return awaitAnswer()
    }

    fun click(id: Int) = click(string(id)) { it.text == string(id) }

    /** Scrolls to the node [wanted] matches and clicks it (or the clickable one that holds it). */
    fun click(
        what: String,
        wanted: (ScreenNode) -> Boolean,
    ): Click {
        val found = find(what, wanted = wanted)
        var target: AccessibilityNodeInfo? = found.info
        while (target != null && !target.isClickable) target = target.parent
        val before = target?.let(::stateOf)
        val returned = target?.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        if (returned != true) E2e.shell("input tap ${found.bounds.centerX()} ${found.bounds.centerY()}")
        SystemClock.sleep(SETTLE_MS)
        return Click(what, found, target, before, returned).also { lastClick = it }
    }

    /**
     * Clicks the clickable node that holds [node], and nothing else: no wait after it, and no tap by its place if it
     * refuses. Whether it took it: the app has then run the click to its end.
     */
    fun clickNow(node: ScreenNode): Boolean =
        generateSequence(node.info) { it.parent }
            .firstOrNull { it.isClickable }
            ?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true

    /**
     * Gives [node] the accessibility focus, as TalkBack does before a person opens its actions: only then does Android
     * put the apps that take a selection among the actions of a text field (`TextView.sendAccessibilityEventInternal`).
     * A view takes that focus only while touch exploration is on (`View.requestAccessibilityFocus`), so it is asked for
     * until then and no longer: with it on, `input tap` would explore instead of tapping.
     */
    fun accessibilityFocus(node: ScreenNode) {
        val before = automation.serviceInfo.flags
        setServiceFlags(before or AccessibilityServiceInfo.FLAG_REQUEST_TOUCH_EXPLORATION_MODE)
        try {
            var returned = false
            E2e.waitUntil("the accessibility focus", STEP_MS, pollMs = POLL_MS, diagnose = {
                "ACTION_ACCESSIBILITY_FOCUS returned $returned; focused: ${node.info.isAccessibilityFocused}; " +
                    diagnostics()
            }) {
                returned = node.info.performAction(AccessibilityNodeInfo.ACTION_ACCESSIBILITY_FOCUS)
                node.info.refresh() && node.info.isAccessibilityFocused
            }
        } finally {
            setServiceFlags(before)
        }
    }

    private fun setServiceFlags(flags: Int) {
        automation.serviceInfo = automation.serviceInfo.also { it.flags = flags }
    }

    /** The first node [wanted] matches, scrolling down for it; fails with what is on screen after [timeoutMs]. */
    fun find(
        what: String,
        timeoutMs: Long = STEP_MS,
        wanted: (ScreenNode) -> Boolean,
    ): ScreenNode {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (true) {
            nodes().firstOrNull(wanted)?.let { return it }
            if (SystemClock.elapsedRealtime() > deadline) fail("no $what on screen:\n${diagnostics()}")
            if (!scroll(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)) {
                toTop()
                SystemClock.sleep(POLL_MS)
            }
        }
    }

    /** Whether [id]'s text is anywhere on the screen, scrolled through. */
    fun shows(id: Int): Boolean = string(id) in texts()

    /**
     * Waits for the check's end (a heading, a refusal or «no se ha leído»); every text of the screen, in order. The
     * reading that first sees an end may have begun before the answer came, and then lacks its first card: the screen
     * is read once more from the top, and that reading is the one given, if it holds every end the first one saw. If
     * not, the screen was still changing, and the wait goes on, within the same [timeoutMs].
     */
    fun awaitAnswer(timeoutMs: Long = ANSWER_MS): List<String> {
        val ends = (HEADINGS + NOT_A_RESULT).map { string(it) }.toSet()
        var all = emptyList<String>()
        lastEnds = "no final state read"
        val report = { "${diagnostics()}\n$lastEnds; ${modelNow()}" }
        E2e.waitUntil("an answer of the checker", timeoutMs, pollMs = POLL_MS, diagnose = report) {
            val seen = texts().filter { it in ends }
            if (seen.isNotEmpty()) {
                all = texts()
                lastEnds = "final states read: $seen, then ${all.filter { it in ends }}"
            }
            seen.isNotEmpty() && all.containsAll(seen)
        }
        return all
    }

    /** The one heading among [texts] (the result's and its links': the first is the result's). */
    fun heading(texts: List<String>): String? {
        val headings = HEADINGS.map { string(it) }.toSet()
        return texts.firstOrNull { it in headings }
    }

    /** [texts] end in the sentence [id] and hold no level at all: never a result (Invariant 1). */
    fun assertNoResult(
        texts: List<String>,
        id: Int,
    ) {
        assertEquals("no level without a check${stillNote()}", null, heading(texts))
        assertTrue("«${string(id)}» on screen${stillNote()}", string(id) in texts)
    }

    fun assertHeading(
        id: Int,
        texts: List<String>,
    ) = assertEquals("the result's heading${stillNote()}", string(id), heading(texts))

    /** The first sentence of a signal in [texts], with [part] where a sentence names one. */
    fun firstSignal(
        texts: List<String>,
        part: String,
    ): String? {
        val sentences = SIGNALS.map { string(it, CheckTexts.untrusted(part)) }.toSet()
        return texts.firstOrNull { it in sentences }
    }

    /** Every text of the screen from top to bottom, each once, scrolled through. */
    fun texts(): List<String> {
        toTop()
        val all = LinkedHashSet<String>()
        var pages = 0
        do {
            nodes().filterNot { it.info.isEditable }.mapNotNullTo(all) { it.text }
        } while (pages++ < MAX_PAGES && scroll(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD))
        return all.toList()
    }

    /**
     * The active window as it is now. `UiAutomation` keeps the nodes it read until an accessibility event says they
     * changed, and Compose sends none while the only service is this one (`isEnabled` in its
     * `AndroidComposeViewAccessibilityDelegateCompat`): without the clearing, a screen already left is read again and
     * again (Task 24, CI round 1).
     */
    private fun root(): AccessibilityNodeInfo? {
        automation.clearCache()
        return automation.rootInActiveWindow
    }

    /** The visible nodes of the active window, parents before children, as TalkBack goes through them. */
    fun nodes(): List<ScreenNode> {
        val found = mutableListOf<ScreenNode>()
        val stack = ArrayDeque(listOfNotNull(root()))
        while (stack.isNotEmpty() && found.size < MAX_NODES) {
            val node = stack.removeLast()
            if (node.isVisibleToUser) found += ScreenNode(node)
            for (i in node.childCount - 1 downTo 0) node.getChild(i)?.let(stack::addLast)
        }
        return found
    }

    /** All the way: a list may have more pages than [texts] reads of it. */
    fun toTop() {
        var pages = 0
        while (pages < MAX_PAGES_BACK && scroll(AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD)) pages++
    }

    /** The tallest scrollable of the window (the text field may be one too). */
    fun scrollArea(): ScreenNode? =
        nodes()
            .filter { it.info.isScrollable && !it.info.isEditable }
            .maxByOrNull { it.bounds.height() }

    /** Scrolls [scrollArea]; false at its end. The scroll may be animated: the next one starts where this one ended. */
    private fun scroll(action: Int): Boolean {
        val scrolled = scrollArea()?.info?.performAction(action) == true
        if (scrolled) awaitStill()
        return scrolled
    }

    /**
     * Waits until two readings in a row show the same at the same places, [STILL_MS] at most; whether they did. An
     * empty reading (no window yet) is never still. A wait that ran out is told by the failures after it ([stillNote]).
     */
    fun awaitStill(): Boolean {
        val deadline = SystemClock.elapsedRealtime() + STILL_MS
        var last: List<Any?>
        var now: List<Any?> = emptyList()
        do {
            last = now
            SystemClock.sleep(POLL_MS)
            now = nodes().map { Triple(it.text, it.description, it.bounds) }
            if (now.isNotEmpty() && now == last) return true
        } while (SystemClock.elapsedRealtime() < deadline)
        neverStill += if (now.isEmpty()) "nothing to read in ${activePackage()}" else "${activePackage()} kept changing"
        return false
    }

    private fun stillNote(): String =
        if (neverStill.isEmpty()) {
            ""
        } else {
            " (the screen was not still within $STILL_MS ms, ${neverStill.size} times; the last: ${neverStill.last()})"
        }

    /** Taps the system's permission button whose view id ends in one of [ids], or whose text matches [text]. */
    fun answerPermission(
        ids: List<String>,
        text: Regex,
    ) = click("the permission dialog's button") { node ->
        ids.any { node.id.endsWith("/$it") } || node.text?.let(text::matches) == true
    }

    /** Whether the system's permission dialog is the active window within [timeoutMs]. */
    fun permissionDialogShown(timeoutMs: Long): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (activePackage().endsWith("permissioncontroller")) return true
            SystemClock.sleep(POLL_MS)
        }
        return false
    }

    fun activePackage(): String =
        root()
            ?.packageName
            ?.toString()
            .orEmpty()

    /** What is on screen, for a failure. The tests' own texts are made up; no list's names are shown by the checker. */
    fun diagnostics(): String {
        val shown = nodes().mapNotNull { it.text ?: it.description }.take(MAX_SHOWN).joinToString(" | ")
        // The app keeps some screens for accessibility tools: without this one being such, they look empty here.
        val tool = automation.serviceInfo?.isAccessibilityTool
        return "API ${Build.VERSION.SDK_INT}; accessibility tool: $tool; ${E2e.resumedActivities()}\n" +
            "last click: ${lastClick ?: "none"}${stillNote()}\n" +
            "window ${activePackage()}: $shown"
    }

    /**
     * What the app's own checker screen was given last and whether it is busy, whatever is on top of it now: read from
     * its view model, in this process.
     */
    fun checkerView(): Pair<CheckView?, Boolean> {
        var read: Pair<CheckView?, Boolean>? = null
        instrumentation.runOnMainSync { read = viewOf(opened.last() as MainActivity) }
        return checkNotNull(read)
    }

    /** On the main thread: the view and the busy flag of the checker's model in [activity]. */
    private fun viewOf(activity: ComponentActivity): Pair<CheckView?, Boolean> {
        val state = ViewModelProvider(activity)[CheckViewModel::class.java].state.value
        return state.shown to state.busy
    }

    /**
     * For a failure: [checkerView] of the screen in front (the share's and the selection's have their own model), or
     * of the last one opened. It tells an answer that never came from one the test did not read. Bounded: a main
     * thread that does not answer is told as such. The kind of view only: a result names lists and holds the text.
     */
    private fun modelNow(): String {
        val read =
            FutureTask {
                val resumed = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED)
                val activity = (resumed.lastOrNull() ?: opened.last()) as ComponentActivity
                val (view, busy) = viewOf(activity)
                val kind =
                    when (view) {
                        is CheckView.Result -> "Result(${view.outcome.heading()}, issues=${view.outcome.issues})"
                        is CheckView.Refused -> "Refused(${view.why})"
                        else -> view?.javaClass?.simpleName
                    }
                "the model of ${activity.javaClass.simpleName}: busy=$busy view=$kind"
            }
        Handler(Looper.getMainLooper()).post(read)
        return runCatching { read.get(STILL_MS, TimeUnit.MILLISECONDS) }.getOrElse { "the model not read: $it" }
    }

    /** Remembers [activity] to finish it with the rest. */
    fun track(activity: Activity) {
        opened += activity
    }

    fun close() {
        instrumentation.runOnMainSync { opened.forEach { it.finish() } }
        opened.clear()
    }

    companion object {
        const val STEP_MS = 30_000L

        /** A QR read ends within 40 s and a check within 5 s (their own bounds). */
        const val ANSWER_MS = 60_000L
        const val SETTLE_MS = 700L
        private const val STILL_MS = 5_000L
        private const val POLL_MS = 250L
        private const val MAX_NODES = 2_000
        private const val MAX_PAGES = 30
        private const val MAX_PAGES_BACK = 200
        private const val MAX_SHOWN = 60

        val HEADINGS =
            listOf(
                R.string.check_level_danger,
                R.string.check_level_caution,
                R.string.check_level_caution_incomplete,
                R.string.check_level_no_match,
                R.string.check_level_unchecked,
                R.string.check_level_nothing_found,
            )

        /** The screen's sentences for a check that did not run or an image or camera that gave no text. */
        val NOT_A_RESULT =
            listOf(
                R.string.check_too_long,
                R.string.check_refused_engine_unavailable,
                R.string.check_refused_timed_out,
                R.string.check_refused_failed,
                R.string.check_qr_no_code,
                R.string.check_qr_unreadable,
                R.string.check_qr_too_large,
                R.string.check_qr_timed_out,
                R.string.check_qr_unavailable,
                R.string.check_qr_busy,
                R.string.check_qr_not_read,
                R.string.check_qr_camera_failed,
                R.string.check_qr_no_camera_permission,
            )

        /** Every sentence of a signal the app has (`check_signal_…`). */
        private val SIGNALS =
            R.string::class.java.fields
                .filter { it.name.startsWith("check_signal_") }
                .map { it.getInt(null) }
    }
}
