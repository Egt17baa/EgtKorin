// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.UiAutomation
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckUi
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

/**
 * What the accessibility service of the first app of `android/e2e-watch`, which is not a tool for accessibility, reads
 * of EgtKorin's screens, as that app tells it, beside what the tool of the test reads through [ui] at the same moment.
 */
internal class OtherReader(
    private val context: Context,
    private val ui: CheckUi,
) {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val appName = ui.string(R.string.app_name)

    /** The words of the settings, which the service may still tell of when the next screen is there. */
    private var ofSettings = emptySet<String>()

    /**
     * Runs [block] with the service on beside the test's tool. Android turns the other services off for as long as a
     * test uses `UiAutomation` in the usual way, and back to it goes whoever asks for it, `E2e.shell` too: nothing in
     * [block] may, until something has already failed.
     */
    fun whileConnected(block: () -> Unit) {
        instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)
        try {
            E2e.waitUntil("the service connected", CONNECT_MS) { ask(READ).getBoolean("connected") }
            block()
            assertTrue("the service still connected at the end", ask(READ).getBoolean("connected"))
        } finally {
            instrumentation.uiAutomation
        }
    }

    /**
     * From home, opens the settings, which are for everyone: the service reads all that the tool has in sight. What it
     * heard until then is forgotten while they are still in front: from here on, what any screen gives it counts, and
     * what it gives while it appears too.
     */
    fun assertReadsTheSettings(what: String) {
        ui.click(R.string.open_settings)
        ui.find("the settings") { it.text == ui.string(R.string.settings_wifi_only) }
        var missing = emptyList<String>()
        E2e.waitUntil("$what read by the service", CheckUi.STEP_MS, diagnose = { "not read: $missing" }) {
            val inSight = inSight()
            missing = inSight - seen("screen").toSet()
            inSight.isNotEmpty() && missing.isEmpty()
        }
        ofSettings = (inSight() + seen("screen")).toSet()
        ask(FORGET)
        E2e.log("other_reader what=$what sdk=$SDK tool=${inSight().size} service=all")
    }

    /**
     * The screen that says [marker] is in front, and the tool reads it whole; nothing of it reaches the service, by the
     * windows or by the events, neither while it appeared, nor then, nor in the next moments. It is left at its top:
     * on a phone with hundreds of apps, looking for the first one from the end of the list takes longer than a step.
     */
    fun assertReadsNothing(
        what: String,
        marker: String,
    ) {
        ui.find("«$marker»") { marker in it.text.orEmpty() || marker in it.description.orEmpty() }
        val screen = (inSight() + ui.texts() - appName).filter { it.length >= MIN_WORDS }.distinct()
        assertTrue("the tool reads «$marker»: $screen", screen.any { marker in it })
        ui.toTop()
        val given = mutableSetOf<String>()
        val until = SystemClock.elapsedRealtime() + LOOK_MS
        do {
            given += seen("screen")
            SystemClock.sleep(POLL_MS)
        } while (SystemClock.elapsedRealtime() < until)
        given += seen("events")
        given -= ofSettings
        // A node whole, or [marker] alone: a part of what a node says is told too.
        val told = screen.filter { words -> given.any { words in it } } + given.filter { marker in it }
        E2e.log(
            "other_reader what=$what sdk=$SDK tool=${screen.size} service=${told.size} " +
                "else=${given.size}",
        )
        assertEquals("what the service reads of $what", emptyList<String>(), told)
    }

    /** What the tool has in sight now, without the name of the app, which every window has. */
    private fun inSight(): List<String> = ui.nodes().mapNotNull { it.text ?: it.description } - appName

    /** What the service has of EgtKorin's own windows, in [list]. */
    private fun seen(list: String): List<String> {
        val all = checkNotNull(ask(READ).getStringArrayList(list)) { "the service is not connected" }
        val own = context.packageName + "\t"
        return all.filter { it.startsWith(own) }.map { it.removePrefix(own) } - appName
    }

    private fun ask(method: String): Bundle =
        checkNotNull(context.contentResolver.call(AUTHORITY, method, null, null)) { "no answer to $method" }

    private companion object {
        const val AUTHORITY = "io.github.egt17baa.e2ewatch"
        val SDK = Build.VERSION.SDK_INT
        const val READ = "read"
        const val FORGET = "forget"
        const val CONNECT_MS = 30_000L
        const val LOOK_MS = 2_000L
        const val POLL_MS = 250L

        /** Shorter words may be in any other text. */
        const val MIN_WORDS = 4
    }
}
