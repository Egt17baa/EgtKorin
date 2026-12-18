// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.content.Context
import android.graphics.Rect
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertEquals

/**
 * The quarantine screen as `FileScanEndToEndTest`'s delete test drives it ([N15]): opened by the alert's «Borrar»,
 * then a real tap on «Borrar» and one on the confirmation (`input tap`). Each step runs under [anr] (director decisions
 * 7 §18.3): a system «isn't responding» dialog of another package over it is closed and the step runs once more, so
 * each step finds what it needs again and does not do again what the screen already shows done.
 */
internal class QuarantineScreen(
    private val anr: E2e.ForeignAnrGuard,
    private val stepTimeoutMs: Long,
) {
    /** Where «Borrar» was tapped, and where its confirmation was; null while not tapped. */
    var button: Rect? = null
        private set
    var confirm: Rect? = null
        private set

    /** Sends the alert's [action] as the shade sends a tap, and waits for the quarantine to show [fromAlert]. */
    fun openFromAlert(
        context: Context,
        action: Notification.Action,
        fromAlert: String,
    ) = anr.step("the quarantine open on the alert's row") {
        action.actionIntent.send(context, 0, null, null, null, null, E2e.tapOptions())
        E2e.waitUntil("the quarantine open on the alert's row", stepTimeoutMs, diagnose = {
            val window =
                InstrumentationRegistry
                    .getInstrumentation()
                    .uiAutomation.rootInActiveWindow
                    ?.packageName
            val shown = E2e.windowTexts().take(MAX_TEXTS_SHOWN).joinToString(" | ") { it.first }
            "resumed: ${E2e.resumedActivities()}\nwindow: $window\ntexts: $shown"
        }) { nodes(fromAlert).isNotEmpty() }
    }

    /** Taps [label] (unless the confirmation [title] is already shown) and waits for the confirmation. */
    fun askToDelete(
        label: String,
        title: String,
    ) = anr.step("the confirmation after «Borrar»") {
        if (nodes(title).isEmpty()) {
            val found = nodes(label).single()
            button = found
            tap(found)
        }
        E2e.waitUntil("the confirmation", stepTimeoutMs) { nodes(title).isNotEmpty() }
    }

    /** Taps the confirmation's [label] (the one that is not [button]) while [rowLeft], and waits until it is not. */
    fun confirmDelete(
        label: String,
        rowLeft: () -> Boolean,
    ) = anr.step("the row deleted after the confirmation") {
        if (rowLeft()) {
            val others = nodes(label).filter { it != button }
            assertEquals("one confirm button: $others", 1, others.size)
            confirm = others.single()
            tap(others.single())
        }
        E2e.waitUntil("the row deleted after the confirmation", stepTimeoutMs) { !rowLeft() }
    }

    companion object {
        const val SETTLE_MS = 1_500L
        private const val MAX_TEXTS_SHOWN = 40

        /** Nodes of the active window whose text is exactly [text], as their bounds on the screen. */
        fun nodes(text: String): List<Rect> = E2e.windowTexts().filter { it.first == text }.map { it.second }

        /** A real tap (`input tap`) at the middle of [bounds]. */
        fun tap(bounds: Rect) {
            E2e.shell("input tap ${bounds.centerX()} ${bounds.centerY()}")
            SystemClock.sleep(SETTLE_MS)
        }
    }
}
