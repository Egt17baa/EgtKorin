// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityEvent
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.check.keepOutOfRecentsThumbnail
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import java.util.WeakHashMap

/**
 * [content] without drawing attention to it. While it is shown Android takes no image of this activity for the
 * recents, and what is on the screen is kept from accessibility services as far as Android does it. The person can
 * still take a screenshot, which may be needed as evidence.
 *
 * A dialog is a window of its own, which the one below does not cover: what it shows goes inside its own [Discreet].
 *
 * As with the checker, leaving does not give the image back: Android could take it with the last frame of [content]
 * still on the screen. `RecentsImage`, over all the screens, gives it back at the next start; this one is inside it, so
 * at that same start it has the last word if it is still shown.
 *
 * [on]: a screen that needs it only at times always calls this, never one of two ways to [content]: that would make
 * [content] again, and a screen reader and the dialogs would lose their place. Switched on over an open screen it takes
 * the image for the recents away at once; switched off, the image comes back as on leaving.
 */
@Composable
fun Discreet(
    on: Boolean = true,
    content: @Composable () -> Unit,
) {
    val activity = LocalActivity.current
    val view = LocalView.current
    if (on) {
        // An observer added to a started screen is told of the start at once: this is also the first time.
        LifecycleEventEffect(Lifecycle.Event.ON_START) { activity?.keepOutOfRecentsThumbnail() }
        DisposableEffect(view) {
            ForToolsOnly.hold(view)
            onDispose { ForToolsOnly.release(view) }
        }
    }
    CompositionLocalProvider(LocalDiscreet provides (on || LocalDiscreet.current), content)
}

/** Whether a [Discreet] is above, in this window or in the one that opened it. */
private val LocalDiscreet = compositionLocalOf { false }

/** [content] of a dialog that any screen may open: [Discreet] when the screen that opens it is. */
@Composable
fun DiscreetAsBelow(content: @Composable () -> Unit) = Discreet(LocalDiscreet.current, content)

/** A whole screen that is [Discreet] and [Leavable] with the words of the app. */
@Composable
fun DiscreetScreen(content: @Composable () -> Unit) {
    Discreet { Leavable(stringResource(R.string.action_leave_now), content) }
}

/**
 * The views of Compose with a [Discreet] on them, and how many: with two at once, in a transition or one inside the
 * other, the first that goes does not uncover the other. For the main thread only.
 */
private object ForToolsOnly {
    private val held = WeakHashMap<View, Int>()

    fun hold(view: View) {
        val before = held[view] ?: 0
        held[view] = before + 1
        if (before == 0) set(view, View.ACCESSIBILITY_DATA_SENSITIVE_YES, SensitiveEvents)
    }

    fun release(view: View) {
        val left = (held[view] ?: 0) - 1
        if (left > 0) {
            held[view] = left
        } else {
            held.remove(view)
            set(view, View.ACCESSIBILITY_DATA_SENSITIVE_AUTO, null)
        }
    }

    private fun set(
        view: View,
        sensitive: Int,
        events: View.AccessibilityDelegate?,
    ) {
        view.setAccessibilityDataSensitive(sensitive)
        (view.parent as? View)?.accessibilityDelegate = events
    }
}

/**
 * Marks the events of the view below as it is marked: Compose marks its own by the semantics of each element, one by
 * one, and takes off the mark that Android puts by the view.
 */
private object SensitiveEvents : View.AccessibilityDelegate() {
    override fun onRequestSendAccessibilityEvent(
        host: ViewGroup,
        child: View,
        event: AccessibilityEvent,
    ): Boolean {
        event.isAccessibilityDataSensitive = true
        return super.onRequestSendAccessibilityEvent(host, child, event)
    }
}

/**
 * [content], a whole screen, with a button ([label]) always in sight at its top end that closes the app and takes it
 * out of the recents. The start of that line is for the button that goes back. A screen reader finds this one first.
 * It answers under another app's window too: leaving is never what an overlay would want to provoke.
 */
@Composable
fun Leavable(
    label: String,
    content: @Composable () -> Unit,
) {
    Box(Modifier.fillMaxSize().semantics { isTraversalGroup = true }) {
        content()
        LeaveButton(
            label,
            Modifier
                .align(Alignment.TopEnd)
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(horizontal = 8.dp)
                .semantics { traversalIndex = -1f },
        )
    }
}

/** The button of [Leavable] alone, for a screen with a place of its own for it. */
@Composable
fun LeaveButton(
    label: String,
    modifier: Modifier = Modifier,
) {
    val activity = LocalActivity.current
    TextButton(onClick = { activity?.finishAndRemoveTask() }, modifier = modifier.heightIn(min = MIN_TOUCH)) {
        Text(label, color = LocalAuroraColors.current.onBase)
    }
}
