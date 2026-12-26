// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.runtime.Composable
import androidx.lifecycle.compose.LifecycleStartEffect
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * What a screen shows of the age of the lists is not only of when it was opened (Invariant 1): [ask] is called at once
 * when the screen becomes visible, and every minute while it is. Its [visible] is for the main thread only.
 */
internal class WhileVisible(
    private val scope: CoroutineScope,
    private val ask: () -> Unit,
) {
    private var ticker: Job? = null

    /** The screen became visible ([shown]) or hidden. */
    fun visible(shown: Boolean) {
        ticker?.cancel()
        ticker = null
        if (!shown) return
        ask()
        ticker =
            scope.launch {
                while (true) {
                    delay(CLOCK_TICK_MS)
                    ask()
                }
            }
    }

    private companion object {
        const val CLOCK_TICK_MS = 60_000L
    }
}

/**
 * Tells [visible] of the view model [key] when its screen starts and stops. Not resume and pause: a paused screen can
 * still be seen.
 */
@Composable
internal fun FollowVisible(
    key: Any,
    visible: (Boolean) -> Unit,
) {
    LifecycleStartEffect(key) {
        visible(true)
        onStopOrDispose { visible(false) }
    }
}
