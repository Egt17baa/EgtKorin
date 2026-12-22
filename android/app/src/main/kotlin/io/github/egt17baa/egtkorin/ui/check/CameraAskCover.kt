// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.view.Window
import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LifecycleResumeEffect

/**
 * `FLAG_SECURE` on the checker's [window] only while Android asks for the camera. That dialog is another app's activity
 * on top of the task, so the image Android keeps of the task for the recents is then not ruled by
 * [keepOutOfRecentsThumbnail], and would hold the checked text and its verdict. At any other time the person can take a
 * screenshot of the result.
 */
internal class CameraAskCover(
    private val window: Window?,
    private var ask: Ask = Ask.NONE,
) {
    enum class Ask {
        NONE,

        /** Asked for; the dialog may not be on top yet. */
        ASKED,

        /** This screen was paused since: the dialog is, or was, on top. */
        ON_TOP,
    }

    val asked: Boolean get() = ask != Ask.NONE

    /**
     * To be called before the request is launched, which it must be only on true: false while another one is up (a
     * double tap), because Android answers the second at once, as refused, with the first dialog still there.
     */
    fun begin(): Boolean {
        if (asked) return false
        ask = Ask.ASKED
        apply()
        return true
    }

    /** The answer came, whatever it is. */
    fun end() {
        ask = Ask.NONE
        apply()
    }

    fun paused() {
        if (ask == Ask.ASKED) ask = Ask.ON_TOP
    }

    /** This screen is resumed and has the focus: nothing is on top of it. A dialog that was there left no answer. */
    fun inFront() {
        if (ask == Ask.ON_TOP) end()
    }

    fun apply() {
        val flag = WindowManager.LayoutParams.FLAG_SECURE
        window?.setFlags(if (asked) flag else 0, flag)
    }

    /** The screen goes away: its window is left as it was. */
    fun leave() {
        window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}

/**
 * The [CameraAskCover] of this screen. A request that is up when the activity is recreated (a rotation, the process
 * ended) covers the new window too, until its answer comes to it. Android resumes a recreated activity for a moment
 * even under a dialog, so only the focus as well says that the dialog is gone.
 */
@Composable
internal fun rememberCameraAskCover(): CameraAskCover {
    val window = LocalActivity.current?.window
    val saver =
        Saver<CameraAskCover, Boolean>(
            save = { it.asked },
            restore = { up -> CameraAskCover(window, if (up) CameraAskCover.Ask.ON_TOP else CameraAskCover.Ask.NONE) },
        )
    val cover = rememberSaveable(saver = saver) { CameraAskCover(window) }
    DisposableEffect(cover) {
        cover.apply()
        onDispose(cover::leave)
    }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { cover.paused() }
    val windowInfo = LocalWindowInfo.current
    LifecycleResumeEffect(cover, windowInfo.isWindowFocused) {
        if (windowInfo.isWindowFocused) cover.inFront()
        onPauseOrDispose {}
    }
    return cover
}
