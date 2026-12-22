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
 * `FLAG_SECURE` on the checker's [window] from the tap on «Escanear QR» until the capture returns or this screen is in
 * front again, with or without Android's question for the camera in between. That dialog, or the capture while its
 * process starts and it has no window yet, is then the activity on top of the task, so the image Android keeps of the
 * task for the recents is not ruled by [keepOutOfRecentsThumbnail], and would hold the checked text and its verdict. At
 * any other time the person can take a screenshot of the result.
 */
internal class CameraAskCover(
    private val window: Window?,
    private var ask: Ask = Ask.NONE,
) {
    enum class Ask {
        NONE,

        /** Tapped; what it launches (the dialog, the capture) may not be on top yet. */
        ASKED,

        /** This screen was paused since: the dialog or the capture is, or was, on top. */
        ON_TOP,
    }

    val asked: Boolean get() = ask != Ask.NONE

    /**
     * The tap, before anything is launched, which it must be only on true: false while an earlier tap is under way (a
     * double tap), because Android answers a second request at once, as refused, with the first dialog still there.
     */
    fun begin(): Boolean {
        if (asked) return false
        launching()
        return true
    }

    /**
     * Before each launch: the request, and then the capture of a granted one, without a gap between them. This screen
     * may be in front for a moment until what is launched is on top, which is not yet the way back ([inFront]).
     */
    fun launching() {
        ask = Ask.ASKED
        apply()
    }

    /** The way back: a refusal, the capture's result whatever it is, or nothing launched after all. */
    fun end() {
        ask = Ask.NONE
        apply()
    }

    fun paused() {
        if (ask == Ask.ASKED) ask = Ask.ON_TOP
    }

    /** This screen is resumed and has the focus: nothing is on top of it. What was there left no answer. */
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
 * The [CameraAskCover] of this screen. A request or a capture that is up when the activity is recreated (a rotation, the
 * process ended) covers the new window too, until its answer comes to it. Android resumes a recreated activity for a
 * moment even under another one, so only the focus as well says that nothing is on top any more.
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
