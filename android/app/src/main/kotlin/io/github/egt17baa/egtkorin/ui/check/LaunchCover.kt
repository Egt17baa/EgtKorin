// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.view.Window
import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner

/**
 * The one door of the checker's screens to the windows they put over themselves: the camera's request, the capture, the
 * photo picker and another app opened for the text selected in the field. `FLAG_SECURE` is on this [window] from the tap
 * until the answer comes or this screen is in front again. What was launched is then the activity on top of the task
 * (even before it has a window), so the image Android keeps of the task for the recents is not ruled by
 * [keepOutOfRecentsThumbnail], and would hold the checked text and its verdict. At any other time the person can take a
 * screenshot of the result.
 *
 * A launcher in this package is a [CoveredLauncher] (`LaunchDoorTest`), and the app that the text field starts by itself
 * goes through [CoveredContext]. A window that Android puts here with no call of ours does not: the field is kept out of
 * the autofill for that (`NoAutofillTest`).
 */
internal class LaunchCover(
    private val window: Window?,
    private val lifecycle: Lifecycle,
    private var ask: Ask = Ask.NONE,
) {
    enum class Ask {
        NONE,

        /** Tapped; what it launches may not be on top yet. */
        ASKED,

        /** This screen was paused since: what was launched is, or was, on top. */
        ON_TOP,
    }

    val asked: Boolean get() = ask != Ask.NONE

    /** How many launches there were: an answer that launches again ([answered]) does not end the cover. */
    private var launches = 0

    /** What was launched last gives an answer; if not, only the way back tells that it is gone. */
    private var answers = true

    /**
     * The tap, before anything is launched, which it must be only on true. False while an earlier tap is under way (a
     * double tap, or another button): Android answers a second permission request at once, as refused, with the first
     * dialog still there. False too with something already on top: its way back could not be told from the new one's.
     */
    fun begin(): Boolean {
        if (asked || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return false
        asking()
        return true
    }

    private fun asking() {
        ask = Ask.ASKED
        apply()
    }

    /**
     * Covers this window and then runs [start]. This screen may be in front for a moment until what is launched is on
     * top, which is not yet the way back ([inFront]). If [start] fails nothing was launched: the cover ends, and the
     * failure goes on to the caller. [answers]: whether what is launched ends in [answered].
     */
    fun launch(
        answers: Boolean = true,
        start: () -> Unit,
    ) {
        launches++
        this.answers = answers
        asking()
        var started = false
        try {
            start()
            started = true
        } finally {
            if (!started) end()
        }
    }

    /** An answer, whatever it is: [then] runs, and the cover ends unless it launched the next window, with no gap. */
    fun answered(then: () -> Unit) {
        val before = launches
        try {
            then()
        } finally {
            if (launches == before) end()
        }
    }

    /** The way back: an answer, or nothing launched after all. */
    fun end() {
        ask = Ask.NONE
        apply()
    }

    fun paused() {
        if (ask == Ask.ASKED) ask = Ask.ON_TOP
    }

    /**
     * This screen lost the focus and is still resumed. What gives no answer may have opened beside it (a split screen)
     * and never pause it: having the focus again is then the way back. The rest is waited for until its answer.
     */
    fun unfocused() {
        if (!answers) paused()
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

/** A launcher that covers this screen from before its launch until its answer. */
internal class CoveredLauncher<I>(
    private val cover: LaunchCover,
    private val launcher: ActivityResultLauncher<I>,
) {
    /** On a tap, after [LaunchCover.begin] said yes; [notFound] when no app answers it. */
    fun launch(
        input: I,
        notFound: () -> Unit = {},
    ) {
        try {
            cover.launch { launcher.launch(input) }
        } catch (_: ActivityNotFoundException) {
            notFound()
        }
    }
}

/** The only way to a launcher in this package: [onResult] gets its answer, and the cover ends with it. */
@Composable
internal fun <I, O> rememberCoveredLauncher(
    cover: LaunchCover,
    contract: ActivityResultContract<I, O>,
    onResult: (O) -> Unit,
): CoveredLauncher<I> {
    val launcher = rememberLauncherForActivityResult(contract) { result -> cover.answered { onResult(result) } }
    return remember(cover, launcher) { CoveredLauncher(cover, launcher) }
}

/**
 * [content] with a context that starts activities through [cover]. The toolbar of a selection in the text field offers
 * the apps that take a text (`PROCESS_TEXT`), and Compose starts the one chosen from this context, over this screen
 * and in its task. No answer comes back: the cover ends when this screen is in front again.
 */
@Composable
internal fun CoveredStarts(
    cover: LaunchCover,
    content: @Composable () -> Unit,
) {
    val base = LocalContext.current
    val covered = remember(base, cover) { CoveredContext(base, cover) }
    CompositionLocalProvider(LocalContext provides covered, content = content)
}

private class CoveredContext(
    base: Context,
    private val cover: LaunchCover,
) : ContextWrapper(base) {
    override fun startActivity(intent: Intent) = startActivity(intent, null)

    override fun startActivity(
        intent: Intent,
        options: Bundle?,
    ) {
        // One window at a time, as for the buttons: a second tap starts nothing.
        if (!cover.begin()) return
        try {
            cover.launch(answers = false) { super.startActivity(intent, options) }
        } catch (_: ActivityNotFoundException) {
            // Uninstalled since the toolbar listed it. Compose does not catch it: the app would crash on the tap.
        }
    }
}

/**
 * The [LaunchCover] of this screen. A window that is up when the activity is recreated (a rotation, the process ended)
 * covers the new one too, until its answer comes to it. Android resumes a recreated activity for a moment even under
 * another one, so only the focus as well says that nothing is on top any more.
 */
@Composable
internal fun rememberLaunchCover(): LaunchCover {
    val window = LocalActivity.current?.window
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val saver =
        Saver<LaunchCover, Boolean>(
            save = { it.asked },
            restore = { up ->
                LaunchCover(window, lifecycle, if (up) LaunchCover.Ask.ON_TOP else LaunchCover.Ask.NONE)
            },
        )
    val cover = rememberSaveable(saver = saver) { LaunchCover(window, lifecycle) }
    DisposableEffect(cover) {
        cover.apply()
        onDispose(cover::leave)
    }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { cover.paused() }
    val windowInfo = LocalWindowInfo.current
    LifecycleResumeEffect(cover, windowInfo.isWindowFocused) {
        if (windowInfo.isWindowFocused) cover.inFront() else cover.unfocused()
        onPauseOrDispose {}
    }
    return cover
}
