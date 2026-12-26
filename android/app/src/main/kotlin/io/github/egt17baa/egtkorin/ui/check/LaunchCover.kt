// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.View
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
 * The one door of the checker's screens to the windows they put over themselves: the camera's request, the capture,
 * the photo picker and another app opened for the text selected in the field. `FLAG_SECURE` is on this window from
 * the tap until the answer comes or this screen is in front again. What was launched is then the activity on top of
 * the task (even before it has a window), so the image Android keeps of the task for the recents is not ruled by
 * [keepOutOfRecentsThumbnail], and would hold the checked text and its verdict. At any other time the person can take
 * a screenshot of the result.
 *
 * The flag put is not yet the flag that Android goes by ([SecureFlag]), so what the tap launches waits until it is:
 * two frames, or none if the flag was in like that already. A wait that ends with this screen not in front, or not
 * within [LIMIT_MS], launches nothing and ends the cover: nothing goes over a screen that is not covered.
 *
 * A launcher in this package is a [CoveredLauncher] (`LaunchDoorTest`), and the app that the text field starts by
 * itself goes through [CoveredContext]. A window that Android puts here with no call of ours does not: the field is
 * kept out of the autofill for that (`NoAutofillTest`).
 */
@Suppress("TooManyFunctions") // One small step each of the tap, the wait and the way back.
internal class LaunchCover(
    window: Window?,
    private val lifecycle: Lifecycle,
    private var ask: Ask = Ask.NONE,
) {
    enum class Ask {
        NONE,

        /** Tapped; what it launches waits for the flag, or may not be on top yet. */
        ASKED,

        /** This screen was paused since: what was launched is, or was, on top. */
        ON_TOP,
    }

    /** What was tapped: [start] launches it, and [notLaunched] is told if it could not be. */
    private class Launch(
        val start: () -> Unit,
        val notLaunched: () -> Unit,
    )

    val asked: Boolean get() = ask != Ask.NONE

    private val flag = SecureFlag(window, ::flagIsIn)

    /** What goes out once the flag is in. */
    private var waiting: Launch? = null
    private val clock = Handler(Looper.getMainLooper())
    private val limit = Runnable(::tooLate)

    /** The focus was lost since the tap and is not back. */
    private var unfocused = false

    /** This screen has the focus. */
    private var focused = false

    /** When the last launch went out, by a clock that never goes back. */
    private var startedAt = 0L

    /** How many launches there were: an answer that launches again ([answered]) does not end the cover. */
    private var launches = 0

    /** What was launched last gives an answer; if not, only the way back tells that it is gone. */
    private var answers = true

    /**
     * The tap, before anything is launched, which it must be only on true. False while an earlier tap is under way (a
     * double tap, or another button): Android answers a second permission request at once, as refused, with the first
     * dialog still there. False too with something already on top: its way back could not be told from the new one's.
     * Only a focus lost from here on counts ([focusLost]): the menu of a right click has it until one of its entries is
     * tapped, and gives it back as it closes.
     *
     * What gives no answer may have opened beside this screen with no sign of it here ([besideUs]). Then the tap goes
     * on, and the flag was on all the time: only a tap decides this, never a clock, because an app may be slow to come.
     */
    fun begin(): Boolean {
        val free = !asked || besideUs()
        if (!free || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return false
        unfocused = false
        answers = true
        asking()
        return true
    }

    /** It went out more than [LIMIT_MS] ago, never paused this screen nor took its focus, and will not answer. */
    private fun besideUs(): Boolean =
        ask == Ask.ASKED &&
            !answers &&
            waiting == null &&
            focused &&
            SystemClock.uptimeMillis() - startedAt > LIMIT_MS

    private fun asking() {
        ask = Ask.ASKED
        apply()
    }

    /**
     * Covers this window and runs [start] once the flag is in: now, or after the wait. This screen may be in front for
     * a moment until what is launched is on top, which is not yet the way back ([inFront]). If no app answers [start],
     * or the flag is not in within the limit, nothing was launched: the cover ends, and then [notLaunched] runs.
     * [answers]: whether what is launched ends in [answered].
     */
    fun launch(
        answers: Boolean = true,
        notLaunched: () -> Unit = {},
        start: () -> Unit,
    ) {
        launches++
        this.answers = answers
        asking()
        stopWaiting()
        val launch = Launch(start, notLaunched)
        if (flag.isIn) {
            goOut(launch)
        } else {
            waiting = launch
            clock.postDelayed(limit, LIMIT_MS)
        }
    }

    private fun flagIsIn() {
        val launch = waiting ?: return
        stopWaiting()
        if (lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) goOut(launch) else end()
    }

    private fun tooLate() {
        val launch = waiting ?: return
        end()
        launch.notLaunched()
    }

    private fun stopWaiting() {
        waiting = null
        clock.removeCallbacks(limit)
    }

    private fun goOut(launch: Launch) {
        var started = false
        try {
            launch.start()
            started = true
            startedAt = SystemClock.uptimeMillis()
        } catch (_: ActivityNotFoundException) {
            // Said below, once the cover has ended.
        } finally {
            if (!started) end()
        }
        if (!started) launch.notLaunched()
        // The focus went to the other side of a split screen during the wait: see [focusLost].
        if (started && unfocused && !answers) paused()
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
        stopWaiting()
        ask = Ask.NONE
        apply()
    }

    /** What was launched is on top; if it was still waiting, this screen was left before, and it is not launched. */
    fun paused() {
        if (waiting != null) {
            end()
        } else if (ask == Ask.ASKED) {
            ask = Ask.ON_TOP
        }
    }

    /**
     * This screen lost the focus and is still resumed. What gives no answer may have opened beside it (a split screen)
     * and never pause it: having the focus again is then the way back. The rest is waited for until its answer.
     */
    fun focusLost() {
        focused = false
        unfocused = true
        if (!answers && waiting == null) paused()
    }

    /** This screen is resumed and has the focus: nothing is on top of it. What was there left no answer. */
    fun inFront() {
        focused = true
        unfocused = false
        if (ask == Ask.ON_TOP) end()
    }

    fun apply() = if (asked) flag.put() else flag.takeOff()

    /** The screen goes away, and what was waiting with it: its window is left as it was. */
    fun leave() {
        stopWaiting()
        flag.takeOff()
    }

    private companion object {
        const val LIMIT_MS = 1_000L
    }
}

/**
 * `FLAG_SECURE` on [window], and when Android is expected to go by it. Putting it only changes this process's copy of
 * the window's attributes: the next frame sends it to the window manager, which applies it to what is on the screen in
 * a later pass. Android tells nobody when it has. Two frames committed with it are expected to be enough, and then it
 * counts as in ([isIn], and [whenIn] is called); the emulator test measures whether they are, five times in a row.
 */
private class SecureFlag(
    private val window: Window?,
    private val whenIn: () -> Unit,
) {
    /** The frames since the flag was put; null while it is off. */
    private var frames: Frames? = null

    /** True with no window too: there is nothing to cover. */
    val isIn: Boolean get() = window == null || frames?.left == 0

    /** Puts it; one that was put already stays as it is, with its frames. */
    fun put() {
        if (window == null || frames != null) return
        window.setFlags(FLAG, FLAG)
        frames = Frames(window.decorView).also(Frames::askForOne)
    }

    fun takeOff() {
        window?.clearFlags(FLAG)
        frames?.stop()
        frames = null
    }

    private inner class Frames(
        private val decor: View,
    ) : Runnable {
        var left = 2
            private set

        /** One is drawn only if something changed, so the window is marked as changed. */
        fun askForOne() {
            decor.viewTreeObserver.registerFrameCommitCallback(this)
            decor.invalidate()
        }

        fun stop() {
            decor.viewTreeObserver.unregisterFrameCommitCallback(this)
        }

        /** A frame was committed; Android calls it on the main thread. After [stop] one may still be on its way. */
        override fun run() {
            if (frames !== this) return
            left--
            if (left > 0) askForOne() else whenIn()
        }
    }

    private companion object {
        const val FLAG = WindowManager.LayoutParams.FLAG_SECURE
    }
}

/** A launcher that covers this screen from before its launch until its answer. */
internal class CoveredLauncher<I>(
    private val cover: LaunchCover,
    private val launcher: ActivityResultLauncher<I>,
) {
    /** On a tap, after [LaunchCover.begin] said yes; [notLaunched] as in [LaunchCover.launch]. */
    fun launch(
        input: I,
        notLaunched: () -> Unit = {},
    ) = cover.launch(notLaunched = notLaunched) { launcher.launch(input) }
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
 * and in its task. No answer comes back: the cover ends when this screen is in front again. [begin] is the tap, as
 * [LaunchCover.begin]; [notStarted] is told if no app was started.
 */
@Composable
internal fun CoveredStarts(
    cover: LaunchCover,
    begin: () -> Boolean,
    notStarted: () -> Unit,
    content: @Composable () -> Unit,
) {
    val base = LocalContext.current
    val covered = remember(base, cover, begin, notStarted) { CoveredContext(base, cover, begin, notStarted) }
    CompositionLocalProvider(LocalContext provides covered, content = content)
}

private class CoveredContext(
    base: Context,
    private val cover: LaunchCover,
    private val begin: () -> Boolean,
    private val notStarted: () -> Unit,
) : ContextWrapper(base) {
    override fun startActivity(intent: Intent) = startActivity(intent, null)

    override fun startActivity(
        intent: Intent,
        options: Bundle?,
    ) {
        // One window at a time, as for the buttons: a second tap starts nothing.
        if (!begin()) return
        // Uninstalled since the toolbar listed it: nothing opens. Without the door the app would crash on the tap.
        cover.launch(answers = false, notLaunched = notStarted) { super.startActivity(intent, options) }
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
        if (windowInfo.isWindowFocused) cover.inFront() else cover.focusLost()
        onPauseOrDispose {}
    }
    return cover
}
