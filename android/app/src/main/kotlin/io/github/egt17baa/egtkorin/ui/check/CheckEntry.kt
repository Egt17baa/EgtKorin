// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Activity
import android.app.Application
import android.net.Uri
import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.lists.trusted
import io.github.egt17baa.egtkorin.scan.LiveQrScan
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan

/**
 * The checker of the system entries (Plan 5c Task 23): «Compartir» with a text or an image's QR
 * (`ui.files.ShareActivity`) and «Comprobar con EgtKorin» ([ProcessTextActivity]). The same engine, QR reader and
 * clipboard as the app's own screen; its state lives only in the entry's view model, in memory.
 */
internal object CheckEntry {
    /** The live scan behind the entry's «Escanear QR», the same as the app's own screen's; started only by its tap. */
    fun liveScan(): LiveQrScan = ZxingLiveQrScan()

    fun factory(application: Application): ViewModelProvider.Factory =
        viewModelFactory {
            initializer {
                val seams = overrides
                if (seams != null) {
                    CheckViewModel(seams.checkText, seams.checkQr, seams.readQr)
                } else {
                    val graph = (application as EgtKorinApplication).graph
                    val copy = clipboardCopier(application)
                    CheckViewModel(graph.linkChecker, graph.qrReader, { graph.listsStore.trusted() }, copy)
                }
            }
        }

    /** Test seams (Robolectric has no app graph or engine); null in the app. */
    internal class Overrides(
        val checkText: suspend (String) -> CheckResult,
        val checkQr: suspend (String) -> CheckResult,
        val readQr: suspend (Uri) -> QrRead,
    )

    @Volatile
    internal var overrides: Overrides? = null
}

/**
 * No snapshot of this screen for the recents (API 33; the minSdk is 34). The system entries land in the task of the app
 * that started them, where `excludeFromRecents` does nothing, and that task's thumbnail would be a frame on disk with
 * the checked text and its verdict (review of Task 23, I1).
 */
internal fun Activity.keepOutOfRecentsThumbnail() = setRecentsScreenshotEnabled(false)

/**
 * The same for the app's own checker: no image of this activity for the recents from the frame that shows it
 * ([checker]). Leaving the checker does not give it back: Android could take it with the checker's last frame still on
 * the screen. The next start with another screen does. Placed over all the screens, so that going from one to another
 * is not a start.
 */
@Composable
internal fun RecentsImage(checker: Boolean) {
    val activity = LocalActivity.current
    val shown by rememberUpdatedState(checker)
    DisposableEffect(activity, checker) {
        if (checker) activity?.keepOutOfRecentsThumbnail()
        onDispose {}
    }
    LifecycleEventEffect(Lifecycle.Event.ON_START) {
        if (!shown) activity?.setRecentsScreenshotEnabled(true)
    }
}
