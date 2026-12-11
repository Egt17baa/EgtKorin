// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** What a screen needs to show and drive the app scanner; no member reaches the scheduler or WorkManager. */
class AppScanAccess(
    val sources: AppsSources,
    /** Writes `Settings.appScanEnabled` and nothing else (the `AppGraph` observer follows it). */
    val setEnabled: suspend (Boolean) -> Unit,
    /** `AppGraph.pauseAppScan`. */
    val pause: suspend () -> Boolean,
    /** `AppGraph.resumeAppScan` («Analizar ahora», «Reanudar»). */
    val resume: suspend () -> Boolean,
)

/** Which control's last call failed. */
enum class ScanAction { SWITCH, PAUSE, START }

/**
 * The app scanner's controls for one screen: the module switch, «Pausar», and «Analizar ahora» / «Reanudar» (one
 * unforced call: [resume], which is `AppGraph.resumeAppScan`). No control reaches the scheduler or WorkManager: the
 * switch writes the setting and nothing else (the `AppGraph` observer follows it). One call at a time: while one is in
 * flight ([busy]) every other tap is ignored. A false answer or a throw is shown ([failed]) until [dismiss], and the
 * buttons come back.
 */
class AppScanControls(
    private val scope: CoroutineScope,
    setEnabled: suspend (Boolean) -> Unit,
    pause: suspend () -> Boolean,
    resume: suspend () -> Boolean,
    private val log: (String, Throwable?) -> Unit,
) {
    private val write = setEnabled
    private val pauseCall = pause
    private val resumeCall = resume
    private val mutableBusy = MutableStateFlow(false)
    private val mutableFailed = MutableStateFlow<ScanAction?>(null)

    /** A call is in flight: every button is disabled. */
    val busy: StateFlow<Boolean> = mutableBusy.asStateFlow()

    /** The last call answered false or threw; shown until [dismiss]. */
    val failed: StateFlow<ScanAction?> = mutableFailed.asStateFlow()

    /** Writes `Settings.appScanEnabled` only; [afterWrite] runs once the write succeeded (the permission request). */
    fun setEnabled(
        on: Boolean,
        afterWrite: () -> Unit = {},
    ) = run(ScanAction.SWITCH) {
        write(on)
        afterWrite()
        true
    }

    fun pause() = run(ScanAction.PAUSE) { pauseCall() }

    /** «Analizar ahora» and «Reanudar». */
    fun scanNow() = run(ScanAction.START) { resumeCall() }

    fun dismiss() {
        mutableFailed.value = null
    }

    @Suppress("TooGenericExceptionCaught") // A failed control is shown to the user, never a crash.
    private fun run(
        action: ScanAction,
        call: suspend () -> Boolean,
    ) {
        if (!mutableBusy.compareAndSet(expect = false, update = true)) return
        scope.launch {
            val ok =
                try {
                    call()
                } catch (e: CancellationException) {
                    mutableBusy.value = false
                    throw e
                } catch (e: Exception) {
                    log("app scan: ${action.name.lowercase()} failed", e)
                    false
                }
            mutableFailed.value = if (ok) null else action
            mutableBusy.value = false
        }
    }
}
