// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.RootSignal

/** The app scanner's state line (decisions D1); while the state cannot be read, that and no count. */
@Composable
fun appScanStateLine(apps: AppsModuleState): String {
    val progress = apps.progress
    return when {
        apps.unreadable -> {
            stringResource(R.string.apps_state_unreadable)
        }

        apps.phase == AppScanPhase.OFF -> {
            stringResource(R.string.apps_state_off)
        }

        apps.phase == AppScanPhase.PAUSED -> {
            stringResource(R.string.apps_state_paused)
        }

        apps.phase == AppScanPhase.RUNNING && progress.total > 0 -> {
            stringResource(R.string.apps_state_running, progress.done, progress.total)
        }

        apps.phase == AppScanPhase.RUNNING -> {
            stringResource(R.string.apps_state_running_no_count)
        }

        apps.phase == AppScanPhase.PENDING -> {
            stringResource(R.string.apps_state_pending)
        }

        else -> {
            stringResource(R.string.apps_state_done, apps.scanned)
        }
    }
}

/** What a failed control says. */
internal fun controlFailedText(action: ScanAction): Int =
    when (action) {
        ScanAction.SWITCH -> R.string.apps_control_failed_switch
        ScanAction.PAUSE -> R.string.apps_control_failed_pause
        ScanAction.START -> R.string.apps_control_failed_start
    }

/** One root hint, as a clause of «Tu móvil parece estar rooteado (…)». */
internal fun rootSignalText(signal: RootSignal): Int =
    when (signal) {
        RootSignal.SU_BINARY -> R.string.apps_root_signal_su_binary
        RootSignal.ROOT_MANAGER -> R.string.apps_root_signal_root_manager
        RootSignal.TEST_KEYS -> R.string.apps_root_signal_test_keys
        RootSignal.DEBUGGABLE_BUILD -> R.string.apps_root_signal_debuggable_build
    }

/** The root banner's text, or null with no signal: nothing is ever said about a phone with no hint. */
@Composable
fun rootBannerText(signals: Set<RootSignal>): String? {
    if (signals.isEmpty()) return null
    val clauses = RootSignal.entries.filter { it in signals }.map { stringResource(rootSignalText(it)) }
    return stringResource(R.string.apps_root_suspected, clauses.joinToString(", "))
}
