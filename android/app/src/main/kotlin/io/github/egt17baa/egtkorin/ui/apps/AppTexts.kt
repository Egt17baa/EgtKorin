// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.RootSignal
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus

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

/** Why a level says nothing of a comparison with the known-malware list of now: the shield's own sentences. */
internal fun listGapText(gap: AppsListGap): Int =
    when (gap) {
        AppsListGap.NO_HASH_LIST -> R.string.apps_shield_no_hash_list
        AppsListGap.NOT_REMATCHED -> R.string.apps_shield_not_rematched
        AppsListGap.LIST_INCOMPLETE -> R.string.hash_list_incomplete
        AppsListGap.LIST_NOT_KNOWN -> R.string.hash_list_not_known
    }

/** The root banner's text, or null with no signal: nothing is ever said about a phone with no hint. */
@Composable
fun rootBannerText(signals: Set<RootSignal>): String? {
    if (signals.isEmpty()) return null
    val clauses = RootSignal.entries.filter { it in signals }.map { stringResource(rootSignalText(it)) }
    return stringResource(R.string.apps_root_suspected, clauses.joinToString(", "))
}

/**
 * An analysis shown as «Análisis incompleto»: PARTIAL, and HASHED (the verdict is stored, the tracker step has not run
 * yet; Plan 5b). Never shown as complete.
 */
internal fun incomplete(status: ScanStatus): Boolean = status == ScanStatus.PARTIAL || status == ScanStatus.HASHED

/** `apps_failure_<name>`: why an analysis did not finish, as the end of «No se pudo analizar: …». */
internal fun failureText(failure: ScanFailure): Int =
    when (failure) {
        ScanFailure.ENGINE_UNAVAILABLE -> R.string.apps_failure_engine_unavailable
        ScanFailure.NO_HASH_LIST -> R.string.apps_failure_no_hash_list
        ScanFailure.PACKAGE_UNREADABLE -> R.string.apps_failure_package_unreadable
        ScanFailure.FILE_UNREADABLE -> R.string.apps_failure_file_unreadable
        ScanFailure.FILE_TOO_LARGE -> R.string.apps_failure_file_too_large
        ScanFailure.TIME_LIMIT -> R.string.apps_failure_time_limit
        ScanFailure.ENGINE_ERROR -> R.string.apps_failure_engine_error
    }

/** `apps_tracker_category_<category>` of `trackers.json`; null for a category without a text (name alone). */
internal fun trackerCategoryText(category: String): Int? =
    when (category) {
        "ads" -> R.string.apps_tracker_category_ads
        "analytics" -> R.string.apps_tracker_category_analytics
        "crash" -> R.string.apps_tracker_category_crash
        "marketing" -> R.string.apps_tracker_category_marketing
        else -> null
    }

/**
 * One tracker (decisions D12): «SDK de <nombre> (<categoría>)»; an unknown category ⇒ the name alone; no document ⇒
 * the id.
 */
@Composable
fun trackerLine(
    id: String,
    info: TrackerInfo?,
): String {
    val category = info?.let { trackerCategoryText(it.category) }
    return when {
        info == null -> id
        category == null -> info.name
        else -> stringResource(R.string.apps_tracker_line, info.name, stringResource(category))
    }
}

/** A row's title in the list and on the details (decisions D11): a failed analysis is never shown as rated. */
internal fun verdictTitle(row: AppRow): Int =
    when (gravity(row)) {
        AppVerdict.KNOWN_MALWARE -> {
            R.string.apps_verdict_known_malware
        }

        AppVerdict.HIGH -> {
            R.string.apps_risk_high
        }

        AppVerdict.MEDIUM -> {
            R.string.apps_risk_medium
        }

        AppVerdict.LOW -> {
            if (row.undetermined) R.string.apps_risk_undetermined else R.string.apps_risk_low
        }

        AppVerdict.NOT_RATED -> {
            if (row.undetermined) R.string.apps_risk_undetermined else R.string.apps_verdict_not_rated
        }

        AppVerdict.UNSCANNED -> {
            if (row.status == ScanStatus.FAILED) R.string.apps_list_failed else R.string.apps_list_unscanned
        }
    }
