// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.categoryText

/** The shield's title. */
internal fun shieldTitle(shield: Shield): Int =
    when (shield) {
        Shield.Checking -> R.string.shield_checking
        Shield.Unavailable -> R.string.shield_unavailable
        Shield.Unknown -> R.string.shield_unknown
        Shield.Off -> R.string.shield_off
        Shield.Starting -> R.string.shield_starting
        Shield.Protected -> R.string.shield_protected
        is Shield.Threat -> R.string.apps_shield_threat
        is Shield.Partial -> R.string.shield_partial
        Shield.PrivateDns -> R.string.shield_private_dns
        is Shield.Paused -> R.string.shield_paused
        Shield.Retrying -> R.string.filter_retrying
        Shield.Fallback -> R.string.filter_fallback
        is Shield.Error -> R.string.filter_error
    }

/** The reasons under the title: why the phone is (not) protected and what to do. */
@Composable
internal fun shieldDetails(state: HomeState): List<String> {
    val main =
        when (val shield = state.shield) {
            is Shield.Partial -> {
                partialDetails(shield)
            }

            is Shield.Threat -> {
                listOf(stringResource(R.string.apps_shield_threat_detail, shield.count))
            }

            is Shield.Paused -> {
                listOf(pausedDetail(shield.untilMs))
            }

            is Shield.Error -> {
                listOf(stringResource(errorDetail(shield)))
            }

            else -> {
                listOf(stringResource(simpleDetail(shield)))
            }
        }
    val running = state.filter is FilterState.Active || state.filter is FilterState.Paused
    val operator = if (running && state.operatorFallback) stringResource(R.string.operator_fallback) else null
    val checking = state.shield == Shield.Checking
    val settings = if (state.settingsUnreadable && !checking) stringResource(R.string.settings_failed) else null
    return main + listOfNotNull(operator, settings)
}

private fun simpleDetail(shield: Shield): Int =
    when (shield) {
        Shield.Checking -> R.string.shield_detail_checking
        Shield.Unavailable -> R.string.shield_detail_unavailable
        Shield.Unknown -> R.string.state_failed
        Shield.Off -> R.string.shield_detail_off
        Shield.Starting -> R.string.shield_detail_starting
        Shield.Protected -> R.string.shield_detail_protected
        Shield.PrivateDns -> R.string.shield_detail_private_dns
        Shield.Retrying -> R.string.shield_detail_retrying
        else -> R.string.shield_detail_retry // Fallback; the other shields have their own details
    }

@Composable
private fun partialDetails(shield: Shield.Partial): List<String> =
    listOfNotNull(
        shield.disabled.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.shield_detail_disabled, names(it)) },
        shield.notReady.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.shield_detail_not_ready, names(it)) },
        shield.apps?.let { stringResource(appsGapText(it)) },
    )

private fun appsGapText(gap: AppsGap): Int =
    when (gap) {
        AppsGap.OFF -> R.string.apps_shield_apps_off
        AppsGap.FIRST_SCAN_PENDING -> R.string.apps_shield_first_scan_pending
        AppsGap.FIRST_SCAN_PAUSED -> R.string.apps_shield_first_scan_paused
    }

@Composable
private fun names(categories: Set<FilterCategory>): String =
    FilterCategory.entries
        .filter { it in categories }
        .map { stringResource(categoryText(it)) }
        .joinToString(", ")

@Composable
private fun pausedDetail(untilMs: Long): String =
    if (untilMs == Settings.PAUSED_UNTIL_REENABLED) {
        stringResource(R.string.filter_paused_indefinitely)
    } else {
        stringResource(R.string.filter_paused_until, Formats.time(untilMs))
    }

private fun errorDetail(shield: Shield.Error): Int =
    if (shield.engineUnavailable) R.string.engine_not_available else R.string.shield_detail_retry
