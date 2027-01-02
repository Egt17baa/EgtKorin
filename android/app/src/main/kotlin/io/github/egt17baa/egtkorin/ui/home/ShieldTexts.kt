// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // One small lookup per text the shield shows.

package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.categoryText
import io.github.egt17baa.egtkorin.ui.files.FilesGap
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.filesGapLine
import io.github.egt17baa.egtkorin.ui.files.fullIncompleteTexts

/** The shield's title. */
@Suppress("CyclomaticComplexMethod") // One flat line per state.
internal fun shieldTitle(shield: Shield): Int =
    when (shield) {
        Shield.Checking -> R.string.shield_checking
        Shield.Unavailable -> R.string.shield_unavailable
        Shield.Unknown -> R.string.shield_unknown
        Shield.Off -> R.string.shield_off
        Shield.NotRunning -> R.string.shield_not_running
        Shield.Starting -> R.string.shield_starting
        is Shield.Protected -> R.string.shield_protected
        is Shield.Review -> R.string.shield_review
        is Shield.Threat -> threatTitle(shield)
        is Shield.Partial -> R.string.shield_partial
        Shield.PrivateDns -> R.string.shield_private_dns
        is Shield.Paused -> R.string.shield_paused
        Shield.Retrying -> R.string.filter_retrying
        Shield.Fallback -> R.string.filter_fallback
        is Shield.Error -> R.string.filter_error
    }

/**
 * The reasons under the title: why the phone is (not) protected and what to do. On a filtering shield
 * ([Shield.Protected], [Shield.Review] or [Shield.Partial], and [Shield.Threat] while the filter is on: FP-7 fix
 * round 1, m-1) it always adds, after them, the line «Sin lista disponible: …» for each category the installed
 * manifest names no list for (FP-7, Q4) and the scope of the phishing list ([R.string.lists_phishing_scope]).
 */
@Composable
internal fun shieldDetails(state: HomeState): List<String> {
    val main =
        when (val shield = state.shield) {
            is Shield.Protected -> {
                listOf(stringResource(R.string.shield_detail_protected)) + scopeDetails(shield.noList)
            }

            // Nothing of why: the title says that there is something to look at, and the apps say the rest.
            is Shield.Review -> {
                scopeDetails(shield.noList)
            }

            is Shield.Partial -> {
                partialDetails(shield, state.files) + scopeDetails(shield.noList)
            }

            is Shield.Threat -> {
                threatDetails(shield, state.filter as? FilterState.Active)
            }

            is Shield.Paused -> {
                listOf(pausedDetail(shield.untilMs))
            }

            is Shield.Error -> {
                listOf(stringResource(errorDetail(shield)))
            }

            else -> {
                listOf(stringResource(simpleDetail(shield, state.otherVpn)))
            }
        }
    val running = state.filter is FilterState.Active || state.filter is FilterState.Paused
    val operator = if (running && state.operatorFallback) stringResource(R.string.operator_fallback) else null
    val checking = state.shield == Shield.Checking
    val settings = if (state.settingsUnreadable && !checking) stringResource(R.string.settings_failed) else null
    // The last one, next to its button: it is about the apps, never the reason of the shield.
    val review = if (state.reviewBeside) stringResource(R.string.shield_review) else null
    return main + listOfNotNull(operator, settings, review)
}

/** Beside another app's VPN, off and on again is not advised as if it cost nothing. */
private fun notRunningDetail(otherVpn: Boolean?): Int =
    if (otherVpn == true) R.string.filter_not_running_other_vpn else R.string.shield_detail_not_running

private fun simpleDetail(
    shield: Shield,
    otherVpn: Boolean?,
): Int =
    when (shield) {
        Shield.Checking -> R.string.shield_detail_checking
        Shield.Unavailable -> R.string.shield_detail_unavailable
        Shield.Unknown -> R.string.state_failed
        Shield.Off -> R.string.shield_detail_off
        Shield.NotRunning -> notRunningDetail(otherVpn)
        Shield.Starting -> R.string.shield_detail_starting
        Shield.PrivateDns -> R.string.shield_detail_private_dns
        Shield.Retrying -> R.string.shield_detail_retrying
        else -> R.string.shield_detail_retry // Fallback; the other shields have their own details
    }

/** What was found and, while the filter is on ([filter]), what its lists cover ([scopeDetails]; fix round 1, m-1). */
@Composable
private fun threatDetails(
    shield: Shield.Threat,
    filter: FilterState.Active?,
): List<String> =
    listOfNotNull(
        shield.apps.takeIf { it > 0 }?.let { stringResource(R.string.apps_shield_threat_detail, it) },
        shield.files.takeIf { it > 0 }?.let { stringResource(R.string.files_shield_threat_detail, it) },
    ) + (filter?.let { scopeDetails(it.noList) } ?: emptyList())

/**
 * What the installed lists cover, said on every filtering shield: «Sin lista disponible: Webs de malware» for each
 * category in [noList] (FP-7; the card's own name as the argument), then the phishing list's scope.
 */
@Composable
private fun scopeDetails(noList: Set<FilterCategory>): List<String> =
    FilterCategory.entries
        .filter { it in noList }
        .map {
            // The card's name of the category: only malware sites can be one (FP-7).
            val name = if (it == FilterCategory.MALWARE) R.string.module_malware_sites else categoryText(it)
            stringResource(R.string.shield_detail_no_list, stringResource(name))
        } + stringResource(R.string.lists_phishing_scope)

/** What matches: apps, files or both (each counted only with its module on). */
private fun threatTitle(shield: Shield.Threat): Int =
    when {
        shield.files == 0 -> R.string.apps_shield_threat
        shield.apps == 0 -> R.string.files_shield_threat
        else -> R.string.shield_threat_apps_and_files
    }

@Composable
private fun partialDetails(
    shield: Shield.Partial,
    files: FilesModuleState,
): List<String> =
    listOfNotNull(
        shield.disabled.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.shield_detail_disabled, names(it)) },
        shield.notReady.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.shield_detail_not_ready, names(it)) },
        shield.incomplete
            .takeIf { it.isNotEmpty() }
            ?.let { stringResource(R.string.shield_lists_incomplete, names(it)) },
        shield.notKnownWhole
            .takeIf { it.isNotEmpty() }
            ?.let { stringResource(R.string.shield_lists_not_known, names(it)) },
        shield.apps?.let { stringResource(appsGapText(it)) },
        shield.filesGap?.let { filesGapLine(LocalContext.current.resources, it, files.largePending) },
        shield.lists?.let {
            stringResource(
                when (it) {
                    ListsGap.STALE -> R.string.shield_lists_stale
                    ListsGap.UNKNOWN_AGE -> R.string.shield_lists_age_unknown
                    ListsGap.CLOCK -> R.string.shield_lists_clock
                },
            )
        },
        // Apps and files say the same of the hash list: once.
    ).distinct() + filesIncompleteDetails(shield.filesGap, files)

/**
 * Task 20: a pass that did not go through everything never sets the first full scan as done; the shield says why, so
 * that it never looks stuck without a reason.
 */
@Composable
private fun filesIncompleteDetails(
    gap: FilesGap?,
    files: FilesModuleState,
): List<String> =
    if (gap == FilesGap.FIRST_FULL_SCAN_PENDING && files.fullIncomplete) {
        fullIncompleteTexts(files).map { stringResource(it) }
    } else {
        emptyList()
    }

private fun appsGapText(gap: AppsGap): Int =
    when (gap) {
        AppsGap.OFF -> R.string.apps_shield_apps_off
        AppsGap.FIRST_SCAN_PENDING -> R.string.apps_shield_first_scan_pending
        AppsGap.FIRST_SCAN_PAUSED -> R.string.apps_shield_first_scan_paused
        AppsGap.SOME_UNSCANNED -> R.string.apps_shield_some_unscanned
        AppsGap.NO_HASH_LIST -> R.string.apps_shield_no_hash_list
        AppsGap.NOT_REMATCHED -> R.string.apps_shield_not_rematched
        AppsGap.LIST_INCOMPLETE -> R.string.hash_list_incomplete
        AppsGap.LIST_NOT_KNOWN -> R.string.hash_list_not_known
        AppsGap.NOTIFICATIONS_OFF -> R.string.apps_shield_notifications_off
        AppsGap.NOTIFICATIONS_UNREAD -> R.string.apps_shield_notifications_unread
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
