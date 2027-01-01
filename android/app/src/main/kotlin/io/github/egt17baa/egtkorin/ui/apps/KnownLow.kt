// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.InstallOrigin
import io.github.egt17baa.egtkorin.apps.Rescored
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.apps.rescorable
import io.github.egt17baa.egtkorin.apps.rescored
import io.github.egt17baa.egtkorin.apps.sameApp
import io.github.egt17baa.egtkorin.apps.shownLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.comparedWith

/**
 * Whether the risk of the app of [state] is known to be low now, the one case in which removing it needs no warning:
 * the scanner is on, so its rows are kept up to date; the row says low on a complete analysis, compared with the
 * malware list installed now, which came out whole and is not out of date; every fact was read live; a known store
 * installed it or it came with the phone (of any other, a low level says too little); it is known that nothing says
 * that it can be used to watch ([noLevel]); the app is still the one analysed; and scoring those facts again gives
 * what the row says. Anything unread, unknown or changed since makes it false. The view model keeps the answer in
 * [AppDetailState.knownLow].
 */
internal fun knownLow(state: AppDetailState): Boolean {
    val row = state.row
    val facts = state.facts
    if (row == null || facts == null) return false
    val rowsKept = state.enabled && !state.unreadable
    val listOfNow = state.hashListRead && state.listGap == null && !state.listsOld
    val saysLow = low(row.verdict) && complete(row.status) && noLevel(row) && notListed(row, state)
    val fromStore = facts.origin == InstallOrigin.KNOWN_STORE
    return rowsKept && listOfNow && saysLow && fromStore && allKnown(facts) && analysedAsNow(row, facts)
}

/**
 * No fact is one that Android would not tell; which keyboard, autofill or SMS app is chosen matters only to an app that
 * could be it.
 */
private fun allKnown(facts: AppFacts): Boolean =
    listOf(
        facts.hiddenFromLauncher,
        facts.accessibilityEnabled,
        facts.deviceAdminActive,
        facts.notificationListenerEnabled,
        facts.overlayAllowed,
        facts.signingDigest,
        facts.monitoring,
    ).all { it != null } &&
        !facts.smsAppUnknown &&
        !facts.keyboardUnknown &&
        !facts.autofillUnknown

/** [row] is of the app that is installed now, and its verdict and reasons are what [facts] give. */
private fun analysedAsNow(
    row: AppScanResultEntity,
    facts: AppFacts,
): Boolean = sameApp(facts.summary, row) && rescorable(row) && rescored(row, facts) is Rescored.Unchanged

/** The app of [row] has no level of [shownLevel], and that is known. No `else`: a new state is decided here. */
private fun noLevel(row: AppScanResultEntity): Boolean =
    when (row.watchState) {
        WatchState.KNOWN -> shownLevel(row) == null
        WatchState.PENDING, WatchState.UNKNOWN -> false
    }

/**
 * The app of [row] is known not to be in the stalkerware list: compared with the one installed, which came out
 * whole and is not old. Only if no publication ever had one is there nothing to compare with.
 */
private fun notListed(
    row: AppScanResultEntity,
    state: AppDetailState,
): Boolean {
    val list = state.stalkerwareList
    val matched = row.stalkerwareMatch?.let { isListed(row) }
    return if (list.listAt == null) {
        list.unpublished
    } else {
        val compared = comparedWith(matched, row.stalkerwareListAtUnix, list.listAt, state.nowMs)
        compared == Compared.NONE && list.whole == ListWhole.WHOLE
    }
}

private fun low(verdict: AppVerdict): Boolean =
    when (verdict) {
        AppVerdict.LOW -> true

        AppVerdict.KNOWN_MALWARE, AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.NOT_RATED, AppVerdict.UNSCANNED,
        -> false
    }

private fun complete(status: ScanStatus): Boolean =
    when (status) {
        ScanStatus.COMPLETE -> true
        ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.HASHED -> false
    }
