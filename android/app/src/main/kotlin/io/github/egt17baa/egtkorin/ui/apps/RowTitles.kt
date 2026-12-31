// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.data.AppVerdict

/**
 * What a row is found to be, the first thing first: its level and, below, its risk only when it is one to look at
 * ([riskBesideLevel]); a match with known malware goes before any level but that of the other list. Without a level, a
 * low risk is not said while it is not known that it has none.
 */
internal fun rowTitles(row: AppRow): List<Int> {
    val level = watchTitle(row.level, row.mark)
    val risk = verdictTitle(row)
    val pending = R.string.apps_watch_pending.takeIf { row.watchState == WatchState.PENDING }
    val low = gravity(row) == AppVerdict.LOW && !row.undetermined
    val malware = gravity(row) == AppVerdict.KNOWN_MALWARE
    return when {
        row.level == WatchLevel.LISTED -> listOfNotNull(level, risk.takeIf { riskBesideLevel(row) })
        level != null && malware -> listOfNotNull(risk, level, pending)
        level != null -> listOfNotNull(level, risk.takeIf { riskBesideLevel(row) }, pending)
        !low -> listOfNotNull(risk, pending)
        else -> listOf(noLevelTitle(row.watchState) ?: risk)
    }
}

/** What takes the place of a low risk while no level is not known to be none. */
internal fun noLevelTitle(state: WatchState): Int? =
    when (state) {
        WatchState.KNOWN -> null
        WatchState.PENDING -> R.string.apps_watch_pending
        WatchState.UNKNOWN -> R.string.apps_watch_unknown
    }

/** The risk that is said beside a level: never a low one, nor that it was not rated. */
internal fun riskBesideLevel(row: AppRow): Boolean =
    when (gravity(row)) {
        AppVerdict.KNOWN_MALWARE, AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.UNSCANNED -> true
        AppVerdict.LOW, AppVerdict.NOT_RATED -> row.undetermined
    }
