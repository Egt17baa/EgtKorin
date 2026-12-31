// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.lists.comparedWith
import io.github.egt17baa.egtkorin.ui.ListsAge

/** Why nothing found in the list of apps used to watch somebody says nothing, or may miss something. */
enum class SpyListGap { NOT_COMPARED, LIST_INCOMPLETE, LIST_NOT_KNOWN }

/** A stored comparison with that list: whether something [matched] (null: not compared), with the list of [listAt]. */
data class SpyStamp(
    val matched: Boolean?,
    val listAt: Long?,
)

internal fun spyStamp(row: AppScanResultEntity): SpyStamp {
    val matched = row.stalkerwareMatch?.let { isListed(row) }
    return SpyStamp(matched, row.stalkerwareListAtUnix)
}

/**
 * The gap of the comparisons of [stamps] at [nowMs], when the list installed is [list] (null: not read yet, and then
 * nothing is said). A match stays with any list, so it has none.
 */
internal fun spyListGap(
    stamps: Collection<SpyStamp>,
    list: StalkerwareList?,
    nowMs: Long,
): SpyListGap? {
    if (list == null) return null
    val compared = stamps.map { comparedWith(it.matched, it.listAt, list.listAt, nowMs) }
    return when {
        Compared.NOT_COMPARED in compared -> {
            SpyListGap.NOT_COMPARED
        }

        Compared.NONE in compared -> {
            when (list.whole) {
                ListWhole.WHOLE -> null
                ListWhole.INCOMPLETE -> SpyListGap.LIST_INCOMPLETE
                ListWhole.NOT_KNOWN -> SpyListGap.LIST_NOT_KNOWN
            }
        }

        else -> {
            null
        }
    }
}

/** With [gap], the list installed is old, or dated after the clock: that is why nothing counts as compared. */
internal fun spyListOld(
    gap: SpyListGap?,
    list: StalkerwareList?,
    nowMs: Long,
): Boolean = gap == SpyListGap.NOT_COMPARED && ListsAge.isOldList(list?.listAt, nowMs)

/** The line of [gap] about one app or, with [several], about the apps of a list. */
internal fun spyListGapText(
    gap: SpyListGap,
    several: Boolean,
): Int =
    when (gap) {
        SpyListGap.NOT_COMPARED -> {
            if (several) R.string.apps_watch_some_not_compared else R.string.apps_watch_not_compared
        }

        SpyListGap.LIST_INCOMPLETE -> {
            R.string.apps_watch_list_incomplete
        }

        SpyListGap.LIST_NOT_KNOWN -> {
            R.string.apps_watch_list_not_known
        }
    }
