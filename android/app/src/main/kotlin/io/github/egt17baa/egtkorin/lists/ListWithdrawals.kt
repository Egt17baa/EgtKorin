// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict

/**
 * When lists were withdrawn in this process, for the looks that were under way: one that read its stored row before the
 * results were forgotten writes it after, and would bring back the date of the withdrawn lists. Each look takes [since]
 * before it reads anything and writes through [write], which says whether what it holds may be of those lists.
 *
 * [together] runs a write in one transaction. The withdrawal is announced before its own transaction begins, so each
 * write is either whole before it (and forgotten with the rest) or sees it. It waits for no look: one may take minutes.
 */
class ListWithdrawals(
    private val together: suspend (suspend () -> Unit) -> Unit = { it() },
) {
    private class Withdrawal(
        val number: Int,
        val at: Long,
    )

    @Volatile private var begun = Withdrawal(0, 0)

    @Volatile private var ended = 0

    /** What a look keeps before it reads. While a withdrawal is under way its rows may be of either side: the older. */
    val since: Int get() = ended

    /** Withdraws the lists of [at]: [forget] does it with what is stored. If it throws, nothing counts as ended. */
    @Synchronized
    fun withdraw(
        at: Long,
        forget: (Long) -> Unit,
    ) {
        begun = Withdrawal(begun.number + 1, at)
        forget(at)
        ended = begun.number
    }

    /** Runs [block], which writes what a look begun at [since] has, with the date of the lists withdrawn since. */
    suspend fun write(
        since: Int,
        block: suspend (withdrawnAt: Long?) -> Unit,
    ) = together {
        val last = begun
        block(last.at.takeIf { last.number != since })
    }
}

/** This row once the lists of [at] are withdrawn (null: none): as `ListStampsDao.forget` leaves a stored one. */
fun FileScanResultEntity.without(at: Long?): FileScanResultEntity {
    if (at == null) return this
    val listed = findings.any { it.code == AnalyzerCodes.STALKERWARE_LIST_MATCH }
    return copy(
        hashesListAtUnix = bounded(hashesListAtUnix, at, marked = verdict == FileVerdict.KNOWN_MALWARE),
        stalkerwareListAtUnix = bounded(stalkerwareListAtUnix, at, marked = listed),
    )
}

/** As the one of a file. */
fun AppScanResultEntity.without(at: Long?): AppScanResultEntity {
    if (at == null) return this
    val listed = stalkerwareMatch == StalkerwareMatch.FILE || stalkerwareMatch == StalkerwareMatch.PAIR
    return copy(
        hashesListAtUnix = bounded(hashesListAtUnix, at, marked = verdict == AppVerdict.KNOWN_MALWARE),
        stalkerwareListAtUnix = bounded(stalkerwareListAtUnix, at, marked = listed),
    )
}

private fun bounded(
    date: Long?,
    at: Long,
    marked: Boolean,
): Long? =
    when {
        !marked -> null
        date == at - 1 -> date
        else -> minOf(date ?: at, at) - 1
    }
