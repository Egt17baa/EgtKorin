// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.service.notification.StatusBarNotification

/**
 * What to do with a stored row's alert (spec Plan 5b §5.2 point 4): what the row merits now against what is stored as
 * published (its `alertedKind` mark).
 */
sealed interface AlertAction {
    /** The row merits [kind] and that is not what is stored as published: post it. */
    data class Post(
        val kind: String,
    ) : AlertAction

    /** The row merits no alert and one is stored as published: retire it and clear the mark. */
    data object Retire : AlertAction

    /** What the row merits is what is stored: nothing to do (a dismissed alert stays dismissed). */
    data object None : AlertAction
}

/** What a sink did with one alert. Only [POSTED] and [RETIRED] change the stored mark. */
enum class Published {
    /** Shown now: the mark becomes the posted kind. */
    POSTED,

    /** Cancelled: the mark becomes null. */
    RETIRED,

    /** Merited, but notifications are not allowed now: the mark is not written, so it is posted once they are. */
    NOT_PERMITTED,

    /** Nothing to do, or the notification call failed (logged): the mark is not written. */
    NOTHING,
}

/**
 * One row whose [action] is not [AlertAction.None]. [quietGroup]: a grouped alert a sweep shows silently (a file's
 * risk).
 */
data class LedgerEntry(
    val key: String,
    val action: AlertAction,
    val quietGroup: Boolean,
)

/**
 * The stored alert marks of one source (apps here; files and quarantine in Plan 5b Task 17), as [AlertSweeper] reads
 * and writes them. A key names one row and one notification of that source.
 */
interface AlertLedger {
    /**
     * Whether this source is swept now (its module is on). Read once per sweep; a ledger that is off is left as it
     * is: nothing is posted, retired or cancelled for it. A gate that cannot be read counts as off.
     */
    suspend fun enabled(): Boolean = true

    /** At the start of a sweep, before [pending]: finds again what this source no longer knows of its alerts. */
    suspend fun prepare() {}

    /** Every row whose action is not [AlertAction.None]. */
    suspend fun pending(): List<LedgerEntry>

    /**
     * Carries out [entry] if its row still asks for exactly that action ([Published.NOTHING] otherwise). [quiet]
     * shows a grouped alert silently. A [AlertAction.Retire] entry whose row is gone still cancels the notification.
     */
    suspend fun publish(
        entry: LedgerEntry,
        quiet: Boolean,
    ): Published

    /** Stores [kind] (null: nothing published) as the mark of [key]'s row; a key without a row is ignored. */
    suspend fun mark(
        key: String,
        kind: String?,
    )

    /** The keys that have a row. */
    suspend fun liveKeys(): Set<String>

    /** Runs [block], the posts of one sweep of this source; a source whose alerts share a sound shares it here. */
    suspend fun <T> inOneRun(block: suspend () -> T): T = block()

    /** After the posts of a sweep: takes down what this source can tell is left over. */
    suspend fun trimStrays() {}

    /** The sweep is over, also when it was cancelled half way: what [prepare] found out for it no longer holds. */
    fun sweepEnded() {}

    /** The key of [n] if it is one of this source's alerts, else null (never a summary, never another source's). */
    fun owns(n: StatusBarNotification): String?
}

/** [ledger] swept only while [gate] says so (its module is on); every other call goes to [ledger]. */
class GatedLedger(
    private val ledger: AlertLedger,
    private val gate: suspend () -> Boolean,
) : AlertLedger by ledger {
    override suspend fun enabled(): Boolean = gate()
}
