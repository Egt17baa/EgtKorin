// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Whether a read of «notifications allowed» ([now]) after [before] (null: the process's first read) sweeps: when they
 * became allowed, and on a first read that finds them allowed (what was stored meanwhile is posted at once, not a pass
 * later).
 */
internal fun sweepsOnPermissionRead(
    before: Boolean?,
    now: Boolean,
): Boolean = now && before != true

/** Why a sweep runs (spec Plan 5b §5.2 point 4). */
enum class SweepReason { APP_START, PASS_START, PERMISSION_GRANTED, MOVE_ENDED }

/**
 * The alert sweep (spec Plan 5b §5.2 points 4–6, §5.12): a verdict reaches the user even if the process died between
 * storing it and alerting, and what was found without the notification permission is posted once it is allowed.
 *
 * For each ledger that is [AlertLedger.enabled] (its module on), once it is ready ([AlertLedger.prepare]): every
 * pending retirement is carried out (cancel, then the mark becomes null); then, only if [canPost], every pending alert
 * is posted and its mark written (app alerts: they share their sound, whatever their kind; files' risk alerts:
 * grouped and silent, the rest with sound). Without permission nothing is posted and no mark is written. Last, every active notification a ledger [AlertLedger.owns]
 * whose key has no row is cancelled (an app removed while the process was dying), with what it can tell is left over
 * ([AlertLedger.trimStrays]); notifications no ledger owns are never touched. A dismissed
 * alert does not come back: dismissing it does not clear its mark.
 *
 * Every step is contained: a failure is logged and the sweep goes on; only cancellation passes, and a publish and its
 * mark run to the end once started. Sweeps, and the writes that share [exclusive] (the app scanner's write, publish and
 * mark), run one at a time, so a sweep never works from a mark that a write is changing.
 */
class AlertSweeper internal constructor(
    private val ledgers: List<AlertLedger>,
    private val port: AlertPort,
    private val canPost: () -> Boolean,
) {
    private val lock = Mutex()

    /** Sweeps every ledger; returns how many alerts it posted. Never throws but cancellation. */
    suspend fun sweep(reason: SweepReason): Int =
        exclusive {
            val permitted = contained(reason, "notification state", false) { canPost() }
            // A ledger whose module is off, or whose state cannot be read, is left as it is.
            val open = ledgers.filter { contained(reason, "ledger state", false) { it.enabled() } }
            try {
                val posted = open.sumOf { postPending(reason, it, permitted) }
                contained(reason, "orphan alerts", Unit) { cancelOrphans(open) }
                posted
            } finally {
                open.forEach { it.sweepEnded() }
            }
        }

    /** Carries out what is pending in [ledger]; returns how many alerts it posted. */
    private suspend fun postPending(
        reason: SweepReason,
        ledger: AlertLedger,
        permitted: Boolean,
    ): Int {
        contained(reason, "alerts without an owner", Unit) { ledger.prepare() }
        val entries = contained(reason, "pending rows", emptyList()) { ledger.pending() }
        if (entries.isEmpty()) return 0
        return ledger.inOneRun {
            // Retirements first, so a group's summary is counted from what stays.
            entries.sortedBy { it.action is AlertAction.Post }.count { entry ->
                contained(reason, "one alert", false) { carryOut(ledger, entry, permitted) }
            }
        }
    }

    /** Runs [block] alone with every sweep and every other [exclusive] block. */
    internal suspend fun <T> exclusive(block: suspend () -> T): T = lock.withLock { block() }

    /** True when [entry] was posted. */
    private suspend fun carryOut(
        ledger: AlertLedger,
        entry: LedgerEntry,
        permitted: Boolean,
    ): Boolean =
        when (val action = entry.action) {
            AlertAction.None -> {
                false
            }

            AlertAction.Retire -> {
                withContext(NonCancellable) {
                    if (ledger.publish(entry, quiet = true) == Published.RETIRED) ledger.mark(entry.key, null)
                }
                false
            }

            is AlertAction.Post -> {
                permitted &&
                    withContext(NonCancellable) {
                        val posted = ledger.publish(entry, quiet = entry.quietGroup) == Published.POSTED
                        if (posted) ledger.mark(entry.key, action.kind)
                        posted
                    }
            }
        }

    private suspend fun cancelOrphans(open: List<AlertLedger>) {
        val active = port.active()
        for (ledger in open) {
            ledger.trimStrays()
            val owned = active.mapNotNull { ledger.owns(it) }.toSet()
            if (owned.isEmpty()) continue
            val live = ledger.liveKeys()
            for (key in owned - live) {
                val orphan = LedgerEntry(key, AlertAction.Retire, quietGroup = false)
                withContext(NonCancellable) { ledger.publish(orphan, quiet = true) }
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // Contained: a sweep must never fail its caller (start-up, a pass).
    private inline fun <T> contained(
        reason: SweepReason,
        what: String,
        fallback: T,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("alert sweep ($reason): $what failed", e)
            fallback
        }
}
