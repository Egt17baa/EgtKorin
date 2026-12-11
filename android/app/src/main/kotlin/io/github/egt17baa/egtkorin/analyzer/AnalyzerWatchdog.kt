// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.Process
import android.os.SystemClock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * The isolated analyzer's last resort against a hang (spec Plan 5b §5.1 «Plazo doble», [B1]). A call still running
 * [limitMs] after it started kills the analyzer's own process. The limit is the budget plus the client's margin plus
 * [EXTRA_MS], so the client always gives up and unbinds first: unbinding is the first kill (and the one the spec wants
 * checked), the watchdog the last, and a hang is reported as `analyzer_timeout`, never as `analyzer_died`.
 *
 * [nowMs] and [kill] are injected for tests; in the service they are the monotonic clock and
 * `Process.killProcess(myPid())`. Deadlines are checked every [TICK_MS] by a daemon thread started on the first call,
 * so a kill is at most that late.
 */
class AnalyzerWatchdog(
    private val nowMs: () -> Long = SystemClock::elapsedRealtime,
    private val kill: () -> Unit = { Process.killProcess(Process.myPid()) },
    private val marginMs: Long = ANALYZER_MARGIN_MS,
) {
    private val deadlines = ConcurrentHashMap<Long, Long>()
    private val ids = AtomicLong()
    private val ticking = AtomicBoolean(false)

    /** How long a call of [budgetMs] may run before the process is killed. */
    fun limitMs(budgetMs: Long): Long = budgetMs + marginMs + EXTRA_MS

    /** Runs [call] under the watchdog: if it is still running after [limitMs] of [budgetMs], the process dies. */
    fun <T> watch(
        budgetMs: Long,
        call: () -> T,
    ): T {
        val id = arm(budgetMs)
        startTicking()
        try {
            return call()
        } finally {
            disarm(id)
        }
    }

    /** Starts watching one call; [disarm] ends it. */
    internal fun arm(budgetMs: Long): Long {
        val id = ids.incrementAndGet()
        deadlines[id] = nowMs() + limitMs(budgetMs)
        return id
    }

    internal fun disarm(id: Long) {
        deadlines.remove(id)
    }

    /** Kills the process if any watched call has reached its deadline. */
    internal fun check() {
        val now = nowMs()
        if (deadlines.values.any { now >= it }) kill()
    }

    private fun startTicking() {
        if (!ticking.compareAndSet(false, true)) return
        thread(isDaemon = true, name = "analyzer-watchdog") {
            while (true) {
                Thread.sleep(TICK_MS)
                check()
            }
        }
    }

    companion object {
        /** What the watchdog waits past the client's own limit (budget + margin). */
        const val EXTRA_MS = 15_000L

        /** How often the deadlines are checked. */
        const val TICK_MS = 1_000L
    }
}
