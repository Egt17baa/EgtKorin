// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.content.Context
import android.os.SystemClock
import io.github.egt17baa.egtkorin.filter.E2e
import kotlinx.coroutines.runBlocking
import org.junit.Assert.fail
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * The hang check of the isolated analyzer (spec Plan 5b §5.1 «Plazo doble», §5.13 «se cuelga»; Task 7, shared
 * with Task 27 [N11]): it runs one analyzer call that hangs (the caller makes it hang: in Task 7 the debug engine's
 * `egtkorin-test-hook-hang` entry) with a budget of [budgetMs], and measures what happened to the `:analyzer` process.
 *
 * - The call's outcome, which must be [AnalyzerOutcome.TimedOut] and never [AnalyzerOutcome.Died]: the client gives
 *   up at the budget plus [ANALYZER_MARGIN_MS] and unbinds.
 * - The `:analyzer` pid seen while the call ran, and when it was gone: it must be gone at most [GONE_LIMIT_MS] after
 *   the outcome. Unbinding is what kills it [B1].
 * - `killed_by`: `unbind` if the pid went before the watchdog's hour (the call's start plus [watchdogLimitMs]; the
 *   watchdog arms itself after the call reached the process, so its real hour is never earlier), `watchdog` if it went
 *   after it, `none` if it never went within the watch. Only `unbind` within [GONE_LIMIT_MS] passes; anything else
 *   fails with this data, for the director (the watchdog would then be the only kill).
 *
 * It reads the processes as the shell user (`ps -A -o PID,UID,NAME`), so it works on every image without root. It
 * requires that no `:analyzer` process exists when it starts (every other client of the analyzer released): a binding
 * that another client still holds would keep the process alive after this call's unbind.
 */
class AnalyzerHangProbe(
    private val context: Context,
    private val budgetMs: Long,
) {
    /** What one probe saw; times are `SystemClock.elapsedRealtime`. */
    data class Result(
        val outcome: AnalyzerOutcome?,
        val pid: Int?,
        val budgetMs: Long,
        val callStartMs: Long,
        val outcomeAtMs: Long?,
        val goneAtMs: Long?,
        val watchdogAtMs: Long,
    ) {
        /** `unbind`, `watchdog` or `none` (see [AnalyzerHangProbe]). */
        val killedBy: String
            get() =
                when {
                    goneAtMs == null -> "none"
                    goneAtMs < watchdogAtMs -> "unbind"
                    else -> "watchdog"
                }

        /** How long after the outcome the pid was gone; null if either never happened. */
        val goneAfterOutcomeMs: Long?
            get() = if (goneAtMs == null || outcomeAtMs == null) null else goneAtMs - outcomeAtMs

        /** Whether this is the expected hang: TimedOut, a pid seen, gone by unbind within [GONE_LIMIT_MS]. */
        val passed: Boolean
            get() {
                val gone = goneAfterOutcomeMs
                return outcome == AnalyzerOutcome.TimedOut && pid != null && gone != null && gone <= GONE_LIMIT_MS &&
                    killedBy == "unbind"
            }

        /**
         * One log line with every measure (the `killed_by=` field is what CI and the director read). Task 7 m4: both
         * times are logged, from the call's start: when the pid was gone (`goneAfterCallMs`) and the earliest hour of
         * the watchdog (`watchdogAfterMs`, the call's start plus its limit). The watchdog arms itself only once the
         * call reached the process, so its real hour is that or later: `unbind` (gone before it) is never a watchdog
         * kill, and a pid gone after it is labelled `watchdog` even if the unbind killed it late (failing either way).
         */
        fun line(): String =
            "outcome=${outcome?.let { it::class.simpleName } ?: "none"} pid=${pid ?: "never seen"} " +
                "budgetMs=$budgetMs " +
                "outcomeAfterMs=${outcomeAtMs?.minus(callStartMs) ?: "none"} " +
                "goneAfterOutcomeMs=${goneAfterOutcomeMs ?: "none"} " +
                "goneAfterCallMs=${goneAtMs?.minus(callStartMs) ?: "none"} " +
                "watchdogAfterMs=${watchdogAtMs - callStartMs} killed_by=$killedBy"
    }

    /** How long the watchdog lets a call of [budgetMs] run (AnalyzerWatchdog.limitMs with the client's margin). */
    val watchdogLimitMs: Long = budgetMs + ANALYZER_MARGIN_MS + AnalyzerWatchdog.EXTRA_MS

    /** Runs [call] (one analyzer call with the budget it is given) on a thread of its own and measures the process. */
    fun run(call: suspend (budgetMs: Long) -> AnalyzerOutcome): Result {
        awaitNoAnalyzer()
        val outcome = AtomicReference<AnalyzerOutcome?>(null)
        val done = CountDownLatch(1)
        val callStartMs = SystemClock.elapsedRealtime()
        thread(isDaemon = true, name = "analyzer-hang-probe") {
            try {
                outcome.set(runBlocking { call(budgetMs) })
            } finally {
                done.countDown()
            }
        }
        val watchdogAtMs = callStartMs + watchdogLimitMs
        // Past the watchdog's hour, the call must have ended either way (the process is dead, so is the binder).
        val callDeadline = watchdogAtMs + AnalyzerWatchdog.TICK_MS + WATCH_SLACK_MS
        var pid: Int? = null
        while (!done.await(POLL_MS, TimeUnit.MILLISECONDS) && SystemClock.elapsedRealtime() < callDeadline) {
            if (pid == null) pid = analyzerProcesses(context).firstOrNull()?.pid
        }
        val ended = done.count == 0L
        val outcomeAtMs = if (ended) SystemClock.elapsedRealtime() else null
        // Watched until gone, at least to the limit after the outcome and past the watchdog's hour, so that a
        // process unbinding did not kill is still told apart from one nothing killed.
        val watchUntil = maxOf((outcomeAtMs ?: callDeadline) + GONE_LIMIT_MS, callDeadline)
        var goneAtMs: Long? = null
        val seen = pid
        if (seen != null) {
            while (SystemClock.elapsedRealtime() < watchUntil) {
                if (analyzerProcesses(context).none { it.pid == seen }) {
                    goneAtMs = SystemClock.elapsedRealtime()
                    break
                }
                SystemClock.sleep(POLL_MS)
            }
        }
        return Result(outcome.get(), pid, budgetMs, callStartMs, outcomeAtMs, goneAtMs, watchdogAtMs)
    }

    /** Fails unless no `:analyzer` process exists within [NO_ANALYZER_TIMEOUT_MS]. */
    private fun awaitNoAnalyzer() {
        val deadline = SystemClock.elapsedRealtime() + NO_ANALYZER_TIMEOUT_MS
        while (analyzerProcesses(context).isNotEmpty()) {
            if (SystemClock.elapsedRealtime() > deadline) {
                fail("an :analyzer process is still alive before the hang probe: ${analyzerProcesses(context)}")
            }
            SystemClock.sleep(POLL_MS)
        }
    }

    /** One process of the app's `:analyzer`, as `ps` shows it. */
    data class AnalyzerProcess(
        val pid: Int,
        val uid: Int,
    )

    companion object {
        /** The pid must be gone at most this long after TimedOut (the brief: ≤ 5 s). */
        const val GONE_LIMIT_MS = 5_000L
        const val POLL_MS = 100L
        const val NO_ANALYZER_TIMEOUT_MS = 10_000L
        const val WATCH_SLACK_MS = 5_000L

        /**
         * The live `:analyzer` processes of [context]'s app (`ps -A -o PID,UID,NAME` as the shell user). A line of
         * that process whose pid or uid is not a number fails the test with the line: never read as "no process".
         */
        fun analyzerProcesses(context: Context): List<AnalyzerProcess> {
            val ps = E2e.shell("ps -A -o PID,UID,NAME")
            return readPs(context.packageName, ps)
        }

        /** The `:analyzer` rows of a `ps -A -o PID,UID,NAME` output; pure (`AnalyzerProcessNameTest`). */
        fun readPs(
            packageName: String,
            ps: String,
        ): List<AnalyzerProcess> =
            ps
                .lineSequence()
                .map { it.trim().split(Regex("\\s+")) }
                .filter { it.size == PS_COLUMNS && isAnalyzer(packageName, it[2]) }
                .map { cols ->
                    val pid = cols[0].toIntOrNull()
                    val uid = cols[1].toIntOrNull()
                    if (pid == null || uid == null) fail("ps line of ${cols[2]} not understood: $cols")
                    AnalyzerProcess(checkNotNull(pid), checkNotNull(uid))
                }.toList()

        /**
         * Whether a process name is the app's `:analyzer`: `<package>:analyzer`, or, for the isolated process on
         * Android 14+, `<package>:analyzer:<service class>` (push run 48739766636 on API 34, 37.0 and 37.2:
         * `…:analyzer:….analyzer.FileAnalyzerService`; the exact name alone never matched there).
         */
        fun isAnalyzer(
            packageName: String,
            name: String,
        ): Boolean = name == "$packageName:analyzer" || name.startsWith("$packageName:analyzer:")

        private const val PS_COLUMNS = 3
    }
}
