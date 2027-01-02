// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.delay

/** Who ended the analyzer when a call came out [AnalyzerOutcome.Died]. */
enum class AnalyzerDeath {
    /**
     * Android, for want of memory, or somebody with a `SIGKILL`: not the file's fault. The analyzer's own watchdog
     * kills that way too, but never before its client gave up ([AnalyzerOutcome.TimedOut]).
     */
    KILLED,

    /** The analyzer fell by itself: the file is not read again for it. */
    OTHER,

    /**
     * Android says nothing of that death, or only that there was one: whose fault it was is not known, so neither is
     * the file blamed nor the analyzer's own fall ruled out. It is read again less often than after [KILLED].
     */
    UNKNOWN,
}

/** Who ended an analyzer that died after [since]'s moment, by the wall clock. */
fun interface AnalyzerDeaths {
    suspend fun since(startMs: Long): AnalyzerDeath
}

/**
 * [AnalyzerDeaths] from what Android keeps of how each process of the app ended. It writes it down a moment after the
 * client knows of the death, so it is waited for, [waitMs] at most. Whether it keeps it of an isolated process depends
 * on Android: without it, or with one whose reason Android still does not know by then, [AnalyzerDeath.UNKNOWN]. An
 * end that Android or the user decided ([DECIDED]) is skipped: it may be of another analyzer that nobody needed any
 * more, and it is never the file's fault.
 */
class AndroidAnalyzerDeaths(
    private val context: Context,
    private val waitMs: Long = WAIT_MS,
) : AnalyzerDeaths {
    override suspend fun since(startMs: Long): AnalyzerDeath {
        var left = waitMs
        var end = endSince(startMs)
        while ((end == null || end.reason == ApplicationExitInfo.REASON_UNKNOWN) && left > 0) {
            delay(STEP_MS)
            left -= STEP_MS
            end = endSince(startMs)
        }
        return when {
            end == null || end.reason == ApplicationExitInfo.REASON_UNKNOWN -> AnalyzerDeath.UNKNOWN
            end.reason == ApplicationExitInfo.REASON_LOW_MEMORY -> AnalyzerDeath.KILLED
            end.reason != ApplicationExitInfo.REASON_SIGNALED -> AnalyzerDeath.OTHER
            end.status == OsConstants.SIGKILL -> AnalyzerDeath.KILLED
            else -> AnalyzerDeath.OTHER
        }
    }

    /** The last end of the analyzer's process since [startMs] that may be of a call. */
    @Suppress("TooGenericExceptionCaught") // Whatever fails, nothing is known of it.
    private fun endSince(startMs: Long): ApplicationExitInfo? =
        try {
            checkNotNull(context.getSystemService(ActivityManager::class.java))
                .getHistoricalProcessExitReasons(context.packageName, 0, 0)
                .filter { it.timestamp >= startMs && isAnalyzer(it.processName) && it.reason !in DECIDED }
                .maxByOrNull { it.timestamp }
        } catch (e: RuntimeException) {
            safeLog("analyzer: how it ended could not be read", e)
            null
        }

    private fun isAnalyzer(process: String?): Boolean {
        val name = context.packageName + PROCESS
        // An isolated process may carry the name of its service behind its own.
        return process == name || process?.startsWith("$name:") == true
    }

    private companion object {
        const val PROCESS = ":analyzer"
        const val WAIT_MS = 1_000L
        const val STEP_MS = 50L

        /** «Isolated not needed», the ordinary end of an analyzer, is [ApplicationExitInfo.REASON_OTHER]. */
        val DECIDED =
            setOf(
                ApplicationExitInfo.REASON_OTHER,
                ApplicationExitInfo.REASON_USER_REQUESTED,
                ApplicationExitInfo.REASON_USER_STOPPED,
                ApplicationExitInfo.REASON_DEPENDENCY_DIED,
                ApplicationExitInfo.REASON_FREEZER,
                ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE,
                ApplicationExitInfo.REASON_PACKAGE_UPDATED,
            )
    }
}
