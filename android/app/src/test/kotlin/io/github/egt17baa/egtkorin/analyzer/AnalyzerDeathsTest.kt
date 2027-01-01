// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Process
import android.system.OsConstants
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowActivityManager

/** What Android keeps of how a process ended, as the app reads it; not whether it keeps it of an isolated one. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AnalyzerDeathsTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val manager = shadowOf(context.getSystemService(ActivityManager::class.java))
    private val deaths = AndroidAnalyzerDeaths(context, waitMs = 20)

    private fun ended(
        reason: Int,
        status: Int = 0,
        at: Long = START + 5,
        process: String = "${context.packageName}:analyzer",
    ) = manager.addApplicationExitInfo(
        ShadowActivityManager.ApplicationExitInfoBuilder
            .newBuilder()
            .setProcessName(process)
            .setPid(Process.myPid())
            .setReason(reason)
            .setStatus(status)
            .setTimestamp(at)
            .build(),
    )

    private fun since() = runBlocking { deaths.since(START) }

    @Test
    fun only_the_end_of_this_call_counts() {
        assertEquals("nothing kept", AnalyzerDeath.UNKNOWN, since())
        ended(ApplicationExitInfo.REASON_LOW_MEMORY, at = START - 1)
        ended(ApplicationExitInfo.REASON_LOW_MEMORY, process = context.packageName)
        ended(ApplicationExitInfo.REASON_LOW_MEMORY, process = "${context.packageName}:other")
        assertEquals(AnalyzerDeath.UNKNOWN, since())
        ended(ApplicationExitInfo.REASON_LOW_MEMORY)
        assertEquals(AnalyzerDeath.KILLED, since())
    }

    @Test
    fun only_want_of_memory_and_a_kill_from_outside_are_not_the_files_fault() {
        val ends =
            listOf(
                Triple(ApplicationExitInfo.REASON_SIGNALED, OsConstants.SIGKILL, AnalyzerDeath.KILLED),
                Triple(ApplicationExitInfo.REASON_SIGNALED, OsConstants.SIGSEGV, AnalyzerDeath.OTHER),
                Triple(ApplicationExitInfo.REASON_CRASH_NATIVE, OsConstants.SIGABRT, AnalyzerDeath.OTHER),
                Triple(ApplicationExitInfo.REASON_CRASH, 0, AnalyzerDeath.OTHER),
                Triple(ApplicationExitInfo.REASON_UNKNOWN, 0, AnalyzerDeath.OTHER),
                Triple(ApplicationExitInfo.REASON_LOW_MEMORY, 0, AnalyzerDeath.KILLED),
            )
        for ((i, end) in ends.withIndex()) {
            ended(end.first, end.second, at = START + 10 + i)
            assertEquals("$end", end.third, since())
        }
    }

    private companion object {
        const val START = 1_000_000L
    }
}
