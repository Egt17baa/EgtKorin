// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Process
import android.system.OsConstants
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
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
                Triple(ApplicationExitInfo.REASON_LOW_MEMORY, 0, AnalyzerDeath.KILLED),
            )
        for ((i, end) in ends.withIndex()) {
            ended(end.first, end.second, at = START + 10 + i)
            assertEquals("$end", end.third, since())
        }
    }

    /** Android ends an analyzer that nobody needs, or the app itself, while the one of the call goes on or falls. */
    @Test
    fun an_end_that_android_or_the_user_decided_says_nothing_of_the_call() {
        val decided =
            listOf(
                ApplicationExitInfo.REASON_OTHER,
                ApplicationExitInfo.REASON_USER_REQUESTED,
                ApplicationExitInfo.REASON_USER_STOPPED,
                ApplicationExitInfo.REASON_DEPENDENCY_DIED,
                ApplicationExitInfo.REASON_FREEZER,
                ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE,
                ApplicationExitInfo.REASON_PACKAGE_UPDATED,
            )
        for (reason in decided) {
            ended(reason)
            assertEquals("only $reason", AnalyzerDeath.UNKNOWN, since())
        }
    }

    /** The end of the call comes before or after the one that is not its own: it is the one told. */
    @Test
    fun the_end_of_the_call_is_told_whatever_else_ended() {
        val kill = ApplicationExitInfo.REASON_SIGNALED to OsConstants.SIGKILL
        val fall = ApplicationExitInfo.REASON_CRASH_NATIVE to OsConstants.SIGABRT
        var at = START
        for ((end, told) in listOf(kill to AnalyzerDeath.KILLED, fall to AnalyzerDeath.OTHER)) {
            ended(ApplicationExitInfo.REASON_OTHER, at = ++at)
            ended(end.first, end.second, at = ++at)
            assertEquals("after it", told, since())
            ended(ApplicationExitInfo.REASON_OTHER, at = ++at)
            assertEquals("before it", told, since())
        }
    }

    /** Android writes the end of the call a moment after the other one: it is waited for. */
    @Test
    fun the_end_of_the_call_is_waited_for_past_one_that_is_not_its_own() =
        runBlocking {
            ended(ApplicationExitInfo.REASON_OTHER)
            val told = async { AndroidAnalyzerDeaths(context, waitMs = 30_000).since(START) }
            delay(200)
            ended(ApplicationExitInfo.REASON_SIGNALED, OsConstants.SIGKILL, at = START + 6)
            assertEquals(AnalyzerDeath.KILLED, told.await())
        }

    /** Android may keep an end without its reason for good, even of a kill from outside: nothing is known of it. */
    @Test
    fun an_end_whose_reason_android_does_not_know_is_not_the_files_fault() {
        ended(ApplicationExitInfo.REASON_UNKNOWN)
        assertEquals(AnalyzerDeath.UNKNOWN, since())
        ended(ApplicationExitInfo.REASON_OTHER, at = START + 6)
        assertEquals("with another one behind", AnalyzerDeath.UNKNOWN, since())
    }

    /** Android writes the end down first, and its reason a moment later: that reason is waited for. */
    @Test
    fun a_reason_that_comes_late_is_the_one_told() {
        val kill = ApplicationExitInfo.REASON_SIGNALED to OsConstants.SIGKILL
        val fall = ApplicationExitInfo.REASON_CRASH_NATIVE to OsConstants.SIGABRT
        var at = START
        for ((end, told) in listOf(kill to AnalyzerDeath.KILLED, fall to AnalyzerDeath.OTHER)) {
            val start = ++at
            ended(ApplicationExitInfo.REASON_UNKNOWN, at = ++at)
            val death =
                runBlocking {
                    val waiting = async { AndroidAnalyzerDeaths(context, waitMs = 30_000).since(start) }
                    delay(200)
                    ended(end.first, end.second, at = ++at)
                    waiting.await()
                }
            assertEquals("$end", told, death)
        }
    }

    private companion object {
        const val START = 1_000_000L
    }
}
