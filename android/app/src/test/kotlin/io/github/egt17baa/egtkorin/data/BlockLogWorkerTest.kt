// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.Context
import android.os.Looper
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.TestWorkManager
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.util.concurrent.TimeUnit

/** The one WorkManager of the tests may be of another test's app: the worker is made for the app of this one. */
private class OfThisApp : WorkerFactory() {
    override fun createWorker(
        appContext: Context,
        workerClassName: String,
        workerParameters: WorkerParameters,
    ): ListenableWorker? =
        if (workerClassName == BlockLogWorker::class.java.name) {
            BlockLogWorker(RuntimeEnvironment.getApplication(), workerParameters)
        } else {
            null
        }
}

/** The block log is cleaned once a day whatever the filter, the network and the battery do. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BlockLogWorkerTest {
    private val app = RuntimeEnvironment.getApplication() as EgtKorinApplication
    private val work: WorkManager get() = WorkManager.getInstance(app)
    private val events get() = app.graph.db.blockEvents()

    @Before
    fun setUp() {
        TestWorkManager.ensure(app, OfThisApp())
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
    }

    private fun infos(): List<WorkInfo> = work.getWorkInfosForUniqueWork(BlockLogScheduler.PERIODIC).get()

    /** The one work, once [done] holds for it (the main looper runs `startWork`). */
    private fun awaitOne(done: (WorkInfo) -> Boolean): WorkInfo {
        val until = System.currentTimeMillis() + WAIT_MS
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            infos().singleOrNull()?.takeIf(done)?.let { return it }
            check(System.currentTimeMillis() < until) { "never got there: ${infos()}" }
            Thread.sleep(POLL_MS)
        }
    }

    /** It ran, and waits for its next day. */
    private fun awaitRun(): WorkInfo =
        awaitOne {
            it.state == WorkInfo.State.ENQUEUED && it.nextScheduleTimeMillis > System.currentTimeMillis() + HALF_DAY_MS
        }

    private fun assertDailyWithoutConditions(info: WorkInfo) {
        assertEquals(Constraints.NONE, info.constraints)
        assertEquals(DAY_MS, info.periodicityInfo?.repeatIntervalMillis)
        assertEquals(0L, info.initialDelayMillis)
    }

    @Test
    fun it_is_scheduled_once_a_day_without_conditions_and_only_once() {
        BlockLogScheduler.schedule(app)
        val first = awaitRun()
        assertDailyWithoutConditions(first)
        BlockLogScheduler.schedule(app)
        val again = infos().single()
        assertEquals(first.id, again.id)
        assertEquals("its day does not begin again", first.nextScheduleTimeMillis, again.nextScheduleTimeMillis)
        assertDailyWithoutConditions(again)
    }

    /** What an earlier version left scheduled stays the same work, with what this one asks for. */
    @Test
    fun an_update_of_the_app_keeps_the_one_there_is_with_what_is_asked_now() {
        val earlier =
            PeriodicWorkRequestBuilder<BlockLogWorker>(2, TimeUnit.DAYS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build())
                .build()
        work
            .enqueueUniquePeriodicWork(BlockLogScheduler.PERIODIC, ExistingPeriodicWorkPolicy.KEEP, earlier)
            .result
            .get()
        BlockLogScheduler.schedule(app)
        val now = awaitOne { it.constraints == Constraints.NONE }
        assertEquals(earlier.id, now.id)
        assertDailyWithoutConditions(now)
    }

    @Test
    fun the_start_of_the_app_schedules_it() {
        app.graph.startListsMaintenance()
        assertDailyWithoutConditions(awaitOne { true })
    }

    @Test
    fun it_deletes_what_is_past_seven_days_and_nothing_else_and_says_nothing_of_it() {
        val now = System.currentTimeMillis()
        val old = listOf(now - WEEK_MS - MINUTE_MS, now - 2 * WEEK_MS)
        val kept = listOf(now - WEEK_MS + 5 * MINUTE_MS, now - DAY_MS, now)
        runBlocking { events.insertAll((old + kept).map(::event)) }
        ShadowLog.clear()
        BlockLogScheduler.schedule(app)
        awaitRun()
        assertEquals(kept.sortedDescending(), runBlocking { events.recent(10).first() }.map { it.timeMs })
        val said = ShadowLog.getLogs().map { "${it.tag} ${it.msg}" }
        assertTrue("$said", said.none { it.startsWith("EgtKorin ") || DOMAIN in it })
    }

    private fun event(at: Long) =
        BlockEventEntity(
            timeMs = at,
            domain = DOMAIN,
            category = FilterCategory.PHISHING,
            appUid = null,
            appLabel = null,
        )

    private companion object {
        const val DOMAIN = "blocked.example"
        const val MINUTE_MS = 60_000L
        const val DAY_MS = 24 * 60 * MINUTE_MS
        const val HALF_DAY_MS = DAY_MS / 2
        const val WEEK_MS = 7 * DAY_MS
        const val WAIT_MS = 20_000L
        const val POLL_MS = 10L
    }
}
