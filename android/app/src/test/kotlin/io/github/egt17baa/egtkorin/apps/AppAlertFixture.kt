// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.os.Bundle
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.After
import org.junit.Before
import org.robolectric.RuntimeEnvironment
import java.io.IOException

/** Ends the counts that an earlier test of the whole app left pending: they would act on the alerts of this one. */
internal fun stopRecounts() =
    runBlocking {
        AppAlerts.background.coroutineContext.job.children
            .toList()
            .forEach { it.cancelAndJoin() }
    }

/**
 * The app alerts over a phone whose list of notifications ([shade]), stored marks ([results]) and private files
 * ([disk]) fail as the real ones can. What looks again a moment later runs in [later], when the test lets time pass.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal abstract class AppAlertFixture {
    protected val context: Context = RuntimeEnvironment.getApplication()
    protected val manager: NotificationManager = context.getSystemService(NotificationManager::class.java)
    protected val shade = Shade(AppAlerts.managerPort(context))
    protected val results = FakeResults()
    protected val trusted = FakeTrusted()
    protected val later = TestScope()
    protected var nowMs = 1_000_000L

    /** No mark is stored: the database takes no write. */
    protected val unmarked =
        object : AppScanDao by results {
            override suspend fun setAlerted(
                packageName: String,
                kind: String?,
            ): Unit = throw IOException("disk full")
        }

    protected class Process(
        val alerts: AppAlerts,
        val sweeper: AlertSweeper,
    )

    private lateinit var realBackground: CoroutineScope

    @Before
    fun prepare() {
        stopRecounts()
        forgetMemory()
        realBackground = AppAlerts.background
        AppAlerts.background = later
        AppAlerts(context, shade).createChannel()
    }

    @After
    fun forget() {
        AppAlerts.background = realBackground
        forgetMemory()
    }

    private fun forgetMemory() {
        AppAlertTags.MEMORY.forget()
        PendingAlerts.MEMORY.forget()
        AppAlerts.forget()
    }

    /** A new process: new objects over what is on disk; what was only in memory is gone. */
    protected fun process(
        disk: Context = context,
        rows: AppScanDao = results,
        port: AlertPort = shade,
    ): Process {
        forgetMemory()
        val alerts = AppAlerts(disk, port, later) { nowMs }
        return Process(alerts, AlertSweeper(listOf(AppAlertLedger(rows, trusted, alerts)), port, alerts::canPost))
    }

    protected fun letTimePass() = later.advanceUntilIdle()

    /** The alerts really up, whatever [shade] lists. */
    protected fun alerts(): List<StatusBarNotification> =
        shade.real
            .active()
            .filter { it.id == AppAlerts.ID_BASE }
            .sortedBy { it.postTime }

    protected fun summary(): String? =
        shade.real
            .active()
            .firstOrNull { it.id == AppAlerts.SUMMARY_ID }
            ?.notification
            ?.extras
            ?.getCharSequence(Notification.EXTRA_TITLE)
            ?.toString()

    protected fun summaryOf(count: Int) = "EgtKorin alerts about apps: $count"

    protected fun store(vararg rows: AppScanResultEntity) = rows.forEach { results.rows[it.packageName] = it }

    protected fun malware(
        name: String,
        mark: String? = null,
    ) = row(name, AppVerdict.KNOWN_MALWARE, mark)

    protected fun high(
        name: String,
        mark: String? = null,
    ) = row(name, AppVerdict.HIGH, mark)

    private fun row(
        name: String,
        verdict: AppVerdict,
        mark: String?,
    ) = AppScanResultEntity(
        packageName = name,
        label = name,
        versionName = "1",
        versionCode = 1,
        lastUpdateTime = 1,
        pathsKey = "/data/app/$name/base.apk",
        files = listOf(ScannedFile("a", "a".repeat(64), verdict == AppVerdict.KNOWN_MALWARE, null)),
        system = false,
        fullAnalysis = true,
        status = ScanStatus.COMPLETE,
        failure = null,
        verdict = verdict,
        reasons = listOf("SMS"),
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = "sig-1",
        hashesListAtUnix = 100,
        scannedAtMs = 1,
    ).copy(alertedKind = mark)

    /** An alert of an earlier version for the app [name], posted as [token]. */
    protected fun postOld(
        name: String,
        token: String,
    ) {
        val old = Notification.Builder(context, AppAlerts.CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
        old.addExtras(Bundle().apply { putString(POST_ID, token) })
        manager.notify(name, AppAlerts.ID_BASE, old.build())
    }

    protected fun postIdOf(alert: StatusBarNotification): String? = alert.notification.extras.getString(POST_ID)

    /** The list of notifications, with the delays and the limit of the real one. */
    protected class Shade(
        val real: AlertPort,
    ) : AlertPort {
        /** Every alert posted, summaries apart: its tag and whether it sounds. */
        val posts = mutableListOf<Pair<String, Boolean>>()

        /** How often the list was read. */
        var reads = 0

        /** More notifications than these are dropped, without a word. */
        var limit = Int.MAX_VALUE

        /** What is posted is not listed yet. */
        var postsUnlisted = false

        /** What is cancelled is still listed. */
        var cancelsUnlisted = false
        private val unlisted = mutableSetOf<String?>()
        private val stale = mutableListOf<StatusBarNotification>()

        val sounded: Int get() = posts.count { it.second }

        /** The list says what is up again. */
        fun catchUp() {
            postsUnlisted = false
            cancelsUnlisted = false
            unlisted.clear()
            stale.clear()
        }

        override fun notify(
            tag: String?,
            id: Int,
            notification: Notification,
        ) {
            if (id == AppAlerts.ID_BASE) {
                posts += tag!! to (notification.groupAlertBehavior != Notification.GROUP_ALERT_SUMMARY)
                val up = real.active().filter { it.id == AppAlerts.ID_BASE }
                if (up.size >= limit && up.none { it.tag == tag }) return
                if (postsUnlisted) unlisted += tag
            }
            real.notify(tag, id, notification)
        }

        override fun cancel(
            tag: String?,
            id: Int,
        ) {
            if (cancelsUnlisted) stale += real.active().filter { it.tag == tag && it.id == id }
            real.cancel(tag, id)
        }

        override fun active(): List<StatusBarNotification> {
            reads++
            val up = real.active()
            val old = stale.filter { s -> up.none { it.key == s.key } }
            return up.filter { it.tag == null || it.tag !in unlisted } + old
        }
    }

    /** Private files that can be read and take no write. */
    protected class FullDisk(
        base: Context,
    ) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this

        override fun getSharedPreferences(
            name: String,
            mode: Int,
        ): SharedPreferences {
            val prefs = super.getSharedPreferences(name, mode)
            return object : SharedPreferences by prefs {
                override fun edit(): SharedPreferences.Editor = Refused(prefs.edit())
            }
        }

        private class Refused(
            editor: SharedPreferences.Editor,
        ) : SharedPreferences.Editor by editor {
            override fun putString(
                key: String?,
                value: String?,
            ): SharedPreferences.Editor = this

            override fun remove(key: String?): SharedPreferences.Editor = this

            override fun commit() = false
        }
    }

    protected companion object {
        const val APP = "org.fixture.fox"
        const val OTHER = "org.fixture.owl"
        const val THIRD = "org.fixture.elk"
        const val POST_ID = "io.github.egt17baa.egtkorin.alert_post"
    }
}
