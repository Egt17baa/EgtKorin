// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.os.Looper
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * What an app that can read notifications gets from an app alert and from the group's summary: that EgtKorin has
 * something to say of an app, and nothing else (Robolectric, API 35, English texts). The whole notification is walked,
 * intents included: whoever holds a `PendingIntent` can send it and be handed the intent it carried.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class AppAlertNeutralTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val port = AppAlerts.managerPort(context)
    private val results = FakeResults()
    private val trusted = FakeTrusted()

    private val later = TestScope()
    private val realBackground = AppAlerts.background

    private class Process(
        val alerts: AppAlerts,
        val sweeper: AlertSweeper,
    )

    /** A new process: new objects over what is on disk; what was only in memory is gone. */
    private fun process(
        over: Context = context,
        port: AlertPort = this.port,
    ): Process {
        forgetMemory()
        val alerts = AppAlerts(over, port, later)
        val ledger = AppAlertLedger(results, trusted, alerts)
        return Process(alerts, AlertSweeper(listOf(ledger), port, alerts::canPost))
    }

    @Before
    fun channel() {
        stopRecounts()
        forgetMemory()
        AppAlerts.background = later
        AppAlerts(context, port).createChannel()
    }

    @After
    fun background() {
        AppAlerts.background = realBackground
        forgetMemory()
    }

    private fun forgetMemory() {
        AppAlertTags.MEMORY.forget()
        PendingAlerts.MEMORY.forget()
        AppAlerts.forget()
    }

    // ---- what is inside ----

    @Test
    fun no_part_of_an_alert_names_the_app_the_reason_or_the_kind() {
        val alerts = process().alerts
        for (row in listOf(malware(APP), high(OTHER), high(THIRD))) alerts.publish(row, false)

        val all = port.active()
        assertEquals("three alerts and their summary", 4, all.size)
        for (posted in all) {
            val inside = walk(posted)
            assertTrue("the walk reaches the intents", inside.keys.any { it.startsWith("contentIntent.") })
            for ((path, value) in inside) {
                val told = TELLING.filter { value.contains(it, ignoreCase = true) }
                assertTrue("$path = $value tells $told", told.isEmpty())
            }
        }
    }

    @Test
    fun the_alerts_of_every_kind_are_equal() {
        val seen =
            listOf(malware(APP), high(APP)).map { row ->
                port.active().forEach { manager.cancel(it.tag, it.id) }
                process().alerts.publish(row, false)
                masked(walk(alerts().single()))
            }

        assertEquals(seen[0], seen[1])
    }

    @Test
    fun the_alerts_of_every_kind_sound_alike_in_a_run_and_in_a_sweep() =
        runTest {
            val orders = listOf(listOf(::malware, ::high), listOf(::high, ::malware))
            val inRuns =
                orders.map { order ->
                    port.active().forEach { manager.cancel(it.tag, it.id) }
                    val alerts = process().alerts
                    alerts.batch {
                        alerts.publish(order[0](APP), false)
                        alerts.publish(order[1](OTHER), false)
                    }
                    alerts().map { masked(walk(it)).toString() }.sorted()
                }
            assertEquals(inRuns[0], inRuns[1])
            assertEquals("one of the run sounds", 1, sounding())

            val inSweeps =
                orders.map { order ->
                    port.active().forEach { manager.cancel(it.tag, it.id) }
                    results.rows.clear()
                    listOf(order[0](APP), order[1](OTHER)).forEach { results.rows[it.packageName] = it }
                    val swept = process()
                    swept.alerts.retire(APP)
                    swept.alerts.retire(OTHER)
                    assertEquals(2, swept.sweeper.sweep(SweepReason.APP_START))
                    alerts().map { masked(walk(it)).toString() }.sorted()
                }
            assertEquals(inSweeps[0], inSweeps[1])
            assertEquals("one of the sweep sounds", 1, sounding())
        }

    @Test
    fun an_alert_and_its_summary_say_the_neutral_texts() {
        val alerts = process().alerts
        alerts.publish(malware(APP), false)
        alerts.publish(high(OTHER), false)

        for (alert in alerts()) {
            assertEquals("EgtKorin alert about an app", alert.text(Notification.EXTRA_TITLE))
            assertEquals("Open EgtKorin to see the details.", alert.text(Notification.EXTRA_TEXT))
            assertEquals(listOf("View details"), alert.notification.actions.map { it.title.toString() })
        }
        val summary = checkNotNull(summary())
        assertEquals("EgtKorin alerts about apps: 2", summary.text(Notification.EXTRA_TITLE))
        assertEquals("Open EgtKorin to see the details.", summary.text(Notification.EXTRA_TEXT))
    }

    @Test
    fun the_tag_is_a_random_identifier_of_128_bits_or_more_for_each_app() {
        process().alerts.apply {
            publish(malware(APP), false)
            publish(malware(OTHER), false)
        }
        val first = alerts().map { it.tag }
        assertEquals(2, first.toSet().size)
        first.forEach { assertTrue(it, Regex("[0-9a-f]{32,}").matches(it)) }

        process().alerts.apply {
            retire(APP)
            retire(OTHER)
            publish(malware(APP), false)
        }
        assertFalse("not derived from the package", alerts().single().tag in first)
    }

    @Test
    fun the_summary_counts_the_active_alerts_of_every_kind() {
        val alerts = process().alerts
        alerts.publish(malware(APP), false)
        assertNull(summary())
        alerts.publish(high(OTHER), false)
        alerts.publish(malware(THIRD), false)
        assertEquals("EgtKorin alerts about apps: 3", summary()!!.text(Notification.EXTRA_TITLE))

        dismiss(alerts().first())
        assertEquals("EgtKorin alerts about apps: 2", summary()!!.text(Notification.EXTRA_TITLE))
        dismiss(alerts().first())
        assertNull("one alert has no summary", summary())
    }

    // ---- what a new process still knows ----

    @Test
    fun a_new_process_repeats_no_alert_and_takes_down_what_is_no_longer_merited() =
        runTest {
            for (row in listOf(malware(APP), high(OTHER), high(THIRD))) results.rows[row.packageName] = row
            assertEquals(3, process().sweeper.sweep(SweepReason.APP_START))
            val before = alerts().map { it.tag }.toSet()

            assertEquals("nothing again", 0, process().sweeper.sweep(SweepReason.APP_START))
            assertEquals(before, alerts().map { it.tag }.toSet())

            // One is removed, one trusted and one cured, each found by another process.
            results.rows.remove(APP)
            process().sweeper.sweep(SweepReason.APP_START)
            assertEquals("removed", 2, alerts().size)
            trusted.rows[OTHER] = TrustedAppEntity(OTHER, "sig-1", 1)
            process().sweeper.sweep(SweepReason.APP_START)
            assertEquals("trusted", 1, alerts().size)
            val cured = results.rows.getValue(THIRD).copy(verdict = AppVerdict.LOW, reasons = emptyList())
            results.rows[THIRD] = cured
            process().alerts.publish(cured, false)
            assertTrue("cured", alerts().isEmpty())
        }

    // ---- alerts an earlier version left ----

    @Test
    fun an_alert_of_an_earlier_version_is_replaced_once_in_silence() =
        runTest {
            results.rows[APP] = malware(APP).copy(alertedKind = "KNOWN_MALWARE")
            results.rows[OTHER] = high(OTHER).copy(alertedKind = "HIGH_RISK")
            postOld(APP, "KNOWN_MALWARE", null)
            postOld(OTHER, "HIGH_RISK", "app_alerts_high")
            val old = Notification.Builder(context, AppAlerts.CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
            manager.notify(null, AppAlerts.SUMMARY_ID, old.setContentTitle("2 apps with high risk").build())

            process().sweeper.sweep(SweepReason.APP_START)

            val now = alerts()
            assertEquals(2, now.size)
            assertEquals("one kind is as the other", masked(walk(now[0])), masked(walk(now[1])))
            assertEquals("silent", 0, sounding())
            for (posted in port.active()) {
                for ((path, value) in walk(posted)) {
                    val told = TELLING.filter { value.contains(it, ignoreCase = true) }
                    assertTrue("$path = $value tells $told", told.isEmpty())
                }
            }
            process().sweeper.sweep(SweepReason.APP_START)
            assertEquals("once", now.map { it.tag }.toSet(), alerts().map { it.tag }.toSet())
            process().alerts.retire(APP)
            assertEquals("still taken down with its app", 1, alerts().size)
        }

    // ---- a store that cannot be used ----

    @Test
    fun with_an_unreadable_store_the_alert_is_posted_neutral_and_not_repeated() =
        runTest {
            val broken = BrokenStore(context)
            results.rows[APP] = malware(APP)
            results.rows[OTHER] = high(OTHER)

            assertEquals(2, process(broken).sweeper.sweep(SweepReason.APP_START))

            assertEquals(2, alerts().size)
            for ((path, value) in alerts().flatMap { walk(it).entries }) {
                assertTrue("$path = $value", TELLING.none { value.contains(it, ignoreCase = true) })
            }
            val first = alerts().map { it.tag }.toSet()
            repeat(3) { assertEquals(0, process(broken).sweeper.sweep(SweepReason.APP_START)) }
            assertEquals("up and never repeated", first, alerts().map { it.tag }.toSet())

            // Which alert is whose is lost, but not how many apps still merit one.
            results.rows.remove(APP)
            process(broken).sweeper.sweep(SweepReason.APP_START)
            assertEquals(1, alerts().size)
            results.rows.remove(OTHER)
            process(broken).sweeper.sweep(SweepReason.APP_START)
            assertTrue(alerts().isEmpty())
        }

    @Test
    fun with_an_unreadable_store_the_same_process_still_knows_its_alerts() {
        val alerts = process(BrokenStore(context)).alerts
        assertEquals(Published.POSTED, alerts.publish(malware(APP), false))
        assertEquals(Published.POSTED, alerts.publish(malware(OTHER), false))
        val kept = alerts().map { it.tag }

        assertEquals("up already", Published.POSTED, alerts.publish(malware(APP), false))
        assertEquals(kept, alerts().map { it.tag })
        alerts.retire(APP)
        assertEquals(1, alerts().size)
    }

    @Test
    fun with_an_unreadable_store_an_alert_android_never_lists_stops_sounding() {
        val unlisted =
            object : AlertPort by port {
                override fun active(): List<StatusBarNotification> = emptyList()
            }
        val alerts = process(BrokenStore(context), unlisted).alerts
        var sounded = 0
        repeat(8) {
            alerts().forEach { manager.cancel(it.tag, it.id) }
            alerts.publish(malware(APP), false)
            sounded += sounding()
        }
        assertEquals("the first and three more", 4, sounded)
    }

    // ---- helpers ----

    private fun alerts(): List<StatusBarNotification> = port.active().filter { it.id == AppAlerts.ID_BASE }

    private fun summary() = port.active().firstOrNull { it.id == AppAlerts.SUMMARY_ID }

    private fun sounding() = alerts().count { it.notification.groupAlertBehavior != Notification.GROUP_ALERT_SUMMARY }

    /** The user swipes [alert] away: Android takes it down and sends its delete intent. */
    private fun dismiss(alert: StatusBarNotification) {
        manager.cancel(alert.tag, alert.id)
        val intent = shadowOf(alert.notification.deleteIntent).savedIntent
        AppAlertSeenReceiver().onReceive(context, intent)
        shadowOf(Looper.getMainLooper()).idle()
        later.advanceUntilIdle()
    }

    private fun StatusBarNotification.text(key: String) = notification.extras.getCharSequence(key)?.toString()

    /** An alert of an earlier version. */
    private fun postOld(
        name: String,
        kind: String,
        group: String?,
    ) {
        val old =
            Notification
                .Builder(context, AppAlerts.CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("$LABEL $kind")
                .setGroup(group)
                .addExtras(
                    Bundle().apply { putString("io.github.egt17baa.egtkorin.alert_post", "$kind:0123456789abcdef:x") },
                )
        manager.notify(name, AppAlerts.ID_BASE, old.build())
    }

    private fun malware(name: String) = row(name, AppVerdict.KNOWN_MALWARE, emptyList())

    private fun high(name: String) = row(name, AppVerdict.HIGH, listOf("SMS", "OVERLAY"))

    private fun row(
        name: String,
        verdict: AppVerdict,
        reasons: List<String>,
    ) = AppScanResultEntity(
        packageName = name,
        label = "$LABEL $name",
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
        reasons = reasons,
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = "sig-1",
        hashesListAtUnix = 100,
        scannedAtMs = 1,
    )

    // ---- the walk ----

    /** Everything in [posted], as path to text: its fields, extras, actions, intents and public version. */
    private fun walk(posted: StatusBarNotification): Map<String, String> {
        val out = sortedMapOf<String, String>()
        out["sbn.tag"] = "${posted.tag}"
        out["sbn.id"] = "${posted.id}"
        out["sbn.key"] = "${posted.key}"
        out["sbn.groupKey"] = "${posted.groupKey}"
        walk("", posted.notification, out)
        return out
    }

    private fun walk(
        path: String,
        n: Notification,
        out: MutableMap<String, String>,
    ) {
        // Every field, hidden ones included: a field a later Android adds is walked too.
        for (field in Notification::class.java.declaredFields) {
            if (java.lang.reflect.Modifier
                    .isStatic(field.modifiers)
            ) {
                continue
            }
            field.isAccessible = true
            walkValue("$path${field.name}", field.get(n), out)
        }
    }

    @Suppress("DEPRECATION") // Bundle.get: the type of each extra is not known.
    private fun walkValue(
        path: String,
        value: Any?,
        out: MutableMap<String, String>,
    ) {
        when (value) {
            null -> Unit

            // EgtKorin's own, added by the system to every notification of the app.
            is ApplicationInfo -> out[path] = value.packageName

            is Bundle -> value.keySet().forEach { walkValue("$path.$it", value.get(it), out) }

            is PendingIntent -> walkIntent(path, shadowOf(value).savedIntent, out)

            is Intent -> walkIntent(path, value, out)

            is Notification -> walk("$path.", value, out)

            is Notification.Action -> walkAction(path, value, out)

            is Array<*> -> value.forEachIndexed { i, item -> walkValue("$path[$i]", item, out) }

            is Iterable<*> -> value.forEachIndexed { i, item -> walkValue("$path[$i]", item, out) }

            else -> out[path] = value.toString()
        }
    }

    private fun walkAction(
        path: String,
        action: Notification.Action,
        out: MutableMap<String, String>,
    ) {
        walkValue("$path.title", action.title, out)
        walkValue("$path.icon", action.getIcon(), out)
        walkValue("$path.extras", action.extras, out)
        walkValue("$path.inputs", action.remoteInputs, out)
        walkValue("$path.semantic", action.semanticAction, out)
        walkValue("$path.auth", action.isAuthenticationRequired, out)
        walkValue("$path.intent", action.actionIntent, out)
    }

    private fun walkIntent(
        path: String,
        intent: Intent,
        out: MutableMap<String, String>,
    ) {
        out["$path.uri"] = intent.toUri(Intent.URI_INTENT_SCHEME)
        walkValue("$path.clip", intent.clipData, out)
        walkValue("$path.extras", intent.extras, out)
    }

    /** [parts] without what may differ: the random identifiers and the time. */
    private fun masked(parts: Map<String, String>): Map<String, String> =
        parts
            // The time, and Robolectric's own object.
            .filterKeys { it.substringAfterLast('.') !in setOf("when", "creationTime", "__robo_data__") }
            .mapValues { (_, value) -> value.replace(Regex("[0-9a-f]{32,}"), "<random>") }

    /** A context whose stored preferences can be neither read nor written. */
    private class BrokenStore(
        base: Context,
    ) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this

        override fun getSharedPreferences(
            name: String,
            mode: Int,
        ): SharedPreferences = error("storage gone: $name")
    }

    private companion object {
        const val APP = "org.fixture.fox"
        const val OTHER = "org.fixture.owl"
        const val THIRD = "org.fixture.elk"
        const val LABEL = "Grey Heron"

        /** What none of its parts may hold: the app, why, and which kind of finding it is. */
        val TELLING =
            listOf(
                "org.fixture",
                LABEL,
                "malware",
                "HIGH_RISK",
                "high",
                "risk",
                "SMS",
                "top of other apps",
                "sample",
                "list",
            )
    }
}
