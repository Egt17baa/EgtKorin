// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.graphics.drawable.Icon
import android.os.Bundle
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.knownMatchSentence
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** The notification calls of [AppAlerts], a seam for the tests; the real one is [AppAlerts.managerPort]. */
internal interface AlertPort {
    fun notify(
        tag: String?,
        id: Int,
        notification: Notification,
    )

    fun cancel(
        tag: String?,
        id: Int,
    )

    fun active(): List<StatusBarNotification>
}

/**
 * The app alerts (spec Plan 5a §2.3 and §7 «Notificaciones», Task 12; Plan 5b §5.2): channel «Avisos de apps»
 * ([CHANNEL], high importance), one notification per app (tag = package, id [ID_BASE]). [publish] does what
 * [AlertPolicy.action] decides from the stored row: post what it merits and is not stored as published, cancel what is
 * stored and no longer merited, nothing otherwise; the caller stores the mark from what it returns.
 *
 * - Match with known malware: never grouped, never muted, actions «Desinstalar» and «Ver detalles».
 * - High risk: group [GROUP_HIGH]; inside one [batch] (one background run) only the first one sounds; from two
 *   active ones a silent count-only summary ([SUMMARY_ID]) is shown. Action «Ver detalles».
 * - Lock screen (CRY-009): private, with a public version that says only «EgtKorin» and [R.string.apps_alert_public].
 * - Without POST_NOTIFICATIONS (Android 13+), or with the channel turned off ([canPost] false), nothing is posted and
 *   [Published.NOT_PERMITTED] is returned: no mark is stored, so [AlertSweeper] posts it once it is allowed. Every
 *   call is contained: a failure is logged ([Published.NOTHING]) and the scan goes on.
 */
@Suppress("TooManyFunctions") // Small builders, one per notification part.
class AppAlerts internal constructor(
    context: Context,
    private val port: AlertPort,
    private val confirmScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    /**
     * `hashSources(listsStore.active())`: the installed hash list's generation and the sources its signed manifest
     * names, read when a known-match alert is built (Task 23b); named only for a match of that generation (M-4).
     */
    private val knownMatchSources: () -> HashSources = { HashSources() },
) : AppAlertSink {
    constructor(context: Context, knownMatchSources: () -> HashSources) :
        this(context, managerPort(context), knownMatchSources = knownMatchSources)

    private val ctx = context.applicationContext

    /**
     * «A high-risk alert already sounded in this run», on the thread of the run that [batch] started (null: no run).
     * It travels as a thread-context element of that run's coroutine, so it is set only while that coroutine runs.
     */
    private val runSounded = ThreadLocal<AtomicBoolean?>()
    private val channelReady = AtomicBoolean(false)

    /** Per package, the alert posted but not marked yet ([postOrConfirm]); on disk, so it outlives the process. */
    private val pending = PendingAlerts(context)

    /** Creates (or renames) the channel; Android keeps the user's own changes to it. */
    fun createChannel() {
        val name = ctx.getString(R.string.apps_alert_channel)
        val channel = NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_HIGH)
        channel.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        ctx.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        channelReady.set(true)
    }

    /** Whether an alert would be shown now: notifications allowed and the channel not turned off (Task 13's hint). */
    @Suppress("TooGenericExceptionCaught") // A notification state that cannot be read is "cannot post".
    fun canPost(): Boolean =
        try {
            val manager = ctx.getSystemService(NotificationManager::class.java)
            manager != null &&
                manager.areNotificationsEnabled() &&
                channelOn(manager)
        } catch (e: RuntimeException) {
            safeLog("app alert: notification state unreadable", e)
            false
        }

    /**
     * The channel is there and not turned off (rereview n3). One this object has not created yet is created first, as
     * [post] would; a channel still missing (its creation failed, or it was deleted) drops what is posted: false.
     */
    private fun channelOn(manager: NotificationManager): Boolean {
        if (manager.getNotificationChannel(CHANNEL) == null && !channelReady.get()) {
            contained("channel") { createChannel() }
        }
        val channel = manager.getNotificationChannel(CHANNEL)
        return channel != null && channel.importance != NotificationManager.IMPORTANCE_NONE
    }

    /**
     * Runs [block] as one background run (one `AppScanWorker` run, any mode): inside it only the first high-risk alert
     * sounds, the others are shown silent. A run is the coroutine that called [batch] and what it calls: a write made
     * by another coroutine meanwhile (a package event, from `AppGraph.background`) is outside the run and sounds.
     * Nested calls are one run. The run ends when the outermost [block] returns, throws or is cancelled. The run's
     * flag is carried on the thread, as a thread-context element of its coroutine, because the sink ([publish]) is
     * not suspending: it is called inline by the scanner, under `withContext` and its `Mutex`, on that coroutine.
     */
    suspend fun <T> batch(block: suspend () -> T): T {
        if (runSounded.get() != null) return block()
        return withContext(runSounded.asContextElement(AtomicBoolean(false))) { block() }
    }

    /** Cancels [packageName]'s alert (and the summary when fewer than two high-risk alerts are left). */
    fun cancel(packageName: String) {
        contained("cancel") { cancelNow(packageName) }
    }

    override fun publish(
        row: AppScanResultEntity,
        trusted: Boolean,
    ): Published = publish(row, trusted, quiet = false)

    /**
     * As [publish]; [quiet] (a sweep's risk alerts) shows a high-risk alert silently in its group, whatever the run.
     * A row whose action is none makes no notification call at all (a re-match of 300 rows is 300 pure calls).
     */
    override fun publish(
        row: AppScanResultEntity,
        trusted: Boolean,
        quiet: Boolean,
    ): Published {
        var done = Published.NOTHING
        contained("publish") {
            done =
                when (val action = AlertPolicy.action(row, trusted)) {
                    AlertAction.None -> {
                        Published.NOTHING
                    }

                    AlertAction.Retire -> {
                        cancelNow(row.packageName)
                        Published.RETIRED
                    }

                    is AlertAction.Post -> {
                        if (canPost()) {
                            postOrConfirm(row, AlertKind.valueOf(action.kind), quiet)
                        } else {
                            Published.NOT_PERMITTED
                        }
                    }
                }
        }
        return done
    }

    /**
     * POSTED only when the alert is among the active notifications (general audit A-I6): Android drops a notification
     * past its per-app limit without telling the caller, and a mark stored for an alert nobody saw would never be
     * posted again. Only the alert posted for this kind counts, by its [EXTRA_POST] token (review andc M3).
     *
     * The check on the scan's path never waits (review andc M4). The system may list an alert a moment after
     * `notify`: one not listed yet is kept in [pending], on disk, NOTHING is returned (no mark), and [confirmLater]
     * looks again off the scan's path (re-review andc N1). The user tapping or dismissing it confirms it too. The next
     * publish of the same kind (a sweep, a rescan, after a restart too) then:
     * - pending and confirmed, or listed now: POSTED, nothing posted again (a dismissed alert is not a dropped one);
     * - pending, neither: posted once more, silently ([post] `again`): it may have sounded already; a known-malware
     *   alert sounds again, at most [MAX_SOUNDING_REPOSTS] times (re-review andc m3);
     * - nothing pending, but this kind's alert is up (a mark lost to a restart): POSTED, nothing posted.
     * Every app alert only alerts once: posting it again while it is up never sounds. A record stands only for the
     * alert it was written for: a write that merits a new alert drops it first ([newAlertMerited]).
     */
    private fun postOrConfirm(
        row: AppScanResultEntity,
        kind: AlertKind,
        quiet: Boolean,
    ): Published {
        val name = row.packageName
        // Kind and evidence (re-review andc m2): an alert up, or confirmed, for older evidence stands for nothing new.
        val prefix = kind.name + TOKEN_SEPARATOR + AlertPolicy.evidence(row, kind) + TOKEN_SEPARATOR
        val waiting = pending.get(name)?.takeIf { it.token.startsWith(prefix) }
        val shown =
            if (waiting != null) waiting.confirmed || isLive(name, waiting.token) else liveOfKind(name, prefix)
        if (shown) {
            // Only this alert's record goes: one a concurrent post stored meanwhile stays (re-review andc m1).
            if (waiting != null) pending.settle(name, waiting.token) else pending.remove(name)
            return Published.POSTED
        }
        val token = prefix + UUID.randomUUID()
        // Posted again, never confirmed: silent, except a known-malware alert, which sounds a bounded number of times
        // (re-review andc m3, invariant 1): a gone one was most likely never seen. While up, it only alerts once.
        val sounds = waiting == null || (kind == AlertKind.KNOWN_MALWARE && waiting.repeats < MAX_SOUNDING_REPOSTS)
        val repeats = (waiting?.repeats ?: 0) + if (waiting != null && sounds) 1 else 0
        // Recorded before `notify` (re-review andc m4): an alert that went out is never without its record, whatever
        // fails or dies after it; one that did not go out is only posted again.
        pending.put(name, PendingAlert(token, confirmed = false, repeats = repeats))
        post(row, kind, quiet, token, again = !sounds)
        val live = listedNow(name, token)
        if (live) {
            pending.settle(name, token)
        } else {
            confirmLater(name, token)
            safeLog("app alert: not listed by the system yet, left pending")
        }
        return if (live) Published.POSTED else Published.NOTHING
    }

    /** Whether [token] is listed now; a list that cannot be read is «not yet» (the record stays pending). */
    private fun listedNow(
        packageName: String,
        token: String,
    ): Boolean {
        var listed = false
        contained("listed") { listed = isLive(packageName, token) }
        return listed
    }

    /** Looks for [token] again a few times, off the scan's path; listed, it is confirmed ([PendingAlerts.confirm]). */
    private fun confirmLater(
        packageName: String,
        token: String,
    ) {
        confirmScope.launch {
            for (wait in CONFIRM_DELAYS_MS) {
                delay(wait)
                var listed = false
                contained("confirm") { listed = isLive(packageName, token) }
                if (listed) {
                    contained("confirm") { pending.confirm(packageName, token) }
                    break
                }
            }
        }
    }

    private fun liveOfKind(
        packageName: String,
        prefix: String,
    ): Boolean =
        port.active().any {
            it.tag == packageName && it.id == ID_BASE && it.postToken()?.startsWith(prefix) == true
        }

    private fun isLive(
        packageName: String,
        token: String,
    ): Boolean = port.active().any { it.tag == packageName && it.id == ID_BASE && it.postToken() == token }

    /**
     * A write found a new alert merited for [packageName]: the record of an earlier alert (confirmed or not) is
     * dropped, so the publish of the new row posts this one, sounding, instead of taking it as shown. Without it, an
     * earlier alert of the same kind and evidence that was confirmed and is gone (the match left the list and came
     * back, or another install of the same APK) silenced the new one: an alert lost (invariant 1). Not contained:
     * throws when the record cannot be dropped, so the caller stores nothing. No notification call.
     */
    override fun newAlertMerited(packageName: String) = pending.drop(packageName)

    /** Before [packageName]'s row is deleted: cancels its alert. */
    override fun retire(packageName: String) = cancel(packageName)

    /** Cancels; a summary that cannot be counted afterwards is logged and does not undo the cancel. */
    private fun cancelNow(packageName: String) {
        pending.remove(packageName)
        port.cancel(packageName, ID_BASE)
        contained("summary") { updateSummary(packageName, nowHigh = false) }
    }

    private fun StatusBarNotification.isHighRisk(): Boolean = notification.group == GROUP_HIGH

    private fun StatusBarNotification.postToken(): String? = notification.extras?.getString(EXTRA_POST)

    /**
     * Posts [row]'s alert of [kind] with [token] ([EXTRA_POST]): its kind, evidence and a fresh id. The tap and
     * the delete intent carry the token, so that the user seeing it confirms it. [again]: an alert posted before and
     * never confirmed, posted once more silently (re-review andc N1).
     */
    private fun post(
        row: AppScanResultEntity,
        kind: AlertKind,
        quiet: Boolean,
        token: String,
        again: Boolean,
    ) {
        if (!channelReady.get()) contained("channel") { createChannel() }
        val name = row.packageName
        val label = AlertPolicy.label(row.label, name)
        val details = AppIntents.openDetails(ctx, name, token)
        val builder =
            base(details)
                .setAutoCancel(true)
                .setDeleteIntent(AppAlertSeenReceiver.deleteIntent(ctx, name, token))
        when (kind) {
            AlertKind.KNOWN_MALWARE -> {
                builder
                    .setContentTitle(ctx.getString(R.string.apps_alert_malware_title, label))
                    .body(malwareBody(row))
                // No «Desinstalar» here (Task 29, legal opinion C1): only the details screen offers it, after «Antes
                // de eliminar»; nothing is uninstalled from a notification.
            }

            AlertKind.HIGH_RISK -> {
                builder
                    .setContentTitle(ctx.getString(R.string.apps_alert_high_title, label))
                    .body(highBody(row))
                    .setGroup(GROUP_HIGH)
                // Inside a run only the first one sounds; the others are shown at once, silent. A sweep's: all silent.
                val sounded = runSounded.get()
                if (quiet || (sounded != null && !sounded.compareAndSet(false, true))) {
                    builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
                }
            }
        }
        if (again) {
            // Silent, as the support library's `setSilent` does it: a child that alerts through a summary that
            // never alerts. A known-malware alert, in no group, gets a group of its own for this.
            if (kind == AlertKind.KNOWN_MALWARE) builder.setGroup(GROUP_SILENT)
            builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        }
        builder.addAction(action(R.string.apps_alert_details, details))
        builder.addExtras(Bundle().apply { putString(EXTRA_POST, token) })
        port.notify(name, ID_BASE, builder.build())
        // Posted: a summary that cannot be counted is logged and does not make the alert count as not posted.
        contained("summary") { updateSummary(name, nowHigh = kind == AlertKind.HIGH_RISK) }
    }

    /**
     * The known-match sentence (with the installed hash list's sources, Task 23b) and, on a second line, the package
     * name as the system gives it (never through [AlertPolicy.label]): the label is the app author's text, the
     * package is what was analysed. A failed read of the sources is none known: the sentence without them.
     */
    private fun malwareBody(row: AppScanResultEntity): String =
        listOf(
            knownMatchSentence(
                ctx.resources,
                R.string.apps_known_malware_match,
                R.string.apps_known_malware_match_no_sources,
                // Review M-4: only the sources of the generation the match was made with.
                sourcesOrNone().forMatchAt(row.hashesListAtUnix),
            ),
            ctx.getString(R.string.apps_detail_package, row.packageName),
        ).joinToString("\n")

    @Suppress("TooGenericExceptionCaught") // Whatever the read throws, the alert is posted without the sources.
    private fun sourcesOrNone(): HashSources =
        try {
            knownMatchSources()
        } catch (e: Exception) {
            safeLog("app alert: hash list sources unreadable", e)
            HashSources()
        }

    /** The first two stored reasons, one per line; with none, «Riesgo alto». Never the word «malware». */
    private fun highBody(row: AppScanResultEntity): String =
        AlertPolicy
            .highReasons(row.reasons)
            .mapNotNull(::reasonText)
            .joinToString("\n") { ctx.getString(it) }
            .ifEmpty { ctx.getString(R.string.apps_risk_high) }

    /**
     * Posts or updates the count-only summary from two active high-risk alerts, and cancels it below two. [changed]
     * was just posted or cancelled: it is counted from [nowHigh], not from the list, which may not show it yet. A
     * list that cannot be read changes nothing (the exception reaches [contained], which logs it).
     */
    private fun updateSummary(
        changed: String,
        nowHigh: Boolean,
    ) {
        // A list that cannot be read throws before the summary is touched; the caller logs it.
        val others = port.active().count { it.id == ID_BASE && it.tag != changed && it.isHighRisk() }
        val count = others + if (nowHigh) 1 else 0
        if (count >= 2) port.notify(null, SUMMARY_ID, summary(count)) else port.cancel(null, SUMMARY_ID)
    }

    private fun summary(count: Int): Notification =
        base(openApp())
            .setContentTitle(ctx.getString(R.string.apps_alert_high_summary, count))
            .setGroup(GROUP_HIGH)
            .setGroupSummary(true)
            .setGroupAlertBehavior(Notification.GROUP_ALERT_CHILDREN)
            .setOnlyAlertOnce(true)
            .build()

    /**
     * What every alert has: channel, icon, tap, private on the lock screen with the generic public version, and it
     * alerts only once: posting it again while it is up never sounds (re-review andc N1).
     */
    private fun base(tap: PendingIntent): Notification.Builder =
        Notification
            .Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setOnlyAlertOnce(true)
            .setContentIntent(tap)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion())

    /** The lock screen's version: the app name and a generic line; no label, package, reason or action. */
    private fun publicVersion(): Notification =
        Notification
            .Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.app_name))
            .setContentText(ctx.getString(R.string.apps_alert_public))
            .build()

    private fun Notification.Builder.body(text: String): Notification.Builder =
        setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))

    /** Both actions need the phone unlocked (CRY-009): the system asks for it before sending the intent. */
    private fun action(
        title: Int,
        intent: PendingIntent,
    ): Notification.Action {
        val icon = Icon.createWithResource(ctx, R.drawable.ic_notification)
        return Notification.Action
            .Builder(icon, ctx.getString(title), intent)
            .setAuthenticationRequired(true)
            .build()
    }

    /** The summary's tap: the app, with no action (Task 13 may open the app list). */
    private fun openApp(): PendingIntent = AppIntents.openApp(ctx)

    @Suppress("TooGenericExceptionCaught") // Contained: an alert must never stop the scan (SecurityException included).
    private inline fun contained(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: Exception) {
            safeLog("app alert: $what failed", e)
        }
    }

    companion object {
        const val CHANNEL = "app_alerts"

        /** Above every id of the filter's alerts (at most 0x111000), so no hash of the package is needed. */
        const val ID_BASE = 0x200000
        const val SUMMARY_ID = ID_BASE + 1
        const val GROUP_HIGH = "app_alerts_high"

        /** The group of a known-malware alert posted again silently (it has no summary, so it never alerts). */
        private const val GROUP_SILENT = "app_alerts_silent"

        /** The extra that tells one posted alert from another of the same app: its kind, evidence and a fresh id. */
        private const val EXTRA_POST = "io.github.egt17baa.egtkorin.alert_post"
        private const val TOKEN_SEPARATOR = ":"

        /** How many times a never-confirmed, gone known-malware alert is posted again sounding (re-review andc m3). */
        internal const val MAX_SOUNDING_REPOSTS = 3

        /** When [confirmLater] looks again after posting: within about 3 s in all. */
        private val CONFIRM_DELAYS_MS = listOf(100L, 300L, 800L, 2_000L)

        /** The [AlertPort] over the system's [NotificationManager]. */
        internal fun managerPort(context: Context): AlertPort {
            val manager = context.applicationContext.getSystemService(NotificationManager::class.java)
            return object : AlertPort {
                override fun notify(
                    tag: String?,
                    id: Int,
                    notification: Notification,
                ) {
                    manager?.notify(tag, id, notification)
                }

                override fun cancel(
                    tag: String?,
                    id: Int,
                ) {
                    manager?.cancel(tag, id)
                }

                override fun active(): List<StatusBarNotification> = manager?.activeNotifications.orEmpty().toList()
            }
        }
    }
}

/** The text of [reason], `apps_reason_<name in lower case>`; null for a reason added without one (it is skipped). */
internal fun reasonText(reason: RiskReason): Int? = REASON_TEXTS[reason]

private val REASON_TEXTS: Map<RiskReason, Int> =
    mapOf(
        RiskReason.ACCESSIBILITY_ACTIVE to R.string.apps_reason_accessibility_active,
        RiskReason.DEVICE_ADMIN_ACTIVE to R.string.apps_reason_device_admin_active,
        RiskReason.NOTIFICATION_ACCESS_ACTIVE to R.string.apps_reason_notification_access_active,
        RiskReason.OVERLAY to R.string.apps_reason_overlay,
        RiskReason.SMS to R.string.apps_reason_sms,
        RiskReason.INSTALLS_APPS to R.string.apps_reason_installs_apps,
        RiskReason.HIDDEN_FROM_LAUNCHER to R.string.apps_reason_hidden_from_launcher,
        RiskReason.UNKNOWN_SOURCE to R.string.apps_reason_unknown_source,
        RiskReason.CALLS to R.string.apps_reason_calls,
        RiskReason.CONTACTS to R.string.apps_reason_contacts,
        RiskReason.BACKGROUND_LOCATION to R.string.apps_reason_background_location,
        RiskReason.CAMERA_OR_MIC to R.string.apps_reason_camera_or_mic,
        RiskReason.PHONE_STATE to R.string.apps_reason_phone_state,
        RiskReason.SEES_ALL_APPS to R.string.apps_reason_sees_all_apps,
        RiskReason.ACCESSIBILITY_DECLARED to R.string.apps_reason_accessibility_declared,
        RiskReason.DEVICE_ADMIN_DECLARED to R.string.apps_reason_device_admin_declared,
        RiskReason.NOTIFICATION_ACCESS_DECLARED to R.string.apps_reason_notification_access_declared,
    )
