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
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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
 * ([CHANNEL], high importance), one notification per app (a random tag kept in [AppAlertTags], id [ID_BASE]).
 * [publish] does what [AlertPolicy.action] decides from the stored row: post what it merits and is not stored as
 * published, cancel what is stored and no longer merited, nothing otherwise; the caller stores the mark from what it
 * returns.
 *
 * **Every alert is the same, whatever the app and whatever was found** (an app with access to notifications, or
 * someone else with the phone, may read it): [post] is given only random identifiers and whether it sounds, so the app,
 * the reason and the kind cannot reach the notification, its extras, its intents, its group or the lock screen.
 *
 * - Group [GROUP]; inside one [batch] (one background run, one sweep) only the first one sounds; from two active ones a
 *   silent summary ([SUMMARY_ID]) says how many there are. Action «Ver detalles».
 * - Lock screen (CRY-009): private, with a public version of the same two lines and no action.
 * - Without POST_NOTIFICATIONS (Android 13+), or with the channel turned off ([canPost] false), nothing is posted and
 *   [Published.NOT_PERMITTED] is returned: no mark is stored, so [AlertSweeper] posts it once it is allowed. Every
 *   call is contained: a failure is logged ([Published.NOTHING]) and the scan goes on.
 */
@Suppress("TooManyFunctions") // Small builders, one per notification part.
class AppAlerts internal constructor(
    context: Context,
    private val port: AlertPort,
    private val confirmScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
) : AppAlertSink {
    constructor(context: Context) : this(context, managerPort(context))

    private val ctx = context.applicationContext

    /**
     * «An alert already sounded in this run», on the thread of the run that [batch] started (null: no run).
     * It travels as a thread-context element of that run's coroutine, so it is set only while that coroutine runs.
     */
    private val runSounded = ThreadLocal<AtomicBoolean?>()
    private val channelReady = AtomicBoolean(false)

    /** Per package, the alert posted but not marked yet ([postOrConfirm]); on disk, so it outlives the process. */
    private val pending = PendingAlerts(context)

    /** Which notification is which app's; on disk too, until the alert is taken down. */
    private val tags = AppAlertTags(context)

    /** [replaceOld] is done in this process. */
    private val oldReplaced = AtomicBoolean(false)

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
     * Runs [block] as one background run (one `AppScanWorker` run, any mode, or one sweep): inside it only the first
     * alert sounds, the others are shown silent. A run is the coroutine that called [batch] and what it calls: a write
     * made by another coroutine meanwhile (a package event, from `AppGraph.background`) is outside the run and sounds.
     * Nested calls are one run. The run ends when the outermost [block] returns, throws or is cancelled. The run's
     * flag is carried on the thread, as a thread-context element of its coroutine, because the sink ([publish]) is
     * not suspending: it is called inline by the scanner, under `withContext` and its `Mutex`, on that coroutine.
     */
    override suspend fun <T> batch(block: suspend () -> T): T {
        if (runSounded.get() != null) return block()
        return withContext(runSounded.asContextElement(AtomicBoolean(false))) { block() }
    }

    /** Cancels [packageName]'s alert (and the summary when fewer than two alerts are left). */
    fun cancel(packageName: String) {
        contained("cancel") { cancelNow(packageName) }
    }

    /** A row whose action is none makes no notification call at all (a re-match of 300 rows is 300 pure calls). */
    override fun publish(
        row: AppScanResultEntity,
        trusted: Boolean,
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
                            postOrConfirm(row, AlertKind.valueOf(action.kind))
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
     * posted again. Only the alert posted for this kind counts, by the token stored with its tag ([AppAlertTags]),
     * whose random part is its [EXTRA_POST] (review andc M3).
     *
     * The check on the scan's path never waits (review andc M4). The system may list an alert a moment after
     * `notify`: one not listed yet is kept in [pending], on disk, NOTHING is returned (no mark), and [confirmLater]
     * looks again off the scan's path (re-review andc N1). The user tapping or dismissing it confirms it too. The next
     * publish of the same kind (a sweep, a rescan, after a restart too) then:
     * - pending and confirmed, or listed now: POSTED, nothing posted again (a dismissed alert is not a dropped one);
     * - pending, neither: posted once more, sounding at most [MAX_SOUNDING_REPOSTS] times (re-review andc m3), then
     *   silently: it was most likely never seen;
     * - nothing pending, but this kind's alert is up (a mark lost to a restart): POSTED, nothing posted.
     * Every app alert only alerts once: posting it again while it is up never sounds. A record stands only for the
     * alert it was written for: a write that merits a new alert drops it first ([newAlertMerited]).
     */
    private fun postOrConfirm(
        row: AppScanResultEntity,
        kind: AlertKind,
    ): Published {
        replaceOld()
        val name = row.packageName
        // Kind and evidence (re-review andc m2): an alert up, or confirmed, for older evidence stands for nothing new.
        val prefix = kind.name + TOKEN_SEPARATOR + AlertPolicy.evidence(row, kind) + TOKEN_SEPARATOR
        val known = tags.get(name)
        val waiting = pending.get(name)?.takeIf { it.token.startsWith(prefix) }
        val token = waiting?.token ?: known?.token?.takeIf { it.startsWith(prefix) }
        val shown = waiting?.confirmed == true || (token != null && isLive(name, token))
        if (shown) {
            // Only this alert's record goes: one a concurrent post stored meanwhile stays (re-review andc m1).
            if (waiting != null) pending.settle(name, waiting.token) else pending.remove(name)
            return Published.POSTED
        }
        return postNew(name, AppAlertTag(known?.tag ?: AppAlertTags.newId(), prefix + AppAlertTags.newId()), waiting)
    }

    /** Posts [name]'s alert as [record]; [waiting] is the record of an earlier post of it, never confirmed. */
    private fun postNew(
        name: String,
        record: AppAlertTag,
        waiting: PendingAlert?,
    ): Published {
        // Posted again, never confirmed: it sounds a bounded number of times (re-review andc m3, invariant 1): a gone
        // one was most likely never seen. While up, it only alerts once.
        val sounds = (waiting == null || waiting.repeats < MAX_SOUNDING_REPOSTS) && takeSound()
        val repeats = (waiting?.repeats ?: 0) + if (waiting != null && sounds) 1 else 0
        // Recorded before `notify` (re-review andc m4): an alert that went out is never without its records, whatever
        // fails or dies after it; one that did not go out is only posted again.
        tags.put(name, record)
        pending.put(name, PendingAlert(record.token, confirmed = false, repeats = repeats))
        post(record.tag, PendingAlerts.postIdOf(record.token), silent = !sounds)
        val live = listedNow(name, record.token)
        if (live) {
            pending.settle(name, record.token)
        } else {
            confirmLater(name, record.token)
            safeLog("app alert: not listed by the system yet, left pending")
        }
        return if (live) Published.POSTED else Published.NOTHING
    }

    /** Whether an alert posted now sounds: the first one of its run ([batch]), and every one outside a run. */
    private fun takeSound(): Boolean = runSounded.get()?.compareAndSet(false, true) ?: true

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

    /** Whether [packageName]'s alert [token] is up: its tag and its post id. */
    private fun isLive(
        packageName: String,
        token: String,
    ): Boolean {
        val tag = tags.get(packageName)?.tag ?: return false
        return port.active().any { it.isAlert() && it.tag == tag && it.postId() == PendingAlerts.postIdOf(token) }
    }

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

    /**
     * Cancels; a summary that cannot be counted afterwards is logged and does not undo the cancel. An alert whose tag
     * is lost is left to the next sweep ([trimStrays]).
     */
    private fun cancelNow(packageName: String) {
        replaceOld()
        pending.remove(packageName)
        // Still there only if it could not be replaced.
        if (!oldReplaced.get()) port.cancel(packageName, ID_BASE)
        val tag = tags.get(packageName)?.tag
        if (tag != null) {
            port.cancel(tag, ID_BASE)
            tags.remove(packageName)
        }
        contained("summary") { updateSummary(setOf(tag), up = 0) }
    }

    override fun packageOf(n: StatusBarNotification): String? {
        val tag = n.tag?.takeIf { n.id == ID_BASE }
        // An older version's tag, not replaced yet, is the package itself.
        return if (tag == null || AppAlertTags.isTag(tag)) tag?.let(tags::packageOf) else tag
    }

    /**
     * When a tag's record is lost (storage that cannot be read, and a new process) its alert cannot be told from
     * another's; as every alert says the same, only how many there are matters. The oldest ones over the number of apps
     * with an alert and no record go; the others stay, and are never posted again (their rows are marked).
     */
    override suspend fun trimStrays(
        active: List<StatusBarNotification>,
        alerted: suspend () -> Set<String>,
    ) {
        // Every sweep comes here, also one with nothing to post or retire.
        replaceOld()
        val strays = active.filter { it.isAlert() && packageOf(it) == null }
        if (strays.isEmpty()) return
        val unaccounted = alerted().count { tags.get(it) == null }
        val extra = strays.sortedBy { it.postTime }.take((strays.size - unaccounted).coerceAtLeast(0))
        if (extra.isEmpty()) return
        contained("strays") {
            extra.forEach { port.cancel(it.tag, ID_BASE) }
            updateSummary(extra.map { it.tag }.toSet(), up = 0)
        }
    }

    /**
     * Alerts an older version left, with the package as their tag: each is replaced by a silent one as they are now,
     * with the old token (so it still stands for what it stood for) and the old one is taken down after; their summary
     * is counted again. Once per process, or again if it could not be done. Contained.
     */
    fun replaceOld() {
        if (oldReplaced.get()) return
        contained("older alerts") {
            val active = port.active()
            val old = active.filter { it.id == ID_BASE && it.tag != null && !AppAlertTags.isTag(it.tag) }
            val renewed = old.map(::replace)
            val oldSummary = active.any { it.id == SUMMARY_ID && it.notification.group != GROUP }
            if (old.isNotEmpty() || oldSummary) updateSummary(renewed.toSet(), up = renewed.size)
            oldReplaced.set(true)
        }
    }

    /** The tag of the alert that replaces [old]. */
    private fun replace(old: StatusBarNotification): String {
        val name = old.tag
        val token = old.postId()?.takeIf { TOKEN_SEPARATOR in it && it.length <= PendingAlerts.MAX_TOKEN }
        val record =
            AppAlertTag(tags.get(name)?.tag ?: AppAlertTags.newId(), token ?: (TOKEN_SEPARATOR + AppAlertTags.newId()))
        tags.put(name, record)
        post(record.tag, PendingAlerts.postIdOf(record.token), silent = true, count = false)
        port.cancel(name, ID_BASE)
        return record.tag
    }

    /** One of this version's alerts, whosever it is. */
    private fun StatusBarNotification.isAlert(): Boolean = id == ID_BASE && tag?.let(AppAlertTags::isTag) == true

    private fun StatusBarNotification.postId(): String? = notification.extras?.getString(EXTRA_POST)

    /**
     * Posts the alert [tag]. It says nothing of the app nor of what was found: neither is known here. [postId]
     * ([EXTRA_POST]) tells this post from another; the tap and the delete intent carry it, so that the user seeing it
     * confirms it. [silent]: as the support library's `setSilent` does it, a child that alerts through a summary that
     * never alerts. [count]: the summary is updated after it.
     */
    private fun post(
        tag: String,
        postId: String,
        silent: Boolean,
        count: Boolean = true,
    ) {
        if (!channelReady.get()) contained("channel") { createChannel() }
        val details = AppIntents.openDetails(ctx, tag, postId)
        val builder =
            base(details, R.string.apps_alert_public)
                .setAutoCancel(true)
                .setDeleteIntent(AppAlertSeenReceiver.deleteIntent(ctx, tag, postId))
                .addAction(action(R.string.apps_alert_details, details))
                .addExtras(Bundle().apply { putString(EXTRA_POST, postId) })
        if (silent) builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        port.notify(tag, ID_BASE, builder.build())
        // Posted: a summary that cannot be counted is logged and does not make the alert count as not posted.
        if (count) contained("summary") { updateSummary(setOf(tag), up = 1) }
    }

    /** Counts the alerts that are up again: the user took one down, or opened it. Contained. */
    fun refreshSummary() = contained("summary") { updateSummary(emptySet(), up = 0) }

    /**
     * Posts or updates the summary from two active alerts, whatever their kind, and cancels it below two. [changed]
     * were just posted or cancelled: they count as [up], not as the list says, which may not show it yet. A list that
     * cannot be read changes nothing (the exception reaches [contained], which logs it).
     */
    private fun updateSummary(
        changed: Set<String?>,
        up: Int,
    ) {
        // A list that cannot be read throws before the summary is touched; the caller logs it.
        val count = port.active().count { it.isAlert() && it.tag !in changed } + up
        if (count >= 2) port.notify(null, SUMMARY_ID, summary(count)) else port.cancel(null, SUMMARY_ID)
    }

    private fun summary(count: Int): Notification =
        base(openApp(), R.string.apps_alert_summary, count)
            .setGroupSummary(true)
            .setGroupAlertBehavior(Notification.GROUP_ALERT_CHILDREN)
            .build()

    /**
     * What every alert and the summary have: channel, group, icon, tap, the title and the one line below it, private on
     * the lock screen with its public version, and it alerts only once: posting it again while it is up never sounds
     * (re-review andc N1).
     */
    private fun base(
        tap: PendingIntent,
        title: Int,
        vararg args: Any,
    ): Notification.Builder =
        neutral(ctx.getString(title, *args))
            .setGroup(GROUP)
            .setOnlyAlertOnce(true)
            .setContentIntent(tap)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(neutral(ctx.getString(R.string.apps_alert_public)).build())

    /** [title] over «open EgtKorin to see the details»: all an alert ever says, and the lock screen's version. */
    private fun neutral(title: String): Notification.Builder =
        Notification
            .Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(ctx.getString(R.string.apps_alert_open))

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

        /** Above every id of the filter's alerts (at most 0x111000), so no id per app is needed. */
        const val ID_BASE = 0x200000
        const val SUMMARY_ID = ID_BASE + 1

        /** The one group of every app alert. */
        const val GROUP = "app_alerts"

        /** The extra that tells one posted alert from another of the same app: a random id, and nothing else. */
        private const val EXTRA_POST = "io.github.egt17baa.egtkorin.alert_post"
        private const val TOKEN_SEPARATOR = PendingAlerts.TOKEN_SEPARATOR

        /** How many times a never-confirmed, gone alert is posted again sounding (re-review andc m3). */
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
