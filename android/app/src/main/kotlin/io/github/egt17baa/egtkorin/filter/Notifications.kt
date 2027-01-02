// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.graphics.drawable.Icon
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.annotation.StringRes
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.listSourcesLine
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.text.DisplayText
import java.text.DateFormat
import java.util.Date
import kotlin.random.Random

/**
 * At most one danger alert per domain every [windowMs] (spec Plan 4 §6.5: 10 minutes). Remembers at
 * most [maxDomains] domains, so a flood of distinct domains cannot grow it without bound.
 */
class DangerAlertGate(
    private val windowMs: Long = WINDOW_MS,
    private val maxDomains: Int = MAX_DOMAINS,
) {
    private val lastAlert = LinkedHashMap<String, Long>()

    fun shouldNotify(
        domain: String,
        nowMs: Long,
    ): Boolean {
        lastAlert.entries.removeAll { nowMs - it.value !in 0 until windowMs }
        // In a flood of distinct domains, the alerts already shown are enough.
        val notify = domain !in lastAlert && lastAlert.size < maxDomains
        if (notify) lastAlert[domain] = nowMs
        return notify
    }

    companion object {
        const val WINDOW_MS = 10L * 60 * 1000
        const val MAX_DOMAINS = 256
    }
}

/**
 * One notification id (and `PendingIntent` request code) per blocked domain, never shared by two domains
 * (CRY-014: 16 bits of `String.hashCode` collided, and a collision silently replaced the other domain's
 * alert). A counter hands out the ids and a bounded table remembers the most recent [maxDomains]
 * domains, so a repeated alert for the same domain still replaces its earlier one. The counter starts
 * at [first] and wraps at [limit], skipping ids still in the table.
 */
class DangerIds(
    private val maxDomains: Int = DangerAlertGate.MAX_DOMAINS,
    first: Int = FilterNotifications.DANGER_ID_BASE,
    private val limit: Int = first + ID_SPACE,
) {
    private val start = first
    private var next = first
    private val ids =
        object : LinkedHashMap<String, Int>(INITIAL_CAPACITY, LOAD_FACTOR, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Int>): Boolean = size > maxDomains
        }

    init {
        require(limit - first > maxDomains) { "the id space must be larger than the table" }
    }

    val size: Int get() = synchronized(this) { ids.size }

    fun idFor(domain: String): Int =
        synchronized(this) {
            ids[domain] ?: allocate().also { ids[domain] = it }
        }

    private fun allocate(): Int {
        while (true) {
            val id = next
            next = if (next + 1 >= limit) start else next + 1
            if (id !in ids.values) return id
        }
    }

    private companion object {
        const val ID_SPACE = 1 shl 20
        const val INITIAL_CAPACITY = 16
        const val LOAD_FACTOR = 0.75f
    }
}

/** Where a [DangerLedger] keeps its live ids between processes (re-review andc N2). */
interface LedgerStore {
    fun load(): List<Int>

    fun save(ids: List<Int>)
}

/** A [LedgerStore] in this app's private preferences: at most [MAX_IDS] ids, any it cannot read dropped. */
internal class PrefsLedgerStore(
    context: Context,
) : LedgerStore {
    private val prefs = context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    @Suppress("TooGenericExceptionCaught") // Unreadable storage: nothing is known, the active list still helps.
    override fun load(): List<Int> =
        try {
            prefs
                .getString(KEY, "")
                .orEmpty()
                .split(',')
                .mapNotNull(String::toIntOrNull)
                .takeLast(MAX_IDS)
        } catch (e: RuntimeException) {
            safeLog("danger alerts: ledger unreadable", e)
            emptyList()
        }

    override fun save(ids: List<Int>) {
        prefs.edit().putString(KEY, ids.takeLast(MAX_IDS).joinToString(",")).apply()
    }

    private companion object {
        const val FILE = "danger_alerts"
        const val KEY = "live"
        const val MAX_IDS = 64
    }
}

/**
 * The danger alerts this process posted and counts as live, oldest first (review andc I2). The cap on live alerts
 * comes from this record, not from the system's active list, which may lag behind a notify or a cancel or be
 * unreadable: then nothing would be cancelled and a flood could use up Android's 50 notifications per app. The
 * active list only adds alerts an earlier process left ([admit]'s `earlier`), cancelled first. With a [store] the
 * record outlives the process (re-review andc N2): after a restart its ids count first, so the cap holds even when
 * the active list cannot be read.
 *
 * It also limits the heads-up alerts: at most [maxHeadsUp] sound in [windowMs]; the rest join the group silently.
 */
class DangerLedger(
    private val maxLive: Int = FilterNotifications.MAX_LIVE_DANGER,
    private val maxHeadsUp: Int = MAX_HEADS_UP,
    private val windowMs: Long = HEADS_UP_WINDOW_MS,
    private val now: () -> Long = SystemClock::elapsedRealtime,
    private val store: LedgerStore? = null,
) {
    private val live = ArrayDeque<Int>()
    private var loaded = false
    private val cancelled = ArrayDeque<Int>()
    private val sounded = ArrayDeque<Long>()
    private var burst = 0
    private var lastPostMs: Long? = null

    /** What to do when posting an alert: the ids to cancel first, whether it sounds, and the burst count so far. */
    class Admission(
        val cancel: List<Int>,
        val headsUp: Boolean,
        val burst: Int,
    )

    /**
     * Alert [id] is about to be posted. [earlier]: the danger alerts the system lists, oldest first; those this
     * process did not post (an earlier process's) count as the oldest. A repeated [id] (the same domain) moves to the
     * end. At most [maxLive] stay, this one included.
     */
    fun admit(
        id: Int,
        earlier: List<Int>,
    ): Admission =
        synchronized(this) {
            // The earlier process's live alerts first (re-review andc N2): the cap holds when the list is unreadable.
            if (!loaded) {
                loaded = true
                store?.load()?.forEach { if (it !in live) live.addLast(it) }
            }
            val t = now()
            live.remove(id)
            val stale = earlier.filter { it != id && it !in live && it !in cancelled }
            val cancel = (stale + live).dropLast(maxLive - 1)
            live.removeAll(cancel.toSet())
            live.addLast(id)
            cancel.forEach(::forget)
            sounded.removeAll { t - it !in 0 until windowMs }
            val headsUp = sounded.size < maxHeadsUp
            if (headsUp) sounded.addLast(t)
            if (lastPostMs?.let { t - it in 0 until windowMs } != true) burst = 0
            burst++
            lastPostMs = t
            store?.save(live.toList())
            Admission(cancel, headsUp, burst)
        }

    /** Remembers the last few cancelled ids, so a lagging active list does not offer them as an earlier process's. */
    private fun forget(id: Int) {
        cancelled.remove(id)
        cancelled.addLast(id)
        while (cancelled.size > MAX_REMEMBERED_CANCELS) cancelled.removeFirst()
    }

    companion object {
        /** The most danger alerts that sound in one [HEADS_UP_WINDOW_MS]. */
        const val MAX_HEADS_UP = 2
        const val HEADS_UP_WINDOW_MS = 60_000L
        private const val MAX_REMEMBERED_CANCELS = 64
    }
}

/**
 * The filter's notifications (spec Plan 4 §6.5): the permanent status notification (low priority, with
 * the pause and resume actions) and the danger alerts (high priority, with «Permitir este dominio»).
 * Without the notification permission (Android 13+) the system simply does not show them.
 */
@Suppress("TooManyFunctions") // small builders, one per notification part
class FilterNotifications internal constructor(
    context: Context,
    private val ledger: DangerLedger,
    private val activeDangerIds: (() -> List<Int>)?,
    /**
     * The lists the filter has loaded ([FilterRunner.loadedLists]), whose signed manifest names a block's sources and
     * whose date the notice gives (Task 23c, review M-10); null: not known, and then no line.
     */
    private val filterLists: () -> ActiveLists? = { null },
) : DangerNotifier {
    constructor(context: Context, filterLists: () -> ActiveLists?) :
        this(context, ledgerFor(context), null, filterLists)

    private val ctx = context.applicationContext
    private val manager = ctx.getSystemService(NotificationManager::class.java)

    fun createChannels() {
        val statusName = ctx.getString(R.string.notif_channel_status)
        val alertsName = ctx.getString(R.string.notif_channel_alerts)
        val status = NotificationChannel(CHANNEL_STATUS, statusName, NotificationManager.IMPORTANCE_LOW)
        val alerts = NotificationChannel(CHANNEL_ALERTS, alertsName, NotificationManager.IMPORTANCE_HIGH)
        // The lock screen shows the public version only (no domain, no app, no actions): CRY-009.
        status.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        alerts.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        manager?.createNotificationChannels(listOf(status, alerts))
    }

    /**
     * The foreground notification for [state] (and the private DNS warning if [bypass]; while filtering with [bypass]
     * not known, that the state could not be read). While the filter's service hosts the file watch ([watching], spec
     * Plan 5b §5.4, §5.7), it says so on a second line (`watch_filter_notification_suffix`): one ongoing notification,
     * never a second one.
     */
    fun status(
        state: FilterState,
        bypass: StrictPrivateDns,
        watching: Boolean = false,
    ): Notification {
        val base =
            when {
                bypass == StrictPrivateDns.YES -> ctx.getString(R.string.filter_private_dns)

                state !is FilterState.Active || bypass == StrictPrivateDns.NO -> text(state)

                // Whether the filter sees the DNS is not known: never «Filtro DNS activo».
                else -> ctx.getString(R.string.state_failed)
            }
        val shown = if (watching) base + "\n" + ctx.getString(R.string.watch_filter_notification_suffix) else base
        val builder =
            Notification
                .Builder(ctx, CHANNEL_STATUS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(ctx.getString(R.string.app_name))
                .setContentText(shown)
                .setStyle(Notification.BigTextStyle().bigText(shown))
                .setContentIntent(openApp())
                .setOngoing(true)
                .setShowWhen(false)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion(CHANNEL_STATUS, null))
                // The foreground service's notification (startForeground): shown at once, not after Android 12+'s
                // deferral of about 10 s, whether or not this state has actions.
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        when (state) {
            is FilterState.Active -> pauseActions().forEach(builder::addAction)
            is FilterState.Paused -> builder.addAction(resumeAction())
            else -> Unit
        }
        return builder.build()
    }

    fun postStatus(
        state: FilterState,
        bypass: StrictPrivateDns,
        watching: Boolean = false,
    ) {
        manager?.notify(ID_STATUS, status(state, bypass, watching))
        if (state is FilterState.Active || state is FilterState.Paused) clearNotRunning(ctx)
    }

    /** «La protección se ha detenido por un error» (the tunnel is closed). */
    fun stoppedByError() = postAlert(ID_ERROR, ctx.getString(R.string.filter_error))

    /**
     * After a reboot or an update, the filter that the user left on does not run, or may not ([title]): [text] says
     * why and what to do. Gone once the filter runs, or the user turns it off ([clearNotRunning]).
     */
    fun notRunning(
        @StringRes text: Int,
        @StringRes title: Int = R.string.shield_not_running,
    ) {
        createChannels() // The process may have just started for the broadcast.
        val builder = alertBuilder(ctx.getString(text)).setContentTitle(ctx.getString(title))
        manager?.notify(TAG_NOT_RUNNING, ID_ERROR, builder.build())
    }

    /** «La protección está detenida por un error; tienes internet sin filtrar». */
    fun fallback() = postAlert(ID_ERROR, ctx.getString(R.string.filter_fallback))

    override fun danger(
        domain: String,
        category: FilterCategory,
        appLabel: String?,
    ) {
        val id = dangerIds.idFor(domain)
        // The Task 12 texts (opinion 2026-12-11, I1): the block is attributed to a list, never asserted by EgtKorin;
        // the title names the list's category (phishing or known malware), never a source or stalkerware.
        val title =
            if (category == FilterCategory.PHISHING) R.string.danger_title_phishing else R.string.danger_title_malware
        // Shown cleaned (general audit A-I4): neither the label nor the domain adds lines or controls to the alert.
        val what = ctx.getString(R.string.danger_text, DisplayText.domain(domain))
        val blocked = DisplayText.label(appLabel)?.let { ctx.getString(R.string.danger_from_app, what, it) } ?: what
        // No «Permitir este dominio» (engine review I5): an exception covers ads and trackers only, so it would not
        // let this domain through; the alert says so instead of offering it.
        val text = lines(blocked, sourcesLine(category), ctx.getString(R.string.danger_not_allowable))
        // A flood of blocks must not use up Android's 50 notifications per app (general audit A-I6): at most
        // MAX_LIVE_DANGER live alerts in one group, the oldest cancelled first, under one silent summary. The count
        // is this process's own record (review andc I2), never only the system's list, which may lag.
        val admission = ledger.admit(id, liveDangers())
        admission.cancel.forEach { manager?.cancel(it) }
        val builder =
            alertBuilder(withReportWhere(text))
                .setContentTitle(ctx.getString(title))
                .setGroup(GROUP_DANGER)
        // Only a few alerts sound in a burst; the rest join the group silently. The app alerts keep their own sound.
        if (!admission.headsUp) builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        manager?.notify(id, builder.build())
        if (admission.burst >= 2) manager?.notify(ID_DANGER_SUMMARY, dangerSummary(admission.burst))
    }

    /**
     * Replaces the danger alert [id], whose «Permitir este dominio» was tapped (an alert posted before the upgrade:
     * re-review andc N3), with one that says [domain] cannot be allowed from here. No action, no new sound, and never a
     * silent dismissal that would look like the domain had been allowed.
     */
    fun notAllowable(
        id: Int,
        domain: String?,
    ) {
        val reason = ctx.getString(R.string.danger_not_allowable)
        // Review M-3: the line of sources and date (Task 23c) only if the generation that blocked is the one installed
        // now. Only an alert posted before the upgrade has «Permitir», and none of those kept its generation (nor its
        // category): unknown, so no line, and never today's date for an older block.
        val blocked = domain?.let { ctx.getString(R.string.danger_text, DisplayText.domain(it)) }
        val text = blocked?.let { lines(it, reason) } ?: reason
        val builder =
            alertBuilder(withReportWhere(text))
                .setContentTitle(ctx.getString(R.string.app_name))
                .setGroup(GROUP_DANGER)
                .setOnlyAlertOnce(true)
        manager?.notify(id, builder.build())
    }

    /**
     * The line right after `danger_text` (Plan 5c Task 23c; opinion 2026-12-20, §5 and C11): the sources the signed
     * manifest of the lists the filter has loaded gives for the list of [category]'s kind, and those lists' date, or
     * the date only (review M-10: never the installed generation's, which the filter may not have loaded yet). Null
     * when the loaded lists are not known, or cannot be read: the alert is posted all the same.
     */
    @Suppress("TooGenericExceptionCaught") // An unreadable manifest must never cost the alert itself.
    private fun sourcesLine(category: FilterCategory): String? {
        val kind =
            when (category) {
                FilterCategory.PHISHING -> "phishing"
                FilterCategory.MALWARE -> "malware"
                else -> null
            }
        return try {
            listSourcesLine(ctx.resources, filterLists(), kind)
        } catch (e: Exception) {
            safeLog("danger alert: list sources unreadable", e)
            null
        }
    }

    /** The alert's own lines, one per line; a missing one leaves no gap. */
    private fun lines(vararg parts: String?): String = parts.filterNotNull().joinToString("\n")

    /** The live danger alerts (not the summary), oldest first; none when the list cannot be read. */
    @Suppress("TooGenericExceptionCaught") // An unreadable list only means nothing is cancelled now.
    private fun liveDangers(): List<Int> =
        try {
            activeDangerIds?.invoke() ?: manager
                ?.activeNotifications
                .orEmpty()
                .filter { it.notification.group == GROUP_DANGER && it.id != ID_DANGER_SUMMARY }
                .sortedBy { it.postTime }
                .map(StatusBarNotification::getId)
        } catch (e: RuntimeException) {
            safeLog("danger alerts: active list unreadable", e)
            emptyList()
        }

    /** The group's summary: how many sites were blocked in this burst, at most «99+»; silent. */
    private fun dangerSummary(count: Int): Notification {
        val shown = if (count > MAX_SUMMARY_COUNT) "$MAX_SUMMARY_COUNT+" else count.toString()
        return alertBuilder(ctx.getString(R.string.danger_summary, shown))
            .setContentTitle(ctx.getString(R.string.app_name))
            .setGroup(GROUP_DANGER)
            .setGroupSummary(true)
            .setGroupAlertBehavior(Notification.GROUP_ALERT_CHILDREN)
            .setOnlyAlertOnce(true)
            .build()
    }

    /**
     * A block notice's text followed by where to report a mistake (Plan 5c Task FP-5a; counsel's round 3, §5.1: after
     * the line that names the list). Plain text, never a link: the app sends nothing and opens nothing.
     */
    private fun withReportWhere(text: String): String = text + " " + ctx.getString(R.string.fp_report_where)

    fun cancel(id: Int) {
        manager?.cancel(id)
    }

    private fun postAlert(
        id: Int,
        text: String,
    ) {
        manager?.notify(id, alertBuilder(text).setContentTitle(ctx.getString(R.string.app_name)).build())
    }

    private fun alertBuilder(text: String): Notification.Builder =
        Notification
            .Builder(ctx, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            // Domain and app are not for the lock screen: it shows the public version (CRY-009).
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion(CHANNEL_ALERTS, ctx.getString(R.string.notif_public_alert)))

    /** What the lock screen shows instead of the notification: the app name and, at most, a generic line. */
    private fun publicVersion(
        channel: String,
        text: String?,
    ): Notification {
        val builder =
            Notification
                .Builder(ctx, channel)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(ctx.getString(R.string.app_name))
        text?.let(builder::setContentText)
        return builder.build()
    }

    private fun text(state: FilterState): String =
        when (state) {
            FilterState.Off, FilterState.Starting -> {
                ctx.getString(R.string.filter_starting)
            }

            is FilterState.Active -> {
                ctx.getString(if (state.missing.isEmpty()) R.string.filter_active else R.string.filter_active_partial)
            }

            is FilterState.Paused -> {
                pausedText(state.untilMs)
            }

            FilterState.Retrying -> {
                ctx.getString(R.string.filter_retrying)
            }

            FilterState.Fallback -> {
                ctx.getString(R.string.filter_fallback)
            }

            is FilterState.Error -> {
                ctx.getString(R.string.filter_error)
            }
        }

    private fun pausedText(untilMs: Long): String =
        if (untilMs == Settings.PAUSED_UNTIL_REENABLED) {
            ctx.getString(R.string.filter_paused_indefinitely)
        } else {
            val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(untilMs))
            ctx.getString(R.string.filter_paused_until, time)
        }

    private fun pauseActions(): List<Notification.Action> =
        listOf(
            R.string.action_pause_15m to PAUSE_15_MIN_MS,
            R.string.action_pause_1h to PAUSE_1_H_MS,
            R.string.action_pause_until to NotificationActionReceiver.UNTIL_REENABLED,
        ).map { (title, duration) ->
            // Pausing the protection needs the phone unlocked (Android 12+), like allowing a domain (CRY-009).
            action(title, NotificationActionReceiver.pause(ctx, duration), authenticationRequired = true)
        }

    private fun resumeAction(): Notification.Action {
        val intent = NotificationActionReceiver.resume(ctx)
        return action(R.string.action_resume, intent)
    }

    private fun action(
        title: Int,
        intent: PendingIntent,
        authenticationRequired: Boolean = false,
    ): Notification.Action {
        val icon = Icon.createWithResource(ctx, R.drawable.ic_notification)
        val builder = Notification.Action.Builder(icon, ctx.getString(title), intent)
        if (authenticationRequired) builder.setAuthenticationRequired(true)
        return builder.build()
    }

    private fun openApp(): PendingIntent = AppIntents.openApp(ctx)

    companion object {
        const val CHANNEL_STATUS = "filter_status"
        const val CHANNEL_ALERTS = "filter_alerts"
        const val ID_STATUS = 1
        const val ID_ERROR = 2

        /** Beside an [ID_ERROR] of the service, whose text says something else. */
        private const val TAG_NOT_RUNNING = "not-running"

        /** The filter runs, or the user turned it off: [notRunning] is over. */
        fun clearNotRunning(context: Context) {
            context.getSystemService(NotificationManager::class.java)?.cancel(TAG_NOT_RUNNING, ID_ERROR)
        }

        const val PAUSE_15_MIN_MS = 15L * 60 * 1000
        const val PAUSE_1_H_MS = 60L * 60 * 1000
        const val DANGER_ID_BASE = 0x1000

        /** The danger alerts' group and its summary's id (below [DANGER_ID_BASE]; 3 is the app scan's progress). */
        const val GROUP_DANGER = "filter_danger"
        const val ID_DANGER_SUMMARY = 4

        /** The most danger alerts live at once; a new one cancels the oldest. */
        const val MAX_LIVE_DANGER = 5
        private const val MAX_SUMMARY_COUNT = 99

        /** One per process, like [dangerIds], kept on disk between processes. */
        @Volatile private var sharedLedger: DangerLedger? = null

        private fun ledgerFor(context: Context): DangerLedger =
            sharedLedger ?: synchronized(this) {
                sharedLedger ?: DangerLedger(store = PrefsLedgerStore(context)).also { sharedLedger = it }
            }

        /**
         * One per process, shared by every [FilterNotifications] instance. Its counter starts at a random
         * offset, so that ids of alerts posted by an earlier process are unlikely to be reused.
         */
        private val dangerIds = DangerIds(first = DANGER_ID_BASE + Random.nextInt(DANGER_ID_START_SPREAD))
        private const val DANGER_ID_START_SPREAD = 1 shl 16
    }
}
