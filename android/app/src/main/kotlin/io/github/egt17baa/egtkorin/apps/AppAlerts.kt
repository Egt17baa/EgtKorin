// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.annotation.VisibleForTesting
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
 * someone else with the phone, may read it): [AppAlertBuilder] is given only random identifiers and whether it sounds,
 * so the app, the reason and the kind cannot reach the notification, its extras, its intents, its group or the lock
 * screen.
 *
 * - Group [GROUP]; inside one [batch] (one background run, one sweep) the first one sounds, and another one only when
 *   none has sounded for [SOUND_GAP_MS]; from two active ones a silent summary ([SUMMARY_ID]) says how many there are.
 * - A new alert for an app whose alert is still up has a new tag, so that Android lets it sound; the earlier one goes
 *   once the new one is up ([finishReplacing]), so the app is never without one.
 * - Without POST_NOTIFICATIONS (Android 13+), or with the channel turned off ([canPost] false), nothing is posted and
 *   [Published.NOT_PERMITTED] is returned: no mark is stored, so [AlertSweeper] posts it once it is allowed. Every
 *   call is contained: a failure is logged ([Published.NOTHING]) and the scan goes on.
 * - Everything that posts, cancels or counts holds [LOCK], one for the process. It is the innermost but the two stores'
 *   own: nothing under it suspends, waits for `AlertSweeper.exclusive` or calls back, so the two cannot block each
 *   other. It is held during writes to disk, so the main thread never takes it: it only asks for [recountSoon].
 */
@Suppress("TooManyFunctions") // Small steps, each under the one lock.
class AppAlerts internal constructor(
    context: Context,
    private val port: AlertPort,
    private val later: CoroutineScope = background,
    /** Milliseconds of a clock that only goes forward. */
    private val clock: () -> Long = SystemClock::elapsedRealtime,
) : AppAlertSink {
    constructor(context: Context) : this(context, managerPort(context))

    private val ctx = context.applicationContext
    private val builder = AppAlertBuilder(ctx)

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

    /** When an alert last sounded, by [clock]; null: none in this process. */
    private var lastSoundMs: Long? = null

    /**
     * Apps whose alert may already be up without a record ([adoptStrays]): theirs is posted in silence. Only for the
     * sweep that found it so, however it ends ([sweepEnded]).
     */
    private var maybeUp: Set<String> = emptySet()

    /** The pending [recountSoon], if any. */
    private val recount = AtomicReference<Job?>()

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
     * Runs [block] as one background run (one `AppScanWorker` run, any mode, or one sweep): inside it the first alert
     * sounds, and any other one only when none has sounded for [SOUND_GAP_MS], whatever their kinds; the rest are
     * shown silent. A run is the coroutine that called [batch] and what it calls: a write made by another coroutine
     * meanwhile (a package event, from `AppGraph.background`) is outside the run and sounds. Nested calls are one run.
     * The run ends when the outermost [block] returns, throws or is cancelled. The run's flag is carried on the thread,
     * as a thread-context element of its coroutine, because the sink ([publish]) is not suspending: it is called inline
     * by the scanner, under `withContext` and its `Mutex`, on that coroutine.
     */
    override suspend fun <T> batch(block: suspend () -> T): T {
        if (runSounded.get() != null) return block()
        return withContext(runSounded.asContextElement(AtomicBoolean(false))) { block() }
    }

    /** Cancels [packageName]'s alert (and the summary below two alerts). Never on the main thread. */
    fun cancel(packageName: String) {
        locked("cancel") { cancelNow(packageName) }
        recountSoon()
    }

    /** A row whose action is none makes no notification call at all (a re-match of 300 rows is 300 pure calls). */
    override fun publish(
        row: AppScanResultEntity,
        trusted: Boolean,
    ): Published {
        val action = AlertPolicy.action(row, trusted)
        if (action == AlertAction.None) return Published.NOTHING
        var done = Published.NOTHING
        locked("publish") {
            done =
                when {
                    action !is AlertAction.Post -> {
                        cancelNow(row.packageName)
                        Published.RETIRED
                    }

                    canPost() -> {
                        postOrConfirm(row, AlertKind.valueOf(action.kind))
                    }

                    else -> {
                        Published.NOT_PERMITTED
                    }
                }
        }
        recountSoon()
        return done
    }

    /**
     * POSTED only when the alert is among the active notifications (general audit A-I6): Android drops a notification
     * past its per-app limit without telling the caller, and a mark stored for an alert nobody saw would never be
     * posted again. Only the alert posted for this kind counts, by the token stored with its tag ([AppAlertTags]),
     * whose random part is its post id (review andc M3).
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
        replaceOldNow()
        val name = row.packageName
        val prefix = prefixOf(row, kind)
        val known = tags.get(name)
        val same = known?.takeIf { it.token.startsWith(prefix) }
        val waiting = pending.get(name)?.takeIf { it.token.startsWith(prefix) }
        if (waiting?.confirmed == true || (same != null && isUp(same))) {
            // Before the record that says it was seen goes.
            finishReplacing(name)
            // Only this alert's record goes: one a concurrent post stored meanwhile stays (re-review andc m1).
            if (waiting != null) pending.settle(name, waiting.token) else pending.remove(name)
            return Published.POSTED
        }
        val token = prefix + AppAlertTags.newId()
        val record =
            if (waiting != null && same != null) {
                // The same alert once more: over itself, so that it does not sound if it was up after all.
                same.copy(token = token)
            } else {
                AppAlertTag(AppAlertTags.newId(), token, known?.let(::replacedBy).orEmpty())
            }
        return postNew(name, record, waiting)
    }

    /** Kind and evidence (re-review andc m2): an alert up, or confirmed, for older evidence stands for nothing new. */
    private fun prefixOf(
        row: AppScanResultEntity,
        kind: AlertKind,
    ): String = kind.name + TOKEN_SEPARATOR + AlertPolicy.evidence(row, kind) + TOKEN_SEPARATOR

    /** What a new alert replaces: [record]'s own and those it replaced, listed or not: any may be a moment late. */
    private fun replacedBy(record: AppAlertTag): Set<String> = record.earlier + record.tag

    /** Posts [name]'s alert as [record]; [waiting] is the record of an earlier post of it, never confirmed. */
    private fun postNew(
        name: String,
        record: AppAlertTag,
        waiting: PendingAlert?,
    ): Published {
        // Posted again, never confirmed: it sounds a bounded number of times (re-review andc m3, invariant 1): a gone
        // one was most likely never seen. While up, it only alerts once.
        val heard = name in maybeUp || (waiting != null && waiting.repeats >= MAX_SOUNDING_REPOSTS)
        val sounds = !heard && takeSound()
        val repeats = (waiting?.repeats ?: 0) + if (waiting != null && sounds) 1 else 0
        // Recorded before `notify` (re-review andc m4): an alert that went out is never without its records, whatever
        // fails or dies after it; one that did not go out is only posted again. The pending one first: a tag stored
        // without it would be taken for the tag of an alert that was seen.
        pending.put(name, PendingAlert(record.token, confirmed = false, repeats = repeats))
        tags.put(name, record)
        post(record, silent = !sounds)
        var live = false
        // Posted: what fails from here on is logged and does not make the alert count as not posted.
        contained("listed") { live = isUp(record) }
        if (live) {
            contained("replacement") {
                finishReplacing(name)
                pending.settle(name, record.token)
            }
        } else {
            confirmLater(name, record)
            safeLog("app alert: not listed by the system yet, left pending")
        }
        // The app counts once while its earlier alert waits for the new one to be listed.
        contained("summary") { updateSummary(up = setOf(record.tag), down = record.earlier) }
        return if (live) Published.POSTED else Published.NOTHING
    }

    /**
     * Takes down the alerts that [name]'s replaced, only once its own is up, or was seen by the user: until then the
     * app keeps the earlier one. Tried again by [recountSoon], so after every sweep too.
     */
    private fun finishReplacing(name: String) {
        val record = tags.get(name)?.takeIf { it.earlier.isNotEmpty() } ?: return
        val waiting = pending.get(name)
        val seen = waiting != null && waiting.token == record.token && waiting.confirmed
        if (!seen && !isUp(record)) return
        record.earlier.forEach(::takeDown)
        tags.put(name, record.copy(earlier = emptySet()))
    }

    /**
     * Whether an alert posted now sounds: every one outside a run ([batch]); inside, the first one and any other when
     * none has sounded for [SOUND_GAP_MS]. It does not look at the kind.
     */
    private fun takeSound(): Boolean {
        val first = runSounded.get()?.compareAndSet(false, true) ?: true
        val now = clock()
        val sounds = first || lastSoundMs.let { it == null || now - it >= SOUND_GAP_MS }
        if (sounds) lastSoundMs = now
        return sounds
    }

    /** Looks for [record]'s alert again a few times, off the scan's path; listed, it is confirmed. */
    private fun confirmLater(
        packageName: String,
        record: AppAlertTag,
    ) {
        later.launch {
            for (wait in CONFIRM_DELAYS_MS) {
                delay(wait)
                var listed = false
                locked("confirm") {
                    listed = isUp(record)
                    if (listed) pending.confirm(packageName, record.token)
                }
                if (listed) break
            }
        }
    }

    /** What the system lists, without what this process has just taken down and the list still shows. */
    private fun listed(): List<StatusBarNotification> = port.active().filterNot { it.id == ID_BASE && it.tag in GONE }

    /** Whether [record]'s alert is up: its tag and its post id. */
    private fun isUp(record: AppAlertTag): Boolean =
        listed().any { it.isAlert() && it.tag == record.tag && it.postId() == PendingAlerts.postIdOf(record.token) }

    /** Takes down the alert [tag], which no later alert ever has: a random one, or an earlier version's. */
    private fun takeDown(tag: String) {
        port.cancel(tag, ID_BASE)
        GONE += tag
        if (GONE.size > MAX_GONE) GONE.remove(GONE.first())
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
        pending.remove(packageName)
        if (!OLD_REPLACED.get()) takeDown(packageName)
        val record = tags.get(packageName)
        val down = record?.let { it.earlier + it.tag }.orEmpty()
        down.forEach(::takeDown)
        if (record != null) tags.remove(packageName)
        replaceOldNow()
        contained("summary") { updateSummary(down = down + packageName) }
    }

    override fun packageOf(n: StatusBarNotification): String? {
        val tag = n.tag?.takeIf { n.id == ID_BASE }
        // One of an earlier version, not replaced yet ([replaceOld]).
        return if (tag == null || AppAlertTags.isTag(tag)) tag?.let(tags::packageOf) else tag
    }

    /** The alerts up whose app is not known, the newest first. */
    private fun strays(): List<StatusBarNotification> =
        listed().filter { it.isAlert() && packageOf(it) == null }.sortedByDescending { it.postTime }

    /**
     * Storage that takes no write forgets, with the process, whose each alert is and which rows were alerted. An alert
     * is not posted again for that: an app that merits one, has no mark and none known to be up takes one of the
     * alerts up without an owner (they all say the same), but only of those over the number of apps with a mark and
     * no alert known to be up, which may be theirs: a record left on a full disk may be of an older alert. When the
     * ones left might be its own too, its alert is posted, in silence ([maybeUp]): better one twice than none.
     */
    override suspend fun adoptStrays(claims: suspend () -> List<AlertClaim>) {
        replaceOld()
        var any = false
        locked("strays") { any = strays().isNotEmpty() }
        if (!any) return
        val merited = claims()
        locked("adoption") {
            val marked =
                merited.count { it.row.alertedKind == it.kind.name && !isRecordUp(it.row.packageName) }
            val waiting = merited.filter { it.row.alertedKind == null && !isKnownShown(it.row.packageName) }
            val strays = strays()
            val adopted = waiting.zip(strays.take((strays.size - marked).coerceAtLeast(0)))
            for ((claim, stray) in adopted) {
                val postId = stray.postId() ?: continue
                tags.put(claim.row.packageName, AppAlertTag(stray.tag, prefixOf(claim.row, claim.kind) + postId))
            }
            if (strays.size > adopted.size) {
                maybeUp = waiting.drop(adopted.size).mapTo(HashSet()) { it.row.packageName }
            }
        }
    }

    /** The alert last recorded for the app [name] is up, or was seen: a record left on a full disk may be older. */
    private fun isKnownShown(name: String): Boolean = pending.get(name)?.confirmed == true || isRecordUp(name)

    private fun isRecordUp(packageName: String): Boolean = tags.get(packageName)?.let(::isUp) == true

    /**
     * What a sweep leaves up is what is merited. The alert of an app that merits none goes also when its row has no
     * mark to say so (the mark was not written, or the app was trusted just before its alert went out); one posted
     * after [claims] was asked for stays, for the next sweep.
     *
     * When a tag's record is lost (storage that cannot be read, and a new process) its alert cannot be told from
     * another's; as every alert says the same, only how many there are matters. The oldest ones over the number of apps
     * with a mark and no alert known to be up go; the others stay, and are not posted again (their rows are marked).
     * Every sweep ends here, so it is followed by [recountSoon]: what a process that died left half done is finished
     * then.
     */
    override suspend fun trimStrays(claims: suspend () -> List<AlertClaim>) {
        recountSoon()
        var any = false
        var known = emptyMap<String, AppAlertTag?>()
        locked("strays") {
            replaceOldNow()
            val up = listed().filter { it.isAlert() || it.isOld() }
            any = up.isNotEmpty()
            known = up.mapNotNull(::packageOf).toSet().associateWith(tags::get)
        }
        if (!any) return
        val merited = claims()
        val names = merited.mapTo(HashSet()) { it.row.packageName }
        // Of the same record as before the rows were read: not of an alert posted meanwhile.
        val before = known.filterKeys { it !in names }
        locked("alerts not merited") {
            before.filter { (name, was) -> tags.get(name)?.token == was?.token }.keys.forEach(::cancelNow)
        }
        locked("strays") {
            val marked = merited.count { it.row.alertedKind != null && !isRecordUp(it.row.packageName) }
            val extra = strays().drop(marked).map { it.tag }
            extra.forEach(::takeDown)
            if (extra.isNotEmpty()) updateSummary(down = extra.toSet())
        }
    }

    override fun sweepEnded() = locked("sweep end") { maybeUp = emptySet() }

    /**
     * The alerts of an earlier version: each is replaced by one as they are now, in silence, with identifiers of its
     * own, and is taken down only once the new one is up. One that is not stays as it was and is tried again on the
     * next call (at start, before any alert is touched, in every sweep, and by [recountSoon]).
     */
    fun replaceOld() {
        if (OLD_REPLACED.get()) return
        locked("earlier alerts") { replaceOldNow() }
        recountSoon()
    }

    private fun replaceOldNow() {
        if (OLD_REPLACED.get()) return
        contained("earlier alerts") {
            val active = listed()
            val old = active.filter { it.isOld() }
            // All the new ones, in random order, and then the old ones: which one replaces which is not told.
            old.shuffled(SecureRandom()).forEach(::postReplacement)
            val replaced = old.map { it.tag }.filter(::isRecordUp)
            replaced.forEach(::takeDown)
            val oldSummary = active.any { it.id == SUMMARY_ID && it.notification.group != GROUP }
            if (old.isNotEmpty() || oldSummary) updateSummary(down = replaced.toSet())
            OLD_REPLACED.set(replaced.size == old.size)
        }
    }

    /** Posts, unless it is up already, the alert that replaces [old]; it stands for what [old] stood for. */
    private fun postReplacement(old: StatusBarNotification) {
        val name = old.tag
        val known = tags.get(name)
        if (known != null && isUp(known)) return
        val record = known ?: AppAlertTag(AppAlertTags.newId(), renewed(old.postId()))
        if (known == null) {
            // The earlier one was listed, so it was shown: this is what a record of it says from now on.
            val waiting = pending.get(name)?.takeIf { it.token == old.postId() }
            if (waiting != null) pending.put(name, waiting.copy(token = record.token, confirmed = true))
            tags.put(name, record)
        }
        post(record, silent = true)
    }

    /** [token] with a new random part. */
    private fun renewed(token: String?): String {
        val known = token?.takeIf { TOKEN_SEPARATOR in it && it.length <= PendingAlerts.MAX_TOKEN }
        return known?.substringBeforeLast(TOKEN_SEPARATOR).orEmpty() + TOKEN_SEPARATOR + AppAlertTags.newId()
    }

    /** One of this version's alerts, whosever it is. */
    private fun StatusBarNotification.isAlert(): Boolean = id == ID_BASE && tag?.let(AppAlertTags::isTag) == true

    /** An alert of an earlier version, whose tag is not a random one. */
    private fun StatusBarNotification.isOld(): Boolean = id == ID_BASE && tag?.let(AppAlertTags::isTag) == false

    private fun StatusBarNotification.postId(): String? = notification.extras?.getString(EXTRA_POST)

    private fun post(
        record: AppAlertTag,
        silent: Boolean,
    ) {
        if (!channelReady.get()) contained("channel") { createChannel() }
        port.notify(record.tag, ID_BASE, builder.alert(record.tag, PendingAlerts.postIdOf(record.token), silent))
    }

    /**
     * Counts the alerts up again a few times ([RECOUNT_DELAYS_MS]), when Android's list has caught up: something was
     * posted or cancelled, or the user took one down or opened it. A new call starts the wait again, so it ends that
     * long after the last one. What a replacement left to do is done first. It returns at once and takes no lock, so
     * it can be called on the main thread; it runs in the process's own scope, whatever becomes of the caller.
     * [counted] is called once: after the first count, or when a new call stops the wait before it.
     */
    fun recountSoon(counted: () -> Unit = {}): Job {
        val first = Job()
        first.invokeOnCompletion { counted() }
        val job =
            later.launch {
                for (wait in RECOUNT_DELAYS_MS) {
                    delay(wait)
                    locked("replacement") {
                        replaceOldNow()
                        tags.all().keys.forEach(::finishReplacing)
                    }
                    locked("summary") { updateSummary() }
                    first.complete()
                }
            }
        job.invokeOnCompletion { first.complete() }
        recount.getAndSet(job)?.cancel()
        return job
    }

    /**
     * Posts or updates the summary from two active alerts, whatever their kind, and cancels it below two. [up] were
     * just posted and [down] just cancelled: they count so, not as the list says, which may not show it yet. A list
     * that cannot be read changes nothing (it throws before the summary is touched, and the caller logs it).
     */
    private fun updateSummary(
        up: Set<String> = emptySet(),
        down: Set<String> = emptySet(),
    ) {
        val active = listed()
        val count = (active.filter { it.isAlert() || it.isOld() }.mapTo(HashSet()) { it.tag } + up - down).size
        if (count >= 2) {
            val summary = builder.summary(count)
            // Android ignores updates that come too often: one that would change nothing is not sent.
            if (active.none { it.id == SUMMARY_ID && it.says(summary) }) port.notify(null, SUMMARY_ID, summary)
        } else {
            port.cancel(null, SUMMARY_ID)
        }
    }

    private fun StatusBarNotification.says(summary: Notification): Boolean =
        tag == null && notification.group == summary.group &&
            notification.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ==
            summary.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()

    /** [block], [contained], alone with everything else that posts, cancels or counts. */
    private inline fun locked(
        what: String,
        block: () -> Unit,
    ) = synchronized(LOCK) { contained(what, block) }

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
        /** Where what is looked at again a moment later runs: it lives as long as the process, whoever asked for it. */
        @VisibleForTesting
        internal var background: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        const val CHANNEL = "app_alerts"

        /** Above every id of the filter's alerts (at most 0x111000), so no id per app is needed. */
        const val ID_BASE = 0x200000
        const val SUMMARY_ID = ID_BASE + 1

        /** The one group of every app alert. */
        const val GROUP = "app_alerts"

        /** The extra that tells one posted alert from another of the same app: a random id, and nothing else. */
        internal const val EXTRA_POST = "io.github.egt17baa.egtkorin.alert_post"
        private const val TOKEN_SEPARATOR = PendingAlerts.TOKEN_SEPARATOR

        /** How many times a never-confirmed, gone alert is posted again sounding (re-review andc m3). */
        internal const val MAX_SOUNDING_REPOSTS = 3

        /** Inside a run, how long after the last sound another alert sounds. */
        internal const val SOUND_GAP_MS = 60_000L

        /** When [recountSoon] counts after the last change: at 0.3, 1 and 3 s. */
        private val RECOUNT_DELAYS_MS = listOf(300L, 700L, 2_000L)

        /** Posting, cancelling and counting, one at a time in the whole process. */
        private val LOCK = Any()

        /** No alert of an earlier version is left ([replaceOld]): one answer for the process, as [GONE]. */
        private val OLD_REPLACED = AtomicBoolean(false)

        /** The last tags taken down, whoever did it, under [LOCK]: the list may still show them for a moment. */
        private val GONE = LinkedHashSet<String>()
        private const val MAX_GONE = 1_000

        /** As a new process finds it: nothing taken down or replaced. */
        @VisibleForTesting
        internal fun forget() =
            synchronized(LOCK) {
                GONE.clear()
                OLD_REPLACED.set(false)
            }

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
        RiskReason.KEYBOARD_SELECTED to R.string.apps_reason_keyboard_selected,
        RiskReason.AUTOFILL_SELECTED to R.string.apps_reason_autofill_selected,
        RiskReason.DEFAULT_SMS_APP to R.string.apps_reason_default_sms_app,
        RiskReason.DECLARES_VPN to R.string.apps_reason_declares_vpn,
        RiskReason.MICROPHONE to R.string.apps_reason_microphone,
    )
