// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.graphics.drawable.Icon
import android.os.Bundle
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.text.DisplayText
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * The file alerts (spec Plan 5b §5.7, Task 17): channel «Avisos de archivos» ([CHANNEL], high importance), one
 * notification per file row (tag [pathTag]) or quarantine row (tag [quarantineTag]), id [ID]. It is the queue's
 * [FileAlertSink]: [publish] posts what [FileAlertKind.of] says the row merits, or cancels it; the caller decides when
 * (from the stored mark) and writes the mark from what it returns.
 *
 * - [FileAlertKind.MOVED] (a quarantine row): never grouped, with sound; «Restaurar», «Borrar», «Ver detalles», which
 *   only open the app [N15].
 * - [FileAlertKind.NOT_MOVED]: never grouped, with sound; it says why (`files_not_moved_*`, or
 *   `files_move_failed_other` for a cause EgtKorin does not know); «Ver detalles».
 * - [FileAlertKind.RISK]: group [GROUP_RISK]; inside one [batch] only the first sounds; from two a silent count-only
 *   summary ([SUMMARY_ID]); «Mover a cuarentena» (to [FileActionReceiver]) and «Ver detalles».
 * - [FileAlertKind.STALKERWARE_LIST]: as a risk, but it only says to open EgtKorin, with «Ver detalles» alone: whoever
 *   looks at the phone, or reads its notifications, learns neither the file nor what was found.
 * - The name is someone else's text: [DisplayText.clean], 40 characters, with its folder (its last segment, cleaned) as
 *   the sub text; never the whole path. Lock screen (CRY-009): private, public version «EgtKorin» and
 *   `files_alert_public`. Every action asks to unlock the phone.
 * - Notifications not allowed, or this channel off ([canPost]): nothing is posted, [Published.NOT_PERMITTED]. Every
 *   call is contained: a failure is logged ([Published.NOTHING]) and the queue goes on.
 * - [Published.POSTED] only once the alert is among the active notifications ([postOrConfirm]); one the system did not
 *   list is left unmarked, so the next sweep posts it again. An alert waiting for that list and read back after a
 *   restart, when it is no longer shown, is posted again once, silently ([GROUP_SILENT], M-7).
 * - Android keeps about 50 notifications per app and drops the next ones without telling (D-4): at most
 *   [MAX_LIVE_RISK] risk alerts are live, an older one is folded into the summary's count, and before a «moved» or
 *   «not moved» alert the oldest risk alerts are folded until the app has fewer than [ROOM_AT] notifications.
 */
@Suppress("TooManyFunctions") // Small builders, one per notification part.
class FileAlerts internal constructor(
    context: Context,
    private val port: AlertPort,
    private val confirmIn: CoroutineScope? = null,
) : FileAlertSink {
    constructor(context: Context) : this(
        context,
        AppAlerts.managerPort(context),
        CoroutineScope(SupervisorJob() + Dispatchers.Default),
    )

    private val ctx = context.applicationContext

    /** «A risk alert already sounded in this pass», carried by the pass's coroutine (see `AppAlerts.batch`). */
    private val passSounded = ThreadLocal<AtomicBoolean?>()
    private val channelReady = AtomicBoolean(false)

    /**
     * Per tag, the alert posted but not listed yet by the system ([postOrConfirm]). Kept on disk too (M-7), so a
     * restart does not forget it; read back, an entry is [quiet][Waiting.quiet].
     */
    private val pending: ConcurrentHashMap<String, Waiting> by lazy { restored() }
    private val waitingFile by lazy { ctx.getSharedPreferences(PENDING_FILE, Context.MODE_PRIVATE) }

    /**
     * An alert posted with [token] for the content [version] ([versionOf]) and not confirmed at once; [settled]: listed
     * later, or seen by the user. [quiet]: read back after a restart, when it cannot be told whether the user swiped it
     * away; posted again, it is silent.
     */
    private data class Waiting(
        val token: String,
        val version: String,
        val settled: Boolean = false,
        val quiet: Boolean = false,
    )

    /** Risk alerts taken off the shade to keep room ([foldOldest]); the summary still counts them. */
    private val folded: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Per live risk tag, the order it was posted in (older first when folding). */
    private val riskOrder = ConcurrentHashMap<String, Long>()
    private val posts = AtomicLong()

    /** Creates (or renames) the channel; Android keeps the user's own changes to it. */
    fun createChannel() {
        val name = ctx.getString(R.string.files_alert_channel)
        val channel = NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_HIGH)
        channel.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        ctx.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        channelReady.set(true)
    }

    /** Whether an alert would be shown now: notifications allowed and this channel not turned off. */
    @Suppress("TooGenericExceptionCaught") // A notification state that cannot be read is "cannot post".
    fun canPost(): Boolean =
        try {
            val manager = ctx.getSystemService(NotificationManager::class.java)
            manager != null &&
                manager.areNotificationsEnabled() &&
                channelOn(manager)
        } catch (e: RuntimeException) {
            safeLog("file alert: notification state unreadable", e)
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

    /** One pass of the queue: inside it only the first risk alert sounds. Nested calls are one pass. */
    override suspend fun <T> batch(block: suspend () -> T): T {
        if (passSounded.get() != null) return block()
        return withContext(passSounded.asContextElement(AtomicBoolean(false))) { block() }
    }

    override fun publish(
        row: FileScanResultEntity?,
        quarantined: QuarantineEntity?,
    ): Published = publish(row, quarantined, quiet = false)

    /** As the sink's [publish]; [quiet] (a sweep's) shows a risk alert silently in its group, whatever the pass. */
    fun publish(
        row: FileScanResultEntity?,
        quarantined: QuarantineEntity?,
        quiet: Boolean,
    ): Published {
        var done = Published.NOTHING
        contained("publish") {
            done =
                when {
                    quarantined != null -> {
                        if (row != null) cancelNow(pathTag(row.path))
                        publishHeld(quarantined)
                    }

                    row != null -> {
                        publishRow(row, quiet)
                    }

                    else -> {
                        Published.NOTHING
                    }
                }
        }
        return done
    }

    /**
     * The alert of [tag] posted with [token] was listed by the system, or the user tapped it, used one of its actions
     * or swiped it away (I-2): it was shown, and the next publish does not post it again. Any other token settles
     * nothing.
     */
    fun seen(
        tag: String,
        token: String,
    ) {
        // Written to disk inside the map's compute (review m8): a cancel or publish of the tag cannot come between.
        pending.computeIfPresent(tag) { _, w ->
            if (w.token == token) w.copy(settled = true).also { keep(tag, it) } else w
        }
    }

    /** Cancels the alert of [tag] ([pathTag] or [quarantineTag]), and the summary below two risk alerts. */
    fun cancel(tag: String) {
        contained("cancel") { cancelNow(tag) }
    }

    private fun publishRow(
        row: FileScanResultEntity,
        quiet: Boolean,
    ): Published {
        val kind = FileAlertKind.of(row)
        val tag = pathTag(row.path)
        return when {
            kind == null -> {
                cancelNow(tag)
                Published.RETIRED
            }

            !canPost() -> {
                Published.NOT_PERMITTED
            }

            else -> {
                postOrConfirm(tag, kind, versionOf(row)) { silent -> postRow(row, kind, tag, quiet, silent) }
            }
        }
    }

    private fun publishHeld(q: QuarantineEntity): Published {
        val tag = quarantineTag(q.id)
        return when {
            FileAlertKind.of(q) == null -> {
                cancelNow(tag)
                Published.RETIRED
            }

            !canPost() -> {
                Published.NOT_PERMITTED
            }

            else -> {
                postOrConfirm(tag, FileAlertKind.MOVED, versionOf(q)) { silent -> postHeld(q, tag, silent) }
            }
        }
    }

    /**
     * POSTED only when the alert is among the active notifications (item 19, the files' side of general audit A-I6):
     * Android drops a notification past its per-app limit without telling the caller, and a mark stored for an alert
     * nobody saw would never be posted again. Only the alert posted for this [kind] counts, by its [EXTRA_POST] token.
     *
     * The check never waits (no sleep on the queue's path). The system lists an alert a moment after `notify` (I-2):
     * one not listed yet is kept as [pending] and NOTHING is returned (no mark). Off the queue's path, [confirmLater]
     * looks for it again a few times; the user's tap, action or swipe also reports it ([seen]). The next publish of
     * the same alert (the next sweep or pass) first looks at that pending one: listed or [seen], it is POSTED without
     * posting it again (no second sound); never listed nor seen (dropped), it is posted again. Bounded: at most one
     * post per alert per publish, and the sweeps that publish again run only at their own times.
     *
     * Review I-3: a pending alert stands only for the content it was posted for ([version]: the hash and the file's
     * identity): new content at the same path is posted, whatever happened to the old alert.
     */
    private fun postOrConfirm(
        tag: String,
        kind: FileAlertKind,
        version: String,
        post: (silent: Boolean) -> String,
    ): Published {
        val waiting =
            forget(tag)?.takeIf { it.token.startsWith(kind.token + TOKEN_SEPARATOR) && it.version == version }
        val shown = waiting != null && (waiting.settled || isLive(tag, waiting.token))
        val quiet = waiting?.quiet == true
        val live =
            shown ||
                post(quiet).let { token ->
                    isLive(tag, token).also { listed ->
                        if (!listed) waitFor(tag, Waiting(token, version, quiet = quiet))
                    }
                }
        return if (live) Published.POSTED else Published.NOTHING
    }

    private fun waitFor(
        tag: String,
        waiting: Waiting,
    ) {
        val token = waiting.token
        pending.compute(tag) { _, _ -> waiting.also { keep(tag, it) } }
        safeLog("file alert: not listed by the system yet, left pending")
        confirmLater(tag, token)
    }

    /** Off the queue's path: looks for the alert again a few times, and settles it once the system lists it. */
    private fun confirmLater(
        tag: String,
        token: String,
    ) {
        val scope = confirmIn ?: return
        scope.launch {
            var step = 0
            while (step < CONFIRM_STEPS_MS.size && stillWaiting(tag, token)) {
                delay(CONFIRM_STEPS_MS[step++])
                if (listedNow(tag, token)) seen(tag, token)
            }
        }
    }

    /** Drops the waiting alert of [tag], on disk too (inside the map's compute, review m8); returns it. */
    private fun forget(tag: String): Waiting? {
        var old: Waiting? = null
        pending.computeIfPresent(tag) { _, w ->
            old = w
            keep(tag, null)
            null
        }
        return old
    }

    /** Writes [waiting] of [tag] to disk ([PENDING_FILE]), or removes it when null; a failure is logged. */
    private fun keep(
        tag: String,
        waiting: Waiting?,
    ) {
        contained("keep pending") {
            val edit = waitingFile.edit()
            val value = waiting?.let { it.token + VERSION_SEPARATOR + it.version + if (it.settled) SEEN else "" }
            if (value == null) edit.remove(tag) else edit.putString(tag, value)
            edit.apply()
        }
    }

    /** The waiting alerts read back from disk, all [quiet][Waiting.quiet]; an unreadable file is none. */
    private fun restored(): ConcurrentHashMap<String, Waiting> {
        val map = ConcurrentHashMap<String, Waiting>()
        contained("restore pending") {
            for ((tag, value) in waitingFile.all) {
                val text = (value as? String)?.takeIf { isTag(tag) } ?: continue
                // An entry with no version (written before review I-3) matches no content: it is posted again.
                val parts = text.removeSuffix(SEEN).split(VERSION_SEPARATOR, limit = 2)
                val version = parts.getOrElse(1) { NO_VERSION }
                map[tag] = Waiting(parts[0], version, settled = text.endsWith(SEEN), quiet = true)
            }
        }
        return map
    }

    private fun stillWaiting(
        tag: String,
        token: String,
    ): Boolean = pending[tag]?.let { it.token == token && !it.settled } == true

    @Suppress("TooGenericExceptionCaught") // A list that cannot be read is "not listed".
    private fun listedNow(
        tag: String,
        token: String,
    ): Boolean =
        try {
            isLive(tag, token)
        } catch (e: RuntimeException) {
            safeLog("file alert: active list unreadable", e)
            false
        }

    private fun isLive(
        tag: String,
        token: String,
    ): Boolean = port.active().any { it.tag == tag && it.id == ID && it.postToken() == token }

    private fun StatusBarNotification.postToken(): String? = notification.extras?.getString(EXTRA_POST)

    /** A fresh token for an alert of [kind]: its kind and a random id. */
    private fun newToken(kind: FileAlertKind): String = kind.token + TOKEN_SEPARATOR + UUID.randomUUID()

    /** Marks [builder]'s alert of [tag] with [token], also in the intent its swipe sends ([seen]). */
    private fun stamp(
        builder: Notification.Builder,
        tag: String,
        token: String,
    ) {
        builder.addExtras(Bundle().apply { putString(EXTRA_POST, token) })
        builder.setDeleteIntent(FileIntents.seen(ctx, tag, token))
    }

    /** In the group of risks; it sounds if it is the first of its pass and not [muted]. */
    private fun groupRisk(
        builder: Notification.Builder,
        muted: Boolean,
    ) {
        builder.setGroup(GROUP_RISK)
        val sounded = passSounded.get()
        if (muted || (sounded != null && !sounded.compareAndSet(false, true))) {
            builder.setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        }
    }

    /** A file of the stalkerware list: nothing outside the app says which one, where, or what was found. */
    private fun neutral(builder: Notification.Builder) {
        builder
            .setContentTitle(ctx.getString(R.string.files_alert_public))
            .body(ctx.getString(R.string.apps_alert_open))
    }

    private fun risk(
        builder: Notification.Builder,
        row: FileScanResultEntity,
        name: String,
        token: String,
    ) {
        builder
            .setContentTitle(ctx.getString(R.string.files_alert_risk_title, name))
            .body(ctx.getString(R.string.files_alert_risk_text))
        row.sha256?.let { sha ->
            builder.addAction(action(R.string.files_alert_quarantine, FileIntents.move(ctx, row.path, sha, token)))
        }
    }

    /** Posts [row]'s alert of [kind], [silent] when it is posted again after a restart (M-7); returns its token. */
    private fun postRow(
        row: FileScanResultEntity,
        kind: FileAlertKind,
        tag: String,
        quiet: Boolean,
        silent: Boolean,
    ): String {
        if (!channelReady.get()) contained("channel") { createChannel() }
        val file = File(row.path)
        val name = shownName(file.name)
        val token = newToken(kind)
        val details = FileIntents.details(ctx, row.path, token)
        val builder = base(details).setAutoCancel(true)
        val listed = kind == FileAlertKind.STALKERWARE_LIST
        if (!listed) folderOf(file.parent)?.let(builder::setSubText)
        if (kind.isRisk) {
            groupRisk(builder, muted = quiet || silent)
            if (listed) neutral(builder) else risk(builder, row, name, token)
        } else {
            // NOT_MOVED: a known match whose move failed, with its reason; never grouped, never muted but when posted
            // again after a restart (M-7).
            if (silent) builder.silentAlone()
            builder
                .setContentTitle(ctx.getString(R.string.files_alert_not_moved_title, name))
                .body(ctx.getString(moveFailureText(row.moveFailure ?: MoveFailure.OTHER)))
        }
        builder.addAction(action(R.string.files_alert_details, details))
        stamp(builder, tag, token)
        if (kind.isRisk) {
            contained("fold") { liveRisks(tag).let { foldOldest(it, it.size + 1 - MAX_LIVE_RISK) } }
        } else {
            contained("room") { makeRoom(tag) }
        }
        posted(tag, kind.isRisk)
        port.notify(tag, ID, builder.build())
        // Posted: a summary that cannot be counted is logged and does not make the alert count as not posted.
        contained("summary") { updateSummary(tag, nowRisk = kind.isRisk) }
        return token
    }

    /** Posts [q]'s «moved» alert, [silent] as for [postRow]; returns the token it carries. */
    private fun postHeld(
        q: QuarantineEntity,
        tag: String,
        silent: Boolean,
    ): String {
        if (!channelReady.get()) contained("channel") { createChannel() }
        val token = newToken(FileAlertKind.MOVED)
        val details = FileIntents.quarantineDetails(ctx, q.id, token)
        val builder =
            base(details)
                .setAutoCancel(true)
                .setContentTitle(ctx.getString(R.string.files_alert_moved_title, shownName(q.originalName)))
                .body(ctx.getString(R.string.files_alert_moved_text))
                .addAction(action(R.string.files_alert_restore, FileIntents.restore(ctx, q.id, token)))
                .addAction(action(R.string.files_alert_delete, FileIntents.delete(ctx, q.id, token)))
                .addAction(action(R.string.files_alert_details, details))
        folderOf(q.originalDir)?.let(builder::setSubText)
        if (silent) builder.silentAlone()
        stamp(builder, tag, token)
        contained("room") { makeRoom(tag) }
        posted(tag, risk = false)
        port.notify(tag, ID, builder.build())
        contained("summary") { updateSummary(tag, nowRisk = false) }
        return token
    }

    /** Cancels; a summary that cannot be counted afterwards is logged and does not undo the cancel. */
    private fun cancelNow(tag: String) {
        forget(tag)
        folded.remove(tag)
        riskOrder.remove(tag)
        port.cancel(tag, ID)
        contained("summary") { updateSummary(tag, nowRisk = false) }
    }

    /**
     * Posts or updates the count-only summary from two active risk alerts, and cancels it below two. [changed] was
     * just posted or cancelled: it is counted from [nowRisk], not from the list, which may not show it yet.
     */
    private fun updateSummary(
        changed: String,
        nowRisk: Boolean,
    ) {
        val others = port.active().count { it.id == ID && it.tag != changed && it.isRisk() }
        val count = others + folded.count { it != changed } + if (nowRisk) 1 else 0
        if (count >= 2) port.notify(null, SUMMARY_ID, summary(count)) else port.cancel(null, SUMMARY_ID)
    }

    private fun StatusBarNotification.isRisk(): Boolean = notification.group == GROUP_RISK

    /** [tag] is about to be posted: no longer folded; a risk alert joins the live ones, newest. */
    private fun posted(
        tag: String,
        risk: Boolean,
    ) {
        folded.remove(tag)
        if (risk) riskOrder[tag] = posts.incrementAndGet() else riskOrder.remove(tag)
    }

    /** The live risk alerts but [except], oldest first (one posted before this process started is the oldest). */
    private fun liveRisks(except: String): List<StatusBarNotification> =
        port
            .active()
            .filter { it.id == ID && it.tag != except && it.isRisk() }
            .sortedWith(compareBy({ riskOrder[it.tag] ?: -1L }, { it.postTime }))

    /** Takes the first [count] of [risks] off the shade; the summary counts them ([updateSummary]). */
    private fun foldOldest(
        risks: List<StatusBarNotification>,
        count: Int,
    ) {
        for (n in risks.take(count.coerceAtLeast(0))) {
            val tag = n.tag ?: continue
            folded += tag
            riskOrder.remove(tag)
            port.cancel(tag, ID)
        }
    }

    /** Before an alert that must be seen: folds risk alerts until the app has fewer than [ROOM_AT] notifications. */
    private fun makeRoom(tag: String) {
        val excess = port.active().count { !(it.tag == tag && it.id == ID) } + 1 - ROOM_AT
        if (excess > 0) foldOldest(liveRisks(tag), excess)
    }

    private fun summary(count: Int): Notification =
        base(AppIntents.openApp(ctx))
            .setContentTitle(ctx.resources.getQuantityString(R.plurals.files_alert_risk_summary, count, count))
            .setGroup(GROUP_RISK)
            .setGroupSummary(true)
            .setGroupAlertBehavior(Notification.GROUP_ALERT_CHILDREN)
            .setOnlyAlertOnce(true)
            .build()

    /**
     * What every alert has: channel, icon, tap, private on the lock screen with the generic public version; an alert
     * updated in place does not sound again (I-2).
     */
    private fun base(tap: PendingIntent): Notification.Builder =
        Notification
            .Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(tap)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion())

    /** The lock screen's version: the app name and a generic line; no name, folder, reason or action. */
    private fun publicVersion(): Notification =
        Notification
            .Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.app_name))
            .setContentText(ctx.getString(R.string.files_alert_public))
            .build()

    /**
     * Silent (M-7): Android mutes a group child whose group alerts by its summary; [GROUP_SILENT] has no summary, so
     * the alert is shown alone, without sound.
     */
    private fun Notification.Builder.silentAlone(): Notification.Builder =
        setGroup(GROUP_SILENT).setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)

    private fun Notification.Builder.body(text: String): Notification.Builder =
        setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))

    /** Every action needs the phone unlocked (CRY-009): the system asks for it before sending the intent. */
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

    @Suppress("TooGenericExceptionCaught") // Contained: an alert never stops the queue (SecurityException included).
    private inline fun contained(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: Exception) {
            safeLog("file alert: $what failed", e)
        }
    }

    companion object {
        const val CHANNEL = "file_alerts"

        /** Above the app alerts' ids (0x200000 and 0x200001), so they never meet. */
        const val ID = 0x210000
        const val SUMMARY_ID = 0x210001
        const val GROUP_RISK = "file_alerts_risk"

        /** The group of a «moved» or «not moved» alert posted again silently after a restart (M-7). */
        const val GROUP_SILENT = "file_alerts_silent"

        /** Risk alerts shown one by one at most; the rest only in the summary's count (D-4). */
        const val MAX_LIVE_RISK = 5

        /** A «moved» or «not moved» alert is posted with fewer than this many notifications (Android drops at 50). */
        const val ROOM_AT = 45

        /** The extra that tells one posted alert from another of the same tag: its kind and a fresh id. */
        private const val EXTRA_POST = "io.github.egt17baa.egtkorin.file_alert_post"
        private const val TOKEN_SEPARATOR = ":"

        /** The waiting alerts kept on disk (M-7): tag → token, with [SEEN] once listed or seen. */
        private const val PENDING_FILE = "file_alerts_pending"
        private const val SEEN = "|seen"
        private const val VERSION_SEPARATOR = "|"

        /** In the version of a file of the stalkerware list. Kept on the phone, never in the alert. */
        private const val LISTED = "listed"

        /** The version of an entry kept before versions existed: never equal to [versionOf]'s. */
        private const val NO_VERSION = "?"

        /**
         * What a row's alert is about (review I-3, N4): its hash, size, date, five-field identity, and the reason its
         * move failed (another reason is alerted again), and
         * whether it is in the stalkerware list.
         */
        internal fun versionOf(row: FileScanResultEntity): String =
            listOf(row.sha256, row.size, row.mtimeMs, row.dev, row.ino, row.mtimeNs, row.ctimeNs, row.moveFailure)
                .plus(listOfNotNull(LISTED.takeIf { row.findings.sayListed() }))
                .joinToString(",")

        /** The content a «moved» alert is about: its quarantine entry and hash. */
        internal fun versionOf(q: QuarantineEntity): String = listOf(q.id, q.sha256, q.size).joinToString(",")

        /** When a pending alert is looked for again, off the queue's path: about 0.3 s, 1 s and 3 s after `notify`. */
        private val CONFIRM_STEPS_MS = longArrayOf(300, 700, 2_000)

        private const val PATH_PREFIX = "f:"
        private const val QUARANTINE_PREFIX = "q:"
        private const val TAG_BYTES = 8
        private const val MAX_NAME = 40

        /** What a name that is only hidden characters shows (never the path). */
        private const val NO_NAME = "?"

        /** The alert of a file row: `f:` and 16 hex digits of the SHA-256 of its path (no path in the tag). */
        fun pathTag(path: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(path.toByteArray(Charsets.UTF_8))
            return PATH_PREFIX + digest.take(TAG_BYTES).joinToString("") { "%02x".format(it) }
        }

        /** The alert of a quarantine row: `q:` and its id. */
        fun quarantineTag(id: String): String = QUARANTINE_PREFIX + id

        /** Whether [tag] is one of these alerts' tags. */
        internal fun isTag(tag: String?): Boolean {
            val t = tag ?: return false
            return t.startsWith(PATH_PREFIX) || t.startsWith(QUARANTINE_PREFIX)
        }

        /** A file's name as an alert shows it: one clean line of at most 40 characters. */
        internal fun shownName(name: String): String = DisplayText.clean(name, NO_NAME, MAX_NAME)

        /** The last segment of [dir], cleaned; null when there is none. */
        internal fun folderOf(dir: String?): String? {
            val name = dir?.let { File(it).name }?.takeIf { it.isNotBlank() } ?: return null
            return DisplayText.clean(name, NO_NAME, MAX_NAME)
        }

        /** The text of a failed move (spec §5.7; legal opinion 2026-12-11, C6 as amended by A6). */
        internal fun moveFailureText(f: MoveFailure): Int =
            when (f) {
                MoveFailure.SD_READ_ONLY -> R.string.files_not_moved_sd_read_only
                MoveFailure.NO_PERMISSION -> R.string.files_not_moved_no_permission
                MoveFailure.PROVIDER_REFUSED_DELETE -> R.string.files_not_moved_provider_refused_delete
                MoveFailure.NO_SPACE -> R.string.files_not_moved_no_space
                MoveFailure.OTHER -> R.string.files_move_failed_other
            }
    }
}
