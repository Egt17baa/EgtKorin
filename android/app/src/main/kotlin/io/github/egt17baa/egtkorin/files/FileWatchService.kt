// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * «Vigilancia de archivos» (spec Plan 5b §5.4, §5.7; the user's decision 3): the foreground service that keeps the
 * watch running while the filter is off. Type `specialUse` (manifest, `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`), not
 * exported; its own ongoing notification ([NOTIFICATION_ID]) in its own low-importance channel ([CHANNEL]).
 *
 * It decides nothing: [WatchCoordinator] starts it when the owner is `SERVICE`, and the service hosts the watch once it
 * is in the foreground ([WatchCoordinator.serviceAttached]). When the coordinator no longer wants it
 * ([WatchCoordinator.serviceWanted] false: the filter took the watch, the switch went off), it stops itself, with the
 * last start id it saw (a start Android accepted but did not deliver yet must reach [onStartCommand] first, as in the
 * filter's service). If Android refuses its foreground start, it tells the coordinator
 * ([WatchCoordinator.serviceRefused]: the 15-minute check covers) and stops. Its callbacks only post work; nothing
 * blocks the main thread.
 *
 * Its notification is true in every state it runs (decisions-7 §30.1): it follows [WatchCoordinator.serviceNotice],
 * so «Revisando los archivos nuevos de Descargas» only while a watcher of this service runs; while the access cannot
 * be read, the existing «no pudo leer si tiene el permiso… se vuelve a intentar»; else the stopped text.
 *
 * While it runs it also holds the package receiver (`PackageWatch`), so a new app is seen at once with the filter off.
 */
class FileWatchService : Service() {
    private val graph: AppGraph get() = (application as EgtKorinApplication).graph
    private val coordinator: WatchCoordinator get() = graph.fileWatch
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val token = Any()
    private var attached = false // main thread only
    private var lastStartId = 0 // main thread only

    /** Main thread only: the foreground was stopped ([stopNow]); nothing is posted until it is entered again. */
    private var stopping = false

    override fun onCreate() {
        super.onCreate()
        contained("channel") { createChannel(this) }
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        lastStartId = startId
        if (!enterForeground()) {
            contained("refusal report") {
                coordinator.start()
                coordinator.serviceRefused(WatchCoordinator.START_REFUSED)
            }
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (!attached) {
            attached = true
            contained("attach") {
                coordinator.start()
                coordinator.serviceAttached(token)
            }
            contained("package receiver") { graph.packageWatch.hold(token) }
            scope.launch { coordinator.serviceWanted.collect { wanted -> if (wanted == false) stopNow() } }
            // Decisions-7 §30.1: the notification follows what the service does now (its first one was posted above).
            scope.launch { coordinator.serviceNotice.collect { update(it) } }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        stopping = true
        // Review m-3 of lane 2: nothing of this service's notification outlives it.
        contained("notification cancel") {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        }
        if (attached) {
            contained("detach") { coordinator.serviceDetached(token) }
            contained("package receiver") { graph.packageWatch.release(token) }
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun stopNow() {
        stopping = true
        contained("stop foreground") { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf(lastStartId)
    }

    private fun enterForeground(): Boolean {
        val entered =
            contained("startForeground") {
                val first = notification(this, notice())
                startForeground(NOTIFICATION_ID, first, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } != null
        if (entered) stopping = false
        return entered
    }

    /** The notice now; its read failing, the stopped one (never «Revisando…» by default). */
    private fun notice(): ServiceNotice {
        val now = contained("notice") { coordinator.serviceNotice.value }
        return now ?: ServiceNotice.STOPPED
    }

    /** The foreground notification replaced by [notice]'s (same id: Android keeps it the service's own). */
    private fun update(notice: ServiceNotice) {
        // Review m-3 of lane 2: after [stopNow] a post would be an ongoing notification with no service behind it.
        if (stopping) return
        contained("notification update") {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification(this, notice))
        }
    }

    @Suppress("TooGenericExceptionCaught") // Nothing in a service callback may take the process down.
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file watch service: $what failed", e)
            null
        }

    companion object {
        const val CHANNEL = "file_watch"
        const val NOTIFICATION_ID = 0x220000

        /** Starts the service in the foreground; throws when Android refuses (the coordinator reports STOPPED). */
        fun start(context: Context) {
            context.startForegroundService(Intent(context, FileWatchService::class.java))
        }

        /** The text of [notice]: «Revisando…» only while a watcher of the service runs. */
        fun textOf(notice: ServiceNotice): Int =
            when (notice) {
                ServiceNotice.WATCHING -> R.string.watch_notification_text
                ServiceNotice.ACCESS_UNKNOWN -> R.string.files_access_unknown
                ServiceNotice.STOPPED_PERIODIC_ON -> R.string.files_watch_stopped_periodic_on_no_cause
                ServiceNotice.STOPPED -> R.string.files_watch_stopped
            }

        /** «Vigilancia de archivos», low importance, private on the lock screen (CRY-009). */
        fun createChannel(context: Context) {
            val channel =
                NotificationChannel(
                    CHANNEL,
                    context.getString(R.string.watch_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                )
            channel.lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            context.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        }

        /**
         * The ongoing notification: what the service does now ([notice], decisions-7 §30.1), never a file name; a tap
         * opens the app. Each text is an existing one, true in its state.
         */
        fun notification(
            context: Context,
            notice: ServiceNotice,
        ): Notification {
            val title = context.getString(R.string.watch_notification_title)
            val text = context.getString(textOf(notice))
            val public =
                Notification
                    .Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentTitle(context.getString(R.string.app_name))
                    .build()
            return Notification
                .Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(AppIntents.openApp(context))
                .setOngoing(true)
                .setShowWhen(false)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(public)
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                .build()
        }
    }
}
