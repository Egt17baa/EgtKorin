// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.AlarmManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsKeys
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.lists.readBounded
import io.github.egt17baa.egtkorin.lists.stillVerifies
import io.github.egt17baa.egtkorin.lists.trusted
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.text.DisplayText
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.retryWhen
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference

/**
 * The always-on local DNS VPN (spec Plan 4 §6.3, §6.4). Lifecycle callbacks only post work and return:
 * every native, Room and DataStore call runs on one serial background dispatcher, so the main thread
 * never blocks and the [FilterRunner] is never used from two threads. The foreground notification is
 * posted first thing in [onStartCommand], before any slow work.
 */
@Suppress("TooManyFunctions") // the service lifecycle plus the FilterHost callbacks, each a few lines
class EgtKorinVpnService :
    VpnService(),
    FilterHost {
    private val graph: AppGraph get() = (application as EgtKorinApplication).graph
    private val serial = Dispatchers.IO.limitedParallelism(1)
    private val handler = CoroutineExceptionHandler { _, e -> safeLog("vpn service task failed", e) }
    private val scope = CoroutineScope(SupervisorJob() + serial + handler)

    /** Never cancelled: the final stop must run even after [onDestroy] cancelled [scope]. */
    private val teardown = CoroutineScope(SupervisorJob() + serial + handler)
    private val tunnel = AtomicReference<ParcelFileDescriptor?>(null)

    /**
     * This instance, for the file watch's coordinator (Plan 5b Task 19): it hosts the watch while it filters. Also for
     * the package receiver's owner.
     */
    private val watchToken = Any()
    private val starts = ServiceStarts()
    private lateinit var runner: FilterRunner
    private lateinit var end: FilterTeardown
    private lateinit var notifications: FilterNotifications
    private lateinit var monitor: PrivateDnsMonitor
    private lateinit var vpnNetwork: VpnNetworkWatch

    @Volatile
    private var listsListener: OnListsChanged? = null

    override fun onCreate() {
        super.onCreate()
        // A block notice names the lists the filter has loaded, not the installed ones (review M-10).
        notifications = FilterNotifications(this) { if (::runner.isInitialized) runner.loadedLists else null }
        val cm = getSystemService(ConnectivityManager::class.java)
        monitor = PrivateDnsMonitor(cm, server = graph.privateDnsServer)
        vpnNetwork =
            VpnNetworkWatch(
                cm,
                Process.myUid(),
                onReady = { scope.launch { runner.onVpnNetwork() } },
                onLost = { scope.launch { runner.onVpnNetworkLost() } },
            )
        // The lists are read again before every restart: a switch the listener missed is not lost (I3 b).
        val lists = { graph.listsStore.trusted() }
        // Lists the filter used are kept on a restart that finds none installed only if they still verify (N6).
        val trusted = { used: ActiveLists -> used.stillVerifies(graph.native, ListsKeys.PUBLIC_KEYS_HEX) }
        runner = FilterRunner(graph.native, this, graph.filterStatus, System::currentTimeMillis, lists, trusted)
        end = FilterTeardown(runner, graph.settings, graph.filterStatus) { start(applicationContext) }
        contained("notification channels") { notifications.createChannels() }
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        enterForeground()
        val fromSystem = intent?.action == VpnService.SERVICE_INTERFACE // «VPN siempre activa» started us
        if (fromSystem) end.systemStarting() // before its write is queued: it outlasts an earlier revoke (M10)
        // Its own command, before the one below: whatever becomes of it, the "on" is not left out.
        contained("boot entry") {
            graph.filter.launch { graph.bootLog.entered(if (fromSystem) BootEntry.SYSTEM else BootEntry.OTHER) }
        }
        // The system's "on" is written when its request arrives, in order with the user's own requests, so
        // an off the user asks for afterwards always wins (final review I1).
        val enable = if (fromSystem) contained("enable") { graph.filter.launch { it.enableBySystem() } } else null
        when (starts.onStart(fromSystem, startId)) {
            ServiceStarts.Start.RUN -> {
                runner.claim() // from now on an older instance's late teardown cannot overwrite the status
                scope.launch { run(enable) }
            }

            ServiceStarts.Start.ENABLE -> {}

            ServiceStarts.Start.NONE -> {
                end.startArrived(fromSystem, enable)
            }

            ServiceStarts.Start.STOP_AFTER_TEARDOWN -> {
                // A started service is never destroyed: stop again, so onDestroy runs once the VPN binding
                // ends and the teardown relaunches the service if the filter is still wanted. With this start's
                // id: a newer start Android already accepted keeps the service until it got its startForeground.
                end.startArrived(fromSystem, enable)
                stopSelf(startId)
            }
        }
        return Service.START_STICKY
    }

    override fun onRevoke() {
        end.markRevoked() // before onDestroy queues its step: no restart after a revoke
        // The filter goes off through the app's command queue, the one «VPN siempre activa»'s on goes through: a
        // system start that comes after this revoke, in this instance or a new one, always lands after it (I2).
        contained("revoke setting") { graph.filter.launch { it.disableByRevoke() } }
        val e = end
        teardown.launch { e.revoke() }
        shutdown()
    }

    override fun onDestroy() {
        scope.cancel()
        val ours = listsListener
        if (ours != null && graph.listsListener === ours) graph.listsListener = null
        monitor.stop()
        vpnNetwork.stop()
        contained("package receiver") { graph.packageWatch.release(watchToken) }
        contained("file watch") { graph.fileWatch.filterDetached(watchToken) } // the watch moves on
        closeTunnel() // at once; the native thread is stopped (and waited for) off the main thread
        val e = end
        teardown.launch { e.destroyed() }
        super.onDestroy()
    }

    /** Sets the filter up and follows its inputs; a failure on the way ends in Error, never in Starting. */
    @Suppress("TooGenericExceptionCaught") // whatever breaks here, the tunnel must not stay up unserved
    private suspend fun run(enable: Job?) {
        try {
            if (runner.ensureEngine()) runFilter(enable)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            safeLog("vpn service: setup failed", e)
            runner.fail("start failed")
        }
    }

    private suspend fun runFilter(enable: Job?) {
        enable?.join() // the system's "on" first, so the filter does not see the old "off" and stop at once
        contained("lists maintenance") { graph.startListsMaintenance() }
        holdPackageReceiver()
        hostFileWatch()
        val lists =
            watchLists({ graph.listsStore.trusted() }) { listener ->
                listsListener = listener
                graph.listsListener = listener
            }
        monitor.start()
        vpnNetwork.start()
        if (!scope.isActive) { // onDestroy ran meanwhile: do not leave the callbacks registered
            monitor.stop()
            vpnNetwork.stop()
        }
        scope.launch { showStatus() }
        scope.launch { pumpEvents() }
        // stored: a passing read error never looks like "off" to the running filter (final review M5).
        val inputs = filterInputs(graph.settings.stored, allowedDomains(), lists, monitor.network, neverBlock())
        runner.follow(inputs) // the user turned the filter off: the tunnel is closed and the state is Off
        shutdown()
    }

    private suspend fun showStatus() {
        val status = graph.filterStatus
        combine(status.state, status.privateDnsBypass, graph.fileWatch.filterHosting) { s, b, w -> Triple(s, b, w) }
            .collect { (s, b, watching) ->
                // Off and Error come with the service going away: no status notification to show then.
                val shown = s !is FilterState.Off && s !is FilterState.Error
                if (shown) contained("status notification") { notifications.postStatus(s, b, watching) }
                if (TestHooks.TRACING) TestHooks.trace("filter: ${s::class.simpleName}") // the emulator's boot step
            }
    }

    private suspend fun pumpEvents() {
        val pm = packageManager
        val cm = getSystemService(ConnectivityManager::class.java)
        val lookup =
            UidLookup { src, dst ->
                val uid = cm?.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, src, dst)
                uid?.takeIf { it != Process.INVALID_UID }
            }
        val attribution = Attribution(lookup) { uid -> appLabel(pm, uid) }
        // Without the database (it cannot fail in practice) the ticks that restart the filter still run.
        val pump =
            contained("event pump") {
                EventPump(graph.native, graph.db.blockEvents(), attribution, DangerAlertGate(), notifications)
            }
        // A package change may give a UID another label: the next event looks it up again (same dispatcher as pump).
        if (pump != null) scope.launch { forgetLabelsOnPackageChanges(pump) }
        // survive(): even an Error in one step must not end the loop that notices a failed filter.
        while (scope.isActive) {
            survive("tick") { runner.tick() }
            survive("private DNS") { monitor.readAgain() }
            survive("event pump") { pump?.pump(runner.filterHandle, System.currentTimeMillis()) }
            delay(TICK_MS)
        }
    }

    private suspend fun forgetLabelsOnPackageChanges(pump: EventPump) {
        graph.packageEvents.collect { contained("forget labels") { pump.forgetLabels() } }
    }

    /**
     * Installs, updates and removals reach the app scanner (through `AppGraph.packageEvents`) while the service runs.
     * The receiver is not this service's: `PackageWatch` has the only one, shared with the file watch's service. If
     * [onDestroy] ran meanwhile, it is let go again here. An event missed before is found by the next `CHANGES` run.
     */
    private fun holdPackageReceiver() {
        contained("package receiver") {
            graph.packageWatch.hold(watchToken)
            if (!scope.isActive) graph.packageWatch.release(watchToken)
        }
    }

    /**
     * The filter runs: this instance offers to host the file watch (spec Plan 5b §5.4, «Dónde corre»), like the package
     * receiver above; the coordinator decides. If [onDestroy] ran meanwhile, the offer is withdrawn again here (both go
     * to the coordinator in this order).
     */
    private fun hostFileWatch() {
        contained("file watch") {
            graph.fileWatch.start()
            graph.fileWatch.filterAttached(watchToken)
            if (!scope.isActive) graph.fileWatch.filterDetached(watchToken)
        }
    }

    /**
     * The user's exceptions, each with its stored categories; a database error is retried with backoff and never ends
     * the filter.
     */
    private fun allowedDomains(): Flow<List<UserException>> =
        graph.db
            .allowedDomains()
            .all()
            .map { rows -> rows.map { UserException(it.domain, it.categories) } }
            .retryWhen { cause, attempt ->
                if (cause is CancellationException) return@retryWhen false
                safeLog("exceptions unreadable", cause)
                if (attempt == 0L) emit(emptyList())
                delay(minOf(MAX_RETRY_MS, TICK_MS shl minOf(attempt, MAX_SHIFT).toInt()))
                true
            }

    private fun neverBlock(): List<String> =
        contained("never-block list") {
            val bytes = assets.open(NEVER_BLOCK_ASSET).use { readBounded(it, EngineConfig.MAX_NEVER_BLOCK_BYTES) }
            val names = EngineConfig.parseNeverBlock(bytes.toString(Charsets.UTF_8))
            val left = names.distinct().size - EngineConfig.reserved(names).size
            if (left > 0) safeLog("never-block list over its reserve: $left names left out", null)
            names
        }.orEmpty()

    private fun enterForeground() {
        val watching = contained("file watch") { graph.fileWatch.filterHosting.value } == true
        // Every start posts it, and nobody posts it again until something changes: all of it as it is now.
        val status = graph.filterStatus
        val n = notifications.status(status.state.value, status.privateDnsBypass.value, watching = watching)
        contained("startForeground") {
            startForeground(FilterNotifications.ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        }
    }

    // --- FilterHost (called on the serial dispatcher) ---------------------------------------------

    override fun openTunFd(): Int? =
        contained("open tunnel") {
            val pfd = tunnel.get() ?: establishTunnel()?.also { tunnel.set(it) }
            pfd?.dup()?.detachFd()
        }

    private fun establishTunnel(): ParcelFileDescriptor? {
        val builder = Builder()
        VpnConfig.applyTo(AndroidTunBuilder(builder), packageName)
        builder.setSession(getString(R.string.vpn_session))
        builder.setConfigureIntent(AppIntents.openApp(this)) // the same record as every plain tap (CRY-019)
        return builder.establish()
    }

    override fun reinstallLists() {
        graph.reinstallBundledLists()
    }

    override fun closeTunnel() {
        val pfd = tunnel.getAndSet(null) ?: return
        try {
            pfd.close()
        } catch (e: IOException) {
            safeLog("closing the tunnel", e)
        }
    }

    override fun closeFd(fd: Int) {
        contained("closing a descriptor") { ParcelFileDescriptor.adoptFd(fd).close() }
    }

    override fun vpnNetworkReady(): Boolean = vpnNetwork.ready

    override fun isLockdown(): Boolean = isLockdownEnabled

    override fun scheduleResume(atMs: Long) {
        contained("resume alarm") {
            getSystemService(AlarmManager::class.java)
                ?.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, atMs, NotificationActionReceiver.resumeIfDue(this))
        }
    }

    override fun cancelResume() {
        contained("cancel resume alarm") {
            getSystemService(AlarmManager::class.java)?.cancel(NotificationActionReceiver.resumeIfDue(this))
        }
    }

    override fun onPauseExpired() {
        graph.filter.launch { commands -> commands.resumeIfDue() }
    }

    override fun notifyFallback() {
        contained("fallback alert") { notifications.fallback() }
    }

    override fun notifyStoppedByError() {
        contained("error alert") { notifications.stoppedByError() }
    }

    /**
     * Stops the service (idempotent). Android destroys it once the tunnel is closed (by the runner) and the
     * VPN binding has ended; [onDestroy] then runs the teardown. The stop names the last start this instance
     * saw ([ServiceStarts]): a start Android accepted but has not delivered yet must reach [onStartCommand]
     * and its `startForeground` before the service may go, or Android crashes the app.
     */
    override fun shutdown() {
        val startId = starts.shutdown() ?: return
        // Spec Plan 5b §6 M10: if this instance does not end soon, the watch leaves it.
        contained("file watch") { graph.fileWatch.filterStopping(watchToken) }
        contained("stop foreground") { stopForeground(Service.STOP_FOREGROUND_REMOVE) }
        stopSelf(startId)
    }

    @Suppress("TooGenericExceptionCaught") // nothing in a callback may take the service down
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("vpn service: $what failed", e)
            null
        }

    companion object {
        private const val TICK_MS = 1_000L
        private const val MAX_RETRY_MS = 60_000L
        private const val MAX_SHIFT = 6L
        private const val NEVER_BLOCK_ASSET = "never-block.txt"

        /** Starts (or pokes) the service as a foreground service; false if Android refused. */
        @Suppress("TooGenericExceptionCaught")
        fun start(context: Context): Boolean =
            try {
                context.startForegroundService(Intent(context, EgtKorinVpnService::class.java))
                true
            } catch (e: RuntimeException) {
                safeLog("cannot start the VPN service", e)
                false
            }

        private fun appLabel(
            pm: PackageManager,
            uid: Int,
        ): String? {
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return null
            return try {
                val info = pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                // Text the app's author chose (general audit A-I4): cleaned, the package name when nothing is left.
                DisplayText.clean(pm.getApplicationLabel(info).toString(), pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                pkg
            }
        }
    }
}

/** [TunBuilder] over the platform builder. */
private class AndroidTunBuilder(
    private val b: VpnService.Builder,
) : TunBuilder {
    override fun addAddress(
        address: String,
        prefixLength: Int,
    ) {
        b.addAddress(address, prefixLength)
    }

    override fun addRoute(
        address: String,
        prefixLength: Int,
    ) {
        b.addRoute(address, prefixLength)
    }

    override fun addDnsServer(address: String) {
        b.addDnsServer(address)
    }

    override fun setMtu(mtu: Int) {
        b.setMtu(mtu)
    }

    override fun allowFamily(ipv6: Boolean) {
        b.allowFamily(if (ipv6) OsConstants.AF_INET6 else OsConstants.AF_INET)
    }

    override fun addDisallowedApplication(packageName: String) {
        b.addDisallowedApplication(packageName)
    }

    override fun setMetered(metered: Boolean) {
        b.setMetered(metered)
    }
}
