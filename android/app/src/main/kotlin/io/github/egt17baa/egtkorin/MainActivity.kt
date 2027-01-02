// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.provider.DocumentsContract
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import io.github.egt17baa.egtkorin.apps.AlertRequestHandler
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.apps.PendingAlerts
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.files.FileIntents
import io.github.egt17baa.egtkorin.files.FileRequestHandler
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.filter.ResumeCause
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.lists.hashSources
import io.github.egt17baa.egtkorin.lists.trusted
import io.github.egt17baa.egtkorin.scan.LiveQrScan
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.AppContent
import io.github.egt17baa.egtkorin.ui.ScreenModels
import io.github.egt17baa.egtkorin.ui.SystemIntents
import io.github.egt17baa.egtkorin.ui.SystemScreens
import io.github.egt17baa.egtkorin.ui.allow.AllowListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppDetailSources
import io.github.egt17baa.egtkorin.ui.apps.AppDetailViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppListViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppScanAccess
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsViewModel
import io.github.egt17baa.egtkorin.ui.apps.AppsSources
import io.github.egt17baa.egtkorin.ui.apps.RemovalSources
import io.github.egt17baa.egtkorin.ui.apps.RemovalViewModel
import io.github.egt17baa.egtkorin.ui.check.CheckViewModel
import io.github.egt17baa.egtkorin.ui.check.clipboardCopier
import io.github.egt17baa.egtkorin.ui.files.FileDetailSources
import io.github.egt17baa.egtkorin.ui.files.FileDetailViewModel
import io.github.egt17baa.egtkorin.ui.files.FilesAccess
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
import io.github.egt17baa.egtkorin.ui.files.HeldFiles
import io.github.egt17baa.egtkorin.ui.files.PickedResultViewModel
import io.github.egt17baa.egtkorin.ui.files.QuarantineViewModel
import io.github.egt17baa.egtkorin.ui.files.StoredFiles
import io.github.egt17baa.egtkorin.ui.home.HomeSources
import io.github.egt17baa.egtkorin.ui.home.HomeViewModel
import io.github.egt17baa.egtkorin.ui.home.PermissionGate
import io.github.egt17baa.egtkorin.ui.home.ProtectionSwitch
import io.github.egt17baa.egtkorin.ui.home.SwitchMemory
import io.github.egt17baa.egtkorin.ui.log.LogViewModel
import io.github.egt17baa.egtkorin.ui.settings.LicensesViewModel
import io.github.egt17baa.egtkorin.ui.settings.ListsStatus
import io.github.egt17baa.egtkorin.ui.settings.SettingsViewModel
import io.github.egt17baa.egtkorin.ui.theme.enableDarkEdgeToEdge
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * The only activity: the four screens, plus the permissions behind the protection switch ([PermissionGate]): VPN
 * consent through `VpnService.prepare`, and POST_NOTIFICATIONS when protection is turned on. It also
 * receives the app alerts' requests ([AppIntents.requestOf], Task 12) and hands them to [AlertRequestHandler]; it
 * does not navigate (`AppContent` collects `AppGraph.appDetailRequests`, Task 13). The file alerts' actions
 * ([FileIntents]: a file's details, and a quarantine entry's details, restore and delete) only open a screen
 * ([FileRequestHandler] sets `AppGraph.fileScreenRequests`, Task 23 navigates): no intent restores, deletes or moves
 * anything [N15].
 */
@Suppress("TooManyFunctions") // The activity's callbacks, and one small function per thing its screens ask for.
class MainActivity :
    ComponentActivity(),
    PermissionGate {
    private val graph: AppGraph get() = (application as EgtKorinApplication).graph

    private val home by viewModels<HomeViewModel> {
        HomeViewModel.factory(graph.nativeLoader) {
            HomeSources(
                filter = graph.filter,
                settings = graph.settings.settings,
                stored = graph.settings.stored,
                listsChanged = combine(graph.listsUpdater.lastResult, graph.listsUpdater.installs) { r, n -> r to n },
                listsInstalledAtUnix = graph.listsStore::installedListsAtUnix,
                clock = System::currentTimeMillis,
                appScan =
                    AppScanAccess(
                        sources = appsSources(),
                        setEnabled = ::writeAppScanEnabled,
                        pause = graph::pauseAppScan,
                        resume = graph::resumeAppScan,
                    ),
                files = filesAccess(graph),
                listsIncomplete = { graph.listsStore.trusted()?.incomplete },
                privateDnsServerSet = graph.privateDnsServer::isSet,
                otherVpn = graph.otherVpn::connected,
                boot = graph.bootSeen(),
                bootUnderstood = { graph.bootLog.understood() },
                acceptFilterNotice = { graph.settings.update { it.copy(filterNoticeAccepted = true) } },
            )
        }
    }
    private val appScanSettings by viewModels<AppScanSettingsViewModel> {
        AppScanSettingsViewModel.factory({ graph.settings }, ::appsSources, graph::pauseAppScan, graph::resumeAppScan)
    }
    private val appList by viewModels<AppListViewModel> {
        AppListViewModel.factory(
            settings = { graph.settings.settings },
            rows = { graph.db.appScans().observeAll() },
            trust = { graph.db.trustedApps().observeAll() },
            hashListAt = graph::hashListAt,
            hashListWhole = graph::hashListWhole,
            stalkerwareList = graph::stalkerwareList,
        )
    }
    private val appDetail by viewModels<AppDetailViewModel> { AppDetailViewModel.factory { appDetailSources(graph) } }
    private val removal by viewModels<RemovalViewModel> {
        RemovalViewModel.factory {
            RemovalSources.of(applicationContext, graph.installedApps) { graph.db.appScans().get(it) }
        }
    }
    private val log by viewModels<LogViewModel> {
        LogViewModel.factory(
            events = { graph.db.blockEvents().recent(LogViewModel.MAX_ITEMS) },
            allowed = { graph.db.allowedDomains().all() },
            allow = { domain, categories -> graph.filter.allow(domain, categories) },
            clear = { graph.db.blockEvents().deleteAll() },
        )
    }
    private val allowList by viewModels<AllowListViewModel> {
        AllowListViewModel.factory(
            allowed = { graph.db.allowedDomains().all() },
            add = { graph.filter.allow(it) },
            remove = { graph.db.allowedDomains().remove(it) },
            blockLog = { graph.db.blockEvents().recent(LogViewModel.MAX_ITEMS) },
        )
    }
    private val settings by viewModels<SettingsViewModel> {
        SettingsViewModel.factory({ graph.settings }, { AppListsStatus(graph) }, { graph.filter.operatorFallback })
    }

    private val licenses by viewModels<LicensesViewModel> {
        LicensesViewModel.factory(
            { graph.notice },
            { graph.legalTexts },
            BuildConfig.VERSION_NAME,
            { graph.listLicences },
        )
    }

    private val files by viewModels<FilesViewModel> {
        FilesViewModel.factory(
            { StoredFiles(graph.db.fileScans()) },
            graph::analyzerVersionNow,
            graph::hashListAt,
            graph::hashListWhole,
        )
    }
    private val fileDetail by viewModels<FileDetailViewModel> {
        FileDetailViewModel.factory {
            FileDetailSources(
                { graph.db.fileScans().observe(it) },
                graph.fileQueue::moveByUser,
                graph.trackerSignatures::entries,
                graph.analyzerVersionNow(),
                graph.hashListAt(),
                graph.knownMatchSources(),
                HeldFiles.of(graph.db.quarantine()),
                hashListWhole = graph.hashListWhole(),
                stalkerwareSources = graph.stalkerwareSources(),
                looks = graph.largeLooks(),
            )
        }
    }
    private val quarantine by viewModels<QuarantineViewModel> {
        QuarantineViewModel.factory(graph::quarantineSources)
    }

    /** «Analizar archivo» (Plan 5b §5.8): one-off results, kept only by this view model. */
    private val picked by viewModels<PickedResultViewModel> {
        PickedResultViewModel.factory(
            {
                val emulated = graph::onEmulatedVolume
                PickedScans(graph.fileScanEngine, graph.quarantine, graph.providerGate, emulated) { uri ->
                    DocumentsContract.isDocumentUri(this, uri)
                }
            },
            graph::knownMatchSources,
            { HeldFiles.of(graph.db.quarantine()) },
            graph::hashListWhole,
            graph::stalkerwareSources,
            graph::largeLooks,
        )
    }

    /** The live camera scan (Plan 5c Task 21b): one implementation, started only by «Escanear QR». */
    private val liveQrScan: LiveQrScan = ZxingLiveQrScan()

    /** «Comprobar enlace, mensaje o QR» (Plan 5c Task 22): its state lives only in this view model, in memory. */
    private val check by viewModels<CheckViewModel> {
        CheckViewModel.factory(
            checker = { graph.linkChecker },
            qr = { graph.qrReader },
            installed = { graph.listsStore.trusted() },
            copy = clipboardCopier(applicationContext),
        )
    }
    private val switchMemory by viewModels<SwitchMemory>()

    /** Every system screen goes through here: resolved to a system app off the main thread (CRY-017). */
    private val systemScreens by lazy {
        SystemScreens(
            resolve = { SystemIntents.resolve(packageManager, it) },
            start = ::startActivity,
            scope = lifecycleScope,
        )
    }

    /** The pages that the person taps, in the browser of their choice: nothing of the system to look for. */
    private val browser by lazy { SystemScreens(resolve = { it }, start = ::startActivity, scope = lifecycleScope) }
    private val alertRequests by lazy {
        AlertRequestHandler(showDetails = graph.appDetailRequests::request)
    }
    private val fileRequests by lazy {
        FileRequestHandler(
            quarantineRow = { graph.db.quarantine().get(it) },
            fileRow = { graph.db.fileScans().get(it) },
            pathOf = graph.fileAlerts::pathOf,
            requests = graph.fileScreenRequests,
        )
    }
    private lateinit var protection: ProtectionSwitch
    private val vpnConsent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            protection.onVpnResult(it.resultCode == RESULT_OK)
        }
    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            protection.onNotificationsResult(granted)
            // The Apps tab's hint follows the answer (it reads AppAlerts.canPost again).
            home.refresh()
            // What was found meanwhile is posted now (Plan 5b §5.2 point 6, the user's decision 7).
            if (granted) graph.sweepAlerts(SweepReason.PERMISSION_GRANTED)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        graph.startListsMaintenance()
        // Review S-m3: the home screen reads the clock again every minute while it is visible.
        lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onResume(owner: LifecycleOwner) = home.visible(true)

                override fun onPause(owner: LifecycleOwner) = home.visible(false)
            },
        )
        protection =
            ProtectionSwitch(
                this,
                start = { home.start() },
                stop = { home.stop() },
                memory = switchMemory,
            )
        enableDarkEdgeToEdge()
        val models =
            ScreenModels(
                home = { home },
                log = { log },
                allowList = { allowList },
                settings = { settings },
                appScanSettings = { appScanSettings },
                appList = { appList },
                appDetail = { appDetail },
                licenses = { licenses },
                files = { files },
                fileDetail = { fileDetail },
                quarantine = { quarantine },
                picked = { picked },
                check = { check },
                liveQrScan = { liveQrScan },
                removal = { removal },
                reports = { graph.reports },
            )
        setContent {
            AppContent(
                models,
                protection,
                ::openNotificationSettings,
                graph.appDetailRequests,
                systemScreens.ui,
                graph.fileScreenRequests,
                browser.ui,
            )
        }
        // A recreated activity already handled its intent.
        if (savedInstanceState == null) handleAlert(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleAlert(intent)
    }

    /**
     * «Salir ya»: with the screens go what they were asked to open, so that the next start gives Home. Nothing else
     * is touched: the protection goes on.
     */
    override fun finishAndRemoveTask() {
        graph.appDetailRequests.clear()
        graph.fileScreenRequests.clear()
        super.finishAndRemoveTask()
    }

    /** An alert's request, if [intent] is one (anyone can send this exported activity intents). */
    private fun handleAlert(intent: Intent?) {
        AppIntents.requestOf(intent) { AppAlertTags.packageOf(this, it) }?.let { request ->
            // The user opened the alert: it was shown, never to be posted again as if dropped (re-review andc N1).
            request.token?.let { PendingAlerts.confirmShown(this, request.packageName, it) }
            alertRequests.handle(request)
        }
        // Android takes a tapped alert down on its own, with no word to the app: the summary counts what is left, also
        // when the alert's app is not known, or this activity is closed at once.
        if (AppIntents.isAlertTap(intent)) graph.appAlerts.recountSoon()
        FileIntents.seenOf(intent)?.let { (tag, token) -> graph.fileAlerts.seen(tag, token) }
        FileIntents.requestOf(intent)?.let { request -> lifecycleScope.launch { fileRequests.handle(request) } }
    }

    override fun onResume() {
        super.onResume()
        // The user may come back from the system settings (notifications) or after an update in the background.
        protection.refresh()
        // Spec Plan 5b §5.9: «Acceso a todos los archivos» is read again at every app open (in the background).
        graph.checkStorageAccess()
        // Plan 5b §5.4: the file watch is decided again at every app open; a refused service start is tried again here.
        graph.watchFiles()
        // The filter that the user left on and does not run is started: the phone may not have let it start by itself.
        graph.filter.resumeIfWanted(ResumeCause.APP)
        home.refresh()
        // Back from the notification settings with alerts now allowed: post what is pending (in the background).
        graph.checkAlertPermission()
        // Spec Plan 5a §11 bis: a reconcile at every app open (with the module off the queue does nothing).
        try {
            AppScanScheduler.reconcileSoon(graph.appContext)
        } catch (e: IllegalStateException) {
            safeLog("app scan: reconcile not scheduled", e)
        }
    }

    override fun requestVpnIfNeeded(): Boolean {
        val consent = graph.filter.prepareIntent() ?: return true
        vpnConsent.launch(consent)
        return false
    }

    override fun notificationsGranted(): Boolean =
        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    override fun requestNotifications() {
        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    /** The app scanner's state for the screens (decisions C3); nothing here is read on the main thread. */
    private fun appsSources() =
        AppsSources(
            settings = graph.settings.settings,
            cursor = graph.scanCursor.cursor,
            rows = graph.db.appScans().observeAll(),
            trust = graph.db.trustedApps().observeAll(),
            progress = graph.appScanner.progress,
            fullRunning = graph.appScanFullRunning,
            root = graph.appScanner.rootSignals,
            canPost = graph.appAlerts::canPost,
            hashListAt = graph.hashListAt(),
            hashListWhole = graph.hashListWhole(),
            stalkerwareList = graph.stalkerwareList(),
        )

    /** The Antivirus card's switch: `Settings.appScanEnabled` and nothing else (the `AppGraph` observer follows it). */
    private suspend fun writeAppScanEnabled(on: Boolean) {
        graph.settings.update { it.copy(appScanEnabled = on) }
    }

    private fun openNotificationSettings() {
        systemScreens.open(AppIntents.notificationSettings(packageName))
    }
}

/**
 * The file module (Plan 5b Task 22): its state and its controls. The switches write their setting and nothing else
 * (the watch coordinator follows them); «Análisis completo» and «Cancelar» go to `files-full`.
 */
private fun filesAccess(graph: AppGraph) =
    FilesAccess(
        sources = graph.filesSources(),
        setEnabled = { on -> graph.settings.update { it.copy(filesEnabled = on) } },
        setRealtime = { on -> graph.settings.update { it.copy(realtimeWatch = on) } },
        scanNow = graph::scanFilesNow,
        cancelFull = graph::cancelFullFileScan,
    )

/** The details' sources (decisions C6): the database, the scanner and the alerts, never read on the main thread. */
private fun appDetailSources(graph: AppGraph) =
    AppDetailSources(
        row = { graph.db.appScans().observe(it) },
        trust = graph.db.trustedApps().observeAll(),
        settings = graph.settings.settings,
        capabilities = graph.installedApps::capabilities,
        facts = graph.installedApps::facts,
        trackers = graph.trackerSignatures::entries,
        trustApp = graph.db.trustedApps()::trust,
        untrustApp = graph::untrustApp,
        cancelAlert = graph.appAlerts::cancel,
        scan = { names, force -> graph.appScanner.scanPackages(names, force) },
        clock = System::currentTimeMillis,
        hashListAt = graph.hashListAt(),
        knownMatchSources = { hashSources(graph.listsStore.trusted()) },
        hashListWhole = graph.hashListWhole(),
        stalkerwareList = graph.stalkerwareList(),
        stalkerwareSources = graph.stalkerwareSources(),
    )

/** The settings screen's view of the app's single list updater and store. */
private class AppListsStatus(
    private val graph: AppGraph,
) : ListsStatus {
    override val lastResult: StateFlow<Pair<Long, UpdateResult>?> get() = graph.listsUpdater.lastResult

    override val installs: Flow<Any?> get() = graph.listsUpdater.installs

    override fun installedListsAtUnix(): Long? = graph.listsStore.installedListsAtUnix()

    override val request: StateFlow<UpdateRequest> get() = graph.updateNow.state

    override suspend fun updateNow() = graph.updateNow.request()

    override fun forgetWaiting() = graph.updateNow.forgetWaiting()
}
