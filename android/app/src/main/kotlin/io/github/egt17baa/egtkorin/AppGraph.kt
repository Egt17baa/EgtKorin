// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import android.media.MediaScannerConnection
import android.net.ConnectivityManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.os.storage.StorageManager
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.preferencesDataStoreFile
import androidx.room.withTransaction
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.AndroidAnalyzerDeaths
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.AndroidInstalledApps
import io.github.egt17baa.egtkorin.apps.AppAlertLedger
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.AppBudget
import io.github.egt17baa.egtkorin.apps.AppDetailRequests
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.apps.AppScanner
import io.github.egt17baa.egtkorin.apps.DataStoreScanCursorStore
import io.github.egt17baa.egtkorin.apps.GatedLedger
import io.github.egt17baa.egtkorin.apps.InstalledApps
import io.github.egt17baa.egtkorin.apps.IsolatedTrackerAnalyzer
import io.github.egt17baa.egtkorin.apps.NativeScanEngine
import io.github.egt17baa.egtkorin.apps.PackageCollector
import io.github.egt17baa.egtkorin.apps.PackageEvent
import io.github.egt17baa.egtkorin.apps.PackageWatch
import io.github.egt17baa.egtkorin.apps.ScanCursorStore
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.apps.TrackerSignatures
import io.github.egt17baa.egtkorin.apps.androidRootSignals
import io.github.egt17baa.egtkorin.apps.followAppScanSetting
import io.github.egt17baa.egtkorin.apps.scanCursorDataStore
import io.github.egt17baa.egtkorin.apps.sweepsOnPermissionRead
import io.github.egt17baa.egtkorin.apps.untrustWithoutAlert
import io.github.egt17baa.egtkorin.check.ApkCheckerAssets
import io.github.egt17baa.egtkorin.check.LinkChecker
import io.github.egt17baa.egtkorin.check.QrReader
import io.github.egt17baa.egtkorin.check.ownProviderCheck
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.BlockLogScheduler
import io.github.egt17baa.egtkorin.data.groupsForScreen
import io.github.egt17baa.egtkorin.data.purgeExpired
import io.github.egt17baa.egtkorin.files.AnalyzerVersionReader
import io.github.egt17baa.egtkorin.files.AndroidQuarantineFs
import io.github.egt17baa.egtkorin.files.AndroidSaveAsDocuments
import io.github.egt17baa.egtkorin.files.AndroidStorageAccess
import io.github.egt17baa.egtkorin.files.BootTime
import io.github.egt17baa.egtkorin.files.ByteNames
import io.github.egt17baa.egtkorin.files.CheckStamp
import io.github.egt17baa.egtkorin.files.CheckStampStore
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.DataStoreCheckStamps
import io.github.egt17baa.egtkorin.files.DataStoreFullScanCursor
import io.github.egt17baa.egtkorin.files.DataStoreIdleWindows
import io.github.egt17baa.egtkorin.files.FileAlertLedger
import io.github.egt17baa.egtkorin.files.FileAlerts
import io.github.egt17baa.egtkorin.files.FileIdentities
import io.github.egt17baa.egtkorin.files.FileOffers
import io.github.egt17baa.egtkorin.files.FileRows
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanQueue
import io.github.egt17baa.egtkorin.files.FileScanRun
import io.github.egt17baa.egtkorin.files.FileScanScheduler
import io.github.egt17baa.egtkorin.files.FileScreenRequests
import io.github.egt17baa.egtkorin.files.FileWatchHost
import io.github.egt17baa.egtkorin.files.FileWatchService
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.files.FullScanCatchUpRun
import io.github.egt17baa.egtkorin.files.FullScanCursorStore
import io.github.egt17baa.egtkorin.files.FullScanKind
import io.github.egt17baa.egtkorin.files.FullScanRoots
import io.github.egt17baa.egtkorin.files.FullScanRunner
import io.github.egt17baa.egtkorin.files.FullScanWalker
import io.github.egt17baa.egtkorin.files.InotifyProbe
import io.github.egt17baa.egtkorin.files.LargeFileLane
import io.github.egt17baa.egtkorin.files.LargeFileLook
import io.github.egt17baa.egtkorin.files.LargeFilePower
import io.github.egt17baa.egtkorin.files.LargeFileTurns
import io.github.egt17baa.egtkorin.files.LargeLooks
import io.github.egt17baa.egtkorin.files.LargeRead
import io.github.egt17baa.egtkorin.files.MediaStoreLook
import io.github.egt17baa.egtkorin.files.NativeFileScanEngine
import io.github.egt17baa.egtkorin.files.NoticeKind
import io.github.egt17baa.egtkorin.files.PeriodicCheck
import io.github.egt17baa.egtkorin.files.PeriodicFileCheck
import io.github.egt17baa.egtkorin.files.PeriodicRescue
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.Quarantine
import io.github.egt17baa.egtkorin.files.QuarantineNotices
import io.github.egt17baa.egtkorin.files.RealtimeSupport
import io.github.egt17baa.egtkorin.files.RecoveryScan
import io.github.egt17baa.egtkorin.files.SaveAsRestore
import io.github.egt17baa.egtkorin.files.StorageAccess
import io.github.egt17baa.egtkorin.files.StorageAccessMonitor
import io.github.egt17baa.egtkorin.files.WatchCoordinator
import io.github.egt17baa.egtkorin.files.WatchedFolders
import io.github.egt17baa.egtkorin.files.WatchedRoot
import io.github.egt17baa.egtkorin.filter.BootLog
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.DataStoreGaveWay
import io.github.egt17baa.egtkorin.filter.FilterController
import io.github.egt17baa.egtkorin.filter.FilterStatus
import io.github.egt17baa.egtkorin.filter.GaveWayStore
import io.github.egt17baa.egtkorin.filter.OtherVpn
import io.github.egt17baa.egtkorin.filter.PrivateDnsServer
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.filter.gaveWayDataStore
import io.github.egt17baa.egtkorin.filter.reportStuckFilter
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.FileListsStore
import io.github.egt17baa.egtkorin.lists.HASHES_KIND
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.HttpsListsDownloader
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.ListsStore
import io.github.egt17baa.egtkorin.lists.ListsUpdater
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.lists.UpdateNetworks
import io.github.egt17baa.egtkorin.lists.UpdateNow
import io.github.egt17baa.egtkorin.lists.UpdateScheduler
import io.github.egt17baa.egtkorin.lists.hashesFile
import io.github.egt17baa.egtkorin.lists.hashesListAt
import io.github.egt17baa.egtkorin.lists.stalkerwareFile
import io.github.egt17baa.egtkorin.lists.stalkerwareList
import io.github.egt17baa.egtkorin.lists.stalkerwareListAt
import io.github.egt17baa.egtkorin.lists.stalkerwareSources
import io.github.egt17baa.egtkorin.lists.trusted
import io.github.egt17baa.egtkorin.lists.wholeness
import io.github.egt17baa.egtkorin.report.ReportSaver
import io.github.egt17baa.egtkorin.settings.DataStoreSettingsRepository
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.QuarantineSources
import io.github.egt17baa.egtkorin.ui.files.StorageRootsNow
import io.github.egt17baa.egtkorin.ui.settings.LIST_LICENCES_ASSET
import io.github.egt17baa.egtkorin.ui.settings.LegalDocumentKind
import io.github.egt17baa.egtkorin.ui.settings.Notice
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import android.provider.Settings as AndroidSettings
import io.github.egt17baa.egtkorin.apps.pauseAppScan as persistPauseAndCancel
import io.github.egt17baa.egtkorin.apps.resumeAppScan as clearPauseAndStart
import io.github.egt17baa.egtkorin.lists.hashSources as installedHashSources

/**
 * Manual dependency injection (spec v1 §8.6, no Hilt). The app builds exactly one, in
 * [EgtKorinApplication]: DataStore allows a single active store per file and process.
 * The database and the settings store are created on first use, off the startup path.
 */
@Suppress("TooManyFunctions", "LargeClass") // The process's one entry point: each public function is a wired action.
class AppGraph(
    context: Context,
    /** The engine; only a test gives another one. */
    val native: KorinNativeApi = KorinNative,
) {
    val appContext: Context = context.applicationContext

    /**
     * The process's only [NativeLoader]: the one [KorinNative] itself uses, since a native library is
     * loaded once per process. Never create another one in app code.
     */
    val nativeLoader: NativeLoader = KorinNative.loader

    val settings: SettingsRepository by lazy {
        DataStoreSettingsRepository(
            PreferenceDataStoreFactory.create(
                // A corrupt file falls back to the defaults (filter off) instead of failing every read.
                corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
                scope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
                produceFile = { appContext.preferencesDataStoreFile(SETTINGS_FILE) },
            ),
        )
    }

    /** Where the installed-app scan stopped (`getChangedPackages` sequence, boot count), in its own DataStore. */
    val scanCursor: ScanCursorStore by lazy {
        DataStoreScanCursorStore(
            scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(SCAN_CURSOR_FILE)
            },
        )
    }

    val db: AppDatabase by lazy { AppDatabase.build(appContext) }

    /** The snapshot bundled in the APK (verified on the home screen; the first generation of [listsStore]). */
    val bundledLists: BundledLists by lazy { BundledLists(AndroidAssetSource(appContext.assets), native) }

    /** The `NOTICE` shipped in the APK (Gradle task `copyNotice`), for the licences screen. */
    val notice: Notice by lazy { Notice { appContext.assets.open(NOTICE_ASSET) } }

    /** The full licence texts shipped next to `NOTICE` (GPL, Apache-2.0, third-party), for the licences screen. */
    val legalTexts: Map<LegalDocumentKind, Notice> by lazy {
        LegalDocumentKind.entries.associateWith { kind -> Notice { appContext.assets.open(kind.asset) } }
    }

    /** `list-licences.json`, next to the lists snapshot in the APK (absent in older builds), for Licencias. */
    val listLicences: Notice by lazy { Notice { appContext.assets.open(LIST_LICENCES_ASSET) } }

    /** The project's tracker signatures, the APK asset `trackers.json` (read once, at most 1 MiB). */
    val trackerSignatures: TrackerSignatures by lazy { TrackerSignatures { appContext.assets.open(TRACKERS_ASSET) } }

    /**
     * The link checker (Plan 5c Task 20): each check reads the installed lists, the user's exceptions and the assets
     * of that moment, and keeps nothing. It does not depend on the filter being on (§11 bis.3).
     */
    val linkChecker: LinkChecker by lazy {
        LinkChecker(
            native = native,
            lists = { listsStore.trusted() },
            allowed = {
                db
                    .allowedDomains()
                    .all()
                    .first()
                    .map { UserException(it.domain, it.categories) }
            },
            assets = ApkCheckerAssets { appContext.assets.open(it) },
            clock = System::currentTimeMillis,
        )
    }

    /** Generations of verified lists, in no-backup storage (spec §6.2, CRY-003). */
    val listsStore: ListsStore by lazy { FileListsStore(File(appContext.noBackupFilesDir, LISTS_DIR)) }

    /**
     * Told after every switch to a new generation of lists. Set by the running VPN service to reload the
     * filter in place; called on the updater's background thread.
     */
    @Volatile
    var listsListener: OnListsChanged? = null

    /** The process's only updater: it serialises every change to [listsStore]. */
    val listsUpdater: ListsUpdater by lazy {
        ListsUpdater(
            store = listsStore,
            http = HttpsListsDownloader(),
            native = native,
            clock = System::currentTimeMillis,
            bundled = bundledLists,
            onListsChanged = { active ->
                listsListener?.onListsChanged(active)
                rematchHashesSoon()
                rematchFilesSoon()
            },
            onRevoked = { at ->
                val now = System.currentTimeMillis() / MILLIS_A_SECOND
                withdrawals.withdraw(minOf(at ?: now, now), db.listStamps()::forget)
            },
        )
    }

    /** «Actualizar ahora»: runs in [background], so leaving the screen does not stop it. */
    val updateNow: UpdateNow by lazy {
        UpdateNow(
            scope = background,
            connected = UpdateNetworks(appContext)::connected,
            run = { listsUpdater.runOnce() },
            queue = { UpdateScheduler.queueNow(appContext, settings.stored.first().filterEnabled) },
            dropQueued = { UpdateScheduler.dropQueued(appContext) },
        )
    }

    /** The stored choice; the default, unmetered only, if the settings cannot be read. */
    suspend fun updateOnlyUnmetered(): Boolean =
        settings.settings
            .map { it.updateOnlyUnmetered }
            .catch { emit(Settings().updateOnlyUnmetered) }
            .first()

    /** The stored choice of the filter; off, the default, if the settings cannot be read. */
    suspend fun filterEnabled(): Boolean =
        settings.settings
            .map { it.filterEnabled }
            .catch { emit(Settings().filterEnabled) }
            .first()

    /** The lists withdrawn in this process, for the looks at files and apps that were under way. */
    private val withdrawals = ListWithdrawals { write -> db.withTransaction(write) }

    private val packageEventsFlow =
        MutableSharedFlow<PackageEvent>(
            extraBufferCapacity = PACKAGE_EVENTS_BUFFER,
            onBufferOverflow = BufferOverflow.DROP_OLDEST,
        )

    /**
     * Installs, updates and removals seen by the package receiver, for the app scanner. Bounded: when it overflows the
     * oldest event is dropped, and the next reconcile finds that app.
     */
    val packageEvents: SharedFlow<PackageEvent> = packageEventsFlow.asSharedFlow()

    /** Hands [e] to the app scanner without suspending (a receiver's `onReceive` calls it). */
    fun emitPackageEvent(e: PackageEvent) {
        packageEventsFlow.tryEmit(e)
    }

    /** How many collect [packageEvents] now (tests: the app scanner's collector is there before the receiver). */
    internal val packageCollectors: StateFlow<Int> get() = packageEventsFlow.subscriptionCount

    /** The one owner of the package receiver: the filter's service and the file watch's hold it while they run. */
    val packageWatch: PackageWatch by lazy {
        PackageWatch(appContext, background, packageCollector::start, ::emitPackageEvent)
    }

    /** [packageEvents] to the app scanner, once per process; each event is contained by the collector. */
    private val packageCollector by lazy { PackageCollector(background, packageEvents) { appScanner } }

    /** What Android says about the installed apps: one instance, for the app scan queue and its background runs. */
    val installedApps: InstalledApps by lazy { AndroidInstalledApps(appContext) }

    /**
     * The app alerts (Plan 5a task 12): told by [appScanner] after every write and before every delete, and by
     * [alertSweeper]; each background run of the scan is one [AppAlerts.batch].
     */
    val appAlerts: AppAlerts by lazy { AppAlerts(appContext) }

    /**
     * The file alerts (Plan 5b Task 17): told by [fileQueue] after every write and move, and by [alertSweeper]; each
     * pass of the queue is one [FileAlerts.batch].
     */
    val fileAlerts: FileAlerts by lazy { FileAlerts(appContext) }

    private val fileAlertLedger: FileAlertLedger by lazy {
        FileAlertLedger(db.fileScans(), db.quarantine(), db.restoredFiles(), fileAlerts) {
            settings.settings.first().filesEnabled
        }
    }

    /**
     * The process's only alert sweep (Plan 5b §5.2): over the app alerts' stored marks, swept only while the app
     * antivirus is on, and the files' and the quarantine's ([FileAlertLedger]), only while the file module is on
     * (settings that cannot be read: off). It runs at start-up ([sweepAlerts] from `EgtKorinApplication`), at the
     * start of every pass of [appScanner] and [fileQueue], and when notifications become allowed ([MainActivity]). It
     * may post when either channel can; each sink checks its own and leaves the mark unwritten when it cannot.
     */
    val alertSweeper: AlertSweeper by lazy {
        AlertSweeper(
            ledgers =
                listOf(
                    GatedLedger(AppAlertLedger(db.appScans(), db.trustedApps(), appAlerts)) {
                        settings.settings.first().appScanEnabled
                    },
                    fileAlertLedger,
                ),
            port = AppAlerts.managerPort(appContext),
            canPost = ::alertsCanPost,
        )
    }

    /** Whether either alert channel can show an alert now (notifications allowed, that channel on). */
    private fun alertsCanPost(): Boolean = appAlerts.canPost() || fileAlerts.canPost()

    /** «Ya no confío» (`AppDetailSources.untrustApp`): the trust row goes and no alert is posted (Plan 5a D9). */
    suspend fun untrustApp(name: String) = untrustWithoutAlert(name, db.trustedApps(), db.appScans(), alertSweeper)

    /** What [AppAlerts.canPost] said the last time [checkAlertPermission] read it (null: not read yet). */
    private val alertsAllowed = AtomicReference<Boolean?>(null)

    /** The app whose details an alert asked for (`MainActivity` sets it; the Apps tab, Task 13, navigates). */
    val appDetailRequests = AppDetailRequests()

    /** The tracker ids of [trackerSignatures], read once: a reply of the analyzer may name no other. */
    private val trackerIds: Set<String> by lazy { trackerSignatures.entries().keys }

    /**
     * The process's only app scan queue (Plan 5a); its results reach [appAlerts]. Plan 5b: step 2 (the trackers) runs
     * in the isolated [analyzer]; each app has one budget, timed on the monotonic clock.
     */
    val appScanner: AppScanner by lazy {
        AppScanner(
            apps = installedApps,
            engine =
                NativeScanEngine(native, trackerSignatures, stalkerwareMatcher::givingWay) {
                    listsStore.trusted().hashesFile()
                },
            trackers = IsolatedTrackerAnalyzer(analyzer, native) { trackerIds },
            budgets = { AppBudget(clock = SystemClock::elapsedRealtime) },
            results = db.appScans(),
            trusted = db.trustedApps(),
            settings = settings,
            cursor = scanCursor,
            root = androidRootSignals(appContext),
            hashesListAt = { listsStore.trusted().hashesListAt() },
            alerts = appAlerts,
            clock = System::currentTimeMillis,
            selfPackage = appContext.packageName,
            sweeper = alertSweeper,
            analyzerVersion = analyzerVersions::read,
            stalkerware = stalkerwareMatcher,
            withdrawals = withdrawals,
        )
    }

    /**
     * The process's only comparison with the stalkerware list, with one scan context of its own, which gives way to
     * those of the `hashes` list ([StalkerwareMatcher.givingWay]).
     */
    val stalkerwareMatcher: StalkerwareMatcher by lazy {
        val engine = NativeScanEngine(native, trackerSignatures) { listsStore.trusted().stalkerwareFile() }
        StalkerwareMatcher(engine) { listsStore.trusted().stalkerwareListAt() }
    }

    /**
     * The isolated analyzer (Plan 5b, `FileAnalyzerService` in `:analyzer`): the process's only client, so that calls
     * are one at a time and its binding is one. Bound on the first call; the queues call `release()` when idle.
     */
    val analyzer: AnalyzerClient by lazy { AnalyzerClient(ServiceAnalyzerBinder(appContext)) }

    /**
     * Reads the QR of a picked or shared image (Plan 5c Task 21): opened through [providerGate], decoded only in the
     * isolated [analyzer], never in the app.
     */
    val qrReader: QrReader by lazy {
        QrReader(analyzer, foreignProviders, providerGate, ownProviderCheck(appContext))
    }

    /**
     * The process's only file scan engine (Plan 5b Task 14): its own scan context, with the active `hashes` list if
     * there is one (optional: without it files are still hashed and analysed, as partial) and the shared [analyzer].
     * The file queue (Task 16) and `PickedScans` (with its staged private copy) use it.
     */
    val fileScanEngine: FileScanEngine by lazy {
        NativeFileScanEngine(
            native = native,
            trackersJson = trackerSignatures::json,
            hashesPath = {
                listsStore
                    .trusted()
                    .hashesFile()
                    ?.takeIf { it.isFile }
                    ?.absolutePath
            },
            analyzer = analyzer,
            deaths = AndroidAnalyzerDeaths(appContext),
            trackerIds = { trackerIds },
            asking = stalkerwareMatcher::givingWay,
            stalkerware = stalkerwareMatcher,
        )
    }

    /** The process's only door to another app's provider: every call of the app to one goes through it. */
    private val foreignProviders by lazy { ForeignProviders(appContext.contentResolver) }

    /** The process's only one: it knows of every save of a report, and waits for the result when its screen is gone. */
    val reports: ReportSaver by lazy {
        ReportSaver.of(appContext, installedApps, foreignProviders, appScanner, db.appScans(), { listsStore.trusted() })
    }

    /**
     * The process's only way into another app's provider for a picked or shared document (Plan 5b Task 24, review
     * I1/I2): its own few threads, deadlines, at most two such files at a time and a private copy in
     * `cacheDir/picked`. One for the whole process, so that every «Compartir» screen shares its limits.
     */
    val providerGate: ProviderGate by lazy { ProviderGate(foreignProviders, appContext.cacheDir) }

    /**
     * The process's only file quarantine (Plan 5b §5.6), in `noBackupFilesDir/quarantine`. A restore stays inside
     * shared storage: the primary volume and every mounted one (an SD card).
     */
    val quarantine: Quarantine by lazy {
        Quarantine(
            dir = quarantineDir,
            dao = db.quarantine(),
            restored = db.restoredFiles(),
            fs =
                AndroidQuarantineFs(
                    foreignProviders,
                    own = quarantineDir,
                    allocatable = { dir ->
                        val storage = appContext.getSystemService(StorageManager::class.java)
                        AndroidQuarantineFs.allocatableOn(dir) {
                            storage.getAllocatableBytes(storage.getUuidForPath(it))
                        }
                    },
                ),
            results = db.fileScans(),
            sharedRoots = ::sharedStorageRoots,
            access = StorageAccess { storageAccess.check() },
            notices = quarantineNotices,
            saveAsUnsettled = { saveAsRestore.unsettled(it) },
            clock = System::currentTimeMillis,
            ids = { UUID.randomUUID().toString() },
            restoredSuffix = { appContext.getString(R.string.files_restored_name_suffix) },
            // Every restored file is read once; the row alone carries the need if this is lost.
            onRestored = { fileQueue.offer(it) },
            // It only asks: Android reads the file later, on a thread of its own.
            index = { MediaScannerConnection.scanFile(appContext, arrayOf(it), null, null) },
            // In the background: it waits for the lock of the alerts, which a move may hold.
            onMoveEnded = { sweepAlerts(SweepReason.MOVE_ENDED) },
        )
    }

    /** What the quarantine is to tell the user, kept until they close it: `noBackupFilesDir/quarantine-notices`. */
    private val quarantineNotices by lazy {
        QuarantineNotices(File(appContext.noBackupFilesDir, QUARANTINE_NOTICES))
    }

    /** What the quarantine's screen reads and may do. */
    fun quarantineSources() =
        QuarantineSources(
            rows = db.quarantine().observeAll(),
            restore = quarantine::restore,
            delete = quarantine::delete,
            saveAs = saveAsRestore::restore,
            settle = saveAsRestore::settle,
            recover = { quarantine.recover() },
            unfinished = quarantine::unfinished,
            stuck = quarantine::stuck,
            keepStuck = quarantine::keepStuck,
            deleteStuck = quarantine::deleteStuck,
            withoutCopy = quarantine::withoutCopy,
            damaged = quarantine::damaged,
            notices = quarantineNotices::read,
            closeNotices = quarantineNotices::close,
            stalkerware = stalkerwareSources(),
            stalkerwareMatch = stalkerwareMatcher::match,
            releaseStalkerware = stalkerwareMatcher::release,
            phoneStorage = { Environment.getExternalStorageDirectory().path },
        )

    private val quarantineDir: File get() = File(appContext.noBackupFilesDir, QUARANTINE_DIR)

    /**
     * The «Guardar como» restore of a picked file (Plan 5b Task 24, Task 15 M-a), the only one of the process: its
     * journal is `noBackupFilesDir/saveas`, so a document a dead process left half written is never taken for a
     * restored file.
     */
    val saveAsRestore: SaveAsRestore by lazy {
        SaveAsRestore(
            journal = File(appContext.noBackupFilesDir, SAVE_AS_DIR),
            row = quarantine::row,
            restoreTo = quarantine::restoreTo,
            documents = AndroidSaveAsDocuments(foreignProviders),
            held = quarantine::storedFile,
            tell = { name, uri -> quarantineNotices.tell(NoticeKind.LEFT_BEHIND, name, uri.toString()) },
        )
    }

    /**
     * The process's only file scan queue (Plan 5b Task 16): the watchers (Task 18), the periodic check (Task 19) and
     * the full scan (Task 20) hand it their paths. It reads «Acceso a todos los archivos» through [storageAccess] at
     * the start of every call (an unknown state is never «granted»). Its alerts go to [fileAlerts]; it sweeps
     * [alertSweeper] at the start of every pass and shares its lock for every write, publish and mark.
     */
    val fileQueue: FileScanQueue by lazy {
        FileScanQueue(
            engine = fileScanEngine,
            results = db.fileScans(),
            quarantine = quarantine,
            restored = db.restoredFiles(),
            alerts = fileAlerts,
            settings = settings,
            access = StorageAccess { storageAccess.check() },
            hashesListAt = ::hashesListAt,
            // Re-review-2 I-1: read once the library is loaded; unknown is a failure of the read, never a version.
            analyzerVersion = { checkNotNull(analyzerVersions.read()) { "analyzer version unknown" } },
            clock = fileClock,
            charging = LargeFilePower(appContext)::charging,
            privateDirs = ::ownFolders,
            sweeper = alertSweeper,
            emulated = ::onEmulatedVolume,
            numbered = { emulatedVolume(it) == false },
            // Route S: a container's entry hashes kept with its row, for a new list's match.
            rows = FileRows.of(db.fileEntryHashes()),
            roots = ::sharedStorageRoots,
            // Case 3: when this boot started, by the clock the rows are stamped with.
            bootedAtMs = { BootTime.wallMs(fileClock(), SystemClock.elapsedRealtime()) },
            withdrawals = withdrawals,
        )
    }

    /**
     * Whether [path] is on an emulated volume (`StorageVolume.isEmulated`, CRY-024): only there may a file count as
     * unchanged by its identity. A volume not found, or a lookup that fails, is not (its files are read again).
     */
    fun onEmulatedVolume(path: String): Boolean = emulatedVolume(path) == true

    /** [onEmulatedVolume], and null when Android does not say which volume it is. */
    private fun emulatedVolume(path: String): Boolean? =
        FileIdentities.volume(ByteNames.textFolder(path)) { f ->
            appContext.getSystemService(StorageManager::class.java)?.getStorageVolume(f)?.isEmulated
        }

    /** The clock of the file queue's `scannedAtMs`, shared with the recovery scan so that their times compare. */
    private val fileClock: () -> Long = System::currentTimeMillis

    /** `generated_at` of the verified `hashes` list installed now, read again after every lists switch (S-I2). */
    fun hashListAt(): Flow<Long?> = listsUpdater.installs.map { hashesListAt() }

    /** What is known of the stalkerware list, read again after every lists switch. */
    fun stalkerwareList(): Flow<StalkerwareList> = listsUpdater.installs.map { stalkerwareList(listsStore.trusted()) }

    /** That list and the sources its signed manifest names, as [knownMatchSources]. Collect it off the main thread. */
    fun stalkerwareSources(): Flow<HashSources> = listsUpdater.installs.map { stalkerwareSources(listsStore.trusted()) }

    /** Whether the `hashes` list came out whole, read again after every lists switch. */
    fun hashListWhole(): Flow<ListWhole> = listsUpdater.installs.map { listsStore.trusted().wholeness(HASHES_KIND) }

    /**
     * The sources the installed hash list's signed manifest names, read again at each install (Task 23b): what a
     * known match names. Collect it off the main thread (it reads a file).
     */
    fun knownMatchSources(): Flow<HashSources> = listsUpdater.installs.map { usedHashSources() }

    private fun usedHashSources(): HashSources = installedHashSources(listsStore.trusted())

    private fun hashesListAt(): Long? = listsStore.trusted().hashesListAt()

    /**
     * Who watches the files (Plan 5b Task 19, spec §5.4): the one [WatchCoordinator]. It is started by the app's open
     * ([watchFiles]), the VPN service, `FileWatchService`, the boot receiver and the 15-minute check, never at process
     * start; it runs on its own serial dispatcher. A stuck VPN service (M10) reports the filter's real state.
     */
    val fileWatch: WatchCoordinator by lazy {
        WatchCoordinator(
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1) + failures("file watch")),
            settings = settings.stored,
            access = storageAccess,
            // Debug-only flags of the emulator tests (Task 28): `force-realtime` lets an SDK not yet listed be
            // measured, `force-no-realtime` tests the periodic-only watch and wins.
            realtimeSupported =
                (RealtimeSupport.supported(Build.VERSION.SDK_INT) || TestHooks.flag("force-realtime")) &&
                    !TestHooks.flag("force-no-realtime"),
            newRun = ::newWatchHost,
            startService = { FileWatchService.start(appContext) },
            periodic =
                object : PeriodicCheck {
                    override fun enable() {
                        FileScanScheduler.enablePeriodic(appContext)
                        FileScanScheduler.enableWeekly(appContext)
                        FileScanScheduler.enableLarge(appContext)
                    }

                    override fun disable() = FileScanScheduler.disable(appContext)

                    override fun reschedule() = FileScanScheduler.reschedule(appContext)
                },
            recover = { recoveryScan(fileQueue).run() },
            onFilterStuck = { background.launch { reportStuckFilter(settings, filterStatus) } },
        )
    }

    /** At every app open (`MainActivity.onResume`): the watch is decided again, a refused service tried again. */
    fun watchFiles() {
        fileWatch.reevaluate()
        background.launch { rescuePeriodic(clockChanged = false) }
    }

    /**
     * The clock or the time zone changed ([io.github.egt17baa.egtkorin.files.ClockChangeReceiver]), or the app opens:
     * the periodic work is enqueued again when [PeriodicRescue] says so (audit K-1). The job ends once that is
     * decided, at most [BOOT_DECISION_MS] after the watch's first decision.
     */
    fun clockChanged(): Job =
        background.launch {
            bootLog.watchStarts()
            rescuePeriodic(clockChanged = true)
        }

    @Suppress("TooGenericExceptionCaught") // An unreadable record is unknown: the work is enqueued again.
    private suspend fun rescuePeriodic(clockChanged: Boolean) {
        val last =
            try {
                periodicChecks.read()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("file watch: last periodic check unreadable", e)
                null
            }
        if (!PeriodicRescue.needed(last, clockNow(), clockChanged)) return
        fileWatch.start()
        fileWatch.awaitDecision(BOOT_DECISION_MS)
        fileWatch.reschedulePeriodic()
    }

    /**
     * After a reboot or an update ([io.github.egt17baa.egtkorin.filter.BootReceiver]): the watch starts and decides; if
     * its owner is `FileWatchService`, that decision starts it. The job ends with the decision, at most
     * [BOOT_DECISION_MS] later.
     */
    fun watchAfterBoot(): Job =
        background.launch {
            fileWatch.start()
            if (!fileWatch.awaitDecision(BOOT_DECISION_MS)) safeLog("file watch: no decision after boot in time")
            // Debug builds only (a no-op elsewhere): what the boot decided, read by the emulator's boot step (Task 28).
            TestHooks.trace(
                "boot watch: owner=${fileWatch.owner.value} mode=${fileWatch.mode.value} " +
                    "refused=${fileWatch.stoppedReason.value} access=${storageAccess.state.value}",
            )
        }

    /**
     * The 15-minute check (`files-periodic`, [FileScanWorker]): the watch's decision wakes up in this process too, then
     * the access is read and the watched folders are compared with Room and scanned as one pass. True when it ended.
     */
    suspend fun periodicFileCheck(): Boolean {
        fileWatch.start()
        // A root back, or a folder whose watch ended, is watched again (audit C-1).
        fileWatch.refresh()
        return PeriodicFileCheck(
            checkAccess = storageAccess::check,
            // A pass not timed by the writer; it looks up no unwritten name.
            recovery = { recoveryScan(it, periodic = true) },
            ran = { periodicChecks.write(clockNow().let { CheckStamp(it.wallMs, it.elapsedMs, it.boot) }) },
            scan = { paths, cause -> fileQueue.scanPaths(paths, cause) },
        ).run().also { catchUp.afterPeriodicCheck() }
    }

    /**
     * While a stored result of another analyzer version would back a positive, the full pass is due
     * at the next charging-and-idle window (`files-catch-up`), not after 7 days; read at every 15-minute check.
     */
    private val catchUp: FullScanCatchUpRun by lazy {
        FullScanCatchUpRun(
            runner = fullScan,
            results = db.fileScans(),
            cursor = fullScanCursor,
            version = ::analyzerVersionOrNull,
            filesOn = ::filesOn,
            enqueue = { FileScanScheduler.catchUp(appContext) },
        )
    }

    /** When the 15-minute check last ran to its end (audit C-4), in its own DataStore. */
    val periodicChecks: CheckStampStore by lazy {
        DataStoreCheckStamps(
            scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(CHECK_STAMPS_FILE)
            },
        )
    }

    /** That the filter gave way to another app's VPN, in its own DataStore. */
    val gaveWay: GaveWayStore by lazy {
        DataStoreGaveWay(
            gaveWayDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(GAVE_WAY_FILE)
            },
        )
    }

    /** Whether the protection starts by itself when the phone is turned on, in its own DataStore. */
    val bootLog: BootLog by lazy {
        BootLog(
            scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(BOOT_LOG_FILE)
            },
            clock = ::clockNow,
            switches = { settings.stored.first().let { it.filterEnabled to it.filesEnabled } },
        )
    }

    /** What [bootLog] says, with the clocks to judge it by. May throw (an unreadable record is unknown). */
    fun bootSeen(): Flow<BootSeen> =
        combine(bootLog.record, clockTicks) { record, now -> BootSeen(record, now) }.flowOn(Dispatchers.Default)

    /** Whether another app's VPN is connected now. */
    internal val otherVpn: OtherVpn by lazy {
        OtherVpn(appContext.getSystemService(ConnectivityManager::class.java), Process.myUid())
    }

    /** The three clocks now ([ClockNow]): the wall clock, the monotonic one and the boot count (-1 unknown). */
    fun clockNow(): ClockNow =
        ClockNow(
            wallMs = System.currentTimeMillis(),
            elapsedMs = SystemClock.elapsedRealtime(),
            boot = AndroidSettings.Global.getInt(appContext.contentResolver, AndroidSettings.Global.BOOT_COUNT, -1),
        )

    /** The clocks every minute, for the screens' ages (they grow while nothing else changes). */
    private val clockTicks: Flow<ClockNow> =
        flow {
            while (true) {
                emit(clockNow())
                delay(CLOCK_TICK_MS)
            }
        }

    /** Where the full file scan stands (Plan 5b Task 20 [N17]), in its own DataStore. */
    val fullScanCursor: FullScanCursorStore by lazy {
        DataStoreFullScanCursor(
            scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                appContext.preferencesDataStoreFile(FULL_SCAN_CURSOR_FILE)
            },
        )
    }

    /**
     * The process's only full file scan (spec Plan 5b §5.5): all shared storage, the primary volume and every mounted
     * one, into [fileQueue]; the weekly work and «Análisis completo» share its pass and its cursor.
     */
    val fullScan: FullScanRunner by lazy {
        FullScanRunner(
            walker =
                FullScanWalker(
                    roots = ::sharedStorageRoots,
                    excluded = { FullScanRoots.excluded(sharedStorageRoots(), ownFolders()) },
                ),
            queue = fileQueue,
            results = db.fileScans(),
            restored = db.restoredFiles(),
            access = StorageAccess { storageAccess.check() },
            cursor = fullScanCursor,
            clock = fileClock,
            analyzerVersion = ::analyzerVersionOrNull,
        )
    }

    /**
     * A run of the full scan ([FileScanWorker], `files-weekly` or `files-full`). With the module off or without access
     * there is nothing to do: finished. Otherwise true when the pass reached the end of its walk (complete or not); a
     * run that stopped before (three analyzer deaths) is retried, and goes on from the cursor. One stopped because the
     * module was switched off or the access withdrawn meanwhile is finished: the coordinator cancels the work.
     */
    suspend fun fullFileScan(kind: FullScanKind): Boolean {
        if (!filesOn()) return true
        val outcome = fullScan.run(kind)
        safeLog("full scan ($kind): ${outcome.examined} files, ${"%.1f".format(outcome.filesPerSecond)} files/s")
        return fullScanCursor.read().passStartedMs == null || !filesOn()
    }

    /** The full pass brought forward (`files-catch-up`). */
    suspend fun catchUpFileScan(): Boolean = catchUp.run()

    private val largeFilePower = LargeFilePower(appContext)

    private val largeFileLane: LargeFileLane by lazy {
        LargeFileLane(
            queue = fileQueue,
            engine = fileScanEngine,
            results = db.fileScans(),
            rows = FileRows.of(db.fileEntryHashes()),
            mayRun = largeFilePower::allows,
            hashesListAt = ::hashesListAt,
            analyzerVersion = ::analyzerVersionOrNull,
            clock = fileClock,
            elapsedMs = SystemClock::elapsedRealtime,
            emulated = ::onEmulatedVolume,
        )
    }

    /** «Mirar ahora» on the sheet of a large file. */
    private val largeFileLook: LargeFileLook by lazy {
        LargeFileLook(
            power = largeFilePower::stop,
            charging = largeFilePower::charging,
        )
    }

    private fun look(
        name: String,
        read: LargeRead,
    ) {
        largeFileLook.ask(name, read)
        FileScanScheduler.look(appContext)
    }

    /** «Mirar ahora» and «Cancelar» for the sheet of a file, and for a picked or shared one. */
    fun largeLooks(): LargeLooks =
        LargeLooks(
            state = largeFileLook.state,
            start = { path ->
                look(path) { allowed, examined -> filesOn() && largeFileLane.look(path, allowed, examined) }
            },
            read = ::look,
            cancel = {
                largeFileLook.cancel()
                FileScanScheduler.cancelLook(appContext)
            },
        )

    /** A run of `files-look`: always finished; the file that was left goes on in its turn. */
    fun largeLookRun(): FileScanRun =
        FileScanRun(
            run = {
                largeFileLook.run()
                true
            },
            progress = largeFileLook.examined,
            cancelled = largeFileLook::cancelled,
        )

    /** The files over 256 MiB that wait to be read inside, when the phone can take it. */
    private val largeFileTurns: LargeFileTurns by lazy {
        LargeFileTurns(
            lane = largeFileLane,
            windows =
                DataStoreIdleWindows(
                    scanCursorDataStore(CoroutineScope(Dispatchers.IO + SupervisorJob())) {
                        appContext.preferencesDataStoreFile(LARGE_FILES_FILE)
                    },
                ),
            clock = fileClock,
        )
    }

    /** A run of `files-large` ([idle]) or `files-large-charging`: always finished, the next one goes on. */
    suspend fun largeFiles(idle: Boolean): Boolean {
        if (filesOn()) largeFileTurns.run(idle)
        return true
    }

    private suspend fun filesOn(): Boolean = settings.settings.first().filesEnabled && storageAccess.check()

    /** «Análisis completo» from the Files tab (Task 23): `files-full` now, in the foreground. */
    fun scanFilesNow() {
        FileScanScheduler.scanNow(appContext)
    }

    /** «Cancelar» of the running «Análisis completo»; the pass goes on from its cursor later. */
    fun cancelFullFileScan() {
        FileScanScheduler.cancelFull(appContext)
    }

    /**
     * The file module's state for the screens (Plan 5b Task 22): the settings, «Acceso a todos los archivos» (read
     * again by the screen through [StorageAccessMonitor.check]), the full scan's cursor and work, the stored rows, the
     * quarantine, the watch and the queue. Nothing here is read on the main thread.
     */
    fun filesSources(): FilesSources =
        FilesSources(
            settings = settings.settings,
            access = storageAccess.state,
            checkAccess = { storageAccess.check() },
            cursor = fullScanCursor.cursor,
            groups = { volumes -> db.fileScans().groupsForScreen(volumes?.roots) },
            quarantine = quarantine.usage,
            watch = fileWatch.mode,
            stoppedReason = fileWatch.stoppedReason,
            coverage = fileWatch.coverage,
            queued = fileQueue.waiting,
            progress = fileQueue.progress,
            fullRunning = FileScanScheduler.fullRunning(appContext),
            analyzerUnstable = fileQueue.analyzerUnstable,
            // Read again after every lists switch (the bundled install too); a failed read is retried as not installed.
            hashListAt = hashListAt(),
            canPost = fileAlerts::canPost,
            periodicLast = periodicChecks.last,
            clock = clockTicks.flowOn(Dispatchers.Default),
            analyzerVersion = analyzerVersionNow(),
            // Read again every minute, so a card taken out or put back is seen.
            volumes = clockTicks.map { storageRootsNow() }.flowOn(Dispatchers.Default),
            hashListWhole = hashListWhole(),
        )

    /** The primary shared storage and the volumes mounted now. */
    private fun storageRootsNow(): StorageRootsNow =
        StorageRootsNow(Environment.getExternalStorageDirectory().path, sharedStorageRoots().map { it.path })

    /**
     * The analyzer's version now, read off the main thread once the library is loaded. A version
     * that cannot be read is a failure of this source (re-review-2 I-1), so its readers retry with backoff; meanwhile
     * they hold it unknown, and no stored «Sin coincidencias» backs anything.
     */
    fun analyzerVersionNow(): Flow<Int?> = analyzerVersions.flow().flowOn(Dispatchers.IO)

    /** The one reader of the analyzer's version (re-review-2 I-1): only once the native library is loaded. */
    val analyzerVersions: AnalyzerVersionReader by lazy {
        AnalyzerVersionReader(native::isEngineAvailable, native::nativeAnalyzerVersion)
    }

    /** The analyzer's version, or null when the engine cannot say it (never a crash). */
    private fun analyzerVersionOrNull(): Int? = analyzerVersions.read()

    /** The folders the watch covers now (spec §5.4): `Download` and what [WatchedFolders] fixes, if readable. */
    private fun watchRoots(): List<WatchedRoot> =
        WatchedFolders.roots(Environment.getExternalStorageDirectory()) { it.isDirectory && it.canRead() }

    /** The readable messaging folders of now: the watch reads them again at every walk (review NR3-1). */
    private fun messagingWatchRoots(): List<WatchedRoot> =
        WatchedFolders.messaging(Environment.getExternalStorageDirectory()) { it.isDirectory && it.canRead() }

    /**
     * A recovery scan of the watched folders that hands its paths to [offers], on the queue's clock; [periodic] for
     * the 15-minute check.
     */
    private fun recoveryScan(
        offers: FileOffers,
        periodic: Boolean = false,
    ): RecoveryScan =
        RecoveryScan(
            roots = ::watchRoots,
            results = db.fileScans(),
            restored = db.restoredFiles(),
            queue = offers,
            access = StorageAccess { storageAccess.check() },
            hashesListAt = ::hashesListAt,
            clock = fileClock,
            emulated = { onEmulatedVolume(it.path) },
            periodic = periodic,
        )

    /** One owner's watch (a new one per owner): watchers over [watchRoots], into [fileQueue]. */
    private fun newWatchHost(): FileWatchHost =
        FileWatchHost.create(
            // `Download` whether or not it is there now: not there, it is missing until it is (audit C-2). The
            // messaging folders are read again at every walk, never fixed at the start (review NR3-1).
            roots = WatchedFolders.required(Environment.getExternalStorageDirectory()),
            optionalRoots = ::messagingWatchRoots,
            access = StorageAccess { storageAccess.check() },
            queue = fileQueue,
            recovery = ::recoveryScan,
            resolver = appContext.contentResolver,
            handler = Handler(Looper.getMainLooper()),
            parent = background,
            prepare = { storageAccess.check() },
            // Debug-only flags: the emulator tests measure each trigger alone (Task 28); never armed otherwise.
            fileObserver = !TestHooks.flag("watch-only-media-store"),
            mediaStore = !TestHooks.flag("watch-only-file-observer"),
            // Each walk checks the folders it believes watched against the kernel's own list.
            kernelWatches = InotifyProbe::processInodes,
            mediaStoreMark = mediaStoreLook::mark,
        )

    internal val mediaStoreLook by lazy {
        MediaStoreLook(foreignProviders, { WatchedFolders.possible(Environment.getExternalStorageDirectory()) })
    }

    /** The screen the last file alert asked for (`MainActivity` sets it; the Files tab, Task 23, navigates). */
    val fileScreenRequests = FileScreenRequests()

    /**
     * EgtKorin's own folders, never scanned: its private data (not in shared storage, listed all the same) and its
     * folders under `Android/data`, `Android/media` and `Android/obb` on every volume. Read off the main thread only.
     */
    private fun ownFolders(): List<File> {
        val ctx = appContext
        // `Android/data/<package>/files` and `…/cache`: their parent is the app's folder.
        val data =
            (ctx.getExternalFilesDirs(null).toList() + ctx.externalCacheDirs.toList())
                .filterNotNull()
                .map { it.parentFile ?: it }

        // `Android/obb/<package>` and `Android/media/<package>` are the app's folders themselves.
        @Suppress("DEPRECATION") // Still the name of Android/media/<package>.
        val media = ctx.externalMediaDirs.toList()
        val own = data + ctx.obbDirs.toList().filterNotNull() + media.filterNotNull()
        return listOf(ctx.dataDir, ctx.noBackupFilesDir, ctx.cacheDir) + own
    }

    /** The primary shared storage root (reached by path with all-files access) and every mounted volume. */
    private fun sharedStorageRoots(): List<File> {
        val volumes =
            appContext
                .getSystemService(StorageManager::class.java)
                ?.storageVolumes
                .orEmpty()
                .map { it.directory }
        return FullScanRoots.of(Environment.getExternalStorageDirectory(), volumes)
    }

    /**
     * Finishes or undoes, in the background, what a dying process left half done in the quarantine (spec Plan 5b
     * §5.6, §5.12). Called once per app process from `EgtKorinApplication.onCreate`, never in the isolated analyzer.
     * Without a quarantine folder no row can exist (a move creates it first), so nothing is read. Contained.
     */
    @Suppress("TooGenericExceptionCaught") // Contained: start-up must never fail because of the quarantine.
    fun recoverQuarantine() {
        if (!quarantineDir.isDirectory) return
        background.launch {
            try {
                quarantine.recover()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("quarantine: recovery failed", e)
            }
        }
    }

    /** What the DNS filter is doing; written by the VPN service, read through [filter]. */
    val filterStatus = FilterStatus()

    /** Whether the phone has a private DNS server set: the filter's service and home ask it. */
    val privateDnsServer: PrivateDnsServer by lazy {
        PrivateDnsServer(appContext.getSystemService(ConnectivityManager::class.java), appContext.contentResolver)
    }

    /** The process's only filter controller (start, stop, pause, categories, exceptions). */
    val filter: FilterController by lazy { FilterController(appContext, this) }

    private val started = AtomicBoolean(false)
    private val background = CoroutineScope(SupervisorJob() + Dispatchers.IO + failures("lists maintenance"))

    private fun failures(what: String) = CoroutineExceptionHandler { _, e -> safeLog("$what failed", e) }

    /**
     * The filter restarted and found no installed lists (re-review N6): install the bundled snapshot if the
     * store allows it, then hand the filter whatever is installed now, also when nothing changed.
     */
    fun reinstallBundledLists() {
        background.launch {
            listsUpdater.installBundled()
            listsListener?.onListsChanged(listsStore.trusted())
        }
    }

    /**
     * Once per process, in the background: installs the bundled snapshot if it is newer than the stored lists, purges
     * the block log past its 7 days and keeps its daily cleaning scheduled ([BlockLogScheduler]), and keeps the
     * periodic update scheduled with the network setting the user chose (the default, unmetered only, if the settings
     * cannot be read). It also starts handing [packageEvents] to the app scanner, and keeps the app scan work in step
     * with `Settings.appScanEnabled` (the only caller of [AppScanScheduler.enable] and [AppScanScheduler.disable]),
     * and creates the «Avisos de apps» and «Avisos de archivos» channels.
     */
    fun startListsMaintenance() {
        if (!started.compareAndSet(false, true)) return
        background.launch { listsUpdater.installBundled() }
        background.launch { listsUpdater.retryWhileNotReady() }
        background.launch { createAlertChannels() }
        // The block log's 7 days hold even if the filter is never turned on again (CRY-010).
        background.launch { db.blockEvents().purgeExpired(System.currentTimeMillis()) }
        background.launch { BlockLogScheduler.schedule(appContext) }
        background.launch {
            settings.settings
                .map { it.updateOnlyUnmetered to it.filterEnabled }
                .catch { emit(Settings().let { it.updateOnlyUnmetered to it.filterEnabled }) }
                .distinctUntilChanged()
                .collect { (onlyUnmetered, filterOn) ->
                    UpdateScheduler.schedule(appContext, onlyUnmetered, filterOn)
                    UpdateScheduler.followFilter(appContext, filterOn)
                }
        }
        packageCollector.start()
        background.launch {
            followAppScanSetting(
                settings.stored,
                scanCursor,
                enable = { firstScan -> AppScanScheduler.enable(appContext, firstScan) },
                disable = { AppScanScheduler.disable(appContext) },
            )
        }
    }

    /**
     * «Pausar» (the Apps tab, Task 13): the only entry point. While the first scan is not done the pause is
     * persisted and holds across app and device restarts; then the `FULL` work is cancelled, and the analyzer is
     * released at once (spec Plan 5b §5.11: «Pausar» does not wait for a call). The app whose tracker step was stopped
     * keeps its HASHED row, and a later pass runs that step again. False = not persisted (shown).
     */
    suspend fun pauseAppScan(): Boolean =
        persistPauseAndCancel(scanCursor, System::currentTimeMillis, release = analyzer::release) {
            AppScanScheduler.cancelFull(appContext)
        }

    /**
     * «Reanudar» and «Analizar ahora» (the Apps tab, Task 13): the only entry point. The pause is cleared, then a
     * fresh `FULL` run starts, replacing a running one, which goes on from the saved rows (a kept run may be one that
     * is ending, and the first pass would have no owner). False = not started (shown).
     */
    suspend fun resumeAppScan(): Boolean {
        val start: suspend () -> Unit = { AppScanScheduler.startFull(appContext) }
        return clearPauseAndStart(scanCursor, start)
    }

    /** Whether the `FULL` run is RUNNING (the Apps tab: «Pausar» only then). */
    val appScanFullRunning: Flow<Boolean> get() = AppScanScheduler.fullRunning(appContext)

    /**
     * A sweep of the alerts in the background; each source is swept only while its module is on (the sweep reads no
     * row of a source that is off). Contained: a failure is logged.
     */
    fun sweepAlerts(reason: SweepReason) {
        background.launch {
            // Also with their modules off, whose ledgers are then not swept.
            if (reason == SweepReason.APP_START) {
                alertSweeper.exclusive {
                    appAlerts.replaceOld()
                    fileAlertLedger.replaceOld()
                }
            }
            sweepContained(reason)
        }
    }

    /**
     * «Acceso a todos los archivos» (spec Plan 5b §5.9): the one reader. The file services and passes call
     * [StorageAccessMonitor.check] when they start; the watch (Task 19) registers on [StorageAccessMonitor.onRevoked].
     */
    val storageAccess: StorageAccessMonitor by lazy { StorageAccessMonitor(AndroidStorageAccess(appContext)) }

    /** At every app open: the permission is read again in the background; a withdrawn one stops the watch. */
    fun checkStorageAccess() {
        background.launch { storageAccess.check() }
    }

    /**
     * Reads [AppAlerts.canPost] in the background and sweeps when it went from false to true since the last read
     * (`MainActivity.onResume`: the user may come back from the notification settings), and on the process's first
     * read that finds it allowed (it may have been allowed while a background process had stored alerts it could not
     * post) ([sweepsOnPermissionRead]). A sweep with nothing pending does nothing.
     */
    fun checkAlertPermission() {
        background.launch {
            val now = alertsCanPost()
            val before = alertsAllowed.getAndSet(now)
            if (sweepsOnPermissionRead(before, now)) sweepContained(SweepReason.PERMISSION_GRANTED)
        }
    }

    @Suppress("TooGenericExceptionCaught") // Contained: a sweep that cannot run now is logged.
    private suspend fun sweepContained(reason: SweepReason) {
        try {
            alertSweeper.sweep(reason)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("alert sweep ($reason) not run", e)
        }
    }

    /** The «Avisos de apps» and «Avisos de archivos» channels; a failure is logged (the first alert tries again). */
    @Suppress("TooGenericExceptionCaught") // Contained: a channel that cannot be created must not stop the startup.
    private fun createAlertChannels() {
        try {
            appAlerts.createChannel()
        } catch (e: Exception) {
            safeLog("app alerts: channel not created", e)
        }
        try {
            fileAlerts.createChannel()
        } catch (e: Exception) {
            safeLog("file alerts: channel not created", e)
        }
    }

    /**
     * A new list generation: compare the stored apps with both lists again in the background (reconcile catches a
     * missed one).
     */
    @Suppress("TooGenericExceptionCaught") // Contained: the updater's callback must never fail.
    private fun rematchHashesSoon() {
        background.launch {
            try {
                appScanner.rematchHashes()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: re-matching hashes failed", e)
            }
        }
    }

    /** A new list generation: match the stored file hashes again in the background (contained). */
    @Suppress("TooGenericExceptionCaught") // Contained: the updater's callback must never fail.
    private fun rematchFilesSoon() {
        background.launch {
            try {
                fileQueue.rematchStored()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("file scan: re-matching hashes failed", e)
            }
        }
    }

    private companion object {
        const val PACKAGE_EVENTS_BUFFER = 64
        const val MILLIS_A_SECOND = 1000L

        /** How long the boot receiver waits for the file watch's decision (`goAsync` allows about 10 s). */
        const val BOOT_DECISION_MS = 8_000L
        const val SETTINGS_FILE = "settings"
        const val SCAN_CURSOR_FILE = "app_scan"
        const val FULL_SCAN_CURSOR_FILE = "file_scan"
        const val CHECK_STAMPS_FILE = "file_checks"
        const val GAVE_WAY_FILE = "vpn_gave_way"
        const val BOOT_LOG_FILE = "boot_log"
        const val LARGE_FILES_FILE = "file_large"
        const val CLOCK_TICK_MS = 60_000L
        const val LISTS_DIR = "lists"
        const val QUARANTINE_DIR = "quarantine"
        const val SAVE_AS_DIR = "saveas"
        const val QUARANTINE_NOTICES = "quarantine-notices"

        const val TRACKERS_ASSET = "trackers.json"
        const val NOTICE_ASSET = "NOTICE"
    }
}
