// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.FilterControls
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.apps.AppScanAccess
import io.github.egt17baa.egtkorin.ui.apps.AppScanControls
import io.github.egt17baa.egtkorin.ui.apps.appsModule
import io.github.egt17baa.egtkorin.ui.files.FilesAccess
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.filesModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Where the home screen's data comes from. [clock] is in milliseconds. */
@Suppress("LongParameterList") // One source per part of the home screen, by name.
class HomeSources(
    val filter: FilterControls,
    val settings: Flow<Settings>,
    /** Emits after every update attempt and every switch to new lists (the bundled install too). */
    val listsChanged: Flow<Any?>,
    /** [io.github.egt17baa.egtkorin.lists.ListsStore.installedListsAtUnix]: a small file read. */
    val listsInstalledAtUnix: () -> Long?,
    val clock: () -> Long,
    /** The app scanner: its state ([appsModule]) and its controls. */
    val appScan: AppScanAccess,
    /** The file antimalware: its state ([filesModule]) and its controls (off and empty by default). */
    val files: FilesAccess = FilesAccess(),
    /** The kinds of the installed lists that came out incomplete (`ActiveLists.incomplete`); null: not known. */
    val listsIncomplete: () -> Set<String>? = { null },
    /** [io.github.egt17baa.egtkorin.filter.PrivateDnsServer.isSet]. */
    val privateDnsServerSet: () -> Boolean = { false },
    /** [io.github.egt17baa.egtkorin.filter.OtherVpn.connected]. */
    val otherVpn: () -> Boolean? = { false },
    /** What is known of how the protection started, as it changes and every minute. */
    val boot: Flow<BootSeen> = emptyFlow(),
    /** [io.github.egt17baa.egtkorin.filter.BootLog.understood]. */
    val bootUnderstood: suspend () -> Unit = {},
    /** Writes `Settings.filterNoticeAccepted`. */
    val acceptFilterNotice: suspend () -> Unit = {},
    /**
     * `SettingsRepository.stored`: only what was read, while [settings] gives the defaults when they cannot be. Null:
     * [settings] is never anything else than what was read.
     */
    val stored: Flow<Settings>? = null,
)

/**
 * Home screen state: the engine check, the filter, the settings and the age of the lists. Every read (JNI, disk,
 * DataStore) runs on [dispatcher], never on the main thread; tests inject a deterministic one. Every collector
 * contains its failures: they are logged ([log], `Log.w` in the app) and shown, never thrown.
 */
@Suppress("TooManyFunctions") // One small entry per control of the screen.
class HomeViewModel(
    private val loader: NativeLoader,
    private val sources: HomeSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val engineVersion: () -> String = { KorinNative.nativeVersion() },
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    // Last safety net: whatever escapes a collector (an Error too) is logged here, never rethrown to the default
    // handler, which would kill the app.
    private val scope =
        CoroutineScope(
            SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("home screen work failed", e) },
        )

    // The file module's setting is not read yet: the shield waits for it (review I1).
    // The lists' date is not read yet either (review S-m2).
    private val mutableState =
        MutableStateFlow(
            HomeState(listsRead = false, settingsRead = false, files = FilesModuleState(settingRead = false)),
        )
    private val refreshes = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    private var ticker: Job? = null
    val state: StateFlow<HomeState> = mutableState.asStateFlow()
    private val controls =
        AppScanControls(scope, sources.appScan.setEnabled, sources.appScan.pause, sources.appScan.resume, log)

    init {
        scope.launch { checkEngine() }
        scope.launch { followFilter() }
        scope.launch {
            // A failure marks the state (fail-safe shield: never Protected on stale settings) and is retried.
            read(sources)
                .retryWithBackoff { e ->
                    log("home screen settings failed", e)
                    mutableState.update { it.copy(settingsFailed = true) }
                }.collect { (s, assumed) ->
                    mutableState.update {
                        it.copy(settings = s, settingsRead = true, settingsAssumed = assumed, settingsFailed = false)
                    }
                }
        }
        scope.launch {
            // Read once at start, then after every update attempt and every refresh (the screen coming back).
            merge(sources.listsChanged, refreshes).collect {
                val installed = readInstalled(sources.listsInstalledAtUnix, log)
                val incomplete = readInstalled(sources.listsIncomplete, log)
                mutableState.update {
                    it.copy(
                        listsInstalledAtUnix = installed,
                        listsIncomplete = incomplete,
                        listsRead = true,
                        nowMs = sources.clock(),
                    )
                }
            }
        }
        scope.launch {
            // Also with the filter off: it is said before it is turned on. Read again on coming back from the settings.
            refreshes.onStart { emit(Unit) }.collect { readNetwork() }
        }
        // The app scanner: never throws (appsModule contains its failures); canPost is read again on every refresh.
        scope.launch {
            appsModule(sources.appScan.sources, refreshes, log)
                .collect { a -> mutableState.update { it.copy(apps = a) } }
        }
        // The file module: never throws (filesModule contains its failures); the access is read again on every refresh.
        scope.launch {
            filesModule(sources.files.sources, refreshes, log)
                .collect { f -> mutableState.update { it.copy(files = f) } }
        }
        scope.launch {
            // Not read: nothing is said of it.
            sources.boot
                .retryWithBackoff { e ->
                    log("boot record unreadable", e)
                    mutableState.update { it.copy(boot = null) }
                }.collect { b -> mutableState.update { it.copy(boot = b) } }
        }
        scope.launch { controls.busy.collect { b -> mutableState.update { it.copy(appScanBusy = b) } } }
        scope.launch { controls.failed.collect { f -> mutableState.update { it.copy(appScanFailed = f) } } }
    }

    /**
     * The notice before the first start was accepted. If that cannot be written the filter starts all the same, and the
     * next time it asks again.
     */
    fun acceptFilterNotice() = store("filter notice not stored", sources.acceptFilterNotice)

    /** «Entendido» of the boot card. If it cannot be written, the card stays. */
    fun bootUnderstood() = store("boot card not closed", sources.bootUnderstood)

    @Suppress("TooGenericExceptionCaught") // Whatever fails is logged, and what was closed comes again.
    private fun store(
        failure: String,
        write: suspend () -> Unit,
    ) {
        scope.launch {
            try {
                write()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log(failure, e)
            }
        }
    }

    fun start() = sources.filter.start()

    fun stop() = sources.filter.stop()

    /** Pauses for [durationMs] from now; a negative duration pauses until the user resumes. */
    fun pause(durationMs: Long) {
        val until = if (durationMs < 0) Settings.PAUSED_UNTIL_REENABLED else sources.clock() + durationMs
        sources.filter.pause(until)
    }

    fun resume() = sources.filter.resume()

    fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    ) = sources.filter.setCategory(c, enabled)

    /**
     * A module card's switch. A filter category goes to the filter; the Antivirus card writes `Settings.appScanEnabled`
     * only and, when switched on, calls [askNotifications] once the write succeeded (on this view model's dispatcher).
     */
    fun setModule(
        kind: ModuleKind,
        on: Boolean,
        askNotifications: () -> Unit,
    ) {
        val category = kind.category
        when {
            category != null -> setCategory(category, on)
            kind == ModuleKind.Files -> setFilesEnabled(on, askNotifications)
            else -> controls.setEnabled(on) { if (on) askNotifications() }
        }
    }

    /**
     * The file module's switch: `Settings.filesEnabled` only. Switched on, the screen offers the first full scan at
     * once (spec Plan 5b §5.10) and [askNotifications] runs once the write succeeded.
     */
    private fun setFilesEnabled(
        on: Boolean,
        askNotifications: () -> Unit,
    ) = filesCall(FilesAction.SWITCH) {
        sources.files.setEnabled(on)
        mutableState.update { it.copy(filesJustEnabled = on) }
        if (on) askNotifications()
    }

    /** «Vigilancia en tiempo real»: `Settings.realtimeWatch` only (the watch coordinator follows it). */
    fun setRealtimeWatch(on: Boolean) = filesCall(FilesAction.REALTIME) { sources.files.setRealtime(on) }

    /** «Análisis completo»: `files-full` now; the offer made when the module was switched on is answered. */
    fun scanFilesNow() =
        filesCall(FilesAction.FULL_SCAN) {
            sources.files.scanNow()
            mutableState.update { it.copy(filesJustEnabled = false) }
        }

    /** «Cancelar» of the running «Análisis completo»: the pass goes on from its cursor later. */
    fun cancelFullFileScan() = filesCall(FilesAction.CANCEL) { sources.files.cancelFull() }

    /** Closes the offer of the first full scan without starting it (the weekly scan will do it). */
    fun dismissFilesOffer() = mutableState.update { it.copy(filesJustEnabled = false) }

    fun dismissFilesMessage() = mutableState.update { it.copy(filesFailed = null) }

    /** One file control call at a time; a failure (not a cancellation) is logged and shown until dismissed. */
    @Suppress("TooGenericExceptionCaught") // Settings, WorkManager: whatever fails is shown, never a crash.
    private fun filesCall(
        action: FilesAction,
        block: suspend () -> Unit,
    ) {
        if (state.value.filesBusy) return
        mutableState.update { it.copy(filesBusy = true, filesFailed = null) }
        scope.launch {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("files control failed: $action", e)
                mutableState.update { it.copy(filesFailed = action) }
            } finally {
                mutableState.update { it.copy(filesBusy = false) }
            }
        }
    }

    /** «Analizar ahora» and «Reanudar». */
    fun scanNow() = controls.scanNow()

    /** «Pausar». */
    fun pauseScan() = controls.pause()

    fun dismissScanMessage() = controls.dismiss()

    /** Reads the lists' date and whether alerts can be shown again (call when the screen becomes visible). */
    fun refresh() {
        refreshes.tryEmit(Unit)
    }

    /**
     * The screen became visible ([shown]) or hidden. While visible the clock is read again every minute (review S-m3),
     * so the lists' age, and the shield with it, never rests on a time read when the screen was opened.
     */
    fun visible(shown: Boolean) {
        ticker?.cancel()
        ticker =
            if (!shown) {
                null
            } else {
                scope.launch {
                    while (true) {
                        delay(CLOCK_TICK_MS)
                        readNetwork()
                        mutableState.update { it.copy(nowMs = sources.clock()) }
                    }
                }
            }
    }

    /** What the phone has set or connected, with the filter on or off. */
    private fun readNetwork() {
        val set = sources.privateDnsServerSet()
        val otherVpn = sources.otherVpn()
        mutableState.update { it.copy(privateDnsServerSet = set, otherVpn = otherVpn) }
    }

    private fun checkEngine() {
        var engine: EngineStatus = EngineStatus.Unavailable
        try {
            engine = engineStatus(loader, engineVersion)
        } catch (e: LinkageError) {
            // NoClassDefFoundError, ExceptionInInitializerError...: the engine cannot be used at all.
            log("engine unavailable", e)
        } finally {
            // However the check ends (an unexpected Error too, logged by the scope's handler), it leaves Checking.
            mutableState.update { it.copy(engine = engine, checking = false) }
        }
    }

    /**
     * The filter's flows, apart from the settings: a settings failure never freezes the filter state. What is published
     * before the state is read here, not taken from its own flow, which may bring it after the state.
     */
    private suspend fun followFilter() {
        val filter = sources.filter
        combine(
            filter.state,
            filter.privateDnsBypass,
            filter.operatorFallback,
            filter.listsLoadedAtUnix,
        ) { f, _, o, _ ->
            val bypass = filter.privateDnsBypass.value
            val loaded = filter.listsLoadedAtUnix.value
            readNetwork()
            mutableState.update {
                it.copy(
                    filter = f,
                    privateDnsBypass = bypass,
                    operatorFallback = o,
                    listsLoadedAtUnix = loaded,
                    filterFailed = false,
                )
            }
        }.catch { e ->
            log("filter state failed", e)
            mutableState.update { it.copy(filterFailed = true) }
        }.collect { }
    }

    /** Stops the background work; also called by the framework when the ViewModel is cleared. */
    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            loader: NativeLoader,
            sources: () -> HomeSources,
        ): ViewModelProvider.Factory = viewModelFactory { initializer { HomeViewModel(loader, sources()) } }
    }
}

/** The settings, and whether their outgoing DNS is not the last one that was read: the defaults in its place. */
private fun read(sources: HomeSources): Flow<Pair<Settings, Boolean>> {
    val stored = sources.stored ?: return sources.settings.map { it to false }
    val upstream = stored.map<Settings, Upstream?> { it.upstream }.onStart { emit(null) }
    return combine(sources.settings, upstream) { s, known -> s to (s.upstream != known) }
}

// Any failure of the engine means "not available"; the screen never crashes because of it.
@Suppress("TooGenericExceptionCaught")
private fun engineStatus(
    loader: NativeLoader,
    engineVersion: () -> String,
): EngineStatus =
    if (loader.ensureLoaded().isFailure) {
        EngineStatus.Unavailable
    } else {
        try {
            EngineStatus.Ready(engineVersion())
        } catch (_: LinkageError) {
            EngineStatus.Unavailable
        } catch (_: KorinException) {
            EngineStatus.Unavailable
        } catch (_: RuntimeException) {
            EngineStatus.Unavailable
        }
    }

/** How often the clock is read again while the home screen is visible (review S-m3). */
private const val CLOCK_TICK_MS = 60_000L

/** What [read] says of the installed lists (their date); a failed disk read is logged and means "unknown". */
@Suppress("TooGenericExceptionCaught")
private fun <T> readInstalled(
    read: () -> T?,
    log: (String, Throwable?) -> Unit,
): T? =
    try {
        read()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("installed lists unreadable", e)
        null
    }
