// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.filter.FilterControls
import io.github.egt17baa.egtkorin.filter.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Where the home screen's data comes from. [clock] is in milliseconds. */
class HomeSources(
    val filter: FilterControls,
    val settings: Flow<Settings>,
    /** Emits after every update attempt ([io.github.egt17baa.egtkorin.lists.ListsUpdater.lastResult]). */
    val listsChanged: Flow<Any?>,
    /** [io.github.egt17baa.egtkorin.lists.ListsStore.installedGeneratedAtUnix]: a small file read. */
    val listsInstalledAtUnix: () -> Long?,
    val clock: () -> Long,
)

/**
 * Home screen state: the engine check, the filter, the settings and the age of the lists. Every read (JNI, disk,
 * DataStore) runs on [dispatcher], never on the main thread; tests inject a deterministic one. Every collector
 * contains its failures: they are logged ([log], `Log.w` in the app) and shown, never thrown.
 */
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
    private val mutableState = MutableStateFlow(HomeState())
    private val refreshes = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    val state: StateFlow<HomeState> = mutableState.asStateFlow()

    init {
        scope.launch { checkEngine() }
        scope.launch { followFilter() }
        scope.launch {
            // Read once at start, then after every update attempt and every refresh (the screen coming back).
            merge(sources.listsChanged, refreshes).collect {
                val installed = readInstalled(sources.listsInstalledAtUnix, log)
                mutableState.update { it.copy(listsInstalledAtUnix = installed, nowMs = sources.clock()) }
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

    /** Reads the lists' date again (call when the screen becomes visible). */
    fun refresh() {
        refreshes.tryEmit(Unit)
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

    private suspend fun followFilter() {
        val filter = sources.filter
        combine(filter.state, filter.privateDnsBypass, filter.operatorFallback, sources.settings) { f, b, o, s ->
            mutableState.update {
                it.copy(filter = f, privateDnsBypass = b, operatorFallback = o, settings = s, failed = false)
            }
        }.catch { e ->
            log("home screen state failed", e)
            mutableState.update { it.copy(failed = true) }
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

/** The installed lists' date; a failed disk read is logged and means "unknown". */
@Suppress("TooGenericExceptionCaught")
private fun readInstalled(
    read: () -> Long?,
    log: (String, Throwable?) -> Unit,
): Long? =
    try {
        read()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("lists date unreadable", e)
        null
    }
