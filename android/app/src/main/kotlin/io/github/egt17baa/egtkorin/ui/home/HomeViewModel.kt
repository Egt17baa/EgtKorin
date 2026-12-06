// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.SnapshotState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Home screen state. The engine check and the list verification (disk and JNI work) run on
 * [dispatcher], never on the main thread; tests inject a deterministic one.
 */
class HomeViewModel(
    private val loader: NativeLoader,
    private val bundledLists: BundledLists,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val engineVersion: () -> String = { KorinNative.nativeVersion() },
) : ViewModel() {
    // Last safety net: an Error that escapes the check below must not reach the default handler
    // (which would kill the app); the finally block already leaves the screen in Unavailable.
    private val scope = CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, _ -> })
    private val mutableState =
        MutableStateFlow(HomeState(EngineStatus.Unavailable, SnapshotState.EngineUnavailable, checking = true))
    val state: StateFlow<HomeState> = mutableState.asStateFlow()

    init {
        scope.launch {
            var engine: EngineStatus = EngineStatus.Unavailable
            var lists: SnapshotState = SnapshotState.EngineUnavailable
            try {
                engine = engineStatus()
                lists = bundledLists.verify()
            } catch (_: LinkageError) {
                // NoClassDefFoundError, ExceptionInInitializerError...: the engine cannot be used at all.
                engine = EngineStatus.Unavailable
            } finally {
                // However the check ends, the screen must leave Checking.
                mutableState.value = mutableState.value.copy(engine = engine, lists = lists, checking = false)
            }
        }
    }

    // Any failure of the engine means "not available"; the screen never crashes because of it.
    @Suppress("TooGenericExceptionCaught")
    private fun engineStatus(): EngineStatus =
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

    /** Stops the background work; also called by the framework when the ViewModel is cleared. */
    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            loader: NativeLoader,
            bundledLists: BundledLists,
        ): ViewModelProvider.Factory = viewModelFactory { initializer { HomeViewModel(loader, bundledLists) } }
    }
}
