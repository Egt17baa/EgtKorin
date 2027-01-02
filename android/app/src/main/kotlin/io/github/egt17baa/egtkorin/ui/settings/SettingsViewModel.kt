// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.lists.UpdateRequest
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.ListsAgeState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** What the settings screen needs from the list updater. */
interface ListsStatus {
    /** Time (ms) and outcome of the last update attempt in this process. */
    val lastResult: StateFlow<Pair<Long, UpdateResult>?>

    /** Emits after every switch to new lists, the bundled install at first start included. */
    val installs: Flow<Any?>

    /** The date of the oldest installed list (seconds), null if none; reads a small file. */
    fun installedListsAtUnix(): Long?

    /** What became of the last [updateNow]. */
    val request: StateFlow<UpdateRequest>

    /** One attempt at once, or queued if there is no network. Returns when it is over or queued. */
    suspend fun updateNow()

    /** No longer says that one waits. */
    fun forgetWaiting()
}

data class SettingsState(
    val upstream: Upstream = Settings().upstream,
    val updateOnlyUnmetered: Boolean = Settings().updateOnlyUnmetered,
    val listsInstalledAtUnix: Long? = null,
    val nowMs: Long = 0,
    val lastUpdate: Pair<Long, UpdateResult>? = null,
    /** «Operador» chosen, but the network has no usable DNS: Quad9 stands in. */
    val operatorFallback: Boolean = false,
    /** What became of the last «Actualizar ahora». */
    val updateRequest: UpdateRequest = UpdateRequest.NONE,
    /** Something failed (logged); the screen shows a notice. */
    val failed: Boolean = false,
) {
    /** The «más de 7 días» line: only for a date that was read (an unknown one is said by [listsAge]). */
    val listsStale: Boolean get() = ListsAge.state(listsInstalledAtUnix, nowMs) == ListsAgeState.OLD

    val listsAge: ListsAgeState get() = ListsAge.state(listsInstalledAtUnix, nowMs)
}

/**
 * Settings (spec Plan 4 §6.5): resolver, update network, «Actualizar ahora», installed lists and last result. Reads
 * and writes run on [dispatcher]; every failure is logged and shown, never thrown. [clock] is in milliseconds.
 */
class SettingsViewModel(
    private val settings: SettingsRepository,
    private val lists: ListsStatus,
    operatorFallback: Flow<Boolean>,
    private val clock: () -> Long,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> fail("settings failed", e) })
    private val mutableState = MutableStateFlow(SettingsState())
    val state: StateFlow<SettingsState> = mutableState.asStateFlow()

    init {
        scope.launch {
            combine(settings.settings, operatorFallback) { s, o ->
                mutableState.update {
                    it.copy(upstream = s.upstream, updateOnlyUnmetered = s.updateOnlyUnmetered, operatorFallback = o)
                }
            }.catch { fail("settings unreadable", it) }
                .collect { }
        }
        scope.launch { lists.request.collect { now -> mutableState.update { it.copy(updateRequest = now) } } }
        scope.launch {
            // The installed date changes with every switch (bundled install or update): read it after each.
            combine(lists.lastResult, lists.installs) { last, _ -> last }.collect { last ->
                val installed = contained("lists date unreadable") { lists.installedListsAtUnix() }
                mutableState.update { it.copy(lastUpdate = last, listsInstalledAtUnix = installed, nowMs = clock()) }
            }
        }
    }

    fun setUpstream(u: Upstream) = write { it.copy(upstream = u) }

    fun setUpdateOnlyUnmetered(only: Boolean) = write { it.copy(updateOnlyUnmetered = only) }

    fun updateNow() {
        scope.launch { contained("update request failed") { lists.updateNow() } }
    }

    /** Forgets an earlier «Actualizar ahora» confirmation (the screen is shown afresh). */
    fun clearRequest() = lists.forgetWaiting()

    private fun write(transform: (Settings) -> Settings) {
        scope.launch { contained("settings write failed") { settings.update(transform) } }
    }

    @Suppress("TooGenericExceptionCaught") // Framework and disk work: any failure is logged and shown.
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            fail(what, e)
            null
        }

    private fun fail(
        what: String,
        e: Throwable,
    ) {
        log(what, e)
        mutableState.update { it.copy(failed = true) }
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            settings: () -> SettingsRepository,
            lists: () -> ListsStatus,
            operatorFallback: () -> Flow<Boolean>,
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer { SettingsViewModel(settings(), lists(), operatorFallback(), System::currentTimeMillis) }
            }
    }
}

/** What the settings screen can ask for. */
class SettingsActions(
    val onUpstream: (Upstream) -> Unit = {},
    val onUpdateOnlyUnmetered: (Boolean) -> Unit = {},
    val onUpdateNow: () -> Unit = {},
    val onLicenses: () -> Unit = {},
    val onLegalPage: (LegalPage) -> Unit = {},
    val onBack: () -> Unit = {},
)
