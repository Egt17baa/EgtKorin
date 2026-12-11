// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

class AppScanSettingsActions(
    /** «Antivirus de apps»: `Settings.appScanEnabled` only. */
    val onEnabled: (Boolean) -> Unit = {},
    val onScanSystemApps: (Boolean) -> Unit = {},
    val scan: ScanPanelActions = ScanPanelActions(),
    val onBack: () -> Unit = {},
)

data class AppScanSettingsState(
    val apps: AppsModuleState = AppsModuleState(),
    val scanSystemApps: Boolean = false,
    val busy: Boolean = false,
    val failed: ScanAction? = null,
    /** The settings could not be read or «Analizar también las apps del sistema» not saved (logged). */
    val settingsFailed: Boolean = false,
)

/**
 * The app scanner's settings: «Antivirus de apps» (writes `Settings.appScanEnabled` only; the `AppGraph` observer
 * follows it), «Analizar también las apps del sistema» and «Analizar ahora». Reads and writes run on [dispatcher];
 * every failure is logged and shown, never thrown.
 */
class AppScanSettingsViewModel(
    private val settings: SettingsRepository,
    apps: AppsSources,
    pause: suspend () -> Boolean,
    resume: suspend () -> Boolean,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(
            SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("app scan settings failed", e) },
        )
    private val mutableState = MutableStateFlow(AppScanSettingsState())
    private val refreshes = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    private val controls =
        AppScanControls(scope, { on -> settings.update { it.copy(appScanEnabled = on) } }, pause, resume, log)
    val state: StateFlow<AppScanSettingsState> = mutableState.asStateFlow()

    init {
        scope.launch {
            settings.settings
                .retryWithBackoff { e ->
                    log("app scan settings unreadable", e)
                    mutableState.update { it.copy(settingsFailed = true) }
                }.collect { s ->
                    mutableState.update { it.copy(scanSystemApps = s.scanSystemApps, settingsFailed = false) }
                }
        }
        scope.launch {
            appsModule(apps, refreshes, log).collect { a -> mutableState.update { it.copy(apps = a) } }
        }
        scope.launch { controls.busy.collect { b -> mutableState.update { it.copy(busy = b) } } }
        scope.launch { controls.failed.collect { f -> mutableState.update { it.copy(failed = f) } } }
    }

    /** «Antivirus de apps»: the setting only; switched on, [askNotifications] once it is written. */
    fun setEnabled(
        on: Boolean,
        askNotifications: () -> Unit,
    ) = controls.setEnabled(on) { if (on) askNotifications() }

    @Suppress("TooGenericExceptionCaught") // A failed write is shown, never a crash.
    fun setScanSystemApps(on: Boolean) {
        scope.launch {
            try {
                settings.update { it.copy(scanSystemApps = on) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("scan system apps not saved", e)
                mutableState.update { it.copy(settingsFailed = true) }
            }
        }
    }

    fun scanNow() = controls.scanNow()

    fun pause() = controls.pause()

    fun dismiss() = controls.dismiss()

    /** Reads whether alerts can be shown again (the screen coming back). */
    fun refresh() {
        refreshes.tryEmit(Unit)
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            settings: () -> SettingsRepository,
            apps: () -> AppsSources,
            pause: suspend () -> Boolean,
            resume: suspend () -> Boolean,
        ): ViewModelProvider.Factory {
            val create = { AppScanSettingsViewModel(settings(), apps(), pause, resume) }
            return viewModelFactory { initializer { create() } }
        }
    }
}
