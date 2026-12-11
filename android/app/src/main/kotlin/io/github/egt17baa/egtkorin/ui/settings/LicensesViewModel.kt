// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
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
import java.io.IOException

data class LicensesState(
    val sections: List<NoticeSection> = emptyList(),
    val loading: Boolean = true,
    /** The NOTICE could not be read (logged); the screen says so. */
    val failed: Boolean = false,
)

/** Reads the [notice] off the main thread, once; a failure is logged and shown, never thrown. */
class LicensesViewModel(
    private val notice: Notice,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> fail(e) })
    private val mutableState = MutableStateFlow(LicensesState())
    val state: StateFlow<LicensesState> = mutableState.asStateFlow()

    init {
        scope.launch {
            try {
                mutableState.value = LicensesState(sections = notice.sections(), loading = false)
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                fail(e)
            }
        }
    }

    private fun fail(e: Throwable) {
        log("NOTICE unreadable", e)
        mutableState.value = LicensesState(loading = false, failed = true)
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(notice: () -> Notice): ViewModelProvider.Factory =
            viewModelFactory {
                initializer { LicensesViewModel(notice()) }
            }
    }
}

/** What the licences screen can ask for. */
class LicensesActions(
    val onBack: () -> Unit = {},
)
