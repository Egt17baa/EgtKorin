// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.filter.AllowResult
import io.github.egt17baa.egtkorin.safeLog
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
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class AllowListState(
    val domains: List<String> = emptyList(),
    val loading: Boolean = true,
    /** Reading the exceptions failed (logged). */
    val failed: Boolean = false,
    val message: AllowMessage? = null,
)

/**
 * The user's exceptions: list, add (normalized with [DomainNames], within [AllowListPolicy]) and remove. The running
 * filter follows the table and reloads in place. Database work runs on [dispatcher]; failures are logged and shown.
 */
class AllowListViewModel(
    allowed: Flow<List<AllowedDomainEntity>>,
    private val addDomain: suspend (String) -> AllowResult,
    private val removeDomain: suspend (String) -> Unit,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("allow list failed", e) })
    private val mutableState = MutableStateFlow(AllowListState())
    val state: StateFlow<AllowListState> = mutableState.asStateFlow()

    init {
        scope.launch {
            allowed
                .catch { e ->
                    log("allow list unreadable", e)
                    mutableState.update { it.copy(loading = false, failed = true) }
                }.collect { list ->
                    val domains = list.map { it.domain }
                    mutableState.update { it.copy(domains = domains, loading = false, failed = false) }
                }
        }
    }

    fun add(raw: String) {
        val domain = DomainNames.normalize(raw)
        when {
            domain == null -> {
                show(AllowMessage.Invalid)
            }

            !AllowListPolicy.canAdd(state.value.domains, domain) -> {
                show(AllowMessage.Full)
            }

            else -> {
                scope.launch {
                    show(contained { addDomain(domain).message(domain) })
                }
            }
        }
    }

    fun remove(domain: String) {
        scope.launch {
            show(
                contained {
                    removeDomain(domain)
                    AllowMessage.Removed(domain)
                },
            )
        }
    }

    fun dismissMessage() = show(null)

    private fun show(message: AllowMessage?) = mutableState.update { it.copy(message = message) }

    @Suppress("TooGenericExceptionCaught") // Database work: any failure is a message, never a crash.
    private suspend fun contained(block: suspend () -> AllowMessage): AllowMessage =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("allow list change failed", e)
            AllowMessage.Failed
        }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            allowed: () -> Flow<List<AllowedDomainEntity>>,
            add: suspend (String) -> AllowResult,
            remove: suspend (String) -> Unit,
        ): ViewModelProvider.Factory = viewModelFactory { initializer { AllowListViewModel(allowed(), add, remove) } }
    }
}

/** What the exceptions screen can ask for. */
class AllowListActions(
    val onAdd: (String) -> Unit = {},
    val onRemove: (String) -> Unit = {},
    val onDismissMessage: () -> Unit = {},
    val onBack: () -> Unit = {},
)
