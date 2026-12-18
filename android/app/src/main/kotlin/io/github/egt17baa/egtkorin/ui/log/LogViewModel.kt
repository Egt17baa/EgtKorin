// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.log

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.filter.AllowResult
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.ui.allow.AllowMessage
import io.github.egt17baa.egtkorin.ui.allow.message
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

/** One blocked query on the log screen. */
data class LogItem(
    val id: Long,
    val domain: String,
    val category: FilterCategory,
    /** Null when Android could not tell which app asked: shown as «App desconocida». */
    val appLabel: String?,
    val timeMs: Long,
    /**
     * An exception lets this block through: for ads or trackers, one of the domain or a parent that names the
     * category; for phishing or malware, only one of this very domain that names it (against those an exception wins
     * only when at least as specific as the listed entry, docs/formats.md, which a parent may not be). And every
     * phishing or malware block the log shows for the domain is let through too: the engine blocks by the worst list
     * a domain is on (review m4a).
     */
    val allowed: Boolean,
)

data class LogState(
    val items: List<LogItem> = emptyList(),
    /** Only this category, or every one (null). */
    val filter: FilterCategory? = null,
    val loading: Boolean = true,
    val failed: Boolean = false,
    val message: AllowMessage? = null,
) {
    val visible: List<LogItem> get() = filter?.let { f -> items.filter { it.category == f } } ?: items
}

/**
 * The block log (spec Plan 4 §6.5): the newest [MAX_ITEMS] events (the database keeps 7 days), a category filter
 * and «Permitir este dominio». Collection and writes run on [dispatcher]; failures are logged and shown.
 */
class LogViewModel(
    events: Flow<List<BlockEventEntity>>,
    allowed: Flow<List<AllowedDomainEntity>>,
    private val allow: suspend (String, Set<FilterCategory>) -> AllowResult,
    private val clearLog: suspend () -> Unit,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("block log failed", e) })
    private val mutableState = MutableStateFlow(LogState())

    @Volatile private var exceptions: List<String> = emptyList()
    val state: StateFlow<LogState> = mutableState.asStateFlow()

    init {
        scope.launch {
            combine(events, allowed) { e, a ->
                exceptions = a.map { it.domain }
                val byDomain = a.associate { it.domain to it.categories }
                // The engine blocks by the worst list a domain is on (review m4a): every danger seen for it must pass.
                val dangers = e.filter { it.category in DANGER }.groupBy({ it.domain }, { it.category })
                e.map { event ->
                    val worse = dangers[event.domain].orEmpty().all { covered(event.domain, it, byDomain) }
                    item(event, worse && covered(event.domain, event.category, byDomain))
                }
            }.catch { e ->
                log("block log unreadable", e)
                mutableState.update { it.copy(loading = false, failed = true) }
            }.collect { items ->
                mutableState.update { it.copy(items = items, loading = false, failed = false) }
            }
        }
    }

    fun setFilter(category: FilterCategory?) = mutableState.update { it.copy(filter = category) }

    /**
     * «Permitir» on a block of [category]: an ads or trackers block grants ads and trackers (as every exception did); a
     * phishing or malware one grants that category only, and the screen asks first, naming the risk.
     */
    fun allow(
        domain: String,
        category: FilterCategory,
    ) {
        val categories = if (category in DANGER) setOf(category) else UserException.DEFAULT
        if (!AllowListPolicy.canAdd(exceptions, domain)) {
            mutableState.update { it.copy(message = AllowMessage.Full) }
            return
        }
        scope.launch {
            val message = tryAllow(domain, categories)
            mutableState.update { it.copy(message = message) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // Database work: any failure is a message, never a crash.
    private suspend fun tryAllow(
        domain: String,
        categories: Set<FilterCategory>,
    ): AllowMessage =
        try {
            allow.invoke(domain, categories).message(domain)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("allow from the log failed", e)
            AllowMessage.Failed
        }

    /** «Borrar registro»: deletes every stored block event (the exceptions stay). */
    fun clear() {
        scope.launch {
            val message = tryClear()
            mutableState.update { it.copy(message = message) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // Database work: any failure is a message, never a crash.
    private suspend fun tryClear(): AllowMessage =
        try {
            clearLog.invoke()
            AllowMessage.Cleared
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("clearing the block log failed", e)
            AllowMessage.Failed
        }

    fun dismissMessage() = mutableState.update { it.copy(message = null) }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        /** At most this many events in memory (the newest), whatever the database holds. */
        const val MAX_ITEMS = 500

        private fun item(
            e: BlockEventEntity,
            allowed: Boolean,
        ) = LogItem(e.id, e.domain, e.category, e.appLabel, e.timeMs, allowed)

        /** Categories a block can be allowed for only by an exception of its very domain, after a confirmation. */
        val DANGER = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE)

        /** See [LogItem.allowed]: an exception covers its subdomains for ads and trackers, not for [DANGER]. */
        private fun covered(
            domain: String,
            category: FilterCategory,
            exceptions: Map<String, Set<FilterCategory>>,
        ): Boolean {
            val names = if (category in DANGER) sequenceOf(domain) else generateSequence(domain) { parent(it) }
            return names.any { category in exceptions[it].orEmpty() }
        }

        private fun parent(name: String): String? = name.indexOf('.').takeIf { it >= 0 }?.let { name.substring(it + 1) }

        fun factory(
            events: () -> Flow<List<BlockEventEntity>>,
            allowed: () -> Flow<List<AllowedDomainEntity>>,
            allow: suspend (String, Set<FilterCategory>) -> AllowResult,
            clear: suspend () -> Unit,
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer { LogViewModel(events(), allowed(), allow, clear) }
            }
    }
}

/** What the log screen can ask for. */
class LogActions(
    val onFilter: (FilterCategory?) -> Unit = {},
    val onAllow: (String, FilterCategory) -> Unit = { _, _ -> },
    val onDismissMessage: () -> Unit = {},
    val onBack: () -> Unit = {},
    val onClear: () -> Unit = {},
)
