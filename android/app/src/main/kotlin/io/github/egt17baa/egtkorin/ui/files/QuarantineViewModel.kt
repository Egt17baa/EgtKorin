// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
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
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Where the quarantine screen reads from and what it may do (the app graph's `Quarantine`; tests pass their own). */
class QuarantineSources(
    /** Every quarantine row (Room): may throw. Only `HELD` rows are shown. */
    val rows: Flow<List<QuarantineEntity>>,
    /** `Quarantine.restore`: called only after the user confirmed on this screen [N15]. */
    val restore: suspend (String) -> RestoreResult,
    /** `Quarantine.delete`: called only after the user confirmed on this screen [N15]. */
    val delete: suspend (String) -> Boolean,
)

/** One held file as the quarantine shows it ([name] and [folder] clean, legal opinion C1). */
data class QuarantineItem(
    val id: String,
    val name: String,
    /** Null for a picked or shared file: it has no folder. */
    val folder: String?,
    val origin: QuarantineOrigin,
    val addedMs: Long,
    val reason: QuarantineReason,
)

/** What the last restore or delete did, shown until dismissed. */
sealed interface QuarantineMessage {
    data class Restored(
        val name: String,
    ) : QuarantineMessage

    data class Kept(
        val why: String,
    ) : QuarantineMessage

    data object Deleted : QuarantineMessage

    data object DeleteFailed : QuarantineMessage

    /** A picked file is saved where the user chooses («Guardar como», Task 24). */
    data object NeedsSaveAs : QuarantineMessage
}

data class QuarantineScreenState(
    val loaded: Boolean = false,
    val items: List<QuarantineItem> = emptyList(),
    /** The held file an alert asked for: highlighted, nothing else ([N15]); null if none or not held. */
    val highlight: String? = null,
    /** A restore or delete is in flight: every button is disabled. */
    val busy: Boolean = false,
    val message: QuarantineMessage? = null,
    val unreadable: Boolean = false,
)

class QuarantineActions(
    val onRestore: (String) -> Unit = {},
    val onDelete: (String) -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onBack: () -> Unit = {},
)

/**
 * The quarantine (spec Plan 5b §5.6, §5.8). A restore or a delete happens only through [restore] and [delete], which
 * the screen calls from a confirmed tap ([N15]); an alert's request only highlights its row ([show]). Every read and
 * call runs on [dispatcher]; a failed read is logged and retried.
 */
class QuarantineViewModel(
    private val sources: QuarantineSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("quarantine failed", e) })
    private val mutableState = MutableStateFlow(QuarantineScreenState())
    val state: StateFlow<QuarantineScreenState> = mutableState.asStateFlow()

    /** The id the screen was opened on; highlighted only while it names a held row. */
    private var asked: String? = null

    init {
        scope.launch {
            sources.rows
                .retryWithBackoff { e ->
                    log("quarantine unreadable", e)
                    mutableState.update { it.copy(loaded = true, unreadable = true) }
                }.collect { rows ->
                    val items = rows.filter { it.state == QuarantineState.HELD }.map(::item)
                    mutableState.update { s ->
                        s.copy(loaded = true, items = items, unreadable = false, highlight = highlightIn(items))
                    }
                }
        }
    }

    /** The screen opens on [id] (an alert's request) or on the list (null). Nothing is restored or deleted. */
    fun show(id: String?) {
        asked = id
        mutableState.update { it.copy(highlight = highlightIn(it.items), message = null) }
    }

    private fun highlightIn(items: List<QuarantineItem>): String? = asked?.takeIf { id -> items.any { it.id == id } }

    /** «Restaurar», confirmed on this screen. */
    fun restore(id: String) =
        call("restore") {
            when (val result = sources.restore(id)) {
                is RestoreResult.Restored -> QuarantineMessage.Restored(FileTexts.nameOf(result.path))
                is RestoreResult.Kept -> QuarantineMessage.Kept(result.why)
                RestoreResult.NeedsSaveAs -> QuarantineMessage.NeedsSaveAs
            }
        }

    /** «Borrar», confirmed on this screen. */
    fun delete(id: String) =
        call("delete") {
            if (sources.delete(id)) QuarantineMessage.Deleted else QuarantineMessage.DeleteFailed
        }

    fun dismissMessage() = mutableState.update { it.copy(message = null) }

    @Suppress("TooGenericExceptionCaught") // A failure is shown (the file stays), never a crash.
    private fun call(
        what: String,
        block: suspend () -> QuarantineMessage,
    ) {
        if (state.value.busy) return
        mutableState.update { it.copy(busy = true, message = null) }
        scope.launch {
            val message =
                try {
                    block()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("quarantine: $what failed", e)
                    if (what == "delete") {
                        QuarantineMessage.DeleteFailed
                    } else {
                        QuarantineMessage.Kept(RestoreResult.Kept.OTHER)
                    }
                }
            mutableState.update { it.copy(busy = false, message = message) }
        }
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun item(row: QuarantineEntity): QuarantineItem =
            QuarantineItem(
                id = row.id,
                name = FileTexts.shownName(row.originalName),
                folder = FileTexts.folderName(row.originalDir),
                origin = row.origin,
                addedMs = row.addedMs,
                reason = row.reason,
            )

        fun factory(sources: () -> QuarantineSources): ViewModelProvider.Factory =
            viewModelFactory { initializer { QuarantineViewModel(sources()) } }
    }
}
