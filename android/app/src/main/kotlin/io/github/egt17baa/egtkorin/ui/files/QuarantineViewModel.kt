// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.SaveAsOutcome
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.text.DisplayText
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
    /**
     * `SaveAsRestore.restore`: a picked file into the document the user just created with «Guardar como», after
     * confirming on this screen [N15].
     */
    val saveAs: suspend (String, Uri) -> SaveAsOutcome = { _, _ -> SaveAsOutcome(null, null, emptyList()) },
    /** `SaveAsRestore.settle`: what a dead process left of a «Guardar como»; the documents that could not go. */
    val settle: suspend () -> List<String> = { emptyList() },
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
    /**
     * The name «Guardar como» suggests: the provider's, without control or direction characters but whole (its
     * extension included), unlike [name].
     */
    val saveName: String = name,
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
    /**
     * Documents of a «Guardar como» that are not a restored file (a kept restore, or one cut by a dead process) and
     * could not be deleted: their names, said until dismissed (Task 15 M-a).
     */
    val leftBehind: List<String> = emptyList(),
)

class QuarantineActions(
    val onRestore: (String) -> Unit = {},
    val onDelete: (String) -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onBack: () -> Unit = {},
    /** «Restaurar» of a picked file, confirmed: opens «Guardar como» with the id and the suggested name. */
    val onSaveAs: (id: String, name: String) -> Unit = { _, _ -> },
    val onDismissLeftBehind: () -> Unit = {},
)

/**
 * The quarantine (spec Plan 5b §5.6, §5.8). A restore or a delete happens only through [restore] and [delete], which
 * the screen calls from a confirmed tap ([N15]); an alert's request only highlights its row ([show]). Every read and
 * call runs on [dispatcher]; a failed read is logged and retried.
 */
@Suppress("TooManyFunctions") // One function per control of the screen, plus the «Guardar como» settling.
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
    @Volatile
    private var asked: String? = null

    /** How many times the screen was opened: a call's answer may come after another one. */
    @Volatile
    private var openings = 0

    init {
        scope.launch { settle() }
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

    /**
     * The screen opens on [id] (an alert's request) or on the list (null). Nothing is restored or deleted. The message
     * goes, and the answer still to come of another held file is not said beside [id].
     */
    fun show(id: String?) {
        asked = id
        openings++
        mutableState.update { it.copy(highlight = highlightIn(it.items), message = null) }
    }

    private fun highlightIn(items: List<QuarantineItem>): String? = asked?.takeIf { id -> items.any { it.id == id } }

    /** «Restaurar», confirmed on this screen. */
    fun restore(id: String) =
        call("restore", id) {
            when (val result = sources.restore(id)) {
                is RestoreResult.Restored -> QuarantineMessage.Restored(FileTexts.nameOf(result.path))
                is RestoreResult.Kept -> QuarantineMessage.Kept(result.why)
                RestoreResult.NeedsSaveAs -> QuarantineMessage.NeedsSaveAs
            }
        }

    /**
     * «Restaurar» of a picked file, confirmed on this screen, into [document], the one the user created with «Guardar
     * como». A restore that threw is «kept» (the file stays in the quarantine); a document that is not the restored
     * file and could not be deleted is said ([QuarantineScreenState.leftBehind]).
     */
    fun saveAs(
        id: String,
        document: Uri,
    ) = call("restore", id) {
        val outcome = sources.saveAs(id, document)
        addLeftBehind(outcome.leftBehind)
        val shown =
            state.value.items
                .firstOrNull { it.id == id }
                ?.name
        when (val result = outcome.result) {
            is RestoreResult.Restored -> {
                QuarantineMessage.Restored(outcome.savedName?.let(FileTexts::shownName) ?: shown.orEmpty())
            }

            is RestoreResult.Kept -> {
                QuarantineMessage.Kept(result.why)
            }

            RestoreResult.NeedsSaveAs, null -> {
                QuarantineMessage.Kept(RestoreResult.Kept.OTHER)
            }
        }
    }

    /** «Borrar», confirmed on this screen; what a dead process left of a «Guardar como» is settled first. */
    fun delete(id: String) =
        call("delete", id) {
            settle()
            if (sources.delete(id)) QuarantineMessage.Deleted else QuarantineMessage.DeleteFailed
        }

    fun dismissLeftBehind() = mutableState.update { it.copy(leftBehind = emptyList()) }

    @Suppress("TooGenericExceptionCaught") // Settling again later is all a failure here asks for.
    private suspend fun settle() {
        try {
            addLeftBehind(sources.settle())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: save as not settled", e)
        }
    }

    private fun addLeftBehind(names: List<String>) {
        if (names.isEmpty()) return
        mutableState.update { it.copy(leftBehind = it.leftBehind + names.map(FileTexts::shownName)) }
    }

    fun dismissMessage() = mutableState.update { it.copy(message = null) }

    @Suppress("TooGenericExceptionCaught") // A failure is shown (the file stays), never a crash.
    private fun call(
        what: String,
        id: String,
        block: suspend () -> QuarantineMessage,
    ) {
        if (state.value.busy) return
        val opening = openings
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
            mutableState.update {
                // Opened meanwhile on another file: not said beside it. This one's own row says if it is still held.
                val beside = asked
                val other = openings != opening && beside != null && beside != id
                it.copy(busy = false, message = message.takeUnless { other })
            }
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
                saveName = DisplayText.clean(row.originalName, FALLBACK_SAVE_NAME, MAX_SAVE_NAME),
                origin = row.origin,
                addedMs = row.addedMs,
                reason = row.reason,
            )

        /** A file name's limit on common file systems; «Guardar como» shortens it further if it must. */
        private const val MAX_SAVE_NAME = 255
        private const val FALLBACK_SAVE_NAME = "file"

        fun factory(sources: () -> QuarantineSources): ViewModelProvider.Factory =
            viewModelFactory { initializer { QuarantineViewModel(sources()) } }
    }
}
