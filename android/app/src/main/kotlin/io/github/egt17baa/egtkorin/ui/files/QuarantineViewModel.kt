// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.NoticeKind
import io.github.egt17baa.egtkorin.files.Notices
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.SaveAsOutcome
import io.github.egt17baa.egtkorin.files.StuckEnd
import io.github.egt17baa.egtkorin.files.Told
import io.github.egt17baa.egtkorin.files.sayListed
import io.github.egt17baa.egtkorin.lists.HashSources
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
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.firstOrNull
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/** Where the quarantine screen reads from and what it may do (the app graph's `Quarantine`; tests pass their own). */
@Suppress("LongParameterList") // One function per thing that it may do.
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
    val saveAs: suspend (String, Uri) -> SaveAsOutcome = { _, _ -> SaveAsOutcome(null, null) },
    /** `SaveAsRestore.settle`: what a dead process left of a «Guardar como», told through [notices]. */
    val settle: suspend () -> Unit = {},
    /** `Quarantine.recover`: finishes or undoes what an operation left half way, told through [notices]. */
    val recover: suspend () -> Unit = {},
    /** `Quarantine.unfinished`: how many rows are still half way, with no operation in flight. */
    val unfinished: suspend () -> Int = { 0 },
    /** `Quarantine.stuck`: the moves that did not end, with no operation in flight; may throw. */
    val stuck: suspend () -> List<QuarantineEntity> = { emptyList() },
    /** `Quarantine.keepStuck`: called only after the user confirmed on this screen [N15]. */
    val keepStuck: suspend (String) -> StuckEnd = { StuckEnd.WAITS },
    /** `Quarantine.deleteStuck`: called only after the user confirmed on this screen [N15]. */
    val deleteStuck: suspend (String) -> StuckEnd = { StuckEnd.WAITS },
    /** `Quarantine.withoutCopy`: the held rows with nothing to restore; may throw. */
    val withoutCopy: suspend () -> Set<String> = { emptySet() },
    /** `Quarantine.damaged`: the held rows whose copy is not the file that was moved; it reads them, and may throw. */
    val damaged: suspend () -> Set<String> = { emptySet() },
    /** `QuarantineNotices.read`: what the user is to be told of operations that did not end, until they close it. */
    val notices: () -> Notices = { Notices() },
    /** `QuarantineNotices.close`: called only when the user closes the card that said it; may throw. */
    val closeNotices: (NoticeKind, Told) -> Unit = { _, _ -> },
    /** The stalkerware list installed now, again after every lists switch; may throw. */
    val stalkerware: Flow<HashSources> = flowOf(HashSources()),
    /** `StalkerwareMatcher.match`: which of these hashes are in that list; null: not compared. */
    val stalkerwareMatch: suspend (List<String>) -> StalkerwareMatcher.Answer? = { null },
    /** `StalkerwareMatcher.release`: it may block. */
    val releaseStalkerware: () -> Unit = {},
    /** The root of this user's own shared storage; null: not known. */
    val phoneStorage: () -> String? = { null },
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
    /** The name as a message says it ([FileTexts.messageName]). */
    val messageName: String = name,
    /** In the stalkerware list, by its own hash or by what was found in it when it was moved. */
    val listed: Boolean = false,
    /** There is, or there may be, a list that has not said yet whether the file is in it. */
    val notCompared: Boolean = false,
    /** Its copy is not there: it cannot be restored, only taken off the list. */
    val copyGone: Boolean = false,
    /** Its copy was read and is not the file that was going to be moved: it is kept, and cannot be restored. */
    val damaged: Boolean = false,
) {
    /**
     * Deleting it asks the warning: also while the list has not answered, which the warning does not say. The usual
     * confirmation alone is only for a file that is known not to be in the list, or with no list.
     */
    val warnsBeforeDelete: Boolean get() = listed || notCompared
}

/** What a restore or a delete did, of a file that it names. */
sealed interface QuarantineMessage {
    /** Done as asked: only the latest one is kept. Anything else is shown until dismissed. */
    val isSuccess: Boolean get() = this is Restored || this is Deleted || this is CopyKept

    /** It threw: something may be left half way. */
    val isUnknown: Boolean get() = this is DeleteUnknown || this is RestoreUnknown || this is KeepUnknown

    /** [place] is where it is now; null when it is not known (a document of «Guardar como»). */
    data class Restored(
        val name: String,
        val place: FolderPlace? = null,
    ) : QuarantineMessage

    /** [name] is the card's title: the sentence does not say it. */
    data class Kept(
        val name: String,
        val why: String,
    ) : QuarantineMessage

    data class Deleted(
        val name: String,
    ) : QuarantineMessage

    data class DeleteFailed(
        val name: String,
    ) : QuarantineMessage

    /** The delete threw: nobody knows whether the file is still held. */
    data class DeleteUnknown(
        val name: String,
    ) : QuarantineMessage

    /** The restore threw: the file may be restored, still held, or left half way. */
    data class RestoreUnknown(
        val name: String,
    ) : QuarantineMessage

    /** The copy of a move that did not end stays in the quarantine; the original may still be where it was. */
    data class CopyKept(
        val name: String,
    ) : QuarantineMessage

    /** «Quedarme la copia», of one that was read and cannot be restored: it is not the file. */
    data class DamagedCopyKept(
        val name: String,
    ) : QuarantineMessage

    /** The copy of a move that did not end was deleted, and the original was seen in its place. */
    data class DeletedInPlace(
        val name: String,
    ) : QuarantineMessage

    /** Nothing was deleted: the original is gone by now, and the copy may be the only one. */
    data class OnlyCopy(
        val name: String,
    ) : QuarantineMessage

    /** It has no row, and it is not known what took it off. */
    data class NotHeld(
        val name: String,
    ) : QuarantineMessage

    /** It may not be held as any other file: the move may still be half way, or the original may be in its place. */
    data class KeepUnknown(
        val name: String,
    ) : QuarantineMessage

    /** A picked file is saved where the user chooses («Guardar como», Task 24); [name] is the card's title. */
    data class NeedsSaveAs(
        val name: String,
    ) : QuarantineMessage
}

data class QuarantineScreenState(
    val loaded: Boolean = false,
    val items: List<QuarantineItem> = emptyList(),
    /** There are rows that are not listed, of an operation in flight or half way: the quarantine is not empty. */
    val pending: Boolean = false,
    /** How many of them are half way, after the recovery and with no operation in flight. */
    val unfinished: Int = 0,
    /** Of those, the moves that the person can end: their copy is kept or deleted. */
    val stuck: List<QuarantineItem> = emptyList(),
    /** The held file an alert asked for: highlighted, nothing else ([N15]); null if none or not held. */
    val highlight: String? = null,
    /** A restore or delete is in flight: every button is disabled. */
    val busy: Boolean = false,
    /** The latest answer of each file, by its row's id, in their order; of the successes only the last ([saying]). */
    val said: List<Said<QuarantineMessage>> = emptyList(),
    val unreadable: Boolean = false,
    /**
     * What restores that did not end may have left outside, a file in its folder or a document of «Guardar como», and
     * the files whose move did not end and that were seen in their place: said until the user closes each card, also
     * by the next process (Task 15 M-a).
     */
    val notices: Notices = Notices(),
) {
    val messages: List<QuarantineMessage> get() = said.map { it.message }

    /** No row at all, listed or not. */
    val isEmpty: Boolean get() = items.isEmpty() && !pending
}

@Suppress("LongParameterList") // One callback per thing the screen asks for.
class QuarantineActions(
    val onRestore: (String) -> Unit = {},
    val onDelete: (String) -> Unit = {},
    /** «Quedarme la copia» and «Borrar» of a move that did not end ([QuarantineScreenState.stuck]), confirmed. */
    val onKeepStuck: (String) -> Unit = {},
    val onDeleteStuck: (String) -> Unit = {},
    val onDismiss: (QuarantineMessage) -> Unit = {},
    val onBack: () -> Unit = {},
    /** «Restaurar» of a picked file, confirmed: opens «Guardar como» with the id and the suggested name. */
    val onSaveAs: (id: String, name: String) -> Unit = { _, _ -> },
    val onCloseNotices: (NoticeKind, Told) -> Unit = { _, _ -> },
    /** Who to call, from the warning before deleting a file of the stalkerware list. */
    val onContacts: () -> Unit = {},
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

    /** The recovery ran since this model was made: what is half way now is unfinished. */
    @Volatile
    private var recovered = false
    private val counts = AtomicInteger()
    private var opened = false

    /** The rows held now, the newest told; and the list's word on them. */
    private val held = MutableStateFlow(emptyList<QuarantineEntity>())
    private val inList = HeldInList(sources, log)

    /** The moves that did not end, and the held rows with no copy, as of the last [count]. */
    private val stuck = MutableStateFlow(emptyList<QuarantineEntity>())

    @Volatile
    private var withoutCopy = emptySet<String>()

    /** The held rows whose copy was read and does not match, as of the last [check]. */
    @Volatile
    private var damaged = emptySet<String>()
    private val reopened = MutableStateFlow(0)

    /** One read or close of the notices at a time: an older read never takes the place of a newer one. */
    private val noticesLock = Mutex()

    init {
        scope.launch { recover() }
        scope.launch {
            sources.rows
                .retryWithBackoff { e ->
                    log("quarantine unreadable", e)
                    mutableState.update { it.copy(loaded = true, unreadable = true) }
                }.collect { rows ->
                    held.value = rows.filter { it.state == QuarantineState.HELD }
                    mutableState.update { s ->
                        val items = items()
                        s.copy(
                            loaded = true,
                            items = items,
                            pending = items.size < rows.size,
                            unfinished = if (items.size < rows.size) s.unfinished else 0,
                            stuck = stuckItems(),
                            unreadable = false,
                            highlight = highlightIn(items),
                        )
                    }
                    // Apart: it waits for the operation in flight, and the list does not.
                    scope.launch { count() }
                }
        }
        scope.launch {
            val all = combine(held, stuck) { rows, left -> rows + left }
            val hashes = all.map { rows -> rows.map { it.sha256 }.toSet() }.distinctUntilChanged()
            inList.follow(hashes, reopened)
        }
        scope.launch { inList.word.collect { refresh() } }
    }

    /** The held rows as they are shown, with what the list says of them by now. */
    private fun items(): List<QuarantineItem> {
        val word = inList.word.value
        return held.value.map { item(it, word.of(it.sha256), it.id in withoutCopy, it.id in damaged) }
    }

    /** The moves that did not end; one that is held by now is among the [items], never in both. */
    private fun stuckItems(): List<QuarantineItem> {
        val word = inList.word.value
        val rows = held.value.map { it.id }.toSet()
        return stuck.value.filter { it.id !in rows }.map { item(it, word.of(it.sha256)) }
    }

    private fun refresh() = mutableState.update { it.copy(items = items(), stuck = stuckItems()) }

    /**
     * The screen opens on [id] (an alert's request) or on the list (null). Nothing is restored or deleted. A
     * message, or the answer still to come of another held file, stays: it names its file. What was left half way is
     * tried again, once each time, and so is a comparison with the stalkerware list that had no answer.
     */
    fun show(id: String?) {
        asked = id
        // The first opening made this model, and its recovery is running.
        if (opened) {
            scope.launch { recover() }
            reopened.update { it + 1 }
        }
        opened = true
        mutableState.update { it.copy(highlight = highlightIn(it.items)) }
    }

    private fun highlightIn(items: List<QuarantineItem>): String? = asked?.takeIf { id -> items.any { it.id == id } }

    /** «Restaurar», confirmed on this screen. */
    fun restore(id: String) =
        call("restore", id) { name ->
            when (val result = sources.restore(id)) {
                is RestoreResult.Restored -> {
                    val file = File(result.path)
                    val place = FolderPlace.of(file.parent, sources.phoneStorage())
                    QuarantineMessage.Restored(FileTexts.messageName(file.name), place)
                }

                is RestoreResult.Kept -> {
                    QuarantineMessage.Kept(name, result.why)
                }

                RestoreResult.NeedsSaveAs -> {
                    QuarantineMessage.NeedsSaveAs(name)
                }
            }
        }

    /**
     * «Restaurar» of a picked file, confirmed on this screen, into [document], the one the user created with «Guardar
     * como». A restore that threw is not known ([QuarantineMessage.RestoreUnknown]); a document that may not be the
     * restored file and is still there is said ([QuarantineScreenState.notices]).
     */
    fun saveAs(
        id: String,
        document: Uri,
    ) = call("restore", id) { name ->
        val outcome = sources.saveAs(id, document)
        when (val result = outcome.result) {
            is RestoreResult.Restored -> {
                QuarantineMessage.Restored(outcome.savedName?.let(FileTexts::messageName) ?: name)
            }

            is RestoreResult.Kept -> {
                QuarantineMessage.Kept(name, result.why)
            }

            RestoreResult.NeedsSaveAs -> {
                QuarantineMessage.Kept(name, RestoreResult.Kept.OTHER)
            }

            // It threw (`SaveAsOutcome.result`).
            null -> {
                QuarantineMessage.RestoreUnknown(name)
            }
        }
    }

    /** «Borrar», confirmed on this screen; what a dead process left of a «Guardar como» is settled first. */
    fun delete(id: String) =
        call("delete", id) { name ->
            settle()
            if (sources.delete(id)) QuarantineMessage.Deleted(name) else QuarantineMessage.DeleteFailed(name)
        }

    /** «Quedarme la copia» of a move that did not end, confirmed on this screen. */
    fun keepStuck(id: String) =
        call("keep", id) { name ->
            when (sources.keepStuck(id)) {
                StuckEnd.HELD -> QuarantineMessage.CopyKept(name)

                StuckEnd.HELD_DAMAGED -> QuarantineMessage.DamagedCopyKept(name)

                StuckEnd.GONE -> QuarantineMessage.NotHeld(name)

                // The last three are no answer to it.
                StuckEnd.WAITS, StuckEnd.DELETED, StuckEnd.DELETED_IN_PLACE, StuckEnd.ONLY_COPY,
                -> QuarantineMessage.KeepUnknown(name)
            }
        }

    /** «Borrar» of a move that did not end, confirmed on this screen. */
    fun deleteStuck(id: String) =
        call("delete", id) { name ->
            when (sources.deleteStuck(id)) {
                StuckEnd.DELETED -> QuarantineMessage.Deleted(name)
                StuckEnd.DELETED_IN_PLACE -> QuarantineMessage.DeletedInPlace(name)
                StuckEnd.ONLY_COPY -> QuarantineMessage.OnlyCopy(name)
                StuckEnd.GONE -> QuarantineMessage.NotHeld(name)
                StuckEnd.HELD, StuckEnd.HELD_DAMAGED, StuckEnd.WAITS -> QuarantineMessage.DeleteFailed(name)
            }
        }

    /** The user closed the card of [kind] that said [told]: only that goes, for good. */
    @Suppress("TooGenericExceptionCaught") // Not stored: the card is gone now, and is said again the next time.
    fun closeNotices(
        kind: NoticeKind,
        told: Told,
    ) {
        mutableState.update {
            when (kind) {
                NoticeKind.LEFT_BEHIND -> it.copy(notices = it.notices.copy(leftBehind = Told()))
                NoticeKind.STILL_IN_PLACE -> it.copy(notices = it.notices.copy(stillInPlace = Told()))
                NoticeKind.ORIGINAL_MAYBE_LEFT -> it.copy(notices = it.notices.copy(originalMaybeLeft = Told()))
                NoticeKind.NOT_MOVED -> it.copy(notices = it.notices.copy(notMoved = Told()))
            }
        }
        scope.launch {
            noticesLock.withLock {
                try {
                    sources.closeNotices(kind, told)
                    mutableState.update { it.copy(notices = sources.notices()) }
                } catch (e: Exception) {
                    log("quarantine: notices not closed", e)
                }
            }
        }
    }

    /** What an operation left half way, then its «Guardar como» documents, and how many are left even so. Once. */
    @Suppress("TooGenericExceptionCaught") // It is tried again when the quarantine is opened again.
    private suspend fun recover() {
        try {
            sources.recover()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: not recovered", e)
        }
        // Before settling, which waits for a «Guardar como» in flight.
        readNotices()
        recovered = true
        count()
        settle()
        readNotices()
    }

    /** Asks how many rows are half way, and which; an answer that another question has overtaken is dropped. */
    @Suppress("TooGenericExceptionCaught") // Not known: the number said before stays, and «empty» is not said.
    private suspend fun count() {
        val mine = counts.incrementAndGet()
        if (!recovered) return
        try {
            val pending = state.value.pending
            val unfinished = if (pending) sources.unfinished() else 0
            val left = if (pending) sources.stuck() else emptyList()
            val gone = sources.withoutCopy()
            if (counts.get() != mine) return
            stuck.value = left
            withoutCopy = gone
            mutableState.update { it.copy(unfinished = unfinished) }
            refresh()
            // Apart: it reads whole files, and nothing else waits for it.
            scope.launch { check() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: unfinished operations not counted", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // Not known: what was said before stays.
    private suspend fun check() {
        try {
            damaged = sources.damaged()
            refresh()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: copies not checked", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // Settling again later is all a failure here asks for.
    private suspend fun settle() {
        try {
            sources.settle()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: save as not settled", e)
        }
    }

    private suspend fun readNotices() =
        noticesLock.withLock {
            val now = sources.notices()
            mutableState.update { it.copy(notices = now) }
        }

    fun dismissMessage(message: QuarantineMessage) = mutableState.update { it.copy(said = it.said.closing(message)) }

    /** The name of a file that is not in the list, or whose list was not read yet («Guardar como» after a restart). */
    @Suppress("TooGenericExceptionCaught") // Without its name the message is still said.
    private suspend fun storedName(id: String): String {
        val row =
            try {
                sources.rows.firstOrNull()?.firstOrNull { it.id == id }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("quarantine: name unreadable", e)
                null
            }
        return FileTexts.messageName(row?.originalName.orEmpty())
    }

    /** One call at a time. Its answer names the file as it was called when asked: its row may be gone by then. */
    @Suppress("TooGenericExceptionCaught") // A failure is shown, never a crash.
    private fun call(
        what: String,
        id: String,
        block: suspend (name: String) -> QuarantineMessage,
    ) {
        val now = state.value
        if (now.busy) return
        val listed = (now.items + now.stuck).firstOrNull { it.id == id }?.messageName
        mutableState.update { it.copy(busy = true) }
        scope.launch {
            val name = listed ?: storedName(id)
            val message =
                try {
                    block(name)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("quarantine: $what failed", e)
                    when (what) {
                        "delete" -> QuarantineMessage.DeleteUnknown(name)
                        "keep" -> QuarantineMessage.KeepUnknown(name)
                        else -> QuarantineMessage.RestoreUnknown(name)
                    }
                }
            readNotices()
            mutableState.update {
                it.copy(busy = false, said = it.said.saying(id, message, QuarantineMessage::isSuccess))
            }
            if (message.isUnknown) recover() else count()
        }
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        /** [inList]: what the stalkerware list says of its hash; null: nothing yet. */
        fun item(
            row: QuarantineEntity,
            inList: Boolean? = false,
            copyGone: Boolean = false,
            damaged: Boolean = false,
        ): QuarantineItem =
            QuarantineItem(
                id = row.id,
                name = FileTexts.shownName(row.originalName),
                messageName = FileTexts.messageName(row.originalName),
                folder = FileTexts.folderName(row.originalDir),
                saveName = DisplayText.clean(row.originalName, FALLBACK_SAVE_NAME, MAX_SAVE_NAME),
                origin = row.origin,
                addedMs = row.addedMs,
                reason = row.reason,
                listed = inList == true || row.findings.sayListed(),
                notCompared = inList == null,
                copyGone = copyGone,
                damaged = damaged,
            )

        /** A file name's limit on common file systems; «Guardar como» shortens it further if it must. */
        private const val MAX_SAVE_NAME = 255
        private const val FALLBACK_SAVE_NAME = "file"

        fun factory(sources: () -> QuarantineSources): ViewModelProvider.Factory =
            viewModelFactory { initializer { QuarantineViewModel(sources()) } }
    }
}
