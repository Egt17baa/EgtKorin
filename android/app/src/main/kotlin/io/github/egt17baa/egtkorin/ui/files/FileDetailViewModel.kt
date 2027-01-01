// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LARGE_WAITING
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.files.ByteNames
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LargeLooks
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

/** Where the file details read from (the app graph's; tests pass their own). */
@Suppress("LongParameterList") // One source per thing that it shows.
class FileDetailSources(
    /** The stored row of a path (Room): may throw. */
    val row: (String) -> Flow<FileScanResultEntity?>,
    /**
     * `FileScanQueue.moveByUser` [S21]: moved only if the row is still that risk (or that known match whose move
     * failed) and the file still has that hash.
     */
    val moveByUser: suspend (path: String, sha256: String) -> MoveResult?,
    /** `trackerSignatures.entries()`, the names of an APK file's trackers: may throw (the ids are shown then). */
    val trackers: () -> Map<String, TrackerInfo> = { emptyMap() },
    /** The analyzer's version now; a failure is unknown meanwhile, and read again. */
    val analyzerVersion: Flow<Int?> = flowOf(null),
    /** `generated_at` of the hash list installed now (GAP-2); none or a failure: unknown meanwhile, and read again. */
    val hashListAt: Flow<Long?> = flowOf(null),
    /**
     * The installed hash list's generation and the sources its signed manifest names (`knownMatchSources`, Task 23b,
     * M-4); a failure: none.
     */
    val hashSources: Flow<HashSources> = flowOf(HashSources()),
    /** Whether a file just moved is still in the quarantine: its message goes when it is not. */
    val held: HeldFiles = HeldFiles.ALWAYS,
    /** Wall clock (ms) for the age of the list that the row was compared with. */
    val clock: () -> Long = System::currentTimeMillis,
    /** Whether the hash list installed now came out whole; a failure: not known. */
    val hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
    /** The stalkerware list installed now and its sources; a failure: none, and a file is then not compared. */
    val stalkerwareSources: Flow<HashSources> = flowOf(HashSources()),
    /** «Mirar ahora» of a large file. */
    val looks: LargeLooks = LargeLooks(),
)

data class FileDetailState(
    val path: String? = null,
    val loaded: Boolean = false,
    /** Null once loaded: no stored row (moved to the quarantine, gone, or never scanned). */
    val row: FileScanResultEntity? = null,
    val unreadable: Boolean = false,
    /** A move is in flight: its button is disabled. */
    val moving: Boolean = false,
    /** What the last move did, of [about]; the screen draws [shownOutcome]. */
    val outcome: FileMoveOutcome? = null,
    /** The answers of files not shown now: the latest of each one, and of the successes only the last ([saying]). */
    val saidLate: List<Said<MoveMessage>> = emptyList(),
    /** The row that [moving] or [outcome] is about, as it was when the move was asked. */
    val about: FileScanResultEntity? = null,
    /** [about]'s row went: the next one at this path is another file. */
    val left: Boolean = false,
    /** By path, the rows whose move has not answered yet, also of files not shown now. */
    val asked: Map<String, FileScanResultEntity> = emptyMap(),
    /** The tracker names of an APK file's trackers; null while not read, or unreadable (the ids are shown). */
    val trackers: Map<String, TrackerInfo>? = null,
    /** The analyzer's version now; null: unknown (then no «Sin coincidencias» is shown: [FileTexts.pendingAgain]). */
    val analyzerVersion: Int? = null,
    /**
     * `generated_at` of the hash list installed now; null: none, or unknown (then no «Sin coincidencias» is shown:
     * [FileTexts.notRematched], GAP-2).
     */
    val hashListAt: Long? = null,
    /** What a known match names as its list's sources; empty: none known, the sentence without them (Task 23b). */
    val hashSources: HashSources = HashSources(),
    /**
     * The clock, asked when the screen becomes visible and every minute while it is: the age of the row's list
     * ([FileTexts.verdictTexts]). 0, not asked yet: that age is not known, never current.
     */
    val nowMs: Long = 0,
    /** Whether the list of [hashListAt] came out whole. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
    /** The stalkerware list installed now: what the row's comparison with it is worth, and its sources. */
    val stalkerwareSources: HashSources = HashSources(),
    /** The last «Mirar ahora», of whatever file; the screen draws [lookHere]. */
    val look: LargeLook? = null,
) {
    /**
     * «Mirar ahora» only for a large file that waits to be read inside: never for a known match, one of which there is
     * nothing more to look at, or one whose hash is not known yet.
     */
    val canLook: Boolean get() = row != null && FileLimits.waits(row) && LARGE_WAITING in row.issues

    /** [look] of the file shown, while it can be looked at. */
    val lookHere: LargeLook? get() = look?.takeIf { canLook && it.path == row?.path }

    /**
     * The line of a result, not a known match, that rests on a hash list not known to have come out whole. Not
     * beside the text that there is none.
     */
    val wholenessText: Int?
        get() {
            val rests = row != null && row.verdict != FileVerdict.KNOWN_MALWARE && hashListAt != null
            return if (rests) FileTexts.wholenessText(hashListWhole) else null
        }

    /** [outcome] while the row shown (or gone) is the file that it is about: never beside another one at its path. */
    val shownOutcome: FileMoveOutcome?
        get() = outcome.takeIf { row == null || (about != null && sameFile(row, about)) }

    /** The messages of [saidLate], by their files' names. */
    val late: List<MoveMessage> get() = saidLate.map { it.message }

    /** [shownOutcome] with the name that its file had when the move was asked. */
    val shownMessage: MoveMessage?
        get() = shownOutcome?.let { said -> about?.let { MoveMessage(nameOf(it), said) } }

    /** «Mover a cuarentena» only for a risk with a hash (spec §5.8; a match is moved by EgtKorin itself). */
    val canMove: Boolean get() = row?.verdict == FileVerdict.RISK && row.sha256 != null

    /**
     * «Reintentar» for a known match whose move failed for a reason that may pass (final review I1): the same checked
     * move as [canMove]'s, with the reason of a match. Never for a pending move (EgtKorin is moving it).
     */
    val canRetry: Boolean
        get() =
            row?.verdict == FileVerdict.KNOWN_MALWARE &&
                row.sha256 != null &&
                row.moveFailure != null &&
                row.moveFailure != MoveFailure.PROVIDER_REFUSED_DELETE

    /** With [now] as the stored row; if it is another file, what was said of the earlier one leaves its side. */
    internal fun withRow(now: FileScanResultEntity?): FileDetailState {
        val read = copy(loaded = true, row = now, unreadable = false)
        return when {
            about == null -> read
            now == null -> read.copy(left = true)
            left || !sameFile(now, about) -> read.forgotten().copy(asked = asked - about.path)
            else -> read
        }
    }

    /** Nothing is asked nor said beside the file shown; an answer that the user did not close goes to [late]. */
    internal fun forgotten(): FileDetailState {
        val saidLate = if (outcome != null && about != null) sayingLate(about, outcome) else saidLate
        return copy(moving = false, outcome = null, about = null, left = false, saidLate = saidLate)
    }

    private fun sayingLate(
        of: FileScanResultEntity,
        said: FileMoveOutcome,
    ) = saidLate.saying(of.identity(), MoveMessage(nameOf(of), said), MoveMessage::isSuccess)

    /** The move of [asked] ended in [said]: beside it if it is the file shown, else in [late]. */
    internal fun answered(
        asked: FileScanResultEntity,
        said: FileMoveOutcome,
    ): FileDetailState {
        val waiting = this.asked
        val rest = if (waiting[asked.path] === asked) waiting - asked.path else waiting
        return if (moving && about === asked) {
            copy(moving = false, outcome = said, asked = rest, saidLate = saidLate.without(asked.identity()))
        } else {
            copy(saidLate = sayingLate(asked, said), asked = rest)
        }
    }

    /** The quarantine rows that some message here says are held. */
    internal val saidHeld: Set<String>
        get() = (late.mapNotNull { it.heldAs } + listOfNotNull((outcome as? FileMoveOutcome.Moved)?.id)).toSet()

    /** Row [id] is not held any more: nothing says that it is. */
    internal fun withoutHeld(id: String): FileDetailState =
        copy(
            outcome = outcome.takeUnless { it is FileMoveOutcome.Moved && it.id == id },
            saidLate = saidLate.filterNot { it.message.heldAs == id },
        )

    private companion object {
        fun nameOf(row: FileScanResultEntity): String = FileTexts.messageName(ByteNames.shown(File(row.path).name))

        /** The content and the file: a second download of the same content is another file. */
        fun FileScanResultEntity.identity(): List<Any?> = listOf(path, sha256, size, mtimeMs, dev, ino)

        fun sameFile(
            a: FileScanResultEntity,
            b: FileScanResultEntity,
        ): Boolean = a.identity() == b.identity()
    }
}

@Suppress("LongParameterList") // One per thing that the sheet offers.
class FileDetailActions(
    val onMove: () -> Unit = {},
    /** «Ver en la cuarentena»; the id of the file just moved, or null for the list. */
    val onOpenQuarantine: (String?) -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onDismissLate: (MoveMessage) -> Unit = {},
    val onBack: () -> Unit = {},
    /** Who to call, from the warning before moving a file of the stalkerware list. */
    val onContacts: () -> Unit = {},
    /** «Mirar ahora» of a large file. */
    val onLook: () -> Unit = {},
    val onCancelLook: () -> Unit = {},
)

/**
 * The details of one file found by EgtKorin (spec Plan 5b §5.8): its stored row, followed while shown, read on
 * [dispatcher]; a failed read is logged and retried. «Mover a cuarentena» calls [FileDetailSources.moveByUser] [S21];
 * its answer is said beside that one file; with another one shown, or at its path, it is said apart, by its name.
 */
@Suppress("TooManyFunctions") // One small entry per thing that the sheet asks for.
class FileDetailViewModel(
    private val sources: FileDetailSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(
            SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("file details failed", e) },
        )
    private val mutableState = MutableStateFlow(FileDetailState(nowMs = sources.clock()))
    val state: StateFlow<FileDetailState> = mutableState.asStateFlow()
    private var following: Job? = null
    private val ages = WhileVisible(scope) { mutableState.update { it.copy(nowMs = sources.clock()) } }

    init {
        scope.launch { sources.held.follow(log, { state.value.saidHeld }, ::notHeld) }
        // The sheet decides what a row may say with the version now, as the list does.
        scope.launch {
            sources.analyzerVersion
                .unknownWhileFailing(log)
                .collect { v -> mutableState.update { it.copy(analyzerVersion = v) } }
        }
        // GAP-2: and with the hash list installed now, as the list does.
        scope.launch {
            sources.hashListAt
                .unknownWhileFailing(log, "hash list")
                .collect { at -> mutableState.update { it.copy(hashListAt = at) } }
        }
        scope.launch {
            sources.hashListWhole
                .unknownWhileFailing(log, "hash list")
                .collect { w -> mutableState.update { it.copy(hashListWhole = w ?: ListWhole.NOT_KNOWN) } }
        }
        // Task 23b: a known match names the sources of the hash list installed now, if it was made with it (M-4).
        scope.launch {
            sources.hashSources
                .catch { e ->
                    log("hash list sources unreadable", e)
                    emit(HashSources())
                }.collect { known -> mutableState.update { it.copy(hashSources = known) } }
        }
        scope.launch {
            sources.stalkerwareSources
                .unknownWhileFailing(log, "stalkerware list")
                .collect { s -> mutableState.update { it.copy(stalkerwareSources = s ?: HashSources()) } }
        }
        scope.launch { sources.looks.state.collect { look -> mutableState.update { it.copy(look = look) } } }
    }

    /** «Mirar ahora» of the file shown. */
    fun look() {
        val now = state.value
        val path = now.row?.path ?: return
        if (now.canLook && now.lookHere?.running != true) sources.looks.start(path)
    }

    /** «Cancelar» of the one shown. */
    fun cancelLook() {
        if (state.value.lookHere?.running == true) sources.looks.cancel()
    }

    /** The screen became visible ([shown]) or hidden: the clock is asked at once and every minute while it is. */
    fun visible(shown: Boolean) = ages.visible(shown)

    /**
     * The details are opened on [path]: its row is followed, and another path replaces the one shown. A message already
     * given and not closed is said apart from now on, also of the same path ([FileDetailState.late]); a move of this
     * file still in flight is shown as such, and will say its answer.
     */
    fun show(path: String) {
        if (state.value.path == path && following != null) {
            mutableState.update { if (it.moving) it else it.forgotten() }
            return
        }
        following?.cancel()
        mutableState.update {
            FileDetailState(
                path = path,
                analyzerVersion = it.analyzerVersion,
                hashListAt = it.hashListAt,
                hashListWhole = it.hashListWhole,
                hashSources = it.hashSources,
                stalkerwareSources = it.stalkerwareSources,
                look = it.look,
                moving = path in it.asked,
                about = it.asked[path],
                asked = it.asked,
                saidLate = it.forgotten().saidLate,
                nowMs = sources.clock(),
            )
        }
        following =
            scope.launch {
                sources
                    .row(path)
                    .retryWithBackoff { e ->
                        log("file details unreadable", e)
                        mutableState.update { if (it.path == path) it.copy(loaded = true, unreadable = true) else it }
                    }.collect { row ->
                        mutableState.update { if (it.path == path) it.withRow(row) else it }
                        if (row?.apkTrackers?.isNotEmpty() == true && state.value.trackers == null) readTrackers(path)
                    }
            }
    }

    private fun notHeld(id: String) = mutableState.update { it.withoutHeld(id) }

    /** The tracker names, once: a failure is logged and the ids are shown. */
    @Suppress("TooGenericExceptionCaught") // The tracker document is optional: its ids stand in.
    private fun readTrackers(path: String) {
        val names =
            try {
                sources.trackers()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("file details: tracker names unreadable", e)
                return
            }
        mutableState.update { if (it.path == path) it.copy(trackers = names) else it }
    }

    /** «Mover a cuarentena» of the risk shown, or «Reintentar» of the failed match shown: only on a tap here. */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Whatever fails is «not known», shown; no row, no move.
    fun move() {
        var asked: FileScanResultEntity? = null
        // The row and whether it can be moved, of the very state that changes: never of one already replaced.
        mutableState.update { now ->
            val row = now.row?.takeIf { (now.canMove || now.canRetry) && !now.moving }
            asked = row
            if (row == null) return@update now
            now.copy(moving = true, outcome = null, about = row, left = false, asked = now.asked + (row.path to row))
        }
        val row = asked ?: return
        val sha = row.sha256 ?: return
        scope.launch {
            val outcome =
                try {
                    FileMoveOutcome.of(sources.moveByUser(row.path, sha))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("file details: move failed", e)
                    FileMoveOutcome.Unknown
                }
            mutableState.update { it.answered(row, outcome) }
            // It may have been restored or deleted before this answer came.
            if (outcome is FileMoveOutcome.Moved) sources.held.lookOnce(outcome.id, log, ::notHeld)
        }
    }

    fun dismissMessage() = mutableState.update { it.copy(outcome = null) }

    fun dismissLate(message: MoveMessage) = mutableState.update { it.copy(saidLate = it.saidLate.closing(message)) }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(sources: () -> FileDetailSources): ViewModelProvider.Factory =
            viewModelFactory { initializer { FileDetailViewModel(sources()) } }
    }
}
