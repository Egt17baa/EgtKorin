// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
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

/** Where the file details read from (the app graph's; tests pass their own). */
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
    /** The analyzer's version now (decisions-7 §19.3 4b); a failure is unknown meanwhile, and read again. */
    val analyzerVersion: Flow<Int?> = flowOf(null),
    /** `generated_at` of the hash list installed now (GAP-2); none or a failure: unknown meanwhile, and read again. */
    val hashListAt: Flow<Long?> = flowOf(null),
    /**
     * The installed hash list's generation and the sources its signed manifest names (`knownMatchSources`, Task 23b,
     * M-4); a failure: none.
     */
    val hashSources: Flow<HashSources> = flowOf(HashSources()),
)

/** What «Mover a cuarentena» did. */
sealed interface FileMoveOutcome {
    /** In the quarantine as row [id]: «Ver en la cuarentena» opens it. */
    data class Moved(
        val id: String,
    ) : FileMoveOutcome

    /** Still in its place, for [why] (`files_not_moved_*`; null: `files_move_failed_other`). */
    data class NotMoved(
        val why: MoveFailure?,
    ) : FileMoveOutcome
}

data class FileDetailState(
    val path: String? = null,
    val loaded: Boolean = false,
    /** Null once loaded: no stored row (moved to the quarantine, gone, or never scanned). */
    val row: FileScanResultEntity? = null,
    val unreadable: Boolean = false,
    /** A move is in flight: its button is disabled. */
    val moving: Boolean = false,
    val outcome: FileMoveOutcome? = null,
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
) {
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
}

class FileDetailActions(
    val onMove: () -> Unit = {},
    /** «Ver en la cuarentena»; the id of the file just moved, or null for the list. */
    val onOpenQuarantine: (String?) -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onBack: () -> Unit = {},
)

/**
 * The details of one file found by EgtKorin (spec Plan 5b §5.8): its stored row, followed while shown, read on
 * [dispatcher]; a failed read is logged and retried. «Mover a cuarentena» calls [FileDetailSources.moveByUser] [S21].
 */
class FileDetailViewModel(
    private val sources: FileDetailSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(
            SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("file details failed", e) },
        )
    private val mutableState = MutableStateFlow(FileDetailState())
    val state: StateFlow<FileDetailState> = mutableState.asStateFlow()
    private var following: Job? = null

    init {
        // Decisions-7 §19.3 4b: the sheet decides what a row may say with the version now, as the list does.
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
        // Task 23b: a known match names the sources of the hash list installed now, if it was made with it (M-4).
        scope.launch {
            sources.hashSources
                .catch { e ->
                    log("hash list sources unreadable", e)
                    emit(HashSources())
                }.collect { known -> mutableState.update { it.copy(hashSources = known) } }
        }
    }

    /** Follows [path]'s row; another path replaces the one shown (and its message). */
    fun show(path: String) {
        if (state.value.path == path && following != null) return
        following?.cancel()
        mutableState.value =
            FileDetailState(
                path = path,
                analyzerVersion = state.value.analyzerVersion,
                hashListAt = state.value.hashListAt,
                hashSources = state.value.hashSources,
            )
        following =
            scope.launch {
                sources
                    .row(path)
                    .retryWithBackoff { e ->
                        log("file details unreadable", e)
                        mutableState.update { if (it.path == path) it.copy(loaded = true, unreadable = true) else it }
                    }.collect { row ->
                        mutableState.update {
                            if (it.path == path) it.copy(loaded = true, row = row, unreadable = false) else it
                        }
                        if (row?.apkTrackers?.isNotEmpty() == true && state.value.trackers == null) readTrackers(path)
                    }
            }
    }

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
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Whatever fails is «not moved», shown; no row, no move.
    fun move() {
        val current = state.value
        val row = current.row ?: return
        val sha = row.sha256 ?: return
        if (!(current.canMove || current.canRetry) || current.moving) return
        mutableState.update { it.copy(moving = true, outcome = null) }
        scope.launch {
            val outcome =
                try {
                    outcomeOf(sources.moveByUser(row.path, sha))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("file details: move failed", e)
                    FileMoveOutcome.NotMoved(null)
                }
            mutableState.update { if (it.path == row.path) it.copy(moving = false, outcome = outcome) else it }
        }
    }

    fun dismissMessage() = mutableState.update { it.copy(outcome = null) }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        /** Null (the row or the file changed, no access): nothing moved, no cause named. */
        fun outcomeOf(result: MoveResult?): FileMoveOutcome =
            when (result) {
                is MoveResult.Moved -> FileMoveOutcome.Moved(result.id)
                is MoveResult.NotMoved -> FileMoveOutcome.NotMoved(result.why)
                MoveResult.Changed, null -> FileMoveOutcome.NotMoved(null)
            }

        fun factory(sources: () -> FileDetailSources): ViewModelProvider.Factory =
            viewModelFactory { initializer { FileDetailViewModel(sources()) } }
    }
}
