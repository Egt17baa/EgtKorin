// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LargeLooks
import io.github.egt17baa.egtkorin.files.MAX_SHARED
import io.github.egt17baa.egtkorin.files.MoveAnswer
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.files.waits
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What the result of «Analizar archivo» or «Compartir» shows: the [results] so far, [scanning] while the batch runs,
 * how many files came ([total]) and how many were gone through ([analysed]; fewer when more than [MAX_SHARED] came
 * or some were refused, which the screen says), the file being moved ([moving]) and what the moves did.
 */
data class PickedResultState(
    /** Which batch this is: only what is of it is written here. */
    val batch: Int = 0,
    val scanning: Boolean = false,
    val total: Int = 0,
    val analysed: Int = 0,
    val results: List<PickedResult> = emptyList(),
    val moving: Uri? = null,
    /** What the last move of each file shown did, drawn with its own card, until the user closes it. */
    val said: Map<Uri, MoveMessage> = emptyMap(),
    /** What the moves of earlier batches did: the latest of each file, of the successes only the last ([saying]). */
    val saidLate: List<Said<MoveMessage>> = emptyList(),
    /** The files moved to the quarantine from this screen. */
    val moved: Set<Uri> = emptySet(),
    /** The quarantine rows of [moved] that are still held: only of those does a card say where the file is. */
    val rows: Map<Uri, String> = emptyMap(),
    /** The installed hash list's generation and the sources its signed manifest names (Task 23b). */
    val hashKnown: HashSources = HashSources(),
    /** The hash list generation installed when this batch began (`generated_at`); null: none, or not read. */
    val batchListAt: Long? = null,
    /** The same, read again when this batch ended; null: it has not ended, there was none, or it was not read. */
    val batchListEndAt: Long? = null,
    /**
     * The list that this batch was compared with is old, or its date is not known ([aged]). Once true it stays until
     * another batch begins: a clock that goes back takes no doubt away.
     */
    val listsOld: Boolean = false,
    /**
     * Whether the list that this batch began with came out whole; not known if another one was installed before it
     * ended.
     */
    val batchListWhole: ListWhole = ListWhole.NOT_KNOWN,
    /** The stalkerware list installed now: what the files' comparison with it is worth, and its sources. */
    val stalkerwareSources: HashSources = HashSources(),
    /** The clock, as [aged] last asked it in this batch, never going back; 0: not asked, and no list is of now. */
    val nowMs: Long = 0,
    /** The last «Mirar ahora», of whatever file. */
    val look: LargeLook? = null,
) {
    /** [look] of the card of [uri], while it can be looked inside. */
    internal fun lookAt(uri: Uri): LargeLook? = look?.takeIf { it.path == lookName(batch, uri) }

    /**
     * The date of the list that the cards name: only if the same one was installed when the batch began and when it
     * ended. Never a date that may not be the one of the comparison.
     */
    val listShownAt: Long? get() = batchListAt?.takeIf { it == batchListEndAt }

    /** [batchListWhole], but not known either as soon as another list is installed while the batch still runs. */
    val listWhole: ListWhole
        get() = if (scanning && hashKnown.listAt != batchListAt) ListWhole.NOT_KNOWN else batchListWhole

    /**
     * [listsOld] asked at [nowMs]; if the list changed in the middle of the batch, the older one judges. Nothing is
     * judged before the batch's first result.
     */
    internal fun aged(nowMs: Long): PickedResultState {
        val at = batchListAt?.let { minOf(it, batchListEndAt ?: it) }
        val now = maxOf(this.nowMs, nowMs)
        val old = listsOld || (results.isNotEmpty() && ListsAge.isStale(at, nowMs))
        return if (old == listsOld && now == this.nowMs) this else copy(listsOld = old, nowMs = now)
    }

    /** The messages of [saidLate], by their files' names. */
    val late: List<MoveMessage> get() = saidLate.map { it.message }

    internal fun sayingLate(
        file: PickedFile,
        message: MoveMessage,
    ) = copy(saidLate = saidLate.saying(file, message, MoveMessage::isSuccess))

    /** The quarantine rows that something here says are held. */
    internal val saidHeld: Set<String>
        get() = (rows.values + (said.values + late).mapNotNull { it.heldAs }).toSet()

    /** Row [id] is not held any more: nothing says that it is. */
    internal fun withoutHeld(id: String) =
        copy(
            said = said.filterValues { it.heldAs != id },
            saidLate = saidLate.filterNot { it.message.heldAs == id },
            rows = rows.filterValues { it != id },
        )

    /** The file that the card of [uri] is about. */
    internal fun fileOf(uri: Uri): PickedFile {
        val shown = results.firstOrNull { it.uri == uri }
        return PickedFile(uri, shown?.scan?.hash?.sha256)
    }

    /**
     * What a known match names as its list's sources: those of the installed generation only if the batch's matches
     * were made with it (review M-4); empty: none known, the sentence without them (Task 23b).
     */
    val hashSources: List<String> get() = hashKnown.forMatchAt(batchListAt)
}

/** A picked file: its document and its content, since another one may be behind the same address later. */
data class PickedFile(
    val uri: Uri,
    val sha256: String?,
)

@Suppress("LongParameterList") // One per thing that the screen offers.
class PickedResultActions(
    val onMove: (Uri) -> Unit = {},
    val onDismiss: (Uri) -> Unit = {},
    val onBack: () -> Unit = {},
    val onDismissLate: (MoveMessage) -> Unit = {},
    val onSeen: (MoveMessage) -> Unit = {},
    /** Who to call, from the warning before moving a file of the stalkerware list, or from the card of one. */
    val onContacts: () -> Unit = {},
    /** «Mirar ahora» of a file over 256 MiB. */
    val onLook: (Uri) -> Unit = {},
    val onCancelLook: () -> Unit = {},
)

/** Never the path of a stored file. */
private fun lookName(
    batch: Int,
    uri: Uri,
) = "picked $batch $uri"

/**
 * The one-off results of picked or shared files (spec Plan 5b §5.8) over [scans]: nothing is stored, nothing is
 * moved but through [move], on a tap. A new batch replaces the one shown at once (and stops it if it still runs): a
 * card is only ever shown with the batch that it is of, and the answer of a move with its card or, once that is gone,
 * apart and by its file's name.
 */
@Suppress("TooManyFunctions", "LongParameterList") // One small entry per thing the screen asks for, or reads.
class PickedResultViewModel(
    private val scans: PickedScans,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
    /** The installed hash list's generation and the sources its signed manifest names (Task 23b, M-4). */
    private val hashSources: Flow<HashSources> = flowOf(HashSources()),
    /** Whether a file just moved is still in the quarantine: what says so goes when it is not. */
    private val held: HeldFiles = HeldFiles.ALWAYS,
    /** Wall clock (ms) for the age of the list that the batch was compared with. */
    private val clock: () -> Long = System::currentTimeMillis,
    /** Whether the installed hash list came out whole. */
    private val hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
    /** The installed stalkerware list and its sources. */
    stalkerwareSources: Flow<HashSources> = flowOf(HashSources()),
    /** «Mirar ahora» of a large file. */
    private val looks: LargeLooks = LargeLooks(),
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("picked failed", e) })
    private val mutableState = MutableStateFlow(PickedResultState())
    val state: StateFlow<PickedResultState> = mutableState.asStateFlow()
    private var batch: Job? = null
    private val ages = WhileVisible(scope) { mutableState.update { it.aged(clock()) } }

    init {
        scope.launch { held.follow(log, { state.value.saidHeld }, ::notHeld) }
        scope.launch { scans.results.collect { b -> updateBatch(b.id) { it.copy(results = b.files) } } }
        scope.launch {
            hashSources
                .catch { e ->
                    log("picked: hash list sources unreadable", e)
                    emit(HashSources())
                }.collect { known -> mutableState.update { it.copy(hashKnown = known) } }
        }
        scope.launch {
            stalkerwareSources
                .unknownWhileFailing(log, "stalkerware list")
                .collect { s -> mutableState.update { it.copy(stalkerwareSources = s ?: HashSources()) } }
        }
        scope.launch { looks.state.collect { look -> mutableState.update { it.copy(look = look) } } }
    }

    /** «Mirar ahora» of [uri], shown, on a tap on its card. */
    fun look(uri: Uri) {
        val shown = state.value
        val waits = shown.results.any { it.uri == uri && it.waits }
        if (!waits || shown.lookAt(uri)?.running == true) return
        looks.read(lookName(shown.batch, uri)) { allowed, examined ->
            try {
                scans.look(uri, shown.batch, allowed, examined)
            } finally {
                // Compared with the list of now: if it is another one, no date is said of it.
                withContext(NonCancellable) { listsAgain(shown.batch) }
            }
        }
    }

    /** «Cancelar» of the one that runs, if it is of a file shown. */
    fun cancelLook() {
        val shown = state.value
        if (shown.results.any { shown.lookAt(it.uri)?.running == true }) looks.cancel()
    }

    private suspend fun listsAgain(batch: Int) {
        val at = batchListAt()
        val whole = batchListWhole()
        updateBatch(batch) {
            if (it.scanning) return@updateBatch it
            val same = at == it.batchListAt && whole == it.batchListWhole
            it.copy(
                batchListEndAt = if (at == it.batchListAt) it.batchListEndAt else at,
                batchListWhole = if (same) whole else ListWhole.NOT_KNOWN,
            )
        }
    }

    /**
     * The screen became visible ([shown]) or hidden: the age of the batch's list is asked again at once and every
     * minute while it is visible, as in the checker.
     */
    fun visible(shown: Boolean) = ages.visible(shown)

    /**
     * Scans the [uris] that [accept] lets through (checked here, off the main thread; at most [MAX_SHARED] are
     * analysed); [total] is how many files came, refused ones included, so that the screen can say how many were not
     * analysed.
     */
    fun scan(
        uris: List<Uri>,
        total: Int = uris.size,
        accept: (Uri) -> Boolean = { true },
    ) {
        batch?.cancel()
        cancelLook()
        val mine =
            mutableState
                .updateAndGet {
                    PickedResultState(
                        batch = it.batch + 1,
                        scanning = true,
                        total = total,
                        hashKnown = it.hashKnown,
                        stalkerwareSources = it.stalkerwareSources,
                        look = it.look,
                        saidLate =
                            it.said.entries
                                .fold(it) { all, (uri, message) -> all.sayingLate(it.fileOf(uri), message) }
                                .saidLate,
                    )
                }.batch
        batch =
            scope.launch {
                // Like the scan queue's list date, read before any hash is compared (M-4): the generation the batch's
                // matches are made with, unless a list is installed meanwhile (then it differs, and no source shows).
                val at = batchListAt()
                val whole = batchListWhole()
                updateBatch(mine) { it.copy(batchListAt = at, batchListWhole = whole) }
                val analysed =
                    try {
                        scans.scan(uris.filter(accept), mine)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (
                        @Suppress("TooGenericExceptionCaught") e: Exception,
                    ) {
                        log("picked: batch failed", e)
                        0
                    }
                val end = batchListAt()
                val same = end == at && batchListWhole() == whole
                updateBatch(mine) {
                    it.copy(
                        scanning = false,
                        analysed = analysed,
                        batchListEndAt = end,
                        batchListWhole = if (same) whole else ListWhole.NOT_KNOWN,
                    )
                }
            }
    }

    /**
     * «Mover a cuarentena» of [uri], on a tap on its card; one that is not shown (any more) is not moved. Its answer is
     * of its card while its batch is the one shown, and said apart after that ([PickedResultState.late]).
     */
    @Suppress("TooGenericExceptionCaught") // Whatever fails is «not known», shown.
    fun move(uri: Uri) {
        val shown = state.value
        val file = shown.results.firstOrNull { it.uri == uri }
        if (shown.moving != null || file == null) return
        val name = FileTexts.messageName(file.name)
        val key = shown.fileOf(uri)
        updateBatch(shown.batch) { it.copy(moving = uri, said = it.said - uri) }
        // Undispatched: a screen that closes right after the tap does not take the tap with it, unsaid.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            val answer =
                try {
                    scans.moveTold(uri, shown.batch)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("picked: move failed", e)
                    MoveAnswer(null)
                }
            val outcome = FileMoveOutcome.of(answer.result)
            val message = MoveMessage(name, outcome, answer.notice)
            mutableState.update {
                if (it.batch == shown.batch) {
                    val late = it.saidLate.without(key)
                    val answered = it.copy(moving = null, said = it.said + (uri to message), saidLate = late)
                    val row = message.heldAs
                    if (row == null) answered else answered.copy(moved = it.moved + uri, rows = it.rows + (uri to row))
                } else {
                    it.sayingLate(key, message)
                }
            }
            // It may have been restored or deleted before this answer came.
            if (outcome is FileMoveOutcome.Moved) held.lookOnce(outcome.id, log, ::notHeld)
        }
    }

    /** [message] has been in front of the user, or they closed it: the quarantine does not tell it again. */
    @Suppress("TooGenericExceptionCaught") // Not stored: it may be told once more, after a restart.
    fun seen(message: MoveMessage) {
        val notice = message.notice ?: return
        scope.launch {
            try {
                scans.shown(notice)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("picked: notice not withdrawn", e)
            }
        }
    }

    private fun notHeld(id: String) = mutableState.update { it.withoutHeld(id) }

    /** [change] applied only while the batch shown is still [batch], and the age of its list asked again. */
    private fun updateBatch(
        batch: Int,
        change: (PickedResultState) -> PickedResultState,
    ) = mutableState.update { if (it.batch == batch) change(it).aged(clock()) else it }

    @Suppress("TooGenericExceptionCaught") // Unread, the batch names no source.
    private suspend fun batchListAt(): Long? =
        try {
            hashSources.first().listAt
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("picked: hash list generation unreadable", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // Unread, it is not known.
    private suspend fun batchListWhole(): ListWhole =
        try {
            hashListWhole.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("picked: whether the hash list is whole unreadable", e)
            ListWhole.NOT_KNOWN
        }

    fun dismissMessage(uri: Uri) {
        state.value.said[uri]?.let(::seen)
        mutableState.update { it.copy(said = it.said - uri) }
    }

    fun dismissLate(message: MoveMessage) {
        seen(message)
        mutableState.update { it.copy(saidLate = it.saidLate.closing(message)) }
    }

    fun close() {
        cancelLook()
        scope.cancel()
    }

    override fun onCleared() = close()

    companion object {
        fun factory(
            scans: () -> PickedScans,
            hashSources: () -> Flow<HashSources>,
            held: () -> HeldFiles,
            hashListWhole: () -> Flow<ListWhole>,
            stalkerwareSources: () -> Flow<HashSources>,
            looks: () -> LargeLooks,
            clock: () -> Long = System::currentTimeMillis,
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer {
                    PickedResultViewModel(
                        scans(),
                        hashSources = hashSources(),
                        held = held(),
                        clock = clock,
                        hashListWhole = hashListWhole(),
                        stalkerwareSources = stalkerwareSources(),
                        looks = looks(),
                    )
                }
            }
    }
}
