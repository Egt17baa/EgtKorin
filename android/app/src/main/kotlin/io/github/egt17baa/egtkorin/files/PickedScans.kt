// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.IOException

/** The most files one «Compartir» (or one «Analizar archivo») analyses; the rest are counted and said (spec §5.8). */
const val MAX_SHARED = 20

/**
 * One picked or shared file's one-off result (spec Plan 5b §5.8): its [uri], the name its provider gave ([name], raw:
 * the screen cleans it), its [scan] (null when it could not be read whole in time) and [decision] (then «No se pudo
 * analizar», `unreadable`), and whether «Mover a cuarentena» is offered ([canMove]: a match or a risk with a hash,
 * from a provider that can delete the document). [sourceLeft]: moved, but its provider did not say it deleted the
 * document (no answer in time, or a failure): the user is told to delete it from that app.
 */
data class PickedResult(
    val uri: Uri,
    val name: String,
    val scan: FileScanOutcome?,
    val decision: FileDecision?,
    val canMove: Boolean,
    val sourceLeft: Boolean = false,
    /** Of a file over 256 MiB: how it was handed over, and how far it has been read inside. */
    val large: PickedLarge? = null,
)

/**
 * What [PickedScans.moveTold] answers: the [result], and the [notice] kept of it until the answer has been on the
 * screen ([PickedScans.shown]); null: none is.
 */
data class MoveAnswer(
    val result: MoveResult?,
    val notice: NoticeRef? = null,
)

/** The results so far ([files]) of the batch that its caller numbered [id]: they are of no other batch. */
data class PickedBatch(
    val id: Int = 0,
    val files: List<PickedResult> = emptyList(),
)

/**
 * «Analizar archivo» and «Compartir con EgtKorin» (spec Plan 5b §5.8): files with no path EgtKorin knows, scanned once.
 *
 * - **One-off:** nothing is written to `file_scan_results`, nothing counts for the shield, nothing is moved by itself,
 *   no setting changes; only [results] (in memory) holds them. A move happens only through [move], from a tap.
 * - **Every URI is hostile:** only `content://` is opened, read-only, at most [MAX_SHARED] per call. Every call into
 *   its provider goes through the process's [ProviderGate] (review of Task 24, I1 and I2): on the gate's own bounded
 *   threads, within a deadline, at most `ProviderGate.MAX_ANALYSES` files at a time in the whole process; the
 *   document is copied into a private file and only that copy is scanned, hashed again and quarantined. One over
 *   256 MiB is not copied: it is hashed as it is read, and looked inside only if the person asks for it ([look]) and it
 *   is a normal file of the phone; it is never moved. A file not read whole within
 *   [fileBudgetMs] is «No se pudo analizar» (`unreadable`), never «Sin coincidencias». No URI
 *   permission is ever taken persistently; whatever a provider throws is that file's failure, never the batch's.
 * - «Mover a cuarentena» only for a document of a `DocumentsProvider` whose `FLAGS` has `FLAG_SUPPORTS_DELETE`; its
 *   private copy goes into the quarantine (whose lock never waits for a provider), and only then, outside that lock,
 *   its provider is asked to delete the document. Whatever it does, the copy stays held: only the user takes it out
 *   of the quarantine. Unless the provider answered, the user is told to delete the document from its app
 *   ([PickedResult.sourceLeft]). Nothing is moved while an earlier write or delete of that document, which nobody
 *   waits for any more, is still inside its provider.
 * - Whatever a move leaves for the user to know is kept in the quarantine's notices, one per move, until its answer has
 *   been on the screen: a screen that closed, or a process that died, never takes it away.
 */
@Suppress("LongParameterList", "TooManyFunctions") // The quarantine's calls and the gate; one step per outcome.
class PickedScans internal constructor(
    private val engine: FileScanEngine,
    private val gate: ProviderGate,
    /**
     * Holds the private copy (`Quarantine.moveAnswered`): once begun it gives its answer to a cancelled caller too, and
     * cancelled before that it moves nothing.
     */
    private val hold: suspend (OpenedFile, FileSource, String, QuarantineReason, List<FileFinding>) -> MoveResult,
    /** Marks a moved match's quarantine row as already told (the user moved it here): no «movido» alert follows. */
    private val markTold: suspend (String) -> Unit,
    private val isDocumentUri: (Uri) -> Boolean,
    private val fileBudgetMs: Long = FILE_BUDGET_MS,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** Takes that mark away: nobody was there to be told, so the alert says it. */
    private val untell: suspend (String) -> Unit = {},
    /** The quarantine's own notices; null: nothing is kept (tests of something else). */
    private val notices: QuarantineNotices? = null,
    private val largeBudgetMs: Long = LARGE_BUDGET_MS,
    /** Whether a path is on an emulated volume, where a file cannot change without its dates telling it. */
    emulated: (String) -> Boolean = { false },
    watchMs: Long = WATCH_MS,
) {
    /** The collaborators, the process's [gate], and `DocumentsContract.isDocumentUri` (needs a `Context`). */
    constructor(
        engine: FileScanEngine,
        quarantine: Quarantine,
        gate: ProviderGate,
        emulated: (String) -> Boolean = { false },
        isDocumentUri: (Uri) -> Boolean,
    ) : this(
        engine,
        gate,
        quarantine::moveAnswered,
        { id -> quarantine.markAlerted(id, FileAlertKind.MOVED.name) },
        isDocumentUri,
        untell = { id -> quarantine.markAlerted(id, null) },
        notices = quarantine.notices,
        emulated = emulated,
    )

    private val lock = Mutex()
    private val mutableResults = MutableStateFlow(PickedBatch())
    private val callBudgetMs = minOf(fileBudgetMs, CALL_BUDGET_MS)
    private val pages =
        PickedPages(engine, { uri, name -> gate.open(uri, name, callBudgetMs) }, emulated, watchMs = watchMs)

    /** The last [scan]'s results with its batch, in the order given, each added as soon as it is done. */
    val results: StateFlow<PickedBatch> = mutableResults.asStateFlow()

    /**
     * Scans the first [MAX_SHARED] distinct `content://` URIs of [uris] (the others are not opened), replacing the
     * previous results by those of [batch]; they stay until an earlier call ends. Returns how many it went through
     * (each has a result, «No se pudo analizar» included).
     */
    suspend fun scan(
        uris: List<Uri>,
        batch: Int = 0,
    ): Int =
        serial {
            val taken = uris.filter(::isContent).distinct().take(MAX_SHARED)
            mutableResults.value = PickedBatch(batch)
            try {
                for (uri in taken) {
                    val result = gate.oneOfFew { scanOne(uri) }
                    mutableResults.update { it.copy(files = it.files + result) }
                }
            } finally {
                engine.releaseStalkerware()
            }
            taken.size
        }

    /**
     * «Mirar ahora» of [uri], of [batch]: what is left inside it is read while [allowed] says so, and each page joins
     * its result; [examined] gets how many files inside it have been gone through. Whether nothing is left to read.
     * Nobody else waits for it: a move, or another batch, goes on meanwhile.
     */
    suspend fun look(
        uri: Uri,
        batch: Int,
        allowed: () -> Boolean,
        examined: (Int) -> Unit,
    ): Boolean =
        withContext(dispatcher) {
            val now = results.value.takeIf { it.id == batch }
            val shown = now?.files?.firstOrNull { it.uri == uri } ?: return@withContext true
            try {
                pages.read(shown, allowed) { read ->
                    mutableResults.update { all ->
                        val files = all.files.map { if (it.uri == uri) read else it }
                        if (all.id == batch) all.copy(files = files) else all
                    }
                    examined(read.large?.entries ?: 0)
                }
            } finally {
                engine.releaseStalkerware()
            }
        }

    /**
     * «Mover a cuarentena» of [uri], on the user's tap: only a result of [batch] (the one of [results]) that offers it;
     * copied and hashed again, it is held only with the hash analysed ([MoveResult.Changed] if not), then its provider
     * is asked to delete the document (see the class). A match goes in as `KNOWN_MALWARE`, a risk as `RISK_BY_USER`.
     * Null: the quarantine threw while it took the copy in, and nobody knows whether it is held; the document is then
     * still in its app, and is never said to be spare.
     *
     * A caller that goes away before the copy is held moves nothing. Once it is held, its provider is asked all the
     * same, within its deadline: the document is never left behind only because the screen closed.
     */
    suspend fun move(
        uri: Uri,
        batch: Int = results.value.id,
    ): MoveResult? = moveTold(uri, batch).result

    /**
     * [move], with the notice kept of its answer. Kept too if the caller goes away, before the copy is held («not
     * moved») or after it, whatever its provider says but «deleted»; never of a hold that threw, of which nobody knows
     * what it left.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever ends it early: what is known is kept, then it goes on.
    suspend fun moveTold(
        uri: Uri,
        batch: Int = results.value.id,
    ): MoveAnswer {
        val asked = results.value.files.firstOrNull { it.uri == uri }
        val ask = Ask(uri, asked?.name ?: uri.lastPathSegment.orEmpty())
        return try {
            serial { ask(ask, batch).also { ask.over = true } }
        } catch (e: Exception) {
            if (!ask.over) withContext(NonCancellable + dispatcher) { cutShort(ask) }
            throw e
        }
    }

    /** One tap on «Mover a cuarentena»: how far it got, for whatever ends it early. */
    private class Ask(
        val uri: Uri,
        val name: String,
    ) {
        /** The quarantine has been given the copy, and has not said that nothing moved. */
        var holding = false

        /** The row that holds it. */
        var row: String? = null

        /** The document's size and date before the copy that is held was opened; null if not known. */
        var before: DocumentMark? = null

        /** Its answer is known, and its notice kept or not. */
        var over = false
    }

    private fun cutShort(ask: Ask) {
        val row = ask.row
        when {
            row != null -> notices?.land(NoticeKind.ORIGINAL_MAYBE_LEFT, row)
            !ask.holding -> notMoved(ask)
        }
    }

    @Suppress("ReturnCount") // One early exit per reason the move is not offered or not done.
    private suspend fun ask(
        ask: Ask,
        batch: Int,
    ): MoveAnswer {
        val uri = ask.uri
        val notOffered = MoveResult.NotMoved(MoveFailure.OTHER)
        val now = results.value.takeIf { it.id == batch } ?: return MoveAnswer(notOffered, notMoved(ask))
        // Not offered on its card: nobody asked.
        val shown = now.files.firstOrNull { it.uri == uri && it.canMove } ?: return MoveAnswer(notOffered)
        val decision = shown.decision ?: return MoveAnswer(notOffered)
        val sha = shown.scan?.hash?.sha256 ?: return MoveAnswer(notOffered)
        if (!deletable(uri)) {
            return MoveAnswer(MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE), notMoved(ask))
        }
        val match = decision.verdict == FileVerdict.KNOWN_MALWARE
        val reason = if (match) QuarantineReason.KNOWN_MALWARE else QuarantineReason.RISK_BY_USER
        val held =
            gate.oneOfFew {
                // A call left behind may still change it: what is read now may not be what is deleted later.
                if (gate.inside(uri)) notOffered else holdAgain(ask, sha, reason, decision.findings)
            }
        if (held == null) return MoveAnswer(null)
        if (held !is MoveResult.Moved) return MoveAnswer(held, notMoved(ask))
        return finish(ask, held, match)
    }

    /** Keeps that the document of [ask] was not moved; null if it could not be kept. */
    @Suppress("TooGenericExceptionCaught") // Not kept: the answer is still given.
    private fun notMoved(ask: Ask): NoticeRef? {
        val store = notices ?: return null
        val key = ask.uri.toString()
        return try {
            store.tell(NoticeKind.NOT_MOVED, ask.name, key)
            store.ref(NoticeKind.NOT_MOVED, key)
        } catch (e: Exception) {
            safeLog("picked: notice of a file not moved not kept", e)
            null
        }
    }

    /** The answer that [notice] is of was on the screen, in front of the user: it is not told again. May throw. */
    suspend fun shown(notice: NoticeRef) = withContext(dispatcher) { notices?.shown(notice) }

    /**
     * What follows a held copy, to its end even if the caller goes away. Then nobody is told: the mark of a [match] is
     * taken away, so that its «movido» alert says it, but only if the document is known to be gone (it says that the
     * file was set apart).
     */
    private suspend fun finish(
        ask: Ask,
        held: MoveResult.Moved,
        match: Boolean,
    ): MoveAnswer {
        val caller = currentCoroutineContext()
        return withContext(NonCancellable) {
            if (match) mark("written") { markTold(held.id) }
            val done = release(ask, held)
            if (match && !caller.isActive && !done.sourceLeft) mark("taken away") { untell(held.id) }
            MoveAnswer(done, noticeOf(held.id, done))
        }
    }

    /**
     * The one notice left of the held copy [row], now that [done] is known: none if the document is gone; else «it may
     * be left».
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Not taken out of the disk: this process does not say it.
    private fun noticeOf(
        row: String,
        done: MoveResult.Moved,
    ): NoticeRef? {
        val store = notices ?: return null
        val left = store.ref(NoticeKind.ORIGINAL_MAYBE_LEFT, row)
        if (done.sourceLeft) {
            store.land(left.kind, row)
            return left
        }
        try {
            store.withdraw(left.kind, row)
        } catch (e: Exception) {
            safeLog("picked: notice of a moved file not withdrawn", e)
        }
        return null
    }

    /** Copies the document of [ask] again, privately, and holds that copy if it still has [sha]; else why not. */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any provider failure: not moved, said; one exit each.
    private suspend fun holdAgain(
        ask: Ask,
        sha: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult? {
        ask.before = gate.mark(ask.uri, callBudgetMs)
        val staged =
            try {
                gate.stage(ask.uri, fileBudgetMs)
            } catch (e: TimeoutCancellationException) {
                safeLog("picked: the document was not read again in time", e)
                return MoveResult.NotMoved(MoveFailure.OTHER)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("picked: the document was not read again", e)
                return MoveResult.NotMoved(MoveFailure.OTHER)
            }
        return staged.use { copy ->
            copy.open().use { file ->
                // The quarantine's own work (local files only) is never cut half way by a deadline here.
                val again = engine.hash(file).sha256
                if (sha.equals(again, ignoreCase = true)) {
                    holdSafely(file, ask, sha, reason, findings)
                } else {
                    MoveResult.Changed
                }
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // The quarantine settles what it can; what it throws is not known.
    private suspend fun holdSafely(
        file: OpenedFile,
        ask: Ask,
        sha: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult? =
        try {
            ask.holding = true
            hold(file, FileSource.Picked(ask.uri), sha, reason, findings).also {
                ask.holding = it is MoveResult.Moved
                ask.row = (it as? MoveResult.Moved)?.id
            }
        } catch (e: CancellationException) {
            ask.holding = false
            throw e
        } catch (e: Exception) {
            safeLog("picked: move failed", e)
            null
        }

    /**
     * The copy is held: now, outside the quarantine's lock, the provider is asked to delete the document. The copy
     * stays whatever it does: a provider that said no may have deleted it, and the copy may be the only one left. A
     * document that was written since the copy was read is not the held one: its delete is not asked.
     * Unless it answered, the user deletes the document.
     */
    private suspend fun release(
        ask: Ask,
        held: MoveResult.Moved,
    ): MoveResult.Moved {
        val left = gate.delete(ask.uri, callBudgetMs, ask.before) != Deletion.DELETED
        mutableResults.update { batch ->
            val files = batch.files.map { if (it.uri == ask.uri) it.copy(canMove = false, sourceLeft = left) else it }
            batch.copy(files = files)
        }
        return held.copy(sourceLeft = left)
    }

    /** One call at a time, off the main thread. */
    private suspend fun <T> serial(block: suspend () -> T): T = withContext(dispatcher) { lock.withLock { block() } }

    @Suppress("TooGenericExceptionCaught") // The mark only spares an alert; a failure is logged.
    private suspend fun mark(
        what: String,
        write: suspend () -> Unit,
    ) {
        try {
            write()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: alert mark not $what", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // A hostile provider may throw anything: that file was not analysed.
    private suspend fun scanOne(uri: Uri): PickedResult {
        // Kept here too: a wait that ends drops what it was given.
        var large: LargeDocument? = null
        return try {
            val small =
                withTimeout(fileBudgetMs) {
                    when (val taken = gate.take(uri, fileBudgetMs)) {
                        is StagedDocument -> {
                            scanCopy(uri, taken)
                        }

                        is LargeDocument -> {
                            large = taken
                            null
                        }
                    }
                }
            small ?: scanLarge(uri, checkNotNull(large))
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: not read whole in time", e)
            notRead(uri)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: not read whole", e)
            notRead(uri)
        } finally {
            closeQuietly(large)
        }
    }

    private fun closeQuietly(document: LargeDocument?) =
        try {
            document?.close()
        } catch (e: IOException) {
            safeLog("picked: a large file was not closed", e)
        }

    private suspend fun scanCopy(
        uri: Uri,
        copy: StagedDocument,
    ): PickedResult =
        copy.use { staged ->
            val scan = staged.open().use { engine.scan(it) }
            val decision = FileVerdicts.decide(scan, unconfirmed(staged.sizeConfirmed))
            val movable = decision.verdict in MOVABLE && scan.hash.sha256 != null && deletable(uri)
            PickedResult(uri, staged.name, scan, decision, movable)
        }

    private fun unconfirmed(sizeConfirmed: Boolean): List<String> =
        if (sizeConfirmed) emptyList() else listOf(ProviderGate.SIZE_UNCONFIRMED)

    /** One over 256 MiB: its hash as it is read and, of a normal file of the phone, its first look ([PickedLarge]). */
    private suspend fun scanLarge(
        uri: Uri,
        document: LargeDocument,
    ): PickedResult {
        val read = gate.hash(document, largeBudgetMs)
        val hash = engine.hashRead(document.name, read.sha256, read.size)
        val file = document.file
        val scan =
            if (file == null) {
                engine.hashOnly(hash)
            } else {
                val opened = OpenedFile(document.pfd, file.identity, document.name, null)
                engine.analyze(opened, hash).also {
                    if (!FileIdentities.steady(file.identity, engine.identity(opened))) throw IOException("it changed")
                }
            }
        val large = PickedLarge(file, scan.waiting, scan.analysis?.entries?.size ?: 0, comparedAt = scan.comparedAt())
        val decision = FileVerdicts.decide(scan, unconfirmed(read.sizeConfirmed))
        return PickedResult(uri, document.name, scan, decision, canMove = false, large = large)
    }

    /** The stalkerware list that its first page was compared with. */
    private fun FileScanOutcome.comparedAt(): Long? = stalkerware?.listAt?.takeIf { analysis != null }

    /** A document of a `DocumentsProvider` whose provider says, within its deadline, that it can delete it. */
    private suspend fun deletable(uri: Uri): Boolean = isDocumentUri(uri) && gate.deletes(uri, callBudgetMs)

    internal companion object {
        /**
         * The most one picked file may take, open to verdict: its private copy, the hash (120 s) and the analysis
         * (60 s plus its margin); past this the file is «No se pudo analizar», never left hanging.
         */
        const val FILE_BUDGET_MS = 330_000L

        /** The most one over 256 MiB may take to be read whole, as the hash of a stored one. */
        const val LARGE_BUDGET_MS = 600_000L
        private const val WATCH_MS = 1_000L

        /** The most a provider may take to say whether it deletes a document, or to delete it. */
        const val CALL_BUDGET_MS = 30_000L

        /** The issue of a file not read whole (its text: «No se pudo leer el archivo entero»). */
        const val NOT_READ = "unreadable"

        private val MOVABLE = setOf(FileVerdict.KNOWN_MALWARE, FileVerdict.RISK)

        /** Exactly `content://` with an authority, as `ContentResolver` itself compares it (never `file://`). */
        fun isContent(uri: Uri): Boolean {
            val content = uri.scheme == ContentResolver.SCHEME_CONTENT
            return content && !uri.authority.isNullOrEmpty()
        }

        /** «No se pudo analizar»: the file was not read whole (in time); never a verdict on what was not seen. */
        fun notRead(uri: Uri): PickedResult =
            PickedResult(
                uri,
                uri.lastPathSegment.orEmpty(),
                null,
                FileDecision(FileStatus.FAILED, FileVerdict.UNSCANNED, emptyList(), listOf(NOT_READ)),
                canMove = false,
            )
    }
}
