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
 *   document is copied into a private file and only that copy is scanned, hashed again and quarantined. A file not
 *   read whole within [fileBudgetMs] is «No se pudo analizar» (`unreadable`), never «Sin coincidencias». No URI
 *   permission is ever taken persistently; whatever a provider throws is that file's failure, never the batch's.
 * - «Mover a cuarentena» only for a document of a `DocumentsProvider` whose `FLAGS` has `FLAG_SUPPORTS_DELETE`; its
 *   private copy goes into the quarantine (whose lock never waits for a provider), and only then, outside that lock,
 *   its provider is asked to delete the document: if it says no, the copy is deleted again and the file was not moved
 *   ([MoveFailure.PROVIDER_REFUSED_DELETE]); if it does not answer in time, the copy stays held and the user is told
 *   to delete the document from its app ([PickedResult.sourceLeft]).
 */
@Suppress("LongParameterList") // The quarantine's three calls and the gate, each a seam of its test.
class PickedScans internal constructor(
    private val engine: FileScanEngine,
    private val gate: ProviderGate,
    /**
     * Holds the private copy (`Quarantine.moveAnswered`): once begun it gives its answer to a cancelled caller too, and
     * cancelled before that it moves nothing.
     */
    private val hold: suspend (OpenedFile, FileSource, String, QuarantineReason, List<FileFinding>) -> MoveResult,
    /** Deletes a held copy again (`Quarantine.delete`): its provider refused to delete the document. */
    private val discard: suspend (String) -> Boolean,
    /** Marks a moved match's quarantine row as already told (the user moved it here): no «movido» alert follows. */
    private val markTold: suspend (String) -> Unit,
    private val isDocumentUri: (Uri) -> Boolean,
    private val fileBudgetMs: Long = FILE_BUDGET_MS,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** Takes that mark away: nobody was there to be told, so the alert says it. */
    private val untell: suspend (String) -> Unit = {},
) {
    /** The collaborators, the process's [gate], and `DocumentsContract.isDocumentUri` (needs a `Context`). */
    constructor(
        engine: FileScanEngine,
        quarantine: Quarantine,
        gate: ProviderGate,
        isDocumentUri: (Uri) -> Boolean,
    ) : this(
        engine,
        gate,
        quarantine::moveAnswered,
        quarantine::delete,
        { id -> quarantine.markAlerted(id, FileAlertKind.MOVED.name) },
        isDocumentUri,
        untell = { id -> quarantine.markAlerted(id, null) },
    )

    private val lock = Mutex()
    private val mutableResults = MutableStateFlow(PickedBatch())
    private val callBudgetMs = minOf(fileBudgetMs, CALL_BUDGET_MS)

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
            for (uri in taken) {
                val result = gate.oneOfFew { scanOne(uri) }
                mutableResults.update { it.copy(files = it.files + result) }
            }
            taken.size
        }

    /**
     * «Mover a cuarentena» of [uri], on the user's tap: only a result of [batch] (the one of [results]) that offers it;
     * copied and hashed again, it is held only with the hash analysed ([MoveResult.Changed] if not), then its provider
     * is asked to delete the document (see the class). A match goes in as `KNOWN_MALWARE`, a risk as `RISK_BY_USER`.
     * Null: the quarantine threw while it took the copy in, or while it gave it up again, and nobody knows whether it
     * is held; the document is then still in its app, and is never said to be spare.
     *
     * A caller that goes away before the copy is held moves nothing. Once it is held, its provider is asked all the
     * same, within its deadline: the document is never left behind only because the screen closed.
     */
    @Suppress("ReturnCount") // One early exit per reason the move is not offered or not done.
    suspend fun move(
        uri: Uri,
        batch: Int = results.value.id,
    ): MoveResult? =
        serial {
            val now = results.value.takeIf { it.id == batch } ?: return@serial NOT_OFFERED
            val shown = now.files.firstOrNull { it.uri == uri && it.canMove } ?: return@serial NOT_OFFERED
            val decision = shown.decision ?: return@serial NOT_OFFERED
            val sha = shown.scan?.hash?.sha256 ?: return@serial NOT_OFFERED
            if (!deletable(uri)) return@serial MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE)
            val match = decision.verdict == FileVerdict.KNOWN_MALWARE
            val reason = if (match) QuarantineReason.KNOWN_MALWARE else QuarantineReason.RISK_BY_USER
            val held = gate.oneOfFew { holdAgain(uri, sha, reason, decision.findings) }
            if (held !is MoveResult.Moved) return@serial held
            finish(uri, held, match)
        }

    /**
     * What follows a held copy, to its end even if the caller goes away. Then nobody is told: the mark of a [match] is
     * taken away, so that its «movido» alert says it, but only if the document is known to be gone (it says that the
     * file was set apart).
     */
    private suspend fun finish(
        uri: Uri,
        held: MoveResult.Moved,
        match: Boolean,
    ): MoveResult? {
        val caller = currentCoroutineContext()
        return withContext(NonCancellable) {
            if (match) mark("written") { markTold(held.id) }
            val done = release(uri, held)
            val unseen = match && !caller.isActive && done is MoveResult.Moved && !done.sourceLeft
            if (unseen) mark("taken away") { untell(held.id) }
            done
        }
    }

    /** Copies [uri] again into a private file and holds that copy if it still has [sha]; else why not. */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Any provider failure: not moved, said; one exit each.
    private suspend fun holdAgain(
        uri: Uri,
        sha: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult? {
        val staged =
            try {
                gate.stage(uri, fileBudgetMs)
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
                    holdSafely(file, uri, sha, reason, findings)
                } else {
                    MoveResult.Changed
                }
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // The quarantine settles what it can; what it throws is not known.
    private suspend fun holdSafely(
        file: OpenedFile,
        uri: Uri,
        sha: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult? =
        try {
            hold(file, FileSource.Picked(uri), sha, reason, findings)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: move failed", e)
            null
        }

    /**
     * The copy is held: now, outside the quarantine's lock, the provider deletes the document. Refused: the copy goes
     * again and the file was not moved; if that throws, null: the document may be the only one left. No answer in time:
     * the copy stays and the user deletes the document.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // One exit per answer that leaves the document alone.
    private suspend fun release(
        uri: Uri,
        held: MoveResult.Moved,
    ): MoveResult? {
        val deletion = gate.delete(uri, callBudgetMs)
        if (deletion == Deletion.REFUSED) {
            val gone =
                try {
                    discard(held.id)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    safeLog("picked: the held copy was not deleted again", e)
                    return null
                }
            if (gone) return MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE)
        }
        val left = deletion != Deletion.DELETED
        mutableResults.update { batch ->
            val files = batch.files.map { if (it.uri == uri) it.copy(canMove = false, sourceLeft = left) else it }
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
    private suspend fun scanOne(uri: Uri): PickedResult =
        try {
            withTimeout(fileBudgetMs) {
                gate.stage(uri, fileBudgetMs).use { staged ->
                    val scan = staged.open().use { engine.scan(it) }
                    val unconfirmed = if (staged.sizeConfirmed) emptyList() else listOf(ProviderGate.SIZE_UNCONFIRMED)
                    val decision = FileVerdicts.decide(scan, unconfirmed)
                    val movable = decision.verdict in MOVABLE && scan.hash.sha256 != null && deletable(uri)
                    PickedResult(uri, staged.name, scan, decision, movable)
                }
            }
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: not read whole in time", e)
            notRead(uri)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: not read whole", e)
            notRead(uri)
        }

    /** A document of a `DocumentsProvider` whose provider says, within its deadline, that it can delete it. */
    private suspend fun deletable(uri: Uri): Boolean = isDocumentUri(uri) && gate.deletes(uri, callBudgetMs)

    internal companion object {
        /**
         * The most one picked file may take, open to verdict: its private copy, the hash (120 s) and the analysis
         * (60 s plus its margin); past this the file is «No se pudo analizar», never left hanging.
         */
        const val FILE_BUDGET_MS = 330_000L

        /** The most a provider may take to say whether it deletes a document, or to delete it. */
        const val CALL_BUDGET_MS = 30_000L

        /** The issue of a file not read whole (its text: «No se pudo leer el archivo entero»). */
        const val NOT_READ = "unreadable"

        private val MOVABLE = setOf(FileVerdict.KNOWN_MALWARE, FileVerdict.RISK)

        private val NOT_OFFERED = MoveResult.NotMoved(MoveFailure.OTHER)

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
