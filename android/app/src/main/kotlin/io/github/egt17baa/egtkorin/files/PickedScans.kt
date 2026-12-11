// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** The most files one «Compartir» (or one «Analizar archivo») analyses; the rest are counted and said (spec §5.8). */
const val MAX_SHARED = 20

/**
 * One picked or shared file's one-off result (spec Plan 5b §5.8): its [uri], the name its provider gave ([name], raw:
 * the screen cleans it), its [scan] and [decision] (both null when it could not be opened or read in time: «No se
 * pudo analizar»), and whether «Mover a cuarentena» is offered ([canMove]: a match or a risk with a hash, from a
 * provider that can delete the document).
 */
data class PickedResult(
    val uri: Uri,
    val name: String,
    val scan: FileScanOutcome?,
    val decision: FileDecision?,
    val canMove: Boolean,
)

/**
 * «Analizar archivo» and «Compartir con EgtKorin» (spec Plan 5b §5.8): files with no path EgtKorin knows, scanned once.
 *
 * - **One-off:** nothing is written to `file_scan_results`, nothing counts for the shield, nothing is moved by itself,
 *   no setting changes; only [results] (in memory) holds them. A move happens only through [move], from a tap.
 * - **Every URI is hostile:** only `content://` is opened, read-only (`FileScanEngine.open`: mode `r`, a pipe copied
 *   at most 256 MiB with an inactivity deadline), at most [MAX_SHARED] per call and each file within [fileBudgetMs]
 *   (past it: «No se pudo analizar»). No URI permission is ever taken persistently; whatever a provider throws is
 *   that file's failure, never the batch's.
 * - «Mover a cuarentena» only for a document of a `DocumentsProvider` whose `FLAGS` has `FLAG_SUPPORTS_DELETE`
 *   ([deletable]); the document is opened and hashed again, and moved only if it is still the file analysed.
 */
class PickedScans internal constructor(
    private val engine: FileScanEngine,
    private val moveFile: suspend (OpenedFile, FileSource, String, QuarantineReason, List<FileFinding>) -> MoveResult,
    /** Marks a moved match's quarantine row as already told (the user moved it here): no «movido» alert follows. */
    private val markTold: suspend (String) -> Unit,
    private val deletable: (Uri) -> Boolean,
    private val fileBudgetMs: Long = FILE_BUDGET_MS,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    /** The brief's collaborators; [isDocumentUri] is `DocumentsContract.isDocumentUri`, which needs a `Context`. */
    constructor(
        engine: FileScanEngine,
        quarantine: Quarantine,
        resolver: ContentResolver,
        isDocumentUri: (Uri) -> Boolean,
    ) : this(
        engine,
        quarantine::move,
        { id -> quarantine.markAlerted(id, FileAlertKind.MOVED.name) },
        { uri -> isDocumentUri(uri) && providerDeletes(resolver, uri) },
    )

    private val lock = Mutex()
    private val mutableResults = MutableStateFlow<List<PickedResult>>(emptyList())

    /** The last [scan]'s results, in the order given, each added as soon as it is done. */
    val results: StateFlow<List<PickedResult>> = mutableResults.asStateFlow()

    /**
     * Scans the first [MAX_SHARED] distinct `content://` URIs of [uris] (the others are not opened), replacing the
     * previous results. Returns how many it went through (each has a result, «No se pudo analizar» included).
     */
    suspend fun scan(uris: List<Uri>): Int =
        serial {
            val batch = uris.filter(::isContent).distinct().take(MAX_SHARED)
            mutableResults.value = emptyList()
            for (uri in batch) {
                val result = scanOne(uri)
                mutableResults.update { it + result }
            }
            batch.size
        }

    /**
     * «Mover a cuarentena» of [uri], on the user's tap: only a result that offers it; opened and hashed again, it is
     * moved only with the hash analysed ([MoveResult.Changed] if not), with its provider deleting the document. A
     * match goes in as `KNOWN_MALWARE`, a risk as `RISK_BY_USER`.
     */
    @Suppress("ReturnCount") // One early exit per reason the move is not offered.
    suspend fun move(uri: Uri): MoveResult =
        serial {
            val shown = results.value.firstOrNull { it.uri == uri && it.canMove } ?: return@serial NOT_OFFERED
            val decision = shown.decision ?: return@serial NOT_OFFERED
            val sha = shown.scan?.hash?.sha256 ?: return@serial NOT_OFFERED
            if (!safely { deletable(uri) }) return@serial MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE)
            val match = decision.verdict == FileVerdict.KNOWN_MALWARE
            val reason = if (match) QuarantineReason.KNOWN_MALWARE else QuarantineReason.RISK_BY_USER
            val result = moveAgain(uri, sha, reason, decision)
            if (result is MoveResult.Moved) {
                if (match) told(result.id)
                mutableResults.update { list -> list.map { if (it.uri == uri) it.copy(canMove = false) else it } }
            }
            result
        }

    /** Opens and hashes [uri] again and moves it only if it still has [sha]; whatever a provider throws: not moved. */
    @Suppress("TooGenericExceptionCaught") // A hostile provider may throw anything: not moved, said.
    private suspend fun moveAgain(
        uri: Uri,
        sha: String,
        reason: QuarantineReason,
        decision: FileDecision,
    ): MoveResult =
        try {
            withTimeout(fileBudgetMs) {
                engine.open(FileSource.Picked(uri)).use { file ->
                    val again = engine.hash(file).sha256
                    if (!sha.equals(again, ignoreCase = true)) {
                        MoveResult.Changed
                    } else {
                        moveFile(file, FileSource.Picked(uri), sha, reason, decision.findings)
                    }
                }
            }
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: move timed out", e)
            MoveResult.NotMoved(MoveFailure.OTHER)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: move failed", e)
            MoveResult.NotMoved(MoveFailure.OTHER)
        }

    /** One call at a time, off the main thread (a provider's query and open are Binder calls). */
    private suspend fun <T> serial(block: suspend () -> T): T = withContext(dispatcher) { lock.withLock { block() } }

    @Suppress("TooGenericExceptionCaught") // The mark only spares an alert; a failure is logged.
    private suspend fun told(id: String) {
        try {
            markTold(id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: alert mark not written", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // A hostile provider may throw anything: that file was not analysed.
    private suspend fun scanOne(uri: Uri): PickedResult {
        val fallbackName = uri.lastPathSegment.orEmpty()
        return try {
            withTimeout(fileBudgetMs) {
                engine.open(FileSource.Picked(uri)).use { file ->
                    val scan = engine.scan(file)
                    val decision = FileVerdicts.decide(scan)
                    val movable =
                        decision.verdict in MOVABLE && scan.hash.sha256 != null && safely { deletable(uri) }
                    PickedResult(uri, file.displayName, scan, decision, movable)
                }
            }
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: scan took too long", e)
            PickedResult(uri, fallbackName, null, null, canMove = false)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: scan failed", e)
            PickedResult(uri, fallbackName, null, null, canMove = false)
        }
    }

    @Suppress("TooGenericExceptionCaught") // A provider's failure means «cannot delete».
    private fun safely(check: () -> Boolean): Boolean =
        try {
            check()
        } catch (e: Exception) {
            safeLog("picked: provider flags unreadable", e)
            false
        }

    internal companion object {
        /**
         * The most one picked file may take, open to verdict: a pipe's copy may wait 120 s for data, the hash has 120 s
         * and the analysis 60 s plus its margin; past this the file is «No se pudo analizar», never left hanging.
         */
        const val FILE_BUDGET_MS = 330_000L

        private val MOVABLE = setOf(FileVerdict.KNOWN_MALWARE, FileVerdict.RISK)

        private val NOT_OFFERED = MoveResult.NotMoved(MoveFailure.OTHER)

        /** Exactly `content://` with an authority, as `ContentResolver` itself compares it (never `file://`). */
        fun isContent(uri: Uri): Boolean {
            val content = uri.scheme == ContentResolver.SCHEME_CONTENT
            return content && !uri.authority.isNullOrEmpty()
        }

        /** Whether the document's `FLAGS` column has `FLAG_SUPPORTS_DELETE`; false if it cannot be read. */
        @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then it does not delete.
        fun providerDeletes(
            resolver: ContentResolver,
            uri: Uri,
        ): Boolean =
            try {
                resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null)?.use { c ->
                    val i = c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
                    i >= 0 &&
                        c.moveToFirst() &&
                        !c.isNull(i) &&
                        c.getInt(i) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE != 0
                } ?: false
            } catch (e: Exception) {
                safeLog("picked: document flags unreadable", e)
                false
            }
    }
}
