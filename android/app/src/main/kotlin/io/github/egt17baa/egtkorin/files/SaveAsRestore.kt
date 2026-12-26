// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

/**
 * What a «Guardar como» restore did: the quarantine's [result] (null: it threw, and the document was left as it was,
 * as `Quarantine.restoreTo` asks) and the name the provider gave the document ([savedName], null if it did not say).
 */
data class SaveAsOutcome(
    val result: RestoreResult?,
    val savedName: String?,
)

/** The operations on the «Guardar como» documents, through their provider (a seam for the tests). */
interface SaveAsDocuments {
    /** Asks the provider of [uri] to delete it: true only if it answered. */
    fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean

    /** Whether a write or a delete of [uri] that nobody waits for any more is still inside its provider. */
    fun inside(uri: Uri): Boolean

    /** The provider's `DISPLAY_NAME` of [uri]; null if it gives none. */
    fun name(
        uri: Uri,
        signal: CancellationSignal,
    ): String?

    /** The size and the date the provider gives [uri] now; null if it gives no size. */
    fun stamp(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentStamp?

    /** What [uri] holds beside the held copy [held]; whatever fails is thrown. */
    fun compare(
        uri: Uri,
        held: File,
        signal: CancellationSignal,
    ): Comparison
}

/** What tells a document written since it was looked at ([modifiedMs] null: its provider does not say when). */
data class DocumentStamp(
    val size: Long,
    val modifiedMs: Long?,
)

/** [SaveAsDocuments] on the device, through the door ([ForeignProviders]). */
class AndroidSaveAsDocuments(
    private val providers: ForeignProviders,
) : SaveAsDocuments {
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then the document stays.
    override fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean =
        try {
            providers.delete(uri, signal)
        } catch (e: Exception) {
            safeLog("save as: document not deleted", e)
            false
        }

    override fun inside(uri: Uri): Boolean = providers.inside(uri)

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then it has no name.
    override fun name(
        uri: Uri,
        signal: CancellationSignal,
    ): String? =
        try {
            providers.look(uri, arrayOf(OpenableColumns.DISPLAY_NAME), signal) { c ->
                val i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getString(i) else null
            }
        } catch (e: Exception) {
            safeLog("save as: document name unreadable", e)
            null
        }

    override fun stamp(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentStamp? {
        val columns = arrayOf(OpenableColumns.SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        return providers.look(uri, columns, signal) { c ->
            fun long(column: String): Long? {
                val i = c.getColumnIndex(column)
                return if (i < 0 || c.isNull(i)) null else c.getLong(i)
            }
            val size = if (c.moveToFirst()) long(OpenableColumns.SIZE) else null
            size?.let { DocumentStamp(it, long(DocumentsContract.Document.COLUMN_LAST_MODIFIED)) }
        }
    }

    override fun compare(
        uri: Uri,
        held: File,
        signal: CancellationSignal,
    ): Comparison =
        ParcelFileDescriptor.AutoCloseInputStream(providers.open(uri, signal)).use { input ->
            compareWith(input, held)
        }
}

/**
 * The «Guardar como» restore of a picked file (spec Plan 5b §5.6), around `Quarantine.restoreTo` (Task 15 M-a):
 *
 * - The picker may return a document that already exists (DocumentsUI's «¿Sobrescribir?»; audit DNH-M3). EgtKorin
 *   never writes into a document that has content or whose size is unknown (`restoreTo` keeps the file:
 *   [RestoreResult.Kept.DOCUMENT_NOT_EMPTY]), and never deletes a document this restore did not write into.
 * - Nothing starts while an earlier write or delete of the document, which nobody waits for any more, is still inside
 *   its provider ([SaveAsDocuments.inside]): it could empty or remove the document once it was read back whole.
 * - Before the restore starts, the document is recorded in a journal (`<journal>/<id>`: its URI, then the name).
 *   Right before it is opened for writing the entry is marked [OPENING], and once it is open (a `"wt"` open has
 *   truncated it: that counts as writing) it is marked [WRITTEN], before its first byte. Every journal write is
 *   synced, renamed into place, and its folder synced, so the mark survives a power cut. So a process that dies
 *   while writing never leaves a half-written document looking like a restored file: [settle] (the first call of a
 *   process, and before every restore or delete of the quarantine screen) tells the document of every entry marked
 *   [WRITTEN] whose row is still `HELD` ([tell]: the restore never committed), and forgets the
 *   entries of a row that committed (`DELETING`, or gone) and those not marked [WRITTEN] (the open may have failed:
 *   the document was never written into).
 * - [settle] never finishes a restore and never deletes a document, whatever it holds: nobody can tell a copy that was
 *   cut from what the user wrote. It is not asked either whether it still exists: a provider does not tell «there is
 *   none» from «I cannot say».
 * - A document is deleted only by the very restore that wrote into it, when that returns [RestoreResult.Kept] or
 *   [RestoreResult.NeedsSaveAs], and only if it is still what the write left ([takeBack]); else it stays and is
 *   told. One never open for writing is left as it was, even when the open failed; [RestoreResult.Restored] and an
 *   exception never touch it (the contract of `restoreTo`).
 *
 * - What is told is stored ([tell]: `QuarantineNotices`) before its entry is forgotten; if it cannot be, the entry
 *   stays for the next [settle], and `Quarantine.delete` does not delete the file meanwhile ([unsettled]): without its
 *   row, that settle would take the document for the restored file.
 *
 * [row] reads a quarantine row (`Quarantine.row`), [restoreTo] is `Quarantine.restoreTo` and [held] gives the file of
 * a row (`Quarantine.storedFile`).
 */
@Suppress("LongParameterList", "TooManyFunctions") // The plan's collaborators; one function per step.
class SaveAsRestore(
    private val journal: File,
    private val row: suspend (String) -> QuarantineEntity?,
    private val restoreTo: suspend (String, Uri, DocumentWrite) -> RestoreResult,
    private val documents: SaveAsDocuments,
    private val held: (QuarantineEntity) -> File,
    /** Stores that the document of this name and URI may have been left behind; throws if it could not. */
    private val tell: (String, Uri) -> Unit,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** The document's provider is another app's: its calls run here, with a deadline (review of Task 24, I1). */
    private val calls: BoundedCalls = BoundedCalls(CALL_THREADS, "egtkorin-save-as-documents"),
    private val callBudgetMs: Long = CALL_BUDGET_MS,
    /** The most a document may take to be read beside the held file, and deleted. */
    private val lookBudgetMs: Long = LOOK_BUDGET_MS,
    /** Syncs the journal's folder after a rename (audit review B-7, M-5: a power cut must not undo a mark). */
    private val syncFolder: (File) -> Unit = ::syncFolderBestEffort,
) {
    private val lock = Mutex()
    private var settledOnce = false

    /** Restores the held picked file [id] into [document], the one the user just created for it. */
    @Suppress("TooGenericExceptionCaught") // An exception leaves the document alone (restoreTo's contract).
    suspend fun restore(
        id: String,
        document: Uri,
    ): SaveAsOutcome =
        guarded {
            settleLocked()
            if (!SAFE_ID.matches(id)) {
                // Never a path: the id names a journal entry. Not a quarantine id, so nothing is restored, and the
                // document, never written, stays as it was.
                return@guarded SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), null)
            }
            val entry = File(journal, id)
            if (entry.exists()) {
                // An earlier restore of this file is not settled: its document would be forgotten, and never said.
                return@guarded SaveAsOutcome(null, null)
            }
            if (documents.inside(document)) {
                // A write or a delete left behind may still change it after this restore has read it back.
                return@guarded SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.OTHER), null)
            }
            val recordedName = nameOf(document).orEmpty()
            val recorded =
                try {
                    record(entry, document, recordedName)
                    true
                } catch (e: IOException) {
                    safeLog("save as: journal not written", e)
                    false
                }
            if (!recorded) {
                // Nothing is written that a dead process could leave unrecorded; the document stays as it was.
                return@guarded SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.OTHER), null)
            }
            val writing =
                Writing({ mark -> record(entry, document, recordedName, mark) }) { signal ->
                    documents.stamp(document, signal)
                }
            val result: RestoreResult
            val stays: Boolean
            try {
                result = restoreTo(id, document, writing)
                // Never written into, it is as it was: it stays, and is not said (audit DNH-M3).
                val wrote = writing.end() && result !is RestoreResult.Restored
                stays = wrote && !takeBack(id, document, writing.left)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // Left recorded: the next settle decides from the row, as after a dead process.
                safeLog("save as: restore failed", e)
                writing.end()
                settledOnce = false
                return@guarded SaveAsOutcome(null, null)
            }
            val name = nameOf(document)
            // Not told, or not forgotten: its entry stays, and the next settle takes it up.
            val settled = (!stays || told(name ?: recordedName, document)) && forget(entry)
            if (!settled) settledOnce = false
            SaveAsOutcome(result, name)
        }

    private fun told(
        name: String,
        document: Uri,
    ): Boolean =
        try {
            tell(name, document)
            true
        } catch (e: IOException) {
            safeLog("save as: document left behind not told", e)
            false
        }

    /** Settles what a dead process left (see the class), and tells the documents that may be there. */
    suspend fun settle() = guarded { settleLocked() }

    /** Whether the journal still has an entry of the quarantine's row [id]. It waits for nothing. */
    fun unsettled(id: String): Boolean = File(journal, id).exists()

    private suspend fun <T> guarded(block: suspend () -> T): T =
        withContext(dispatcher) { lock.withLock { withContext(NonCancellable) { block() } } }

    @Suppress("TooGenericExceptionCaught") // An entry that cannot be read now is left for the next settle.
    private suspend fun settleLocked() {
        if (settledOnce) return
        var pending = false
        for (entry in journal.listFiles().orEmpty().filter { it.isFile }) {
            try {
                if (!settleEntry(entry)) pending = true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("save as: journal entry not settled", e)
                pending = true
            }
        }
        settledOnce = !pending
    }

    /** Settles one entry (see the class); false if left for later. */
    private suspend fun settleEntry(entry: File): Boolean {
        val parsed =
            try {
                read(entry)
            } catch (e: IOException) {
                safeLog("save as: journal entry unreadable", e)
                // What it said is lost: told without a name if its row is still held. Left for ever, its file could
                // never be deleted.
                Triple(Uri.parse(UNREADABLE + entry.name), "", WRITTEN)
            }
        if (parsed == null) return forget(entry)
        val (document, name, mark) = parsed
        return when (row(entry.name)?.state) {
            // Committed: the document read back whole; it is the restored file.
            null, QuarantineState.DELETING -> {
                forget(entry)
            }

            // Never committed: what it wrote into stays, and is told. One it never wrote into is as it was.
            QuarantineState.HELD -> {
                if (mark == WRITTEN) tell(name, document)
                forget(entry)
            }

            // `RESTORING`: a dead process's «Guardar como» the quarantine's start-up recovery has not returned to
            // `HELD` yet (this process's own one never overlaps: [lock]). Left for later.
            else -> {
                false
            }
        }
    }

    private fun record(
        entry: File,
        document: Uri,
        name: String,
        mark: String? = null,
    ) {
        val text = (if (mark != null) mark + "\n" else "") + document.toString() + "\n" + name
        writeDurably(entry, text, syncFolder)
    }

    /**
     * An entry's document, name and mark ([OPENING], [WRITTEN] or null); null for a temp entry (cut before its
     * rename: its text may be cut too, and the entry it replaces says what was written) or one without a URI.
     */
    private fun read(entry: File): Triple<Uri, String, String?>? {
        val all = if (entry.name.endsWith(DURABLE_TEMP)) "" else entry.readText(Charsets.UTF_8)
        val mark = MARKS.firstOrNull { all.startsWith(it + "\n") }
        val text = if (mark != null) all.substringAfter('\n') else all
        val uri = text.substringBefore('\n')
        return if (uri.isEmpty()) null else Triple(Uri.parse(uri), text.substringAfter('\n', ""), mark)
    }

    /** Deletes [entry]; false if it is still there. */
    private fun forget(entry: File): Boolean {
        val gone = entry.delete() || !entry.exists()
        if (!gone) safeLog("save as: journal entry not deleted", null)
        return gone
    }

    /** What a restore left in its document: its [stamp] right after the write, and whether the write was [whole]. */
    private class Left(
        val stamp: DocumentStamp,
        val whole: Boolean,
    )

    /**
     * Deletes [document] after this very restore of [id] wrote into it and failed, only if it is still what the write
     * left; false if it stays, whatever its provider does but answer. A failing store throws.
     */
    @Suppress("TooGenericExceptionCaught") // A provider may do anything: then nobody knows what the document holds.
    private suspend fun takeBack(
        id: String,
        document: Uri,
        left: Left?,
    ): Boolean {
        val kept = row(id)?.let(held)
        if (left == null || kept == null) return false
        return try {
            calls.call(lookBudgetMs) { signal ->
                val same = isAsLeft(document, kept, left, signal)
                signal.throwIfCanceled()
                same && documents.delete(document, signal)
            }
        } catch (e: TimeoutCancellationException) {
            safeLog("save as: the document's provider did not answer in time", e)
            false
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("save as: document not looked at", e)
            false
        }
    }

    /**
     * Whether [document] holds the bytes of [kept] that the write left, by reading it, and its size and date are still
     * those of [left], asked again after that. Fewer bytes than its size is a read cut short; without a date nobody
     * knows.
     */
    private fun isAsLeft(
        document: Uri,
        kept: File,
        left: Left,
        signal: CancellationSignal,
    ): Boolean {
        val (likeness, bytes) = documents.compare(document, kept, signal)
        val ours = likeness == Likeness.WHOLE || (likeness == Likeness.BEGINNING && !left.whole)
        val dated = left.stamp.modifiedMs != null && bytes == left.stamp.size
        return ours && dated && documents.stamp(document, signal) == left.stamp
    }

    /** [SaveAsDocuments.name] within its deadline; null if the provider gives none in time. */
    @Suppress("TooGenericExceptionCaught") // A provider may do anything: then it has no name.
    private suspend fun nameOf(uri: Uri): String? =
        try {
            calls.call(callBudgetMs) { signal -> documents.name(uri, signal) }
        } catch (e: TimeoutCancellationException) {
            safeLog("save as: the document's provider gave no name in time", e)
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("save as: document name unreadable", e)
            null
        }

    /**
     * This restore's write (`restoreTo`'s [DocumentWrite], on the provider call's thread). [opening] marks the journal
     * entry [OPENING]; [opened] marks it [WRITTEN] and only then counts the document as written; [closed] keeps what
     * the write [left]. Once [end] has run the first two refuse and the third is not heard: a write abandoned past its
     * deadline can never start after the restore has decided what to do with the document.
     */
    private class Writing(
        private val mark: (String) -> Unit,
        private val stamp: (CancellationSignal) -> DocumentStamp?,
    ) : DocumentWrite {
        /** Null while the write has not ended, or if its provider did not say what it left. */
        @get:Synchronized
        var left: Left? = null
            private set
        private var wrote = false
        private var ended = false

        @Synchronized
        override fun opening() {
            if (ended) throw IOException("the restore is over")
            mark(OPENING)
        }

        @Synchronized
        override fun opened() {
            if (ended) throw IOException("the restore is over")
            mark(WRITTEN)
            wrote = true
        }

        @Suppress("TooGenericExceptionCaught") // A provider may do anything: then what is left is not known.
        override fun closed(
            whole: Boolean,
            signal: CancellationSignal,
        ) {
            // Not under this object's lock: the provider may never answer, and the restore must still end.
            val now =
                try {
                    stamp(signal)
                } catch (e: Exception) {
                    safeLog("save as: the document's provider did not say what it holds", e)
                    null
                }
            synchronized(this) { if (!ended) left = now?.let { Left(it, whole) } }
        }

        /** Ends it: true if [opened] marked the document written. */
        @Synchronized
        fun end(): Boolean {
            ended = true
            return wrote
        }
    }

    private companion object {
        /** The first line of a journal entry whose document is about to be opened for writing: never deleted. */
        const val OPENING = "opening"

        /** The first line of a journal entry whose document was open for writing: told if never committed. */
        const val WRITTEN = "written"

        /** The key of a notice whose entry could not be read: no document has it. */
        const val UNREADABLE = "unreadable:"
        val MARKS = listOf(OPENING, WRITTEN)
        const val CALL_THREADS = 2
        const val CALL_BUDGET_MS = 30_000L
        const val LOOK_BUDGET_MS = 60_000L
        val SAFE_ID = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
    }
}
