// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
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
import java.io.FileOutputStream
import java.io.IOException

/**
 * What a «Guardar como» restore did: the quarantine's [result] (null: it threw, and the document was left as it was,
 * as `Quarantine.restoreTo` asks), the name the provider gave the document ([savedName], null if it did not say), and
 * [leftBehind]: the names of documents that are not a restored file (a restore that was kept, or one a dead process
 * left half written) and that could not be deleted. The user is told about each.
 */
data class SaveAsOutcome(
    val result: RestoreResult?,
    val savedName: String?,
    val leftBehind: List<String>,
)

/** The operations on the «Guardar como» documents, through their provider (a seam for the tests). */
interface SaveAsDocuments {
    /** Deletes [uri] through its provider: false if it refuses or cannot. */
    fun delete(uri: Uri): Boolean

    /** The provider's `DISPLAY_NAME` of [uri]; null if it gives none. */
    fun name(uri: Uri): String?
}

/** [SaveAsDocuments] on the device: `DocumentsContract.deleteDocument` and `OpenableColumns.DISPLAY_NAME`. */
class AndroidSaveAsDocuments(
    private val resolver: ContentResolver,
) : SaveAsDocuments {
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then the document stays.
    override fun delete(uri: Uri): Boolean =
        try {
            DocumentsContract.deleteDocument(resolver, uri)
        } catch (e: Exception) {
            safeLog("save as: document not deleted", e)
            false
        }

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then it has no name.
    override fun name(uri: Uri): String? =
        try {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                val i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getString(i) else null
            }
        } catch (e: Exception) {
            safeLog("save as: document name unreadable", e)
            null
        }
}

/**
 * The «Guardar como» restore of a picked file (spec Plan 5b §5.6), around `Quarantine.restoreTo` (Task 15 M-a):
 *
 * - The picker may return a document that already exists (DocumentsUI's «¿Sobrescribir?»; audit DNH-M3). EgtKorin
 *   never writes into a document that has content or whose size is unknown (`restoreTo` keeps the file:
 *   [RestoreResult.Kept.DOCUMENT_NOT_EMPTY]), and never deletes a document this restore did not write into.
 * - Before the restore starts, the document is recorded in a journal (`<journal>/<id>`: its URI, then the name).
 *   Right before it is opened for writing the entry is marked [OPENING], and once it is open (a `"wt"` open has
 *   truncated it: that counts as writing) it is marked [WRITTEN], before its first byte. Every journal write is
 *   synced, renamed into place, and its folder synced, so the mark survives a power cut. So a process that dies
 *   while writing never leaves a half-written document looking like a restored file: [settle] (the first call of a
 *   process, and before every restore or delete of the quarantine screen) deletes the document of every entry marked
 *   [WRITTEN] whose row is still `HELD` (the restore never committed), keeps the one of a row that committed
 *   (`DELETING`, or gone), and never touches one that is not marked [WRITTEN] (its open may have failed: it was
 *   never written into). A document it cannot delete is reported ([SaveAsOutcome.leftBehind]).
 * - A restore whose document was open for writing and that returns [RestoreResult.Kept] or
 *   [RestoreResult.NeedsSaveAs] deletes it (reported if it cannot); one whose document was never open for writing
 *   leaves it as it was, even when the open failed; [RestoreResult.Restored] and an exception never touch it (the
 *   contract of `restoreTo`).
 *
 * [row] reads a quarantine row (`Quarantine.row`), [restoreTo] is `Quarantine.restoreTo`.
 */
@Suppress("LongParameterList") // The plan's collaborators and the bounded calls into the document's provider.
class SaveAsRestore(
    private val journal: File,
    private val row: suspend (String) -> QuarantineEntity?,
    private val restoreTo: suspend (String, Uri, DocumentWrite) -> RestoreResult,
    private val documents: SaveAsDocuments,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** The document's provider is another app's: its calls run here, with a deadline (review of Task 24, I1). */
    private val calls: BoundedCalls = BoundedCalls(CALL_THREADS, "egtkorin-save-as-documents"),
    private val callBudgetMs: Long = CALL_BUDGET_MS,
    /** Syncs the journal's folder after a rename (audit review B-7, M-5: a power cut must not undo a mark). */
    private val syncFolder: (File) -> Unit = ::syncJournalFolder,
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
            val left = settleLocked().toMutableList()
            if (!SAFE_ID.matches(id)) {
                // Never a path: the id names a journal entry. Not a quarantine id, so nothing is restored, and the
                // document, never written, stays as it was.
                return@guarded SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), null, left)
            }
            val entry = File(journal, id)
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
                return@guarded SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.OTHER), null, left)
            }
            val writing = Writing { mark -> record(entry, document, recordedName, mark) }
            val result =
                try {
                    restoreTo(id, document, writing)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Left recorded: the next settle decides from the row, as after a dead process.
                    safeLog("save as: restore failed", e)
                    writing.end()
                    settledOnce = false
                    return@guarded SaveAsOutcome(null, null, left)
                }
            val wrote = writing.end()
            val name = nameOf(document)
            when (result) {
                is RestoreResult.Restored -> {
                    forget(entry)
                }

                is RestoreResult.Kept, RestoreResult.NeedsSaveAs -> {
                    // Written into, it is not the restored file, whatever it holds: it goes (or the user is told it is
                    // there). Never written into, it is as it was: it stays (audit DNH-M3).
                    if (wrote && !deleteDocument(document)) left += name.orEmpty()
                    forget(entry)
                }
            }
            SaveAsOutcome(result, name, left)
        }

    /** Settles what a dead process left (see the class); returns the names of documents that could not be deleted. */
    suspend fun settle(): List<String> = guarded { settleLocked() }

    private suspend fun <T> guarded(block: suspend () -> T): T =
        withContext(dispatcher) { lock.withLock { withContext(NonCancellable) { block() } } }

    @Suppress("TooGenericExceptionCaught") // An entry that cannot be read now is left for the next settle.
    private suspend fun settleLocked(): List<String> {
        if (settledOnce) return emptyList()
        val left = mutableListOf<String>()
        var pending = false
        for (entry in journal.listFiles().orEmpty().filter { it.isFile }) {
            try {
                if (!settleEntry(entry, left)) pending = true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("save as: journal entry not settled", e)
                pending = true
            }
        }
        settledOnce = !pending
        return left
    }

    /** Settles one entry (see the class), adding to [left] a document that could not go; false if left for later. */
    private suspend fun settleEntry(
        entry: File,
        left: MutableList<String>,
    ): Boolean {
        val parsed = read(entry)
        if (parsed == null) {
            forget(entry)
            return true
        }
        val (document, name, mark) = parsed
        return when (row(entry.name)?.state) {
            // Committed: the document read back whole; it is the restored file.
            null, QuarantineState.DELETING -> {
                forget(entry)
                true
            }

            // Never committed: whatever this restore wrote into the document is not the restored file. A document it
            // never wrote into is as it was, and stays.
            QuarantineState.HELD -> {
                if (mark == WRITTEN && !deleteDocument(document)) left += name
                forget(entry)
                true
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
        if (!journal.isDirectory && !journal.mkdirs()) throw IOException("no journal folder")
        val temp = File(journal, entry.name + TEMP)
        val text = (if (mark != null) mark + "\n" else "") + document.toString() + "\n" + name
        FileOutputStream(temp).use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
            out.fd.sync()
        }
        if (!temp.renameTo(entry)) {
            temp.delete()
            throw IOException("journal entry not renamed")
        }
        syncFolder(journal)
    }

    /**
     * An entry's document, name and mark ([OPENING], [WRITTEN] or null); null for a temp entry (cut before its
     * rename: its text may be cut too, and the entry it replaces says what was written) or one without a URI.
     */
    private fun read(entry: File): Triple<Uri, String, String?>? {
        val all = if (entry.name.endsWith(TEMP)) "" else entry.readText(Charsets.UTF_8)
        val mark = MARKS.firstOrNull { all.startsWith(it + "\n") }
        val text = if (mark != null) all.substringAfter('\n') else all
        val uri = text.substringBefore('\n')
        return if (uri.isEmpty()) null else Triple(Uri.parse(uri), text.substringAfter('\n', ""), mark)
    }

    private fun forget(entry: File) {
        if (!entry.delete() && entry.exists()) safeLog("save as: journal entry not deleted", null)
    }

    /** [SaveAsDocuments.delete] within its deadline: false if refused, failed or unanswered (then it is said). */
    @Suppress("TooGenericExceptionCaught") // Whatever the provider does but a delete keeps the document.
    private suspend fun deleteDocument(uri: Uri): Boolean =
        try {
            calls.call(callBudgetMs) { documents.delete(uri) }
        } catch (e: TimeoutCancellationException) {
            safeLog("save as: the document's provider did not delete it in time", e)
            false
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("save as: document not deleted", e)
            false
        }

    /** [SaveAsDocuments.name] within its deadline; null if the provider gives none in time. */
    @Suppress("TooGenericExceptionCaught") // A provider may do anything: then it has no name.
    private suspend fun nameOf(uri: Uri): String? =
        try {
            calls.call(callBudgetMs) { documents.name(uri) }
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
     * Whether this restore's document was open for writing (`restoreTo`'s [DocumentWrite], on the provider call's
     * thread). [opening] marks the journal entry [OPENING]; [opened] marks it [WRITTEN] and only then counts it as
     * written. Both refuse once [end] has run: a write abandoned past its deadline can never start after the restore
     * has decided what to do with the document.
     */
    private class Writing(
        private val mark: (String) -> Unit,
    ) : DocumentWrite {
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

        /** The first line of a journal entry whose document was open for writing: deleted if never committed. */
        const val WRITTEN = "written"
        val MARKS = listOf(OPENING, WRITTEN)
        const val CALL_THREADS = 2
        const val CALL_BUDGET_MS = 30_000L
        const val TEMP = ".tmp"
        val SAFE_ID = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
    }
}

/** Syncs [dir] so a rename in it survives a power cut; best effort, as `AndroidQuarantineFs`'s folder sync. */
private fun syncJournalFolder(dir: File) {
    try {
        val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    } catch (e: ErrnoException) {
        safeLog("save as: journal folder not synced", e)
    }
}
