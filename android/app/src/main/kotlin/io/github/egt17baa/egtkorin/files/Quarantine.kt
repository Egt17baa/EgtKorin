// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.CancellationSignal
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineDao
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.FileAlreadyExistsException
import java.util.concurrent.ConcurrentHashMap

/** What [Quarantine.move] did. Only [Moved] means the file left its place; the other two leave it where it was. */
sealed interface MoveResult {
    /**
     * In quarantine as row [id]; the original is gone, unless [sourceLeft]: a picked document that may remain in the
     * app it comes from (spec Plan 5b §5.6).
     */
    data class Moved(
        val id: String,
        val sourceLeft: Boolean = false,
    ) : MoveResult

    /** Still in its place, for [why]; nothing of it is in the quarantine. */
    data class NotMoved(
        val why: MoveFailure,
    ) : MoveResult

    /** Not the file analysed any more (its copy hashed otherwise, or its path names another file): scan it again. */
    data object Changed : MoveResult
}

/** What a restore did. Only [Restored] took the file out of the quarantine. */
sealed interface RestoreResult {
    /** Back at [path]; empty for [Quarantine.restoreTo], whose document has no path EgtKorin knows. */
    data class Restored(
        val path: String,
    ) : RestoreResult

    /** A picked or shared file: it has no folder, so it is saved where the user chooses ([Quarantine.restoreTo]). */
    data object NeedsSaveAs : RestoreResult

    /** Still in the quarantine, untouched, because of [why] (one of the codes below). */

    data class Kept(
        val why: String,
    ) : RestoreResult {
        companion object {
            const val FOLDER_UNAVAILABLE = "folder_unavailable"
            const val NO_PERMISSION = "no_permission"
            const val NAMES_EXHAUSTED = "names_exhausted"
            const val HASH_MISMATCH = "hash_mismatch"

            /** Not in the quarantine: it has no row. */
            const val NOT_HELD = "not_held"

            /**
             * The «Guardar como» document already has content, or its size cannot be read (audit DNH-M3): never
             * written into, never deleted.
             */
            const val DOCUMENT_NOT_EMPTY = "document_not_empty"

            /** A failure EgtKorin cannot name; its text names no cause. */
            const val OTHER = "other"
        }
    }
}

/** How a move that could not end by itself ended, asked by the person ([Quarantine.keepStuck], `deleteStuck`). */
enum class StuckEnd {
    /** Its copy is in the quarantine as any other file. */
    HELD,

    /** The same, but that copy was read and is not the file that was going to be moved: it cannot be restored. */
    HELD_DAMAGED,

    /** Its copy was deleted, as asked. */
    DELETED,

    /** The same, and the original was seen in its place then. */
    DELETED_IN_PLACE,

    /** Its copy is held and was not deleted: the original is known to be gone by now, so it may be the only one. */
    ONLY_COPY,

    /** It has no row any more. */
    GONE,

    /** As it was: it could not be done now. */
    WAITS,
}

/** How many files the quarantine holds and their bytes (spec Plan 5b §5.6, «la pantalla muestra cuánto»). */
data class QuarantineUsage(
    val count: Int,
    val bytes: Long,
) {
    companion object {
        val EMPTY = QuarantineUsage(0, 0)
    }
}

/**
 * The file quarantine (spec Plan 5b §5.6, §5.12): files set apart as `<id>.q` in [dir] (`noBackupFilesDir/quarantine`,
 * private to the app and never backed up), with their name, folder, date, reason, SHA-256 and size in Room. Every
 * operation writes its state first ([QuarantineState.MOVING], [QuarantineState.RESTORING], [QuarantineState.DELETING])
 * and [recover] finishes or undoes it (at start-up, when the quarantine is opened and after an operation that threw),
 * so a process that dies at any step never loses a file and never overwrites one.
 *
 * The held copy goes only by the very restore that wrote the file whole outside, when every step of it went well, by a
 * delete that the user confirmed, or to finish a row stored as `DELETING`. What a restore wrote outside is deleted only
 * by that same call, after its own failure, and only if it is still what the call left ([takeBack]). In any doubt both
 * are kept, and the one outside is told: the notice is stored in [notices] before the row changes, so it is never lost.
 *
 * - Nothing is ever deleted without a reason the user gave: [move] deletes the original only after its copy is in
 *   place with the analysed hash and the path still names the analysed file; [delete] is called only after the
 *   user confirmed; restoring never overwrites a file ([QuarantineFs.createExclusive]).
 * - A move that fails says why ([MoveResult.NotMoved]) and leaves nothing of the file in the quarantine: no result
 *   claims a protection that does not exist.
 * - One operation at a time ([Mutex]), on [dispatcher], never on the main thread.
 *
 * [restoredSuffix] is the localised `files_restored_name_suffix` («restaurado») of [RestoreNames.candidate].
 */
@Suppress("LongParameterList", "TooManyFunctions", "LargeClass") // One function per step, all under one lock.
class Quarantine(
    private val dir: File,
    private val dao: QuarantineDao,
    private val restored: RestoredFileDao,
    private val fs: QuarantineFs,
    private val results: FileScanDao,
    private val sharedRoots: () -> List<File>,
    /** «Acceso a todos los archivos»: without it a list of names may leave some out. */
    private val access: StorageAccess,
    /** What the user is to be told of operations that did not end, kept until they close it. */
    internal val notices: QuarantineNotices,
    /**
     * Whether what a «Guardar como» of this id did is still to be settled (`SaveAsRestore.unsettled`): its document may
     * have been left behind and not told yet, and only the row says that the restore was never committed.
     */
    private val saveAsUnsettled: (String) -> Boolean,
    private val clock: () -> Long,
    private val ids: () -> String,
    private val restoredSuffix: () -> String,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** Where «Guardar como» writes into the user's document: another app's provider, never under [lock]. */
    private val foreign: BoundedCalls = BoundedCalls(FOREIGN_THREADS, "egtkorin-save-as"),
    private val saveBudgetMs: Long = SAVE_BUDGET_MS,
    /** Told the path of each committed restore: the file scan queue reads it once. */
    private val onRestored: (String) -> Unit = {},
    /**
     * Asks Android to put the path of a committed restore in its index of files; called under [lock], so it must not
     * wait. Until then Android keeps a file that an app wrote by its path as one still being written: the apps that
     * list files from that index do not show it.
     */
    private val index: (String) -> Unit = {},
    /** Whether a path may be looked at now ([LookGate.mayLookAgain]). The process's gate in the app. */
    private val mayLook: (String) -> Boolean = { LookGate.process.mayLookAgain(it, periodic = false) },
    /** Told when a recovery ended a move whose file had a result that said it was still there: its alert can go. */
    private val onMoveEnded: () -> Unit = {},
) {
    private val lock = Mutex()

    /** [damaged]: one call at a time, and the copies read whole and good in this process, as they were then. */
    private val reading = Mutex()
    private val good = ConcurrentHashMap<String, Pair<Long, Long>>()

    /** Picked rows being written into a «Guardar como» document by this process (`RESTORING`); guarded by [lock]. */
    private val savingAs = mutableSetOf<String>()

    /** The path that the restore in flight is writing to; null: none is. Written under [lock]. */
    @Volatile
    private var restoringNow: String? = null

    /** Whether the last recovery ran to its end and left no `MOVING` row waiting; guarded by [lock]. */
    private var recovered = false

    /** The files in the quarantine and their bytes; a file still being copied in ([QuarantineState.MOVING]) is not. */
    val usage: Flow<QuarantineUsage> =
        dao.observeAll().map { rows ->
            val kept = rows.filter { it.state != QuarantineState.MOVING }
            QuarantineUsage(kept.size, kept.sumOf { it.size })
        }

    /**
     * Moves [file] (opened from [source], analysed with [sha256]) to the quarantine (spec §5.6, «Mover»): row
     * `MOVING`; at least its size + 16 MiB free, or [MoveFailure.NO_SPACE]; a copy from the same descriptor, from
     * offset 0, to `<id>.part`, synced, whose hash must be [sha256] (if not, [MoveResult.Changed]); renamed to
     * `<id>.q`; then a path goes only if it still names the opened file (if not, [MoveResult.Changed]); row `HELD`.
     * Any failure before the original goes deletes the copy and the row and leaves the file where it was; it is
     * [MoveResult.NotMoved] only if the path still names it then, else [MoveResult.Changed]. If it is not known whether
     * the original went (its card is out, a look that fails), this throws: the row stays `MOVING` with its copy, and
     * [recover] ends it once it is known.
     *
     * A picked document is never read nor deleted here (review of Task 24, I1: nothing under [lock] may wait for
     * another app's provider): [file] must be its private copy ([OpenedFile.temp], made by [ProviderGate.stage]), and
     * the caller asks its provider to delete it once this returns [MoveResult.Moved]. Without a private copy it is
     * [MoveFailure.OTHER], untouched.
     */
    suspend fun move(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult = move(file, source, sha256, reason, findings, null)

    /**
     * [move] for a caller that has something left to do with the answer: once the move has begun it is given even if
     * the caller was cancelled meanwhile. Cancelled while it still waited for its turn, nothing moves and this throws.
     *
     * Of a picked document moved, the notice that it may still be in its app is kept and not said yet: the caller asks
     * its provider, and then it withdraws the notice or lets it be said ([QuarantineNotices.land]).
     */
    suspend fun moveAnswered(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult {
        var answer: MoveResult? = null
        return try {
            move(file, source, sha256, reason, findings) { answer = it }
        } catch (e: CancellationException) {
            answer ?: throw e
        }
    }

    @Suppress("LongParameterList", "TooGenericExceptionCaught") // Settled in line, then rethrown if still pending.
    private suspend fun move(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
        answered: ((MoveResult) -> Unit)?,
    ): MoveResult =
        guardedOperation {
            // A `MOVING` row of this same file is settled first (Task 16 m6): never two `HELD` rows.
            if (!recovered) recoverLocked()
            check(recovered || !waits(source, sha256)) { "an earlier move of this file is not settled" }
            val id = ids()
            val result =
                awaitingOriginal(id, answered != null && source is FileSource.Picked) {
                    try {
                        moveLocked(id, file, source, sha256, reason, findings)
                    } catch (e: Exception) {
                        settled(e) { settleMove(id) }
                    }
                }
            // «Still where it was» is answered only of a file seen there now.
            val left = result is MoveResult.NotMoved && source is FileSource.Path && !inPlace(file, source.file)
            (if (left) MoveResult.Changed else result).also { answered?.invoke(it) }
        }

    /** Whether a `MOVING` row of the file at [source] with [sha256] could not be settled. */
    private suspend fun waits(
        source: FileSource,
        sha256: String,
    ): Boolean {
        val file = (source as? FileSource.Path)?.file ?: return false
        return dao.inState(listOf(QuarantineState.MOVING)).any {
            it.originalDir == file.parent && it.originalName == file.name && sameHash(sha256, it.sha256)
        }
    }

    /**
     * [move] of the picked file [id]: the notice that its document may be left is not said while its caller, if it
     * [answers] for it, has it held and asks its provider. Not held, nobody goes on with it.
     */
    private inline fun awaitingOriginal(
        id: String,
        answers: Boolean,
        move: () -> MoveResult,
    ): MoveResult {
        if (!answers) return move()
        var held = false
        notices.await(NoticeKind.ORIGINAL_MAYBE_LEFT, id)
        try {
            return move().also { held = it is MoveResult.Moved }
        } finally {
            if (!held) notices.land(NoticeKind.ORIGINAL_MAYBE_LEFT, id)
        }
    }

    /**
     * Restores the held file [id] to its folder (confirmed by the user beforehand): [RestoreResult.NeedsSaveAs] for a
     * picked file. The copy must still have its hash; the folder must be inside shared storage and is created again
     * if it is gone (if it cannot be, the file stays: [RestoreResult.Kept]); the name is the first free one of
     * [RestoreNames.candidate] (0 to 999), created exclusively. The row is `RESTORING` with the target before the file
     * is created and with the created file's identity before the first byte is copied [S8]. Then the restored file's
     * hash is checked; the row turns `DELETING` (the restore is committed: from then on the restored file is never
     * touched again), its path is recorded in `restored_files` and its result row written [S10], and the copy and the
     * row are deleted. If any step before the commit fails, or the commit itself, it is not restored, whatever could be
     * read later: the call takes back what it wrote ([takeBack]) and the row is `HELD`.
     */
    @Suppress("TooGenericExceptionCaught") // Settled in line, then rethrown if still pending (review I3).
    suspend fun restore(id: String): RestoreResult =
        guardedOperation {
            try {
                restoreLocked(id)
            } catch (e: Exception) {
                settled(e) { settleRestore(id) }
            } finally {
                restoringNow = null
            }
        }

    /**
     * Restores the held picked file [id] into [document], one the user created with «Guardar como»
     * (`ACTION_CREATE_DOCUMENT`, so it may be read back): written, synced and closed, then read back; the copy goes
     * only once the document has the held hash. Not recorded in `restored_files` and no result row: it has no path
     * EgtKorin knows (spec §5.6, §5.8).
     *
     * The document belongs to whichever app's provider the user picked, so it is never written under [lock] (review of
     * Task 24, I1): (1) under the lock the row turns `RESTORING` (no other operation touches it then) once its copy
     * has the held hash; (2) without the lock, the copy is written into the document and read back through [foreign],
     * within [saveBudgetMs] (past it: abandoned, [RestoreResult.Kept.OTHER]); (3) under the lock again the row turns
     * `DELETING` (committed) only if every step of the write went well and the document read back whole, else back to
     * `HELD`; a commit that the store refuses is not tried again. A process that dies in (2) leaves a `RESTORING` row
     * without a target, which the start-up recovery returns to `HELD`: the copy stays, and the «Guardar como» journal
     * tells of the document.
     *
     * The document may be one that already exists (the picker can return a file the user chose to overwrite; audit
     * DNH-M3): it is written into only if its provider gives its size as 0, else the result is
     * [RestoreResult.Kept.DOCUMENT_NOT_EMPTY] and it is never opened for writing. [write] is told right before it
     * is opened for writing and once it is open (if it throws, nothing is written), and when the write ended (on
     * [foreign]'s thread).
     *
     * The caller deletes the document **only** if it was open for writing ([DocumentWrite.opened]), it is still what
     * the write left ([DocumentWrite.closed]) and the result is [RestoreResult.Kept] or [RestoreResult.NeedsSaveAs];
     * never on [RestoreResult.Restored] and never on an
     * exception: once the document reads back whole the copy may already be gone, and an exception says nothing about
     * the document.
     */
    @Suppress("TooGenericExceptionCaught") // Settled in line, then rethrown if still pending (review I3).
    suspend fun restoreTo(
        id: String,
        document: Uri,
        write: DocumentWrite = DocumentWrite.NONE,
    ): RestoreResult =
        withContext(NonCancellable) {
            val claimed =
                guardedOperation {
                    try {
                        claimSaveAs(id)
                    } catch (e: Exception) {
                        settled(e) { settleRestore(id) }
                    }
                }
            if (claimed !is SaveAsClaim) return@withContext claimed as RestoreResult
            val written = writeOutside(claimed.row, document, write)
            guardedOperation {
                try {
                    commitSaveAs(claimed.row, written)
                } catch (e: Exception) {
                    settled(e) { settleSaveAs(id, written ?: RestoreResult.Kept.OTHER) }
                } finally {
                    savingAs -= id
                }
            }
        }

    /**
     * Deletes the held file [id] for good: call only after the user confirmed (spec §5.6, «Borrar»). Row `DELETING`,
     * then the copy, then the row. False if [id] is not a held file, if its copy could not be deleted or if a «Guardar
     * como» of it is not settled ([saveAsUnsettled]: without its row, the document would be taken for the restored file
     * and never told); in both of these it stays held. This is the only way in which the row of such a file goes
     * without a commit: a restore by path never takes a picked file, nor «Guardar como» one that has a folder.
     */
    @Suppress("TooGenericExceptionCaught") // Settled in line, then rethrown if still pending (review I3).
    suspend fun delete(id: String): Boolean =
        guardedOperation {
            try {
                deleteLocked(id)
            } catch (e: Exception) {
                settled(e) { settleDelete(id) }
            }
        }

    /** Where [row]'s file is kept: only to be read. */
    fun storedFile(row: QuarantineEntity): File = stored(row)

    /**
     * How many rows are left half way: not `HELD`, with no operation in flight. It waits for the one that holds [lock],
     * and does not count a «Guardar como» still writing its document.
     */
    suspend fun unfinished(): Int = guardedOperation { dao.inState(PENDING).count { it.id !in savingAs } }

    /**
     * The moves that did not end, with no operation in flight: after a [recover], those that it cannot end by itself,
     * since nobody knows whether the original is still in its place (a card that is out, a file that cannot be read,
     * something else with its name). The person may end each one with [keepStuck] or [deleteStuck].
     */
    suspend fun stuck(): List<QuarantineEntity> = guardedOperation { dao.inState(listOf(QuarantineState.MOVING)) }

    /**
     * Ends the move [id] with its copy held, as the person asked, whether the original is in its place or not: it is
     * not touched, and its result stays. With no copy yet, the part is it, whatever its bytes ([onlyPart]).
     */
    suspend fun keepStuck(id: String): StuckEnd =
        guardedOperation {
            val end = keepCopy(id)
            val row = if (end == StuckEnd.HELD) dao.get(id) else null
            if (row != null && isDamaged(row)) StuckEnd.HELD_DAMAGED else end
        }

    private suspend fun keepCopy(id: String): StuckEnd =
        endStuck(id, { StuckEnd.HELD }) { row, _ ->
            if (fs.missing(stored(row))) {
                val part = partOf(row)
                if (fs.hash(part) == null || isEmpty(part)) return@endStuck StuckEnd.WAITS
                fs.rename(part, stored(row))
            }
            if (row.origin == QuarantineOrigin.PICKED) tellOriginal(row)
            hold(row)
            StuckEnd.HELD
        }

    /**
     * Ends the move [id] by deleting its copy: call only after the user confirmed, warned that the original may still
     * be where it was and that, if it is not, the copy may be the only one. The original is not touched. If it is known
     * to be gone by now, nothing is deleted: the person was not told that.
     */
    suspend fun deleteStuck(id: String): StuckEnd =
        guardedOperation {
            endStuck(id, { StuckEnd.ONLY_COPY }) { row, original ->
                // Known to be gone, and the copy could not be held now: it stays for the next recovery.
                if (original?.left == true) return@endStuck StuckEnd.ONLY_COPY
                dao.upsert(row.copy(state = QuarantineState.DELETING))
                try {
                    fs.delete(partOf(row))
                    fs.delete(stored(row))
                    if (row.origin == QuarantineOrigin.PICKED) withdrawOriginal(row)
                    dao.delete(row.id)
                    if (original?.inPlace == true) StuckEnd.DELETED_IN_PLACE else StuckEnd.DELETED
                } catch (e: IOException) {
                    safeLog("quarantine: copy of a stuck move not deleted", e)
                    dao.upsert(row)
                    StuckEnd.WAITS
                }
            }
        }

    /**
     * Ends the move [id] with [end], given what is at its original's path; or, if the original is known to be gone by
     * now, as [recover] does, and [settled] then says how. The original is only looked at: nothing here deletes it. If
     * somebody may be writing it, it is not even looked at, and what the person asked is done all the same.
     */
    @Suppress("ReturnCount") // One early exit per way in which there is nothing left to end.
    private suspend fun endStuck(
        id: String,
        settled: () -> StuckEnd,
        end: suspend (QuarantineEntity, Original?) -> StuckEnd,
    ): StuckEnd {
        val before = dao.get(id) ?: return StuckEnd.GONE
        if (before.state != QuarantineState.MOVING) {
            return if (before.state == QuarantineState.HELD) StuckEnd.HELD else StuckEnd.WAITS
        }
        val original = if (mayLookAt(before)) originalOf(before) else null
        if (original?.left == true) contained("move") { settleBy(before, original, answered = true) }
        val row = dao.get(id) ?: return StuckEnd.GONE
        return if (row.state == QuarantineState.MOVING) end(row, original) else settled()
    }

    /**
     * The held rows whose copy is not there (a delete that the storage did not confirm took it): there is nothing to
     * restore, and a delete takes the row off the list.
     */
    suspend fun withoutCopy(): Set<String> =
        guardedOperation {
            val held = dao.inState(listOf(QuarantineState.HELD))
            held.filter { fs.missing(stored(it)) }.map { it.id }.toSet()
        }

    /**
     * The held rows whose copy was read and is not the file that was going to be moved: cut or damaged, and never
     * restored. One that cannot be read is not among them. Each copy is read whole once per process, or again if it is
     * damaged or changed; one call at a time, and no operation waits for it.
     */
    suspend fun damaged(): Set<String> =
        withContext(dispatcher) {
            reading.withLock {
                dao
                    .inState(listOf(QuarantineState.HELD))
                    .filter { isDamaged(it) }
                    .map { it.id }
                    .toSet()
            }
        }

    private suspend fun isDamaged(row: QuarantineEntity): Boolean {
        currentCoroutineContext().ensureActive()
        val q = stored(row)
        val now = q.length() to q.lastModified()
        val hash = if (good[row.id] == now) row.sha256 else fs.hash(q)
        if (sameHash(hash, row.sha256)) good[row.id] = now
        return hash != null && !sameHash(hash, row.sha256)
    }

    /** The row of [id], or null: for the alert of a file the queue just moved (Task 16). */
    suspend fun row(id: String): QuarantineEntity? = withContext(dispatcher) { dao.get(id) }

    /** Whether the restore in flight in this process is writing [path] now. A row left half way is not in flight. */
    fun isRestoring(path: String): Boolean = path == restoringNow

    /**
     * Waits for the end of the restore that is writing [path] now, if one is: the queue then reads the file as any
     * other, never one half written and never one left out.
     */
    suspend fun awaitRestore(path: String) {
        if (isRestoring(path)) lock.withLock {}
    }

    /**
     * Whether the user restored [sha256] to [path] as a known match and only the end of it is missing (Task 15 M-e:
     * `restored_files` may not have it yet): the queue reads that file and never moves it back. A restore for any other
     * reason exempts no known match (audit I4, as [FileScanRules.restoredMatch]).
     */
    suspend fun isCommittedRestore(
        path: String,
        sha256: String,
    ): Boolean =
        dao.inState(listOf(QuarantineState.DELETING)).any {
            it.reason == QuarantineReason.KNOWN_MALWARE &&
                it.restoreTarget == path &&
                it.sha256.equals(sha256, ignoreCase = true)
        }

    /** Records [kind] (null: nothing) as posted for [id]'s row; no other column changes (spec §5.2 point 3). */
    suspend fun markAlerted(
        id: String,
        kind: String?,
    ) = withContext(dispatcher) { dao.setAlerted(id, kind) }

    /**
     * Finishes or undoes every `MOVING`, `RESTORING` and `DELETING` row (spec §5.6), and every `.part` that none of
     * them needs ([settleParts]): at start-up, and each time the quarantine is opened (a process may live for days).
     * Returns how many rows and files it settled. A row that cannot be settled now is left for the next time. What the
     * user is to be told is stored first ([notices]): it needs no screen. Never an operation in flight: each one holds
     * [lock], but for a «Guardar como» writing its document, whose row is in [savingAs]. The first [move] of a process
     * runs it too if it has not run yet (Task 16 m6: a pass that moves a file before the start-up recovery would leave
     * two `HELD` rows for it). With nothing pending it is one query and one folder read.
     */
    suspend fun recover(): Int = guardedOperation { recoverLocked() }

    /**
     * One operation: on [dispatcher], alone ([lock]), and never cancelled half way (review I3): a caller that goes away
     * does not leave a pending row behind; it may only miss the result.
     */
    private suspend fun <T> guardedOperation(block: suspend () -> T): T =
        withContext(dispatcher) { lock.withLock { withContext(NonCancellable) { block() } } }

    /**
     * After an exception that is not an I/O failure (review I3: a bug, a full database), settles the row in line with
     * the start-up rules ([settle]) and returns what that left. If it is still pending, the whole recovery runs, once,
     * and it is looked at once more; pending even so, [e] is rethrown.
     */
    private suspend fun <T> settled(
        e: Exception,
        settle: suspend () -> T?,
    ): T {
        safeLog("quarantine: operation failed, settled in line", e)
        attempt(e, settle)?.let { return it }
        attempt(e) { recoverLocked() }
        return attempt(e, settle) ?: throw e
    }

    /** What [step] gives; null, kept with [first], if it fails too. */
    @Suppress("TooGenericExceptionCaught") // Settling must never hide the first failure.
    private suspend fun <T> attempt(
        first: Exception,
        step: suspend () -> T?,
    ): T? =
        try {
            step()
        } catch (again: Exception) {
            first.addSuppressed(again)
            null
        }

    private suspend fun settleMove(id: String): MoveResult? {
        dao.get(id)?.takeIf { it.state == QuarantineState.MOVING }?.let { recoverMove(it, answered = true) }
        val row = dao.get(id)
        return when (row?.state) {
            null -> MoveResult.NotMoved(MoveFailure.OTHER)
            QuarantineState.HELD -> MoveResult.Moved(id)
            else -> null
        }
    }

    /** A delete that the person confirmed, not a committed restore. */
    private val QuarantineEntity.isDelete get() = state == QuarantineState.DELETING && restoreTarget == null

    /**
     * A row left `DELETING` is a committed restore (re-review N1): the result is [RestoreResult.Restored] even when its
     * last writes keep failing, so a caller never deletes the only copy left (the saved document) on an exception. One
     * without a target is a delete that the person confirmed, and says nothing of a restore; nor does a row that a
     * «Guardar como» in flight has claimed, which is not touched.
     */
    @Suppress("TooGenericExceptionCaught") // A settle that fails again leaves the row as it is; its state decides.
    private suspend fun settleRestore(id: String): RestoreResult? {
        val before = dao.get(id)?.takeIf { id !in savingAs && !it.isDelete } ?: return null
        try {
            when (before.state) {
                QuarantineState.RESTORING -> giveUp(before)
                QuarantineState.DELETING -> recoverDelete(before)
                else -> Unit
            }
        } catch (e: Exception) {
            safeLog("quarantine: restore not settled in line", e)
        }
        val after =
            try {
                dao.get(id)
            } catch (e: Exception) {
                safeLog("quarantine: restore row not read back", e)
                before
            }
        return when (after?.state) {
            null, QuarantineState.DELETING -> RestoreResult.Restored(before.restoreTarget.orEmpty())
            QuarantineState.HELD -> kept(RestoreResult.Kept.OTHER)
            else -> null
        }
    }

    private suspend fun settleDelete(id: String): Boolean? {
        dao.get(id)?.takeIf { it.state == QuarantineState.DELETING }?.let { recoverDelete(it) }
        return when (dao.get(id)?.state) {
            null -> true
            QuarantineState.HELD -> false
            else -> null
        }
    }

    // --- Moving ---

    @Suppress("ReturnCount") // One early exit per step of §5.6 that ends the move.
    private suspend fun moveLocked(
        id: String,
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult {
        // A picked document is read only from its private copy: never another app's descriptor under the lock.
        if (source is FileSource.Picked && file.temp == null) return MoveResult.NotMoved(MoveFailure.OTHER)
        val part = File(dir, id + PART)
        val q = File(dir, id + STORED)
        val size = file.identity?.size ?: file.pfd.statSize
        if (!fs.mkdirs(dir)) return MoveResult.NotMoved(MoveFailure.OTHER)
        val row = movingRow(id, file, source, sha256, reason, findings, size)
        dao.upsert(row)
        val copied: Long
        try {
            val needed = size.coerceAtLeast(0)
            if (fs.freeBytes(dir) < needed + SPACE_MARGIN || fs.allocatableBytes(dir) < needed) {
                return abandon(row, MoveResult.NotMoved(MoveFailure.NO_SPACE))
            }
            copied = fs.copyToPart(file.pfd, part)
            fs.sync(part)
            val copyHash = fs.hash(part) ?: throw QuarantineFsException(FsFailure.OTHER, "copy unreadable")
            if (!copyHash.equals(sha256, ignoreCase = true)) return abandon(row, MoveResult.Changed)
            fs.rename(part, q)
            // From here on the copy may stay held whatever happens to the process: that the document may still be in
            // its app is kept first, or the file is not moved. Whoever asks for its deletion takes the notice away.
            if (source is FileSource.Picked) tellOriginal(row, source.uri)
        } catch (e: IOException) {
            if (source is FileSource.Picked) quietly("quarantine: notice not withdrawn") { withdrawOriginal(row) }
            return abandon(row, MoveResult.NotMoved(moveFailureOf(e)))
        }
        // Emulator fault point (debug only): `<id>.q` is whole, the row is MOVING and the original still in place;
        // recoverMove must leave one copy when the app comes back (Plan 5b Task 27).
        TestHooks.point("mid-move-after-q")
        // `<id>.q` holds the analysed bytes and the original is still in its place: now a path goes (a picked
        // document goes afterwards, through its provider, outside the lock: PickedScans.move).
        val refused = (source as? FileSource.Path)?.let { releasePath(file, it.file, sha256) }
        if (refused != null) return abandon(row, refused)
        dao.upsert(row.copy(state = QuarantineState.HELD, size = copied))
        return MoveResult.Moved(id)
    }

    /**
     * Keeps, before [row] is held, that its document may still be in its app; in the same write, an earlier move of
     * [document] that moved nothing is not told any more. Throws if it could not be kept.
     */
    private fun tellOriginal(
        row: QuarantineEntity,
        document: Uri? = null,
    ) {
        val earlier = document?.let { NoticeRef(NoticeKind.NOT_MOVED, it.toString()) }
        notices.tell(NoticeKind.ORIGINAL_MAYBE_LEFT, row.originalName, row.id, instead = earlier)
    }

    private fun withdrawOriginal(row: QuarantineEntity) = notices.withdraw(NoticeKind.ORIGINAL_MAYBE_LEFT, row.id)

    @Suppress("LongParameterList") // The row's columns.
    private fun movingRow(
        id: String,
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
        size: Long,
    ): QuarantineEntity {
        val path = (source as? FileSource.Path)?.file
        return QuarantineEntity(
            id = id,
            storedName = id + STORED,
            originalName = path?.name ?: file.displayName,
            originalDir = path?.parent,
            origin = if (path != null) QuarantineOrigin.PATH else QuarantineOrigin.PICKED,
            addedMs = clock(),
            reason = reason,
            findings = findings,
            sha256 = sha256,
            size = size,
            state = QuarantineState.MOVING,
            restoreTarget = null,
            restoreDev = null,
            restoreIno = null,
            alertedKind = null,
        )
    }

    /**
     * Deletes [path] if it still names [file], unchanged, or [sameBytes]; null when it did, or why not. Audit C1: a
     * file whose times alone change (a `setLastModified` loop) would otherwise never be moved. Throws if the delete did
     * not say that it deleted and the file is not read in its place: [recoverMove] then decides.
     */
    @Suppress("ReturnCount") // Each check that keeps the original ends it.
    private fun releasePath(
        file: OpenedFile,
        path: File,
        sha256: String,
    ): MoveResult? {
        val opened = file.identity ?: return MoveResult.Changed
        val now = fs.identity(path)
        if (now != opened && !sameBytes(opened, now, path, sha256)) return MoveResult.Changed
        return try {
            // False: someone else deleted it in between, if it is known to be gone: a card that is out says it too.
            if (!fs.delete(path) && !goneFromVolume(path)) {
                throw QuarantineFsException(FsFailure.OTHER, "original not known to be deleted")
            }
            null
        } catch (e: IOException) {
            // It may have been deleted all the same, whatever a look says: the copy is given up only for its bytes.
            val there = sameBytes(opened, fs.identity(path), path, sha256)
            if (there) MoveResult.NotMoved(moveFailureOf(e)) else throw e
        }
    }

    /** Whether [path] names [file] now, with its size. */
    private fun inPlace(
        file: OpenedFile,
        path: File,
    ): Boolean = file.identity?.let { sameFile(it, fs.identity(path)) } == true

    private fun sameFile(
        a: FileIdentity,
        b: FileIdentity?,
    ) = b != null && b.dev == a.dev && b.ino == a.ino && b.size == a.size

    /**
     * Whether [path] is still the opened file (device, inode and size of [opened], as [now] says) with the analysed
     * bytes [sha256], read again from the path: only its times changed. Not the same file, or not readable ⇒ false.
     */
    private fun sameBytes(
        opened: FileIdentity,
        now: FileIdentity?,
        path: File,
        sha256: String,
    ): Boolean = sameFile(opened, now) && fs.hash(path)?.equals(sha256, ignoreCase = true) == true

    /**
     * Undoes a move whose original is still in its place: the part, the copy, then the row. A copy that cannot be
     * deleted stays as a file without a row (never the only copy: the original was not deleted); the row goes all the
     * same, or the next start would finish a move the user was told did not happen.
     */
    private suspend fun abandon(
        row: QuarantineEntity,
        result: MoveResult,
    ): MoveResult {
        quietly("quarantine: part not deleted") { fs.delete(partOf(row)) }
        quietly("quarantine: copy not deleted") { fs.delete(stored(row)) }
        dao.delete(row.id)
        return result
    }

    // --- Restoring ---

    @Suppress("ReturnCount") // One early exit per check that keeps the file in the quarantine.
    private suspend fun restoreLocked(id: String): RestoreResult {
        if (id in savingAs) return kept(RestoreResult.Kept.OTHER)
        val row = settledRow(id) ?: return kept(RestoreResult.Kept.NOT_HELD)
        if (row.origin == QuarantineOrigin.PICKED || row.originalDir == null) return RestoreResult.NeedsSaveAs
        val folder = destination(row) ?: return kept(RestoreResult.Kept.FOLDER_UNAVAILABLE)
        if (!sameHash(fs.hash(stored(row)), row.sha256)) return kept(RestoreResult.Kept.HASH_MISMATCH)
        if (!fs.mkdirs(folder)) return kept(RestoreResult.Kept.FOLDER_UNAVAILABLE)
        val suffix = restoredSuffix()
        val names =
            (0..MAX_RESTORE_N)
                .asSequence()
                .map { n -> RestoreNames.candidate(row.originalName, n, suffix) }
                .takeWhile(RestoreNames::valid)
        for (name in names) {
            val target = File(folder, name)
            val restoring =
                row.copy(
                    state = QuarantineState.RESTORING,
                    restoreTarget = target.path,
                    restoreDev = null,
                    restoreIno = null,
                )
            restoringNow = target.path
            dao.upsert(restoring)
            val out =
                try {
                    fs.createExclusive(target)
                } catch (_: FileAlreadyExistsException) {
                    continue
                } catch (e: IOException) {
                    backToHeld(row)
                    return kept(keptReasonOf(e))
                }
            return fill(restoring, target, out)
        }
        backToHeld(row)
        return kept(RestoreResult.Kept.NAMES_EXHAUSTED)
    }

    /**
     * The held row of [id], or null if it has none. One left half way is settled first; if it cannot be, or if that
     * ended an earlier restore that was committed, this throws: «not restored» would be false, or not known.
     */
    private suspend fun settledRow(id: String): QuarantineEntity? {
        val before = dao.get(id)
        if (before?.state in PENDING) recoverLocked()
        val row = dao.get(id)
        check(row == null || row.state == QuarantineState.HELD) { "row still ${row?.state}" }
        check(row != null || before?.restoreTarget == null) { "an earlier restore has just ended" }
        return row
    }

    /**
     * Copies the held file into [out], the file just created at [target], and commits the restore; if anything of that
     * fails, takes back what it wrote and gives the restore up.
     */
    @Suppress("ReturnCount") // Not told apart, restored, or given up.
    private suspend fun fill(
        restoring: QuarantineEntity,
        target: File,
        file: CreatedFile,
    ): RestoreResult {
        val out = file.out
        val created = file.identity
        val owned = restoring.copy(restoreDev = created?.dev, restoreIno = created?.ino)
        val wrote =
            try {
                if (created == null) {
                    // Without its identity the file could never be told apart from another one: it stays, empty [S8].
                    giveUp(restoring)
                    return kept(RestoreResult.Kept.OTHER)
                }
                claimTarget(owned, target, created) // [S8] before the first byte
                copyHeld(owned, target, out)
            } finally {
                quietly("quarantine: restore target not closed") { out.close() }
            }
        val failure = wrote.failure ?: readBack(owned, target)
        if (failure == null && commit(owned)) {
            askToIndex(target)
            // Committed (re-review N1): what is left never ends in an exception; the next start finishes it.
            afterCommit { completeRestored(owned, target, verified = true) }
            return RestoreResult.Restored(target.path)
        }
        takeBack(owned, target, wrote)
        giveUp(owned)
        return kept(failure ?: RestoreResult.Kept.OTHER)
    }

    /** The file is there already, whatever comes of this. */
    @Suppress("TooGenericExceptionCaught") // Whatever the platform throws.
    private fun askToIndex(target: File) {
        try {
            index(target.path)
        } catch (e: Exception) {
            safeLog("quarantine: restored file not indexed", e)
        }
    }

    /**
     * What a restore left at its target: its [identity] right after the last write, whether [all] the bytes were
     * written, and why it failed if the copy or the close did.
     */
    private class Wrote(
        val identity: FileIdentity?,
        val all: Boolean,
        val failure: String?,
    )

    private fun copyHeld(
        owned: QuarantineEntity,
        target: File,
        out: OutputStream,
    ): Wrote {
        var all = false
        val failure =
            try {
                out.use { o -> FileInputStream(stored(owned)).use { it.copyTo(o) }.also { all = true } }
                null
            } catch (e: IOException) {
                safeLog("quarantine: restored file not written", e)
                keptReasonOf(e)
            }
        return Wrote(fs.identity(target), all, failure)
    }

    /** Syncs [target] and reads it back, once: null if it is on the disk and whole, else why it is not restored. */
    private fun readBack(
        owned: QuarantineEntity,
        target: File,
    ): String? =
        try {
            fs.sync(target)
            if (sameHash(fs.hash(target), owned.sha256)) null else RestoreResult.Kept.OTHER
        } catch (e: IOException) {
            safeLog("quarantine: restored file not synced", e)
            keptReasonOf(e)
        }

    /**
     * Deletes [target] after this very call failed to restore into it, only if it is still what the call left there:
     * the same file, size and dates ([Wrote.identity]), with the bytes of the held copy. In any doubt it stays, and
     * [giveUp] tells it.
     */
    private fun takeBack(
        row: QuarantineEntity,
        target: File,
        wrote: Wrote,
    ) {
        val left = wrote.identity ?: return
        val ours = left.dev == row.restoreDev && left.ino == row.restoreIno
        val likeness = if (ours) fs.compare(target, stored(row)) else Likeness.OTHER
        val asWritten = likeness == Likeness.WHOLE || (likeness == Likeness.BEGINNING && !wrote.all)
        // Looked at again after the read: a write by any app since then keeps the file.
        if (asWritten && fs.identity(target) == left) {
            quietly("quarantine: failed restore not deleted") { fs.delete(target) }
        }
    }

    /**
     * The restore of [row] did not end: `HELD` again. The file that it may have left outside is told first: if that
     * cannot be stored it throws, and the row stays as it is for the next recovery.
     */
    @Suppress("TooGenericExceptionCaught") // Rethrown unless the row was stored all the same.
    private suspend fun giveUp(row: QuarantineEntity) {
        outside(row)?.let {
            notices.tell(NoticeKind.LEFT_BEHIND, it.name, it.path)
            askToIndex(it) // the person is told of it: other apps must show it
        }
        try {
            backToHeld(row)
        } catch (e: Exception) {
            if (dao.get(row.id)?.state != QuarantineState.HELD) throw e
        }
    }

    /**
     * The file that the restore of [row] may have left outside; null if there is none: it is known not to
     * be there, or the restore never got to write (its created file had not been stored [S8]) and it is not empty, so
     * it is somebody else's. The device and the inode do not tell that it is another one: they may change after a boot.
     */
    private fun outside(row: QuarantineEntity): File? {
        val target = row.restoreTarget?.let(::File) ?: return null
        val there = fs.identity(target)
        val stays =
            when {
                there == null -> !gone(target)
                row.restoreDev == null -> there.size == 0L
                else -> true
            }
        return target.takeIf { stays }
    }

    /**
     * Whether [f] is known not to exist: the look says so, and its folder, read whole on a storage that answers, has no
     * such name. Unreadable is not gone.
     */
    private fun gone(f: File): Boolean =
        fs.missing(f) && f.parentFile?.let(fs::names)?.none { it.equals(f.name, ignoreCase = true) } == true

    /**
     * [gone] for the original of a move, by the rule of [Absence]: on a volume of now, and with the access to all files
     * before and after. Its folder may have been deleted too: one that the look says is not there is looked for in the
     * one above it, up to the root of its volume and never over it, where a card that is out would pass for a deleted
     * folder. Something that is there and cannot be read: not known. Nor is it in an empty volume: Android makes a
     * folder in each one.
     */
    private fun goneFromVolume(f: File): Boolean {
        val root = sharedRoots().filter { f.startsWith(it) }.maxByOrNull { it.path.length } ?: return false
        var child = f
        var missing = true
        val names: (File) -> List<String>? = { folder ->
            missing = missing && fs.missing(child)
            child = folder
            if (missing) fs.names(folder)?.takeUnless { folder == root && it.isEmpty() } else null
        }
        return Absence.established(f, access, names, root)
    }

    /**
     * Commits the restore of [row]: its row turns `DELETING`, and from here on nothing ever touches what was restored
     * (review I1). False if the store refused it: the restore is not committed. Not known: it throws.
     */
    @Suppress("TooGenericExceptionCaught") // The row read back tells whether it was stored.
    private suspend fun commit(row: QuarantineEntity): Boolean =
        try {
            dao.upsert(row.copy(state = QuarantineState.DELETING))
            true
        } catch (e: Exception) {
            safeLog("quarantine: restore not committed", e)
            when (dao.get(row.id)?.state) {
                QuarantineState.DELETING -> true
                QuarantineState.RESTORING -> false
                else -> throw e
            }
        }

    /** Stores that [target], just [created] and empty, is of this restore; if that throws, the empty file goes. */
    @Suppress("TooGenericExceptionCaught") // Rethrown: only the empty file is taken away.
    private suspend fun claimTarget(
        owned: QuarantineEntity,
        target: File,
        created: FileIdentity,
    ) {
        try {
            dao.upsert(owned)
        } catch (e: Exception) {
            quietly("quarantine: empty restore not deleted") {
                if (fs.identity(target) == created) fs.delete(target)
            }
            throw e
        }
    }

    /**
     * The folder [row] goes back to, or null when it may not: its name must be [RestoreNames.valid], and its folder an
     * absolute path without `.` or `..` that stays inside one of [sharedRoots], also once symbolic links are resolved.
     */
    @Suppress("ReturnCount") // Each rule that refuses the folder ends it.
    private fun destination(row: QuarantineEntity): File? {
        val folder = File(row.originalDir ?: return null)
        if (!RestoreNames.valid(row.originalName) || !folder.isAbsolute) return null
        if (folder.path.split('/').any { it == "." || it == ".." }) return null
        val inside =
            try {
                val canonical = folder.canonicalFile
                sharedRoots().any { root ->
                    val r = root.canonicalFile
                    canonical == r || canonical.path.startsWith(r.path.trimEnd('/') + "/")
                }
            } catch (e: IOException) {
                safeLog("quarantine: restore folder not resolved", e)
                false
            }
        return folder.takeIf { inside }
    }

    /**
     * Runs what follows a commit (idempotent), once more in line if it fails (review I3); a second failure is logged
     * and left to [recover], never thrown: the result is already decided (re-review N1).
     */
    @Suppress("TooGenericExceptionCaught") // After the commit, the result is decided; a failure only postpones work.
    private inline fun afterCommit(block: () -> Unit) {
        repeat(COMMIT_ATTEMPTS) { attempt ->
            try {
                block()
                return
            } catch (e: Exception) {
                safeLog("quarantine: finishing a committed operation failed (attempt ${attempt + 1})", e)
            }
        }
    }

    /**
     * What a committed restore leaves: `restored_files`, the result row (only while [target] still has the held hash;
     * an edited file is the queue's to scan), then the copy and the row go. Idempotent; never touches [target].
     */
    private suspend fun completeRestored(
        row: QuarantineEntity,
        target: File,
        verified: Boolean,
    ) {
        // AND-P12: the restore is bound to the file it wrote; its result row carries no identity (M2, see there).
        val id = fs.identity(target)
        restored.put(
            RestoredFileEntity(
                path = target.path,
                sha256 = row.sha256,
                restoredMs = clock(),
                reason = row.reason,
                dev = id?.dev,
                ino = id?.ino,
                size = id?.size,
                mtimeNs = id?.mtimeNs,
                ctimeNs = id?.ctimeNs,
            ),
        )
        if (verified || sameHash(fs.hash(target), row.sha256)) results.upsert(restoredResult(row, target, id))
        try {
            fs.delete(stored(row))
        } catch (e: IOException) {
            // The file is back; the row stays DELETING and the next start deletes the copy and offers the read then
            // (this function again). The result row carries the need meanwhile.
            safeLog("quarantine: restored copy not deleted", e)
            return
        }
        dao.delete(row.id)
        restoringNow = null
        // Re-review m-A: the read is asked for once the restore is done (no longer in flight,
        // which the queue waits for); the row alone carries the need if this offer is lost.
        onRestored(target.path)
    }

    /**
     * The result row of a restored path [S10], with only what the restore knows: the hash, the
     * verdict the reason gives and the held findings (bad news, which may be old), the restored file's size and mtime
     * ([stamp]; -1 when unread, never a made-up value: audit M2), and the mark of the alert it would merit, so nothing
     * is posted for it (Task 17's ledger also skips paths in `restored_files`). Not known, so not claimed: the row is
     * [FileStatus.HASHED] (not analysed), with no list stamp and no analyzer ([FileScanRules.NO_ANALYZER]), so every
     * decision of the queue refuses it until it is read once ([FileScanRules.unread]): never stamped by a list, never
     * unchanged, on or off an emulated volume, with or without a list. No identity: the file was just written, within
     * the racy window of any later read (CRY-024).
     */
    private fun restoredResult(
        row: QuarantineEntity,
        target: File,
        stamp: FileIdentity?,
    ): FileScanResultEntity {
        val match = row.reason == QuarantineReason.KNOWN_MALWARE
        val back =
            FileScanResultEntity(
                path = target.path,
                size = stamp?.size ?: -1L,
                mtimeMs = stamp?.mtimeMs ?: -1L,
                sha256 = row.sha256,
                verdict = if (match) FileVerdict.KNOWN_MALWARE else FileVerdict.RISK,
                status = FileStatus.HASHED,
                findings = row.findings,
                issues = emptyList(),
                entries = 0,
                analyzerVersion = FileScanRules.NO_ANALYZER,
                hashesListAtUnix = null,
                scannedAtMs = clock(),
                moveFailure = null,
                alertedKind = RESTORED_MATCH_MARK,
            )
        // As already told of what it was: the person put it back.
        return if (match) back else back.copy(alertedKind = FileAlertKind.of(back)?.name)
    }

    private suspend fun backToHeld(row: QuarantineEntity) {
        dao.upsert(row.copy(state = QuarantineState.HELD, restoreTarget = null, restoreDev = null, restoreIno = null))
    }

    /** A held picked row claimed for «Guardar como»: `RESTORING`, its copy checked. */
    private class SaveAsClaim(
        val row: QuarantineEntity,
    )

    /** Step 1 of [restoreTo], under [lock]: a [SaveAsClaim], or the [RestoreResult] that ends it here. */
    @Suppress("ReturnCount") // One early exit per check that keeps the file in the quarantine.
    private suspend fun claimSaveAs(id: String): Any {
        if (id in savingAs) return kept(RestoreResult.Kept.OTHER)
        val row = settledRow(id) ?: return kept(RestoreResult.Kept.NOT_HELD)
        if (row.origin != QuarantineOrigin.PICKED && row.originalDir != null) return kept(RestoreResult.Kept.OTHER)
        if (!sameHash(fs.hash(stored(row)), row.sha256)) return kept(RestoreResult.Kept.HASH_MISMATCH)
        val restoring = row.copy(state = QuarantineState.RESTORING, restoreTarget = null)
        dao.upsert(restoring)
        savingAs += id
        return SaveAsClaim(restoring)
    }

    /**
     * Step 2 of [restoreTo], without [lock]: the copy (untouched while the row is `RESTORING`) written into
     * [document] and read back, on [foreign]'s threads within [saveBudgetMs]. Null when the document read back whole;
     * else why the file stays. A document whose size is not 0, or unknown, is never opened for writing (audit
     * DNH-M3, Invariant #1: unknown is not «empty»).
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // Anything but a whole read-back keeps the file, said.
    private suspend fun writeOutside(
        row: QuarantineEntity,
        document: Uri,
        write: DocumentWrite,
    ): String? {
        val readBack =
            try {
                foreign.call(saveBudgetMs) { signal -> fs.writeIntoEmpty(document, stored(row), signal, write) }
            } catch (_: DocumentNotEmpty) {
                return RestoreResult.Kept.DOCUMENT_NOT_EMPTY
            } catch (e: TimeoutCancellationException) {
                safeLog("quarantine: the document's provider did not answer in time", e)
                return RestoreResult.Kept.OTHER
            } catch (e: IOException) {
                return keptReasonOf(e)
            } catch (e: Exception) {
                safeLog("quarantine: the document was not written", e)
                return RestoreResult.Kept.OTHER
            }
        // Review C1: the copy goes only once the document, closed and committed, reads back whole.
        return if (sameHash(readBack, row.sha256)) null else RestoreResult.Kept.OTHER
    }

    /** Step 3 of [restoreTo], under [lock]: committed if [keptWhy] is null, else the row is `HELD` again. */
    private suspend fun commitSaveAs(
        claimed: QuarantineEntity,
        keptWhy: String?,
    ): RestoreResult {
        val row = checkNotNull(dao.get(claimed.id)) { "a claimed row is gone" }
        if (keptWhy == null && commit(row)) {
            // Committed (re-review N1): nothing below may turn this into an exception. A copy or row that cannot go now
            // stays DELETING, and the next start finishes it; the document is saved.
            afterCommit { recoverDelete(row) }
            return RestoreResult.Restored("")
        }
        backToHeld(row)
        return kept(keptWhy ?: RestoreResult.Kept.OTHER)
    }

    /**
     * What a step 3 that threw left, by its row, which nothing else touches meanwhile: gone or `DELETING`, it was
     * committed; `RESTORING`, it was not, and it never is now.
     */
    private suspend fun settleSaveAs(
        id: String,
        keptWhy: String,
    ): RestoreResult {
        val row = dao.get(id)
        if (row == null || row.state == QuarantineState.DELETING) {
            if (row != null) afterCommit { recoverDelete(row) }
            return RestoreResult.Restored("")
        }
        if (row.state == QuarantineState.RESTORING) backToHeld(row)
        return kept(keptWhy)
    }

    // --- Deleting ---

    @Suppress("ReturnCount") // A row that is not held, a document not told, or a copy that stays, ends it.
    private suspend fun deleteLocked(id: String): Boolean {
        val row = dao.get(id)?.takeIf { it.state == QuarantineState.HELD } ?: return false
        if (saveAsUnsettled(id)) return false
        dao.upsert(row.copy(state = QuarantineState.DELETING))
        try {
            fs.delete(stored(row))
        } catch (e: IOException) {
            safeLog("quarantine: copy not deleted", e)
            dao.upsert(row.copy(state = QuarantineState.HELD))
            return false
        }
        dao.delete(id)
        return true
    }

    // --- Recovery ---

    private suspend fun recoverLocked(): Int {
        // Only a recovery that ran to its end counts, with no move left to settle: else the next move runs it again.
        recovered = false
        var settled = 0
        for (row in dao.inState(listOf(QuarantineState.MOVING))) {
            if (contained("move") { recoverMove(row, answered = false) }) settled++
        }
        // A «Guardar como» of this process still writing its document is not a dead process's restore.
        for (row in dao.inState(listOf(QuarantineState.RESTORING)).filter { it.id !in savingAs }) {
            if (contained("restore") { recoverRestore(row) }) settled++
        }
        for (row in dao.inState(listOf(QuarantineState.DELETING))) {
            if (contained("delete") { recoverDelete(row) }) settled++
        }
        settled += settleParts()
        recovered = dao.inState(listOf(QuarantineState.MOVING)).isEmpty()
        return settled
    }

    /**
     * A `MOVING` row (spec §5.6, «Al arrancar»): no copy ⇒ the row goes (the original was never touched), unless its
     * part may be the only one ([onlyPart]); a whole copy
     * and the original still there with the analysed hash ⇒ step 3 is finished; the original known to be gone
     * ([goneFromVolume]), or other bytes read at its path ⇒ `HELD`. A picked file with a copy ⇒ `HELD`. A copy that no
     * longer hashes, or that cannot be read, goes only when the original is there whole. If the original is gone, the
     * first is kept `HELD` (restoring it then says `hash_mismatch`), since it may be the only bytes left, and the other
     * waits.
     *
     * Anything else is not known (a card that is out, a look that fails): the row and its copy stay as they are for the
     * next recovery, nothing is said to be moved, and this is false. The original is looked at before the copy is read,
     * so a row that waits for a card costs little.
     *
     * A move that is undone with its original seen in its place, whole, is told, unless its caller answers it
     * ([answered]: [undoMove]). That the document of a picked file may still be in its app is kept before its row is
     * `HELD` (once: by its id), and goes with a row without a copy.
     */
    private suspend fun recoverMove(
        row: QuarantineEntity,
        answered: Boolean,
    ): Boolean {
        // Somebody may be writing the original right now: it is not opened, and the row waits.
        if (!mayLookAt(row)) return false
        return settleBy(row, originalOf(row), answered)
    }

    /** [recoverMove] of a row whose [original] was just looked at. Only one that is in its place is ever deleted. */
    @Suppress("ReturnCount") // Each state of the files found settles the row at once.
    private suspend fun settleBy(
        row: QuarantineEntity,
        original: Original?,
        answered: Boolean,
    ): Boolean {
        val q = stored(row)
        if (gone(q)) return if (original?.whole == true) undoMove(row, answered) else withoutStored(row, original)
        // Only beside a copy that is seen there: in any doubt, the part may be all that is left.
        if (fs.identity(q) != null) fs.delete(partOf(row))
        if (original != null && !original.left && !original.inPlace) return false
        val copyHash = fs.hash(q)
        return when {
            // Nobody can tell whether the copy is good: with the original read whole it is not needed.
            copyHash == null && original?.inPlace != true -> {
                false
            }

            original == null || original.left -> {
                if (row.origin == QuarantineOrigin.PICKED) tellOriginal(row)
                holdEnded(row)
            }

            sameHash(copyHash, row.sha256) -> {
                finishMove(row, original, answered)
            }

            else -> {
                undoMove(row, answered)
            }
        }
    }

    /** [recoverMove] of a row with no `.q`, whose [original] was not read whole in its place. */
    private suspend fun withoutStored(
        row: QuarantineEntity,
        original: Original?,
    ): Boolean =
        when (onlyPart(row, original)) {
            OnlyPart.UNKNOWN -> {
                false
            }

            OnlyPart.THE_COPY -> {
                fs.rename(partOf(row), stored(row))
                holdEnded(row)
            }

            OnlyPart.NONE -> {
                fs.delete(partOf(row))
                // Nothing is held: notices that cannot be read or written never keep the row for ever.
                if (row.origin == QuarantineOrigin.PICKED) {
                    quietly("quarantine: notice not withdrawn") { withdrawOriginal(row) }
                }
                dao.delete(row.id)
                true
            }
        }

    private fun partOf(row: QuarantineEntity) = File(dir, row.id + PART)

    /** Whether the original of [row] may be looked at now; a picked file's is never looked at here. */
    private fun mayLookAt(row: QuarantineEntity): Boolean {
        val dir = row.originalDir?.takeIf { row.origin == QuarantineOrigin.PATH } ?: return true
        return mayLook(File(dir, row.originalName).path)
    }

    /** What the `.part` of a move whose `.q` is not there is, once the original was looked at. */
    private enum class OnlyPart { NONE, THE_COPY, UNKNOWN }

    /**
     * A part is all that is left of the file when the [original] is known to be gone, whether its bytes are the
     * analysed ones or not: nobody can tell one that was cut from a whole one with a byte damaged. While that is not
     * known, or the part cannot be read, it stays. An empty one is nothing, and the original of a picked file is never
     * deleted before its copy is held.
     */
    private fun onlyPart(
        row: QuarantineEntity,
        original: Original?,
    ): OnlyPart {
        val part = partOf(row)
        if (original == null || gone(part)) return OnlyPart.NONE
        return when {
            fs.hash(part) == null -> OnlyPart.UNKNOWN
            isEmpty(part) -> OnlyPart.NONE
            original.left -> OnlyPart.THE_COPY
            else -> OnlyPart.UNKNOWN
        }
    }

    private fun isEmpty(part: File) = sameHash(fs.hash(part), EMPTY_SHA256)

    private suspend fun hold(row: QuarantineEntity): Boolean {
        dao.upsert(row.copy(state = QuarantineState.HELD))
        return true
    }

    /**
     * [hold] of a move whose original is known to have gone: what its path's result said of those bytes (that they
     * could not be moved, perhaps) is over, and with it goes its alert ([onMoveEnded]).
     */
    private suspend fun holdEnded(row: QuarantineEntity): Boolean {
        hold(row)
        val path = row.originalDir?.let { File(it, row.originalName).path } ?: return true
        if (sameHash(results.get(path)?.sha256, row.sha256)) {
            results.delete(listOf(path))
            onMoveEnded()
        }
        return true
    }

    /**
     * Undoes the move of [row], whose original has just been seen in its place. Its copy goes, then that is told (not
     * if the caller answers it now), then the row goes: a notice that cannot be stored throws, and the row stays for
     * the next recovery, which looks at the file again.
     */
    private suspend fun undoMove(
        row: QuarantineEntity,
        answered: Boolean,
    ): Boolean {
        quietly("quarantine: copy not deleted") { fs.delete(stored(row)) }
        if (!answered) {
            val original = File(row.originalDir.orEmpty(), row.originalName)
            notices.tell(NoticeKind.STILL_IN_PLACE, row.originalName, original.path)
        }
        abandon(row, MoveResult.Changed)
        return true
    }

    /**
     * What is at the path of a move: its identity when it was looked at, whether the analysed bytes were read there
     * then ([whole]), and whether they are known not to be there any more ([left]). Neither: not known.
     */
    private class Original(
        val file: File,
        val seen: FileIdentity?,
        val whole: Boolean,
        val left: Boolean,
    ) {
        /** Seen there, with its bytes. */
        val inPlace get() = whole && seen != null
    }

    private fun originalOf(row: QuarantineEntity): Original? {
        val dir = row.originalDir?.takeIf { row.origin == QuarantineOrigin.PATH } ?: return null
        val file = File(dir, row.originalName)
        val seen = fs.identity(file)
        val hash = fs.hash(file)
        val whole = sameHash(hash, row.sha256)
        // Another identity is not another file: only other bytes are.
        val left = if (hash != null) !whole else seen == null && goneFromVolume(file)
        return Original(file, seen, whole, left)
    }

    /**
     * Step 3 after a restart: the original goes, then `HELD`. One written since it was seen, before its hash was read,
     * is not the analysed file any more: it stays. So does one whose copy the app's own storage does not confirm: the
     * row waits. If the delete does not say that it deleted, the path is looked at
     * again: the bytes are there ⇒ the move is undone, as it would be live; they are known not to be ⇒ `HELD`; not
     * known, or the file could not be seen right before its delete ⇒ false, and the row waits.
     */
    @Suppress("ReturnCount") // Not confirmed, done, or looked at again.
    private suspend fun finishMove(
        row: QuarantineEntity,
        original: Original,
        answered: Boolean,
    ): Boolean {
        // The process may have died before the copy's name was on the disk.
        if (fs.names(dir) == null) return false
        val now = fs.identity(original.file)
        if (now == original.seen && deleted(original.file)) return holdEnded(row)
        val after = originalOf(row)
        return when {
            after == null || after.left -> holdEnded(row)
            now != null && after.inPlace -> undoMove(row, answered)
            else -> false
        }
    }

    /** Whether the delete of [original] said that it deleted it. */
    private fun deleted(original: File): Boolean =
        try {
            fs.delete(original)
        } catch (e: IOException) {
            safeLog("quarantine: original not deleted at start-up", e)
            false
        }

    /**
     * A `RESTORING` row with no operation in flight: never finished, and its file never touched, whatever it holds
     * (nobody can tell a copy that was cut from what the user wrote). `HELD` again, and told ([giveUp]). Without a
     * target it is a «Guardar como», whose document is `SaveAsRestore`'s to tell.
     */
    private suspend fun recoverRestore(row: QuarantineEntity): Boolean {
        giveUp(row)
        return true
    }

    /**
     * A `DELETING` row: the user confirmed a delete, or a restore committed (its [QuarantineEntity.restoreTarget] is
     * set, and is finished by [completeRestored] without touching it); the copy and then the row go.
     */
    private suspend fun recoverDelete(row: QuarantineEntity): Boolean {
        val target = row.restoreTarget
        if (target != null) {
            askToIndex(File(target))
            completeRestored(row, File(target), verified = false)
            return true
        }
        fs.delete(stored(row))
        dao.delete(row.id)
        return true
    }

    /**
     * Every `<x>.part` of [dir] that no operation needs. One without a row is never the only copy: an original goes
     * only after its `.q`. One whose row is held is ([settlePart]) if a power cut undid the name that its copy had.
     */
    private suspend fun settleParts(): Int {
        val parts = dir.listFiles().orEmpty().filter { it.name.endsWith(PART) }
        return parts.count { f ->
            contained("part") {
                val row = dao.get(f.name.removeSuffix(PART))
                if (row == null) fs.delete(f) else settlePart(row, f)
            }
        }
    }

    /**
     * The [part] of a file that is held: if the copy is not there it is all that is left of the file, so it gets its
     * name back, and it goes if it is empty or if the copy is good. In any other doubt it stays.
     */
    private fun settlePart(
        row: QuarantineEntity,
        part: File,
    ): Boolean {
        val q = stored(row)
        val held = row.state == QuarantineState.HELD && fs.hash(part) != null
        return when {
            !held -> {
                false
            }

            isEmpty(part) || sameHash(fs.hash(q), row.sha256) -> {
                fs.delete(part)
            }

            fs.missing(q) -> {
                fs.rename(part, q)
                true
            }

            else -> {
                false
            }
        }
    }

    // --- Helpers ---

    private fun stored(row: QuarantineEntity) = File(dir, row.storedName)

    private fun kept(why: String) = RestoreResult.Kept(why)

    private fun sameHash(
        a: String?,
        b: String,
    ) = a != null && a.equals(b, ignoreCase = true)

    /** Runs [block] for one row of [recover]; a failure leaves the row for the next start. */
    @Suppress("TooGenericExceptionCaught") // One row that cannot be settled must not stop the others.
    private inline fun contained(
        what: String,
        block: () -> Boolean,
    ): Boolean =
        try {
            block()
        } catch (e: Exception) {
            safeLog("quarantine: recovery of a $what row postponed", e)
            false
        }

    private inline fun quietly(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: IOException) {
            safeLog(what, e)
        }
    }

    internal companion object {
        /** The most threads ever writing into «Guardar como» documents, abandoned writes included. */
        const val FOREIGN_THREADS = 2

        /** The most a «Guardar como» document's provider may take to be written and read back. */
        const val SAVE_BUDGET_MS = 300_000L

        /** The states of an operation that did not end, or has not yet. */
        val PENDING = listOf(QuarantineState.MOVING, QuarantineState.RESTORING, QuarantineState.DELETING)

        /** The hash of no bytes at all. */
        private const val EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        const val STORED = ".q"
        const val PART = ".part"

        /** Free space a move leaves beyond the file itself. */
        const val SPACE_MARGIN = 16L * 1024 * 1024

        /** The last «(restaurado n)» tried. */
        const val MAX_RESTORE_N = 999

        /** How many times what follows a commit is tried in line before it is left to the next start. */
        const val COMMIT_ATTEMPTS = 2

        /** The `FileAlertKind` (Task 17) names a restored file's row is marked with, so it never alerts [S10]. */
        const val RESTORED_MATCH_MARK = "NOT_MOVED"

        /** What the user is told when a move fails; a failure EgtKorin cannot name names no cause (review I2). */
        fun moveFailureOf(f: FsFailure): MoveFailure =
            when (f) {
                FsFailure.NO_SPACE -> MoveFailure.NO_SPACE
                FsFailure.READ_ONLY -> MoveFailure.SD_READ_ONLY
                FsFailure.NO_PERMISSION -> MoveFailure.NO_PERMISSION
                FsFailure.OTHER -> MoveFailure.OTHER
            }

        fun moveFailureOf(e: IOException): MoveFailure {
            val failure = (e as? QuarantineFsException)?.failure ?: FsFailure.OTHER
            return moveFailureOf(failure)
        }

        fun keptReasonOf(e: IOException): String =
            when ((e as? QuarantineFsException)?.failure) {
                FsFailure.NO_PERMISSION -> RestoreResult.Kept.NO_PERMISSION
                FsFailure.READ_ONLY -> RestoreResult.Kept.FOLDER_UNAVAILABLE
                else -> RestoreResult.Kept.OTHER
            }
    }
}

/** The «Guardar como» document has content, or its size is unknown: it is not written into. */
internal class DocumentNotEmpty : Exception("document not empty")

/**
 * Writes [from] into [document] and returns its hash read back, only if the provider gives the document's size as 0
 * (audit DNH-M3; Invariant #1: an unknown size is not «empty»): else [DocumentNotEmpty], never opened for writing.
 * [write] is told right before the open and once the document is open (if it throws, nothing is written), and when the
 * write ended.
 */
private fun QuarantineFs.writeIntoEmpty(
    document: Uri,
    from: File,
    signal: CancellationSignal,
    write: DocumentWrite,
): String? {
    if (documentSize(document, signal) != 0L) throw DocumentNotEmpty()
    signal.throwIfCanceled()
    write.opening()
    var whole = false
    try {
        writeDocument(document, from, signal, write::opened)
        whole = true
    } finally {
        write.closed(whole, signal)
    }
    return hashDocument(document, signal)
}
