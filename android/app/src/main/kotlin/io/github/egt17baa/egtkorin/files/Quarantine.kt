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
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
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
    private val clock: () -> Long,
    private val ids: () -> String,
    private val restoredSuffix: () -> String,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** Where «Guardar como» writes into the user's document: another app's provider, never under [lock]. */
    private val foreign: BoundedCalls = BoundedCalls(FOREIGN_THREADS, "egtkorin-save-as"),
    private val saveBudgetMs: Long = SAVE_BUDGET_MS,
    /** Told the path of each committed restore: the file scan queue reads it once (decisions-7 §16.1 point 3). */
    private val onRestored: (String) -> Unit = {},
) {
    private val lock = Mutex()

    /** Picked rows being written into a «Guardar como» document by this process (`RESTORING`); guarded by [lock]. */
    private val savingAs = mutableSetOf<String>()

    /** Whether the start-up recovery ran in this process ([recover], or the first [move]); guarded by [lock]. */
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
     * Any failure before the original goes deletes the copy and the row and leaves the file where it was.
     *
     * A picked document is never read nor deleted here (review of Task 24, I1: nothing under [lock] may wait for
     * another app's provider): [file] must be its private copy ([OpenedFile.temp], made by [ProviderGate.stage]), and
     * the caller asks its provider to delete it once this returns [MoveResult.Moved]. Without a private copy it is
     * [MoveFailure.OTHER], untouched.
     */
    @Suppress("TooGenericExceptionCaught") // Settled in line, then rethrown if still pending (review I3).
    suspend fun move(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult =
        guardedOperation {
            // A dead process's `MOVING` row of this same file is settled first (Task 16 m6): never two `HELD` rows.
            if (!recovered) recoverLocked()
            val id = ids()
            try {
                moveLocked(id, file, source, sha256, reason, findings)
            } catch (e: Exception) {
                settled(e) { settleMove(id) }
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
     * row are deleted.
     */
    @Suppress("TooGenericExceptionCaught") // Settled in line, then rethrown if still pending (review I3).
    suspend fun restore(id: String): RestoreResult =
        guardedOperation {
            try {
                restoreLocked(id)
            } catch (e: Exception) {
                settled(e) { settleRestore(id) }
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
     * `DELETING` (committed) only if the document read back whole, else back to `HELD`. A process that dies in (2)
     * leaves a `RESTORING` row without a target, which the start-up recovery returns to `HELD`: the copy stays, and
     * the «Guardar como» journal deletes (or reports) the partial document.
     *
     * The document may be one that already exists (the picker can return a file the user chose to overwrite; audit
     * DNH-M3): it is written into only if its provider gives its size as 0, else the result is
     * [RestoreResult.Kept.DOCUMENT_NOT_EMPTY] and it is never opened for writing. [write] is told right before it
     * is opened for writing and once it is open (on [foreign]'s thread); if it throws, nothing is written.
     *
     * The caller deletes the document **only** if it was open for writing ([DocumentWrite.opened]) and the result
     * is [RestoreResult.Kept] or [RestoreResult.NeedsSaveAs]; never on [RestoreResult.Restored] and never on an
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
                    settled(e) { commitSaveAs(claimed.row, written) }
                } finally {
                    savingAs -= id
                }
            }
        }

    /**
     * Deletes the held file [id] for good: call only after the user confirmed (spec §5.6, «Borrar»). Row `DELETING`,
     * then the copy, then the row. False if [id] is not a held file or its copy could not be deleted (then it stays
     * held).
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

    /**
     * Finishes the «Guardar como» restore of the held picked file [id] that did not commit, although its document holds
     * the file whole ([SaveAsRestore] has just compared them): the copy goes. False, and nothing changes, if it is not
     * held (any more) or its copy no longer has its hash.
     */
    suspend fun finishSaved(id: String): Boolean =
        guardedOperation {
            val row = dao.get(id)?.takeIf { it.state == QuarantineState.HELD }
            if (row == null || !sameHash(fs.hash(stored(row)), row.sha256)) return@guardedOperation false
            dao.upsert(row.copy(state = QuarantineState.DELETING))
            afterCommit { recoverDelete(row) }
            true
        }

    /** Where [row]'s file is kept: only to be read. */
    fun storedFile(row: QuarantineEntity): File = stored(row)

    /**
     * How many rows are left half way: not `HELD`, with no operation in flight. It waits for the one that holds [lock],
     * and does not count a «Guardar como» still writing its document.
     */
    suspend fun unfinished(): Int = guardedOperation { dao.inState(PENDING).count { it.id !in savingAs } }

    /** The row of [id], or null: for the alert of a file the queue just moved (Task 16). */
    suspend fun row(id: String): QuarantineEntity? = withContext(dispatcher) { dao.get(id) }

    /**
     * The targets of restores not finished yet (`RESTORING`, `DELETING`): files the user is getting back. The queue
     * never scans them (Task 15 M-e: if the restore could not record the file as restored, a watcher's event must not
     * move it back to quarantine before the next start finishes the restore). A read only, on the caller's context
     * (the queue's; Room's suspending queries leave the caller's thread), without [lock].
     */
    suspend fun restoreTargets(): Set<String> =
        dao
            .inState(listOf(QuarantineState.RESTORING, QuarantineState.DELETING))
            .mapNotNull { it.restoreTarget }
            .toSet()

    /** Records [kind] (null: nothing) as posted for [id]'s row; no other column changes (spec §5.2 point 3). */
    suspend fun markAlerted(
        id: String,
        kind: String?,
    ) = withContext(dispatcher) { dao.setAlerted(id, kind) }

    /**
     * Finishes or undoes every `MOVING`, `RESTORING` and `DELETING` row (spec §5.6) and deletes every `.part` without a
     * `MOVING` row: at start-up, and each time the quarantine is opened (a process may live for days). Returns how many
     * rows and files it settled. A row that cannot be settled now is left for the next time. Never an operation in
     * flight: each one holds [lock], but for a «Guardar como» writing its document, whose row is in [savingAs]. The
     * first [move] of a process runs it too if it has not run yet (Task 16 m6: a pass that moves a file before the
     * start-up recovery would leave two `HELD` rows for it). With nothing pending it is one query and one folder read.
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
        dao.get(id)?.takeIf { it.state == QuarantineState.MOVING }?.let { recoverMove(it) }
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
                QuarantineState.RESTORING -> recoverRestore(before)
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
            if (fs.freeBytes(dir) < size.coerceAtLeast(0) + SPACE_MARGIN) {
                return abandon(row, MoveResult.NotMoved(MoveFailure.NO_SPACE))
            }
            copied = fs.copyToPart(file.pfd, part)
            fs.sync(part)
            val copyHash = fs.hash(part) ?: throw QuarantineFsException(FsFailure.OTHER, "copy unreadable")
            if (!copyHash.equals(sha256, ignoreCase = true)) return abandon(row, MoveResult.Changed)
            fs.rename(part, q)
        } catch (e: IOException) {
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
     * file whose times alone change (a `setLastModified` loop) would otherwise never be moved.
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
            // False: someone else deleted it in between; the copy is then the only one, which is what a move leaves.
            fs.delete(path)
            null
        } catch (e: IOException) {
            MoveResult.NotMoved(moveFailureOf(e))
        }
    }

    /**
     * Whether [path] is still the opened file (device, inode and size of [opened], as [now] says) with the analysed
     * bytes [sha256], read again from the path: only its times changed. Not the same file, or not readable ⇒ false.
     */
    private fun sameBytes(
        opened: FileIdentity,
        now: FileIdentity?,
        path: File,
        sha256: String,
    ): Boolean {
        val sameFile = now != null && now.dev == opened.dev && now.ino == opened.ino && now.size == opened.size
        return sameFile && fs.hash(path)?.equals(sha256, ignoreCase = true) == true
    }

    /**
     * Undoes a move whose original is still in its place: the part, the copy, then the row. A copy that cannot be
     * deleted stays as a file without a row (never the only copy: the original was not deleted); the row goes all the
     * same, or the next start would finish a move the user was told did not happen.
     */
    private suspend fun abandon(
        row: QuarantineEntity,
        result: MoveResult,
    ): MoveResult {
        quietly("quarantine: part not deleted") { fs.delete(File(dir, row.id + PART)) }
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
     * finished an earlier restore of it, this throws: «not restored» would be false, or not known.
     */
    private suspend fun settledRow(id: String): QuarantineEntity? {
        val before = dao.get(id)
        if (before?.state in PENDING) recoverLocked()
        val row = dao.get(id)
        check(row == null || row.state == QuarantineState.HELD) { "row still ${row?.state}" }
        check(row != null || before?.restoreTarget == null) { "an earlier restore has just ended" }
        return row
    }

    /** Copies the held file into [out], the file just created at [target], and finishes the restore. */
    @Suppress("ReturnCount") // One early exit per check that undoes the restore.
    private suspend fun fill(
        restoring: QuarantineEntity,
        target: File,
        out: OutputStream,
    ): RestoreResult {
        val owned: QuarantineEntity
        try {
            val created = fs.identity(target)
            if (created == null) {
                // Without its identity the file could never be told apart from another one: it stays, empty [S8].
                backToHeld(restoring)
                return kept(RestoreResult.Kept.OTHER)
            }
            owned = restoring.copy(restoreDev = created.dev, restoreIno = created.ino)
            claimTarget(owned, target, created) // [S8] before the first byte
            out.use { o -> FileInputStream(stored(owned)).use { it.copyTo(o) } }
            fs.sync(target)
        } catch (e: IOException) {
            val row = dao.get(restoring.id)
            if (row != null && settleTarget(row, target)) return RestoreResult.Restored(target.path)
            return kept(keptReasonOf(e))
        } finally {
            quietly("quarantine: restore target not closed") { out.close() }
        }
        if (!sameHash(fs.hash(target), owned.sha256)) {
            settleTarget(owned, target)
            return kept(RestoreResult.Kept.HASH_MISMATCH)
        }
        finishRestore(owned, target)
        return RestoreResult.Restored(target.path)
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
     * Commits the restore of [row] to [target], whose hash was just checked: the row turns `DELETING` with its target
     * (review I1: from here on nothing ever touches [target], whatever the user does with it), then [completeRestored].
     */
    private suspend fun finishRestore(
        row: QuarantineEntity,
        target: File,
    ) {
        val committed = row.copy(state = QuarantineState.DELETING)
        dao.upsert(committed)
        // Committed (re-review N1): what is left never turns the restore into an exception; the next start finishes it.
        afterCommit { completeRestored(committed, target, verified = true) }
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
        // Decisions-7 §16.1, re-review m-A: the read is asked for once the restore is done (no longer a restore
        // target, which the queue skips); the row alone carries the need if this offer is lost.
        onRestored(target.path)
    }

    /**
     * The result row of a restored path [S10], with only what the restore knows (decisions-7 §16.1): the hash, the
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
        return FileScanResultEntity(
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
            alertedKind = if (match) RESTORED_MATCH_MARK else RESTORED_RISK_MARK,
        )
    }

    /**
     * Ends a restore that did not commit, by what [target] holds now, never by who created it alone: the held copy
     * whole ⇒ the restore is finished (true); a copy of it cut half way ⇒ deleted, and `HELD`; anything else, or not
     * readable ⇒ it may be what the person wrote: it stays, and `HELD`, so both are kept. A file that is not the one
     * this restore created (its stored device and inode [S8]) is never touched.
     */
    private suspend fun settleTarget(
        row: QuarantineEntity,
        target: File,
    ): Boolean {
        val seen = fs.identity(target)
        val ours = row.restoreDev != null && seen?.dev == row.restoreDev && seen.ino == row.restoreIno
        val likeness = if (ours) likenessOf(row, target) else Likeness.OTHER
        // Read again right before anything is done with it: a write by any app since the look keeps the file.
        val asSeen = ours && fs.identity(target) == seen
        if (asSeen && likeness == Likeness.WHOLE && synced(target)) {
            finishRestore(row, target)
            return true
        }
        if (asSeen && likeness == Likeness.BEGINNING) {
            quietly("quarantine: partial restore not deleted") { fs.delete(target) }
        }
        backToHeld(row)
        return false
    }

    /** What [target] holds beside [row]'s file. A held copy that no longer hashes makes nothing whole. */
    private fun likenessOf(
        row: QuarantineEntity,
        target: File,
    ): Likeness {
        if (sameHash(fs.hash(target), row.sha256)) return Likeness.WHOLE
        return fs.compare(target, stored(row)).takeIf { it != Likeness.WHOLE } ?: Likeness.OTHER
    }

    /** Whether [target]'s bytes are on the disk: the held copy never goes before them. */
    private fun synced(target: File): Boolean =
        try {
            fs.sync(target)
            true
        } catch (e: IOException) {
            safeLog("quarantine: restored file not synced", e)
            false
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
        return if (sameHash(readBack, row.sha256)) null else RestoreResult.Kept.HASH_MISMATCH
    }

    /**
     * Step 3 of [restoreTo], under [lock]: committed if [keptWhy] is null, else the row is `HELD` again. Run again
     * after a write that threw: a document that read back whole is never given up for it.
     */
    private suspend fun commitSaveAs(
        claimed: QuarantineEntity,
        keptWhy: String?,
    ): RestoreResult {
        val row = checkNotNull(dao.get(claimed.id)) { "a claimed row is gone" }
        if (keptWhy != null) {
            backToHeld(row)
            return kept(keptWhy)
        }
        dao.upsert(row.copy(state = QuarantineState.DELETING))
        // Committed (re-review N1): nothing below may turn this into an exception. A copy or row that cannot go now
        // stays DELETING, and the next start finishes it; the document is saved.
        afterCommit { recoverDelete(row) }
        return RestoreResult.Restored("")
    }

    // --- Deleting ---

    @Suppress("ReturnCount") // A row that is not held, or a copy that stays, ends it.
    private suspend fun deleteLocked(id: String): Boolean {
        val row = dao.get(id)?.takeIf { it.state == QuarantineState.HELD } ?: return false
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
        var settled = 0
        for (row in dao.inState(listOf(QuarantineState.MOVING))) {
            if (contained("move") { recoverMove(row) }) settled++
        }
        // A «Guardar como» of this process still writing its document is not a dead process's restore.
        for (row in dao.inState(listOf(QuarantineState.RESTORING)).filter { it.id !in savingAs }) {
            if (contained("restore") { recoverRestore(row) }) settled++
        }
        for (row in dao.inState(listOf(QuarantineState.DELETING))) {
            if (contained("delete") { recoverDelete(row) }) settled++
        }
        // Only a recovery that ran to its end counts: one that threw is run again by the next move.
        return (settled + deleteOrphanParts()).also { recovered = true }
    }

    /**
     * A `MOVING` row (spec §5.6, «Al arrancar»): no copy ⇒ the row goes (the original was never touched); a whole copy
     * and the original still there with the analysed hash ⇒ step 3 is finished; a whole copy and no original (or
     * another file at its path) ⇒ `HELD`. A picked file with a copy ⇒ `HELD`. A copy that no longer hashes goes only
     * when the original is there whole; otherwise it is kept `HELD` (restoring it then says `hash_mismatch`): it may be
     * the only bytes left. Anything unreadable now waits for the next start.
     */
    @Suppress("ReturnCount") // Each state of the files found settles the row at once.
    private suspend fun recoverMove(row: QuarantineEntity): Boolean {
        fs.delete(File(dir, row.id + PART))
        val q = stored(row)
        val copyHash = fs.hash(q)
        if (copyHash == null) {
            // Unreadable is not gone, and neither is a file that cannot even be asked for.
            if (fs.identity(q) != null || dir.list()?.contains(q.name) != false) return false
            dao.delete(row.id)
            return true
        }
        val copyWhole = sameHash(copyHash, row.sha256)
        val original = originalOf(row)
        if (original?.unread == true) return false
        when {
            original == null || !sameHash(original.hash, row.sha256) -> {
                dao.upsert(row.copy(state = QuarantineState.HELD))
            }

            copyWhole -> {
                finishMove(row, original)
            }

            else -> {
                abandon(row, MoveResult.Changed)
            }
        }
        return true
    }

    /** What is at the path of a move: its identity when it was looked at, and its hash then (null: not read). */
    private class Original(
        val file: File,
        val seen: FileIdentity?,
        val hash: String?,
    ) {
        /** Something is there and only half known. */
        val unread get() = (seen == null) != (hash == null)
    }

    private fun originalOf(row: QuarantineEntity): Original? {
        val dir = row.originalDir?.takeIf { row.origin == QuarantineOrigin.PATH } ?: return null
        val file = File(dir, row.originalName)
        return Original(file, fs.identity(file), fs.hash(file))
    }

    /**
     * Step 3 after a restart: the original goes, then `HELD`; if it cannot, the move is undone as it would be live. One
     * written since it was seen, before its hash was read, is not the analysed file any more: it stays.
     */
    private suspend fun finishMove(
        row: QuarantineEntity,
        original: Original,
    ) {
        try {
            if (fs.identity(original.file) == original.seen) fs.delete(original.file)
        } catch (e: IOException) {
            safeLog("quarantine: original not deleted at start-up", e)
            abandon(row, MoveResult.NotMoved(moveFailureOf(e)))
            return
        }
        dao.upsert(row.copy(state = QuarantineState.HELD))
    }

    /**
     * A `RESTORING` row [S8]: [settleTarget] looks at what its target holds; without a target (a «Guardar como», whose
     * document is `SaveAsRestore`'s to look at) the row goes back to `HELD`.
     */
    private suspend fun recoverRestore(row: QuarantineEntity): Boolean {
        val target = row.restoreTarget?.let(::File)
        if (target == null) backToHeld(row) else settleTarget(row, target)
        return true
    }

    /**
     * A `DELETING` row: the user confirmed a delete, or a restore committed (its [QuarantineEntity.restoreTarget] is
     * set, and is finished by [completeRestored] without touching it); the copy and then the row go.
     */
    private suspend fun recoverDelete(row: QuarantineEntity): Boolean {
        val target = row.restoreTarget
        if (target != null) {
            completeRestored(row, File(target), verified = false)
            return true
        }
        fs.delete(stored(row))
        dao.delete(row.id)
        return true
    }

    /** Every `<x>.part` of [dir] without a `MOVING` row: never the only copy (an original goes only after a `.q`). */
    private suspend fun deleteOrphanParts(): Int {
        val moving = dao.inState(listOf(QuarantineState.MOVING)).map { it.id }.toSet()
        val parts = dir.listFiles().orEmpty().filter { it.name.endsWith(PART) }
        return parts.count { f ->
            f.name.removeSuffix(PART) !in moving && contained("orphan part") { fs.delete(f) }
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
        const val RESTORED_RISK_MARK = "RISK"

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
private class DocumentNotEmpty : Exception("document not empty")

/**
 * Writes [from] into [document] and returns its hash read back, only if the provider gives the document's size as 0
 * (audit DNH-M3; Invariant #1: an unknown size is not «empty»): else [DocumentNotEmpty], never opened for writing.
 * [write] is told right before the open and once the document is open; if it throws, nothing is written.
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
    writeDocument(document, from, signal, write::opened)
    return hashDocument(document, signal)
}
