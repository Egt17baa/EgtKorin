// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.files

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
    /** In quarantine as row [id]; the original is gone (a picked document may remain, spec Plan 5b §5.6). */
    data class Moved(
        val id: String,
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

            /** Not a held file (gone, or busy), or [Quarantine.restoreTo] was asked for a file with a folder. */
            const val NOT_HELD = "not_held"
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
 * and [recover] finishes or undoes it at start-up, so a process that dies at any step never loses a file, never leaves
 * two copies of a moved path, and never overwrites one.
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
@Suppress("LongParameterList", "TooManyFunctions") // The brief's constructor; one function per step of §5.6.
class Quarantine(
    private val dir: File,
    private val dao: QuarantineDao,
    private val restored: RestoredFileDao,
    private val fs: QuarantineFs,
    private val results: FileScanDao,
    private val analyzerVersion: () -> Int,
    private val hashesListAt: () -> Long?,
    private val sharedRoots: () -> List<File>,
    private val clock: () -> Long,
    private val ids: () -> String,
    private val restoredSuffix: () -> String,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val lock = Mutex()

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
     * `<id>.q`; then the original goes: a path only if it still names the opened file (if not, [MoveResult.Changed]),
     * a picked document through its provider (refused: [MoveFailure.PROVIDER_REFUSED_DELETE]); row `HELD`. Any
     * failure before the original goes deletes the copy and the row and leaves the file where it was.
     */
    suspend fun move(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult = withContext(dispatcher) { lock.withLock { moveLocked(file, source, sha256, reason, findings) } }

    /**
     * Restores the held file [id] to its folder (confirmed by the user beforehand): [RestoreResult.NeedsSaveAs] for a
     * picked file. The copy must still have its hash; the folder must be inside shared storage and is created again
     * if it is gone (if it cannot be, the file stays: [RestoreResult.Kept]); the name is the first free one of
     * [RestoreNames.candidate] (0 to 999), created exclusively. The row is `RESTORING` with the target before the file
     * is created and with the created file's identity before the first byte is copied [S8]. Then the restored file's
     * hash is checked, its path is recorded in `restored_files` and its result row written [S10], and the copy and the
     * row are deleted.
     */
    suspend fun restore(id: String): RestoreResult = withContext(dispatcher) { lock.withLock { restoreLocked(id) } }

    /**
     * Restores the held picked file [id] into [out], a document the user created with «Guardar como»
     * (`ACTION_CREATE_DOCUMENT`); the caller closes [out], and deletes that document if this does not return
     * [RestoreResult.Restored]. Not recorded in `restored_files` and no result row: it has no path EgtKorin knows (spec
     * §5.6, §5.8).
     */
    suspend fun restoreTo(
        id: String,
        out: OutputStream,
    ): RestoreResult = withContext(dispatcher) { lock.withLock { restoreToLocked(id, out) } }

    /**
     * Deletes the held file [id] for good: call only after the user confirmed (spec §5.6, «Borrar»). Row `DELETING`,
     * then the copy, then the row. False if [id] is not a held file or its copy could not be deleted (then it stays
     * held).
     */
    suspend fun delete(id: String): Boolean = withContext(dispatcher) { lock.withLock { deleteLocked(id) } }

    /**
     * At start-up, in the app's process: finishes or undoes every `MOVING`, `RESTORING` and `DELETING` row (spec §5.6)
     * and deletes every `.part` without a `MOVING` row. Returns how many rows and files it settled. A row whose files
     * cannot be read now is left for the next start.
     */
    suspend fun recover(): Int = withContext(dispatcher) { lock.withLock { recoverLocked() } }

    // --- Moving ---

    @Suppress("ReturnCount") // One early exit per step of §5.6 that ends the move.
    private suspend fun moveLocked(
        file: OpenedFile,
        source: FileSource,
        sha256: String,
        reason: QuarantineReason,
        findings: List<FileFinding>,
    ): MoveResult {
        val id = ids()
        val part = File(dir, id + PART)
        val q = File(dir, id + STORED)
        val size = file.identity?.size ?: file.pfd.statSize
        if (!fs.mkdirs(dir)) return MoveResult.NotMoved(moveFailureOf(FsFailure.OTHER))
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
        // `<id>.q` holds the analysed bytes and the original is still in its place: now the original goes.
        val refused =
            when (source) {
                is FileSource.Path -> releasePath(file, source.file)
                is FileSource.Picked -> releasePicked(source)
            }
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

    /** Deletes [path] if it still names [file], unchanged; null when it did, or why not. */
    @Suppress("ReturnCount") // Each check that keeps the original ends it.
    private fun releasePath(
        file: OpenedFile,
        path: File,
    ): MoveResult? {
        val opened = file.identity ?: return MoveResult.Changed
        if (fs.identity(path) != opened) return MoveResult.Changed
        return try {
            // False: someone else deleted it in between; the copy is then the only one, which is what a move leaves.
            fs.delete(path)
            null
        } catch (e: IOException) {
            MoveResult.NotMoved(moveFailureOf(e))
        }
    }

    private fun releasePicked(source: FileSource.Picked): MoveResult? =
        if (fs.deleteDocument(source.uri)) null else MoveResult.NotMoved(MoveFailure.PROVIDER_REFUSED_DELETE)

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
        val row = dao.get(id)?.takeIf { it.state == QuarantineState.HELD } ?: return kept(RestoreResult.Kept.NOT_HELD)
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

    /** Copies the held file into [out], the file just created at [target], and finishes the restore. */
    @Suppress("ReturnCount") // One early exit per check that undoes the restore.
    private suspend fun fill(
        restoring: QuarantineEntity,
        target: File,
        out: OutputStream,
    ): RestoreResult {
        val created = fs.identity(target)
        if (created == null) {
            // Without its identity the file could never be told apart from another one: it stays, empty [S8].
            quietly("quarantine: restore target not closed") { out.close() }
            backToHeld(restoring)
            return kept(RestoreResult.Kept.FOLDER_UNAVAILABLE)
        }
        val owned = restoring.copy(restoreDev = created.dev, restoreIno = created.ino)
        dao.upsert(owned) // [S8] before the first byte
        try {
            out.use { o -> FileInputStream(stored(owned)).use { it.copyTo(o) } }
            fs.sync(target)
        } catch (e: IOException) {
            undoRestore(owned, target)
            return kept(keptReasonOf(e))
        }
        if (!sameHash(fs.hash(target), owned.sha256)) {
            undoRestore(owned, target)
            return kept(RestoreResult.Kept.HASH_MISMATCH)
        }
        finishRestore(owned, target)
        return RestoreResult.Restored(target.path)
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

    /** Writes what the restore of [row] to [target] leaves, then deletes the copy and the row. Idempotent. */
    private suspend fun finishRestore(
        row: QuarantineEntity,
        target: File,
    ) {
        restored.put(RestoredFileEntity(target.path, row.sha256, clock()))
        results.upsert(restoredResult(row, target))
        try {
            fs.delete(stored(row))
        } catch (e: IOException) {
            // The file is back; the row stays RESTORING and the next start finishes it.
            safeLog("quarantine: restored copy not deleted", e)
            return
        }
        dao.delete(row.id)
    }

    /**
     * The result row of a restored path [S10]: the verdict the reason gives, the restored file's stamp, the current
     * analyzer and list, and the mark of the alert it would merit, so nothing is posted for it (Task 17's ledger also
     * skips paths in `restored_files`). `entries = 0`: the queue does not scan it again for a new list.
     */
    private fun restoredResult(
        row: QuarantineEntity,
        target: File,
    ): FileScanResultEntity {
        val stamp = fs.identity(target)
        val match = row.reason == QuarantineReason.KNOWN_MALWARE
        return FileScanResultEntity(
            path = target.path,
            size = stamp?.size ?: row.size,
            mtimeMs = stamp?.mtimeMs ?: 0L,
            sha256 = row.sha256,
            verdict = if (match) FileVerdict.KNOWN_MALWARE else FileVerdict.RISK,
            status = FileStatus.COMPLETE,
            findings = row.findings,
            issues = emptyList(),
            entries = 0,
            analyzerVersion = analyzerVersion(),
            hashesListAtUnix = hashesListAt(),
            scannedAtMs = clock(),
            moveFailure = null,
            alertedKind = if (match) RESTORED_MATCH_MARK else RESTORED_RISK_MARK,
        )
    }

    /** Deletes [target] only if it is the file this restore created (same device and inode [S8]), then `HELD`. */
    private suspend fun undoRestore(
        row: QuarantineEntity,
        target: File,
    ) {
        val now = fs.identity(target)
        val ours = row.restoreDev != null && now != null && now.dev == row.restoreDev && now.ino == row.restoreIno
        if (ours) quietly("quarantine: partial restore not deleted") { fs.delete(target) }
        backToHeld(row)
    }

    private suspend fun backToHeld(row: QuarantineEntity) {
        dao.upsert(row.copy(state = QuarantineState.HELD, restoreTarget = null, restoreDev = null, restoreIno = null))
    }

    @Suppress("ReturnCount") // One early exit per check that keeps the file in the quarantine.
    private suspend fun restoreToLocked(
        id: String,
        out: OutputStream,
    ): RestoreResult {
        val row =
            dao.get(id)?.takeIf {
                it.state == QuarantineState.HELD && (it.origin == QuarantineOrigin.PICKED || it.originalDir == null)
            } ?: return kept(RestoreResult.Kept.NOT_HELD)
        if (!sameHash(fs.hash(stored(row)), row.sha256)) return kept(RestoreResult.Kept.HASH_MISMATCH)
        try {
            FileInputStream(stored(row)).use { it.copyTo(out) }
            out.flush()
        } catch (e: IOException) {
            return kept(keptReasonOf(e))
        }
        // Saved where the user chose: the copy goes as a delete does, which the next start finishes if cut.
        dao.upsert(row.copy(state = QuarantineState.DELETING))
        try {
            fs.delete(stored(row))
        } catch (e: IOException) {
            safeLog("quarantine: saved copy not deleted", e)
            return RestoreResult.Restored("")
        }
        dao.delete(row.id)
        return RestoreResult.Restored("")
    }

    // --- Deleting ---

    @Suppress("ReturnCount") // A row that is not held, or a copy that stays, ends it.
    private suspend fun deleteLocked(id: String): Boolean {
        val row = dao.get(id) ?: return false
        if (row.state != QuarantineState.HELD && row.state != QuarantineState.DELETING) return false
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
        for (row in dao.inState(listOf(QuarantineState.RESTORING))) {
            if (contained("restore") { recoverRestore(row) }) settled++
        }
        for (row in dao.inState(listOf(QuarantineState.DELETING))) {
            if (contained("delete") { recoverDelete(row) }) settled++
        }
        return settled + deleteOrphanParts()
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
            if (fs.identity(q) != null) return false
            dao.delete(row.id)
            return true
        }
        val copyWhole = sameHash(copyHash, row.sha256)
        val original =
            row.originalDir?.takeIf { row.origin == QuarantineOrigin.PATH }?.let { File(it, row.originalName) }
        val originalHash = original?.let { fs.hash(it) }
        if (original != null && originalHash == null && fs.identity(original) != null) return false
        val originalWhole = sameHash(originalHash, row.sha256)
        when {
            original != null && originalWhole && copyWhole -> finishMove(row, original)
            original != null && originalWhole -> abandon(row, MoveResult.Changed)
            else -> dao.upsert(row.copy(state = QuarantineState.HELD))
        }
        return true
    }

    /** Step 3 after a restart: the original goes, then `HELD`; if it cannot, the move is undone as it would be live. */
    private suspend fun finishMove(
        row: QuarantineEntity,
        original: File,
    ) {
        try {
            fs.delete(original)
        } catch (e: IOException) {
            safeLog("quarantine: original not deleted at start-up", e)
            abandon(row, MoveResult.NotMoved(moveFailureOf(e)))
            return
        }
        dao.upsert(row.copy(state = QuarantineState.HELD))
    }

    /**
     * A `RESTORING` row [S8]: a target with the held hash ⇒ the restore is finished; otherwise the target is deleted
     * only if it is the file this restore created (stored identity), and the row goes back to `HELD`. With no stored
     * identity, or another one, nothing is touched.
     */
    private suspend fun recoverRestore(row: QuarantineEntity): Boolean {
        val target = row.restoreTarget?.let(::File)
        if (target != null && sameHash(fs.hash(target), row.sha256)) {
            finishRestore(row, target)
        } else if (target != null) {
            undoRestore(row, target)
        } else {
            backToHeld(row)
        }
        return true
    }

    /** A `DELETING` row: the user confirmed it, so the copy and then the row go. */
    private suspend fun recoverDelete(row: QuarantineEntity): Boolean {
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

    /** Runs [block] for one row of [recover]; an I/O failure leaves the row for the next start. */
    private inline fun contained(
        what: String,
        block: () -> Boolean,
    ): Boolean =
        try {
            block()
        } catch (e: IOException) {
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
        const val STORED = ".q"
        const val PART = ".part"

        /** Free space a move leaves beyond the file itself. */
        const val SPACE_MARGIN = 16L * 1024 * 1024

        /** The last «(restaurado n)» tried. */
        const val MAX_RESTORE_N = 999

        /** The `FileAlertKind` (Task 17) names a restored file's row is marked with, so it never alerts [S10]. */
        const val RESTORED_MATCH_MARK = "NOT_MOVED"
        const val RESTORED_RISK_MARK = "RISK"

        /** What the user is told when a move fails; a failure with no better name is a permission one. */
        fun moveFailureOf(f: FsFailure): MoveFailure =
            when (f) {
                FsFailure.NO_SPACE -> MoveFailure.NO_SPACE
                FsFailure.READ_ONLY -> MoveFailure.SD_READ_ONLY
                FsFailure.NO_PERMISSION, FsFailure.OTHER -> MoveFailure.NO_PERMISSION
            }

        fun moveFailureOf(e: IOException): MoveFailure {
            val failure = (e as? QuarantineFsException)?.failure ?: FsFailure.OTHER
            return moveFailureOf(failure)
        }

        fun keptReasonOf(e: IOException): String =
            when ((e as? QuarantineFsException)?.failure) {
                FsFailure.NO_PERMISSION -> RestoreResult.Kept.NO_PERMISSION
                else -> RestoreResult.Kept.FOLDER_UNAVAILABLE
            }
    }
}
