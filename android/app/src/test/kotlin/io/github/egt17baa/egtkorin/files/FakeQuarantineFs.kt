// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import androidx.sqlite.db.SupportSQLiteQuery
import io.github.egt17baa.egtkorin.data.FileRowGroup
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineDao
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import io.github.egt17baa.egtkorin.data.groupsOf
import io.github.egt17baa.egtkorin.data.rowsIn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import java.io.File
import java.io.FilterOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.FileTime
import java.util.concurrent.TimeUnit

/** Thrown by [Cutter] to stand for the process dying: an `Error`, so the code under test never contains it. */
class Cut(
    step: String,
) : Error("cut after $step")

/**
 * Counts the steps of the quarantine (every [FakeQuarantineFs] call and every write of the fake DAOs) and, when armed
 * with [cutAfter], throws [Cut] right after that step has taken effect.
 */
class Cutter {
    var cutAfter: Int? = null

    /** Cuts after the first step named so, if set. */
    var cutAt: String? = null

    /** Throws an ordinary exception (not an I/O one), once, after the step named so: a bug or a full database. */
    var failAt: String? = null

    /** Refuses the step named so, before it takes effect, this many times (a database that stays full). */
    var refuseAt: String? = null
    var refusals = 0

    /** Refuses the database write of this number (from 1, since [refuseWrites]), and every later one if [stays]. */
    private var refusedWrite: Int? = null
    private var stays = false
    private var writes = 0

    /** The name of the first write that [refuseWrites] refused; null: none got that far. */
    var refusedName: String? = null
        private set

    /** From now on the store refuses its write number [n], and with [stays] every one after it. */
    fun refuseWrites(
        n: Int?,
        stays: Boolean = false,
    ) {
        refusedWrite = n
        this.stays = stays
        writes = 0
        if (n != null) refusedName = null
    }

    /** Throws before the step [name] takes effect while [refuseAt] names it and [refusals] remain. */
    fun refuse(name: String) {
        writes++
        val refused = refusedWrite ?: Int.MAX_VALUE
        if (writes == refused || (stays && writes > refused)) {
            if (refusedName == null) refusedName = name
            error("the store refused $name")
        }
        if (name == refuseAt && refusals > 0) {
            refusals--
            error("simulated refusal of $name")
        }
    }

    /** Suspends at the step named so, after signalling [paused]: lets a test cancel the caller there. */
    var pauseAt: String? = null
    val paused = CompletableDeferred<Unit>()

    /** How long it stays there. */
    var pauseMs = PAUSE_MS
    var count = 0
        private set
    val steps = mutableListOf<String>()

    fun step(name: String) {
        count++
        steps += name
        if (count == cutAfter || name == cutAt) throw Cut(name)
        if (name == failAt) {
            failAt = null
            error("simulated failure after $name")
        }
    }

    /** A DAO write's suspension point: pauses there when [pauseAt] names it. */
    suspend fun suspendAt(name: String) {
        if (name == pauseAt) {
            pauseAt = null
            paused.complete(Unit)
            delay(pauseMs)
        }
    }

    private companion object {
        const val PAUSE_MS = 300L
    }

    fun disarm() {
        cutAfter = null
        cutAt = null
        failAt = null
    }
}

/**
 * A [QuarantineFs] over real files (a test's temporary folder), whose identity is the real `unix:dev`/`unix:ino`, and
 * whose copy is [AndroidQuarantineFs.copyFromStart]. Failures are injected per call.
 */
class FakeQuarantineFs(
    private val cutter: Cutter = Cutter(),
) : QuarantineFs {
    var free: Long = Long.MAX_VALUE

    /** What can be written before Android counts its storage as low. */
    var allocatable: Long = Long.MAX_VALUE
    var copyFailure: FsFailure? = null
    val deleteFailures = mutableMapOf<String, FsFailure>()

    /** The paths whose delete runs what is given, and then throws: it did more than it says. */
    val deleteFailsAfter = mutableMapOf<String, (File) -> Unit>()
    val createFailures = mutableMapOf<String, FsFailure>()
    val unmakeable = mutableSetOf<String>()

    /** «Guardar como» documents: each uri's bytes live in a file. */
    val documentFiles = mutableMapOf<Uri, File>()

    /** The failure of writing or committing a document, if any (after part of it was written). */
    var documentWriteFailure: FsFailure? = null

    /** Runs once a document is written, before anybody looks at what was left: the person can write into it here. */
    var afterDocumentWrite: (File) -> Unit = {}

    /** The failure of closing a document once every byte is written, if any: its provider may not have kept them. */
    var documentCloseFailure: FsFailure? = null

    /**
     * Set: writing a document blocks on it once it is open; [documentWriteEntered] is released once per write that
     * blocks.
     */
    @Volatile
    var documentWriteHang: java.util.concurrent.CountDownLatch? = null
    val documentWriteEntered = java.util.concurrent.Semaphore(0)

    /** Set: opening a document blocks on it; [documentOpenEntered] is released once per open that blocks. */
    @Volatile
    var documentOpenHang: java.util.concurrent.CountDownLatch? = null
    val documentOpenEntered = java.util.concurrent.Semaphore(0)

    /** Documents whose size the provider does not give (audit DNH-M3: unknown is never «empty»). */
    val documentSizeUnknown = mutableSetOf<Uri>()

    /** Opening a document for writing fails before it is open (a provider that refuses every mode). */
    var documentOpenFailure = false

    /** The process dies while a document is being opened for writing, before it is open. */
    var documentOpenCut = false

    /** Runs right before a document is open: another app can write into it here. */
    var beforeDocumentOpen: (File) -> Unit = {}

    /** The documents opened for writing, in order. */
    val documentWrites = mutableListOf<Uri>()

    /** What reading a document back gives, if not its file's real hash. */
    var documentReadBack: ((Uri) -> String?)? = null

    /** Runs before [createExclusive] creates its file: another writer can take the name here. */
    var beforeCreate: (File) -> Unit = {}

    /** Runs after [hash] read a file. */
    var afterHash: (File) -> Unit = {}

    /** Paths whose [identity] cannot be read (a `stat` that fails). */
    val unstatable = mutableSetOf<String>()

    /** Whether a look at a path fails now: neither its [identity] nor its [hash] can be read. Asked at each of them. */
    var blind: (File) -> Boolean = { false }

    /** What a look answers for paths that no list of names has, as when Android leaves names out of a list. */
    val unlisted = mutableMapOf<String, FileIdentity>()

    /** What a look says is not there, though it may be: neither its [identity], nor its [hash], nor its name. */
    var absent: (File) -> Boolean = { false }

    /** What a list of names gives, once the folder was read; null: it was not read whole. */
    var listed: (File, List<String>) -> List<String>? = { _, names -> names }

    /**
     * The `errno` with which the sync of a folder fails, if it does: after a delete in it, a rename in it, and its
     * list.
     */
    var folderSync: (File) -> Int? = { null }

    /** The quarantine's own folder, whose entries are to be confirmed; null: none is told apart, only its renames. */
    var own: File? = null

    /** Runs before [delete] looks for the file: its card can go out here. */
    var beforeDelete: (File) -> Unit = {}

    /** Runs before [identity] reads what a path names: the file can change in place here. */
    var beforeIdentity: (File) -> Unit = {}

    /** The step of a restored file that fails, once: [Fails.at] and what the person does to the file right then. */
    var failsOnce: Fails? = null

    /** What fails: the copy half way, the close with every byte written, the sync, or the first read back. */
    enum class Step { WRITE, CLOSE, SYNC, READ_BACK }

    class Fails(
        val at: Step,
        val file: File,
        val then: (File) -> Unit = {},
    )

    private fun fails(
        step: Step,
        f: File,
    ): Boolean {
        val now = failsOnce?.takeIf { it.at == step && it.file == f } ?: return false
        failsOnce = null
        now.then(f)
        return true
    }

    /** The stream of a restored file, whose write or close may fail ([failsOnce]). */
    private inner class Restoring(
        private val f: File,
        out: OutputStream,
    ) : FilterOutputStream(out) {
        override fun write(
            b: ByteArray,
            off: Int,
            len: Int,
        ) {
            val cut = failsOnce?.let { it.at == Step.WRITE && it.file == f } == true
            out.write(b, off, if (cut) minOf(len, PARTIAL_BYTES) else len)
            if (cut && fails(Step.WRITE, f)) throw IOException("cut half way")
        }

        override fun close() {
            super.close()
            if (fails(Step.CLOSE, f)) throw IOException("not closed")
        }
    }

    override fun copyToPart(
        from: ParcelFileDescriptor,
        part: File,
    ): Long {
        val failure = copyFailure
        val n =
            if (failure != null) {
                part.writeBytes(ByteArray(PARTIAL_BYTES))
                throw QuarantineFsException(failure, "copy failed")
            } else {
                AndroidQuarantineFs.copyFromStart(from, part)
            }
        cutter.step("copyToPart")
        return n
    }

    override fun sync(f: File) {
        check(f.exists()) { "sync of a missing file" }
        if (fails(Step.SYNC, f)) throw QuarantineFsException(FsFailure.OTHER, "not synced")
        cutter.step("sync")
    }

    override fun rename(
        from: File,
        to: File,
    ) {
        if (!from.renameTo(to)) throw QuarantineFsException(FsFailure.OTHER, "rename failed")
        val failure = to.parentFile?.let { unanswered(it, own = true) }
        if (failure != null) throw QuarantineFsException(FsFailure.OTHER, "rename not synced", failure)
        cutter.step("rename")
    }

    override fun delete(f: File): Boolean {
        beforeDelete(f)
        deleteFailures[f.path]?.let { throw QuarantineFsException(it, "delete failed") }
        deleteFailsAfter[f.path]?.let {
            it(f)
            throw QuarantineFsException(FsFailure.OTHER, "delete failed")
        }
        val existed = f.exists()
        if (existed) check(f.delete())
        val failure = if (existed) f.parentFile?.let { unanswered(it) } else null
        if (failure != null) throw QuarantineFsException(FsFailure.OTHER, "delete not synced", failure)
        cutter.step("delete ${f.name}")
        return existed
    }

    override fun identity(path: File): FileIdentity? {
        beforeIdentity(path)
        val unread = path.path in unstatable || blind(path) || absent(path)
        val id = if (unread) null else unlisted[path.path] ?: identityOf(path)
        cutter.step("identity")
        return id
    }

    override fun missing(path: File): Boolean {
        beforeIdentity(path)
        val unread = path.path in unstatable || blind(path)
        val missing = !unread && (absent(path) || (path.path !in unlisted && !path.exists()))
        cutter.step("missing")
        return missing
    }

    override fun names(folder: File): List<String>? {
        val read = if (absent(folder)) null else folder.list()
        val names = read?.filterNot { absent(File(folder, it)) }?.let { listed(folder, it) }
        cutter.step("names")
        return names?.takeIf { unanswered(folder) == null }
    }

    private fun unanswered(
        folder: File,
        own: Boolean = folder == this.own,
    ): ErrnoException? {
        val errno = folderSync(folder) ?: return null
        return unconfirmed(own) { throw ErrnoException("fsync", errno) }
    }

    override fun createExclusive(f: File): CreatedFile {
        createFailures[f.path]?.let { throw QuarantineFsException(it, "create failed") }
        beforeCreate(f)
        val out = Files.newOutputStream(f.toPath(), StandardOpenOption.CREATE_NEW)
        cutter.step("createExclusive")
        return CreatedFile(Restoring(f, out), identityOf(f))
    }

    override fun mkdirs(dir: File): Boolean {
        val ok = dir.path !in unmakeable && (dir.mkdirs() || dir.isDirectory)
        cutter.step("mkdirs")
        return ok
    }

    override fun freeBytes(dir: File): Long {
        cutter.step("freeBytes")
        return free
    }

    override fun allocatableBytes(dir: File): Long {
        cutter.step("allocatableBytes")
        return allocatable
    }

    override fun writeDocument(
        uri: Uri,
        from: File,
        signal: CancellationSignal,
        opened: () -> Unit,
    ) {
        if (documentOpenCut) throw Cut("openDocument")
        documentOpenHang?.let { hang ->
            documentOpenEntered.release()
            hang.await()
            signal.throwIfCanceled()
        }
        if (documentOpenFailure) throw QuarantineFsException(FsFailure.OTHER, "document not opened")
        documentWrites += uri
        beforeDocumentOpen(documentFiles.getValue(uri))
        if (documentFiles.getValue(uri).length() > 0) throw DocumentNotEmpty()
        opened()
        documentWriteHang?.let { hang ->
            // Another app's provider that never answers once the document is open: the thread blocks for real.
            documentWriteEntered.release()
            hang.await()
        }
        val doc = documentFiles.getValue(uri)
        val failure = documentWriteFailure
        if (failure != null) {
            doc.writeBytes(from.readBytes().copyOf(PARTIAL_BYTES))
            throw QuarantineFsException(failure, "document not committed")
        }
        from.copyTo(doc, overwrite = true)
        afterDocumentWrite(doc)
        documentCloseFailure?.let { throw QuarantineFsException(it, "document not closed") }
        cutter.step("writeDocument")
    }

    override fun documentSize(
        uri: Uri,
        signal: CancellationSignal,
    ): Long? = if (uri in documentSizeUnknown) null else documentFiles.getValue(uri).length()

    override fun hashDocument(
        uri: Uri,
        signal: CancellationSignal,
    ): String? {
        val h = documentReadBack?.invoke(uri) ?: AndroidQuarantineFs.sha256Of(documentFiles.getValue(uri))
        cutter.step("hashDocument")
        return h
    }

    override fun hash(f: File): String? {
        val unread = fails(Step.READ_BACK, f) || blind(f) || absent(f)
        val h = if (unread) null else AndroidQuarantineFs.sha256Of(f).also { afterHash(f) }
        cutter.step("hash")
        return h
    }

    /** Runs after [compare] read a file: the person can write into it here. */
    var afterCompare: (File) -> Unit = {}

    /** Paths that cannot be read beside the held copy. */
    val incomparable = mutableSetOf<String>()

    override fun compare(
        f: File,
        held: File,
    ): Likeness {
        val unread = f.path in incomparable
        val likeness = if (unread) Likeness.UNREADABLE else AndroidQuarantineFs.likenessOf(f, held)
        afterCompare(f)
        cutter.step("compare")
        return likeness
    }

    companion object {
        const val PARTIAL_BYTES = 10

        /** The real identity of [path], read without counting a step. */
        fun identityOf(path: File): FileIdentity? {
            if (!path.exists()) return null
            val p = path.toPath()
            val attrs = Files.readAttributes(p, "unix:dev,ino,size,lastModifiedTime,ctime")
            val mtime = attrs["lastModifiedTime"] as FileTime
            return FileIdentity(
                dev = (attrs["dev"] as Number).toLong(),
                ino = (attrs["ino"] as Number).toLong(),
                size = (attrs["size"] as Number).toLong(),
                mtimeMs = mtime.toMillis(),
                mtimeNs = mtime.to(TimeUnit.NANOSECONDS),
                ctimeNs = (attrs["ctime"] as FileTime).to(TimeUnit.NANOSECONDS),
            )
        }
    }
}

/** An in-memory [QuarantineDao] whose writes are steps of [cutter]. */
class FakeQuarantineDao(
    private val cutter: Cutter,
) : QuarantineDao {
    val rows = MutableStateFlow<Map<String, QuarantineEntity>>(emptyMap())

    override fun observeAll(): Flow<List<QuarantineEntity>> =
        rows.map { m -> m.values.sortedWith(compareByDescending<QuarantineEntity> { it.addedMs }.thenBy { it.id }) }

    override suspend fun get(id: String): QuarantineEntity? = rows.value[id]

    override suspend fun inState(states: List<QuarantineState>): List<QuarantineEntity> {
        val all = rows.value.values
        return all.filter { it.state in states }
    }

    override suspend fun upsert(e: QuarantineEntity) {
        cutter.suspendAt("row ${e.state}")
        cutter.refuse("row ${e.state}")
        rows.value = rows.value + (e.id to e)
        cutter.step("row ${e.state}")
    }

    override suspend fun delete(id: String) {
        cutter.refuse("row deleted")
        rows.value = rows.value - id
        cutter.step("row deleted")
    }

    override suspend fun setAlerted(
        id: String,
        kind: String?,
    ) {
        rows.value[id]?.let { rows.value = rows.value + (id to it.copy(alertedKind = kind)) }
    }
}

/** An in-memory [RestoredFileDao] whose writes are steps of [cutter]. */
class FakeRestoredFileDao(
    private val cutter: Cutter,
) : RestoredFileDao {
    val rows = mutableMapOf<String, RestoredFileEntity>()

    /** The paths [get] was asked for, in order. */
    val gets = mutableListOf<String>()

    override suspend fun get(path: String): RestoredFileEntity? {
        gets += path
        return rows[path]
    }

    override suspend fun put(e: RestoredFileEntity) {
        cutter.refuse("restored put")
        rows[e.path] = e
        cutter.step("restored put")
    }

    override suspend fun delete(path: String) {
        rows.remove(path)
    }

    override suspend fun delete(paths: List<String>) {
        paths.forEach { rows.remove(it) }
    }
}

/** An in-memory [FileScanDao] whose writes are steps of [cutter]. */
class FakeFileScanDao(
    private val cutter: Cutter,
) : FileScanDao {
    val rows = MutableStateFlow<Map<String, FileScanResultEntity>>(emptyMap())

    override fun observeAll(): Flow<List<FileScanResultEntity>> = rows.map { m -> m.values.sortedBy { it.path } }

    override fun observe(path: String): Flow<FileScanResultEntity?> = rows.map { it[path] }

    override suspend fun get(path: String): FileScanResultEntity? = rows.value[path]

    /** How many times [all] was read (Task 16 m-N3: once per drain, not once per pass). */
    var allReads = 0

    override suspend fun all(): List<FileScanResultEntity> {
        allReads++
        return rows.value.values.toList()
    }

    /** How many times the whole table was counted ([groups]). */
    var counted = 0

    override fun observeGroups(query: SupportSQLiteQuery): Flow<List<FileRowGroup>> = error("no database here")

    override fun observeGroups(roots: List<String>?): Flow<List<FileRowGroup>> = rows.map { groupsOf(it.values, roots) }

    override suspend fun groups(query: SupportSQLiteQuery): List<FileRowGroup> = error("no database here")

    override suspend fun groups(): List<FileRowGroup> {
        counted++
        return groupsOf(rows.value.values, null)
    }

    override suspend fun pageOfGroup(
        verdict: String,
        status: String,
        issues: String,
        apkReasons: String,
        analyzerVersion: Int,
        hashesListAtUnix: Long?,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity> {
        val cells = FileRowGroup.Cells(verdict, status, issues, apkReasons)
        return rowsIn(rows.value.values, cells, analyzerVersion, hashesListAtUnix)
            .filter { it.path > after }
            .take(limit)
    }

    override suspend fun markedOr(verdicts: List<FileVerdict>): List<FileScanResultEntity> =
        rows.value.values.filter { it.alertedKind != null || it.verdict in verdicts }

    override suspend fun withRow(paths: List<String>): List<String> = paths.filter { it in rows.value }

    override suspend fun under(
        dir: String,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity> {
        val prefix = dir.trimEnd('/') + "/"
        return rows.value.values
            .filter { it.path.startsWith(prefix) && it.path > after }
            .sortedBy { it.path }
            .take(limit)
    }

    override suspend fun notComparedWith(
        at: Long,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity> = page(after, limit) { it.hashesListAtUnix != at }

    override suspend fun countNotComparedWith(at: Long): Int = notComparedWith(at, "", Int.MAX_VALUE).size

    private fun page(
        after: String,
        limit: Int,
        which: (FileScanResultEntity) -> Boolean,
    ) = rows.value.values
        .filter { it.sha256 != null && it.path > after && which(it) }
        .sortedBy { it.path }
        .take(limit)

    override suspend fun setHashesListAt(
        path: String,
        sha256: String,
        at: Long,
    ) {
        val row = rows.value[path]
        if (row != null && row.sha256 == sha256) rows.value = rows.value + (path to row.copy(hashesListAtUnix = at))
        cutter.step("result list stamp")
    }

    /** The paths stamped in each write to the disk. */
    val stamped = mutableListOf<List<String>>()

    override suspend fun setHashesListAt(
        compared: List<Pair<String, String>>,
        at: Long,
    ) {
        super.setHashesListAt(compared, at)
        stamped += compared.map { it.first }
    }

    override suspend fun notComparedWithStalkerware(
        at: Long,
        after: String,
        limit: Int,
    ): List<FileScanResultEntity> = page(after, limit) { it.stalkerwareListAtUnix != at }

    override suspend fun setStalkerwareListAt(
        path: String,
        sha256: String,
        at: Long,
    ) {
        val row = rows.value[path]
        if (row != null && row.sha256 == sha256) {
            rows.value = rows.value + (path to row.copy(stalkerwareListAtUnix = at))
        }
    }

    override suspend fun upsert(r: FileScanResultEntity) {
        cutter.refuse("result upsert")
        rows.value = rows.value + (r.path to r)
        cutter.step("result upsert")
    }

    override suspend fun delete(paths: List<String>) {
        rows.value = rows.value - paths.toSet()
    }

    override suspend fun setAlerted(
        path: String,
        kind: String?,
    ) {
        rows.value[path]?.let { rows.value = rows.value + (path to it.copy(alertedKind = kind)) }
    }
}
