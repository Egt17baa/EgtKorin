// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.safeLogKind
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

/** What a file or a document that a restore wrote holds now, beside the held copy ([compareWith]). */
enum class Likeness {
    /** Every byte of the held copy and no other. */
    WHOLE,

    /** Fewer bytes, and each one is the held copy's: a copy cut half way, an empty one too. */
    BEGINNING,

    /** Anything else: what somebody wrote there. */
    OTHER,

    /** Not known: one of the two could not be read. */
    UNREADABLE,
}

/** How the bytes read are [likeness] to the held copy, and how many were read ([Likeness.OTHER]: until it was sure). */
data class Comparison(
    val likeness: Likeness,
    val bytes: Long,
)

/** Reads [input] beside [held]; a failure of either is thrown. Neither the end nor an error of a pipe is told apart. */
internal fun compareWith(
    input: InputStream,
    held: File,
): Comparison =
    FileInputStream(held).use { whole ->
        val read = ByteArray(COMPARE_BUFFER)
        val kept = ByteArray(COMPARE_BUFFER)
        var bytes = 0L
        var likeness: Likeness? = null
        while (likeness == null) {
            val n = input.readNBytes(read, 0, read.size)
            val m = whole.readNBytes(kept, 0, kept.size)
            val same = ByteBuffer.wrap(read, 0, minOf(n, m)) == ByteBuffer.wrap(kept, 0, minOf(n, m))
            bytes += n
            likeness =
                when {
                    n > m || !same -> Likeness.OTHER
                    n < m -> Likeness.BEGINNING
                    n < read.size -> Likeness.WHOLE
                    else -> null
                }
        }
        Comparison(likeness, bytes)
    }

private const val COMPARE_BUFFER = 64 * 1024

/**
 * The file system operations of the quarantine, one call per step, so that a test can stop the process after any of
 * them ([Quarantine.recover] must then leave exactly one copy of the file). Failures that say why are a
 * [QuarantineFsException]; [createExclusive] on a name that exists throws [FileAlreadyExistsException].
 */
@Suppress("TooManyFunctions") // One function per file system step of the quarantine.
interface QuarantineFs {
    /**
     * Copies every byte of [from] to [part] (created or truncated) with positional reads from offset 0, whatever
     * offset the descriptor was left at (spec Plan 5b [S5]: the hash may have read it to the end). Returns the bytes
     * copied. [from] stays open and its offset is not moved.
     */
    fun copyToPart(
        from: ParcelFileDescriptor,
        part: File,
    ): Long

    /** Forces [f]'s bytes to the disk. */
    fun sync(f: File)

    /** Renames [from] to [to] atomically, in the same folder, and forces the folder's entry to the disk. */
    fun rename(
        from: File,
        to: File,
    )

    /** Deletes [f]: true if it was deleted, false if it did not exist; any other failure throws. */
    fun delete(f: File): Boolean

    /** The identity of what [path] names now (`stat`); null if it does not exist or cannot be read. */
    fun identity(path: File): FileIdentity?

    /** Creates [f] only if no file has that name (`O_CREAT | O_EXCL`), never replacing one. */
    fun createExclusive(f: File): OutputStream

    /** Creates [dir] and its parents: true if it is a folder afterwards. */
    fun mkdirs(dir: File): Boolean

    /** The bytes free for the app on [dir]'s volume. */
    fun freeBytes(dir: File): Long

    /** [f]'s SHA-256 in lowercase hex; null if it does not exist or cannot be read. */
    fun hash(f: File): String?

    /** What [f] holds beside the held copy [held]. */
    fun compare(
        f: File,
        held: File,
    ): Likeness

    /**
     * The size in bytes the provider gives for the «Guardar como» document [uri] (`OpenableColumns.SIZE`); null if it
     * gives none or cannot be asked. Called before [writeDocument], which is never called unless this is 0 (audit
     * DNH-M3: the picker may return an existing document). As [writeDocument].
     */
    fun documentSize(
        uri: Uri,
        signal: CancellationSignal,
    ): Long?

    /**
     * Writes [from] into the «Guardar como» document [uri] (truncating it), syncs it ([syncOrPipe]) and closes it,
     * failing if any of that fails: a provider may commit only on close. Only for a document [documentSize] gave as empty. [opened]
     * runs once the document is open for writing, before its first byte; if it throws, nothing is written. Another
     * app's provider: only ever called through [BoundedCalls], outside the quarantine's lock, with [signal] cancelled
     * past its deadline.
     */
    fun writeDocument(
        uri: Uri,
        from: File,
        signal: CancellationSignal,
        opened: () -> Unit,
    )

    /** The SHA-256 of the document [uri] read back through its provider; null if it cannot be read. As above. */
    fun hashDocument(
        uri: Uri,
        signal: CancellationSignal,
    ): String?
}

/**
 * What a «Guardar como» restore is told about the write into its document (audit DNH-M3, Rule 1: only a document the
 * restore wrote into may be deleted), on the provider call's thread. Either may throw: then nothing is written.
 */
interface DocumentWrite {
    /** Right before the document is opened for writing. */
    fun opening()

    /** Right after the document was opened for writing (a `"wt"` open has truncated it), before its first byte. */
    fun opened()

    /** Right after the write ended, before the document is read back: [whole] if nothing of it failed. Never throws. */
    fun closed(
        whole: Boolean,
        signal: CancellationSignal,
    )

    companion object {
        /** Told nothing. */
        val NONE: DocumentWrite =
            object : DocumentWrite {
                override fun opening() = Unit

                override fun opened() = Unit

                override fun closed(
                    whole: Boolean,
                    signal: CancellationSignal,
                ) = Unit
            }
    }
}

/** Runs [sync]; a descriptor that cannot be synced (`EINVAL`: a pipe) is let go, any other failure is thrown. */
internal fun syncOrPipe(sync: () -> Unit) =
    try {
        sync()
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.EINVAL) throw e
        safeLog("quarantine: document cannot be synced", e)
    }

/** Why a [QuarantineFs] operation failed, as far as it matters to the user (spec Plan 5b §5.6, §5.12). */
enum class FsFailure { NO_SPACE, READ_ONLY, NO_PERMISSION, OTHER }

/** A [QuarantineFs] failure with its [failure]. */
class QuarantineFsException(
    val failure: FsFailure,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/** The real [QuarantineFs]: `Os.*`, `FileChannel.force` and `StatFs`. */
@Suppress("TooManyFunctions") // The interface's operations and two private helpers.
class AndroidQuarantineFs(
    private val resolver: ContentResolver,
) : QuarantineFs {
    override fun copyToPart(
        from: ParcelFileDescriptor,
        part: File,
    ): Long = guarded("copy") { copyFromStart(from, part) }

    override fun sync(f: File) =
        guarded("sync") {
            FileChannel.open(f.toPath(), StandardOpenOption.WRITE).use { it.force(true) }
        }

    override fun rename(
        from: File,
        to: File,
    ) = guarded("rename") {
        Os.rename(from.path, to.path)
        syncFolder(to.parentFile)
    }

    override fun delete(f: File): Boolean =
        guarded("delete") {
            try {
                Os.remove(f.path)
                true
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.ENOENT) false else throw e
            }
        }

    override fun identity(path: File): FileIdentity? =
        try {
            FileIdentities.of(Os.stat(path.path))
        } catch (_: ErrnoException) {
            null
        }

    override fun createExclusive(f: File): OutputStream =
        guarded("create") {
            Files.newOutputStream(f.toPath(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        }

    override fun mkdirs(dir: File): Boolean = dir.mkdirs() || dir.isDirectory

    override fun freeBytes(dir: File): Long = guarded("statfs") { StatFs(dir.path).availableBytes }

    override fun hash(f: File): String? = sha256Of(f)

    override fun compare(
        f: File,
        held: File,
    ): Likeness = likenessOf(f, held)

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything; then the size is unknown.
    override fun documentSize(
        uri: Uri,
        signal: CancellationSignal,
    ): Long? =
        try {
            resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null, signal)?.use { c ->
                val i = c.getColumnIndex(OpenableColumns.SIZE)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getLong(i) else null
            }
        } catch (e: Exception) {
            safeLog("quarantine: document size unreadable", e)
            null
        }

    override fun writeDocument(
        uri: Uri,
        from: File,
        signal: CancellationSignal,
        opened: () -> Unit,
    ) = guarded("save") {
        val pfd = openForSave(uri, signal) ?: throw QuarantineFsException(FsFailure.OTHER, "document not opened")
        // Closing the descriptor commits the document; a failure there throws and the copy stays held.
        pfd.use { p ->
            opened()
            // Not closed: it does not own the descriptor on Android, and `use` above closes it.
            val out = FileOutputStream(p.fileDescriptor)
            FileInputStream(from).use { it.copyTo(out) }
            out.flush()
            syncOrPipe { Os.fsync(p.fileDescriptor) }
        }
    }

    /**
     * Opens the «Guardar como» document for writing: `"wt"` (truncate), or `"w"` where the provider does not support
     * `"wt"` (Task 15 M-c; it refuses with `IllegalArgumentException`, `UnsupportedOperationException` or
     * `FileNotFoundException`). The document was given as empty ([documentSize]), and [hashDocument] reads it back
     * whole, so a provider that does not truncate on `"w"` cannot leave a document taken for the file.
     */
    private fun openForSave(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor? =
        try {
            resolver.openFileDescriptor(uri, "wt", signal)
        } catch (e: IllegalArgumentException) {
            writeOnly(uri, signal, e)
        } catch (e: UnsupportedOperationException) {
            writeOnly(uri, signal, e)
        } catch (e: FileNotFoundException) {
            writeOnly(uri, signal, e)
        }

    private fun writeOnly(
        uri: Uri,
        signal: CancellationSignal,
        refused: Exception,
    ): ParcelFileDescriptor? {
        safeLog("quarantine: mode wt refused, trying w", refused)
        return resolver.openFileDescriptor(uri, "w", signal)
    }

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything; every failure is «unreadable».
    override fun hashDocument(
        uri: Uri,
        signal: CancellationSignal,
    ): String? =
        try {
            val pfd = resolver.openFileDescriptor(uri, "r", signal)
            pfd?.let(ParcelFileDescriptor::AutoCloseInputStream)?.use { input ->
                val digest = MessageDigest.getInstance("SHA-256")
                digestAll(input, digest)
                digest.digest().joinToString("") { "%02x".format(it) }
            }
        } catch (e: Exception) {
            safeLogKind("quarantine: document not read back", e)
            null
        }

    /** Best effort: a folder that cannot be synced still has the rename, which a crash may only undo. */
    private fun syncFolder(dir: File?) {
        if (dir == null) return
        try {
            val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
            try {
                Os.fsync(fd)
            } finally {
                Os.close(fd)
            }
        } catch (_: ErrnoException) {
            // Nothing to undo: the rename stands.
        }
    }

    /** Runs [block]; an `ErrnoException` or an `IOException` becomes a [QuarantineFsException] that says why. */
    private inline fun <T> guarded(
        what: String,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: QuarantineFsException) {
            throw e
        } catch (e: FileAlreadyExistsException) {
            throw e
        } catch (e: ErrnoException) {
            throw QuarantineFsException(failureOf(e.errno), "$what failed", e)
        } catch (e: IOException) {
            val errno = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<ErrnoException>().firstOrNull()
            throw QuarantineFsException(errno?.let { failureOf(it.errno) } ?: FsFailure.OTHER, "$what failed", e)
        }

    private fun failureOf(errno: Int): FsFailure =
        when (errno) {
            OsConstants.ENOSPC, OsConstants.EDQUOT -> FsFailure.NO_SPACE
            OsConstants.EROFS -> FsFailure.READ_ONLY
            OsConstants.EACCES, OsConstants.EPERM -> FsFailure.NO_PERMISSION
            else -> FsFailure.OTHER
        }

    internal companion object {
        private const val BUFFER = 64 * 1024

        /**
         * The copy of [AndroidQuarantineFs.copyToPart], shared with the tests' fake so that they run this code: reads
         * with `pread` (`FileChannel.read(buffer, position)`) from 0 to the end, so the descriptor's offset is neither
         * read nor moved. The stream over [from]'s descriptor is not closed: on Android it does not own the descriptor,
         * and closing it on the JVM would close [from].
         */
        fun copyFromStart(
            from: ParcelFileDescriptor,
            part: File,
        ): Long {
            val channel = FileInputStream(from.fileDescriptor).channel
            val buffer = ByteBuffer.allocate(BUFFER)
            var position = 0L
            Files
                .newOutputStream(
                    part.toPath(),
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                ).use { out ->
                    while (true) {
                        buffer.clear()
                        val n = channel.read(buffer, position)
                        if (n < 0) break
                        out.write(buffer.array(), 0, n)
                        position += n
                    }
                }
            return position
        }

        /** [compareWith] of two files ([Likeness.UNREADABLE] if one cannot be read); the tests' fake runs it too. */
        fun likenessOf(
            f: File,
            held: File,
        ): Likeness =
            try {
                FileInputStream(f).use { compareWith(it, held).likeness }
            } catch (e: IOException) {
                safeLogKind("quarantine: a restored file not compared", e)
                Likeness.UNREADABLE
            }

        private fun digestAll(
            input: InputStream,
            digest: MessageDigest,
        ) {
            val buffer = ByteArray(BUFFER)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }

        /** [f]'s SHA-256 in lowercase hex, or null if it cannot be read. */
        fun sha256Of(f: File): String? =
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                FileInputStream(f).use { input -> digestAll(input, digest) }
                digest.digest().joinToString("") { "%02x".format(it) }
            } catch (_: IOException) {
                null
            }
    }
}
