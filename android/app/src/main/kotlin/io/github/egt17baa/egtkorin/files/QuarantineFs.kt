// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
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

    /**
     * Renames [from] to [to] atomically, both in the quarantine's own folder, and forces the folder's entry to the
     * disk. It throws if that is not confirmed, though the name may have changed: nothing may be deleted on its word.
     */
    fun rename(
        from: File,
        to: File,
    )

    /**
     * Deletes [f] and forces the folder's entry to the disk: true if it was deleted, false if it did not exist; any
     * other failure throws. So does a storage that does not answer once the entry is gone: the file may come back.
     */
    fun delete(f: File): Boolean

    /** The identity of what [path] names now (`stat`); null if it does not exist or cannot be read. */
    fun identity(path: File): FileIdentity?

    /** Whether the look at [path] says that nothing has that name: one that fails for any other cause does not. */
    fun missing(path: File): Boolean

    /** Every name in [folder]; null if it was not read whole, or if its storage does not answer once it was read. */
    fun names(folder: File): List<String>?

    /** Creates [f] only if no file has that name (`O_CREAT | O_EXCL`), never replacing one. */
    fun createExclusive(f: File): CreatedFile

    /** Creates [dir] and its parents: true if it is a folder afterwards. */
    fun mkdirs(dir: File): Boolean

    /** The bytes free for the app on [dir]'s volume. */
    fun freeBytes(dir: File): Long

    /** The bytes the app may still write on [dir]'s volume before Android counts its storage as low. */
    fun allocatableBytes(dir: File): Long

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
     * Writes [from] into the «Guardar como» document [uri], syncs it ([syncOrPipe]) and closes it,
     * failing if any of that fails: a provider may commit only on close. Only for a document [documentSize] gave as
     * empty; one that is not once it is open is [DocumentNotEmpty], left as it is. [opened]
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

/** A file that was just created: where to write it, and its own identity (null: it could not be read). */
class CreatedFile(
    val out: OutputStream,
    val identity: FileIdentity?,
)

/**
 * What a «Guardar como» restore is told about the write into its document (audit DNH-M3, Rule 1: only a document the
 * restore wrote into may be deleted), on the provider call's thread. Either may throw: then nothing is written.
 */
interface DocumentWrite {
    /** Right before the document is opened for writing. */
    fun opening()

    /** Right after the document was opened for writing and seen to be empty still, before its first byte. */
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

/** Forces the entries of [dir] to the disk. */
private fun fsyncFolder(dir: File) {
    val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(fd)
    } finally {
        Os.close(fd)
    }
}

/** What says that a storage does not answer: a card pulled out, one that fails. */
private val NOT_ANSWERING = setOf(OsConstants.EIO, OsConstants.ENXIO, OsConstants.ENODEV, OsConstants.ENOTCONN)

/** What a file system that does not sync folders says. */
private val CANNOT_SYNC = setOf(OsConstants.EINVAL, OsConstants.ENOSYS, OsConstants.EOPNOTSUPP)

/**
 * Runs [sync] of a folder: its failure if what was done in it cannot be relied on, else null. In the quarantine's [own]
 * folder, where the only copy of a file may be, that is any failure but the one of a file system that does not sync
 * folders. In any other it is one that says that the storage does not answer: the rest says nothing there.
 */
internal fun unconfirmed(
    own: Boolean,
    sync: () -> Unit,
): ErrnoException? =
    try {
        sync()
        null
    } catch (e: ErrnoException) {
        e.takeIf { if (own) it.errno !in CANNOT_SYNC else it.errno in NOT_ANSWERING }
    }

/** Whether [look] fails because nothing has the name that it looks at. */
internal fun saysMissing(look: () -> Unit): Boolean =
    try {
        look()
        false
    } catch (e: ErrnoException) {
        e.errno == OsConstants.ENOENT || e.errno == OsConstants.ENOTDIR
    }

/** Why a [QuarantineFs] operation failed, as far as it matters to the user (spec Plan 5b §5.6, §5.12). */
enum class FsFailure { NO_SPACE, READ_ONLY, NO_PERMISSION, OTHER }

/** A [QuarantineFs] failure with its [failure]. */
class QuarantineFsException(
    val failure: FsFailure,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/** The real [QuarantineFs]: `Os.*`, `FileChannel.force` and `StatFs`; a document only through [ForeignProviders]. */
@Suppress("TooManyFunctions") // The interface's operations and two private helpers.
class AndroidQuarantineFs(
    private val providers: ForeignProviders,
    /** The quarantine's folder: what is done there is always confirmed ([unconfirmed]). */
    private val own: File,
    /** The bytes that may be written on a folder's volume before its storage is low ([allocatableOn]). */
    private val allocatable: (File) -> Long = { aboveLow(StatFs(it.path)) },
    /** Forces a folder to the disk; an `ErrnoException` if it cannot be. Tests make it fail. */
    private val syncFolder: (File) -> Unit = ::fsyncFolder,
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
    ) = guarded<Unit>("rename") {
        Os.rename(from.path, to.path)
        // A file system that does not sync folders still has the rename; with any other failure it may be undone.
        to.parentFile?.let { unconfirmed(own = true) { syncFolder(it) } }?.let { throw it }
    }

    override fun delete(f: File): Boolean =
        guarded("delete") {
            try {
                Os.remove(f.path)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.ENOENT) return false else throw e
            }
            f.parentFile?.let { unconfirmed(it == own) { syncFolder(it) } }?.let { throw it }
            true
        }

    override fun identity(path: File): FileIdentity? =
        try {
            FileIdentities.of(Os.stat(path.path))
        } catch (_: ErrnoException) {
            null
        }

    override fun missing(path: File): Boolean = saysMissing { Os.stat(path.path) }

    override fun names(folder: File): List<String>? =
        FullScanWalker
            .boundedList(folder, Int.MAX_VALUE)
            ?.toList()
            ?.takeIf { unconfirmed(folder == own) { syncFolder(folder) } == null }

    override fun createExclusive(f: File): CreatedFile =
        guarded("create") {
            val fd =
                try {
                    Os.open(f.path, OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_WRONLY, CREATE_MODE)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EEXIST) throw FileAlreadyExistsException(f.path)
                    throw e
                }
            try {
                // By its descriptor: nothing looks at the path between this and its first byte.
                val identity = identityOf(fd)
                CreatedFile(ParcelFileDescriptor.AutoCloseOutputStream(ParcelFileDescriptor.dup(fd)), identity)
            } finally {
                Os.close(fd)
            }
        }

    override fun mkdirs(dir: File): Boolean = dir.mkdirs() || dir.isDirectory

    override fun freeBytes(dir: File): Long = guarded("statfs") { StatFs(dir.path).availableBytes }

    override fun allocatableBytes(dir: File): Long = guarded("allocatable") { allocatable(dir) }

    private fun identityOf(fd: FileDescriptor): FileIdentity? =
        try {
            FileIdentities.of(Os.fstat(fd))
        } catch (e: ErrnoException) {
            safeLog("quarantine: created file without identity", e)
            null
        }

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
            providers.look(uri, arrayOf(OpenableColumns.SIZE), signal) { c ->
                val i = c.getColumnIndex(OpenableColumns.SIZE)
                if (i >= 0 && c.moveToFirst() && !c.isNull(i)) c.getLong(i) else null
            }
        } catch (e: Exception) {
            safeLog("quarantine: document size unreadable", e)
            null
        }

    /**
     * The door opens it without emptying it where the provider lets it, and its size is asked again of the open
     * descriptor: one with content by then is [DocumentNotEmpty], not written into. A pipe has no size: then what
     * counts is the provider's word ([documentSize]). [hashDocument] reads it back whole.
     */
    override fun writeDocument(
        uri: Uri,
        from: File,
        signal: CancellationSignal,
        opened: () -> Unit,
    ) = guarded("save") {
        // Closing the descriptor commits the document; a failure there throws and the copy stays held.
        providers.write(uri, signal) { p ->
            if (p.statSize > 0) throw DocumentNotEmpty()
            opened()
            // Not closed: it does not own the descriptor on Android, and the door closes it.
            val out = FileOutputStream(p.fileDescriptor)
            FileInputStream(from).use { it.copyTo(out) }
            out.flush()
            syncOrPipe { Os.fsync(p.fileDescriptor) }
        }
    }

    @Suppress("TooGenericExceptionCaught") // A provider may throw anything; every failure is «unreadable».
    override fun hashDocument(
        uri: Uri,
        signal: CancellationSignal,
    ): String? =
        try {
            ParcelFileDescriptor.AutoCloseInputStream(providers.open(uri, signal)).use { input ->
                val digest = MessageDigest.getInstance("SHA-256")
                digestAll(input, digest)
                digest.digest().joinToString("") { "%02x".format(it) }
            }
        } catch (e: Exception) {
            safeLog("quarantine: document not read back", e)
            null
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

        /** `rw-rw-rw-`, cut by the process's mask: what `java.nio.file` creates with. */
        private const val CREATE_MODE = 0b110_110_110

        /** Android's default «storage low» threshold: this part of the volume, and never more than this. */
        private const val LOW_PERCENT = 5
        private const val PERCENT = 100
        private const val MAX_LOW_BYTES = 500L * 1024 * 1024

        /**
         * What the app may still write on [dir]'s volume: no more than [storage] says (`getAllocatableBytes`), nor than
         * what is free now above the «storage low» threshold ([aboveLow]). Android counts as allocatable what it could
         * free from other apps' caches, and a plain write frees nothing: the first alone may leave the phone low.
         */
        fun allocatableOn(
            dir: File,
            storage: (File) -> Long,
        ): Long {
            val free = aboveLow(StatFs(dir.path))
            return try {
                minOf(storage(dir), free)
            } catch (e: IOException) {
                safeLog("quarantine: allocatable bytes unknown", e)
                free
            }
        }

        fun aboveLow(volume: StatFs): Long {
            val low = minOf(volume.totalBytes / PERCENT * LOW_PERCENT, MAX_LOW_BYTES)
            return volume.availableBytes - low
        }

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
                safeLog("quarantine: a restored file not compared", e)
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
