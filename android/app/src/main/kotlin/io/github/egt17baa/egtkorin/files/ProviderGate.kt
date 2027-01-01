// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** What a provider says of a document before it is read: its name and the size it declares (either may be null). */
data class DocumentFacts(
    val name: String?,
    val declaredSize: Long?,
)

/** The size and the date that a provider gives a document at one moment; null: it does not give that one. */
data class DocumentMark(
    val size: Long?,
    val modifiedMs: Long?,
) {
    /** Whether every value given in this mark is given in [now] too, and is the same. */
    fun holdsIn(now: DocumentMark): Boolean {
        val sameSize = size == null || size == now.size
        return sameSize && (modifiedMs == null || modifiedMs == now.modifiedMs)
    }
}

/**
 * The calls into another app's provider for a picked or shared document. Each one is a Binder call that may block for
 * as long as that app wants: [ProviderGate] runs them only on its own threads, within a deadline.
 */
interface DocumentCalls {
    fun facts(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentFacts

    /** Opened read-only (mode `r`), never with a persisted grant. */
    fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor

    /** Whether the document's `FLAGS` column has `FLAG_SUPPORTS_DELETE`. */
    fun deletes(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean

    /** The document's size and date as its provider gives them now. */
    fun mark(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentMark

    /** Asks the provider to delete the document: true only if it answered. */
    fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean

    /** Whether a write or a delete of [uri] that nobody waits for any more is still inside its provider. */
    fun inside(uri: Uri): Boolean

    /** Throws if the provider of a stream read to its end died or closed it with an error. */
    fun checkError(pfd: ParcelFileDescriptor)

    /** The size `fstat` gives when [pfd] is a regular file; null for a pipe, a socket or anything else (CRY-021). */
    fun regularFileSize(pfd: ParcelFileDescriptor): Long?

    /** The normal file of the phone that [pfd] is; null: another thing, or one that its app serves as it is read. */
    fun phoneFile(pfd: ParcelFileDescriptor): PhoneFile? = null
}

/** A normal file of the phone: its [identity], and the [path] that the system gives of it. */
data class PhoneFile(
    val identity: FileIdentity,
    val path: String,
)

/** [DocumentCalls] on the device, through the door ([ForeignProviders]), cancellable where the API takes a signal. */
class AndroidDocumentCalls(
    private val providers: ForeignProviders,
) : DocumentCalls {
    override fun facts(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentFacts =
        providers.look(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), signal) { c ->
            if (!c.moveToFirst()) {
                null
            } else {
                val n = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val s = c.getColumnIndex(OpenableColumns.SIZE)
                DocumentFacts(
                    name = if (n >= 0 && !c.isNull(n)) c.getString(n) else null,
                    declaredSize = if (s >= 0 && !c.isNull(s)) c.getLong(s) else null,
                )
            }
        } ?: DocumentFacts(null, null)

    override fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor = providers.open(uri, signal)

    override fun deletes(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean =
        providers.look(uri, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), signal) { c ->
            val i = c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
            i >= 0 &&
                c.moveToFirst() &&
                !c.isNull(i) &&
                c.getInt(i) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE != 0
        } ?: false

    override fun mark(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentMark {
        val columns = arrayOf(OpenableColumns.SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        return providers.look(uri, columns, signal) { c ->
            val there = c.moveToFirst()

            fun long(column: String): Long? {
                val i = c.getColumnIndex(column)
                return if (!there || i < 0 || c.isNull(i)) null else c.getLong(i)
            }
            DocumentMark(long(OpenableColumns.SIZE), long(DocumentsContract.Document.COLUMN_LAST_MODIFIED))
        } ?: DocumentMark(null, null)
    }

    override fun delete(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean = providers.delete(uri, signal)

    override fun inside(uri: Uri): Boolean = providers.inside(uri)

    override fun checkError(pfd: ParcelFileDescriptor) = pfd.checkError()

    // `getStatSize` is `fstat`'s size for a regular file (or a link to one) and -1 for anything else.
    override fun regularFileSize(pfd: ParcelFileDescriptor): Long? = pfd.statSize.takeIf { it >= 0 }

    override fun phoneFile(pfd: ParcelFileDescriptor): PhoneFile? =
        try {
            val stat = Os.fstat(pfd.fileDescriptor)
            val path = Os.readlink("/proc/self/fd/${pfd.fd}")
            // `StorageManager.openProxyFileDescriptor`: `fstat` says a regular file, and each read waits for its app.
            val served = path.startsWith("/mnt/appfuse/") || !path.startsWith("/")
            PhoneFile(FileIdentities.of(stat), path).takeIf { OsConstants.S_ISREG(stat.st_mode) && !served }
        } catch (e: ErrnoException) {
            safeLog("picked: the kind of a file is not known", e)
            null
        }
}

/** A picked or shared document once its provider has given it: copied, or open if it is too large to be copied. */
sealed interface PickedDocument : Closeable {
    val name: String
}

/**
 * A document of more than the copy cap: never copied. It is still open, and [read] is what has been read of a pipe
 * whose size nobody had said. Hashed once, with [ProviderGate.hash].
 */
class LargeDocument internal constructor(
    val pfd: ParcelFileDescriptor,
    override val name: String,
    /** The size that its provider declared, if any. */
    internal val declaredSize: Long?,
    /** The size of a regular file, if it is one. */
    internal val regularSize: Long?,
    val file: PhoneFile?,
    internal val read: HashedBytes = HashedBytes(),
) : PickedDocument {
    override fun close() = pfd.close()
}

/** The SHA-256 of the bytes seen so far, and how many. */
internal class HashedBytes {
    private val digest = MessageDigest.getInstance("SHA-256")
    var size = 0L
        private set

    fun add(
        bytes: ByteArray,
        n: Int,
    ) {
        digest.update(bytes, 0, n)
        size += n
    }

    fun sha256(): String = digest.digest().joinToString("") { "%02x".format(it) }
}

/** The hash of a document read to its end, in lowercase hex; [sizeConfirmed] as in [StagedDocument]. */
class DocumentHash(
    val sha256: String,
    val size: Long,
    val sizeConfirmed: Boolean,
)

/**
 * A picked or shared document copied into a private file: [open] it to scan or quarantine it, then [close] it.
 * [sizeConfirmed] is false when nothing says the copy is the whole document (CRY-021): its scan is then partial.
 */
class StagedDocument internal constructor(
    val file: File,
    override val name: String,
    val size: Long,
    private val onClose: () -> Unit,
    val sizeConfirmed: Boolean = true,
) : PickedDocument {
    private val closed = AtomicBoolean()

    /** The private copy, read-only; its [OpenedFile.temp] is the copy (so the quarantine knows it is a local file). */
    fun open(): OpenedFile {
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        return OpenedFile(pfd, null, name, file)
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) onClose()
    }
}

/** What is known of a delete: [DELETED] (its provider answered), or [UNKNOWN] (anything else: it may be there). */
enum class Deletion { DELETED, UNKNOWN }

/**
 * The only way into another app's provider for a picked or shared document (spec Plan 5b §5.8; review of Task 24,
 * I1 and I2). Every such call is a Binder call that the calling thread cannot interrupt, so:
 *
 * - **Own threads, bounded:** they run on at most [maxThreads] threads of this gate, never on `Dispatchers.IO`
 *   (shared with the file queue and the quarantine). A call is awaited until its deadline and then **abandoned**: its
 *   `CancellationSignal` is cancelled, its descriptor closed, the caller goes on («No se pudo leer el archivo
 *   entero»), and whatever the call returns later is closed and deleted. When every thread is held by a provider that
 *   never answers, a new call is refused at once, never queued behind them.
 * - **Never under a lock of the app:** a document is first copied ([stage]) into a private file in [stagingDir]; the
 *   engine and the quarantine only ever read that copy, so the quarantine's lock never waits for a provider.
 * - **Bounded work:** at most [maxAnalyses] picked or shared files are analysed or moved at a time, in the whole
 *   process (the others wait their turn, in order, without a thread); a copy holds at most [copyCap] bytes (past it,
 *   the file is hashed as it comes and not copied: [take], [hash]) and all copies together at most [maxInFlightBytes].
 */
@Suppress("LongParameterList", "TooManyFunctions") // The gate's limits, each a seam for its test; one per question.
class ProviderGate internal constructor(
    private val calls: DocumentCalls,
    private val stagingDir: File,
    private val copyCap: Long = COPY_CAP,
    private val maxInFlightBytes: Long = MAX_IN_FLIGHT_BYTES,
    private val maxThreads: Int = MAX_THREADS,
    maxAnalyses: Int = MAX_ANALYSES,
) {
    constructor(providers: ForeignProviders, cacheDir: File) :
        this(AndroidDocumentCalls(providers), File(cacheDir, STAGING_DIR))

    private val bounded = BoundedCalls(maxThreads, "egtkorin-provider")
    private val analyses = Semaphore(maxAnalyses)
    private val inFlight = AtomicLong()
    private val stagingLock = Any()
    private var purged = false

    /** Threads inside a provider call now, those of abandoned calls included (never more than [maxThreads]). */
    val busyThreads: Int get() = bounded.busyThreads

    /** Bytes of private copies that exist now (never more than [maxInFlightBytes]). */
    val inFlightBytes: Long get() = inFlight.get()

    /** Runs [block] as one of the [MAX_ANALYSES] picked or shared files handled at a time; the others wait in order. */
    suspend fun <T> oneOfFew(block: suspend () -> T): T = analyses.withPermit { block() }

    /**
     * Copies [uri] (read-only) into a private file within [budgetMs]: the provider's name and declared size, then its
     * bytes, at most [copyCap]. Throws [IOException] if it could not be read whole in time: past the deadline, past the
     * cap, short of its declared size, failed by its provider, or with no thread or copy room left.
     *
     * A provider that declares no size and hands out a pipe (CRY-021): an unreliable pipe (`createPipe`) whose writer
     * stops half way ends like a whole one, and `checkError` cannot tell. The copy is then
     * [StagedDocument.sizeConfirmed] false («en caso de duda, rechazar»): only a declared size, or a regular file whose
     * `fstat` size is the copy's, confirms it.
     */
    @Suppress("TooGenericExceptionCaught") // Any failure deletes the copy and frees its room, then goes on.
    suspend fun stage(
        uri: Uri,
        budgetMs: Long,
    ): StagedDocument =
        when (val taken = take(uri, budgetMs)) {
            is StagedDocument -> {
                taken
            }

            is LargeDocument -> {
                taken.use { throw IOException("past the copy cap of $copyCap bytes") }
            }
        }

    /** [stage], but a document over [copyCap] is given open, without a copy. */
    @Suppress("TooGenericExceptionCaught", "LongMethod", "ThrowsCount") // From its facts to its copy.
    suspend fun take(
        uri: Uri,
        budgetMs: Long,
    ): PickedDocument {
        val abandoned = AtomicBoolean()
        val opened = AtomicReference<ParcelFileDescriptor?>()
        return call(
            budgetMs,
            onAbandon = {
                abandoned.set(true)
                opened.getAndSet(null)?.closeQuietly()
            },
            discard = PickedDocument::close,
        ) { signal ->
            val facts = calls.facts(uri, signal)
            val name = facts.name ?: uri.lastPathSegment.orEmpty()
            val target = newStagingFile()
            val reserved = AtomicLong()
            val free: () -> Unit = {
                target.delete()
                inFlight.addAndGet(-reserved.getAndSet(0))
            }
            try {
                val pfd = calls.open(uri, signal)
                opened.set(pfd)
                if (abandoned.get()) pfd.closeQuietly()
                // Null unless the descriptor is a regular file (not a pipe, not a socket): read before the copy.
                val statSize = calls.regularFileSize(pfd)
                val started = HashedBytes()
                val large = (statSize ?: facts.declaredSize ?: 0) > copyCap
                val size = if (large) null else copy(pfd, target, reserved, abandoned, started)
                if (size == null) {
                    free()
                    val file = calls.phoneFile(pfd)
                    val document = LargeDocument(pfd, name, facts.declaredSize, statSize, file, started)
                    // From here on it is the caller's; gone already if nobody waits for it.
                    if (opened.getAndSet(null) == null) throw IOException("abandoned")
                    return@call document
                }
                if (facts.declaredSize != null && facts.declaredSize != size) {
                    throw IOException("the provider gave $size bytes of the ${facts.declaredSize} it declared")
                }
                val confirmed = facts.declaredSize != null || statSize == size
                StagedDocument(target, name, size, free, confirmed)
            } catch (e: Throwable) {
                free()
                throw e
            } finally {
                opened.getAndSet(null)?.closeQuietly()
            }
        }
    }

    /**
     * The SHA-256 of [document], read to its end within [budgetMs] without a copy. Throws [IOException] if it is not
     * read whole: past the deadline, short of its size, or failed by its provider. Once.
     */
    suspend fun hash(
        document: LargeDocument,
        budgetMs: Long,
    ): DocumentHash {
        val abandoned = AtomicBoolean()
        return call(
            budgetMs,
            onAbandon = {
                abandoned.set(true)
                document.pfd.closeQuietly()
            },
        ) {
            val read = document.read
            val buffer = ByteArray(BUFFER)
            // Not closed here: the descriptor is the document's.
            val input = FileInputStream(document.pfd.fileDescriptor)
            while (true) {
                if (abandoned.get()) throw IOException("abandoned")
                val n = input.read(buffer)
                if (n < 0) break
                read.add(buffer, n)
            }
            calls.checkError(document.pfd)
            val sizes = listOfNotNull(document.declaredSize, document.regularSize)
            if (sizes.any { it != read.size }) throw IOException("the provider gave ${read.size} bytes of $sizes")
            DocumentHash(read.sha256(), read.size, sizeConfirmed = sizes.isNotEmpty())
        }
    }

    /** Opens the normal file of the phone at [uri] again, to read it by its pages; null if it is not one now. */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then it is not read.
    suspend fun open(
        uri: Uri,
        name: String,
        budgetMs: Long,
    ): OpenedFile? =
        try {
            call(budgetMs, discard = { it?.close() }) { signal ->
                val pfd = calls.open(uri, signal)
                val file = calls.phoneFile(pfd)
                if (file == null) pfd.closeQuietly()
                file?.let { OpenedFile(pfd, it.identity, name, null) }
            }
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: a large file was not opened again in time", e)
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: a large file was not opened again", e)
            null
        }

    /** Whether [uri]'s provider says it can delete it; false if it says no, fails or does not answer in [budgetMs]. */
    @Suppress("TooGenericExceptionCaught") // Whatever a provider does but «yes» is «cannot delete».
    suspend fun deletes(
        uri: Uri,
        budgetMs: Long,
    ): Boolean =
        try {
            call(budgetMs) { signal -> calls.deletes(uri, signal) }
        } catch (e: Exception) {
            safeLog("picked: provider flags unread", e)
            false
        }

    /** The size and the date of [uri] now; null if its provider failed or did not answer in [budgetMs]. */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then nothing is known of the document.
    suspend fun mark(
        uri: Uri,
        budgetMs: Long,
    ): DocumentMark? =
        try {
            call(budgetMs) { signal -> calls.mark(uri, signal) }
        } catch (e: TimeoutCancellationException) {
            safeLog("picked: size and date not given in time", e)
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("picked: size and date unread", e)
            null
        }

    /**
     * Asks [uri]'s provider to delete it, within [budgetMs], if it is still as [before] says (its [mark] from before
     * its copy was opened; null: not known). A size or a date that is now another one, or is not given any more, may
     * mean that somebody wrote in it: it is not asked. [Deletion.DELETED] only if it answered; whatever it
     * throws («there is none» too: a provider may say it of a document that it has), its death, or no answer in time,
     * is [Deletion.UNKNOWN] (it may still do it later).
     */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then what it did is unknown.
    suspend fun delete(
        uri: Uri,
        budgetMs: Long,
        before: DocumentMark?,
    ): Deletion =
        try {
            val answered =
                call(budgetMs) { signal ->
                    val same = before != null && before.holdsIn(calls.mark(uri, signal))
                    if (!same) safeLog("picked: the document may have changed, its delete is not asked", null)
                    same && calls.delete(uri, signal)
                }
            if (answered) Deletion.DELETED else Deletion.UNKNOWN
        } catch (e: Exception) {
            safeLog("picked: the provider's delete did not answer", e)
            Deletion.UNKNOWN
        }

    /** Whether a write or a delete of [uri] is still inside its provider ([ForeignProviders.inside]). */
    fun inside(uri: Uri): Boolean = calls.inside(uri)

    /** [BoundedCalls.call] on the gate's own threads. */
    internal suspend fun <T> call(
        budgetMs: Long,
        onAbandon: () -> Unit = {},
        discard: (T) -> Unit = {},
        work: (CancellationSignal) -> T,
    ): T = bounded.call(budgetMs, onAbandon, discard, work)

    /**
     * Copies [pfd] into [target], at most [copyCap] bytes, each one counted in [reserved] and in the gate's room. Null
     * if there are more: [started] is then the hash of the ones read so far.
     */
    private fun copy(
        pfd: ParcelFileDescriptor,
        target: File,
        reserved: AtomicLong,
        abandoned: AtomicBoolean,
        started: HashedBytes,
    ): Long? {
        val buffer = ByteArray(BUFFER)
        var total = 0L
        val input = ParcelFileDescriptor.AutoCloseInputStream(pfd)
        FileOutputStream(target).use { output ->
            while (total <= copyCap) {
                if (abandoned.get()) throw IOException("abandoned")
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                if (total <= copyCap) {
                    reserve(n.toLong(), reserved)
                    output.write(buffer, 0, n)
                }
            }
        }
        if (total > copyCap) {
            // What was copied, and the part that did not fit.
            target.inputStream().use { copied -> started.addAll(copied) }
            started.add(buffer, (total - started.size).toInt())
            return null
        }
        calls.checkError(pfd)
        return total
    }

    private fun HashedBytes.addAll(from: InputStream) {
        val buffer = ByteArray(BUFFER)
        while (true) {
            val n = from.read(buffer)
            if (n < 0) break
            add(buffer, n)
        }
    }

    private fun reserve(
        n: Long,
        reserved: AtomicLong,
    ) {
        while (true) {
            val now = inFlight.get()
            if (now + n > maxInFlightBytes) throw IOException("no room for more copies of shared files")
            if (inFlight.compareAndSet(now, now + n)) break
        }
        reserved.addAndGet(n)
    }

    /** A new private copy; the first one deletes what a dead process left (never one of this process's copies). */
    private fun newStagingFile(): File =
        synchronized(stagingLock) {
            if (!purged) {
                purged = true
                stagingDir.listFiles().orEmpty().forEach { it.delete() }
            }
            if (!stagingDir.isDirectory && !stagingDir.mkdirs()) throw IOException("no staging folder")
            File(stagingDir, "picked-" + UUID.randomUUID() + ".tmp").also {
                if (!it.createNewFile()) throw IOException("staging file exists")
            }
        }

    @Suppress("TooGenericExceptionCaught") // Cleaning up after a hostile provider must never throw.
    private inline fun quietly(block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            safeLog("picked: clean-up failed", e)
        }
    }

    private fun ParcelFileDescriptor.closeQuietly() = quietly { close() }

    companion object {
        /** The most picked or shared files analysed or moved at a time, in the whole process. */
        const val MAX_ANALYSES = 2

        /** The most threads ever inside another app's provider, abandoned calls included. */
        const val MAX_THREADS = 4

        /** The most one private copy holds: the engine's own cap for a pipe's copy (256 MiB). */
        const val COPY_CAP = 256L * 1024 * 1024

        /** The most all private copies hold together: one full copy per analysis at a time. */
        const val MAX_IN_FLIGHT_BYTES = MAX_ANALYSES * COPY_CAP

        /**
         * The issue of a copy whose size nothing confirms (CRY-021): the provider declared none and its descriptor is
         * not a regular file of the copy's size (a pipe, a socket). An unreliable pipe cut short ends like a whole one.
         */
        const val SIZE_UNCONFIRMED = "size_unconfirmed"

        private const val BUFFER = 64 * 1024
        private const val STAGING_DIR = "picked"
    }
}
