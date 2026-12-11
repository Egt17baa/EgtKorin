// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeout
import java.io.Closeable
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.util.UUID
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** What a provider says of a document before it is read: its name and the size it declares (either may be null). */
data class DocumentFacts(
    val name: String?,
    val declaredSize: Long?,
)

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

    /** `DocumentsContract.deleteDocument`: false if the provider refused; `FileNotFoundException` if it is gone. */
    fun delete(uri: Uri): Boolean

    /** Throws if the provider of a stream read to its end died or closed it with an error. */
    fun checkError(pfd: ParcelFileDescriptor)
}

/** [DocumentCalls] on the device, through the `ContentResolver`, each one cancellable where the API takes a signal. */
class AndroidDocumentCalls(
    private val resolver: ContentResolver,
) : DocumentCalls {
    override fun facts(
        uri: Uri,
        signal: CancellationSignal,
    ): DocumentFacts =
        resolver
            .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null, signal)
            ?.use { c ->
                if (!c.moveToFirst()) return@use null
                val n = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val s = c.getColumnIndex(OpenableColumns.SIZE)
                DocumentFacts(
                    name = if (n >= 0 && !c.isNull(n)) c.getString(n) else null,
                    declaredSize = if (s >= 0 && !c.isNull(s)) c.getLong(s) else null,
                )
            } ?: DocumentFacts(null, null)

    override fun open(
        uri: Uri,
        signal: CancellationSignal,
    ): ParcelFileDescriptor {
        val pfd = resolver.openFileDescriptor(uri, "r", signal)
        return pfd ?: throw FileNotFoundException("no descriptor")
    }

    override fun deletes(
        uri: Uri,
        signal: CancellationSignal,
    ): Boolean =
        resolver
            .query(uri, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null, signal)
            ?.use { c ->
                val i = c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
                i >= 0 &&
                    c.moveToFirst() &&
                    !c.isNull(i) &&
                    c.getInt(i) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE != 0
            } ?: false

    override fun delete(uri: Uri): Boolean = DocumentsContract.deleteDocument(resolver, uri)

    override fun checkError(pfd: ParcelFileDescriptor) = pfd.checkError()
}

/** A picked or shared document copied into a private file: [open] it to scan or quarantine it, then [close] it. */
class StagedDocument internal constructor(
    val file: File,
    val name: String,
    val size: Long,
    private val onClose: () -> Unit,
) : Closeable {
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

/** What the provider did with a delete: [DELETED] (or already gone), [REFUSED] (it said no), or [UNKNOWN]. */
enum class Deletion { DELETED, REFUSED, UNKNOWN }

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
 *   the file is not read whole) and all copies together at most [maxInFlightBytes].
 */
@Suppress("LongParameterList") // The gate's limits, each a seam for its test.
class ProviderGate internal constructor(
    private val calls: DocumentCalls,
    private val stagingDir: File,
    private val copyCap: Long = COPY_CAP,
    private val maxInFlightBytes: Long = MAX_IN_FLIGHT_BYTES,
    private val maxThreads: Int = MAX_THREADS,
    maxAnalyses: Int = MAX_ANALYSES,
) {
    constructor(resolver: ContentResolver, cacheDir: File) :
        this(AndroidDocumentCalls(resolver), File(cacheDir, STAGING_DIR))

    private val threadCount = AtomicInteger()
    private val executor =
        ThreadPoolExecutor(
            0,
            maxThreads,
            KEEP_ALIVE_S,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            ThreadFactory { r ->
                Thread(r, "egtkorin-provider-${threadCount.incrementAndGet()}").apply { isDaemon = true }
            },
        )
    private val analyses = Semaphore(maxAnalyses)
    private val inFlight = AtomicLong()
    private val stagingLock = Any()
    private var purged = false

    /** Threads inside a provider call now, those of abandoned calls included (never more than [maxThreads]). */
    val busyThreads: Int get() = executor.activeCount

    /** Bytes of private copies that exist now (never more than [maxInFlightBytes]). */
    val inFlightBytes: Long get() = inFlight.get()

    /** Runs [block] as one of the [MAX_ANALYSES] picked or shared files handled at a time; the others wait in order. */
    suspend fun <T> oneOfFew(block: suspend () -> T): T = analyses.withPermit { block() }

    /**
     * Copies [uri] (read-only) into a private file within [budgetMs]: the provider's name and declared size, then its
     * bytes, at most [copyCap]. Throws [IOException] if it could not be read whole in time: past the deadline, past the
     * cap, short of its declared size, failed by its provider, or with no thread or copy room left.
     */
    @Suppress("TooGenericExceptionCaught") // Any failure deletes the copy and frees its room, then goes on.
    suspend fun stage(
        uri: Uri,
        budgetMs: Long,
    ): StagedDocument {
        val abandoned = AtomicBoolean()
        val opened = AtomicReference<ParcelFileDescriptor?>()
        return call(
            budgetMs,
            onAbandon = {
                abandoned.set(true)
                opened.getAndSet(null)?.closeQuietly()
            },
            discard = StagedDocument::close,
        ) { signal ->
            val facts = calls.facts(uri, signal)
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
                val size = copy(pfd, target, reserved, abandoned)
                if (facts.declaredSize != null && facts.declaredSize != size) {
                    throw IOException("the provider gave $size bytes of the ${facts.declaredSize} it declared")
                }
                StagedDocument(target, facts.name ?: uri.lastPathSegment.orEmpty(), size, free)
            } catch (e: Throwable) {
                free()
                throw e
            } finally {
                opened.getAndSet(null)?.closeQuietly()
            }
        }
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

    /**
     * Asks [uri]'s provider to delete it, within [budgetMs]. [Deletion.REFUSED] only when it said no; a document
     * already gone is [Deletion.DELETED]; any other failure, or no answer in time, is [Deletion.UNKNOWN] (it may still
     * do it later).
     */
    @Suppress("TooGenericExceptionCaught") // A provider may throw anything: then what it did is unknown.
    suspend fun delete(
        uri: Uri,
        budgetMs: Long,
    ): Deletion =
        try {
            if (call(budgetMs) { calls.delete(uri) }) Deletion.DELETED else Deletion.REFUSED
        } catch (e: FileNotFoundException) {
            safeLog("picked: the document was already gone", e)
            Deletion.DELETED
        } catch (e: Exception) {
            safeLog("picked: the provider's delete did not answer", e)
            Deletion.UNKNOWN
        }

    /**
     * Runs [work] on one of the gate's threads and waits at most [budgetMs] for it. Past that (or if the caller is
     * cancelled) the signal is cancelled, [onAbandon] runs and the call is left behind: a value it returns later goes
     * to [discard]. No free thread: [IOException] at once.
     */
    @Suppress("TooGenericExceptionCaught") // Whatever the call throws goes to the caller.
    internal suspend fun <T> call(
        budgetMs: Long,
        onAbandon: () -> Unit = {},
        discard: (T) -> Unit = {},
        work: (CancellationSignal) -> T,
    ): T {
        val signal = CancellationSignal()
        return withTimeout(budgetMs) {
            suspendCancellableCoroutine { cont ->
                cont.invokeOnCancellation {
                    quietly { signal.cancel() }
                    quietly(onAbandon)
                }
                try {
                    executor.execute {
                        val value =
                            try {
                                work(signal)
                            } catch (e: Throwable) {
                                cont.resumeWithException(e)
                                return@execute
                            }
                        cont.resume(value) { _, left, _ -> quietly { discard(left) } }
                    }
                } catch (e: RejectedExecutionException) {
                    cont.resumeWithException(IOException("every provider thread is busy", e))
                }
            }
        }
    }

    /** Copies [pfd] into [target], at most [copyCap] bytes, each one counted in [reserved] and in the gate's room. */
    private fun copy(
        pfd: ParcelFileDescriptor,
        target: File,
        reserved: AtomicLong,
        abandoned: AtomicBoolean,
    ): Long {
        val buffer = ByteArray(BUFFER)
        var total = 0L
        val input = ParcelFileDescriptor.AutoCloseInputStream(pfd)
        FileOutputStream(target).use { output ->
            while (true) {
                if (abandoned.get()) throw IOException("abandoned")
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                if (total > copyCap) throw IOException("past the copy cap of $copyCap bytes")
                reserve(n.toLong(), reserved)
                output.write(buffer, 0, n)
            }
        }
        calls.checkError(pfd)
        return total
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

        private const val KEEP_ALIVE_S = 30L
        private const val BUFFER = 64 * 1024
        private const val STAGING_DIR = "picked"
    }
}
