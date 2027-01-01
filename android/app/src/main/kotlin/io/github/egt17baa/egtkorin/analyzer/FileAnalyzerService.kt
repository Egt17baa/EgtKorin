// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.apps.TrackerSignatures
import io.github.egt17baa.egtkorin.apps.sha256SelfCheck
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.safeLog
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The isolated analyzer (spec Plan 5b §4 B, §5.1): declared with `android:isolatedProcess="true"`, in its own process
 * `:analyzer`, not exported. It has no permission, no network and no access to the app's data or quarantine; it only
 * reads the read-only descriptors the app hands it and returns a bounded, untrusted reply. Only the app binds it, and
 * unbinding ends the process. `EgtKorinApplication` does nothing else in this process.
 */
class FileAnalyzerService : Service() {
    private val endpoint: AnalyzerEndpoint by lazy {
        AnalyzerEndpoint(
            native = KorinNative,
            engine = AnalyzerEngine(KorinNative) { assets.open(TRACKERS_ASSET) },
            appUid = applicationInfo.uid,
            callingUid = Binder::getCallingUid,
            watchdog = AnalyzerWatchdog(),
        )
    }

    override fun onBind(intent: Intent?): IBinder = endpoint

    private companion object {
        const val TRACKERS_ASSET = "trackers.json"
    }
}

/**
 * The analyzer's scan context, opened once, on the first call (a Binder thread, never the main one): the engine
 * must load, pass its SHA-256 self-check ([sha256SelfCheck]) and accept the APK's own `trackers.json` asset
 * (`nativeScanOpen(json, null)`: no hash list ever enters this process). If any of that fails the analyzer stays
 * unavailable for the life of the process and every call throws [IllegalStateException].
 */
internal class AnalyzerEngine(
    private val native: KorinNativeApi,
    private val trackers: () -> InputStream,
) {
    private val handle: Long? by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { open() }

    /** The open scan context. Throws [IllegalStateException] if the engine is not available here. */
    fun handle(): Long = handle ?: error("analyzer engine not available")

    @Suppress("TooGenericExceptionCaught") // Any failure to start leaves the analyzer unavailable, never crashing.
    private fun open(): Long? =
        try {
            when {
                !native.isEngineAvailable() -> null.also { safeLog("analyzer: engine not loaded") }
                !sha256SelfCheck(native) -> null.also { safeLog("analyzer: engine SHA-256 self-check failed") }
                else -> native.nativeScanOpen(TrackerSignatures(trackers).json(), null)
            }
        } catch (e: IOException) {
            null.also { safeLog("analyzer: trackers.json not readable", e) }
        } catch (e: RuntimeException) {
            null.also { safeLog("analyzer: scan context not opened", e) }
        } catch (e: LinkageError) {
            null.also { safeLog("analyzer: engine not linked", e) }
        }
}

/**
 * The analyzer's Binder interface. Every call checks, in this order: the caller is this app ([appUid], else
 * [SecurityException]); the arguments (a file or an image: one descriptor; an app: 1 to 64; none null; `budgetMs` 1
 * to 600 000, or 900 000 for a page; `dexBudgetBytes` 0 to 512 MiB; else [IllegalArgumentException]);
 * the engine ([IllegalStateException];
 * an image's QR does not need it, see [decodeQr]).
 * Engine errors come back as [IllegalStateException] too, which Binder carries to the client. The descriptors
 * received are this process's own copies and are closed when the call ends, whatever happens (an image's when its
 * decoder ends, see [decodeQr]). A call runs under the [watchdog].
 */
@Suppress("TooManyFunctions") // One override per call of the interface, and the checks they share.
internal class AnalyzerEndpoint(
    private val native: KorinNativeApi,
    private val engine: AnalyzerEngine,
    private val appUid: Int,
    private val callingUid: () -> Int,
    private val watchdog: AnalyzerWatchdog,
    private val qr: (ParcelFileDescriptor, Long) -> ByteArray = QrImageDecoder()::decode,
) : IFileAnalyzer.Stub() {
    override fun protocolVersion(): Int {
        checkCaller()
        engine.handle()
        return ANALYZER_PROTOCOL
    }

    /** [S13] One file's full analysis ([KorinNativeApi.nativeAnalyzeFileFd]): the untrusted `file` reply. */
    override fun analyzeFile(
        fd: ParcelFileDescriptor?,
        budgetMs: Long,
    ): ByteArray =
        closing(arrayOf(fd)) {
            checkCaller()
            require(fd != null) { "need a descriptor" }
            checkBudget(budgetMs)
            val handle = engine.handle()
            val raw = fd.fd
            engineCall { watchdog.watch(budgetMs) { native.nativeAnalyzeFileFd(handle, raw, budgetMs) } }
        }

    /** One page of a large file ([KorinNativeApi.nativeAnalyzeFilePage]), at low priority: the untrusted reply. */
    override fun analyzeFilePage(
        fd: ParcelFileDescriptor?,
        cursor: String?,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray =
        closing(arrayOf(fd)) {
            checkCaller()
            require(fd != null) { "need a descriptor" }
            require(cursor != null && cursor.toByteArray().size <= MAX_CURSOR_BYTES) { "cursor out of range" }
            require(pageMs in PAGE_MS) { "page budget out of range" }
            require(budgetMs in FILE_BUDGET_MS) { "budget out of range" }
            val handle = engine.handle()
            val raw = fd.fd
            engineCall {
                watchdog.watch(budgetMs) {
                    atLowPriority { native.nativeAnalyzeFilePage(handle, raw, cursor, pageMs, budgetMs) }
                }
            }
        }

    override fun analyzeAppFiles(
        fds: Array<out ParcelFileDescriptor?>?,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray =
        closing(fds.orEmpty()) {
            checkCaller()
            require(fds != null && fds.size in 1..MAX_FDS && fds.all { it != null }) { "need 1 to $MAX_FDS fds" }
            checkBudget(budgetMs)
            require(dexBudgetBytes in 0..MAX_DEX_BUDGET_BYTES) { "dex budget out of range" }
            val handle = engine.handle()
            val raw = IntArray(fds.size) { checkNotNull(fds[it]).fd }
            engineCall {
                watchdog.watch(budgetMs) { native.nativeAnalyzeAppFds(handle, raw, budgetMs, dexBudgetBytes) }
            }
        }

    /**
     * The QR codes of one image (Plan 5c Task 21). The caller and the arguments are checked as for a file (refused:
     * the descriptor is closed at once); after that it never throws for the image. [qr] runs on a thread of its own,
     * under the [watchdog] for as long as it runs, and owns the descriptor (it closes it when it ends, never while it
     * may still read it). The answer waits at most [budgetMs]: past that it is [QrReply.TIMED_OUT], and a decoder
     * still running then is left to the watchdog (or to the client's unbinding, which ends the process).
     */
    override fun decodeQr(
        fd: ParcelFileDescriptor?,
        budgetMs: Long,
    ): ByteArray {
        closingOnRefusal(fd) {
            checkCaller()
            require(fd != null) { "need a descriptor" }
            checkBudget(budgetMs)
        }
        val owned = checkNotNull(fd)
        val task =
            FutureTask {
                try {
                    watchdog.watch(budgetMs) { qr(owned, budgetMs) }
                } finally {
                    closeQuietly(owned)
                }
            }
        return try {
            qrThreads.execute(task)
            task.get(budgetMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            byteArrayOf(QrReply.TIMED_OUT)
        } catch (e: ExecutionException) {
            safeLog("analyzer: qr decoder failed (${e.cause?.javaClass?.simpleName})")
            byteArrayOf(QrReply.UNREADABLE)
        } catch (e: RejectedExecutionException) {
            closeQuietly(owned)
            safeLog("analyzer: qr decoder not started", e)
            byteArrayOf(QrReply.UNREADABLE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            byteArrayOf(QrReply.UNREADABLE)
        }
    }

    /** Runs the [checks] of a call; if one throws, [fd] is closed before it propagates. */
    @Suppress("TooGenericExceptionCaught") // Rethrown as it is: only the descriptor is closed on the way.
    private inline fun closingOnRefusal(
        fd: ParcelFileDescriptor?,
        checks: () -> Unit,
    ) {
        try {
            checks()
        } catch (e: RuntimeException) {
            fd?.let(::closeQuietly)
            throw e
        }
    }

    private fun closeQuietly(fd: ParcelFileDescriptor) {
        try {
            fd.close()
        } catch (e: IOException) {
            safeLog("analyzer: closing a descriptor failed", e)
        }
    }

    private fun checkCaller() {
        if (callingUid() != appUid) throw SecurityException("caller is not this app")
    }

    private fun checkBudget(budgetMs: Long) = require(budgetMs in 1..MAX_BUDGET_MS) { "budget out of range" }

    /** A native failure as an exception Binder carries ([IllegalStateException]); an unparcelable one would not. */
    @Suppress("TooGenericExceptionCaught") // Mapped, not swallowed: the client gets it as Unavailable.
    private fun <T> engineCall(call: () -> T): T =
        try {
            call()
        } catch (e: RuntimeException) {
            throw IllegalStateException("analysis failed: ${e.message}", e)
        } catch (e: LinkageError) {
            throw IllegalStateException("analyzer engine not linked", e)
        }

    private fun <T> closing(
        fds: Array<out ParcelFileDescriptor?>,
        call: () -> T,
    ): T =
        try {
            call()
        } finally {
            fds.forEach { fd ->
                try {
                    fd?.close()
                } catch (e: IOException) {
                    safeLog("analyzer: closing a descriptor failed", e)
                }
            }
        }

    private companion object {
        /** The QR decoders' threads: one that hangs keeps its own until the watchdog or the unbinding ends it. */
        val qrThreads: ExecutorService =
            Executors.newCachedThreadPool { task -> Thread(task, "analyzer-qr").apply { isDaemon = true } }

        const val MAX_FDS = 64
        const val MAX_BUDGET_MS = 600_000L
        const val MAX_DEX_BUDGET_BYTES = 512L * 1024 * 1024
    }
}
