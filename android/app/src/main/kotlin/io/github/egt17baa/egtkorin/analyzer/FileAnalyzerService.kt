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
 * [SecurityException]); the arguments (a file: one descriptor; an app: 1 to 64; none null; `budgetMs` 1 to
 * 600 000; `dexBudgetBytes` 0 to 512 MiB; else [IllegalArgumentException]); the engine ([IllegalStateException]).
 * Engine errors come back as [IllegalStateException] too, which Binder carries to the client. The descriptors
 * received are this process's own copies and are closed when the call ends, whatever happens. A call runs under the
 * [watchdog].
 */
internal class AnalyzerEndpoint(
    private val native: KorinNativeApi,
    private val engine: AnalyzerEngine,
    private val appUid: Int,
    private val callingUid: () -> Int,
    private val watchdog: AnalyzerWatchdog,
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
        const val MAX_FDS = 64
        const val MAX_BUDGET_MS = 600_000L
        const val MAX_DEX_BUDGET_BYTES = 512L * 1024 * 1024
    }
}
