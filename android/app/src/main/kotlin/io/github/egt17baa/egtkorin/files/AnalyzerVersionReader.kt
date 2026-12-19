// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.retryWhen
import java.io.IOException

/**
 * The analyzer's version (`ANALYZER_VERSION`), the one reader of it for the file queue, the app scanner, the full scan
 * and the file module (decisions-7 §17 V1, re-review-2 I-1). [version] is a native call: it is made only once
 * [available] says the native library is loaded (and loads it), never before, so a process that has not loaded the
 * library yet does not read «unknown». A version that cannot be read is null here, never a crash.
 */
class AnalyzerVersionReader(
    /** `KorinNativeApi.isEngineAvailable`: loads the library if it is not loaded, and says whether it is. */
    private val available: () -> Boolean,
    /** `KorinNativeApi.nativeAnalyzerVersion`. */
    private val version: () -> Int,
) {
    @Suppress("TooGenericExceptionCaught") // A native call: whatever it throws is an unknown version.
    fun read(): Int? =
        try {
            if (available()) version() else null
        } catch (e: Exception) {
            safeLog("analyzer version unreadable", e)
            null
        } catch (e: LinkageError) {
            safeLog("analyzer version unreadable", e)
            null
        }

    /**
     * The version as a source for the screens: an unknown version is a **failure** (thrown), so that their retry runs
     * until it reads, instead of keeping «unknown» for as long as they collect.
     */
    fun flow(): Flow<Int> = flow { emit(read() ?: throw IOException("analyzer version unknown")) }
}

/**
 * A screen's view of [AnalyzerVersionReader.flow] (re-review-2 I-1), or of another source it decides by ([what] names
 * it in the log, GAP-2: the hash list installed now): while it cannot be read it is unknown (null, logged), and it is
 * read again with the 1 s → 60 s backoff until it answers.
 */
internal fun <T : Any> Flow<T?>.unknownWhileFailing(
    log: (String, Throwable?) -> Unit,
    what: String = "analyzer version",
): Flow<T?> =
    retryWhen { e, attempt ->
        if (e is CancellationException) throw e
        log("$what unreadable", e)
        emit(null)
        delay(minOf(VERSION_RETRY_MAX_MS, VERSION_RETRY_FIRST_MS shl minOf(attempt, VERSION_RETRY_SHIFT).toInt()))
        true
    }

private const val VERSION_RETRY_FIRST_MS = 1_000L
private const val VERSION_RETRY_MAX_MS = 60_000L
private const val VERSION_RETRY_SHIFT = 6L
