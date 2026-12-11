// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException

/** What a run of [FileScanWorker] does. Task 20 adds `WEEKLY` and `MANUAL` [S12]. */
enum class FileScanMode {
    /** The 15-minute check (spec §5.4): a recovery scan of the watched folders, scanned as one pass. */
    PERIODIC,
}

/**
 * One run of the file scan in the mode of its input data ([KEY_MODE]); [run] does the work and says whether it
 * finished. A run that did not finish asks to run again ([Result.retry]); a stopped worker lets the cancellation
 * through; work without a known mode fails.
 */
class FileScanWorker internal constructor(
    context: Context,
    params: WorkerParameters,
    private val run: suspend (FileScanMode) -> Boolean,
) : CoroutineWorker(context, params) {
    constructor(context: Context, params: WorkerParameters) : this(context, params, { mode -> graphRun(context, mode) })

    @Suppress("TooGenericExceptionCaught") // A run that cannot even start is retried, never a crash.
    override suspend fun doWork(): Result {
        val mode = FileScanMode.entries.firstOrNull { it.name == inputData.getString(KEY_MODE) }
        if (mode == null) {
            safeLog("file scan: work without a known mode")
            return Result.failure()
        }
        return try {
            if (run(mode)) Result.success() else Result.retry()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: $mode work failed", e)
            Result.retry()
        }
    }

    companion object {
        const val KEY_MODE = "mode"

        private suspend fun graphRun(
            context: Context,
            mode: FileScanMode,
        ): Boolean {
            val graph = (context.applicationContext as EgtKorinApplication).graph
            return when (mode) {
                FileScanMode.PERIODIC -> graph.periodicFileCheck()
            }
        }
    }
}

/**
 * The 15-minute check [S12] (spec Plan 5b §5.4): «Acceso a todos los archivos» is read first ([checkAccess]); then a
 * recovery scan ([recovery]) lists the watched folders, and what it finds new or changed is scanned at once as one pass
 * ([scan], cause [ScanCause.PERIODIC]), inside the worker, so the run ends when its files are done. Without access
 * nothing is read. True when the pass ran to its end (a pass stopped for the analyzer's deaths is not: retried).
 */
class PeriodicFileCheck(
    private val checkAccess: () -> Boolean,
    private val recovery: (FileOffers) -> RecoveryScan,
    private val scan: suspend (Collection<String>, ScanCause) -> PassResult,
) {
    suspend fun run(): Boolean {
        if (!checkAccess()) return true
        val paths = LinkedHashSet<String>()
        recovery { path -> paths.add(path) || true }.run()
        return !scan(paths, ScanCause.PERIODIC).stoppedForCrashes
    }
}
