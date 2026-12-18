// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.retryWhen
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** One file in the results ([name] and [folder] already clean, legal opinion C1). */
data class FileRow(
    val path: String,
    val name: String,
    val folder: String,
    val verdict: FileVerdict,
    val status: FileStatus,
    /**
     * A «Sin coincidencias» APK's risk level (`RiskLevel` name) when its rules found reasons (review S-I4): such a row
     * is listed, with its level, so that its sheet can be reached. Null for every other verdict and status (review
     * NA-1): a known match, a risk, an unscanned file or a partial analysis keeps its verdict's title.
     */
    val apkRisk: String? = null,
)

/** A stored row as the results show it. */
fun fileRow(row: FileScanResultEntity): FileRow =
    FileRow(
        path = row.path,
        name = FileTexts.nameOf(row.path),
        folder = FileTexts.folderOf(row.path).orEmpty(),
        verdict = row.verdict,
        status = row.status,
        apkRisk =
            row.apkRisk?.takeIf {
                row.apkReasons.isNotEmpty() && row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE
            },
    )

/**
 * A complete analysis with no match and nothing more to say: «Sin coincidencias», counted and never listed one by one
 * (spec §5.8). An APK with risk reasons has more to say ([FileRow.apkRisk], review S-I4).
 */
fun isNoMatch(row: FileRow): Boolean {
    val noMatch = row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE
    return noMatch && row.apkRisk == null
}

/** KNOWN_MALWARE, RISK, UNSCANNED, PARTIAL (no match, incomplete), an APK with reasons, then «Sin coincidencias». */
private fun gravity(row: FileRow): Int =
    when {
        row.verdict == FileVerdict.KNOWN_MALWARE -> 0
        row.verdict == FileVerdict.RISK -> 1
        row.verdict == FileVerdict.UNSCANNED -> 2
        row.status != FileStatus.COMPLETE -> 3
        !isNoMatch(row) -> 4
        else -> 5
    }

/** By gravity (KNOWN_MALWARE, RISK, UNSCANNED, PARTIAL), then by name, then by path. */
fun sortFileRows(rows: List<FileRow>): List<FileRow> =
    rows.sortedWith(
        compareBy<FileRow> { gravity(it) }
            .thenBy(String.CASE_INSENSITIVE_ORDER) { it.name }
            .thenBy { it.path },
    )

data class FilesListState(
    val loaded: Boolean = false,
    /** Only the rows with something to say, sorted ([sortFileRows]). */
    val rows: List<FileRow> = emptyList(),
    /** Files with «Sin coincidencias»: only counted. */
    val noMatch: Int = 0,
    /**
     * Files with no match found by another analyzer version, or with the current one unreadable (decisions-7 §17 V1):
     * neither listed nor counted as «Sin coincidencias»; the screen says they wait for a read at the current version.
     */
    val pendingAgain: Int = 0,
    /** The rows could not be read (logged, retried). */
    val unreadable: Boolean = false,
)

class FilesListActions(
    val onOpen: (String) -> Unit = {},
    val onBack: () -> Unit = {},
)

/** The file results ([Route.Files]): the stored rows, read and sorted on [dispatcher]; a failed read is retried. */
class FilesViewModel(
    rows: Flow<List<FileScanResultEntity>>,
    /** The analyzer's version now; null or a failure: unknown (no row is then «Sin coincidencias»). */
    analyzerVersion: Flow<Int?>,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("file list failed", e) })
    private val mutableState = MutableStateFlow(FilesListState())
    val state: StateFlow<FilesListState> = mutableState.asStateFlow()

    init {
        scope.launch {
            // A version that cannot be read is unknown: then no row is «Sin coincidencias» (decisions-7 §17 V1).
            combine(rows, unknownWhileFailing(analyzerVersion, log)) { stored, version -> read(stored, version) }
                .retryWithBackoff { e ->
                    log("file list unreadable", e)
                    mutableState.update { it.copy(loaded = true, unreadable = true) }
                }.collect { mutableState.value = it }
        }
    }

    private fun read(
        stored: List<FileScanResultEntity>,
        version: Int?,
    ): FilesListState {
        // A complete «Sin coincidencias» (an APK with reasons too: its level is that analysis') of another version.
        val (old, current) =
            stored.partition { r ->
                r.verdict == FileVerdict.NO_MATCH && r.status == FileStatus.COMPLETE &&
                    (version == null || r.analyzerVersion != version)
            }
        val (quiet, listed) = current.map(::fileRow).partition(::isNoMatch)
        return FilesListState(loaded = true, rows = sortFileRows(listed), noMatch = quiet.size, pendingAgain = old.size)
    }

    /**
     * Re-review-2 I-1: a version that cannot be read (the source fails) is unknown meanwhile, and read again with the
     * 1 s → 60 s backoff until it answers.
     */
    private fun unknownWhileFailing(
        source: Flow<Int?>,
        log: (String, Throwable?) -> Unit,
    ): Flow<Int?> =
        source.retryWhen { e, attempt ->
            if (e is CancellationException) throw e
            log("file list: analyzer version unreadable", e)
            emit(null)
            delay(minOf(VERSION_RETRY_MAX_MS, VERSION_RETRY_FIRST_MS shl minOf(attempt, VERSION_RETRY_SHIFT).toInt()))
            true
        }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        private const val VERSION_RETRY_FIRST_MS = 1_000L
        private const val VERSION_RETRY_MAX_MS = 60_000L
        private const val VERSION_RETRY_SHIFT = 6L

        fun factory(
            rows: () -> Flow<List<FileScanResultEntity>>,
            analyzerVersion: () -> Flow<Int?>,
        ): ViewModelProvider.Factory = viewModelFactory { initializer { FilesViewModel(rows(), analyzerVersion()) } }
    }
}
