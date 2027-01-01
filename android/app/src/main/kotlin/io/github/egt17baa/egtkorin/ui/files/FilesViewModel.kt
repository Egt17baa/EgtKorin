// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileRowGroup
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.groupsForScreen
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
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
    /**
     * A «Sin coincidencias» APK with reasons of another analyzer version (or with the version now
     * unknown). Bad news is never hidden by «pending»: it is listed, marked pending, with no level shown as current.
     */
    val pendingAgain: Boolean = false,
    /**
     * D-4: a read of 0 bytes and nothing else ([FileLimits.readEmpty]). Titled «Leído vacío»,
     * never «Análisis parcial», and kept out of [FilesListState.rows]: such files are counted on one line, last.
     */
    val readEmpty: Boolean = false,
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
        readEmpty = FileLimits.readEmpty(row),
    )

/**
 * A complete analysis with no match and nothing more to say: «Sin coincidencias», counted and never listed one by one
 * (spec §5.8). An APK with risk reasons has more to say ([FileRow.apkRisk], review S-I4).
 */
fun isNoMatch(row: FileRow): Boolean {
    val noMatch = row.verdict == FileVerdict.NO_MATCH && row.status == FileStatus.COMPLETE
    return noMatch && row.apkRisk == null && !row.pendingAgain
}

/**
 * KNOWN_MALWARE, RISK, UNSCANNED, PARTIAL (no match, incomplete), an APK with reasons, «Sin coincidencias», and last
 * the files read empty (never among the failures, in any list).
 */
private fun gravity(row: FileRow): Int =
    when {
        row.verdict == FileVerdict.KNOWN_MALWARE -> 0
        row.verdict == FileVerdict.RISK -> 1
        row.verdict == FileVerdict.UNSCANNED -> 2
        row.readEmpty -> READ_EMPTY_LAST
        row.status != FileStatus.COMPLETE -> 3
        !isNoMatch(row) -> 4
        else -> 5
    }

private const val READ_EMPTY_LAST = 6

/** By gravity (KNOWN_MALWARE, RISK, UNSCANNED, PARTIAL, …, read empty last), then by name, then by path. */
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
     * Files with no match found by another analyzer version, or with the current one unreadable:
     * never counted as «Sin coincidencias»; the screen says they wait for a read at the current version. Listed only
     * with reasons, marked [FileRow.pendingAgain].
     */
    val pendingAgain: Int = 0,
    /**
     * D-4: the files read empty, by name. Never among [rows]: the screen counts them on one
     * line, placed last, that opens their list.
     */
    val readEmpty: List<FileRow> = emptyList(),
    /**
     * GAP-2: files with no match whose hashes were compared with an older hash list than
     * the one installed now, or with none or an unknown one installed ([FileTexts.notRematched]): never counted as
     * «Sin coincidencias»; the screen says they have not been compared with the installed list yet. An APK with
     * reasons among them stays listed with its level (an analysis at the current version), never «Sin coincidencias».
     */
    val notRematched: Int = 0,
    /** No verified hash list is installed now, or it cannot be read: [notRematched] rows are said with that text. */
    val noHashList: Boolean = false,
    /** The rows could not be read (logged, retried). */
    val unreadable: Boolean = false,
    /** `generated_at` of the hash list installed now; null: none, or it cannot be read ([noHashList]'s text). */
    val hashListAt: Long? = null,
    /** The clock, asked when the screen becomes visible and every minute while it is; 0: not asked yet. */
    val nowMs: Long = 0,
    /** Whether the list of [hashListAt] came out whole. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
) {
    /** There is some stored result. */
    private val anyResult: Boolean
        get() = noMatch + pendingAgain + notRematched > 0 || rows.isNotEmpty() || readEmpty.isNotEmpty()

    /**
     * There is some stored result and a hash list installed that is not known to have come out whole: said once, at the
     * top ([FileTexts.wholenessText]). None installed has its own text ([noHashList]).
     */
    val wholenessText: Int?
        get() = if (anyResult && hashListAt != null) FileTexts.wholenessText(hashListWhole) else null

    /**
     * There is some stored result and the installed hash list is old, or dated after the clock: the screen says it
     * once. The count of [noMatch] and the rows stay as they are.
     */
    val listsOld: Boolean
        get() = anyResult && ListsAge.isOldList(hashListAt, nowMs)
}

class FilesListActions(
    val onOpen: (String) -> Unit = {},
    val onBack: () -> Unit = {},
)

/** The stored rows as the list reads them: counted by groups, and by pages only those of a group it has to show. */
class StoredFiles(
    val groups: Flow<List<FileRowGroup>>,
    /** The groups as they are at this moment. */
    val now: suspend () -> List<FileRowGroup>,
    val rowsOf: suspend (FileRowGroup) -> List<FileRow>,
) {
    constructor(dao: FileScanDao) :
        this(dao.groupsForScreen(null), dao::groups, { group -> dao.ofGroup(group, ::fileRow) })
}

/** The file results ([Route.Files]): the stored rows, read and sorted on [dispatcher]; a failed read is retried. */
@Suppress("LongParameterList") // One flow per source, and three that only tests give.
class FilesViewModel(
    private val files: StoredFiles,
    /** The analyzer's version now; null or a failure: unknown (no row is then «Sin coincidencias»). */
    analyzerVersion: Flow<Int?>,
    /**
     * `generated_at` of the verified hash list installed now (the module's `hashListAt`); null or a failure: none or
     * unknown (GAP-2: no row is then «Sin coincidencias»).
     */
    hashListAt: Flow<Long?>,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    log: (String, Throwable?) -> Unit = ::safeLog,
    /** Wall clock (ms) for the age of the installed hash list. */
    private val clock: () -> Long = System::currentTimeMillis,
    /** Whether that list came out whole; a failure: not known. */
    hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("file list failed", e) })
    private val mutableState = MutableStateFlow(FilesListState())
    val state: StateFlow<FilesListState> = mutableState.asStateFlow()
    private val ages = WhileVisible(scope) { mutableState.update { it.copy(nowMs = clock()) } }

    init {
        scope.launch {
            // A version that cannot be read is unknown: then no row is «Sin coincidencias».
            val listAt = hashListAt.unknownWhileFailing(log, "hash list")
            val wholes = hashListWhole.unknownWhileFailing(log, "hash list")
            val versions = analyzerVersion.unknownWhileFailing(log)
            combine(files.groups, versions, listAt, wholes) { stored, version, at, whole ->
                whole(stored, version, at).copy(hashListWhole = whole ?: ListWhole.NOT_KNOWN)
            }.retryWithBackoff { e ->
                log("file list unreadable", e)
                mutableState.update { it.copy(loaded = true, unreadable = true) }
            }.collect { mutableState.value = it }
        }
    }

    /** The screen became visible ([shown]) or hidden: the clock is asked at once and every minute while it is. */
    fun visible(shown: Boolean) = ages.visible(shown)

    /**
     * [read] of [stored]; once more, over the groups counted again, when one of them had fewer rows left than it
     * counted: a row written in between is in another group, and would be in none of the rows read.
     */
    private suspend fun whole(
        stored: List<FileRowGroup>,
        version: Int?,
        listAt: Long?,
    ): FilesListState {
        var fewer = false
        val first =
            read(stored, version, listAt) { group ->
                files.rowsOf(group).also { if (it.size < group.total) fewer = true }
            }
        return if (fewer) read(files.now(), version, listAt, files.rowsOf) else first
    }

    private suspend fun read(
        groups: List<FileRowGroup>,
        version: Int?,
        listAt: Long?,
        rows: suspend (FileRowGroup) -> List<FileRow>,
    ): FilesListState {
        suspend fun rowsOf(read: List<Pair<FileRowGroup, FileScanResultEntity>>) = read.flatMap { rows(it.first) }

        val samples = groups.map { it to it.sample() }
        val (old, current) = samples.partition { (_, r) -> FileTexts.pendingAgain(r, version) }
        // GAP-2: a no-match compared with an older list (or none) is counted apart, never «Sin coincidencias».
        val (unmatched, matched) = current.partition { (_, r) -> FileTexts.notRematched(r, listAt) }
        // With nothing to say whichever its row is: only counted. An APK with reasons is read to know its level.
        val (silent, read) = matched.partition { (_, r) -> r.apkReasons.isEmpty() && isNoMatch(fileRow(r)) }
        val (quiet, said) = rowsOf(read).partition(::isNoMatch)
        // D-4: the files read empty are never among the listed rows; one line counts them.
        val (empty, listed) = said.partition { it.readEmpty }
        // Bad news is never hidden by «pending»: an old APK with reasons stays listed, marked.
        val kept = rowsOf(old.filter(::hasReasons)).map { it.copy(apkRisk = null, pendingAgain = true) }
        // An APK with reasons stays listed with its level: that analysis is of the current version (S-I4).
        val unmatchedApks = rowsOf(unmatched.filter(::hasReasons))
        // A row written again between two reads may have come in both: its file is listed once.
        val shown = sortFileRows(listed + kept + unmatchedApks).distinctBy { it.path }
        val paths = shown.mapTo(HashSet()) { it.path }
        return FilesListState(
            loaded = true,
            rows = shown,
            noMatch = silent.sumOf { (group, _) -> group.total } + quiet.size,
            pendingAgain = old.sumOf { (group, _) -> group.total },
            readEmpty = sortFileRows(empty.filterNot { it.path in paths }).distinctBy { it.path },
            notRematched = unmatched.sumOf { (group, _) -> group.total },
            noHashList = listAt == null,
            hashListAt = listAt,
            nowMs = clock(),
        )
    }

    private fun hasReasons(group: Pair<FileRowGroup, FileScanResultEntity>) = group.second.apkReasons.isNotEmpty()

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            files: () -> StoredFiles,
            analyzerVersion: () -> Flow<Int?>,
            hashListAt: () -> Flow<Long?>,
            hashListWhole: () -> Flow<ListWhole>,
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer {
                    FilesViewModel(files(), analyzerVersion(), hashListAt(), hashListWhole = hashListWhole())
                }
            }
    }
}
