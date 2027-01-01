// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions") // The state, and one function per part that reads it.

package io.github.egt17baa.egtkorin.ui.files

import android.content.res.Resources
import android.os.Build
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileRowGroup
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.CheckAge
import io.github.egt17baa.egtkorin.files.CheckStamp
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.FileScanProgress
import io.github.egt17baa.egtkorin.files.FullScanCursor
import io.github.egt17baa.egtkorin.files.QuarantineUsage
import io.github.egt17baa.egtkorin.files.RealtimeSupport
import io.github.egt17baa.egtkorin.files.WatchCoordinator
import io.github.egt17baa.egtkorin.files.WatchCoverage
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Why the file module, switched on, does not back «Estás protegido» yet (spec Plan 5b §5.10, «Huecos»; item 15 of the
 * final wave for the last three).
 */
enum class FilesGap {
    NO_ACCESS,
    FIRST_FULL_SCAN_PENDING,

    /** No verified `hashes` list is installed: no file can be compared with the known-malware list. */
    NO_HASH_LIST,

    /** The analyzer stopped answering on the last pass, or a stored file says it could not run. */
    ANALYZER_NOT_ANSWERING,

    /** Some file with a hash was not yet matched with the list installed now (review S-I2). */
    NOT_REMATCHED,

    /** Some file is only hashed (its analysis was cut) or could not be analysed. */
    SOME_UNANALYSED,

    /** A file over 256 MiB waits to be read inside, or even to be hashed ([FileLimits.waits]). */
    LARGE_PENDING,

    /**
     * Some file that would back a positive was analysed by another analyzer version (or the
     * current one cannot be read): it waits for its read at the current version.
     */
    ANALYZER_UPDATED,

    /** The hash list installed came out incomplete: it may miss something that another version has. */
    LIST_INCOMPLETE,

    /** Nobody knows whether it did. */
    LIST_NOT_KNOWN,

    /** No full pass is known to have ended in the last 8 days (audit C-4). */
    WEEKLY_OVERDUE,

    /** No watcher covers everything and the 15-minute check is not known to have run in 45 minutes (audit C-4). */
    PERIODIC_OVERDUE,

    /** The watch is behind (a refused offer, or a long backlog): files are known to wait unanalysed (review I-1). */
    WATCH_DELAYED,

    /** File alerts cannot be shown (notifications or their channel off): a risk would reach no one (audit C-6). */
    NOTIFICATIONS_OFF,
}

/**
 * The file antimalware as the UI sees it (spec Plan 5b §5.8, §5.10). The default is the fail-safe one: off, without
 * access, nothing claimed.
 *
 * [watch] alone never says whether the module is on or has access (it reads PERIODIC then, Task 19): the card and the
 * tab decide «off» and «no access» from [enabled] and [access] first (Task 19 concern 1).
 */
data class FilesModuleState(
    val enabled: Boolean = false,
    /** «Acceso a todos los archivos» read as granted; false when missing and when unknown ([accessUnknown]). */
    val access: Boolean = false,
    /** Not read yet: no watch is claimed (review S-m5). */
    val watch: WatchMode = WatchMode.UNSCHEDULED,
    /** Why the watch is [WatchMode.STOPPED] (`WatchCoordinator.stoppedReason`). */
    val watchStoppedReason: String? = null,
    /** The folders watched in real time now. */
    val folders: List<String> = emptyList(),
    /** The first full pass that went through everything ended (`FullScanCursor.initialDoneMs`). */
    val initialFullDone: Boolean = false,
    /** «Análisis completo» (`files-full`) is RUNNING. */
    val fullRunning: Boolean = false,
    val progress: FileScanProgress = FileScanProgress.IDLE,
    /** Rows of files with a path that match the known-malware list and are still in place (moved files have none). */
    val threats: Int = 0,
    val risks: Int = 0,
    /** Rows that could not be analysed (`UNSCANNED`). */
    val unscanned: Int = 0,
    val quarantine: QuarantineUsage = QuarantineUsage.EMPTY,
    /** Three analyzer deaths in a row stopped the last pass (`FileScanQueue.analyzerUnstable`). */
    val analyzerUnstable: Boolean = false,
    /** A file alert would be shown now (`FileAlerts.canPost`); false until read (review m1: unknown is not allowed). */
    val notificationsAllowed: Boolean = false,
    /**
     * The settings, the full scan cursor, the rows, the quarantine or the watch could not be read: nothing is claimed.
     */
    val unreadable: Boolean = false,
    /** The permission could not be read (`StorageAccessMonitor.state` is null): never shown as granted or missing. */
    val accessUnknown: Boolean = false,
    /**
     * Rows with no match whose analysis is incomplete (listed as «Análisis parcial», never «Sin coincidencias»). A
     * file read empty is not one of them: it is counted in [readEmpty].
     */
    val partial: Int = 0,
    /**
     * Of [partial], the rows whose incompleteness is a **failure**: every issue but a declared
     * limit alone ([FileLimits.declaredOnly]: `hash_only_format`, and `read_empty`, a read of 0 bytes), an
     * unknown code and a partial row without any issue included. Only these hold the module; a format only hashed is
     * still listed and counted in [partial], a file read empty in [readEmpty], and neither is ever «Sin coincidencias».
     */
    val partialFailures: Int = 0,
    /** The large files that wait to be read inside, or to be hashed: nothing failed, and the module waits for them. */
    val largePending: Int = 0,
    /**
     * Stored rows that are a read of 0 bytes and nothing else ([FileLimits.readEmpty]), those of a
     * removable volume that is away included (re-review m-5). While there is one, the card's line of the
     * last pass counts them ([fullNoMatchBare]).
     */
    val readEmpty: Int = 0,
    /** Folders under the watched ones left to the 15-minute check (over the 64 folders a watch may hold). */
    val overflowFolders: Int = 0,
    /** A full pass started and has not reached the end of its walk: it goes on when its conditions hold. */
    val fullPassPending: Boolean = false,
    /** Files the pass in progress (or, once it ended, the last pass) went through. */
    val fullExamined: Int = 0,
    /** When the last pass reached the end of its walk (complete or not: see [fullTruncated], [fullUnlisted]). */
    val lastFullDoneMs: Long? = null,
    /** When the last complete pass started (`FullScanCursor.lastCompleteMs`; null: none known). */
    val lastCompleteFullMs: Long? = null,
    /** What that pass found (a known match or a risk). */
    val lastFullFound: Int? = null,
    /** The analyzer version the last complete pass ran wholly at (`FullScanCursor.completeVersion`; null: none). */
    val lastCompleteFullVersion: Int? = null,
    /** The pass met a cap of the walk (too many files or folders, too deep): it did not go through everything. */
    val fullTruncated: Boolean = false,
    /** The pass passed over a folder it could not read: it did not go through everything. */
    val fullUnlisted: Boolean = false,
    /** «Vigilancia de Descargas en tiempo real» as the user set it (`Settings.realtimeWatch`); what runs is [watch]. */
    val realtimeSetting: Boolean = true,
    /**
     * Whether this Android version is one where real time was measured ([RealtimeSupport]): on any other the switch is
     * not shown (legal opinion of the final review, I2 and its condition C11), since
     * only the 15-minute check runs there.
     */
    val realtimeAvailable: Boolean = RealtimeSupport.supported(Build.VERSION.SDK_INT),
    /**
     * [enabled] comes from a read of the settings. False before the first read and while they cannot be read: then
     * «off» is not known, and an [unreadable] module makes the shield Unknown (review I1), never the Plan 5a one.
     */
    val settingRead: Boolean = true,
    /**
     * `generated_at` of the verified `hashes` list installed now; null when there is none and when unreadable (the
     * app scanner reads the same source, review S-I2).
     */
    val hashListAt: Long? = null,
    /** The `hashesListAtUnix` of the rows with a hash and a final analysis: the lists they were matched with. */
    val rowListTimes: Set<Long?> = emptySet(),
    /** Rows only hashed (`HASHED`): their analysis was cut and is taken again by a later pass. */
    val hashed: Int = 0,
    /** Rows whose analysis says the analyzer did not answer. */
    val unanswered: Int = 0,
    /**
     * Rows whose analysis says the in-app engine could not run, or that no hash list was there (review S-m1): not
     * fully analysed, which is not the analyzer's silence.
     */
    val unanalysed: Int = 0,
    /**
     * [hashListAt] has been read, or its read failed (then it is null: no list). False only until the first read
     * (review S-m2): meanwhile the shield is still checking, nothing is claimed and no gap line is shown.
     */
    val hashListRead: Boolean = true,
    /** Offered files waiting for the queue (`FileScanQueue.waiting`). */
    val queued: Int = 0,
    /**
     * A possible loss (the queue refused an offer, the debouncer's cap, an inotify burst, an unreadable stamp), and no
     * recovery scan that started after it has offered everything since.
     */
    val watchBehind: Boolean = false,
    /** When the 15-minute check last ran to its end (null: no record). */
    val periodicStamp: CheckStamp? = null,
    /** The clocks now, read again every minute (null: not read, so every age is unknown and overdue). */
    val clock: ClockNow? = null,
    /** The analyzer's version now (`ANALYZER_VERSION`); null when it cannot be read. */
    val analyzerVersion: Int? = null,
    /** [analyzerVersion] has been read, or its read failed (then it is null). False only until the first read. */
    val analyzerVersionRead: Boolean = true,
    /**
     * The `analyzerVersion` of every row that would back a positive ([FileLimits.backsPositive]): a complete «Sin
     * coincidencias» or a declared limit alone. Failure rows are not here: they hold the module on their own.
     */
    val positiveVersions: Set<Int> = emptySet(),
    /** Whether the list of [hashListAt] came out whole; not read, or its read failed: not known. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
) {
    /** The 15-minute check has no run within [CheckAge.PERIODIC_BOUND_MS] (audit C-4, K-3). */
    val periodicOverdue: Boolean get() = CheckAge.overdue(periodicStamp, clock, CheckAge.PERIODIC_BOUND_MS)

    /**
     * No complete full pass ended within [CheckAge.WEEKLY_BOUND_MS] (audit C-4, K-3; review I-2: a truncated or
     * unlisted pass does not count, and no record is overdue).
     */
    val weeklyOverdue: Boolean get() = CheckAge.wallOverdue(lastCompleteFullMs, clock, CheckAge.WEEKLY_BOUND_MS)

    /**
     * A running watch is behind (audit D-1): the queue refused an offer, or [FILES_DELAY_SHOWN] files or more wait.
     * Then it is never shown as «Tiempo real», but as delayed, with the files waiting.
     */
    val watchDelayed: Boolean
        get() =
            (watch == WatchMode.REALTIME || watch == WatchMode.PARTIAL) &&
                (watchBehind || queued >= FILES_DELAY_SHOWN)

    /**
     * The module backs «Estás protegido» (spec §5.10, [S14]): on, with the permission read as granted, its first full
     * pass that went through everything done, and its state readable. The 15-minute check is protection too, so a
     * [WatchMode.STOPPED] real-time watch does not lower it. Item 15 (CI I4): also a verified hash list installed, the
     * analyzer answering, and no file left only hashed, not analysed or analysed in part ([analysisGap], ruling m6).
     * Audit C-4 and C-6: the checks run in time, and a file alert can be shown ([checksGap]).
     */
    val protects: Boolean
        get() =
            enabled && access && !accessUnknown && initialFullDone && !unreadable && hashListRead &&
                analyzerVersionRead && analysisGap == null && checksGap == null

    /** Only with the module on: off is not a gap (the user's decision, 2026-12-10). */
    val gap: FilesGap?
        get() =
            when {
                !enabled || protects -> null
                !access -> FilesGap.NO_ACCESS
                !initialFullDone -> FilesGap.FIRST_FULL_SCAN_PENDING
                !hashListRead || !analyzerVersionRead -> null
                else -> analysisGap ?: checksGap
            }

    /**
     * The checks that back the claim have not run in time (audit C-4): the full scan in 8 days, and the 15-minute check
     * in 45 minutes, both whatever the mode (the check is the net for what the watch cannot
     * see); a delayed watch is a gap of its own ([watchDelayed], review I-1); and a file alert can be shown (C-6: a
     * risk found while they are off reaches no one).
     */
    private val checksGap: FilesGap?
        get() =
            when {
                weeklyOverdue -> FilesGap.WEEKLY_OVERDUE
                periodicOverdue -> FilesGap.PERIODIC_OVERDUE
                watchDelayed -> FilesGap.WATCH_DELAYED
                !notificationsAllowed -> FilesGap.NOTIFICATIONS_OFF
                else -> null
            }

    /**
     * What keeps the files' analysis from backing the claim, whatever the access and the first pass. Ruling m6 as
     * amended: a partial analysis that is a failure (a time or size limit, an encrypted or
     * broken archive, any code this app does not know) keeps the module partial until the file is analysed complete
     * or gone; it is never acknowledged away. A declared limit alone (`hash_only_format`) does not: the file stays
     * «Análisis parcial», counted in [partial]. A row that would back a positive
     * ([positiveVersions]) of another analyzer version does not either. An analyzer that cannot
     * say its version ([analyzerVersion] null once read) is not answering, whatever rows exist. Last, as nothing the
     * person does changes it, a list that did not come out whole, or that is not known to have.
     */
    private val analysisGap: FilesGap?
        get() =
            when {
                hashListAt == null -> FilesGap.NO_HASH_LIST
                rowListTimes.any { it != hashListAt } -> FilesGap.NOT_REMATCHED
                analyzerUnstable || unanswered > 0 || analyzerVersion == null -> FilesGap.ANALYZER_NOT_ANSWERING
                hashed > 0 || unscanned > 0 || partialFailures > 0 || unanalysed > 0 -> FilesGap.SOME_UNANALYSED
                largePending > 0 -> FilesGap.LARGE_PENDING
                positiveVersions.any { it != analyzerVersion } -> FilesGap.ANALYZER_UPDATED
                else -> wholeGap
            }

    private val wholeGap: FilesGap?
        get() =
            when (hashListWhole) {
                ListWhole.WHOLE -> null
                ListWhole.INCOMPLETE -> FilesGap.LIST_INCOMPLETE
                ListWhole.NOT_KNOWN -> FilesGap.LIST_NOT_KNOWN
            }

    /**
     * What the module claims cannot be known: while it is on, or while a failed read leaves unknown whether it is on.
     * Read as off, the shield is the Plan 5a one [B4].
     */
    val stateUnknown: Boolean get() = (enabled && (unreadable || accessUnknown)) || (!settingRead && unreadable)

    /** The setting has not been read yet and nothing failed so far: the shield waits (Checking), never guesses. */
    val settingPending: Boolean get() = !settingRead && !unreadable

    /** On, with the hash list or the analyzer version not read yet: [HomeState] waits for them (review S-m2). */
    val listPending: Boolean get() = enabled && (!hashListRead || !analyzerVersionRead) && !unreadable

    /** The last pass did not go through everything, and said so. */
    val fullIncomplete: Boolean get() = fullTruncated || fullUnlisted

    /**
     * One rule: the last complete pass found nothing, the module protects now (no gap of any kind:
     * a row not compared with the list installed now, an overdue pass, …) and that pass ran wholly at the current,
     * known analyzer version. Only then may the card add «Sin coincidencias» to it.
     */
    val fullNoMatchShown: Boolean
        get() =
            protects && !fullIncomplete && (lastFullFound ?: 0) == 0 && analyzerVersion != null &&
                lastCompleteFullVersion == analyzerVersion

    /**
     * I-3: [fullNoMatchShown] with no file read empty stored. Then the card says
     * «Sin coincidencias en lo analizado» with no count; with one stored it counts them.
     */
    val fullNoMatchBare: Boolean get() = fullNoMatchShown && readEmpty == 0
}

/**
 * The module card's line (`files_card_*`): an unreadable state first (nothing claimed), then the settings and the
 * access, then the first full scan, then the watch (Task 19 concern 1, Task 22 [S14]). Never «Tiempo real» without
 * [WatchMode.REALTIME], nor «cada 15 minutos» without [WatchMode.PERIODIC] or [WatchMode.STOPPED] (CRY-025: an
 * [WatchMode.UNSCHEDULED] watch claims nothing more than the stop). A running watch whose 15-minute check is overdue
 * says so, before the delayed line: that check is the watch's own net.
 */
fun filesCardText(files: FilesModuleState): Int =
    when {
        files.unreadable -> R.string.files_state_unreadable
        !files.enabled -> R.string.files_card_off
        files.accessUnknown -> R.string.files_access_unknown
        !files.access -> R.string.files_card_no_access
        !files.initialFullDone -> R.string.files_card_first_full_pending
        files.periodicOverdue && files.watch in WATCH_RUNS -> R.string.files_card_periodic_overdue
        files.watchDelayed -> R.string.files_card_delayed
        files.watch == WatchMode.REALTIME -> R.string.files_card_realtime
        files.watch == WatchMode.PARTIAL -> R.string.files_card_partial
        else -> withoutWatcherCardText(files)
    }

/** The modes in which a watcher runs (a «Tiempo real» or incomplete-watching line can be shown). */
private val WATCH_RUNS = setOf(WatchMode.REALTIME, WatchMode.PARTIAL)

/**
 * No watcher covers it now: «cada 15 minutos» only while the check is known to be enqueued and to run (CRY-025, audit
 * C-4); a stopped watch names the check only then.
 */
private fun withoutWatcherCardText(files: FilesModuleState): Int =
    when {
        files.watch == WatchMode.PERIODIC && files.periodicOverdue -> R.string.files_card_periodic_overdue
        files.watch == WatchMode.PERIODIC -> R.string.files_card_periodic
        files.periodicOverdue || files.watch == WatchMode.UNSCHEDULED -> R.string.files_watch_stopped
        else -> watchStoppedText(files.watchStoppedReason)
    }

/**
 * A stopped real-time watch names what still works [S14]. «Por Android» only when Android refused the service's
 * start (legal opinion 2026-12-11, §5: the cause is said only when it is that one); any other stop says no cause.
 */
fun watchStoppedText(reason: String?): Int =
    if (reason == WatchCoordinator.START_REFUSED) {
        R.string.files_watch_stopped_periodic_on
    } else {
        R.string.files_watch_stopped_periodic_on_no_cause
    }

/** From this many files waiting, a running watch is shown as delayed (audit D-1). */
const val FILES_DELAY_SHOWN = 100

/** The line of [gap], with how many large files wait ([largePending]) if it is about them. */
fun filesGapLine(
    res: Resources,
    gap: FilesGap,
    largePending: Int,
): String =
    if (gap == FilesGap.LARGE_PENDING) {
        res.getQuantityString(filesGapText(gap), largePending, largePending)
    } else {
        res.getString(filesGapText(gap))
    }

/** [S23]: the file module's gaps say `files_gap_*`; the one of the large files is a plural ([filesGapLine]). */
@Suppress("CyclomaticComplexMethod") // One text per gap.
fun filesGapText(gap: FilesGap): Int =
    when (gap) {
        FilesGap.NO_ACCESS -> R.string.files_gap_no_access
        FilesGap.FIRST_FULL_SCAN_PENDING -> R.string.files_gap_first_full_pending
        FilesGap.NO_HASH_LIST -> R.string.files_gap_no_hash_list
        FilesGap.NOT_REMATCHED -> R.string.files_gap_not_rematched
        FilesGap.ANALYZER_NOT_ANSWERING -> R.string.files_gap_analyzer
        FilesGap.SOME_UNANALYSED -> R.string.files_gap_some_unanalysed
        FilesGap.LARGE_PENDING -> R.plurals.files_gap_large_pending
        FilesGap.ANALYZER_UPDATED -> R.string.files_gap_analyzer_updated
        FilesGap.LIST_INCOMPLETE -> R.string.hash_list_incomplete
        FilesGap.LIST_NOT_KNOWN -> R.string.hash_list_not_known
        FilesGap.WEEKLY_OVERDUE -> R.string.files_gap_weekly_overdue
        FilesGap.PERIODIC_OVERDUE -> R.string.files_gap_periodic_overdue
        FilesGap.NOTIFICATIONS_OFF -> R.string.files_gap_notifications_off
        FilesGap.WATCH_DELAYED -> R.string.files_gap_watch_delayed
    }

/**
 * Why the last full pass did not go through everything (Task 20: `truncated`, `unlisted`), in plain words, and, while
 * the first full scan is not done, that it does not count as done. Empty when it went through everything.
 */
fun fullIncompleteTexts(files: FilesModuleState): List<Int> =
    if (!files.fullIncomplete) {
        emptyList()
    } else {
        listOfNotNull(
            R.string.files_full_incomplete_too_many.takeIf { files.fullTruncated },
            R.string.files_full_incomplete_unlisted.takeIf { files.fullUnlisted },
            R.string.files_full_first_not_counted.takeIf { !files.initialFullDone },
        )
    }

/**
 * The file module for the home screen: its state's [sources] and its controls. Each control writes one thing: the
 * switch `Settings.filesEnabled`, the realtime switch `Settings.realtimeWatch` (the watch coordinator follows both),
 * «Análisis completo» `files-full` and «Cancelar» its cancellation.
 */
class FilesAccess(
    val sources: FilesSources = FilesSources(),
    val setEnabled: suspend (Boolean) -> Unit = {},
    val setRealtime: suspend (Boolean) -> Unit = {},
    val scanNow: () -> Unit = {},
    val cancelFull: () -> Unit = {},
)

/** Where [filesModule] reads from (the app graph's; tests pass their own). */
@Suppress("LongParameterList") // One source per fact the module shows, by name.
class FilesSources(
    val settings: Flow<Settings> = flowOf(Settings()),
    /** `StorageAccessMonitor.state`: null is unknown. */
    val access: Flow<Boolean?> = flowOf(null),
    /** `StorageAccessMonitor.check`: a Binder call, read at start and on every refresh, never on the main thread. */
    val checkAccess: () -> Unit = {},
    /** The full scan cursor: may throw an `IOException`. */
    val cursor: Flow<FullScanCursor> = flowOf(FullScanCursor()),
    /** The stored rows counted by groups, with how many of each are on the volumes given (null: every one counts). */
    val groups: (StorageRootsNow?) -> Flow<List<FileRowGroup>> = { flowOf(emptyList()) },
    val quarantine: Flow<QuarantineUsage> = flowOf(QuarantineUsage.EMPTY),
    val watch: Flow<WatchMode> = flowOf(WatchMode.PERIODIC),
    val stoppedReason: Flow<String?> = flowOf(null),
    val coverage: Flow<WatchCoverage> = flowOf(WatchCoverage(emptyList(), emptyList())),
    /** `FileScanQueue.waiting`: offered files waiting for the queue. */
    val queued: Flow<Int> = flowOf(0),
    val progress: Flow<FileScanProgress> = flowOf(FileScanProgress.IDLE),
    val fullRunning: Flow<Boolean> = flowOf(false),
    val analyzerUnstable: Flow<Boolean> = flowOf(false),
    /** `generated_at` of the verified `hashes` list installed now, again after every lists switch; null: none. */
    val hashListAt: Flow<Long?> = flowOf(null),
    /** `FileAlerts.canPost`: a Binder call, never on the main thread. Default: not known (false), never «allowed». */
    val canPost: () -> Boolean = { false },
    /** When the 15-minute check last ran to its end (audit C-4). */
    val periodicLast: Flow<CheckStamp?> = flowOf(null),
    /**
     * The clocks, read again every minute, so that ages grow while nothing else changes. Cold: each collection reads
     * the clocks at once (a new stamp collects it again, so it is never judged against an older read).
     */
    val clock: Flow<ClockNow?> = flowOf(null),
    /** The analyzer's version now (a native call, never on the main thread); null or a failure: unknown. */
    val analyzerVersion: Flow<Int?> = flowOf(null),
    /**
     * The storage volumes there now; null, or a failure: unknown, and then every row counts. Its
     * rows of a removable volume that is not there count neither as positive nor as a gap.
     */
    val volumes: Flow<StorageRootsNow?> = flowOf(null),
    /** Whether the list of [hashListAt] came out whole, again after every lists switch. */
    val hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
)

/**
 * The primary shared storage and the volumes mounted now. A row is **away** when its path is under
 * neither: a removable volume (an SD card) that is not there. The primary storage is never away, whatever the list of
 * volumes says, so no «storage not seen» can empty the count; rows away are kept (never forgotten) and count again
 * when their volume is back.
 */
data class StorageRootsNow(
    val primary: String,
    val mounted: List<String>,
) {
    /** The folders that hold every row that is not away. */
    val roots: List<String> get() = (listOf(primary) + mounted).distinct()
}

/**
 * The file module's state, and the only UI reader of the full scan cursor. Never throws. A failure of the settings,
 * the cursor, the rows or the quarantine (not a cancellation) is logged, marks the state [FilesModuleState.unreadable]
 * and is retried with the 1 s → 60 s backoff; the next good read clears it. The access, the watch, the progress and
 * the work state are followed apart (a failure reads as the fail-safe value: unknown access, no work running). The
 * permission is read at start and on every [refresh]; [FilesSources.canPost] also on every [FilesSources.clock] tick,
 * in the collector's context.
 */
fun filesModule(
    sources: FilesSources,
    refresh: Flow<Unit>,
    log: (String, Throwable?) -> Unit,
): Flow<FilesModuleState> =
    channelFlow {
        // Not read yet: «off» is not known (review I1). Each failing source is a fault until it reads again.
        val state =
            MutableStateFlow(FilesModuleState(settingRead = false, hashListRead = false, analyzerVersionRead = false))
        val faults = MutableStateFlow(emptySet<FilesFault>())
        val fault = { f: FilesFault, on: Boolean -> faults.update { if (on) it + f else it - f } }
        followReads(sources, state, fault, log)
        // A failure reads as not allowed (review m1).
        val readCanPost = {
            val allowed = contained(log, "notification state") { sources.canPost() } ?: false
            state.update { it.copy(notificationsAllowed = allowed) }
        }
        launch {
            sources.progress
                .catch { emit(FileScanProgress.IDLE) }
                .collect { p -> state.update { it.copy(progress = p) } }
        }
        launch {
            sources.fullRunning
                .retryWithBackoff { e ->
                    log("files module: full scan work state unreadable", e)
                    state.update { it.copy(fullRunning = false) }
                }.collect { running -> state.update { it.copy(fullRunning = running) } }
        }
        launch { followAges(sources, state) }
        launch {
            sources.analyzerUnstable
                .catch { emit(false) }
                .collect { u -> state.update { it.copy(analyzerUnstable = u) } }
        }
        launch {
            // A list that cannot be read is not installed (fail-safe), retried with backoff.
            combine(sources.hashListAt, sources.hashListWhole, ::Pair)
                .retryWithBackoff { e ->
                    log("files module: hash list unreadable", e)
                    val none = ListWhole.NOT_KNOWN
                    state.update { it.copy(hashListAt = null, hashListWhole = none, hashListRead = true) }
                }.collect { (at, whole) ->
                    state.update { it.copy(hashListAt = at, hashListWhole = whole, hashListRead = true) }
                }
        }
        launch {
            // A version that cannot be read is unknown (fail-safe), retried with backoff.
            sources.analyzerVersion
                .retryWithBackoff { e ->
                    log("files module: analyzer version unreadable", e)
                    state.update { it.copy(analyzerVersion = null, analyzerVersionRead = true) }
                }.collect { v -> state.update { it.copy(analyzerVersion = v, analyzerVersionRead = true) } }
        }
        launch {
            refresh.onStart { emit(Unit) }.collect {
                contained(log, "access") { sources.checkAccess() }
                readCanPost()
            }
        }
        launch {
            // No broadcast tells a revoked notification permission: the one-minute tick reads it again (review N5).
            sources.clock
                .catch { }
                .collect { readCanPost() }
        }
        combine(state, faults, ::withFaults).collect { send(it) }
    }

/**
 * What the stored sources say: the full scan cursor, and the rows counted after it was read. What a scan that ended
 * left in the table is in the count that is told with its end; how far one in progress is counts nothing again.
 */
@OptIn(ExperimentalCoroutinesApi::class)
private fun FilesSources.storedReads(): Flow<(FilesModuleState) -> FilesModuleState> {
    // An unreadable list of volumes is unknown: every row counts.
    val there = volumes.catch { emit(null) }.distinctUntilChanged()
    val ends = cursor.map { it.copy(lastPath = null, examined = 0, found = 0) }.distinctUntilChanged()
    val counted =
        combine(ends, there, ::Pair).flatMapLatest { (cursor, roots) -> groups(roots).map { cursor to it } }
    return combine(cursor, counted, quarantine) { now, (cursor, groups), quarantine ->
        stored(cursor.copy(examined = now.examined), groups, quarantine)
    }
}

/**
 * The reads that could leave the state claiming what it no longer knows: the setting, the stored sources, the access
 * and the watch. A failure is a [FilesFault] until that source reads again (retried with backoff), never frozen.
 */
private fun CoroutineScope.followReads(
    sources: FilesSources,
    state: MutableStateFlow<FilesModuleState>,
    fault: (FilesFault, Boolean) -> Unit,
    log: (String, Throwable?) -> Unit,
) {
    launch {
        sources.settings
            .retryWithBackoff { e ->
                log("files module: settings unreadable", e)
                fault(FilesFault.SETTINGS, true)
            }.collect { settings ->
                state.update {
                    it.copy(
                        enabled = settings.filesEnabled,
                        realtimeSetting = settings.realtimeWatch,
                        settingRead = true,
                    )
                }
                fault(FilesFault.SETTINGS, false)
            }
    }
    launch {
        sources
            .storedReads()
            .retryWithBackoff { e ->
                log("files module: state unreadable", e)
                fault(FilesFault.STORED, true)
            }.collect { read ->
                state.update(read)
                fault(FilesFault.STORED, false)
            }
    }
    launch {
        // A failed read is never left at its last value (possibly «granted»): unknown until it reads again.
        sources.access
            .retryWithBackoff { e ->
                log("files module: access unreadable", e)
                fault(FilesFault.ACCESS, true)
            }.collect { granted ->
                state.update { it.copy(access = granted == true, accessUnknown = granted == null) }
                fault(FilesFault.ACCESS, false)
            }
    }
    launch {
        combine(sources.watch, sources.stoppedReason, sources.coverage, sources.queued) { mode, reason, coverage, n ->
            { s: FilesModuleState ->
                s.copy(
                    watch = mode,
                    watchStoppedReason = reason,
                    folders = coverage.watched.map { it.path },
                    overflowFolders = coverage.overflow.size,
                    watchBehind = coverage.behind,
                    queued = n,
                )
            }
        }.retryWithBackoff { e ->
            log("files module: watch state unreadable", e)
            fault(FilesFault.WATCH, true)
        }.collect { read ->
            state.update(read)
            fault(FilesFault.WATCH, false)
        }
    }
}

/** A source that cannot be read now: what it said last is not shown (review I1 and its minor on terminal catches). */
private enum class FilesFault { SETTINGS, STORED, ACCESS, WATCH }

private fun withFaults(
    s: FilesModuleState,
    faults: Set<FilesFault>,
): FilesModuleState =
    s.copy(
        unreadable = FilesFault.SETTINGS in faults || FilesFault.STORED in faults || FilesFault.WATCH in faults,
        access = s.access && FilesFault.ACCESS !in faults,
        accessUnknown = s.accessUnknown || FilesFault.ACCESS in faults,
        settingRead = s.settingRead && FilesFault.SETTINGS !in faults,
    )

/** What one good read of the stored sources (and of the volumes there now) sets on the state. */
private fun stored(
    cursor: FullScanCursor,
    groups: List<FileRowGroup>,
    quarantine: QuarantineUsage,
): (FilesModuleState) -> FilesModuleState {
    // The same rules as for one row, over a row that stands for its group.
    val all = groups.map { it to it.sample() }
    // The rows of a removable volume that is not there back nothing and hold nothing (bad news
    // aside: a known match or a risk is still shown); they count again when it is back.
    val rows = all.filter { (group, _) -> group.here > 0 }
    val noMatch = rows.filter { (_, r) -> r.verdict == FileVerdict.NO_MATCH }
    return {
        it.copy(
            initialFullDone = cursor.initialDoneMs != null,
            fullPassPending = cursor.passStartedMs != null,
            fullExamined = cursor.examined,
            lastFullDoneMs = cursor.lastDoneMs,
            lastCompleteFullMs = cursor.lastCompleteMs,
            lastFullFound = cursor.lastFound,
            lastCompleteFullVersion = cursor.completeVersion,
            fullTruncated = cursor.truncated,
            fullUnlisted = cursor.unlisted,
            threats = all.everywhere { r -> r.verdict == FileVerdict.KNOWN_MALWARE },
            risks = all.everywhere { r -> r.verdict == FileVerdict.RISK },
            unscanned = rows.here { r -> r.verdict == FileVerdict.UNSCANNED },
            hashed = rows.here { r -> r.status == FileStatus.HASHED },
            rowListTimes =
                rows
                    .filter { (group, r) -> group.hereHashed && r.status != FileStatus.HASHED }
                    .map { (group, _) -> group.hashesListAtUnix }
                    .toSet(),
            unanswered = rows.here { r -> ANALYZER_UNAVAILABLE in r.issues },
            unanalysed = rows.here { r -> r.issues.any(UNANALYSED::contains) },
            partial = noMatch.here { r -> r.status != FileStatus.COMPLETE && !FileLimits.readEmpty(r) },
            partialFailures =
                noMatch.here { r ->
                    r.status != FileStatus.COMPLETE && !FileLimits.declaredOnly(r.issues) && !FileLimits.waits(r)
                },
            largePending = rows.here(FileLimits::waits),
            // Re-review m-5: every stored one, a volume away too (the card's word, not the module's hold).
            readEmpty = all.everywhere(FileLimits::readEmpty),
            positiveVersions =
                rows.filter { (_, r) -> FileLimits.backsPositive(r) }.map { (_, r) -> r.analyzerVersion }.toSet(),
            quarantine = quarantine,
        )
    }
}

/** How many rows are in the groups whose sample is as [which] says, wherever they are. */
private fun List<Pair<FileRowGroup, FileScanResultEntity>>.everywhere(which: (FileScanResultEntity) -> Boolean): Int =
    sumOf { (group, sample) -> if (which(sample)) group.total else 0 }

/** As [everywhere], only the rows of the volumes that are there. */
private fun List<Pair<FileRowGroup, FileScanResultEntity>>.here(which: (FileScanResultEntity) -> Boolean): Int =
    sumOf { (group, sample) -> if (which(sample)) group.here else 0 }

/** A Binder read that fails is logged and reads as null (unknown), never a crash. */
@Suppress("TooGenericExceptionCaught") // A binder call: whatever it throws is logged.
private inline fun <T> contained(
    log: (String, Throwable?) -> Unit,
    what: String,
    block: () -> T,
): T? =
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("files module: $what unreadable", e)
        null
    }

/** The issue that says the analyzer did not answer. */
private const val ANALYZER_UNAVAILABLE = "analyzer_unavailable"

/** The issues that say a step of the analysis did not run: the in-app engine, or the match with a hash list. */
private val UNANALYSED = setOf("engine_unavailable", "no_hash_list")
