// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileLimits
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.groupsFrom
import io.github.egt17baa.egtkorin.files.CheckAge
import io.github.egt17baa.egtkorin.files.CheckStamp
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.files.FileScanProgress
import io.github.egt17baa.egtkorin.files.FullScanCursor
import io.github.egt17baa.egtkorin.files.QuarantineUsage
import io.github.egt17baa.egtkorin.files.WatchCoordinator
import io.github.egt17baa.egtkorin.files.WatchCoverage
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.apps.PROTECTING
import io.github.egt17baa.egtkorin.ui.home.EngineStatus
import io.github.egt17baa.egtkorin.ui.home.HomeState
import io.github.egt17baa.egtkorin.ui.home.Shield
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException

/** A file row; only what a test names differs from a complete «Sin coincidencias». */
internal fun storedRow(
    path: String,
    verdict: FileVerdict = FileVerdict.NO_MATCH,
    status: FileStatus = FileStatus.COMPLETE,
    moveFailure: MoveFailure? = null,
    sha256: String? = "ab".repeat(32),
) = FileScanResultEntity(
    path = path,
    size = 1234,
    mtimeMs = 1,
    sha256 = sha256,
    verdict = verdict,
    status = status,
    findings = emptyList(),
    issues = emptyList(),
    entries = 0,
    analyzerVersion = 1,
    hashesListAtUnix = 1_700_000_000,
    scannedAtMs = 1_800_000_000_000,
    moveFailure = moveFailure,
    alertedKind = null,
)

/** The clocks of the module's tests: a fixed reading, and a 15-minute check that ran a minute before it. */
internal val FILES_NOW = ClockNow(wallMs = 1_800_000_000_000, elapsedMs = 864_000_000, boot = 3)
internal val FILES_CHECKED = CheckStamp(FILES_NOW.wallMs - 60_000, FILES_NOW.elapsedMs - 60_000, FILES_NOW.boot)

/** A module that backs «Estás protegido»: on, with access, its first full scan done, watched in real time. */
internal val FILES_PROTECTING =
    FilesModuleState(
        enabled = true,
        access = true,
        watch = WatchMode.REALTIME,
        initialFullDone = true,
        hashListAt = 1_700_000_000,
        lastFullDoneMs = FILES_NOW.wallMs - 86_400_000,
        lastCompleteFullMs = FILES_NOW.wallMs - 86_400_000,
        notificationsAllowed = true,
        periodicStamp = FILES_CHECKED,
        clock = FILES_NOW,
        analyzerVersion = 1,
        hashListWhole = ListWhole.WHOLE,
    )

/** A cursor whose first and last passes were complete, just now. */
internal val FILES_CURSOR =
    FullScanCursor(initialDoneMs = 1, lastDoneMs = FILES_NOW.wallMs, lastCompleteMs = FILES_NOW.wallMs)

/** The home shield with the Plan 5a parts protecting, and [files] as given. */
internal fun homeShield(files: FilesModuleState): Shield =
    HomeState(
        engine = EngineStatus.Ready("1"),
        checking = false,
        filter = FilterState.Active(emptySet()),
        settings = Settings(filterEnabled = true, appScanEnabled = true),
        apps = PROTECTING,
        files = files,
        listsInstalledAtUnix = 1_700_000_000,
        listsLoadedAtUnix = 1_700_000_000,
        listsIncomplete = emptySet(),
        nowMs = 1_700_000_000_000,
    ).shield

@OptIn(ExperimentalCoroutinesApi::class)
@Suppress("LargeClass") // One test per rule of what the module says, over the same sources.
class FilesModuleStateTest {
    private val settings = MutableStateFlow(Settings(filesEnabled = true))
    private val access = MutableStateFlow<Boolean?>(true)
    private val cursor = MutableStateFlow(FILES_CURSOR)
    private val rows = MutableStateFlow<List<FileScanResultEntity>>(emptyList())
    private val quarantine = MutableStateFlow(QuarantineUsage.EMPTY)
    private val watch = MutableStateFlow(WatchMode.REALTIME)
    private val reason = MutableStateFlow<String?>(null)
    private val hashList = MutableStateFlow<Long?>(1_700_000_000)
    private val whole = MutableStateFlow(ListWhole.WHOLE)
    private val unstable = MutableStateFlow(false)
    private val refresh = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    private val log = RecordingLog()
    private var checks = 0
    private var canPost = true
    private val clock = MutableStateFlow<ClockNow?>(FILES_NOW)
    private val version = MutableStateFlow<Int?>(1)

    @Suppress("LongParameterList") // One flow per source a test replaces.
    private fun sources(
        cursorFlow: Flow<FullScanCursor> = cursor,
        settingsFlow: Flow<Settings> = settings,
        accessFlow: Flow<Boolean?> = access,
        watchFlow: Flow<WatchMode> = watch,
        hashListFlow: Flow<Long?> = hashList,
        versionFlow: Flow<Int?> = version,
    ) = FilesSources(
        settings = settingsFlow,
        access = accessFlow,
        checkAccess = { checks++ },
        cursor = cursorFlow,
        groups = groupsFrom(rows),
        quarantine = quarantine,
        watch = watchFlow,
        stoppedReason = reason,
        coverage = MutableStateFlow(WatchCoverage(listOf(File("/storage/emulated/0/Download")), emptyList())),
        progress = MutableStateFlow(FileScanProgress.IDLE),
        fullRunning = MutableStateFlow(false),
        analyzerUnstable = unstable,
        hashListAt = hashListFlow,
        hashListWhole = whole,
        canPost = { canPost },
        periodicLast = MutableStateFlow(FILES_CHECKED),
        clock = clock,
        analyzerVersion = versionFlow,
    )

    private fun TestScope.follow(s: FilesSources = sources()): MutableList<FilesModuleState> {
        val seen = mutableListOf<FilesModuleState>()
        backgroundScope.launch { filesModule(s, refresh, log).collect { seen += it } }
        runCurrent()
        return seen
    }

    /**
     * Review S-m5: before the watch is read, the state claims no watch: never «la revisión cada 15 minutos sigue
     * activa».
     */
    @Test
    fun the_watch_not_read_yet_claims_no_check() {
        assertEquals(WatchMode.UNSCHEDULED, FilesModuleState().watch)
        val read = FilesModuleState(enabled = true, access = true, initialFullDone = true)
        assertEquals(R.string.files_watch_stopped, filesCardText(read))
    }

    @Test
    fun protects_only_when_on_with_access_and_first_full_scan_done() {
        assertTrue(FILES_PROTECTING.protects)
        assertFalse(FILES_PROTECTING.copy(enabled = false).protects)
        assertFalse(FILES_PROTECTING.copy(access = false).protects)
        assertFalse(FILES_PROTECTING.copy(initialFullDone = false).protects)
        assertFalse(FILES_PROTECTING.copy(unreadable = true).protects)
        assertFalse(FILES_PROTECTING.copy(accessUnknown = true).protects)
        assertFalse("the default is the fail-safe state", FilesModuleState().protects)
    }

    /**
     * Item 15 (CI I4): the module backs the claim only with a verified hash list installed, the analyzer answering on
     * the last pass, and no file left only hashed or not analysed.
     */
    @Test
    fun protects_needs_the_hash_list_the_analyzer_and_every_file_analysed() {
        val gaps =
            mapOf(
                FILES_PROTECTING.copy(hashListAt = null) to FilesGap.NO_HASH_LIST,
                FILES_PROTECTING.copy(rowListTimes = setOf(1_600_000_000)) to FilesGap.NOT_REMATCHED,
                FILES_PROTECTING.copy(rowListTimes = setOf(null)) to FilesGap.NOT_REMATCHED,
                FILES_PROTECTING.copy(analyzerUnstable = true) to FilesGap.ANALYZER_NOT_ANSWERING,
                FILES_PROTECTING.copy(unanswered = 1) to FilesGap.ANALYZER_NOT_ANSWERING,
                FILES_PROTECTING.copy(unscanned = 1) to FilesGap.SOME_UNANALYSED,
                FILES_PROTECTING.copy(hashed = 1) to FilesGap.SOME_UNANALYSED,
            )
        for ((files, gap) in gaps) {
            assertFalse(files.toString(), files.protects)
            assertEquals(files.toString(), gap, files.gap)
            assertEquals(Shield.Partial(emptySet(), emptySet(), filesGap = gap), homeShield(files))
        }
    }

    @Test
    fun incomplete_goes_after_no_list_and_not_compared_and_before_notifications() {
        val gaps =
            mapOf(
                ListWhole.INCOMPLETE to FilesGap.LIST_INCOMPLETE,
                ListWhole.NOT_KNOWN to FilesGap.LIST_NOT_KNOWN,
            )
        for ((mark, gap) in gaps) {
            val files = FILES_PROTECTING.copy(hashListWhole = mark, notificationsAllowed = false)
            assertEquals(gap, files.gap)
            assertFalse(files.copy(notificationsAllowed = true).protects)
            assertFalse("nor «no match» on its card", files.copy(notificationsAllowed = true).fullNoMatchShown)
            assertEquals(FilesGap.NO_HASH_LIST, files.copy(hashListAt = null).gap)
            assertEquals(FilesGap.NOT_REMATCHED, files.copy(rowListTimes = setOf(1_600_000_000)).gap)
            assertEquals(FilesGap.SOME_UNANALYSED, files.copy(unscanned = 1).gap)
        }
    }

    @Test
    fun the_mark_follows_the_installed_list() =
        runTest {
            val seen = follow()
            assertTrue(seen.last().protects)
            for (mark in listOf(ListWhole.INCOMPLETE, ListWhole.NOT_KNOWN)) {
                whole.value = mark
                runCurrent()
                assertEquals(mark, seen.last().hashListWhole)
                assertFalse(seen.last().protects)
            }
        }

    /**
     * Review S-m2: until the hash list is read, nothing is claimed and no «no hash list» line is shown: the list is
     * pending. A failed read is read as no list (fail-safe), not as pending.
     */
    @Test
    fun the_hash_list_not_read_yet_is_pending_not_missing() =
        runTest {
            val later = MutableSharedFlow<Long?>()
            val seen = follow(sources(hashListFlow = later))
            assertTrue(seen.last().listPending)
            assertFalse(seen.last().protects)
            assertNull(seen.last().gap)

            later.emit(null)
            runCurrent()
            assertFalse(seen.last().listPending)
            assertEquals(FilesGap.NO_HASH_LIST, seen.last().gap)
        }

    @Test
    fun the_module_reads_the_hash_list_the_analyzer_and_the_rows_that_were_not_analysed() =
        runTest {
            val seen = follow()
            assertTrue(seen.last().protects)

            hashList.value = null
            runCurrent()
            assertEquals(FilesGap.NO_HASH_LIST, seen.last().gap)
            hashList.value = 1_700_000_000

            unstable.value = true
            runCurrent()
            assertEquals(FilesGap.ANALYZER_NOT_ANSWERING, seen.last().gap)
            unstable.value = false

            val noAnalyzer = storedRow("/a", status = FileStatus.PARTIAL).copy(issues = listOf("analyzer_unavailable"))
            rows.value = listOf(noAnalyzer)
            runCurrent()
            assertEquals(1, seen.last().unanswered)
            assertEquals(FilesGap.ANALYZER_NOT_ANSWERING, seen.last().gap)
            // Review S-m1: the in-app engine, or a hash list missing at the time, is not the analyzer: the file was
            // not fully analysed, and that is what is said.
            for (issue in listOf("engine_unavailable", "no_hash_list")) {
                rows.value = listOf(storedRow("/a", FileVerdict.RISK, FileStatus.PARTIAL).copy(issues = listOf(issue)))
                runCurrent()
                assertEquals(issue, 0, seen.last().unanswered)
                assertEquals(issue, FilesGap.SOME_UNANALYSED, seen.last().gap)
            }

            rows.value = listOf(storedRow("/b", status = FileStatus.HASHED))
            runCurrent()
            assertEquals(1, seen.last().hashed)
            assertEquals(FilesGap.SOME_UNANALYSED, seen.last().gap)

            rows.value = listOf(storedRow("/c"), storedRow("/d", status = FileStatus.PARTIAL))
            runCurrent()
            // Ruling m6 (owner's invariant): a partial analysis is not a complete one; it keeps the module partial.
            assertFalse("a partial analysis never backs the claim", seen.last().protects)
            assertEquals(FilesGap.SOME_UNANALYSED, seen.last().gap)
            rows.value = listOf(storedRow("/c"), storedRow("/d"))
            runCurrent()
            assertTrue("analysed complete again: no gap", seen.last().protects)

            // Review S-I2: a new list; the rows were matched with the earlier one until their rematch runs.
            hashList.value = 1_700_000_001
            runCurrent()
            assertEquals(FilesGap.NOT_REMATCHED, seen.last().gap)
        }

    /**
     * A large file that waits for its turn holds the module with a line of its own, which counts them; once it ended in
     * part it is counted with the others, and a video only hashed holds nothing.
     */
    @Test
    fun large_files_that_wait_are_counted_apart() =
        runTest {
            val seen = follow()
            val part = storedRow("/s/a.zip", status = FileStatus.PARTIAL)
            val waits = part.copy(issues = listOf("large_waiting", "entry_size"))
            val huge = part.copy(path = "/s/b.iso", sha256 = null, issues = listOf("large_not_compared"))
            val risk = waits.copy(path = "/s/c.zip", verdict = FileVerdict.RISK)
            val known = waits.copy(path = "/s/d.zip", verdict = FileVerdict.KNOWN_MALWARE)
            rows.value = listOf(waits, huge, risk, known)
            runCurrent()
            assertEquals(3, seen.last().largePending)
            assertEquals(0, seen.last().partialFailures)
            assertEquals(FilesGap.LARGE_PENDING, seen.last().gap)
            assertFalse(seen.last().protects)

            rows.value = listOf(waits, part.copy(path = "/s/e", issues = listOf("total")))
            runCurrent()
            assertEquals(1, seen.last().largePending)
            assertEquals(FilesGap.SOME_UNANALYSED, seen.last().gap)

            rows.value = listOf(part.copy(issues = listOf("large_media_hash_only")))
            runCurrent()
            assertNull(seen.last().gap)
            assertEquals(1, seen.last().partial)
        }

    /**
     * Rule A: a file read empty (`read_empty` alone, a declared limit) is listed and counted as
     * «Análisis parcial», never in «Sin coincidencias», backs no positive, and does not hold the module; mixed with a
     * failure it holds it.
     */
    @Test
    fun a_file_read_empty_is_counted_apart_never_partial_never_no_match_and_does_not_hold_the_module() =
        runTest {
            val seen = follow()
            val empty = storedRow("/s/Download/e.bin", status = FileStatus.PARTIAL).copy(issues = listOf("read_empty"))
            rows.value = listOf(empty)
            runCurrent()
            assertTrue("a file read empty held the module", seen.last().protects)
            assertNull(seen.last().gap)
            assertEquals("Never among «Análisis parcial»", 0, seen.last().partial)
            assertEquals(0, seen.last().partialFailures)
            assertEquals("counted apart", 1, seen.last().readEmpty)
            assertEquals("it backs no positive", emptySet<Int>(), seen.last().positiveVersions)
            assertEquals(
                R.string.files_verdict_read_empty,
                FileTexts.verdictTitle(empty.verdict, empty.status, FileLimits.readEmpty(empty)),
            )
            assertEquals(Shield.Protected(), homeShield(seen.last()))

            for (issue in listOf("time_limit", "unreadable", "a_code_this_app_does_not_know")) {
                rows.value = listOf(empty.copy(issues = listOf("read_empty", issue)))
                runCurrent()
                assertFalse(issue, seen.last().protects)
                assertEquals(issue, FilesGap.SOME_UNANALYSED, seen.last().gap)
                assertEquals("$issue: a failure is «Análisis parcial»", 1, seen.last().partial)
                assertEquals(issue, 1, seen.last().partialFailures)
                assertEquals(issue, 0, seen.last().readEmpty)
            }
        }

    /**
     * Ruling m6 amended: a file whose only issue is `hash_only_format` (a declared limit: its
     * whole hash compared, its format never opened) stays «Análisis parcial» on the file, listed and counted, never
     * «Sin coincidencias», but does not hold the module. Any failure class, an unknown code, no issue at all on a
     * partial row, or a declared limit mixed with a failure still does.
     */
    @Test
    fun b2_a_declared_limit_alone_does_not_hold_the_module_and_any_failure_still_does() =
        runTest {
            val seen = follow()
            val hashOnly =
                storedRow("/s/Download/app.apk", status = FileStatus.PARTIAL).copy(issues = listOf("hash_only_format"))
            rows.value = listOf(storedRow("/s/c.pdf"), hashOnly)
            runCurrent()
            assertTrue("a declared limit alone held the module", seen.last().protects)
            assertNull(seen.last().gap)
            assertEquals("listed and counted as partial", 1, seen.last().partial)
            assertFalse("a format only hashed is not a file read empty", FileLimits.readEmpty(hashOnly))
            val title = FileTexts.verdictTitle(hashOnly.verdict, hashOnly.status, readEmpty = false)
            assertEquals(R.string.files_verdict_partial, title)
            assertEquals(Shield.Protected(), homeShield(seen.last()))

            val failures =
                listOf(
                    listOf("time_limit"),
                    listOf("result_limit"),
                    listOf("structure_too_large"),
                    listOf("unreadable"),
                    listOf("a_code_this_app_does_not_know"),
                    listOf("hash_only_format", "time_limit"),
                    listOf("hash_only_format", "a_code_this_app_does_not_know"),
                    emptyList(),
                )
            for (issues in failures) {
                rows.value = listOf(hashOnly, storedRow("/s/b.zip", status = FileStatus.PARTIAL).copy(issues = issues))
                runCurrent()
                assertFalse(issues.toString(), seen.last().protects)
                assertEquals(issues.toString(), FilesGap.SOME_UNANALYSED, seen.last().gap)
                assertEquals(2, seen.last().partial)
            }
            // A declared limit with a step that did not run (no list, the engine away) is a failure too.
            for (issue in listOf("no_hash_list", "engine_unavailable")) {
                rows.value = listOf(hashOnly.copy(issues = listOf("hash_only_format", issue)))
                runCurrent()
                assertEquals(issue, FilesGap.SOME_UNANALYSED, seen.last().gap)
            }
        }

    @Test
    fun a_hash_list_that_cannot_be_read_is_not_installed() =
        runTest {
            val seen = follow(sources(hashListFlow = flow { throw IOException("disk") }))
            assertNull(seen.last().hashListAt)
            assertFalse(seen.last().protects)
        }

    @Test
    fun gap_only_with_the_module_on() {
        assertNull(FilesModuleState().gap)
        assertNull(FilesModuleState(enabled = false, initialFullDone = false).gap)
        assertEquals(FilesGap.NO_ACCESS, FILES_PROTECTING.copy(access = false).gap)
        assertEquals(FilesGap.FIRST_FULL_SCAN_PENDING, FILES_PROTECTING.copy(initialFullDone = false).gap)
        assertNull(FILES_PROTECTING.gap)
    }

    @Test
    fun periodic_counts_as_protection() {
        assertTrue(FILES_PROTECTING.copy(watch = WatchMode.PERIODIC).protects)
        assertEquals(R.string.files_card_periodic, filesCardText(FILES_PROTECTING.copy(watch = WatchMode.PERIODIC)))
    }

    @Test
    fun files_card_off_says_desactivado() {
        assertEquals(R.string.files_card_off, filesCardText(FilesModuleState()))
        // Task 19 concern 1: the card follows the setting, never the watch mode.
        val offButWatching = FILES_PROTECTING.copy(enabled = false, watch = WatchMode.REALTIME)
        assertEquals(R.string.files_card_off, filesCardText(offButWatching))
    }

    @Test
    fun files_card_shows_realtime_or_periodic() {
        assertEquals(R.string.files_card_realtime, filesCardText(FILES_PROTECTING))
        assertEquals(R.string.files_card_periodic, filesCardText(FILES_PROTECTING.copy(watch = WatchMode.PERIODIC)))
        assertEquals(R.string.files_card_no_access, filesCardText(FILES_PROTECTING.copy(access = false)))
        assertEquals(
            R.string.files_card_first_full_pending,
            filesCardText(FILES_PROTECTING.copy(initialFullDone = false)),
        )
    }

    /**
     * Audit D-1: an offer the queue refused (its backlog full), or a long backlog, is never «Tiempo real»: the card and
     * the watch line say the watch is delayed, with the files waiting. A short backlog is still real time.
     */
    @Test
    fun refused_offer_or_long_backlog_is_delayed_not_realtime() {
        val behind = FILES_PROTECTING.copy(watchBehind = true, queued = 3)
        val backlog = FILES_PROTECTING.copy(queued = FILES_DELAY_SHOWN)
        val short = FILES_PROTECTING.copy(queued = FILES_DELAY_SHOWN - 1)

        assertEquals(R.string.files_card_delayed, filesCardText(behind))
        assertEquals(R.string.files_card_delayed, filesCardText(backlog))
        assertEquals(R.string.files_card_realtime, filesCardText(short))
        assertTrue(behind.watchDelayed)
        assertTrue(backlog.watchDelayed)
        assertFalse(short.watchDelayed)
        assertFalse(FILES_PROTECTING.copy(watch = WatchMode.PERIODIC, watchBehind = true).watchDelayed)
        assertEquals(R.string.files_card_partial, filesCardText(FILES_PROTECTING.copy(watch = WatchMode.PARTIAL)))
    }

    /** Review m1: before the notification state is read, it is not «allowed»: the module backs no claim yet. */
    @Test
    fun unread_notification_state_is_a_gap() {
        val unread = FILES_PROTECTING.copy(notificationsAllowed = FilesModuleState().notificationsAllowed)
        assertFalse(unread.protects)
        assertEquals(FilesGap.NOTIFICATIONS_OFF, unread.gap)
    }

    /**
     * Review I-1: a delayed watch backs no claim, even in «Tiempo real»; and it does not hide an overdue 15-minute
     * check.
     */
    @Test
    fun a_delayed_watch_is_a_gap_and_does_not_hide_an_overdue_check() {
        val late = FILES_CHECKED.copy(elapsedMs = FILES_NOW.elapsedMs - 2 * 3_600_000)
        val behind = FILES_PROTECTING.copy(watchBehind = true)
        val backlog = FILES_PROTECTING.copy(queued = FILES_DELAY_SHOWN)

        assertFalse(behind.protects)
        assertEquals(FilesGap.WATCH_DELAYED, behind.gap)
        assertEquals(FilesGap.WATCH_DELAYED, backlog.gap)
        assertEquals(FilesGap.PERIODIC_OVERDUE, behind.copy(periodicStamp = late).gap)
        assertEquals(Shield.Partial(emptySet(), emptySet(), filesGap = FilesGap.WATCH_DELAYED), homeShield(behind))
        assertEquals(R.string.files_gap_watch_delayed, filesGapText(FilesGap.WATCH_DELAYED))
        // Not delayed either, «Tiempo real» no longer stands in for the 15-minute check.
        assertEquals(FilesGap.PERIODIC_OVERDUE, FILES_PROTECTING.copy(periodicStamp = late).gap)
    }

    /**
     * The 15-minute check is the net under the watch for what the watch cannot
     * see, so its lateness shows whatever the mode, with the existing text: over every mode, overdue (late, never ran,
     * dated ahead) is the gap and backs no claim; in time, it is not that gap.
     */
    @Test
    fun an_overdue_15_minute_check_shows_in_every_mode() {
        val late = FILES_CHECKED.copy(elapsedMs = FILES_NOW.elapsedMs - CheckAge.PERIODIC_BOUND_MS - 1)
        val ahead = FILES_CHECKED.copy(boot = 2, wallMs = FILES_NOW.wallMs + 86_400_000)
        for (mode in WatchMode.entries) {
            val base = FILES_PROTECTING.copy(watch = mode)
            for (stamp in listOf(late, null, ahead)) {
                val overdue = base.copy(periodicStamp = stamp)
                assertEquals("$mode $stamp", FilesGap.PERIODIC_OVERDUE, overdue.gap)
                assertFalse("$mode $stamp", overdue.protects)
            }
            assertTrue("$mode in time", base.gap != FilesGap.PERIODIC_OVERDUE)
        }
        assertEquals(R.string.files_gap_periodic_overdue, filesGapText(FilesGap.PERIODIC_OVERDUE))
    }

    /**
     * Audit C-4 and K-3: «Cada 15 minutos» only while the 15-minute check ran within three periods; overdue (or with
     * its last run in the future), the card and the watch line say it is late, and without real time the module no
     * longer backs the shield; with real time neither.
     */
    @Test
    fun overdue_15_minute_check_is_never_every_15_minutes() {
        val late = FILES_CHECKED.copy(elapsedMs = FILES_NOW.elapsedMs - CheckAge.PERIODIC_BOUND_MS - 1)
        val periodic = FILES_PROTECTING.copy(watch = WatchMode.PERIODIC)
        assertTrue(periodic.protects)
        assertEquals(R.string.files_card_periodic, filesCardText(periodic))

        val overdue = periodic.copy(periodicStamp = late)
        assertEquals(R.string.files_card_periodic_overdue, filesCardText(overdue))
        assertEquals(R.string.files_watch_periodic_overdue, watchText(overdue))
        assertFalse(overdue.protects)
        assertEquals(FilesGap.PERIODIC_OVERDUE, overdue.gap)
        val stopped = overdue.copy(watch = WatchMode.STOPPED, watchStoppedReason = WatchCoordinator.START_REFUSED)
        assertEquals(R.string.files_watch_stopped, filesCardText(stopped))
        assertEquals(R.string.files_watch_stopped, watchText(stopped))
        val future = periodic.copy(periodicStamp = FILES_CHECKED.copy(boot = 2, wallMs = FILES_NOW.wallMs + 86_400_000))
        assertEquals(FilesGap.PERIODIC_OVERDUE, future.gap)
        assertEquals(FilesGap.PERIODIC_OVERDUE, periodic.copy(periodicStamp = null).gap)
        assertFalse("Real time no longer stands in for it", FILES_PROTECTING.copy(periodicStamp = late).protects)
    }

    /**
     * The 15-minute check is the watch's own net, so wherever a delayed watch makes a
     * «Tiempo real» text yield, an overdue check does too, and before the delayed line. Over mode × overdue × delayed:
     * overdue, no line says real time, incomplete watching or «cada 15 minutos», and the card in REALTIME and PARTIAL
     * says the check is late; in time, the old lines stand.
     */
    @Test
    fun an_overdue_check_makes_every_real_time_line_yield() {
        val late = FILES_CHECKED.copy(elapsedMs = FILES_NOW.elapsedMs - CheckAge.PERIODIC_BOUND_MS - 1)
        val claims =
            setOf(
                R.string.files_card_realtime,
                R.string.files_card_partial,
                R.string.files_card_periodic,
                R.string.files_card_delayed,
                R.string.files_watch_realtime,
                R.string.files_watch_partial,
                R.string.files_watch_periodic,
            )
        for (mode in WatchMode.entries) {
            for (delayed in listOf(false, true)) {
                val base = FILES_PROTECTING.copy(watch = mode, watchBehind = delayed)
                val overdue = base.copy(periodicStamp = late)
                val label = "$mode delayed=$delayed"
                assertFalse(label, filesCardText(overdue) in claims)
                assertFalse(label, watchText(overdue) in claims)
                assertFalse("$label: no delayed line over an overdue check", delayedLineShown(overdue))
                if (mode == WatchMode.REALTIME || mode == WatchMode.PARTIAL) {
                    assertEquals(label, R.string.files_card_periodic_overdue, filesCardText(overdue))
                    assertEquals(label, R.string.files_watch_periodic_overdue, watchText(overdue))
                }
                assertEquals(label, base.watchDelayed, delayedLineShown(base))
            }
        }
        assertEquals(R.string.files_card_realtime, filesCardText(FILES_PROTECTING))
        assertEquals(R.string.files_watch_realtime, watchText(FILES_PROTECTING))
        assertEquals(R.string.files_card_delayed, filesCardText(FILES_PROTECTING.copy(watchBehind = true)))
    }

    /** Audit C-4 and K-3: a full scan that has not ended in 8 days (or ended «in the future») lowers the shield. */
    @Test
    fun overdue_weekly_scan_lowers_the_shield() {
        val day = 86_400_000L
        val old = FILES_PROTECTING.copy(lastFullDoneMs = FILES_NOW.wallMs - 9 * day, lastCompleteFullMs = null)
        val future = FILES_PROTECTING.copy(lastCompleteFullMs = FILES_NOW.wallMs + 30 * day)
        // Review I-2: partial passes ran this week, the last complete one is 9 days old, or not known at all.
        val partialOnly =
            FILES_PROTECTING.copy(
                lastFullDoneMs = FILES_NOW.wallMs - day,
                fullTruncated = true,
                lastCompleteFullMs = FILES_NOW.wallMs - 9 * day,
            )
        assertFalse(partialOnly.protects)
        assertEquals(FilesGap.WEEKLY_OVERDUE, partialOnly.gap)
        assertEquals(FilesGap.WEEKLY_OVERDUE, FILES_PROTECTING.copy(lastCompleteFullMs = null).gap)

        assertFalse(old.protects)
        assertEquals(FilesGap.WEEKLY_OVERDUE, old.gap)
        assertEquals(FilesGap.WEEKLY_OVERDUE, future.gap)
        assertEquals(FilesGap.WEEKLY_OVERDUE, FILES_PROTECTING.copy(clock = null).gap)
        assertEquals(R.string.files_gap_weekly_overdue, filesGapText(FilesGap.WEEKLY_OVERDUE))
        assertEquals(R.string.files_gap_periodic_overdue, filesGapText(FilesGap.PERIODIC_OVERDUE))
    }

    // CRY-025 (final review m3): no «cada 15 minutos» unless the 15-minute check is known to be enqueued.
    @Test
    fun unscheduled_watch_never_claims_the_15_minute_check() {
        for (reason in listOf(null, WatchCoordinator.START_REFUSED)) {
            val unscheduled = FILES_PROTECTING.copy(watch = WatchMode.UNSCHEDULED, watchStoppedReason = reason)
            assertEquals(R.string.files_watch_stopped, filesCardText(unscheduled))
            assertEquals(R.string.files_watch_stopped, watchText(unscheduled))
        }
    }

    // Task 12 m6: «por Android» only when Android refused the start; any other stop names no cause.
    @Test
    fun stopped_watch_names_its_cause_only_when_android_refused() {
        val refused =
            FILES_PROTECTING.copy(watch = WatchMode.STOPPED, watchStoppedReason = WatchCoordinator.START_REFUSED)
        assertEquals(R.string.files_watch_stopped_periodic_on, filesCardText(refused))
        for (other in listOf(null, "something else")) {
            val stopped = FILES_PROTECTING.copy(watch = WatchMode.STOPPED, watchStoppedReason = other)
            assertEquals(R.string.files_watch_stopped_periodic_on_no_cause, filesCardText(stopped))
        }
    }

    // Item 6: an access that cannot be read is never shown as granted (nor as missing).
    @Test
    fun unknown_access_is_never_protected() =
        runTest {
            access.value = null
            val seen = follow()

            val s = seen.last()
            assertTrue(s.accessUnknown)
            assertFalse(s.access)
            assertFalse(s.protects)
            assertTrue(s.stateUnknown)
            assertEquals(R.string.files_access_unknown, filesCardText(s))
            assertEquals("the access is read at start", 1, checks)

            access.value = true
            refresh.tryEmit(Unit)
            runCurrent()
            assertTrue(seen.last().protects)
            assertEquals(2, checks)
        }

    @Test
    fun restored_or_not_moved_match_is_threat() =
        runTest {
            val seen = follow()
            rows.value =
                listOf(
                    // Not moved: the SD card refused.
                    storedRow("/sdcard/a.apk", FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.SD_READ_ONLY),
                    // Restored by the user: back in place, its row is a match again.
                    storedRow("/sdcard/Download/b.apk", FileVerdict.KNOWN_MALWARE),
                    storedRow("/sdcard/c.pdf", FileVerdict.RISK),
                    storedRow("/sdcard/d.zip", FileVerdict.UNSCANNED, FileStatus.FAILED),
                    storedRow("/sdcard/e.rar", FileVerdict.NO_MATCH, FileStatus.PARTIAL),
                    storedRow("/sdcard/f.txt"),
                    storedRow("/sdcard/g.txt"),
                )
            runCurrent()

            val s = seen.last()
            assertEquals(2, s.threats)
            assertEquals(1, s.risks)
            assertEquals(1, s.unscanned)
            assertEquals(1, s.partial)
        }

    @Test
    fun quarantined_is_not_threat() =
        runTest {
            val seen = follow()
            // A moved file has no row left (FileScanQueue.afterMove): only the quarantine counts it.
            quarantine.value = QuarantineUsage(1, 4096)
            runCurrent()

            assertEquals(0, seen.last().threats)
            assertEquals(QuarantineUsage(1, 4096), seen.last().quarantine)
            assertTrue(seen.last().protects)
        }

    // Task 20: a pass cut by a cap or that passed over an unreadable folder never sets the first full scan as done,
    // and says why.
    @Test
    fun incomplete_pass_never_counts_as_first_full_scan_and_says_why() =
        runTest {
            cursor.value = FullScanCursor(lastDoneMs = 5, lastFound = 0, truncated = true)
            val seen = follow()

            val truncated = seen.last()
            assertFalse(truncated.initialFullDone)
            assertEquals(FilesGap.FIRST_FULL_SCAN_PENDING, truncated.gap)
            assertEquals(R.string.files_card_first_full_pending, filesCardText(truncated))
            assertEquals(
                listOf(R.string.files_full_incomplete_too_many, R.string.files_full_first_not_counted),
                fullIncompleteTexts(truncated),
            )

            cursor.value = FullScanCursor(lastDoneMs = 5, lastFound = 0, unlisted = true)
            runCurrent()
            assertEquals(
                listOf(R.string.files_full_incomplete_unlisted, R.string.files_full_first_not_counted),
                fullIncompleteTexts(seen.last()),
            )

            // Once a first complete pass is done, a later incomplete one still says why, but not «not counted».
            cursor.value = FullScanCursor(initialDoneMs = 1, lastDoneMs = 9, truncated = true)
            runCurrent()
            assertEquals(listOf(R.string.files_full_incomplete_too_many), fullIncompleteTexts(seen.last()))
            assertTrue(fullIncompleteTexts(FILES_PROTECTING).isEmpty())
        }

    @Test
    fun cursor_failure_is_contained_and_never_protected() =
        runTest {
            var reads = 0
            val flaky: Flow<FullScanCursor> =
                flow {
                    reads++
                    if (reads == 1) throw IOException("datastore")
                    emit(FILES_CURSOR)
                }
            val seen = follow(sources(cursorFlow = flaky))

            assertTrue(seen.last().unreadable)
            assertFalse(seen.last().protects)
            assertEquals(R.string.files_state_unreadable, filesCardText(seen.last()))
            assertEquals("never the Plan 5a «Estás protegido»", Shield.Unknown, homeShield(seen.last()))
            assertTrue(log.entries.any { it.second is IOException })

            advanceTimeBy(1_001)
            runCurrent()
            assertFalse(seen.last().unreadable)
            assertTrue(seen.last().protects)
            assertEquals(Shield.Protected(), homeShield(seen.last()))
        }

    // Review I1: an enabled module whose first read fails is Unknown, never «Estás protegido».
    @Test
    fun enabled_module_with_failing_first_read_is_unknown_never_protected() =
        runTest {
            access.value = false
            val failing: Flow<FullScanCursor> = flow { throw IOException("datastore") }
            val seen = follow(sources(cursorFlow = failing))

            val s = seen.last()
            assertTrue(s.enabled)
            assertTrue(s.unreadable)
            assertTrue(s.stateUnknown)
            assertEquals(Shield.Unknown, homeShield(s))
        }

    @Test
    fun failing_first_settings_read_is_unknown_and_off_once_read_is_plan_5a() =
        runTest {
            var reads = 0
            val flaky: Flow<Settings> =
                flow {
                    reads++
                    if (reads == 1) throw IOException("datastore")
                    emit(Settings(filesEnabled = false))
                }
            val seen = follow(sources(settingsFlow = flaky))

            assertFalse(seen.last().settingRead)
            assertTrue(seen.last().stateUnknown)
            assertEquals("off is not known: never the Plan 5a shield", Shield.Unknown, homeShield(seen.last()))

            advanceTimeBy(1_001)
            runCurrent()
            assertTrue(seen.last().settingRead)
            assertFalse(seen.last().stateUnknown)
            assertEquals("[B4]: read as off, the Plan 5a shield", Shield.Protected(), homeShield(seen.last()))
        }

    @Test
    fun not_yet_read_setting_keeps_the_shield_checking() {
        val pending = FilesModuleState(settingRead = false)
        assertTrue(pending.settingPending)
        assertEquals(Shield.Checking, homeShield(pending))
        assertEquals(Shield.Unknown, homeShield(pending.copy(unreadable = true)))
    }

    // Review minor: a source that ends on an error never freezes the state on its last (protected) value.
    @Test
    fun access_read_failure_falls_to_unknown_then_recovers() =
        runTest {
            var reads = 0
            val flaky: Flow<Boolean?> =
                flow {
                    reads++
                    emit(true)
                    if (reads == 1) throw IOException("binder")
                    awaitCancellation()
                }
            val seen = follow(sources(accessFlow = flaky))

            assertTrue(seen.last().accessUnknown)
            assertFalse(seen.last().access)
            assertFalse(seen.last().protects)
            assertEquals(Shield.Unknown, homeShield(seen.last()))

            advanceTimeBy(1_001)
            runCurrent()
            assertFalse(seen.last().accessUnknown)
            assertTrue(seen.last().protects)
        }

    @Test
    fun watch_read_failure_falls_to_unreadable_then_recovers() =
        runTest {
            var reads = 0
            val flaky: Flow<WatchMode> =
                flow {
                    reads++
                    emit(WatchMode.REALTIME)
                    if (reads == 1) throw IOException("watch")
                    awaitCancellation()
                }
            val seen = follow(sources(watchFlow = flaky))

            assertTrue(seen.last().unreadable)
            assertEquals(R.string.files_state_unreadable, filesCardText(seen.last()))
            assertEquals(Shield.Unknown, homeShield(seen.last()))

            advanceTimeBy(1_001)
            runCurrent()
            assertFalse(seen.last().unreadable)
            assertEquals(R.string.files_card_realtime, filesCardText(seen.last()))
        }

    @Test
    fun watch_and_notifications_follow_their_sources() =
        runTest {
            canPost = false
            val seen = follow()
            assertFalse(seen.last().notificationsAllowed)
            assertEquals(listOf("/storage/emulated/0/Download"), seen.last().folders)

            watch.value = WatchMode.STOPPED
            reason.value = WatchCoordinator.START_REFUSED
            canPost = true
            refresh.tryEmit(Unit)
            runCurrent()
            assertEquals(WatchMode.STOPPED, seen.last().watch)
            assertEquals(WatchCoordinator.START_REFUSED, seen.last().watchStoppedReason)
            assertTrue(seen.last().notificationsAllowed)
            assertTrue("a stopped watch still protects [S14]", seen.last().protects)
        }

    @Test
    fun a_revoked_notification_permission_is_seen_on_the_next_clock_tick() =
        runTest {
            // Review N5: no broadcast tells a revoked permission, so the one-minute tick reads it again.
            val seen = follow()
            assertTrue(seen.last().notificationsAllowed)

            canPost = false
            clock.value = FILES_NOW.copy(wallMs = FILES_NOW.wallMs + 60_000, elapsedMs = FILES_NOW.elapsedMs + 60_000)
            runCurrent()
            assertFalse("revoked without a refresh, seen on the tick", seen.last().notificationsAllowed)
            assertEquals(FilesGap.NOTIFICATIONS_OFF, seen.last().gap)

            canPost = true
            clock.value = FILES_NOW.copy(wallMs = FILES_NOW.wallMs + 120_000, elapsedMs = FILES_NOW.elapsedMs + 120_000)
            runCurrent()
            assertTrue(seen.last().notificationsAllowed)
        }
}
