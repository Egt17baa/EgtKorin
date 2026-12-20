// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.files.FileScanProgress
import io.github.egt17baa.egtkorin.files.QuarantineUsage
import io.github.egt17baa.egtkorin.files.WatchCoverage
import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.RecordingLog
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

/**
 * The file module and the analyzer's version (decisions-7 §17 V1, §19): a stored result backs a positive only at the
 * current version; a version that cannot be read is an analyzer not answering.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class FilesModuleVersionTest {
    private val rows = MutableStateFlow<List<FileScanResultEntity>>(emptyList())
    private val version = MutableStateFlow<Int?>(1)
    private val volumes = MutableStateFlow<StorageRootsNow?>(null)
    private val cursor = MutableStateFlow(FILES_CURSOR)
    private val log = RecordingLog()

    private fun sources(
        versionFlow: Flow<Int?> = version,
        volumesFlow: Flow<StorageRootsNow?> = volumes,
    ) =
        FilesSources(
            settings = MutableStateFlow(Settings(filesEnabled = true)),
            access = MutableStateFlow(true),
            cursor = cursor,
            rows = rows,
            quarantine = MutableStateFlow(QuarantineUsage.EMPTY),
            watch = MutableStateFlow(WatchMode.REALTIME),
            stoppedReason = MutableStateFlow(null),
            coverage = MutableStateFlow(WatchCoverage(listOf(File("/storage/emulated/0/Download")), emptyList())),
            progress = MutableStateFlow(FileScanProgress.IDLE),
            fullRunning = MutableStateFlow(false),
            analyzerUnstable = MutableStateFlow(false),
            hashListAt = MutableStateFlow(1_700_000_000),
            canPost = { true },
            periodicLast = MutableStateFlow(FILES_CHECKED),
            clock = MutableStateFlow(FILES_NOW),
            analyzerVersion = versionFlow,
            volumes = volumesFlow,
        )

    private fun TestScope.follow(s: FilesSources = sources()): MutableList<FilesModuleState> {
        val seen = mutableListOf<FilesModuleState>()
        backgroundScope.launch { filesModule(s, MutableSharedFlow(), log).collect { seen += it } }
        runCurrent()
        return seen
    }

    // --- Decisions-7 §17 V1: a row backs a positive only at the current analyzer version ---

    private val declaredLimit =
        storedRow("/s/Download/app.apk", status = FileStatus.PARTIAL).copy(issues = listOf("hash_only_format"))

    @Test
    fun v1_rows_all_at_the_current_version_back_the_module() =
        runTest {
            val seen = follow()
            rows.value = listOf(storedRow("/s/a.pdf"), declaredLimit)
            runCurrent()
            assertEquals(setOf(1), seen.last().positiveVersions)
            assertNull(seen.last().gap)
            assertTrue(seen.last().protects)
            assertEquals(Shield.Protected(), homeShield(seen.last()))
        }

    @Test
    fun v1_one_positive_row_of_another_analyzer_version_is_a_gap() =
        runTest {
            val seen = follow()
            val olds = listOf(storedRow("/s/a.pdf").copy(analyzerVersion = 0), declaredLimit.copy(analyzerVersion = 2))
            for (old in olds) {
                rows.value = listOf(storedRow("/s/b.pdf"), old)
                runCurrent()
                assertFalse(old.toString(), seen.last().protects)
                assertEquals(old.toString(), FilesGap.ANALYZER_UPDATED, seen.last().gap)
                assertFalse(homeShield(seen.last()) is Shield.Protected)
            }
            assertEquals(R.string.files_gap_analyzer_updated, filesGapText(FilesGap.ANALYZER_UPDATED))
        }

    /**
     * Decisions-7 §19.3 4a: an analyzer that cannot say its version is not answering. The module does not protect,
     * whatever rows exist (none, current ones), with the existing kind and text; `ANALYZER_UPDATED` stays for «version
     * read, older rows».
     */
    @Test
    fun v1_a_current_analyzer_version_that_cannot_be_read_is_a_gap() =
        runTest {
            val unknown = follow()
            for (stored in listOf(emptyList(), listOf(storedRow("/s/a.pdf")))) {
                rows.value = stored
                version.value = null
                runCurrent()
                assertFalse(stored.toString(), unknown.last().protects)
                assertEquals(stored.toString(), FilesGap.ANALYZER_NOT_ANSWERING, unknown.last().gap)
                version.value = 1
                runCurrent()
                assertTrue(stored.toString(), unknown.last().protects)
            }

            rows.value = emptyList()
            val failed = follow(sources(versionFlow = flow { throw IOException("engine") }))
            assertFalse(failed.last().protects)
            assertEquals(FilesGap.ANALYZER_NOT_ANSWERING, failed.last().gap)
            assertEquals(R.string.files_gap_analyzer, filesGapText(FilesGap.ANALYZER_NOT_ANSWERING))
        }

    /** A failure row of another version is not touched by V1: it holds the module with its own gap, only. */
    @Test
    fun v1_an_old_failure_row_holds_only_its_own_gap() =
        runTest {
            val seen = follow()
            val failures =
                listOf(
                    storedRow("/s/b.zip", FileVerdict.UNSCANNED, FileStatus.FAILED)
                        .copy(analyzerVersion = 0, issues = listOf("engine_unavailable")),
                    storedRow("/s/c.zip", status = FileStatus.PARTIAL)
                        .copy(analyzerVersion = 0, issues = listOf("time_limit")),
                )
            for (failure in failures) {
                rows.value = listOf(storedRow("/s/a.pdf"), failure)
                runCurrent()
                assertEquals(failure.toString(), setOf(1), seen.last().positiveVersions)
                assertEquals(failure.toString(), FilesGap.SOME_UNANALYSED, seen.last().gap)
            }
        }

    /** Re-review-2 I-1: a version source that fails first (library not loaded) is read again, and the gap ends. */
    @Test
    fun v1_a_version_that_fails_first_is_read_again_and_the_gap_ends() =
        runTest {
            rows.value = listOf(storedRow("/s/a.pdf"))
            var failures = 1
            val seen =
                follow(
                    sources(
                        versionFlow =
                            flow {
                                if (failures-- > 0) throw IOException("analyzer version unknown")
                                emit(1)
                            },
                    ),
                )
            assertFalse(seen.last().protects)
            advanceTimeBy(2_000)
            runCurrent()
            assertTrue(seen.last().protects)
        }

    /**
     * Re-review-2 m-4 (M5): with no row at all, the module does not protect (the files card is not «Activo») until the
     * version is read, and shows no gap meanwhile.
     */
    @Test
    fun v1_with_no_rows_the_version_not_read_yet_never_protects() =
        runTest {
            val seen = follow(sources(versionFlow = flow { awaitCancellation() }))
            assertFalse(seen.last().protects)
            assertNull(seen.last().gap)
            assertFalse(FILES_PROTECTING.copy(analyzerVersionRead = false).protects)
        }

    /** Before the version is read nothing is claimed and no gap is shown: the shield is still checking. */
    @Test
    fun v1_the_analyzer_version_not_read_yet_is_pending() =
        runTest {
            rows.value = listOf(storedRow("/s/a.pdf"))
            val seen = follow(sources(versionFlow = flow { awaitCancellation() }))
            assertFalse(seen.last().protects)
            assertNull(seen.last().gap)
            assertTrue(seen.last().listPending)
        }

    // --- Decisions-7 §19.2: rows of a volume that is away ---

    private val primary = "/storage/emulated/0"
    private val card = "/storage/1234-5678"

    private fun cardRows() =
        listOf(
            storedRow("$card/DCIM/old.jpg").copy(analyzerVersion = 0),
            storedRow("$card/Download/b.zip", FileVerdict.UNSCANNED, FileStatus.FAILED)
                .copy(issues = listOf("unreadable")),
            storedRow("$card/Download/r.docm", FileVerdict.RISK),
        )

    @Test
    fun a_card_away_counts_neither_as_positive_nor_as_a_gap_and_keeps_its_bad_news() =
        runTest {
            val seen = follow()
            rows.value = listOf(storedRow("$primary/Download/a.pdf")) + cardRows()
            volumes.value = StorageRootsNow(primary, listOf(primary))
            runCurrent()
            assertEquals(setOf(1), seen.last().positiveVersions)
            assertEquals(0, seen.last().unscanned)
            assertNull(seen.last().gap)
            assertTrue(seen.last().protects)
            assertEquals("a risk is still shown", 1, seen.last().risks)
        }

    @Test
    fun a_card_back_with_rows_of_an_older_version_is_a_gap() =
        runTest {
            val seen = follow()
            rows.value = listOf(storedRow("$primary/Download/a.pdf"), cardRows().first())
            volumes.value = StorageRootsNow(primary, listOf(primary, card))
            runCurrent()
            assertEquals(FilesGap.ANALYZER_UPDATED, seen.last().gap)
            assertFalse(seen.last().protects)
        }

    /** The primary storage counts whatever the list of volumes says; an unknown list counts every row. */
    @Test
    fun the_primary_storage_reported_absent_still_counts_and_unknown_volumes_count_all() =
        runTest {
            val seen = follow()
            rows.value = listOf(storedRow("$primary/Download/a.pdf").copy(analyzerVersion = 0))
            volumes.value = StorageRootsNow(primary, emptyList())
            runCurrent()
            assertEquals(FilesGap.ANALYZER_UPDATED, seen.last().gap)

            rows.value = listOf(storedRow("$primary/Download/a.pdf"), cardRows().first())
            volumes.value = null
            runCurrent()
            assertEquals(FilesGap.ANALYZER_UPDATED, seen.last().gap)
        }

    /** Apps lane n2: a source that does not say whether a file alert can be shown is not known: not allowed. */
    @Test
    fun the_default_alert_state_is_not_known() =
        runTest {
            assertFalse(FilesSources().canPost())
            val seen = follow(FilesSources(analyzerVersion = version))
            assertFalse(seen.last().notificationsAllowed)
        }

    /** Decisions-7 §23.1: the card's word follows the version of the last complete pass, read from the cursor. */
    @Test
    fun the_last_complete_pass_backs_the_word_only_at_the_current_version() =
        runTest {
            cursor.value = FILES_CURSOR.copy(lastFound = 0, completeVersion = 1)
            val seen = follow()
            assertTrue(seen.last().fullNoMatchShown)
            version.value = 2
            runCurrent()
            assertFalse(seen.last().fullNoMatchShown)
        }

    /**
     * Decisions-7 §43.3 (I-3): the stored files read empty are counted, and while there is one the last complete
     * pass does not back the bare word; the word comes back when none is left. A row with another issue too is a
     * failure, not a file read empty.
     */
    @Test
    fun a_stored_file_read_empty_is_counted_and_takes_the_bare_word_away() =
        runTest {
            cursor.value = FILES_CURSOR.copy(lastFound = 0, completeVersion = 1)
            val seen = follow()
            assertTrue(seen.last().fullNoMatchBare)
            val empty = storedRow("/s/Download/e.bin", status = FileStatus.PARTIAL).copy(issues = listOf("read_empty"))
            rows.value = listOf(empty, empty.copy(path = "/s/Download/f.bin"), storedRow("/s/Download/a.pdf"))
            runCurrent()
            assertEquals(2, seen.last().readEmpty)
            assertTrue("the pass still found nothing and the module protects", seen.last().fullNoMatchShown)
            assertFalse("the bare word, with files read empty stored", seen.last().fullNoMatchBare)
            rows.value = listOf(storedRow("/s/Download/a.pdf"))
            runCurrent()
            assertEquals(0, seen.last().readEmpty)
            assertTrue(seen.last().fullNoMatchBare)
            rows.value = listOf(empty.copy(issues = listOf("read_empty", "time_limit")))
            runCurrent()
            assertEquals("a failure is not a file read empty", 0, seen.last().readEmpty)
        }

    /**
     * Re-review m-5 of §43: the files read empty of a volume that is away are still stored, so they are counted and
     * the bare word does not come back over the pass that read them (§43.3: «while rows read empty are stored»).
     */
    @Test
    fun files_read_empty_on_a_card_that_is_away_are_counted_and_keep_the_bare_word_away() =
        runTest {
            cursor.value = FILES_CURSOR.copy(lastFound = 0, completeVersion = 1)
            val seen = follow()
            val empty =
                storedRow("$card/Download/.nomedia", status = FileStatus.PARTIAL).copy(issues = listOf("read_empty"))
            rows.value = listOf(storedRow("$primary/Download/a.pdf"), empty)
            volumes.value = StorageRootsNow(primary, listOf(primary))
            runCurrent()

            assertEquals(1, seen.last().readEmpty)
            assertTrue("the pass still found nothing and the module protects", seen.last().fullNoMatchShown)
            assertFalse("never the bare word while a file read empty is stored", seen.last().fullNoMatchBare)
        }

    /** Re-review-3 m-3 (mutant N19): volumes that cannot be read count every row; the state stays readable. */
    @Test
    fun volumes_that_cannot_be_read_count_every_row_and_the_state_stays_readable() =
        runTest {
            rows.value = listOf(storedRow("/storage/CARD-1/a.pdf").copy(analyzerVersion = 0))
            val failing = sources(volumesFlow = flow { throw IOException("volumes unreadable") })
            val seen = follow(failing)
            assertFalse(seen.last().unreadable)
            assertEquals(FilesGap.ANALYZER_UPDATED, seen.last().gap)
        }
}
