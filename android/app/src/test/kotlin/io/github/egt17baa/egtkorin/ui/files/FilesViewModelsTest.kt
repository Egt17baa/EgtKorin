// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.READ_EMPTY
import io.github.egt17baa.egtkorin.data.groupsOf
import io.github.egt17baa.egtkorin.data.storedFiles
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.ui.RecordingLog
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** The results, details and quarantine view models: what each reads, and that nothing acts but a call from a tap. */
@OptIn(ExperimentalCoroutinesApi::class)
class FilesViewModelsTest {
    private val id = "123e4567-e89b-12d3-a456-426614174000"
    private val sha = "ab".repeat(32)
    private val log = RecordingLog()
    private val calls = mutableListOf<String>()

    /** The hash list installed now: the one [storedRow]'s rows were compared with. */
    private val listAt = MutableStateFlow<Long?>(LIST_AT)

    private fun held(
        rowId: String = id,
        state: QuarantineState = QuarantineState.HELD,
        name: String = "factura‮exe.pdf",
    ) = QuarantineEntity(
        id = rowId,
        storedName = "$rowId.q",
        originalName = name,
        originalDir = "/storage/emulated/0/Download",
        origin = QuarantineOrigin.PATH,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = listOf(FileFinding("known", null)),
        sha256 = sha,
        size = 10,
        state = state,
        restoreTarget = null,
        restoreDev = null,
        restoreIno = null,
        alertedKind = null,
    )

    /** A file stored again while the list is read is in the group it left and in its new one: it is listed once. */
    @Test
    fun a_file_stored_again_while_the_list_is_read_is_listed_once() =
        runTest {
            val risk = storedRow("/sdcard/a.pdf", FileVerdict.RISK)
            val failed = storedRow("/sdcard/a.pdf", FileVerdict.UNSCANNED, FileStatus.FAILED)
            val empty = storedRow("/sdcard/a.pdf", status = FileStatus.PARTIAL).copy(issues = listOf(READ_EMPTY))
            val files =
                StoredFiles(
                    MutableStateFlow(listOf(risk, failed, empty).flatMap { groupsOf(listOf(it), null) }),
                    { error("no group is short of rows") },
                ) {
                    listOf(fileRow(it.sample().copy(path = "/sdcard/a.pdf")))
                }
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()
            assertEquals(
                listOf(FileVerdict.RISK),
                vm.state.value.rows
                    .map { it.verdict },
            )
            assertEquals(emptyList<FileRow>(), vm.state.value.readEmpty)
            vm.close()
        }

    /** The mark of the installed list; the sheet keeps it from one file to the next. */
    @Test
    fun both_screens_follow_whether_the_list_came_out_whole() =
        runTest {
            val whole = MutableStateFlow(ListWhole.INCOMPLETE)
            val row = storedRow("/sdcard/a.pdf")
            val dispatcher = StandardTestDispatcher(testScheduler)
            val rows = MutableStateFlow(listOf(row))
            val files = storedFiles(rows)
            val list = FilesViewModel(files, MutableStateFlow(1), listAt, dispatcher, log, hashListWhole = whole)
            val sources =
                FileDetailSources(
                    row = { MutableStateFlow(row) },
                    moveByUser = { _, _ -> null },
                    hashListAt = listAt,
                    hashListWhole = whole,
                )
            val sheet = FileDetailViewModel(sources, dispatcher, log)
            sheet.show(row.path)
            for (mark in listOf(ListWhole.INCOMPLETE, ListWhole.WHOLE, ListWhole.NOT_KNOWN, ListWhole.INCOMPLETE)) {
                whole.value = mark
                testScheduler.advanceUntilIdle()
                assertEquals(mark, list.state.value.hashListWhole)
                assertEquals(mark, sheet.state.value.hashListWhole)
            }
            sheet.show("/sdcard/b.pdf")
            assertEquals(ListWhole.INCOMPLETE, sheet.state.value.hashListWhole)
            list.close()
            sheet.close()
        }

    @Test
    fun rows_sorted_by_gravity_no_match_only_counted() =
        runTest {
            val rows =
                MutableStateFlow(
                    listOf(
                        storedRow("/sdcard/z.txt"),
                        storedRow("/sdcard/y.txt"),
                        storedRow("/sdcard/b.zip", FileVerdict.NO_MATCH, FileStatus.PARTIAL),
                        storedRow("/sdcard/a.pdf", FileVerdict.RISK),
                        storedRow("/sdcard/c.apk", FileVerdict.KNOWN_MALWARE),
                    ),
                )
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertTrue(state.loaded)
            assertEquals(listOf("c.apk", "a.pdf", "b.zip"), state.rows.map { it.name })
            assertEquals(2, state.noMatch)
            vm.close()
        }

    /**
     * D-4: the files read empty are never among the listed rows (the failures and the bad
     * news): they are kept apart, by name. A read of 0 bytes beside a failure is a failure and stays listed.
     */
    @Test
    fun files_read_empty_are_kept_apart_from_the_listed_rows() =
        runTest {
            fun empty(name: String) =
                storedRow("/sdcard/$name", FileVerdict.NO_MATCH, FileStatus.PARTIAL).copy(issues = listOf("read_empty"))
            val rows =
                MutableStateFlow(
                    listOf(
                        storedRow("/sdcard/z.txt"),
                        empty("vacio.bin"),
                        storedRow("/sdcard/b.zip", FileVerdict.NO_MATCH, FileStatus.PARTIAL),
                        empty(".nomedia"),
                        empty("m.bin").copy(issues = listOf("read_empty", "time_limit")),
                        storedRow("/sdcard/a.pdf", FileVerdict.RISK),
                    ),
                )
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertEquals(listOf("a.pdf", "b.zip", "m.bin"), state.rows.map { it.name })
            assertTrue(state.rows.none { it.readEmpty })
            assertEquals(listOf(".nomedia", "vacio.bin"), state.readEmpty.map { it.name })
            assertTrue(state.readEmpty.all { it.readEmpty })
            assertEquals(1, state.noMatch)
            assertEquals(0, state.pendingAgain)
            vm.close()
        }

    /** Review NA-1: a row keeps an APK level only as a complete «Sin coincidencias»; every other pair has none. */
    @Test
    fun only_a_complete_no_match_row_keeps_an_apk_level() {
        for (v in FileVerdict.entries) {
            for (s in FileStatus.entries) {
                val stored = storedRow("/sdcard/t.apk", v, s).copy(apkRisk = "LOW", apkReasons = listOf("OVERLAY"))
                val expected = "LOW".takeIf { v == FileVerdict.NO_MATCH && s == FileStatus.COMPLETE }
                assertEquals("$v $s", expected, fileRow(stored).apkRisk)
            }
        }
    }

    /** Review S-I4: a «Sin coincidencias» APK with risk reasons is listed, never only counted. */
    @Test
    fun an_apk_with_risk_reasons_is_listed_not_counted() =
        runTest {
            val apk = storedRow("/sdcard/t.apk").copy(apkRisk = "LOW", apkReasons = listOf("UNKNOWN_SOURCE"))
            val rows = MutableStateFlow(listOf(storedRow("/sdcard/z.txt"), apk))
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()

            val listed = vm.state.value.rows
            assertEquals(listOf("t.apk"), listed.map { it.name })
            assertEquals("LOW", listed.single().apkRisk)
            assertEquals(1, vm.state.value.noMatch)
            vm.close()
        }

    /**
     * A «Sin coincidencias» of another analyzer version (or with the current one unreadable) is
     * neither listed nor counted as «Sin coincidencias»: it waits for its read, and the screen says so.
     */
    @Test
    fun a_no_match_of_another_analyzer_version_is_pending_not_no_match() =
        runTest {
            val rows =
                MutableStateFlow(
                    listOf(
                        storedRow("/sdcard/z.txt"),
                        storedRow("/sdcard/y.txt").copy(analyzerVersion = 0),
                        storedRow("/sdcard/a.pdf", FileVerdict.RISK).copy(analyzerVersion = 0),
                    ),
                )
            val version = MutableStateFlow<Int?>(1)
            val vm = FilesViewModel(storedFiles(rows), version, listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()
            assertEquals(
                listOf("a.pdf"),
                vm.state.value.rows
                    .map { it.name },
            )
            assertEquals(1, vm.state.value.noMatch)
            assertEquals(1, vm.state.value.pendingAgain)

            version.value = null
            testScheduler.advanceUntilIdle()
            assertEquals(0, vm.state.value.noMatch)
            assertEquals(2, vm.state.value.pendingAgain)
            vm.close()
        }

    /**
     * Bad news is never hidden by «pending». A «Sin coincidencias» APK with reasons of another
     * analyzer version stays listed, marked pending, with no level shown as current; it still counts as pending.
     */
    @Test
    fun an_apk_with_reasons_of_another_version_stays_listed_marked_pending() =
        runTest {
            val apk =
                storedRow("/sdcard/t.apk")
                    .copy(apkRisk = "LOW", apkReasons = listOf("UNKNOWN_SOURCE"), analyzerVersion = 0)
            val rows = MutableStateFlow(listOf(storedRow("/sdcard/z.txt"), apk))
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()

            val listed =
                vm.state.value.rows
                    .single()
            assertEquals("t.apk", listed.name)
            assertTrue(listed.pendingAgain)
            assertNull("no level shown as current", listed.apkRisk)
            assertEquals(1, vm.state.value.pendingAgain)
            assertEquals(1, vm.state.value.noMatch)
            vm.close()
        }

    /**
     * GAP-2: a complete «Sin coincidencias» whose hashes were compared with an older hash
     * list than the one installed now (or with none) is never counted as «Sin coincidencias»: it is counted apart. An
     * APK with reasons among them stays listed with its level, never only counted. With no list installed, or one
     * that cannot be read, no row is «Sin coincidencias» and the screen is told there is no list.
     */
    @Test
    fun a_no_match_compared_with_an_older_hash_list_is_counted_apart_never_no_match() =
        runTest {
            val apk =
                storedRow("/sdcard/t.apk")
                    .copy(apkRisk = "LOW", apkReasons = listOf("UNKNOWN_SOURCE"), hashesListAtUnix = LIST_AT - 1)
            val rows =
                MutableStateFlow(
                    listOf(
                        storedRow("/sdcard/z.txt"),
                        storedRow("/sdcard/y.txt").copy(hashesListAtUnix = LIST_AT - 1),
                        storedRow("/sdcard/x.txt").copy(hashesListAtUnix = null),
                        storedRow("/sdcard/a.pdf", FileVerdict.RISK).copy(hashesListAtUnix = LIST_AT - 1),
                        apk,
                    ),
                )
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.advanceUntilIdle()
            assertEquals(1, vm.state.value.noMatch)
            assertEquals(3, vm.state.value.notRematched)
            assertFalse(vm.state.value.noHashList)
            assertEquals(
                listOf("a.pdf", "t.apk"),
                vm.state.value.rows
                    .map { it.name },
            )
            assertEquals(
                "LOW",
                vm.state.value.rows
                    .last()
                    .apkRisk,
            )
            assertFalse(
                vm.state.value.rows
                    .last()
                    .pendingAgain,
            )

            listAt.value = null
            testScheduler.advanceUntilIdle()
            assertEquals(0, vm.state.value.noMatch)
            assertEquals(4, vm.state.value.notRematched)
            assertTrue(vm.state.value.noHashList)
            vm.close()
        }

    /** GAP-2: a hash list source that fails is unknown meanwhile (no «Sin coincidencias»), and read again. */
    @Test
    fun a_hash_list_that_fails_first_is_unknown_until_it_answers() =
        runTest {
            var failures = 1
            val at =
                flow {
                    if (failures-- > 0) throw IOException("hash list unreadable")
                    emit(LIST_AT)
                }
            val rows = MutableStateFlow(listOf(storedRow("/sdcard/z.txt")))
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), at, StandardTestDispatcher(testScheduler), log)
            testScheduler.runCurrent()
            assertEquals("unknown meanwhile", 0, vm.state.value.noMatch)
            assertEquals(1, vm.state.value.notRematched)
            testScheduler.advanceUntilIdle()
            assertEquals(0, vm.state.value.notRematched)
            assertEquals(1, vm.state.value.noMatch)
            vm.close()
        }

    /**
     * GAP-2: the sheet's view model reads the hash list installed now, as the list does, and keeps it when another
     * file's sheet is opened (review m1: the source does not emit again until the next install).
     */
    @Test
    fun the_details_read_the_hash_list_installed_now() =
        runTest {
            val row = storedRow("/sdcard/z.txt")
            val other = storedRow("/sdcard/y.txt")
            val at = MutableStateFlow<Long?>(LIST_AT)
            val vm =
                FileDetailViewModel(
                    FileDetailSources(
                        row = { path -> MutableStateFlow(if (path == other.path) other else row) },
                        moveByUser = { _, _ -> null },
                        hashListAt = at,
                    ),
                    StandardTestDispatcher(testScheduler),
                    log,
                )
            vm.show(row.path)
            testScheduler.advanceUntilIdle()
            assertEquals(LIST_AT, vm.state.value.hashListAt)
            at.value = LIST_AT + 1
            testScheduler.advanceUntilIdle()
            assertEquals(LIST_AT + 1, vm.state.value.hashListAt)
            vm.show(other.path)
            assertEquals("carried at once", LIST_AT + 1, vm.state.value.hashListAt)
            testScheduler.advanceUntilIdle()
            assertEquals(other, vm.state.value.row)
            assertEquals(LIST_AT + 1, vm.state.value.hashListAt)
            vm.close()
        }

    /** The stalkerware list installed now, kept for the next file, and unknown while it cannot be read. */
    @Test
    fun the_details_read_the_stalkerware_list_installed_now() =
        runTest {
            val row = storedRow("/sdcard/z.txt")
            val lists = MutableStateFlow<HashSources?>(HashSources(LIST_AT, listOf("Uno")))
            val sources =
                FileDetailSources(
                    row = { path -> MutableStateFlow(row.copy(path = path)) },
                    moveByUser = { _, _ -> null },
                    stalkerwareSources = lists.map { it ?: throw IOException("unreadable") },
                )
            val vm = FileDetailViewModel(sources, StandardTestDispatcher(testScheduler), log)
            vm.show(row.path)
            testScheduler.runCurrent()
            assertEquals(lists.value, vm.state.value.stalkerwareSources)
            vm.show("/sdcard/y.txt")
            assertEquals("carried at once", lists.value, vm.state.value.stalkerwareSources)
            lists.value = null
            testScheduler.runCurrent()
            assertEquals(HashSources(), vm.state.value.stalkerwareSources)
            lists.value = HashSources(LIST_AT + 1)
            testScheduler.advanceUntilIdle()
            assertEquals(HashSources(LIST_AT + 1), vm.state.value.stalkerwareSources)
            vm.close()
        }

    /** Review m1: a hash-list source that fails first is unknown (null) on the sheet until it answers. */
    @Test
    fun the_details_hash_list_that_fails_first_is_unknown_until_it_answers() =
        runTest {
            val row = storedRow("/sdcard/z.txt")
            var failures = 1
            val at =
                flow<Long?> {
                    if (failures-- > 0) throw IOException("hash list unreadable")
                    emit(LIST_AT)
                }
            val vm =
                FileDetailViewModel(
                    FileDetailSources(row = { MutableStateFlow(row) }, moveByUser = { _, _ -> null }, hashListAt = at),
                    StandardTestDispatcher(testScheduler),
                    log,
                )
            vm.show(row.path)
            testScheduler.runCurrent()
            assertEquals("unknown meanwhile", null, vm.state.value.hashListAt)
            testScheduler.advanceUntilIdle()
            assertEquals(LIST_AT, vm.state.value.hashListAt)
            vm.close()
        }

    /** Re-review-2 I-1: a version source that fails before the library is loaded is read again until it answers. */
    @Test
    fun a_version_that_fails_first_is_read_again_until_it_answers() =
        runTest {
            var failures = 1
            val version =
                flow {
                    if (failures-- > 0) throw IOException("analyzer version unknown")
                    emit(1)
                }
            val rows = MutableStateFlow(listOf(storedRow("/sdcard/z.txt")))
            val vm = FilesViewModel(storedFiles(rows), version, listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.runCurrent()
            assertEquals("unknown meanwhile", 1, vm.state.value.pendingAgain)
            testScheduler.advanceUntilIdle()
            assertEquals(0, vm.state.value.pendingAgain)
            assertEquals(1, vm.state.value.noMatch)
            vm.close()
        }

    @Test
    fun an_unreadable_list_says_so_and_recovers() =
        runTest {
            var failures = 1
            val rows =
                flow {
                    if (failures-- > 0) throw IOException("db")
                    emit(listOf(storedRow("/sdcard/a.pdf", FileVerdict.RISK)))
                }
            val files = storedFiles(rows)
            val vm = FilesViewModel(files, MutableStateFlow(1), listAt, StandardTestDispatcher(testScheduler), log)
            testScheduler.runCurrent()
            assertTrue(vm.state.value.unreadable)
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.unreadable)
            assertEquals(1, vm.state.value.rows.size)
            vm.close()
        }

    private fun detail(
        row: FileScanResultEntity?,
        result: MoveResult? = MoveResult.Moved(id),
        scheduler: kotlinx.coroutines.test.TestCoroutineScheduler,
    ) = FileDetailViewModel(
        FileDetailSources(
            row = { MutableStateFlow(row?.takeIf { r -> r.path == it }) },
            moveByUser = { path, hash ->
                calls += "move:$path:$hash"
                result
            },
        ),
        StandardTestDispatcher(scheduler),
        log,
    )

    /** The sheet follows the analyzer's version; a failing read is unknown, then read again. */
    @Test
    fun detail_follows_the_analyzer_version_and_reads_it_again_after_a_failure() =
        runTest {
            val row = storedRow("/sdcard/Download/z.txt")
            var failures = 1
            val version =
                flow {
                    if (failures-- > 0) throw IOException("analyzer version unknown")
                    emit(2)
                }
            val vm =
                FileDetailViewModel(
                    FileDetailSources(
                        row = { MutableStateFlow(row) },
                        moveByUser = { _, _ -> null },
                        analyzerVersion = version,
                    ),
                    StandardTestDispatcher(testScheduler),
                    log,
                )
            vm.show(row.path)
            testScheduler.runCurrent()
            assertNull(vm.state.value.analyzerVersion)
            assertTrue(FileTexts.pendingAgain(vm.state.value.row!!, vm.state.value.analyzerVersion))
            testScheduler.advanceUntilIdle()
            assertEquals(2, vm.state.value.analyzerVersion)
            assertTrue("version 1 row at version 2", FileTexts.pendingAgain(vm.state.value.row!!, 2))
            assertFalse(FileTexts.pendingAgain(row, row.analyzerVersion))
            vm.close()
        }

    /**
     * Re-review-3 m-3 (mutant N7): the version is read once; a sheet opened after another keeps it, so a current
     * «Sin coincidencias» is never shown as pending for want of a version already read.
     */
    @Test
    fun a_second_sheet_keeps_the_version_already_read() =
        runTest {
            val first = storedRow("/sdcard/Download/a.txt")
            val second = storedRow("/sdcard/Download/b.txt")
            val vm =
                FileDetailViewModel(
                    FileDetailSources(
                        row = { p -> MutableStateFlow(if (p == first.path) first else second) },
                        moveByUser = { _, _ -> null },
                        analyzerVersion = flowOf(second.analyzerVersion),
                    ),
                    StandardTestDispatcher(testScheduler),
                    log,
                )
            vm.show(first.path)
            testScheduler.advanceUntilIdle()
            vm.show(second.path)
            testScheduler.advanceUntilIdle()
            assertEquals(second.analyzerVersion, vm.state.value.analyzerVersion)
            assertFalse(FileTexts.pendingAgain(vm.state.value.row!!, vm.state.value.analyzerVersion))
            vm.close()
        }

    @Test
    fun detail_move_calls_move_by_user() =
        runTest {
            val row = storedRow("/sdcard/Download/d.pdf", FileVerdict.RISK, sha256 = sha)
            val vm = detail(row, scheduler = testScheduler)
            vm.show(row.path)
            testScheduler.advanceUntilIdle()
            assertTrue(vm.state.value.canMove)
            assertTrue("nothing moves before the tap", calls.isEmpty())

            vm.move()
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("move:${row.path}:$sha"), calls)
            assertEquals(FileMoveOutcome.Moved(id), vm.state.value.outcome)
            vm.close()
        }

    @Test
    fun detail_move_failure_says_why_and_a_pending_match_is_never_moved_by_hand() =
        runTest {
            val risk = storedRow("/sdcard/Download/d.pdf", FileVerdict.RISK, sha256 = sha)
            val vm = detail(risk, MoveResult.NotMoved(MoveFailure.NO_SPACE), testScheduler)
            vm.show(risk.path)
            testScheduler.advanceUntilIdle()
            vm.move()
            testScheduler.advanceUntilIdle()
            assertEquals(FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE), vm.state.value.outcome)
            vm.close()

            // A known match whose move is pending (no failure) is EgtKorin's to move: no button, no call.
            calls.clear()
            val match = storedRow("/sdcard/Download/e.apk", FileVerdict.KNOWN_MALWARE, sha256 = sha)
            val other = detail(match, scheduler = testScheduler)
            other.show(match.path)
            testScheduler.advanceUntilIdle()
            assertFalse(other.state.value.canMove)
            assertFalse(other.state.value.canRetry)
            other.move()
            testScheduler.advanceUntilIdle()
            assertTrue(calls.isEmpty())
            other.close()
        }

    // Final review I1: a known match whose move failed has «Reintentar», which calls the same checked move.
    @Test
    fun detail_failed_move_of_a_match_can_be_retried() =
        runTest {
            for (failure in listOf(MoveFailure.NO_SPACE, MoveFailure.SD_READ_ONLY, MoveFailure.OTHER)) {
                calls.clear()
                val match =
                    storedRow("/sdcard/Download/e.apk", FileVerdict.KNOWN_MALWARE, sha256 = sha)
                        .copy(moveFailure = failure)
                val vm = detail(match, MoveResult.NotMoved(failure), testScheduler)
                vm.show(match.path)
                testScheduler.advanceUntilIdle()
                assertFalse(vm.state.value.canMove)
                assertTrue(vm.state.value.canRetry)
                assertTrue("nothing moves before the tap", calls.isEmpty())

                vm.move()
                testScheduler.advanceUntilIdle()
                assertEquals(listOf("move:${match.path}:$sha"), calls)
                assertEquals(FileMoveOutcome.NotMoved(failure), vm.state.value.outcome)
                vm.close()
            }
        }

    private fun quarantine(
        rows: MutableStateFlow<List<QuarantineEntity>>,
        restore: RestoreResult = RestoreResult.Restored("/storage/emulated/0/Download/factura (1).pdf"),
        delete: Boolean = true,
        scheduler: kotlinx.coroutines.test.TestCoroutineScheduler,
    ) = QuarantineViewModel(
        QuarantineSources(
            rows = rows,
            restore = {
                calls += "restore:$it"
                restore
            },
            delete = {
                calls += "delete:$it"
                delete
            },
            phoneStorage = { "/storage/emulated/0" },
        ),
        StandardTestDispatcher(scheduler),
        log,
    )

    @Test
    fun alert_action_opens_quarantine_on_that_id_without_acting() =
        runTest {
            val rows = MutableStateFlow(listOf(held(), held("223e4567-e89b-12d3-a456-426614174000")))
            val vm = quarantine(rows, scheduler = testScheduler)
            vm.show(id)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertEquals(id, state.highlight)
            assertEquals(2, state.items.size)
            assertTrue(state.messages.isEmpty())
            assertTrue("no row changes until the tap", calls.isEmpty())
            // The name is cleaned (legal opinion C1): no bidirectional override reaches the screen.
            assertFalse(
                state.items
                    .first()
                    .name
                    .contains('‮'),
            )
            assertEquals("Download", state.items.first().folder)
            vm.close()
        }

    @Test
    fun unknown_id_opens_list_without_revealing() =
        runTest {
            val gone = "323e4567-e89b-12d3-a456-426614174000"
            val rows = MutableStateFlow(listOf(held(), held(gone, QuarantineState.DELETING)))
            val vm = quarantine(rows, scheduler = testScheduler)
            vm.show(gone)
            testScheduler.advanceUntilIdle()

            val state = vm.state.value
            assertNull(state.highlight)
            assertTrue(state.messages.isEmpty())
            assertEquals("only held files are listed", listOf(id), state.items.map { it.id })
            assertTrue(calls.isEmpty())
            vm.close()
        }

    @Test
    fun restore_and_delete_only_when_called_and_say_what_happened() =
        runTest {
            val rows = MutableStateFlow(listOf(held()))
            val vm = quarantine(rows, scheduler = testScheduler)
            testScheduler.advanceUntilIdle()

            vm.restore(id)
            vm.restore(id) // a second tap while the first is in flight is ignored
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("restore:$id"), calls)
            val place = FolderPlace.of("/storage/emulated/0/Download", "/storage/emulated/0")
            val restored = QuarantineMessage.Restored(FileTexts.messageName("factura (1).pdf"), place)
            assertEquals(listOf(restored), vm.state.value.messages)
            assertFalse(vm.state.value.busy)

            vm.delete(id)
            testScheduler.advanceUntilIdle()
            val name = FileTexts.messageName("facturaexe.pdf")
            assertEquals(listOf(QuarantineMessage.Deleted(name)), vm.state.value.messages)
            vm.close()

            val kept = quarantine(rows, RestoreResult.Kept(RestoreResult.Kept.NO_PERMISSION), false, testScheduler)
            kept.restore(id)
            testScheduler.advanceUntilIdle()
            val noPermission = QuarantineMessage.Kept(name, RestoreResult.Kept.NO_PERMISSION)
            assertEquals(listOf(noPermission), kept.state.value.messages)
            kept.delete(id)
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(QuarantineMessage.DeleteFailed(name)), kept.state.value.messages)
            kept.close()
        }
}

/** `generated_at` of the hash list [storedRow]'s rows were compared with. */
private const val LIST_AT = 1_700_000_000L
