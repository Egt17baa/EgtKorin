// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.files.FileAlertKind
import io.github.egt17baa.egtkorin.files.FileScanRules
import io.github.egt17baa.egtkorin.files.FullScanCursor
import io.github.egt17baa.egtkorin.ui.files.FileRow
import io.github.egt17baa.egtkorin.ui.files.FileTexts
import io.github.egt17baa.egtkorin.ui.files.FilesListState
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState
import io.github.egt17baa.egtkorin.ui.files.FilesSources
import io.github.egt17baa.egtkorin.ui.files.FilesViewModel
import io.github.egt17baa.egtkorin.ui.files.StorageRootsNow
import io.github.egt17baa.egtkorin.ui.files.StoredFiles
import io.github.egt17baa.egtkorin.ui.files.fileRow
import io.github.egt17baa.egtkorin.ui.files.filesModule
import io.github.egt17baa.egtkorin.ui.files.isNoMatch
import io.github.egt17baa.egtkorin.ui.files.sortFileRows
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import kotlin.random.Random

/**
 * The table counted by groups says what reading every row of it said: the module's state, the list of results and what
 * the queue takes up again, over rows made at random, with names and cells that no version of the app wrote.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileRowGroupTest {
    private lateinit var db: AppDatabase
    private val dao get() = db.fileScans()

    @Before
    fun open() {
        db =
            Room
                .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                .allowMainThreadQueries()
                .build()
    }

    @After
    fun close() = db.close()

    @Test
    fun the_state_of_the_module_is_the_same_as_from_every_row() {
        for (seed in SEEDS) {
            val rows = fill(Random(seed))
            for (volumes in listOf(null, BOTH, ONLY_PRIMARY, StorageRootsNow("$PRIMARY/", listOf("$CARD/", PRIMARY)))) {
                val expected = reference(rows, volumes)
                assertEquals("seed $seed, $volumes", expected, state(volumes).stored())
            }
        }
    }

    @Test
    fun the_list_of_results_is_the_same_as_from_every_row() {
        for (seed in SEEDS) {
            val rows = fill(Random(seed))
            for ((version, list) in listOf(1 to 100L, 2 to 200L, null to 100L, 1 to null)) {
                val files = StoredFiles(dao)
                val vm = FilesViewModel(files, flowOf(version), flowOf(list), Dispatchers.Default, clock = { 5 })
                val said = runBlocking { vm.state.first { it.loaded } }
                vm.close()
                assertEquals("seed $seed, $version, $list", referenceList(rows, version, list), said)
            }
        }
    }

    @Test
    fun no_row_that_the_queue_takes_up_again_is_in_a_group_it_leaves() {
        var due = 0
        for (seed in SEEDS) {
            fill(Random(seed))
            for (list in listOf(true, false)) {
                left(list).forEach { assertFalse("$it", retried(it, list) || due(it)) }
                due += runBlocking { dao.all() }.count { retried(it, list) }
            }
        }
        assertTrue("the rows made at random never ask for anything", due > 0)
    }

    @Test
    fun every_row_of_a_group_is_read_once_whatever_the_pages() {
        val total = FileScanDao.ROWS_A_PAGE * 2 + 1
        runBlocking {
            repeat(total) { dao.upsert(fileRow("$PRIMARY/f$it.bin")) }
            dao.upsert(fileRow("$PRIMARY/other.bin").copy(hashesListAtUnix = null))
            val (group) = dao.groups().filter { it.hashesListAtUnix != null }
            val read = dao.ofGroup(group) { it.path }
            assertEquals(total, group.total)
            assertEquals(List(total) { "$PRIMARY/f$it.bin" }.toSet(), read.toSet())
            assertEquals(total, read.size)
        }
    }

    /** What the alerts read: every row with a mark, and every row that may merit an alert. */
    @Test
    fun the_rows_that_ask_for_an_alert_are_all_read() {
        val merits = FileVerdict.entries.filter { v -> MOVES.any { merits(v, it) } }
        assertEquals(merits.toSet(), FileAlertKind.ALERTED.toSet())
        runBlocking {
            val verdicts = FileVerdict.entries.flatMap { listOf(it to null, it to "RISK", it to "LATER") }
            verdicts.forEachIndexed { i, (v, mark) ->
                dao.upsert(fileRow("/$i").copy(verdict = v, alertedKind = mark))
            }
            val expected = dao.all().filter { it.alertedKind != null || it.verdict in merits }
            assertEquals(expected.toSet(), dao.markedOr(FileAlertKind.ALERTED).toSet())
            assertEquals(expected.count { it.alertedKind != null }, dao.markedOr(emptyList()).size)
            assertEquals(listOf("/0"), dao.withRow(listOf("/0", "/none")))
        }
    }

    private fun merits(
        verdict: FileVerdict,
        move: MoveFailure?,
    ) = FileAlertKind.of(fileRow("/a").copy(verdict = verdict, moveFailure = move)) != null

    /** What the indices are for: neither the count nor a page goes through the table or sorts it. */
    @Test
    fun the_count_and_the_pages_are_read_from_the_index() {
        val count = plan(FileRowGroup.countedUnder(BOTH.roots).sql)
        assertTrue(count, "SCAN file_scan_results USING COVERING INDEX file_scan_results_groups" in count)
        assertFalse(count, "TEMP B-TREE" in count)
        val page = plan(FileScanDao.PAGE_OF_GROUP)
        assertTrue(page, "USING INDEX file_scan_results_groups" in page)
        assertFalse(page, "TEMP B-TREE" in page)
        val marks = plan(FileScanDao.MARKED_OR)
        assertFalse(marks, "SCAN" in marks)
    }

    @Test
    fun a_screen_counts_once_a_second_and_always_the_last_write() =
        runTest {
            val writes = MutableStateFlow(0)
            val seen = mutableListOf<Int>()
            backgroundScope.launch { writes.spaced().collect { seen += it } }
            runCurrent()
            assertEquals(listOf(0), seen)
            repeat(25) {
                writes.value++
                advanceTimeBy(100)
            }
            advanceTimeBy(1_000)
            assertEquals("at most one a second: $seen", 4, seen.size)
            assertEquals(25, seen.last())
        }

    private fun retried(
        row: FileScanResultEntity,
        list: Boolean,
    ) = FileScanRules.mustRetry(row, list, Long.MAX_VALUE, charging = true)

    /** The rows of the groups that the queue does not look into. */
    private fun left(list: Boolean): List<FileScanResultEntity> =
        runBlocking {
            dao
                .groups()
                .filterNot { FileScanRules.mayBeDue(it.sample(), list) }
                .flatMap { group -> dao.ofGroup(group) { it } }
        }

    /** The first full scan ends right after a bad file is stored: the state never has the one without the other. */
    @Test
    fun a_scan_that_ends_is_never_told_with_a_count_from_before() =
        runTest {
            val rows = MutableStateFlow(listOf(fileRow("/a")))
            val cursor = MutableStateFlow(FullScanCursor())
            val sources = FilesSources(groups = { groupsFrom(rows)(it).spaced() }, cursor = cursor)
            val seen = mutableListOf<FilesModuleState>()
            backgroundScope.launch { filesModule(sources, emptyFlow()) { _, _ -> }.collect { seen += it } }
            advanceTimeBy(100)
            rows.value += fileRow("/b").copy(verdict = FileVerdict.RISK)
            cursor.value = FullScanCursor(initialDoneMs = 1)
            advanceTimeBy(5_000)
            val done = seen.filter { it.initialFullDone }
            assertTrue("the end of the scan is told", done.isNotEmpty())
            assertEquals("told with an old count", emptyList<FilesModuleState>(), done.filter { it.risks == 0 })
        }

    /** A file found bad between the count and the read of its group is in neither: the list counts again, once. */
    @Test
    fun a_row_written_between_the_count_and_the_read_is_listed() {
        val cut = fileRow("/a").copy(verdict = FileVerdict.UNSCANNED, status = FileStatus.FAILED)
        val counted = listOf(cut)
        val stored = listOf(cut.copy(verdict = FileVerdict.RISK, status = FileStatus.COMPLETE))
        for (settles in listOf(true, false)) {
            var again = 0
            val now = suspend { groupsOf(if (settles) stored else counted, null).also { again++ } }
            val files =
                StoredFiles(flowOf(groupsOf(counted, null)), now) { group ->
                    rowsIn(stored, group.cells, group.analyzerVersion, group.hashesListAtUnix).map(::fileRow)
                }
            val vm = FilesViewModel(files, flowOf(1), flowOf(100), Dispatchers.Default, clock = { 5 })
            val said = runBlocking { vm.state.first { it.loaded } }
            vm.close()
            assertEquals("counted again at most once", 1, again)
            if (settles) assertEquals(listOf(FileVerdict.RISK), said.rows.map { it.verdict })
        }
    }

    private fun due(row: FileScanResultEntity) =
        FileScanRules.unread(row) || FileScanRules.moveRetryDue(row) ||
            (row.verdict == FileVerdict.KNOWN_MALWARE && row.moveFailure == null)

    private fun plan(sql: String): String =
        db.openHelper.writableDatabase.query("EXPLAIN QUERY PLAN ${sql.replace(Regex(":\\w+"), "'a'")}").use { c ->
            generateSequence { if (c.moveToNext()) c.getString(c.getColumnIndexOrThrow("detail")) else null }
                .joinToString("\n")
        }

    /** Rows made at random, as the app reads them back. */
    private fun fill(random: Random): List<FileScanResultEntity> =
        runBlocking {
            dao.delete(dao.all().map { it.path })
            // Many rows make every group; with a few, a group may lack a hash or be on no volume.
            repeat(if (random.nextBoolean()) MANY else random.nextInt(1, FEW)) { i -> dao.upsert(random.row(i)) }
            val sql = db.openHelper.writableDatabase
            listOf("verdict = 'LATER'", "status = 'LATER'", "issues = 'not json'", "apkReasons = '{'").forEach {
                sql.execSQL("UPDATE file_scan_results SET $it WHERE path LIKE ?", arrayOf("%/${random.nextInt(9)}-%"))
            }
            dao.all()
        }

    private fun Random.row(i: Int): FileScanResultEntity {
        val reasons = if (nextInt(3) == 0) listOf("OVERLAY") else emptyList()
        return fileRow("${ROOTS.random(this)}/${nextInt(9)}-${"aBñ_%".random(this)}$i.apk").copy(
            sha256 = "ab".repeat(32).takeIf { nextInt(4) > 0 },
            verdict = FileVerdict.entries.random(this),
            status = FileStatus.entries.random(this),
            issues = List(nextInt(3)) { ISSUES.random(this) },
            analyzerVersion = nextInt(-1, 3),
            hashesListAtUnix = listOf(null, 100L, 200L).random(this),
            moveFailure = (MoveFailure.entries + null).random(this),
            shortReads = nextInt(8),
            apkRisk = listOf(null, "LOW", "HIGH").random(this),
            apkReasons = reasons,
        )
    }

    private fun state(volumes: StorageRootsNow?): FilesModuleState =
        runBlocking(Dispatchers.Default) {
            val sources =
                FilesSources(
                    groups = { dao.groupsForScreen(it?.roots) },
                    volumes = flowOf(volumes),
                    cursor = flowOf(FullScanCursor(examined = EXAMINED)),
                )
            val states = filesModule(sources, emptyFlow()) { what, e -> throw AssertionError(what, e) }
            // Before the table is read, nothing of what is stored is known: the cursor comes with it.
            states.first { it.fullExamined == EXAMINED }
        }

    private fun FilesModuleState.stored(): Map<String, Any?> =
        mapOf(
            "threats" to threats,
            "risks" to risks,
            "unscanned" to unscanned,
            "hashed" to hashed,
            "rowListTimes" to rowListTimes,
            "unanswered" to unanswered,
            "unanalysed" to unanalysed,
            "partial" to partial,
            "partialFailures" to partialFailures,
            "readEmpty" to readEmpty,
            "positiveVersions" to positiveVersions,
        )

    /** The state told from every row, one by one. */
    private fun reference(
        all: List<FileScanResultEntity>,
        volumes: StorageRootsNow?,
    ): Map<String, Any?> {
        val rows =
            all.filter { r -> volumes == null || (volumes.mounted + volumes.primary).any { under(r.path, it) } }
        val noMatch = rows.filter { it.verdict == FileVerdict.NO_MATCH }
        val compared = rows.filter { it.sha256 != null && it.status != FileStatus.HASHED }
        return mapOf(
            "threats" to all.count { it.verdict == FileVerdict.KNOWN_MALWARE },
            "risks" to all.count { it.verdict == FileVerdict.RISK },
            "unscanned" to rows.count { it.verdict == FileVerdict.UNSCANNED },
            "hashed" to rows.count { it.status == FileStatus.HASHED },
            "rowListTimes" to compared.map { it.hashesListAtUnix }.toSet(),
            "unanswered" to rows.count { "analyzer_unavailable" in it.issues },
            "unanalysed" to rows.count { r -> r.issues.any { it in listOf("engine_unavailable", "no_hash_list") } },
            "partial" to noMatch.count { it.status != FileStatus.COMPLETE && !FileLimits.readEmpty(it) },
            "partialFailures" to
                noMatch.count { it.status != FileStatus.COMPLETE && !FileLimits.declaredOnly(it.issues) },
            "readEmpty" to all.count(FileLimits::readEmpty),
            "positiveVersions" to rows.filter(FileLimits::backsPositive).map { it.analyzerVersion }.toSet(),
        )
    }

    /** The list told from every row, one by one. */
    private fun referenceList(
        stored: List<FileScanResultEntity>,
        version: Int?,
        listAt: Long?,
    ): FilesListState {
        val (old, current) = stored.partition { r -> FileTexts.pendingAgain(r, version) }
        val (unmatched, matched) = current.partition { r -> FileTexts.notRematched(r, listAt) }
        val (quiet, said) = matched.map(::shown).partition(::isNoMatch)
        val (empty, listed) = said.partition { it.readEmpty }
        val kept =
            old.filter { it.apkReasons.isNotEmpty() }.map { shown(it).copy(apkRisk = null, pendingAgain = true) }
        val unmatchedApks = unmatched.filter { it.apkReasons.isNotEmpty() }.map(::shown)
        return FilesListState(
            loaded = true,
            rows = sortFileRows(listed + kept + unmatchedApks),
            noMatch = quiet.size,
            pendingAgain = old.size,
            readEmpty = sortFileRows(empty),
            notRematched = unmatched.size,
            noHashList = listAt == null,
            hashListAt = listAt,
            nowMs = 5,
        )
    }

    private fun shown(row: FileScanResultEntity): FileRow = fileRow(row)

    private companion object {
        val MOVES = MoveFailure.entries + null
        const val MANY = 250
        const val FEW = 12
        const val EXAMINED = 7
        const val PRIMARY = "/storage/emulated/0"
        const val CARD = "/storage/AB_D-1%"
        val SEEDS = 1..40

        /** The last three are of no volume of [BOTH]: a name that only begins like one is another. */
        val ROOTS = listOf(PRIMARY, "$PRIMARY/Download", CARD, "${PRIMARY}0", "/storage/ABxD-1%", "/storage/FFFF-0000")
        val BOTH = StorageRootsNow(PRIMARY, listOf(CARD))
        val ONLY_PRIMARY = StorageRootsNow(PRIMARY, emptyList())
        val ISSUES =
            listOf(
                READ_EMPTY,
                HASH_ONLY_FORMAT,
                "unreadable",
                "engine_unavailable",
                "analyzer_unavailable",
                "no_hash_list",
                "analyzer_died",
                "analyzer_killed_retry",
                "from_a_later_version",
            )
    }
}
