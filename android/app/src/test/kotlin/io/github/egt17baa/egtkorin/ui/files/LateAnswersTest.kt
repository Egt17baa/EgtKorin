// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.FakeDocumentCalls
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.MoveResult
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.ParsedAnalysis
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.ui.FileDetailRoute
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.CountDownLatch

/**
 * Invariant 1 on the file screens: what is said of one file (its hash and path) or one batch is drawn only beside it,
 * however late the answer comes; and a late failure leaves the file's own card, row or list entry saying the truth.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class LateAnswersTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    @get:Rule
    val tmp = TemporaryFolder()

    private val log = RecordingLog()
    private val documents = FakeDocumentCalls()
    private val closing = mutableListOf<() -> Unit>()

    @After
    fun closeAll() {
        documents.hang.countDown()
        closing.forEach { it() }
    }

    private fun drawn(text: String): Boolean {
        val nodes = rule.onAllNodesWithText(text, substring = true)
        return nodes.fetchSemanticsNodes().isNotEmpty()
    }

    /** Waits for real: the provider's calls run on the gate's own threads. */
    private fun await(
        what: String,
        done: () -> Boolean,
    ) {
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (!done()) {
            assertTrue("waited for: $what", System.currentTimeMillis() < deadline)
            Thread.sleep(5)
        }
    }

    // --- «Analizar archivo» ---

    private val a = document("a")
    private val b = document("b")

    /** How many moves of picked files were asked of the quarantine. */
    @Volatile
    private var held = 0

    private fun document(name: String): Uri = Uri.parse("content://provider/document/$name")

    /** Every document is a risk with its own hash. */
    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("not used")

            override suspend fun hash(file: OpenedFile): FileHash {
                val sha = checkNotNull(file.temp).readText().repeat(HASH_CHARS)
                return FileHash(true, sha, 1, null, false, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                val found = listOf(FileFinding("office_macro", null))
                return FileScanOutcome(
                    hash,
                    ParsedAnalysis("other", found, emptyList(), null, emptyList()),
                    null,
                    emptyList(),
                    null,
                )
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    /** The model of the picked files [a] and [b]; a move of one waits for [answer]. */
    private fun picked(answer: CompletableDeferred<MoveResult>): PickedResultViewModel {
        for (uri in listOf(a, b)) {
            val name = checkNotNull(uri.lastPathSegment)
            documents.documents[uri] = File(tmp.root, name).apply { writeText(name) }
        }
        val scans =
            PickedScans(
                engine = engine,
                gate = ProviderGate(documents, File(tmp.root, "picked")),
                hold = { _, _, _, _, _ ->
                    held++
                    answer.await()
                },
                discard = { true },
                markTold = {},
                isDocumentUri = { true },
            )
        return PickedResultViewModel(scans, Dispatchers.Default, log).also { closing += it::close }
    }

    private fun PickedResultViewModel.shows(uri: Uri): Boolean {
        val shown = state.value
        return !shown.scanning && shown.results.map { it.uri } == listOf(uri)
    }

    @Test
    fun a_late_move_of_a_picked_file_says_nothing_over_the_next_one() {
        for (answer in listOf(MoveResult.Moved("id"), MoveResult.NotMoved(MoveFailure.NO_SPACE))) {
            held = 0
            val late = CompletableDeferred<MoveResult>()
            val vm = picked(late)
            vm.scan(listOf(a))
            await("a scanned") { vm.shows(a) }
            vm.move(a)
            await("the move waits") { held == 1 }

            vm.scan(listOf(b))
            Thread.sleep(SETTLE_MS)
            assertTrue(
                "$answer: the earlier card goes at once",
                vm.state.value.results
                    .isEmpty(),
            )
            late.complete(answer)
            await("b scanned") { vm.shows(b) }
            Thread.sleep(SETTLE_MS)

            val shown = vm.state.value
            assertNull("$answer", shown.outcome)
            assertNull(shown.moving)
            assertTrue(shown.moved.isEmpty())
            assertTrue("b can still be moved", shown.results.single().canMove)
        }
    }

    /** The earlier batch's list changes once more (its file was moved) while the next batch has not begun yet. */
    @Test
    fun a_list_that_changes_late_does_not_bring_its_cards_back() {
        val late = CompletableDeferred<MoveResult>()
        val vm = picked(late)
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("the move waits") { held == 1 }

        val begin = CountDownLatch(1)
        vm.scan(listOf(b)) {
            begin.await()
            true
        }
        late.complete(MoveResult.Moved("id"))
        await("a moved") { a in documents.deletes }
        Thread.sleep(SETTLE_MS)
        assertTrue(
            vm.state.value.results
                .isEmpty(),
        )
        begin.countDown()
        await("b scanned") { vm.shows(b) }
    }

    /** What failed late is not lost: the file, chosen again, is shown as what it is, with its move offered. */
    @Test
    fun a_picked_file_that_was_not_moved_still_says_so_when_chosen_again() {
        val late = CompletableDeferred<MoveResult>()
        val vm = picked(late)
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("the move waits") { held == 1 }
        vm.scan(listOf(b))
        late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
        await("b scanned") { vm.shows(b) }

        vm.scan(listOf(a))
        await("a scanned again") { vm.shows(a) }
        val again = vm.state.value
        assertEquals(
            FileVerdict.RISK,
            again.results
                .single()
                .decision
                ?.verdict,
        )
        assertTrue(again.results.single().canMove)
        assertTrue(again.moved.isEmpty())

        vm.move(a)
        await("its own answer") { vm.state.value.outcome != null }
        assertEquals(FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE), vm.state.value.outcome)
    }

    /** A tap that lands on a card already gone asks nothing and says nothing over the next batch. */
    @Test
    fun a_tap_on_the_card_of_an_earlier_batch_does_nothing() {
        val vm = picked(CompletableDeferred(MoveResult.Moved("id")))
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.scan(listOf(b))
        vm.move(a)
        await("b scanned") { vm.shows(b) }
        vm.move(a)
        Thread.sleep(SETTLE_MS)
        assertNull(vm.state.value.outcome)
        assertNull(vm.state.value.moving)
        assertEquals(0, held)
    }

    // --- A file's details ---

    private val path = "/storage/emulated/0/Download/x.apk"
    private val old = storedRow(path, FileVerdict.RISK, sha256 = "a".repeat(HASH_CHARS)).copy(dev = 1, ino = 1)
    private val new = storedRow(path, FileVerdict.RISK, sha256 = "b".repeat(HASH_CHARS)).copy(dev = 1, ino = 2)

    /** The same content downloaded again: another file. */
    private val copy = old.copy(ino = 3, mtimeMs = 2)

    private val rows = mutableMapOf<String, MutableStateFlow<FileScanResultEntity?>>()

    private fun row(of: String) = rows.getOrPut(of) { MutableStateFlow(null) }

    private fun details(answer: CompletableDeferred<MoveResult?>): FileDetailViewModel {
        row(path).value = old
        val sources = FileDetailSources(row = ::row, moveByUser = { _, _ -> answer.await() })
        return FileDetailViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
    }

    @Test
    fun what_was_said_of_a_file_goes_when_another_one_is_at_its_path() {
        val answers = listOf(MoveResult.Moved("id"), MoveResult.NotMoved(MoveFailure.NO_SPACE))
        val cases = answers.flatMap { answer -> listOf(new, copy).map { answer to it } }
        for ((answer, next) in cases) {
            for (emptied in listOf(true, false)) {
                val vm = details(CompletableDeferred(answer))
                vm.show(path)
                vm.move()
                if (emptied) row(path).value = null
                assertEquals(FileDetailViewModel.outcomeOf(answer), vm.state.value.outcome)

                row(path).value = next
                assertEquals(next, vm.state.value.row)
                assertNull("$answer, $emptied", vm.state.value.outcome)
            }
        }
    }

    /** The very row back after it was gone is a file put there again: what was said of the first one is not of it. */
    @Test
    fun what_was_said_of_a_file_goes_when_a_row_comes_back() {
        val vm = details(CompletableDeferred(MoveResult.Moved("id")))
        vm.show(path)
        vm.move()
        row(path).value = null
        row(path).value = old
        assertNull(vm.state.value.outcome)
    }

    @Test
    fun a_late_move_says_nothing_beside_another_file_at_its_path() {
        for (answer in listOf(MoveResult.Moved("id"), MoveResult.NotMoved(MoveFailure.NO_SPACE), null)) {
            for (emptied in listOf(true, false)) {
                val late = CompletableDeferred<MoveResult?>()
                val vm = details(late)
                vm.show(path)
                vm.move()
                assertTrue(vm.state.value.moving)
                if (emptied) row(path).value = null
                row(path).value = new
                assertFalse("the new file has its own button", vm.state.value.moving)
                late.complete(answer)

                assertNull("$answer, $emptied", vm.state.value.outcome)
                assertFalse(vm.state.value.moving)
                assertTrue(vm.state.value.canMove)
            }
        }
    }

    /** The failure of a file left meanwhile: never beside the other one, and its own row still says it. */
    @Test
    fun a_late_failure_is_still_told_by_the_files_own_details() {
        val match = old.copy(verdict = FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.OTHER)
        val other = storedRow("/storage/emulated/0/Download/y.pdf", FileVerdict.RISK)
        row(other.path).value = other
        for (file in listOf(old, match)) {
            val late = CompletableDeferred<MoveResult?>()
            val vm = details(late)
            row(path).value = file
            vm.show(path)
            vm.move()
            vm.show(other.path)
            // As `FileScanQueue.moveByUser` stores it: why a match was not moved; a risk's row stays as it was.
            val stored = if (file == match) match.copy(moveFailure = MoveFailure.NO_SPACE) else file
            row(path).value = stored
            late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
            assertEquals(other, vm.state.value.row)
            assertNull(vm.state.value.outcome)

            vm.show(path)
            assertEquals(stored, vm.state.value.row)
            assertTrue("its move is offered again", vm.state.value.run { canMove || canRetry })
        }
    }

    /** The answer of the file shown stays: its row changes with it (the failure is stored), or goes (it was moved). */
    @Test
    fun the_answer_of_the_file_shown_stays_beside_it() {
        val match = old.copy(verdict = FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.OTHER)
        val late = CompletableDeferred<MoveResult?>()
        val vm = details(late)
        row(path).value = match
        vm.show(path)
        vm.move()
        row(path).value = match.copy(moveFailure = MoveFailure.NO_SPACE)
        late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
        assertEquals(FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE), vm.state.value.outcome)
        row(path).value = match.copy(moveFailure = MoveFailure.NO_SPACE, alertedKind = "x")
        assertEquals(FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE), vm.state.value.outcome)

        val moved = CompletableDeferred<MoveResult?>()
        val second = details(moved)
        second.show(path)
        second.move()
        row(path).value = null
        moved.complete(MoveResult.Moved("id"))
        assertEquals(FileMoveOutcome.Moved("id"), second.state.value.outcome)
    }

    /** Opened again, an answer already given is gone; one still to come is of the file shown, and is said. */
    @Test
    fun opening_the_details_again_takes_an_old_answer_away_and_keeps_a_move_in_flight() {
        val late = CompletableDeferred<MoveResult?>()
        val vm = details(late)
        vm.show(path)
        vm.move()
        vm.show(path)
        assertTrue("not asked twice", vm.state.value.moving)
        late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
        assertEquals(FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE), vm.state.value.outcome)
        vm.show(path)
        assertNull(vm.state.value.outcome)
        assertEquals(old, vm.state.value.row)
    }

    @Test
    fun back_on_a_file_whose_move_is_in_flight_it_cannot_be_asked_twice_and_its_answer_is_said() {
        val other = storedRow("/storage/emulated/0/Download/y.pdf", FileVerdict.RISK)
        row(other.path).value = other
        val late = CompletableDeferred<MoveResult?>()
        val vm = details(late)
        vm.show(path)
        vm.move()
        vm.show(other.path)
        assertFalse(vm.state.value.moving)
        vm.show(path)
        assertTrue(vm.state.value.moving)
        row(path).value = null
        late.complete(MoveResult.Moved("id"))
        assertEquals(FileMoveOutcome.Moved("id"), vm.state.value.shownOutcome)
        assertFalse(vm.state.value.moving)

        vm.show(other.path)
        vm.show(path)
        assertFalse("answered: no longer in flight", vm.state.value.moving)
        assertNull(vm.state.value.outcome)
    }

    /** The second guard, in the state itself: whatever event was missed, what was said of a file is not drawn. */
    @Test
    fun a_state_with_the_answer_of_another_file_draws_none() {
        val said = FileMoveOutcome.Moved("id")
        val state = FileDetailState(path, loaded = true, row = old, outcome = said, about = old)
        assertEquals(said, state.shownOutcome)
        assertEquals(said, state.copy(row = null).shownOutcome)
        assertEquals(said, state.copy(row = old.copy(moveFailure = MoveFailure.OTHER, alertedKind = "x")).shownOutcome)
        for (row in listOf(new, copy, old.copy(sha256 = null))) assertNull("$row", state.copy(row = row).shownOutcome)
        assertNull(state.copy(about = null).shownOutcome)
        rule.setContent { AuroraTheme { FileDetailScreen(state.copy(row = new)) } }
        assertTrue(drawn("x.apk"))
        assertFalse(drawn(rule.activity.getString(R.string.files_detail_moved)))
    }

    /** On the screen, with a rotation between: the message stays with its file, and goes with the next one. */
    @Test
    fun the_details_draw_a_message_only_beside_its_file() {
        val said = rule.activity.getString(R.string.files_detail_moved)
        val vm = details(CompletableDeferred(MoveResult.Moved("id")))
        val tester = StateRestorationTester(rule)
        tester.setContent { AuroraTheme { FileDetailRoute(vm, path, {}, {}) } }
        rule.runOnIdle { vm.move() }
        row(path).value = null
        rule.waitForIdle()
        assertTrue(drawn(said))
        tester.emulateSavedInstanceStateRestore()
        assertTrue("a rotation does not take it away", drawn(said))

        row(path).value = new
        rule.waitForIdle()
        assertTrue(drawn("x.apk"))
        assertFalse(drawn(said))
    }

    // --- The quarantine ---

    private fun held(id: String) =
        QuarantineEntity(
            id = id,
            storedName = "$id.q",
            originalName = "$id.apk",
            originalDir = "/storage/emulated/0/Download",
            origin = QuarantineOrigin.PATH,
            addedMs = 1,
            reason = QuarantineReason.KNOWN_MALWARE,
            findings = emptyList(),
            sha256 = "a".repeat(HASH_CHARS),
            size = 1,
            state = QuarantineState.HELD,
            restoreTarget = null,
            restoreDev = null,
            restoreIno = null,
            alertedKind = null,
        )

    private fun quarantine(
        deleted: CompletableDeferred<Boolean> = CompletableDeferred(),
        restored: CompletableDeferred<RestoreResult> = CompletableDeferred(),
    ): QuarantineViewModel {
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(listOf(held(ONE), held(TWO))),
                restore = { restored.await() },
                delete = { deleted.await() },
            )
        return QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
    }

    @Test
    fun a_late_answer_of_a_held_file_says_nothing_beside_the_one_of_another_alert() {
        for (from in listOf(null, ONE, TWO)) {
            for (gone in listOf(true, false)) {
                val deleted = CompletableDeferred<Boolean>()
                val vm = quarantine(deleted = deleted)
                vm.show(from)
                vm.delete(ONE)
                vm.show(TWO)
                deleted.complete(gone)
                assertEquals(TWO, vm.state.value.highlight)
                assertNull("from $from, deleted $gone", vm.state.value.message)
                assertFalse(vm.state.value.busy)
                // A failure is not lost: the file is still in the list, with its buttons.
                assertTrue(
                    vm.state.value.items
                        .any { it.id == ONE },
                )
            }
        }
        val restored = CompletableDeferred<RestoreResult>()
        val vm = quarantine(restored = restored)
        vm.restore(ONE)
        vm.show(TWO)
        restored.complete(RestoreResult.Kept(RestoreResult.Kept.OTHER))
        assertNull(vm.state.value.message)
    }

    /** On the one screen where it was asked the answer is always said, an alert's file highlighted or not. */
    @Test
    fun an_answer_asked_on_this_very_screen_is_said() {
        val vm = quarantine(deleted = CompletableDeferred(true))
        vm.show(TWO)
        vm.delete(ONE)
        assertEquals(QuarantineMessage.Deleted, vm.state.value.message)
    }

    /** The list, or the alert of the same file: the answer is still of what is shown. */
    @Test
    fun a_late_answer_of_a_held_file_is_said_on_the_list_and_on_its_own_alert() {
        for (to in listOf(null, ONE)) {
            val deleted = CompletableDeferred<Boolean>()
            val vm = quarantine(deleted = deleted)
            vm.delete(ONE)
            vm.show(to)
            deleted.complete(false)
            assertEquals("$to", QuarantineMessage.DeleteFailed, vm.state.value.message)
        }
    }

    private companion object {
        const val WAIT_MS = 20_000L

        /** Enough for what should not come to have come. */
        const val SETTLE_MS = 100L
        const val HASH_CHARS = 64
        const val ONE = "123e4567-e89b-12d3-a456-426614174000"
        const val TWO = "223e4567-e89b-12d3-a456-426614174000"
    }
}
