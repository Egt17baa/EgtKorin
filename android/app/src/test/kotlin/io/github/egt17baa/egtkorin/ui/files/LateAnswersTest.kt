// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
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
import io.github.egt17baa.egtkorin.files.SaveAsOutcome
import io.github.egt17baa.egtkorin.ui.FileDetailRoute
import io.github.egt17baa.egtkorin.ui.PickedResultRoute
import io.github.egt17baa.egtkorin.ui.QuarantineRoute
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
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
 * Invariant 1 on the file screens: what is said of one file (its hash and path) or one batch is drawn beside it or, if
 * another one is on screen, apart and by its name, however late the answer comes; and none is lost until closed.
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
        documents.named = { checkNotNull(it.lastPathSegment) }
        for (uri in listOf(a, b)) {
            val name = documents.named(uri)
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
    fun a_late_move_of_a_picked_file_is_said_apart_from_the_next_one() {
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
            assertTrue("$answer", shown.said.isEmpty())
            assertEquals(listOf(MoveMessage(isolated("a"), FileMoveOutcome.of(answer))), shown.late)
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

    private fun waitDrawn(text: String) = rule.waitUntil(WAIT_MS) { drawn(text) }

    /** The failure of A arrives with B on screen: it is said, with A's name, under a title of its own. */
    @Test
    fun a_late_failure_of_a_picked_file_is_said_with_the_next_one_on_screen() {
        val late = CompletableDeferred<MoveResult>()
        val vm = picked(late)
        rule.setContent { AuroraTheme { PickedResultRoute(vm) {} } }
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("the move waits") { held == 1 }
        vm.scan(listOf(b))
        late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
        await("b scanned") { vm.shows(b) }
        waitDrawn("No se pudo mover «${isolated("a")}»: no queda espacio en el móvil. El archivo sigue donde estaba.")
        assertTrue(drawn(LATE))
    }

    /** Each file of a batch says its own answer with its card; what was not closed is not lost with the next batch. */
    @Test
    fun in_a_batch_each_message_names_its_own_file() {
        val vm = picked(CompletableDeferred(MoveResult.NotMoved(MoveFailure.OTHER)))
        vm.scan(listOf(a, b))
        await("both scanned") { vm.state.value.run { !scanning && results.size == 2 } }
        val other = FileMoveOutcome.NotMoved(MoveFailure.OTHER)
        for (uri in listOf(a, b)) {
            vm.move(uri)
            await("the answer of $uri") { vm.state.value.run { moving == null && uri in said } }
        }
        val ofA = MoveMessage(isolated("a"), other)
        val ofB = MoveMessage(isolated("b"), other)
        assertEquals(mapOf(a to ofA, b to ofB), vm.state.value.said)
        vm.dismissMessage(a)
        assertEquals(mapOf(b to ofB), vm.state.value.said)
        vm.scan(listOf(a))
        assertEquals(listOf(ofB), vm.state.value.late)
        assertTrue(
            vm.state.value.said
                .isEmpty(),
        )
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
        await("its own answer") { a in vm.state.value.said }
        val failed = MoveMessage(isolated("a"), FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE))
        assertEquals(mapOf(a to failed), vm.state.value.said)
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
        assertTrue(vm.state.value.run { said.isEmpty() && late.isEmpty() })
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
                assertEquals(FileMoveOutcome.of(answer), vm.state.value.outcome)

                row(path).value = next
                assertEquals(next, vm.state.value.row)
                assertNull("$answer, $emptied", vm.state.value.outcome)
                assertEquals(listOf(MoveMessage(X, FileMoveOutcome.of(answer))), vm.state.value.late)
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
    fun a_late_move_is_said_apart_from_another_file_at_its_path() {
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
                assertEquals(listOf(MoveMessage(X, FileMoveOutcome.of(answer))), vm.state.value.late)
                assertFalse(vm.state.value.moving)
                assertTrue(vm.state.value.canMove)
            }
        }
    }

    @Test
    fun a_late_failure_of_a_file_is_said_with_another_one_on_screen() {
        val other = storedRow("/storage/emulated/0/Download/y.pdf", FileVerdict.RISK)
        row(other.path).value = other
        val late = CompletableDeferred<MoveResult?>()
        val vm = details(late)
        vm.show(path)
        vm.move()
        rule.setContent { AuroraTheme { FileDetailRoute(vm, other.path, {}, {}) } }
        rule.waitForIdle()
        late.complete(MoveResult.NotMoved(MoveFailure.NO_SPACE))
        waitDrawn("No se pudo mover «${isolated("x.apk")}»: no queda espacio en el móvil.")
        assertTrue(drawn(LATE))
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
        val failed = MoveMessage(X, FileMoveOutcome.NotMoved(MoveFailure.NO_SPACE))
        assertEquals("not lost: the user did not close it", listOf(failed), vm.state.value.late)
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
        assertFalse(drawn("está ahora en la cuarentena"))
    }

    /** On the screen, with a rotation between: the message stays with its file, and goes with the next one. */
    @Test
    fun the_details_draw_a_message_only_beside_its_file() {
        val said = "«$X» está ahora en la cuarentena."
        val vm = details(CompletableDeferred(MoveResult.Moved("id")))
        val tester = StateRestorationTester(rule)
        tester.setContent { AuroraTheme { FileDetailRoute(vm, path, {}, {}) } }
        rule.runOnIdle { vm.move() }
        row(path).value = null
        rule.waitForIdle()
        assertTrue(drawn(said))
        tester.emulateSavedInstanceStateRestore()
        assertTrue("a rotation does not take it away", drawn(said))
        assertFalse(drawn(LATE))

        row(path).value = new
        rule.waitForIdle()
        assertTrue(drawn("x.apk"))
        assertTrue("apart from the new file, under its own title", drawn(LATE) && drawn(said))
        tester.emulateSavedInstanceStateRestore()
        assertTrue("a rotation does not take it away", drawn(LATE) && drawn(said))
        rule.onNodeWithText("Cerrar").performClick()
        rule.waitForIdle()
        assertFalse(drawn(LATE) || drawn(said))
    }

    /** Two answers arrive with a third file on screen: both are said, each by its name, and closed one by one. */
    @Test
    fun two_late_answers_are_both_said() {
        val answers = mutableMapOf<String, CompletableDeferred<MoveResult?>>()
        val sources =
            FileDetailSources(
                row = ::row,
                moveByUser = { p, _ -> answers.getOrPut(p) { CompletableDeferred() }.await() },
            )
        val vm = FileDetailViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        val paths = listOf("one.apk", "two.apk", "three.apk").map { "/storage/emulated/0/Download/$it" }
        for (p in paths) row(p).value = storedRow(p, FileVerdict.RISK)
        for (p in paths.take(2)) {
            vm.show(p)
            vm.move()
        }
        vm.show(paths[2])
        checkNotNull(answers[paths[1]]).complete(MoveResult.Changed)
        checkNotNull(answers[paths[0]]).complete(null)
        val two = MoveMessage(isolated("two.apk"), FileMoveOutcome.Changed)
        val one = MoveMessage(isolated("one.apk"), FileMoveOutcome.Unknown)
        assertEquals(listOf(two, one), vm.state.value.late)
        assertNull(vm.state.value.shownMessage)
        vm.dismissLate(
            vm.state.value.late
                .first(),
        )
        assertEquals(listOf(one), vm.state.value.late)
    }

    /** A move that threw may have moved the file: it is said as not known, never as «still in its place». */
    @Test
    fun a_move_that_threw_is_not_known() {
        row(path).value = old
        val sources = FileDetailSources(row = ::row, moveByUser = { _, _ -> error("made up") })
        val vm = FileDetailViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        vm.show(path)
        vm.move()
        assertEquals(MoveMessage(X, FileMoveOutcome.Unknown), vm.state.value.shownMessage)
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
    fun a_late_answer_of_a_held_file_names_it_with_another_alerts_file_on_screen() {
        for (from in listOf(null, ONE, TWO)) {
            for (gone in listOf(true, false)) {
                val deleted = CompletableDeferred<Boolean>()
                val vm = quarantine(deleted = deleted)
                vm.show(from)
                vm.delete(ONE)
                vm.show(TWO)
                deleted.complete(gone)
                assertEquals(TWO, vm.state.value.highlight)
                val said = if (gone) QuarantineMessage.Deleted(ONE_APK) else QuarantineMessage.DeleteFailed(ONE_APK)
                assertEquals("from $from, deleted $gone", listOf(said), vm.state.value.messages)
                assertFalse(vm.state.value.busy)
            }
        }
        val restored = CompletableDeferred<RestoreResult>()
        val vm = quarantine(restored = restored)
        vm.restore(ONE)
        vm.show(TWO)
        restored.complete(RestoreResult.Kept(RestoreResult.Kept.OTHER))
        val kept = QuarantineMessage.Kept(ONE_APK, RestoreResult.Kept.OTHER)
        assertEquals(listOf(kept), vm.state.value.messages)
        rule.setContent { AuroraTheme { QuarantineRoute(vm, TWO) {} } }
        rule.waitForIdle()
        assertTrue("its name is the title", drawn(ONE_APK) && drawn("No restaurado."))
    }

    /** «Guardar como» may answer in a new process, before the list was read: its file is named all the same. */
    @Test
    fun an_answer_before_the_list_was_read_names_its_file() {
        var reads = 0
        val sources =
            QuarantineSources(
                // The list's own read never answers; the one for the name does.
                rows = flow { if (reads++ == 0) awaitCancellation() else emit(listOf(held(ONE))) },
                restore = { error("not used") },
                delete = { error("not used") },
                saveAs = { _, _ -> SaveAsOutcome(null, null, emptyList()) },
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        vm.saveAs(ONE, a)
        assertEquals(listOf(QuarantineMessage.RestoreUnknown(ONE_APK)), vm.state.value.messages)
    }

    /** Two answers, one after the other: none takes the other's place; a delete that threw is not known. */
    @Test
    fun two_answers_of_held_files_are_both_said_until_closed() {
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(listOf(held(ONE), held(TWO))),
                restore = { RestoreResult.NeedsSaveAs },
                delete = { if (it == ONE) error("made up") else true },
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        vm.delete(ONE)
        vm.delete(TWO)
        vm.show(null)
        val deleted = QuarantineMessage.Deleted(isolated("$TWO.apk"))
        assertEquals(listOf(QuarantineMessage.DeleteUnknown(ONE_APK), deleted), vm.state.value.messages)
        vm.dismissMessage(
            vm.state.value.messages
                .first(),
        )
        assertEquals(listOf(deleted), vm.state.value.messages)
    }

    /** A restore that threw may have written the file: it is said as not known, never as «still held». */
    @Test
    fun a_restore_that_threw_is_not_known_on_either_way() {
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(listOf(held(ONE), held(TWO))),
                restore = { error("made up") },
                delete = { error("not used") },
                saveAs = { id, _ -> if (id == ONE) error("made up") else SaveAsOutcome(null, null, listOf("half.apk")) },
            )
        val asked =
            listOf<Pair<String, QuarantineViewModel.() -> Unit>>(
                ONE to { restore(ONE) },
                ONE to { saveAs(ONE, a) },
                TWO to { saveAs(TWO, a) },
            )
        val shown = MutableStateFlow(QuarantineScreenState())
        rule.setContent { AuroraTheme { QuarantineScreen(shown.collectAsState().value) } }
        for ((id, ask) in asked) {
            val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
            vm.ask()
            shown.value = vm.state.value.copy(items = emptyList())
            rule.waitForIdle()
            assertTrue(id, drawn("no ha podido confirmar si «${isolated("$id.apk")}» se ha restaurado."))
            assertFalse(id, drawn("No restaurado"))
            assertEquals("the incomplete copy is still said", id == TWO, drawn("half.apk"))
            assertFalse(vm.state.value.busy)
        }
    }

    /** What the store answered is said as it answered, and a cancellation is no message. */
    @Test
    fun an_answered_restore_keeps_its_sentence_and_a_cancelled_one_says_nothing() {
        val answers = listOf(RestoreResult.Kept(RestoreResult.Kept.OTHER), RestoreResult.NeedsSaveAs)
        for (answer in answers) {
            val sources =
                QuarantineSources(
                    rows = MutableStateFlow(listOf(held(ONE))),
                    restore = { throw CancellationException("made up") },
                    delete = { error("not used") },
                    saveAs = { _, _ -> SaveAsOutcome(answer, null, emptyList()) },
                )
            val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
            vm.saveAs(ONE, a)
            val kept = listOf(QuarantineMessage.Kept(ONE_APK, RestoreResult.Kept.OTHER))
            assertEquals("$answer", kept, vm.state.value.messages)
            vm.restore(ONE)
            assertEquals("$answer", kept, vm.state.value.messages)
        }
    }

    @Test
    fun a_late_failure_of_a_held_file_is_said_with_another_alerts_file_on_screen() {
        val deleted = CompletableDeferred<Boolean>()
        val vm = quarantine(deleted = deleted)
        vm.show(ONE)
        vm.delete(ONE)
        rule.setContent { AuroraTheme { QuarantineRoute(vm, TWO) {} } }
        rule.waitForIdle()
        deleted.complete(false)
        waitDrawn("No se pudo borrar «$ONE_APK». Si sigue en la cuarentena, inténtalo de nuevo.")
    }

    /** On the one screen where it was asked the answer is always said, an alert's file highlighted or not. */
    @Test
    fun an_answer_asked_on_this_very_screen_is_said() {
        val vm = quarantine(deleted = CompletableDeferred(true))
        vm.show(TWO)
        vm.delete(ONE)
        assertEquals(listOf(QuarantineMessage.Deleted(ONE_APK)), vm.state.value.messages)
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
            assertEquals("$to", listOf(QuarantineMessage.DeleteFailed(ONE_APK)), vm.state.value.messages)
        }
    }

    private companion object {
        const val WAIT_MS = 20_000L

        /** Enough for what should not come to have come. */
        const val SETTLE_MS = 100L
        const val HASH_CHARS = 64
        const val LATE = "Sobre un archivo que pediste mover antes"
        val X = isolated("x.apk")

        fun isolated(name: String) = "\u2068$name\u2069"

        const val ONE = "123e4567-e89b-12d3-a456-426614174000"
        val ONE_APK = isolated("$ONE.apk")
        const val TWO = "223e4567-e89b-12d3-a456-426614174000"
    }
}
