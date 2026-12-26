// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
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
import io.github.egt17baa.egtkorin.files.QuarantineNotices
import io.github.egt17baa.egtkorin.ui.FileDetailRoute
import io.github.egt17baa.egtkorin.ui.PickedResultRoute
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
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
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Invariant 1 on the file screens: what is said of one file (its hash and path) or one batch is drawn beside it or, if
 * another one is on screen, apart and by its name, however late the answer comes; and none is lost until closed.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
@Suppress("LargeClass") // Every late answer of the two screens, over the same fakes.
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
    private fun picked(
        answer: CompletableDeferred<MoveResult>,
        held: HeldFiles = HeldFiles.ALWAYS,
        notices: QuarantineNotices? = null,
    ): PickedResultViewModel {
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
                    this.held++
                    answer.await()
                },
                discard = { true },
                markTold = {},
                isDocumentUri = { true },
                notices = notices,
            )
        return PickedResultViewModel(scans, Dispatchers.Default, log, held = held).also { closing += it::close }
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

    // --- The quarantine's notice of the same answer ---

    /** The notice goes when the answer has been in front of the user, not when it came. */
    @Test
    @Config(qualifiers = "es-h1200dp")
    fun an_answer_takes_its_notice_away_once_it_is_on_the_screen() {
        val notices = QuarantineNotices(File(tmp.root, "notices")) {}
        val refused = CompletableDeferred<MoveResult>(MoveResult.NotMoved(MoveFailure.OTHER))

        fun kept() = notices.read().notMoved.names
        val vm = picked(refused, notices = notices)
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("answered") { a in vm.state.value.said }
        Thread.sleep(SETTLE_MS)
        assertEquals("no screen has said it", listOf("a"), kept())

        val owner = TestOwner(Lifecycle.State.STARTED)
        rule.setContent {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                AuroraTheme { PickedResultRoute(vm) {} }
            }
        }
        waitDrawn("No se pudo mover")
        Thread.sleep(SETTLE_MS)
        rule.waitForIdle()
        assertEquals("behind another screen", listOf("a"), kept())
        rule.runOnUiThread { owner.lifecycle.currentState = Lifecycle.State.RESUMED }
        rule.waitUntil(WAIT_MS) { kept().isEmpty() }
    }

    /** Closed by the user, it was in front of them, however little of it was drawn. */
    @Test
    fun a_closed_answer_takes_its_notice_away() {
        val notices = QuarantineNotices(File(tmp.root, "notices")) {}
        val vm = picked(CompletableDeferred(MoveResult.Changed), notices = notices)
        for (late in listOf(false, true)) {
            vm.scan(listOf(a))
            await("a scanned") { vm.shows(a) }
            vm.move(a)
            await("answered") { a in vm.state.value.said }
            assertEquals("$late", 1, notices.read().notMoved.count)
            if (late) vm.scan(listOf(b))
            if (late) {
                vm.dismissLate(
                    vm.state.value.late
                        .single(),
                )
            } else {
                vm.dismissMessage(a)
            }
            await("$late: gone") { notices.read().notMoved.count == 0 }
        }
    }

    /** Said apart, after its card is gone, it was on the screen too. */
    @Test
    fun a_late_answer_takes_its_notice_away_too() {
        val notices = QuarantineNotices(File(tmp.root, "notices")) {}
        val late = CompletableDeferred<MoveResult>()
        val vm = picked(late, notices = notices)
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("the move waits") { held == 1 }
        vm.scan(listOf(b))
        late.complete(MoveResult.Changed)
        await("late") {
            vm.state.value.late
                .isNotEmpty()
        }
        assertEquals(1, notices.read().notMoved.count)
        rule.setContent { AuroraTheme { PickedResultRoute(vm) {} } }
        rule.waitUntil(WAIT_MS) { notices.read().notMoved.count == 0 }
    }

    /** Composed is not seen: what is below the fold is seen when it is scrolled to. */
    @Test
    fun what_is_below_the_fold_has_not_been_seen() {
        var seen = 0
        val scroll = ScrollState(0)
        rule.setContent {
            Column(Modifier.height(300.dp).verticalScroll(scroll)) {
                Spacer(Modifier.height(2_000.dp))
                Seen("message", { seen++ }) { Spacer(Modifier.size(100.dp)) }
            }
        }
        rule.waitForIdle()
        assertEquals(0, seen)
        rule.runOnIdle { runBlocking { scroll.scrollTo(scroll.maxValue - 10) } }
        rule.waitForIdle()
        assertEquals("cut by the edge", 0, seen)
        rule.runOnIdle { runBlocking { scroll.scrollTo(scroll.maxValue) } }
        rule.waitForIdle()
        assertEquals(1, seen)
    }

    private class TestOwner(
        state: Lifecycle.State,
    ) : LifecycleOwner {
        override val lifecycle = LifecycleRegistry.createUnsafe(this).apply { currentState = state }
    }

    // --- A file said to be in the quarantine that is not there any more ---

    /** The quarantine rows that are held now; each change of them is told. */
    private val inQuarantine = MutableStateFlow(setOf("id"))
    private val watched = HeldFiles(inQuarantine) { it in inQuarantine.value }

    @Test
    fun a_picked_file_that_left_the_quarantine_is_not_said_to_be_there() {
        val vm = picked(CompletableDeferred(MoveResult.Moved("id")), watched)
        rule.setContent { AuroraTheme { PickedResultRoute(vm) {} } }
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        waitDrawn(IN_QUARANTINE)
        vm.dismissMessage(a)
        rule.waitForIdle()
        assertTrue("closed, its card still says it", drawn(IN_QUARANTINE))

        inQuarantine.value = emptySet()
        rule.waitUntil(WAIT_MS) { !drawn(IN_QUARANTINE) }
        assertTrue("its card stays", drawn("a"))
        assertFalse(drawn("Mover a cuarentena"))
    }

    @Test
    fun what_was_said_of_a_moved_file_goes_with_it_wherever_it_is_said() {
        val vm = picked(CompletableDeferred(MoveResult.Moved("id", sourceLeft = true)), watched)
        vm.scan(listOf(a))
        await("a scanned") { vm.shows(a) }
        vm.move(a)
        await("said") { a in vm.state.value.said }
        vm.scan(listOf(b))
        assertEquals(1, vm.state.value.late.size)
        inQuarantine.value = emptySet()
        await("gone") {
            vm.state.value.late
                .isEmpty()
        }

        for (late in listOf(false, true)) {
            for (before in listOf(false, true)) {
                inQuarantine.value = setOf("id")
                row(path).value = old
                val answer = CompletableDeferred<MoveResult?>()
                val sources = FileDetailSources(::row, { _, _ -> answer.await() }, held = watched)
                val details = FileDetailViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
                details.show(path)
                details.move()
                if (late) details.show("/storage/emulated/0/Download/none")
                // It left before the answer came, or after.
                if (before) inQuarantine.value = emptySet()
                answer.complete(MoveResult.Moved("id"))
                val state = details.state.value
                val messages = state.late() + listOfNotNull(state.shownMessage)
                assertEquals("late $late", !before, messages.isNotEmpty())
                inQuarantine.value = emptySet()
                val end = details.state.value
                assertNull("late $late", end.outcome)
                assertTrue("late $late", end.late().isEmpty())
            }
        }
    }

    private fun FileDetailState.late() = late

    /** What did not say that the file is held stays, and so does what is said of another one. */
    @Test
    fun only_what_says_that_the_file_is_held_goes_with_it() {
        inQuarantine.value = setOf("id", "other")
        val failed = MoveMessage(isolated("f"), FileMoveOutcome.NotMoved(MoveFailure.OTHER))
        val other = MoveMessage(isolated("o"), FileMoveOutcome.Moved("other"))
        val mine = MoveMessage(isolated("m"), FileMoveOutcome.Moved("id"))
        val said = listOf(failed, other, mine).map { Said(it.name, it) }
        assertEquals(listOf(failed, other), FileDetailState(saidLate = said).withoutHeld("id").late)
        assertEquals(listOf(failed, other), PickedResultState(saidLate = said).withoutHeld("id").late)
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
        // Its provider was not asked where the file is: it is not said.
        waitDrawn("No se pudo mover «${isolated("a")}»: no queda espacio suficiente en el móvil. EgtKorin no lo")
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

    /** Another file behind the same address: what was said of the first one is not replaced by the second's. */
    @Test
    fun a_picked_file_is_told_by_its_content_too() {
        val vm = picked(CompletableDeferred(MoveResult.NotMoved(MoveFailure.OTHER)))
        for (content in listOf("a", "b", "b")) {
            checkNotNull(documents.documents[a]).writeText(content)
            vm.scan(listOf(a))
            await("scanned") { vm.shows(a) }
            vm.move(a)
            await("its answer") { a in vm.state.value.said }
        }
        assertEquals("the first file's, and not the second's twice", 1, vm.state.value.late.size)
        vm.scan(emptyList())
        assertEquals("one of each file", 2, vm.state.value.late.size)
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
        waitDrawn("No se pudo mover «${isolated("x.apk")}»: no queda espacio suficiente en el móvil.")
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

    /** Two taps at the very same time, on two threads: the file is asked to be moved once. */
    @Test
    fun two_taps_at_once_ask_for_one_move() {
        repeat(TAPS) {
            val asked = AtomicInteger()
            row(path).value = old
            val sources =
                FileDetailSources(::row, { _, _ ->
                    asked.incrementAndGet()
                    CompletableDeferred<MoveResult?>().await()
                })
            val vm = FileDetailViewModel(sources, Dispatchers.Unconfined, log)
            vm.show(path)
            val together = CyclicBarrier(2)
            val taps =
                List(2) {
                    thread {
                        together.await()
                        vm.move()
                    }
                }
            taps.forEach { it.join() }
            vm.close()
            assertEquals(1, asked.get())
        }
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

    /** The same rule for the moves said late in a file's details; one that may have left its source is no success. */
    @Test
    fun late_moves_of_the_details_do_not_pile_up() {
        val answers = mutableMapOf<String, MoveResult>()
        val sources = FileDetailSources(row = ::row, moveByUser = { p, _ -> answers.getValue(p) })
        val vm = FileDetailViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }

        fun ask(
            name: String,
            answer: MoveResult,
            ino: Long = 1,
        ) {
            val p = "/storage/emulated/0/Download/$name"
            answers[p] = answer
            row(p).value = storedRow(p, FileVerdict.RISK).copy(dev = 1, ino = ino)
            vm.show(p)
            vm.move()
            vm.show("/storage/emulated/0/Download/none")
        }
        val noSpace = MoveResult.NotMoved(MoveFailure.NO_SPACE)
        ask("a", noSpace)
        ask("b", MoveResult.Moved("b", sourceLeft = true))
        for (n in 1..10) ask("ok$n", MoveResult.Moved("id$n"))
        val failed = MoveMessage(isolated("a"), FileMoveOutcome.of(noSpace))
        val left = MoveMessage(isolated("b"), FileMoveOutcome.Moved("b", sourceLeft = true))
        val last = MoveMessage(isolated("ok10"), FileMoveOutcome.Moved("id10"))
        assertEquals(listOf(failed, left, last), vm.state.value.late)

        ask("a", noSpace)
        assertEquals("the same file, once", listOf(left, last, failed), vm.state.value.late)
        ask("a", noSpace, ino = 2)
        assertEquals("another file at its path", listOf(left, last, failed, failed), vm.state.value.late)
    }

    /** The same rule for the moves of earlier batches; the file's new answer, beside its card, takes the older one. */
    @Test
    fun late_moves_of_picked_files_do_not_pile_up() {
        val vm = picked(CompletableDeferred(MoveResult.NotMoved(MoveFailure.OTHER)))

        fun ask(uri: Uri) {
            vm.scan(listOf(uri))
            await("$uri scanned") { vm.shows(uri) }
            vm.move(uri)
            await("the answer of $uri") { uri in vm.state.value.said }
        }
        ask(a)
        ask(b)
        val ofA = MoveMessage(isolated("a"), FileMoveOutcome.NotMoved(MoveFailure.OTHER))
        val ofB = ofA.copy(name = isolated("b"))
        assertEquals(listOf(ofA), vm.state.value.late)
        ask(a)
        assertEquals(listOf(ofB), vm.state.value.late)
        assertEquals(mapOf(a to ofA), vm.state.value.said)

        val moving = picked(CompletableDeferred(MoveResult.Moved("id")))
        for (uri in listOf(a, b)) {
            moving.scan(listOf(uri))
            await("$uri scanned") { moving.shows(uri) }
            moving.move(uri)
            await("the answer of $uri") { uri in moving.state.value.said }
        }
        moving.scan(emptyList())
        assertEquals(1, moving.state.value.late.size)
        assertEquals(
            isolated("b"),
            moving.state.value.late
                .single()
                .name,
        )
    }

    private companion object {
        const val WAIT_MS = 20_000L
        const val TAPS = 2_000
        const val IN_QUARANTINE = "está ahora en la cuarentena."

        /** Enough for what should not come to have come. */
        const val SETTLE_MS = 100L
        const val HASH_CHARS = 64
        const val LATE = "Sobre un archivo que pediste mover antes"
        val X = isolated("x.apk")

        fun isolated(name: String) = "\u2068$name\u2069"
    }
}
