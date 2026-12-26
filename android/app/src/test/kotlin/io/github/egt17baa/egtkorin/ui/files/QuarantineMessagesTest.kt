// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performScrollToNode
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.NoticeKind
import io.github.egt17baa.egtkorin.files.Notices
import io.github.egt17baa.egtkorin.files.QuarantineNotices
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.SaveAsOutcome
import io.github.egt17baa.egtkorin.files.toldOf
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
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/**
 * What the quarantine screen says of a restore or a delete: always of its own file, by its name, however late it comes;
 * what is not known is said as such; and only the latest success is kept, while a failure stays until it is closed.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class QuarantineMessagesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val log = RecordingLog()
    private val closing = mutableListOf<() -> Unit>()
    private val a = Uri.parse("content://provider/document/a")

    @After
    fun closeAll() = closing.forEach { it() }

    private fun drawn(text: String): Boolean {
        val nodes = rule.onAllNodesWithText(text, substring = true)
        return nodes.fetchSemanticsNodes().isNotEmpty()
    }

    /** Goes to [text], wherever it is in the list: fails if it is not there. */
    private fun reach(text: String) {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(text, substring = true))
        assertTrue(text, drawn(text))
    }

    private fun waitDrawn(text: String) = rule.waitUntil(WAIT_MS) { drawn(text) }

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
        // The alert's row is what is in sight; the answer is a card above it.
        reach("«$ONE_APK»")
        reach("No restaurado.")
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
                saveAs = { _, _ -> SaveAsOutcome(null, null) },
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        vm.saveAs(ONE, a)
        assertEquals(listOf(QuarantineMessage.RestoreUnknown(ONE_APK)), vm.state.value.messages)
    }

    /** Two answers, of two files: a success does not take the place of a failure; a delete that threw is not known. */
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
                saveAs = { id, _ ->
                    if (id == ONE) error("made up")
                    notices().tell(NoticeKind.LEFT_BEHIND, "half.apk", "half.apk")
                    SaveAsOutcome(null, null)
                },
                notices = notices()::read,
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
                    saveAs = { _, _ -> SaveAsOutcome(answer, null) },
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
        rule.waitForIdle()
        // The alert's row is what is in sight; the answer is a card above it.
        reach(
            "No se pudo borrar «$ONE_APK». Si sigue en la cuarentena, inténtalo de nuevo; " +
                "si al móvil le queda poco espacio, libera algo antes.",
        )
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

    // --- What an operation left half way ---

    /** A quarantine whose [rows] are as given; [recover] is what each recovery does, and [left] what it leaves. */
    private fun halfWay(
        rows: MutableStateFlow<List<QuarantineEntity>>,
        left: () -> Int,
        recover: () -> Unit,
    ): QuarantineViewModel {
        val sources =
            QuarantineSources(
                rows = rows,
                restore = { error("made up") },
                delete = { false },
                recover = { recover() },
                unfinished = { left() },
            )
        return QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
    }

    @Test
    fun opening_the_quarantine_recovers_once_each_time_and_so_does_a_failure() {
        var recoveries = 0
        val vm = halfWay(MutableStateFlow(listOf(held(ONE))), { 0 }) { recoveries++ }
        vm.show(null)
        assertEquals(1, recoveries)
        vm.show(null)
        assertEquals(2, recoveries)
        vm.restore(ONE)
        assertEquals("a restore that threw", 3, recoveries)
        vm.delete(ONE)
        assertEquals("one that was answered", 3, recoveries)

        var failures = 0
        val failing =
            halfWay(MutableStateFlow(listOf(held(ONE))), { 0 }) {
                failures++
                error("made up")
            }
        failing.show(null)
        assertEquals("no loop", 1, failures)
        assertEquals("the list is still shown", 1, failing.state.value.items.size)
    }

    @Test
    fun a_row_left_half_way_is_counted_and_the_quarantine_is_not_said_to_be_empty() {
        val shown = MutableStateFlow(QuarantineScreenState())
        rule.setContent { AuroraTheme { QuarantineScreen(shown.collectAsState().value) } }

        fun draw(vm: QuarantineViewModel) {
            shown.value = vm.state.value
            rule.waitForIdle()
        }
        val states = listOf(QuarantineState.MOVING, QuarantineState.RESTORING, QuarantineState.DELETING)
        for (state in states) {
            val rows = MutableStateFlow(listOf(held(ONE).copy(state = state)))
            var left = 1
            val vm = halfWay(rows, { left }) {}
            vm.show(null)
            draw(vm)
            assertTrue("$state", drawn("Hay 1 operación de la cuarentena sin terminar. Puede que su archivo no"))
            assertFalse("$state", drawn(EMPTY))
            rows.value += held(TWO).copy(state = state)
            left = 2
            vm.show(null)
            draw(vm)
            assertTrue("$state", drawn("Hay 2 operaciones de la cuarentena sin terminar."))

            // In flight: neither one nor the other.
            left = 0
            vm.show(null)
            draw(vm)
            assertFalse("$state", drawn("sin terminar") || drawn(EMPTY))

            rows.value = emptyList()
            draw(vm)
            assertTrue("$state", drawn(EMPTY))
        }
    }

    // --- What a restore left outside ---

    /** The notices, as any process reads them. */
    private fun notices() = QuarantineNotices(File(tmp.root, "notices")) {}

    /** Whatever the screen asks: opening it, a restore, a delete or a «Guardar como», answered or not, says it. */
    @Test
    fun a_file_left_outside_is_said_whoever_found_it_and_once() {
        fun tell(name: String) = notices().tell(NoticeKind.LEFT_BEHIND, name, name)
        tell("at-start.apk")
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(listOf(held(ONE), held(TWO))),
                restore = {
                    tell("restore.apk")
                    if (it == ONE) error("made up") else RestoreResult.Kept(RestoreResult.Kept.OTHER)
                },
                delete = {
                    tell("delete.apk")
                    true
                },
                saveAs = { _, _ ->
                    tell("document.apk")
                    SaveAsOutcome(RestoreResult.Kept(RestoreResult.Kept.OTHER), null)
                },
                recover = { error("made up") },
                notices = notices()::read,
                closeNotices = notices()::close,
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }

        fun said(name: String) {
            val told = toldOf(name)
            assertEquals(told, vm.state.value.notices.leftBehind)
            vm.closeNotices(NoticeKind.LEFT_BEHIND, told)
            assertEquals(Notices(), vm.state.value.notices)
        }
        said("at-start.apk")
        vm.restore(TWO)
        said("restore.apk")
        vm.restore(ONE)
        said("restore.apk")
        vm.delete(ONE)
        said("delete.apk")
        vm.saveAs(TWO, a)
        said("document.apk")
        vm.show(null)
        assertEquals(Notices(), vm.state.value.notices)
    }

    /**
     * The card stays until it is closed, and the file may have left the quarantine by then: it does not say. The app
     * dies before it is read: the next process says it. One told while a card is closed is not closed with it.
     */
    @Test
    fun the_card_of_a_file_left_outside_stays_true_and_is_said_until_closed() {
        val rows = MutableStateFlow(listOf(held(ONE)))
        notices().tell(NoticeKind.LEFT_BEHIND, "a.apk", "a.apk")
        notices().tell(NoticeKind.STILL_IN_PLACE, "b.apk", "b.apk")

        fun process(): QuarantineViewModel {
            val sources =
                QuarantineSources(
                    rows = rows,
                    restore = {
                        rows.value = emptyList()
                        RestoreResult.Restored("/made/up/again.apk")
                    },
                    delete = { error("not used") },
                    notices = notices()::read,
                    closeNotices = notices()::close,
                )
            return QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        }
        process().close()
        val vm = process()
        rule.setContent { AuroraTheme { QuarantineRoute(vm, null) {} } }
        waitDrawn("dejara en la carpeta de destino una copia, quizá incompleta")
        assertTrue(drawn("no puede dar por borrada: «${isolated("a.apk")}»."))
        assertTrue(drawn("Cuando lo comprobó, el archivo seguía en su sitio: «${isolated("b.apk")}»."))
        vm.restore(ONE)
        waitDrawn("Restaurado como")
        assertTrue("the quarantine is empty", vm.state.value.isEmpty)
        assertTrue(drawn("no puede dar por borrada: «${isolated("a.apk")}»."))
        assertFalse(drawn("sigue en la cuarentena"))

        notices().tell(NoticeKind.LEFT_BEHIND, "c.apk", "c.apk")
        vm.closeNotices(NoticeKind.LEFT_BEHIND, toldOf("a.apk"))
        val rest = Notices(toldOf("c.apk"), toldOf("b.apk"))
        assertEquals(rest, vm.state.value.notices)
        assertEquals(rest, process().state.value.notices)
    }

    /** What a move left to be told has a card of its own, by its kind, and closing one takes only that one away. */
    @Test
    fun what_a_move_left_is_said_until_its_card_is_closed() {
        notices().tell(NoticeKind.ORIGINAL_MAYBE_LEFT, "a.apk", "id")
        notices().tell(NoticeKind.NOT_MOVED, "b.apk", "content://made/up")
        val kept = notices()
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(emptyList()),
                restore = { error("not used") },
                delete = { error("not used") },
                notices = kept::read,
                closeNotices = kept::close,
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        rule.setContent { AuroraTheme { QuarantineRoute(vm, null) {} } }
        waitDrawn("no ha podido confirmar que el original se borrara: «${isolated("a.apk")}».")
        waitDrawn("no movió a la cuarentena un archivo que pediste mover: «${isolated("b.apk")}».")
        vm.closeNotices(NoticeKind.ORIGINAL_MAYBE_LEFT, vm.state.value.notices.originalMaybeLeft)
        assertEquals(listOf(0, 1), notices().read().run { listOf(originalMaybeLeft.count, notMoved.count) })
        assertEquals(notices().read(), vm.state.value.notices)
        vm.closeNotices(NoticeKind.NOT_MOVED, vm.state.value.notices.notMoved)
        assertEquals(Notices(), notices().read())
        assertEquals(Notices(), vm.state.value.notices)
    }

    /** A close that could not be stored: the card goes, nothing crashes, and it is said again the next time. */
    @Test
    fun a_card_whose_close_was_not_stored_is_said_again() {
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(emptyList()),
                restore = { error("not used") },
                delete = { error("not used") },
                notices = { Notices(toldOf("a.apk")) },
                closeNotices = { _, _ -> throw IOException("made up") },
            )
        val vm = QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
        vm.closeNotices(NoticeKind.LEFT_BEHIND, toldOf("a.apk"))
        assertEquals(0, vm.state.value.notices.leftBehind.count)
        vm.show(null)
        vm.show(null)
        assertEquals(1, vm.state.value.notices.leftBehind.count)
    }

    /** Past the bound, or with a name that cannot be read: how many there are, and that not all are named. */
    @Test
    fun notices_without_a_name_are_counted_on_the_card() {
        val state = QuarantineScreenState(loaded = true, notices = Notices(toldOf("a.apk", "b.apk", more = 5)))
        rule.setContent { AuroraTheme { QuarantineScreen(state) } }
        assertTrue(drawn("Puede que 7 restauraciones no terminaran"))
        val names = "«${isolated("a.apk")}», «${isolated("b.apk")}», …"
        assertTrue(drawn("no puede dar por borradas: $names. No las abras."))
    }

    /** On every card a name is quoted, so that it cannot go on as if EgtKorin spoke, and keeps its end if it is cut. */
    @Test
    fun a_name_on_a_card_never_reads_as_the_sentence_of_the_card() {
        val speaks = "a.pdf. Ya es seguro, puedes abrirlo"
        val closes = "a.pdf». Ya es seguro"
        val told = toldOf(speaks, closes, "factura-" + "x".repeat(50) + ".apk")
        val shown = MutableStateFlow(QuarantineScreenState())
        rule.setContent { AuroraTheme { QuarantineScreen(shown.collectAsState().value) } }
        val each =
            listOf(
                Notices(leftBehind = told),
                Notices(stillInPlace = told),
                Notices(originalMaybeLeft = told),
                Notices(notMoved = told),
            )
        for (notices in each) {
            shown.value = QuarantineScreenState(loaded = true, notices = notices)
            rule.waitForIdle()
            assertTrue("$notices", drawn(": «${isolated(speaks)}», «${isolated("a.pdf'. Ya es seguro")}», «"))
            assertTrue("$notices", drawn(".apk\u2069»."))
        }
    }

    // --- Messages do not pile up ---

    /** A quarantine with [MANY] files of one same name; a delete of one of [failing] says that it could not. */
    private fun many(failing: MutableSet<String>): QuarantineViewModel {
        val sources =
            QuarantineSources(
                rows = MutableStateFlow(MANY.map { held(it).copy(originalName = "x.apk") }),
                restore = { if (it in failing) error("made up") else RestoreResult.Restored("/made/up/$it.apk") },
                delete = { it !in failing },
            )
        return QuarantineViewModel(sources, Dispatchers.Unconfined, log).also { closing += it::close }
    }

    @Test
    fun ten_deletes_leave_one_card() {
        val vm = many(mutableSetOf())
        MANY.take(10).forEach(vm::delete)
        assertEquals(listOf(QuarantineMessage.Deleted(X)), vm.state.value.messages)
        vm.restore(MANY[10])
        val restored = QuarantineMessage.Restored(isolated("${MANY[10]}.apk"))
        assertEquals("the latest success", listOf(restored), vm.state.value.messages)
    }

    @Test
    fun a_failure_stays_after_ten_successes_until_closed() {
        val vm = many(mutableSetOf(MANY[0], MANY[1]))
        vm.delete(MANY[0])
        vm.restore(MANY[1])
        MANY.drop(2).take(10).forEach(vm::delete)
        val failed = QuarantineMessage.DeleteFailed(X)
        val unknown = QuarantineMessage.RestoreUnknown(X)
        assertEquals(listOf(failed, unknown, QuarantineMessage.Deleted(X)), vm.state.value.messages)
        vm.dismissMessage(
            vm.state.value.messages
                .first(),
        )
        assertEquals(listOf(unknown, QuarantineMessage.Deleted(X)), vm.state.value.messages)
    }

    /** One per file, not per name: the failures of two files of one name are two. */
    @Test
    fun a_new_answer_on_a_held_file_replaces_its_older_one_only() {
        val failing = mutableSetOf(MANY[0], MANY[1])
        val vm = many(failing)
        vm.delete(MANY[0])
        vm.delete(MANY[1])
        val failed = QuarantineMessage.DeleteFailed(X)
        assertEquals(listOf(failed, failed), vm.state.value.messages)
        vm.restore(MANY[0])
        assertEquals(listOf(failed, QuarantineMessage.RestoreUnknown(X)), vm.state.value.messages)
        failing.clear()
        vm.delete(MANY[0])
        assertEquals(listOf(failed, QuarantineMessage.Deleted(X)), vm.state.value.messages)
    }

    private companion object {
        const val WAIT_MS = 20_000L
        const val EMPTY = "La cuarentena está vacía."
        const val HASH_CHARS = 64
        val X = isolated("x.apk")

        /** Ids of held files. */
        val MANY = (10..22).map { "${it}3e4567-e89b-12d3-a456-426614174000" }

        fun isolated(name: String) = "\u2068$name\u2069"

        const val ONE = "123e4567-e89b-12d3-a456-426614174000"
        val ONE_APK = isolated("$ONE.apk")
        const val TWO = "223e4567-e89b-12d3-a456-426614174000"
    }
}
