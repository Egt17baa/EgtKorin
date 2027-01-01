// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.net.Uri
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.check.Severity
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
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

/** The check screen's view model (Plan 5c Task 22): what each input gives, and what it never gives. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class CheckViewModelTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val fakes = CheckFakes()
    private val done = doneNow(outcome(CheckLevel.NO_MATCH))

    @Test
    fun check_text_shows_the_result_and_keeps_only_memory() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val vm = fakes.vm()

        vm.setText("mira https://ejemplo.test/a")
        vm.checkText(vm.state.value.text)

        assertEquals(listOf("text:mira https://ejemplo.test/a"), fakes.calls)
        val view = vm.state.value.view as CheckView.Result
        assertEquals(CheckLevel.NO_MATCH, view.outcome.level)
        assertNull(view.content)
    }

    @Test
    fun refusal_is_shown_as_a_refusal_never_a_result() {
        fakes.textResult = CheckResult.Refused(Refusal.TOO_LONG)
        val vm = fakes.vm()

        vm.checkText("x")

        assertEquals(CheckView.Refused(Refusal.TOO_LONG), vm.state.value.view)
    }

    @Test
    fun live_text_goes_to_check_qr_like_image_text() {
        val payload = "  https://ejemplo.test/a?b=\u202Ec  "
        fakes.qrResult = doneNow(outcome(CheckLevel.CAUTION))
        fakes.read = QrRead.Text(payload)
        val live = fakes.vm()
        val image = fakes.vm()

        live.onLiveScan(LiveQrResult.Text(payload))
        image.checkImage(Uri.parse("content://media/picked/1"))

        assertEquals(listOf("qr:$payload", "read:content://media/picked/1", "qr:$payload"), fakes.calls)
        assertEquals(image.state.value, live.state.value)
        assertEquals(payload, (live.state.value.view as CheckView.Result).content)
    }

    @Test
    fun every_non_text_live_result_is_not_read_never_a_result() {
        val results =
            listOf(
                LiveQrResult.Cancelled,
                LiveQrResult.NoPermission,
                LiveQrResult.NoCamera,
                LiveQrResult.CameraError,
                LiveQrResult.TooLarge,
            )
        for (result in results) {
            val vm = fakes.vm()
            fakes.qrResult = doneNow(outcome(CheckLevel.DANGER))
            vm.checkText("x") // an earlier result is not left on the screen
            vm.onLiveScan(result)

            assertEquals(result.toString(), CheckView.LiveNotRead(result), vm.state.value.view)
        }
        assertTrue(fakes.calls.toString(), fakes.calls.none { it.startsWith("qr:") })
    }

    @Test
    fun image_that_is_not_read_says_so_never_a_result() {
        for (read in listOf(QrRead.NoCode, QrRead.Several(2), QrRead.Unreadable, QrRead.TooLarge, QrRead.BusyLarge)) {
            fakes.read = read
            val vm = fakes.vm()

            vm.checkImage(Uri.parse("content://media/picked/1"))

            assertEquals(CheckView.ImageNotRead(read), vm.state.value.view)
        }
        assertTrue(fakes.calls.none { it.startsWith("qr:") })
    }

    @Test
    fun denied_camera_falls_back_and_remembers_not_to_ask() {
        val vm = fakes.vm()
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        vm.checkText("x")

        vm.onCameraPermission(granted = false, askAgainAllowed = true)
        assertEquals(CheckView.CameraDenied, vm.state.value.view)
        assertTrue(vm.state.value.cameraAskAgain)

        vm.onCameraPermission(granted = false, askAgainAllowed = false)
        assertFalse(vm.state.value.cameraAskAgain)

        vm.onCameraPermission(granted = true, askAgainAllowed = true)
        assertNull(vm.state.value.view)
        assertTrue(vm.state.value.cameraAskAgain)
    }

    @Test
    fun danger_sources_come_from_the_generation_the_check_used() {
        val checked = lists(tmp.newFolder("g1"), 1_000L)
        val other = lists(tmp.newFolder("g2"), 2_000L)
        val danger = outcome(CheckLevel.DANGER, signals = listOf(CheckSignal("list_phishing", Severity.DANGER, "")))
        fakes.textResult = CheckResult.Done(danger, checked)

        fakes.installed = checked
        val same = fakes.vm().also { it.checkText("x") }
        fakes.installed = other
        val newer = fakes.vm().also { it.checkText("x") }
        fakes.installed = null
        val none = fakes.vm().also { it.checkText("x") }

        assertEquals(ListSources(mapOf("phishing" to listOf("CERT Polska")), 1_000L), sources(same))
        // Another generation installed since, or none: the form without sources, with the check's own date.
        assertEquals(ListSources(emptyMap(), 1_000L), sources(newer))
        assertEquals(ListSources(emptyMap(), 1_000L), sources(none))
    }

    /** A list of an earlier publication names its own date, and the result ages with the oldest list. */
    @Test
    fun danger_from_a_carried_list_names_its_own_date() {
        val active = lists(tmp.newFolder("g1"), 2_000L).copy(carriedAt = mapOf("phishing" to 1_500L))
        val signals = listOf(CheckSignal("list_phishing", Severity.DANGER, ""))
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.DANGER, signals = signals), active)
        fakes.installed = active
        val vm = fakes.vm().also { it.checkText("x") }
        assertEquals(1_500L, sources(vm).dateOf("phishing"))
        assertEquals(1_500L, (vm.state.value.view as CheckView.Result).listsAtUnix)
    }

    /**
     * FP-7 round 2: a «Peligro» from the copy kept for a withheld kind takes the sources and the date
     * of that copy's own signed manifest, never the active generation's (which has another date and other sources).
     */
    @Test
    fun danger_from_a_kept_copy_names_its_own_manifest_sources_and_date() {
        val dir = tmp.newFolder("g1")
        val active = lists(dir, 2_000L)
        val copy = File(dir, "malware.kfl").apply { writeText("x") }
        File(dir, "kept-malware.manifest.json").writeText(
            """{"generated_at":"1970-01-01T00:16:40Z","lists":[{"kind":"malware","file":"malware.kfl",""" +
                """"sources":[{"name":"URLhaus"}]}]}""",
        )
        val checked =
            active.copy(
                named = setOf("phishing"),
                withheld = setOf("malware"),
                kept = mapOf("malware" to copy),
                keptAt = mapOf("malware" to 1_000L),
            )
        val signals = listOf("list_phishing", "list_malware").map { CheckSignal(it, Severity.DANGER, "") }
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.DANGER, signals = signals), checked)
        fakes.installed = checked

        val shown = sources(fakes.vm().also { it.checkText("x") })

        assertEquals(mapOf("phishing" to listOf("CERT Polska"), "malware" to listOf("URLhaus")), shown.names)
        assertEquals(1_000L, shown.dateOf("malware"))
        assertEquals(2_000L, shown.dateOf("phishing"))
        // Another generation installed since: no names, still each list's own date.
        fakes.installed = lists(tmp.newFolder("g2"), 3_000L)
        val later = sources(fakes.vm().also { it.checkText("x") })
        assertEquals(emptyMap<String, List<String>>(), later.names)
        assertEquals(1_000L, later.dateOf("malware"))
        assertEquals(2_000L, later.dateOf("phishing"))
    }

    @Test
    fun copy_clean_copies_only_a_link_that_shows_the_button() {
        val copied = mutableListOf<String>()
        val clean = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a", removed = listOf("utm_source"))
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH, links = listOf(clean)))
        val vm = fakes.vm(copy = { copied += it })
        vm.checkText("x")

        vm.copyClean(clean)
        assertEquals(listOf("https://ejemplo.test/a"), copied)
        assertTrue(vm.state.value.copied)

        val danger = clean.copy(level = CheckLevel.DANGER)
        fakes.textResult = doneNow(outcome(CheckLevel.DANGER, links = listOf(danger)))
        vm.checkText("y")
        vm.copyClean(danger)
        assertEquals(1, copied.size)
        assertFalse(vm.state.value.copied)
    }

    /** The app for the selected text did not open: said beside the result, until the next tap or the exit. */
    @Test
    fun an_app_not_opened_is_said_beside_the_result_until_something_else_is_done() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val next =
            mapOf<String, CheckViewModel.() -> Unit>(
                "closed" to { closeAppNotOpened() },
                "left" to { leave() },
                "nothing pasted" to { paste { null } },
                "a link copied" to { copyClean(link()) },
                "typed" to { setText("y") },
                "checked" to { checkText("x") },
                "scanned" to { onLiveScan(LiveQrResult.Cancelled) },
            )
        for ((case, act) in next) {
            val vm = fakes.vm()
            vm.checkText("x")
            val before = vm.state.value
            assertFalse(case, before.appNotOpened)
            vm.onAppNotOpened()
            assertEquals("$case: the result stays", before.copy(appNotOpened = true), vm.state.value)
            vm.act()
            assertFalse(case, vm.state.value.appNotOpened)
        }
    }

    /** The second guard: a result of another text that some event left in the state is not drawn, nor copied from. */
    @Test
    fun copy_clean_copies_nothing_of_a_result_of_another_text() {
        val copied = mutableListOf<String>()
        val clean = link(cleanStatus = "cleaned", cleanUrl = "https://ejemplo.test/a", removed = listOf("utm_source"))
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH, links = listOf(clean)))
        val vm = fakes.vm(copy = { copied += it })
        vm.checkText("x")
        // No event leaves such a state: it is written behind the model's back.
        val field = CheckViewModel::class.java.getDeclaredField("mutableState").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        (field.get(vm) as MutableStateFlow<CheckUiState>).update { it.copy(text = "y") }
        assertTrue(vm.state.value.view is CheckView.Result)

        vm.copyClean(clean)

        assertTrue(copied.isEmpty())
        assertFalse(vm.state.value.copied)
    }

    @Test
    fun a_late_result_of_an_earlier_check_changes_nothing() {
        val first = CompletableDeferred<CheckResult>()
        val vm =
            CheckViewModel(
                checkTextCall = { if (it == "a") first.await() else CheckResult.Refused(Refusal.FAILED) },
                checkQrCall = { error("no qr") },
                readQr = { error("no image") },
                dispatcher = Dispatchers.Unconfined,
                io = Dispatchers.Unconfined,
            )

        vm.checkText("a")
        assertTrue(vm.state.value.busy)
        vm.checkText("b")
        first.complete(doneNow(outcome(CheckLevel.NO_MATCH)))

        assertEquals(CheckView.Refused(Refusal.FAILED), vm.state.value.view)
        assertFalse(vm.state.value.busy)
    }

    /**
     * The person leaves while an image is read or anything is checked: it stops there, and an answer that comes late
     * (even one that does not stop when it is told to) changes nothing for the next time the screen is shown.
     */
    @Test
    fun leaving_while_it_works_is_free_and_a_late_answer_changes_nothing() {
        val done = doneNow(outcome(CheckLevel.NO_MATCH))
        val image = Uri.parse("content://media/picked/1")
        val asks =
            mapOf<String, (CheckViewModel) -> Unit>(
                "read" to { it.checkImage(image) },
                "qr" to { it.onLiveScan(LiveQrResult.Text("https://ejemplo.test")) },
                "text" to { it.checkText("https://ejemplo.test") },
                "shared" to { it.checkShared("https://ejemplo.test") },
            )
        for ((name, ask) in asks) {
            for (stops in listOf(true, false)) {
                val late = CompletableDeferred<Unit>()
                val wait = suspend { if (stops) late.await() else withContext(NonCancellable) { late.await() } }
                val checked = mutableListOf<String>()
                val vm =
                    CheckViewModel(
                        checkTextCall = { done.also { wait() } },
                        checkQrCall = {
                            checked += it
                            done.also { if (name == "qr") wait() }
                        },
                        readQr = { QrRead.Text("https://ejemplo.test").also { wait() } },
                        dispatcher = Dispatchers.Unconfined,
                        io = Dispatchers.Unconfined,
                    )
                ask(vm)
                assertTrue(name, vm.state.value.busy)

                vm.leave()
                val left = vm.state.value
                assertFalse("$name stops=$stops: still at work", left.busy)
                assertNull(left.view)
                late.complete(Unit)

                assertEquals("$name stops=$stops", left, vm.state.value)
                if (name == "read") assertEquals("an image left is not checked", emptyList<String>(), checked)
                vm.checkText("https://ejemplo.test") // and the screen works the next time
                assertTrue(name, vm.state.value.view is CheckView.Result)
            }
        }
    }

    /** A result already shown is not lost by leaving: there is nothing late in it. */
    @Test
    fun leaving_with_a_result_keeps_it() {
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        val vm = fakes.vm()
        vm.checkText("https://ejemplo.test")
        val shown = vm.state.value
        vm.leave()
        assertEquals(shown, vm.state.value)
    }

    /** A model whose answers wait: [answers] by the text asked, even after its request is told to stop. */
    private fun waiting(answers: Map<String, CompletableDeferred<CheckResult>>): CheckViewModel {
        val call: suspend (String) -> CheckResult = { withContext(NonCancellable) { answers.getValue(it).await() } }
        return CheckViewModel(
            checkTextCall = call,
            checkQrCall = call,
            readQr = { QrRead.Text(answers.getValue(it.toString()).await().let { _ -> "qr" }) },
            dispatcher = Dispatchers.Unconfined,
            io = Dispatchers.Unconfined,
        )
    }

    /** Invariant 1: «Sin coincidencias» of A is never beside B, whatever put B in the input. */
    @Test
    fun a_text_that_changes_during_a_check_drops_it_and_its_late_answer() {
        val image = "content://media/picked/1"
        val asks =
            mapOf<String, (CheckViewModel) -> Unit>(
                "text" to { it.checkText("a") },
                "shared" to { it.checkShared("a") },
                "qr" to { it.onLiveScan(LiveQrResult.Text("a")) },
                "image" to { it.checkImage(Uri.parse(image)) },
            )
        val changes =
            mapOf<String, (CheckViewModel) -> Unit>(
                "typed" to { it.setText("b") },
                "pasted" to { it.paste { "b" } },
            )
        for ((ask, start) in asks) {
            for ((change, put) in changes) {
                val late = CompletableDeferred<CheckResult>()
                val vm = waiting(listOf("a", "qr", image).associateWith { late })
                start(vm)
                assertTrue(ask, vm.state.value.busy)

                put(vm)
                val changed = vm.state.value
                assertEquals("$ask, $change", CheckUiState(text = "b"), changed)
                late.complete(done)

                assertEquals("$ask, $change: a late answer", changed, vm.state.value)
            }
        }
    }

    @Test
    fun a_text_that_changes_after_the_answer_takes_the_result_away_even_back_to_the_same() {
        fakes.textResult = done
        val changes =
            mapOf<String, (CheckViewModel) -> Unit>(
                "typed" to { it.setText("b") },
                "pasted" to { it.paste { "b" } },
                "cleared" to { it.setText("") },
            )
        for ((change, put) in changes) {
            val vm = fakes.vm()
            vm.setText("a")
            vm.checkText("a")
            assertTrue(vm.state.value.shown is CheckView.Result)

            put(vm)
            assertNull(change, vm.state.value.view)
            vm.setText("a")
            assertNull("$change, and back: it is checked again only when asked", vm.state.value.view)
        }
    }

    @Test
    fun the_same_text_again_changes_nothing() {
        fakes.textResult = done
        val vm = fakes.vm()
        vm.checkText("a")
        val shown = vm.state.value
        vm.setText("a")
        vm.paste { "a" }
        assertEquals(shown, vm.state.value)

        val late = CompletableDeferred<CheckResult>()
        val busy = waiting(mapOf("a" to late))
        busy.checkText("a")
        busy.setText("a")
        assertTrue(busy.state.value.busy)
        late.complete(done)
        assertTrue(busy.state.value.shown is CheckView.Result)
    }

    /** A shared text over a result: from the first moment neither the old text nor its result is there. */
    @Test
    fun a_shared_text_over_a_result_takes_both_away() {
        val late = CompletableDeferred<CheckResult>()
        val vm = waiting(mapOf("a" to CompletableDeferred(done), "b" to late))
        vm.checkText("a")
        assertTrue(vm.state.value.shown is CheckView.Result)

        vm.checkShared("b")
        assertEquals(CheckUiState(text = "b", busy = true), vm.state.value)
        late.complete(done)
        assertEquals("b", (vm.state.value.shown as CheckView.Result).input)

        vm.checkShared("x".repeat(65_537))
        val refused = CheckUiState(view = CheckView.Refused(Refusal.TOO_LONG))
        assertEquals("not beside the old text", refused, vm.state.value)
    }

    /** A code's result judges the code: the text typed before is not left above it. */
    @Test
    fun a_code_that_is_read_takes_the_typed_text_away() {
        fakes.qrResult = done
        fakes.read = QrRead.Text("https://ejemplo.test/qr")
        val reads =
            listOf<(CheckViewModel) -> Unit>(
                { it.onLiveScan(LiveQrResult.Text("https://ejemplo.test/qr")) },
                { it.checkImage(Uri.parse("content://media/picked/1")) },
            )
        for (read in reads) {
            val vm = fakes.vm()
            vm.setText("a")
            read(vm)
            assertEquals("", vm.state.value.text)
            assertEquals("https://ejemplo.test/qr", (vm.state.value.shown as CheckView.Result).content)
        }
        // With no code read there is no result, and the text stays.
        fakes.read = QrRead.NoCode
        val vm = fakes.vm()
        vm.setText("a")
        vm.checkImage(Uri.parse("content://media/picked/1"))
        assertEquals(CheckUiState(text = "a", view = CheckView.ImageNotRead(QrRead.NoCode)), vm.state.value)
    }

    /** The second guard, in the state itself: whatever event was missed, a result of A is not shown with B. */
    @Test
    fun a_result_is_shown_only_with_the_text_that_it_judges() {
        val result = CheckView.Result(outcome(CheckLevel.NO_MATCH), input = "a")
        assertEquals(result, CheckUiState(text = "a", view = result).shown)
        for (other in listOf("", "b", "a ", "A")) assertNull(other, CheckUiState(text = other, view = result).shown)
        val refused = CheckView.Refused(Refusal.TOO_LONG)
        assertEquals(refused, CheckUiState(text = "b", view = refused).shown)
    }

    @Test
    fun state_is_not_saved() {
        // No SavedStateHandle: a new view model (the one after a process death) starts empty.
        fakes.textResult = doneNow(outcome(CheckLevel.NO_MATCH))
        fakes.vm().apply {
            setText("https://ejemplo.test")
            checkText("https://ejemplo.test")
        }

        assertEquals(CheckUiState(), fakes.vm().state.value)
        val sources = File("src/main/kotlin/io/github/egt17baa/egtkorin/ui/check")
        // One thing of the screen is saved, and it says nothing of what was checked: whether something was put over it.
        val (covers, others) = sources.listFiles().orEmpty().partition { it.name == "LaunchCover.kt" }
        val cover = covers.single().readText()
        // The import and the one use, in any form (`rememberSaveable { … }` too).
        assertEquals(2, Regex("rememberSaveable").findAll(cover).count())
        assertTrue("only a yes or no", "Saver<LaunchCover, Boolean>(" in cover && "save = { it.asked }" in cover)
        for (word in listOf("SavedStateHandle", "safeLog(", "Log.")) assertFalse(word, word in cover)
        val text = others.joinToString("\n") { it.readText() }
        assertTrue(text.isNotEmpty())
        for (word in listOf("SavedStateHandle", "rememberSaveable", "safeLog(", "Log.")) {
            assertFalse("ui/check uses $word", word in text)
        }
    }

    private fun sources(vm: CheckViewModel): ListSources = (vm.state.value.view as CheckView.Result).sources

    /** A generation in [dir] whose signed manifest names CERT Polska as the source of its phishing list. */
    private fun lists(
        dir: File,
        at: Long,
    ): ActiveLists {
        val phishing = File(dir, "phishing.kfl").apply { writeText("x") }
        File(dir, "manifest.json").writeText(
            """{"lists":[{"kind":"phishing","file":"phishing.kfl","sources":[{"name":"CERT Polska"}]}]}""",
        )
        return ActiveLists(at, mapOf("phishing" to phishing), incomplete = emptySet())
    }
}

/** [outcome] from lists of now: current by the phone's clock, so it does not age while a test looks at it. */
internal fun doneNow(outcome: CheckOutcome): CheckResult.Done =
    CheckResult.Done(outcome, ActiveLists(System.currentTimeMillis() / 1000, emptyMap(), incomplete = emptySet()))

/** The view model's doubles: every call recorded, in order. */
internal class CheckFakes {
    val calls = mutableListOf<String>()
    var textResult: CheckResult = CheckResult.Refused(Refusal.FAILED)
    var qrResult: CheckResult = CheckResult.Refused(Refusal.FAILED)
    var read: QrRead = QrRead.NoCode
    var installed: ActiveLists? = null

    fun vm(copy: (String) -> Unit = {}): CheckViewModel =
        CheckViewModel(
            checkTextCall = {
                calls += "text:$it"
                textResult
            },
            checkQrCall = {
                calls += "qr:$it"
                qrResult
            },
            readQr = {
                calls += "read:$it"
                read
            },
            installed = { installed },
            copy = copy,
            dispatcher = Dispatchers.Unconfined,
            io = Dispatchers.Unconfined,
        )
}
