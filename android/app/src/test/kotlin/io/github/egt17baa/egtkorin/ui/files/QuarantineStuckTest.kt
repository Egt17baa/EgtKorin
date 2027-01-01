// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.activity.ComponentActivity
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.StuckEnd
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.RecordingLog
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException

/** A move that EgtKorin cannot end is ended by the person, who is told what is not known; and a copy that is gone. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-h1600dp")
class QuarantineStuckTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val rows = MutableStateFlow(listOf(row("stuck", QuarantineState.MOVING), row("held", QuarantineState.HELD)))

    /** As the messages say it. */
    private val name = FileTexts.messageName("stuck.apk")
    private val calls = mutableListOf<String>()
    private var gone = emptySet<String>()
    private var damaged = emptySet<String>()
    private var inList = false
    private var ends: (String) -> StuckEnd = { StuckEnd.WAITS }
    private val closing = mutableListOf<() -> Unit>()

    @After
    fun closeAll() = closing.forEach { it() }

    private fun row(
        id: String,
        state: QuarantineState,
    ) = QuarantineEntity(
        id = id,
        storedName = "$id.q",
        originalName = "$id.apk",
        originalDir = "/storage/emulated/0/Download",
        origin = QuarantineOrigin.PATH,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = emptyList(),
        sha256 = "%064x".format(id.length),
        size = 1,
        state = state,
        restoreTarget = null,
        restoreDev = null,
        restoreIno = null,
        alertedKind = null,
    )

    private fun model() =
        QuarantineViewModel(
            QuarantineSources(
                rows = rows,
                restore = { error("not asked") },
                delete = { calls.add("delete:$it") },
                unfinished = { left().size },
                stuck = { left() },
                keepStuck = { id -> ends(id).also { calls += "keepStuck:$id" } },
                deleteStuck = { id -> ends(id).also { calls += "deleteStuck:$id" } },
                withoutCopy = { gone },
                damaged = { damaged },
                stalkerware = flowOf(HashSources(if (inList) 1 else null)),
                stalkerwareMatch = { StalkerwareMatcher.Answer(1, it.map { true }) },
            ),
            Dispatchers.Unconfined,
            RecordingLog(),
        ).also { closing += it::close }

    private fun left() = rows.value.filter { it.state == QuarantineState.MOVING }

    private fun show(vm: QuarantineViewModel) =
        rule.setContent {
            val state by vm.state.collectAsState()
            AuroraTheme {
                QuarantineScreen(
                    state,
                    QuarantineActions(
                        onRestore = vm::restore,
                        onDelete = vm::delete,
                        onKeepStuck = vm::keepStuck,
                        onDeleteStuck = vm::deleteStuck,
                    ),
                )
            }
        }

    private fun reach(text: String) {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(text, substring = true))
    }

    private fun drawn(text: String) = rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()

    private fun inDialog(
        text: String,
        substring: Boolean = false,
    ) = rule.onNode(hasText(text, substring = substring) and hasAnyAncestor(isDialog()))

    private fun tap(label: String) {
        rule.onAllNodesWithText(label)[0].performClick()
        rule.waitForIdle()
    }

    private fun confirm(label: String) {
        inDialog(label).performClick()
        rule.waitForIdle()
    }

    @Test
    fun the_copy_is_kept_only_once_confirmed_and_the_original_is_told_about() {
        val vm = model()
        assertEquals(
            listOf("stuck"),
            vm.state.value.stuck
                .map { it.id },
        )
        assertEquals(
            listOf("held"),
            vm.state.value.items
                .map { it.id },
        )
        ends = {
            rows.value = rows.value.map { it.copy(state = QuarantineState.HELD) }
            StuckEnd.HELD
        }
        show(vm)
        reach("Operación sin terminar: ")
        rule.onNodeWithText("stuck.apk").assertExists()
        tap("Quedarme la copia")
        inDialog("«$name»", substring = true).assertExists()
        inDialog("no sabe si sigue donde estaba", substring = true).assertExists()
        assertEquals("nothing before it is confirmed", emptyList<String>(), calls)
        confirm("Quedarme la copia")
        assertEquals(listOf("keepStuck:stuck"), calls)
        assertEquals(listOf(QuarantineMessage.CopyKept(name)), vm.state.value.messages)
        assertEquals(emptyList<QuarantineItem>(), vm.state.value.stuck)
        assertEquals(
            setOf("held", "stuck"),
            vm.state.value.items
                .map { it.id }
                .toSet(),
        )
        reach("La copia de «$name» se queda en la cuarentena.")
    }

    @Test
    fun the_copy_is_deleted_only_once_confirmed_and_it_may_be_the_only_one() {
        val vm = model()
        ends = {
            rows.value = rows.value.filter { it.id != "stuck" }
            StuckEnd.DELETED
        }
        show(vm)
        reach("Operación sin terminar: ")
        tap("Borrar")
        inDialog("esta puede ser la única copia", substring = true).assertExists()
        assertEquals(emptyList<String>(), calls)
        confirm("Borrar")
        assertEquals(listOf("deleteStuck:stuck"), calls)
        assertEquals(listOf(QuarantineMessage.Deleted(name)), vm.state.value.messages)
    }

    /** The same warning as for any other copy of a file of that list. */
    @Test
    fun a_stuck_file_of_the_stalkerware_list_is_not_deleted_without_its_warning() {
        inList = true
        show(model())
        reach("Operación sin terminar: ")
        tap("Borrar")
        confirm("Borrar")
        assertEquals("the warning comes after it", emptyList<String>(), calls)
        rule.onNode(isDialog()).assertExists()
    }

    @Test
    fun what_did_not_end_is_never_said_to_have_ended() {
        val said =
            listOf<Pair<(QuarantineViewModel) -> Unit, (StuckEnd?) -> QuarantineMessage>>(
                { vm: QuarantineViewModel -> vm.keepStuck("stuck") } to
                    { end ->
                        when (end) {
                            StuckEnd.HELD -> QuarantineMessage.CopyKept(name)
                            StuckEnd.HELD_DAMAGED -> QuarantineMessage.DamagedCopyKept(name)
                            StuckEnd.GONE -> QuarantineMessage.NotHeld(name)
                            else -> QuarantineMessage.KeepUnknown(name)
                        }
                    },
                { vm: QuarantineViewModel -> vm.deleteStuck("stuck") } to
                    { end ->
                        when (end) {
                            null -> QuarantineMessage.DeleteUnknown(name)
                            StuckEnd.DELETED -> QuarantineMessage.Deleted(name)
                            StuckEnd.DELETED_IN_PLACE -> QuarantineMessage.DeletedInPlace(name)
                            StuckEnd.ONLY_COPY -> QuarantineMessage.OnlyCopy(name)
                            StuckEnd.GONE -> QuarantineMessage.NotHeld(name)
                            StuckEnd.HELD, StuckEnd.HELD_DAMAGED, StuckEnd.WAITS -> QuarantineMessage.DeleteFailed(name)
                        }
                    },
            )
        for ((ask, answer) in said) {
            for (end in StuckEnd.entries + null) {
                ends = { end ?: throw IOException("storage") }
                val vm = model()
                ask(vm)
                assertEquals("$end", listOf(answer(end)), vm.state.value.messages)
            }
        }
    }

    /** What was asked and came out otherwise stays until it is dismissed. */
    @Test
    fun what_came_out_otherwise_is_no_success() {
        val otherwise =
            listOf(
                QuarantineMessage.DeletedInPlace(name),
                QuarantineMessage.OnlyCopy(name),
                QuarantineMessage.NotHeld(name),
                QuarantineMessage.DamagedCopyKept(name),
            )
        assertEquals(emptyList<QuarantineMessage>(), otherwise.filter { it.isSuccess })
    }

    @Test
    fun a_file_whose_copy_is_gone_is_not_offered_to_be_restored() {
        rows.value = listOf(row("held", QuarantineState.HELD))
        gone = setOf("held")
        show(model())
        reach("held.apk")
        rule.waitForIdle()
        assertTrue(drawn("no se puede restaurar"))
        rule.onNodeWithText("Restaurar").assertDoesNotExist()
        tap("Borrar")
        confirm("Borrar")
        assertEquals(listOf("delete:held"), calls)
    }

    @Test
    fun a_file_whose_copy_is_damaged_says_so_and_is_not_offered_to_be_restored() {
        rows.value = listOf(row("held", QuarantineState.HELD))
        damaged = setOf("held")
        show(model())
        reach("held.apk")
        rule.waitForIdle()
        assertTrue(drawn("no puede restaurarla así"))
        rule.onNodeWithText("Restaurar").assertDoesNotExist()
        rule.onNodeWithText("Borrar").assertExists()
    }

    @Test
    fun a_file_whose_copy_is_there_is_offered_to_be_restored() {
        rows.value = listOf(row("held", QuarantineState.HELD))
        show(model())
        reach("held.apk")
        rule.onNodeWithText("Restaurar").assertExists()
    }
}
