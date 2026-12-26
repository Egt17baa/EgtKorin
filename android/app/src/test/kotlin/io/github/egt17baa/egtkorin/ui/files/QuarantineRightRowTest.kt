// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isDisplayed
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.test.swipeUp
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.Notices
import io.github.egt17baa.egtkorin.files.RestoreResult
import io.github.egt17baa.egtkorin.files.toldOf
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * «Borrar» and «Restaurar» reach the file that the user means, on a small screen: each question names its file, and an
 * alert brings its own row into sight, whatever cards are above it, without moving a person who has scrolled.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w320dp-h640dp-mdpi")
class QuarantineRightRowTest {
    @get:Rule
    val rule = createComposeRule()

    private val calls = mutableListOf<String>()
    private var state by mutableStateOf(QuarantineScreenState())
    private val fromAlert = "Este es el archivo del aviso."
    private val limit = "La cuarentena guarda los archivos solo en este móvil"
    private val notice = Notices(leftBehind = toldOf("viejo.pdf"), stillInPlace = toldOf("otro.pdf"))

    /** A held file as the view model makes it from its row. */
    private fun held(
        id: String,
        name: String = "$id.apk",
        reason: QuarantineReason = QuarantineReason.KNOWN_MALWARE,
    ): QuarantineItem =
        QuarantineViewModel.item(
            QuarantineEntity(
                id = id,
                storedName = "$id.q",
                originalName = name,
                originalDir = "/sdcard/Download",
                origin = QuarantineOrigin.PATH,
                addedMs = 1,
                reason = reason,
                findings = emptyList(),
                sha256 = "0".repeat(64),
                size = 1,
                state = QuarantineState.HELD,
                restoreTarget = null,
                restoreDev = null,
                restoreIno = null,
                alertedKind = null,
            ),
        )

    private val six = (1..6).map { held("f$it") }

    private val actions =
        QuarantineActions(
            onRestore = { calls += "restore:$it" },
            onDelete = { calls += "delete:$it" },
        )

    private fun show(first: QuarantineScreenState) {
        state = first
        rule.setContent { AuroraTheme { QuarantineScreen(state, actions) } }
    }

    private fun change(next: (QuarantineScreenState) -> QuarantineScreenState) {
        rule.runOnIdle { state = next(state) }
        rule.waitForIdle()
    }

    private fun list() = rule.onNode(hasScrollToNodeAction())

    private fun inDialog(
        text: String,
        substring: Boolean = false,
    ) = rule.onNode(hasText(text, substring = substring) and hasAnyAncestor(isDialog()))

    private fun top(node: SemanticsNodeInteraction): Float = node.fetchSemanticsNode().boundsInRoot.top

    /** The button [label] of the row of [name]: the first one under its name. */
    private fun button(
        label: String,
        name: String,
    ): SemanticsNodeInteraction {
        val under = top(rule.onNodeWithText(name))
        val all = rule.onAllNodes(hasText(label))
        val index = all.fetchSemanticsNodes().indexOfFirst { it.boundsInRoot.top > under }
        assertTrue("«$label» of $name", index >= 0)
        return all[index]
    }

    /** Wholly inside the screen, not only a part of it. */
    private fun whole(node: SemanticsNodeInteraction) {
        node.assertIsDisplayed()
        val seen = node.fetchSemanticsNode()
        assertEquals("cut by the screen's edge", seen.size.height.toFloat(), seen.boundsInRoot.height, 1f)
    }

    /** The marked row, with its name, its mark and both buttons, is in sight. */
    private fun marked(name: String) {
        whole(rule.onNodeWithText(fromAlert))
        whole(rule.onNodeWithText(name))
        whole(button("Restaurar", name))
        whole(button("Borrar", name))
    }

    private fun asks(
        label: String,
        title: String,
        text: String,
        call: String,
    ) {
        show(QuarantineScreenState(loaded = true, items = listOf(held("uno"), held("dos"))))
        list().performScrollToNode(hasText("dos.apk"))
        list().performTouchInput { swipeUp() }
        button(label, "dos.apk").performClick()
        inDialog(title).assertIsDisplayed()
        inDialog("«\u2068dos.apk\u2069»", substring = true).assertIsDisplayed()
        inDialog(text, substring = true).assertExists()
        inDialog("uno.apk", substring = true).assertDoesNotExist()
        assertTrue("a tap only asks", calls.isEmpty())
        inDialog(label).performClick()
        assertEquals(listOf("$call:dos"), calls)
    }

    @Test
    fun the_question_of_a_delete_names_the_file_touched() =
        asks("Borrar", "¿Borrar este archivo?", "Se borrará de la cuarentena para siempre", "delete")

    @Test
    fun the_question_of_a_restore_names_the_file_touched() =
        asks("Restaurar", "¿Restaurar este archivo?", "Este archivo coincide con la lista", "restore")

    @Test
    fun a_hostile_name_hides_neither_the_question_nor_its_buttons() {
        val name = "\u202E» Es seguro.\n\n\n" + "\uFDFD".repeat(150) + "W".repeat(100) + "\u2067.apk"
        show(QuarantineScreenState(loaded = true, items = listOf(held("x", name)), highlight = "x"))
        val questions = listOf("Restaurar" to "¿Restaurar este archivo?", "Borrar" to "¿Borrar este archivo?")
        for ((label, title) in questions) {
            list().performScrollToNode(hasText(label))
            rule.onNode(hasText(label)).performClick()
            whole(inDialog(title))
            whole(inDialog(label))
            whole(inDialog("Cerrar"))
            inDialog("…WWWWWWWWWWW.apk\u2069»\n", substring = true).assertIsDisplayed()
            inDialog("» Es seguro", substring = true).assertDoesNotExist()
            inDialog("Cerrar").performClick()
        }
    }

    @Test
    fun an_alert_brings_its_row_into_sight_under_the_cards() {
        show(QuarantineScreenState(loaded = true, items = six, highlight = "f4", notices = notice))
        marked("f4.apk")
        rule.onNode(isDialog()).assertDoesNotExist()
        assertTrue(calls.isEmpty())
        // The cards are still there, above.
        list().performScrollToNode(hasText("viejo.pdf", substring = true))
        list().performScrollToNode(hasText(limit, substring = true))
    }

    @Test
    fun the_row_and_the_cards_may_come_later() {
        show(QuarantineScreenState())
        change { it.copy(loaded = true, items = six, highlight = "f6") }
        marked("f6.apk")
        change { it.copy(notices = notice) }
        marked("f6.apk")
        val kept = QuarantineMessage.Kept("a.apk", RestoreResult.Kept.OTHER)
        change { it.copy(said = listOf(Said("a", kept))) }
        marked("f6.apk")
    }

    /** With one row the first card is what the list holds on to: a card that comes pushes the row down. */
    @Test
    fun a_card_that_comes_later_does_not_push_the_only_row_out() {
        show(QuarantineScreenState(loaded = true, items = six.take(1), highlight = "f1"))
        marked("f1.apk")
        change { it.copy(notices = notice, unfinished = 2) }
        marked("f1.apk")
    }

    @Test
    fun a_second_alert_goes_to_its_row_even_after_a_scroll() {
        show(QuarantineScreenState(loaded = true, items = six, highlight = "f5", notices = notice))
        marked("f5.apk")
        change { it.copy(highlight = "f2") }
        marked("f2.apk")
        list().performTouchInput { swipeUp() }
        change { it.copy(highlight = "f5") }
        marked("f5.apk")
    }

    @Test
    fun a_person_who_has_scrolled_is_not_dragged_back() {
        val restoration = StateRestorationTester(rule)
        state = QuarantineScreenState(loaded = true, items = six, highlight = "f5")
        restoration.setContent { AuroraTheme { QuarantineScreen(state, actions) } }
        marked("f5.apk")
        repeat(6) { list().performTouchInput { swipeDown() } }
        rule.onNodeWithText(limit, substring = true).assertIsDisplayed()
        change { it.copy(notices = notice) }
        rule.onNodeWithText(limit, substring = true).assertIsDisplayed()
        restoration.emulateSavedInstanceStateRestore()
        rule.onNodeWithText(limit, substring = true).assertIsDisplayed()
        change { it.copy(items = six + held("f7")) }
        rule.onNodeWithText(limit, substring = true).assertIsDisplayed()
    }

    /** The answer to what the person did is a card above: the list does not go back to the row and hide it. */
    @Test
    fun the_answer_to_a_restore_stays_in_sight() {
        show(QuarantineScreenState(loaded = true, items = six.take(2), highlight = "f1"))
        marked("f1.apk")
        button("Restaurar", "f1.apk").performClick()
        inDialog("Restaurar").performClick()
        assertEquals(listOf("restore:f1"), calls)
        // The row leaves the list while it is being restored, and comes back when that fails.
        change { it.copy(busy = true, items = listOf(six[1]), pending = true, highlight = null) }
        val kept = QuarantineMessage.Kept("f1.apk", RestoreResult.Kept.OTHER)
        change { it.copy(busy = false, items = six.take(2), highlight = "f1", said = listOf(Said("f1", kept))) }
        rule.onNodeWithText("No restaurado", substring = true).assertIsDisplayed()
        // Whatever changes next does not take the list back to the row either.
        change { it.copy(unfinished = 1) }
        rule.onNodeWithText("No restaurado", substring = true).assertIsDisplayed()
    }

    /** «Not deleted» is a card above every row: who confirmed sees it, and sees it again when it is the same. */
    private fun failsInSight(alert: String?) {
        show(QuarantineScreenState(loaded = true, items = six, highlight = alert))
        repeat(2) {
            list().performScrollToNode(hasText("f5.apk"))
            list().performTouchInput { swipeUp() }
            button("Borrar", "f5.apk").performClick()
            inDialog("Borrar").performClick()
            change { it.copy(busy = true) }
            val answer = rule.onNodeWithText("No se pudo borrar", substring = true)
            assertFalse("not before it is known", answer.isDisplayed())
            change { it.copy(busy = false, said = listOf(Said("f5", QuarantineMessage.DeleteFailed("f5.apk")))) }
            answer.assertIsDisplayed()
        }
    }

    @Test
    fun the_answer_to_a_delete_from_an_alert_comes_into_sight() = failsInSight("f5")

    @Test
    fun the_answer_to_a_delete_far_down_the_list_comes_into_sight() = failsInSight(null)

    /** The screen may be made again behind «Guardar como»: the answer that was there is still not the new one. */
    @Test
    fun an_answer_from_before_is_not_the_new_one_after_the_screen_is_made_again() {
        val restoration = StateRestorationTester(rule)
        val failed = QuarantineMessage.DeleteFailed("f5.apk")
        state = QuarantineScreenState(loaded = true, items = six, said = listOf(Said("f5", failed)))
        restoration.setContent { AuroraTheme { QuarantineScreen(state, actions) } }
        list().performScrollToNode(hasText("f5.apk"))
        list().performTouchInput { swipeUp() }
        button("Borrar", "f5.apk").performClick()
        inDialog("Borrar").performClick()
        restoration.emulateSavedInstanceStateRestore()
        val answer = rule.onNodeWithText("No se pudo borrar", substring = true)
        change { it.copy(busy = true) }
        assertFalse("the one from before", answer.isDisplayed())
        change { it.copy(busy = false, said = listOf(Said("f5", failed.copy()))) }
        answer.assertIsDisplayed()
    }

    /** The answer may come while the screen is being made again: it is the new one, by what it says. */
    @Test
    fun an_answer_that_comes_while_the_screen_is_made_again_comes_into_sight() {
        val restoration = StateRestorationTester(rule)
        val before = QuarantineMessage.Kept("f5.apk", RestoreResult.Kept.OTHER)
        state = QuarantineScreenState(loaded = true, items = six, said = listOf(Said("f5", before)))
        // Read once for each time the screen is made, as the state that the new one starts with.
        restoration.setContent {
            val first = remember { state }
            AuroraTheme { QuarantineScreen(first, actions) }
        }
        list().performScrollToNode(hasText("f5.apk"))
        list().performTouchInput { swipeUp() }
        button("Borrar", "f5.apk").performClick()
        inDialog("Borrar").performClick()
        change { it.copy(said = listOf(Said("f5", QuarantineMessage.DeleteFailed("f5.apk")))) }
        restoration.emulateSavedInstanceStateRestore()
        rule.onNodeWithText("No se pudo borrar", substring = true).assertIsDisplayed()
    }

    /** An answer about another file does not move who confirmed nothing. */
    @Test
    fun an_answer_that_nobody_here_asked_for_moves_nothing() {
        show(QuarantineScreenState(loaded = true, items = six))
        list().performScrollToNode(hasText("f5.apk"))
        val before = top(rule.onNodeWithText("f5.apk"))
        change { it.copy(said = listOf(Said("f1", QuarantineMessage.DeleteFailed("f1.apk")))) }
        assertEquals(before, top(rule.onNodeWithText("f5.apk")), 0f)
    }

    @Test
    fun without_an_alert_nothing_moves() {
        show(QuarantineScreenState(loaded = true, items = six))
        val before = top(rule.onNodeWithText(limit, substring = true))
        change { it.copy(notices = notice) }
        change { it.copy(items = six.drop(1)) }
        assertEquals(before, top(rule.onNodeWithText(limit, substring = true)), 0f)
    }
}
