// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** What the quarantine must say in one language, word for word. */
@Suppress("LongParameterList") // One value per sentence.
class QuarantineSentences(
    val keep: String,
    val delete: String,
    val keepTitle: String,
    val deleteTitle: String,
    val confirmKeep: String,
    val confirmDelete: String,
    val deleteHeldTitle: String,
    val confirmDeleteHeld: String,
    val evidence: String,
    val stuck: String,
    val copyGone: String,
    val deletedInPlace: String,
    val notHeld: String,
    val onlyCopy: String,
    val copyKept: String,
    val damagedCopyKept: String,
    val damaged: String,
)

private val SPANISH =
    QuarantineSentences(
        keep = "Quedarme la copia",
        delete = "Borrar",
        keepTitle = "¿Quedarte la copia?",
        deleteTitle = "¿Borrar la copia?",
        confirmKeep =
            "La copia se quedará en la cuarentena. Después podrás intentar restaurarla, o borrarla. EgtKorin no toca " +
                "el original, y no sabe si sigue donde estaba: si lo encuentras, no lo abras.",
        confirmDelete =
            "Se borrará para siempre la copia que guarda EgtKorin. El original no se toca, pero EgtKorin no sabe si " +
                "sigue donde estaba. Si ya no está, esta puede ser la única copia, y al borrarla perderías el archivo.",
        deleteHeldTitle = "¿Borrar este archivo?",
        confirmDeleteHeld =
            "Se borrará de la cuarentena para siempre y no se podrá recuperar. EgtKorin solo borra archivos que ya " +
                "están en su cuarentena y solo si lo confirmas.",
        evidence =
            "Si puede servirte como prueba, no lo borres todavía: antes pide consejo sobre cómo guardarlo.",
        stuck = "Operación sin terminar: EgtKorin no ha podido saber si el original sigue donde estaba.",
        copyGone =
            "EgtKorin no encuentra su copia de este archivo, así que no se puede restaurar. «Borrar» solo lo quita " +
                "de la lista.",
        deletedInPlace =
            "EgtKorin ha borrado su copia de «a.apk». Cuando lo comprobó, el original seguía en su sitio: no lo abras.",
        notHeld = "«a.apk» ya no está en la cuarentena.",
        onlyCopy =
            "No se ha borrado la copia de «a.apk»: el original ya no está donde estaba y puede ser la única que " +
                "queda. Sigue en la cuarentena; si quieres, bórrala desde ahí.",
        copyKept =
            "La copia de «a.apk» se queda en la cuarentena. Puede que el original siga donde estaba: si lo " +
                "encuentras, no lo abras.",
        damagedCopyKept =
            "La copia de «a.apk» se queda en la cuarentena, pero puede estar dañada o incompleta y EgtKorin no puede " +
                "restaurarla así. Puede que el original siga donde estaba: si lo encuentras, no lo abras.",
        damaged =
            "Esta copia no coincide con el archivo que se iba a mover: puede estar dañada o incompleta. EgtKorin la " +
                "conserva, pero no puede restaurarla así.",
    )

private val ENGLISH =
    QuarantineSentences(
        keep = "Keep the copy",
        delete = "Delete",
        keepTitle = "Keep the copy?",
        deleteTitle = "Delete the copy?",
        confirmKeep =
            "The copy will stay in the quarantine. Later you can try to restore it, or delete it. EgtKorin does not " +
                "touch the original, and does not know whether it is still where it was: if you find it, do not open " +
                "it.",
        confirmDelete =
            "The copy that EgtKorin keeps will be deleted for good. The original is not touched, but EgtKorin does " +
                "not know whether it is still where it was. If it is gone, this may be the only copy, and deleting " +
                "it would mean losing the file.",
        deleteHeldTitle = "Delete this file?",
        confirmDeleteHeld =
            "It will be deleted from the quarantine for good and cannot be recovered. EgtKorin only deletes files " +
                "that are already in its quarantine, and only if you confirm.",
        evidence =
            "If it could be useful to you as evidence, do not delete it yet: first ask for advice on how to keep it.",
        stuck = "Unfinished operation: EgtKorin could not find out whether the original is still where it was.",
        copyGone =
            "EgtKorin cannot find its copy of this file, so it cannot be restored. «Delete» only takes it off " +
                "the list.",
        deletedInPlace =
            "EgtKorin has deleted its copy of «a.apk». When it checked, the original was still in its place: do not " +
                "open it.",
        notHeld = "«a.apk» is no longer in the quarantine.",
        onlyCopy =
            "The copy of «a.apk» has not been deleted: the original is no longer where it was, and this may be the " +
                "only copy left. It is still in the quarantine; if you want, delete it from there.",
        copyKept =
            "The copy of «a.apk» stays in the quarantine. The original may still be where it was: if you find it, do " +
                "not open it.",
        damagedCopyKept =
            "The copy of «a.apk» stays in the quarantine, but it may be damaged or incomplete and EgtKorin cannot " +
                "restore it like this. The original may still be where it was: if you find it, do not open it.",
        damaged =
            "This copy does not match the file that was going to be moved: it may be damaged or incomplete. EgtKorin " +
                "keeps it, but cannot restore it like this.",
    )

/** Counsel's sentences of the quarantine, whole and in reach on a small phone with the largest letter. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class QuarantineSentencesTest(
    private val say: QuarantineSentences,
) {
    @get:Rule
    val rule = createComposeRule()

    private val item =
        QuarantineItem("a", "a.apk", "Download", QuarantineOrigin.PATH, 1, QuarantineReason.KNOWN_MALWARE)
    private var state by mutableStateOf(QuarantineScreenState(loaded = true))

    private fun show(first: QuarantineScreenState) {
        state = first
        rule.setContent { AuroraTheme { QuarantineScreen(state) } }
    }

    /** The dialog that [button] opens says [title] and then [text], scrolled to, with both of its buttons in sight. */
    private fun asks(
        button: String,
        title: String,
        text: String,
    ) {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(button))
        rule.onNodeWithText(button).performClick()
        rule.waitForIdle()
        rule.onNode(hasText(title) and hasAnyAncestor(isDialog()) and !hasClickAction()).assertIsDisplayed()
        val words = rule.onNode(hasText(text, substring = true) and hasAnyAncestor(isDialog()))
        rule.assertWhole(text, words.performScrollTo())
        rule.onNode(hasText(button) and hasAnyAncestor(isDialog())).assertIsDisplayed()
    }

    @Test
    fun a_stuck_move_asks_before_its_copy_is_kept() {
        show(QuarantineScreenState(loaded = true, pending = true, unfinished = 1, stuck = listOf(item)))
        rule.assertWhole(say.stuck)
        asks(say.keep, say.keepTitle, say.confirmKeep)
    }

    @Test
    fun a_stuck_move_asks_before_its_copy_is_deleted() {
        show(QuarantineScreenState(loaded = true, pending = true, unfinished = 1, stuck = listOf(item)))
        rule.assertWhole(say.stuck)
        asks(say.delete, say.deleteTitle, say.confirmDelete + "\n\n" + say.evidence)
    }

    /** The same of any file, whatever it is held for: the question never tells one kind from another. */
    @Test
    fun each_delete_says_to_ask_for_advice_first() {
        show(QuarantineScreenState(loaded = true))
        for (reason in QuarantineReason.entries) {
            state = QuarantineScreenState(loaded = true, items = listOf(item.copy(id = reason.name, reason = reason)))
            rule.waitForIdle()
            asks(say.delete, say.deleteHeldTitle, say.confirmDeleteHeld + "\n\n" + say.evidence)
            rule.onNode(hasText(say.delete) and hasAnyAncestor(isDialog())).performClick()
            rule.waitForIdle()
        }
    }

    @Test
    fun each_end_is_said_whole() {
        show(QuarantineScreenState(loaded = true))
        val ends =
            listOf(
                QuarantineMessage.DeletedInPlace("a.apk") to say.deletedInPlace,
                QuarantineMessage.NotHeld("a.apk") to say.notHeld,
                QuarantineMessage.OnlyCopy("a.apk") to say.onlyCopy,
                QuarantineMessage.CopyKept("a.apk") to say.copyKept,
                QuarantineMessage.DamagedCopyKept("a.apk") to say.damagedCopyKept,
            )
        for ((message, text) in ends) {
            state = QuarantineScreenState(loaded = true, said = listOf(Said("a", message)))
            rule.waitForIdle()
            rule.assertWhole(text)
        }
    }

    @Test
    fun a_held_file_with_no_copy_says_so() {
        show(QuarantineScreenState(loaded = true, items = listOf(item.copy(copyGone = true))))
        rule.assertWhole(say.copyGone)
    }

    @Test
    fun a_held_file_with_a_damaged_copy_says_so() {
        show(QuarantineScreenState(loaded = true, items = listOf(item.copy(damaged = true))))
        rule.assertWhole(say.damaged)
    }
}

@Config(sdk = [35], qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class QuarantineSentencesSpanishTest : QuarantineSentencesTest(SPANISH)

@Config(sdk = [35], qualifiers = "en-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class QuarantineSentencesEnglishTest : QuarantineSentencesTest(ENGLISH)
