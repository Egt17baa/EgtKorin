// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.files.FileTexts
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The «Guardar como» texts (audit DNH-M3, blocker B-7): the text of a file or a document left behind, counted by
 * restores, and the refusal of a document that already has content, in Spanish and English.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class SaveAsStringsTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private fun leftBehind(
        n: Int,
        names: String,
    ) = context.resources.getQuantityString(R.plurals.quarantine_save_as_left_behind, n, n, names)

    @Test
    @Config(qualifiers = "es")
    fun left_behind_in_spanish_counts_restores() {
        assertEquals(
            "Puede que una restauración no terminara y dejara en la carpeta de destino una copia, quizá incompleta, " +
                "que EgtKorin no puede dar por borrada: factura.pdf. No la abras. Si no es otro archivo tuyo con ese " +
                "nombre, ni has guardado nada en ella, bórrala desde esa carpeta.",
            leftBehind(1, "factura.pdf"),
        )
        assertEquals(
            "Puede que 3 restauraciones no terminaran y dejaran en las carpetas de destino copias, quizá " +
                "incompletas, que EgtKorin no puede dar por borradas: a.pdf, b.pdf, c.pdf. No las abras. Si no son " +
                "otros archivos tuyos con esos nombres, ni has guardado nada en ellas, bórralas desde esas carpetas.",
            leftBehind(3, "a.pdf, b.pdf, c.pdf"),
        )
    }

    @Test
    @Config(qualifiers = "en")
    fun left_behind_in_english_counts_restores() {
        assertEquals(
            "A restore may not have finished, and may have left in the destination folder a copy, perhaps " +
                "incomplete, that EgtKorin cannot confirm as deleted: invoice.pdf. Do not open it. If it is not " +
                "another file of yours with that name, and you have not saved anything in it, delete it from that " +
                "folder.",
            leftBehind(1, "invoice.pdf"),
        )
        assertEquals(
            "3 restores may not have finished, and may have left in the destination folders copies, perhaps " +
                "incomplete, that EgtKorin cannot confirm as deleted: a.pdf, b.pdf, c.pdf. Do not open them. If " +
                "they are not other files of yours with those names, and you have not saved anything in them, delete " +
                "them from those folders.",
            leftBehind(3, "a.pdf, b.pdf, c.pdf"),
        )
    }

    private fun stillInPlace(
        n: Int,
        names: String,
    ) = context.resources.getQuantityString(R.plurals.quarantine_move_still_in_place, n, n, names)

    /** What was seen when it was looked at: it stays true if the file goes while the card is shown. */
    @Test
    @Config(qualifiers = "es")
    fun a_move_that_did_not_end_says_where_the_file_was_in_spanish() {
        assertEquals(
            "EgtKorin no terminó de mover un archivo a la cuarentena. Cuando lo comprobó, el archivo seguía en su " +
                "sitio: a.pdf.",
            stillInPlace(1, "a.pdf"),
        )
        assertEquals(
            "EgtKorin no terminó de mover 2 archivos a la cuarentena. Cuando lo comprobó, los archivos seguían en su " +
                "sitio: a.pdf, b.pdf.",
            stillInPlace(2, "a.pdf, b.pdf"),
        )
    }

    @Test
    @Config(qualifiers = "en")
    fun a_move_that_did_not_end_says_where_the_file_was_in_english() {
        assertEquals(
            "EgtKorin did not finish moving a file to the quarantine. When it checked, the file was still in its " +
                "place: a.pdf.",
            stillInPlace(1, "a.pdf"),
        )
        assertEquals(
            "EgtKorin did not finish moving 2 files to the quarantine. When it checked, the files were still in " +
                "their place: a.pdf, b.pdf.",
            stillInPlace(2, "a.pdf, b.pdf"),
        )
    }

    private fun maybeLeft(
        n: Int,
        names: String,
    ) = context.resources.getQuantityString(R.plurals.quarantine_original_maybe_left, n, n, names)

    private fun notMoved(
        n: Int,
        names: String,
    ) = context.resources.getQuantityString(R.plurals.quarantine_not_moved_after_close, n, n, names)

    /** What EgtKorin did, and that the original may be left: never why, nor whose fault it is. */
    @Test
    @Config(qualifiers = "es")
    fun a_move_whose_answer_nobody_saw_says_only_what_is_known_in_spanish() {
        assertEquals(
            "EgtKorin guardó en la cuarentena una copia de un archivo que pediste mover, pero no ha podido confirmar " +
                "que el original se borrara: a.pdf. Puede que siga en la app de la que lo elegiste o recibiste. " +
                "Búscalo allí y, si sigue, no lo abras; si quieres borrarlo, hazlo desde esa app.",
            maybeLeft(1, "a.pdf"),
        )
        assertEquals(
            "EgtKorin no movió a la cuarentena un archivo que pediste mover: a.pdf. Puede que siga en la app de la " +
                "que lo elegiste o recibiste. Si sigue allí, no lo abras; si quieres borrarlo, hazlo desde esa app.",
            notMoved(1, "a.pdf"),
        )
        for (n in listOf(2, 1_000_000)) {
            assertEquals(
                "EgtKorin guardó en la cuarentena una copia de $n archivos que pediste mover, pero no ha podido " +
                    "confirmar que los originales se borraran: a.pdf, b.pdf. Puede que sigan en las apps de las que " +
                    "los elegiste o recibiste. Búscalos allí y, si siguen, no los abras; si quieres borrarlos, hazlo " +
                    "desde esas apps.",
                maybeLeft(n, "a.pdf, b.pdf"),
            )
            assertEquals(
                "EgtKorin no movió a la cuarentena $n archivos que pediste mover: a.pdf, b.pdf. Puede que sigan en " +
                    "las apps de las que los elegiste o recibiste. Si siguen allí, no los abras; si quieres " +
                    "borrarlos, hazlo desde esas apps.",
                notMoved(n, "a.pdf, b.pdf"),
            )
        }
    }

    @Test
    @Config(qualifiers = "en")
    fun a_move_whose_answer_nobody_saw_says_only_what_is_known_in_english() {
        assertEquals(
            "EgtKorin put in the quarantine a copy of a file you asked to move, but could not confirm that the " +
                "original was deleted: a.pdf. It may still be in the app you chose or received it from. Look for it " +
                "there and, if it is still there, do not open it; if you want to delete it, do it from that app.",
            maybeLeft(1, "a.pdf"),
        )
        assertEquals(
            "EgtKorin put in the quarantine copies of 2 files you asked to move, but could not confirm that the " +
                "originals were deleted: a.pdf, b.pdf. They may still be in the apps you chose or received them " +
                "from. Look for them there and, if they are still there, do not open them; if you want to delete " +
                "them, do it from those apps.",
            maybeLeft(2, "a.pdf, b.pdf"),
        )
        assertEquals(
            "EgtKorin did not move to the quarantine a file you asked to move: a.pdf. It may still be in the app " +
                "you chose or received it from. If it is still there, do not open it; if you want to delete it, do " +
                "it from that app.",
            notMoved(1, "a.pdf"),
        )
        assertEquals(
            "EgtKorin did not move to the quarantine 2 files you asked to move: a.pdf, b.pdf. They may still be in " +
                "the apps you chose or received them from. If they are still there, do not open them; if you want " +
                "to delete them, do it from those apps.",
            notMoved(2, "a.pdf, b.pdf"),
        )
    }

    private fun unfinished(n: Int) = context.resources.getQuantityString(R.plurals.quarantine_unfinished, n, n)

    /** Operations, not files: one half way may have copied nothing. */
    @Test
    @Config(qualifiers = "es")
    fun unfinished_operations_are_counted_in_spanish() {
        assertEquals(
            "Hay 1 operación de la cuarentena sin terminar. Puede que su archivo no aparezca en la lista. EgtKorin " +
                "intentará resolverla cuando vuelvas a abrir esta pantalla.",
            unfinished(1),
        )
        for (n in listOf(2, 1_000_000)) {
            assertEquals(
                "Hay $n operaciones de la cuarentena sin terminar. Puede que sus archivos no aparezcan en la lista. " +
                    "EgtKorin intentará resolverlas cuando vuelvas a abrir esta pantalla.",
                unfinished(n),
            )
        }
    }

    @Test
    @Config(qualifiers = "en")
    fun unfinished_operations_are_counted_in_english() {
        assertEquals(
            "There is 1 unfinished quarantine operation. Its file may not appear in the list. EgtKorin will try to " +
                "settle it when you open this screen again.",
            unfinished(1),
        )
        assertEquals(
            "There are 2 unfinished quarantine operations. Their files may not appear in the list. EgtKorin will " +
                "try to settle them when you open this screen again.",
            unfinished(2),
        )
    }

    private fun refusal() = context.getString(FileTexts.keptText(RestoreResult.Kept.DOCUMENT_NOT_EMPTY))

    @Test
    @Config(qualifiers = "es")
    fun a_document_with_content_is_refused_in_spanish() {
        assertEquals(
            "No restaurado: el documento que elegiste ya tiene contenido, o no se pudo comprobar que esté vacío. " +
                "EgtKorin no ha escrito en él. El archivo sigue en la cuarentena. Para restaurarlo, elige un nombre " +
                "nuevo; si vuelve a pasar, elige otra ubicación, por ejemplo una carpeta del móvil.",
            refusal(),
        )
    }

    @Test
    @Config(qualifiers = "en")
    fun a_document_with_content_is_refused_in_english() {
        assertEquals(
            "Not restored: the document you chose already has content, or EgtKorin could not check that it is " +
                "empty. EgtKorin has not written to it. The file stays in the quarantine. To restore it, choose a " +
                "new name; if this happens again, choose another location, such as a folder on the phone.",
            refusal(),
        )
    }
}
