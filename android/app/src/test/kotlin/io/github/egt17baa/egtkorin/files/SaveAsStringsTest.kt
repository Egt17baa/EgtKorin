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
 * The «Guardar como» texts (audit DNH-M3, blocker B-7): the lawyer's final text of a document left behind, counted by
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
            "Una restauración no terminó y el archivo sigue en la cuarentena. En la carpeta que elegiste puede " +
                "haber quedado una copia, quizá incompleta, que EgtKorin no ha podido comprobar o borrar: " +
                "factura.pdf. No la abras. Si no has guardado nada tuyo en ella, bórrala desde esa carpeta.",
            leftBehind(1, "factura.pdf"),
        )
        assertEquals(
            "3 restauraciones no terminaron y esos archivos siguen en la cuarentena. En las carpetas que elegiste " +
                "pueden haber quedado copias, quizá incompletas, que EgtKorin no ha podido comprobar o borrar: " +
                "a.pdf, b.pdf, c.pdf. No las abras. Si no has guardado nada tuyo en ellas, bórralas desde esas " +
                "carpetas.",
            leftBehind(3, "a.pdf, b.pdf, c.pdf"),
        )
    }

    @Test
    @Config(qualifiers = "en")
    fun left_behind_in_english_counts_restores() {
        assertEquals(
            "A restore did not finish and the file is still in the quarantine. A copy, perhaps incomplete, " +
                "that EgtKorin could not check or delete may have been left in the folder you chose: invoice.pdf. " +
                "Do not open it. If you have not saved anything of yours in it, delete it from that folder.",
            leftBehind(1, "invoice.pdf"),
        )
        assertEquals(
            "3 restores did not finish and those files are still in the quarantine. Copies, perhaps " +
                "incomplete, that EgtKorin could not check or delete may have been left in the folders you chose: " +
                "a.pdf, b.pdf, c.pdf. Do not open them. If you have not saved anything of yours in them, delete them " +
                "from those folders.",
            leftBehind(3, "a.pdf, b.pdf, c.pdf"),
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
