// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The texts of the report and of its screen are the ones that were checked, in both languages. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ReportTextsTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun compare(expected: ReportWords) {
        val words = reportWords(context.resources)
        for (line in ReportLine.entries) assertEquals("$line", expected.texts[line], words.texts[line])
        for (access in ReportAccess.entries) assertEquals("$access", expected.accesses[access], words.accesses[access])
    }

    @Test
    @Config(qualifiers = "es")
    fun the_spanish_lines_are_the_ones_that_were_checked() = compare(ReportWordsForTests.ES)

    @Test
    @Config(qualifiers = "en")
    fun the_english_lines_are_the_ones_that_were_checked() = compare(ReportWordsForTests.EN)

    private fun compare(expected: Map<Int, String>) {
        for ((id, text) in expected) assertEquals(text, context.getString(id, "%1\$s"))
    }

    @Test
    @Config(qualifiers = "es")
    fun the_spanish_texts_of_the_screen_are_the_ones_that_were_checked() = compare(SPANISH)

    @Test
    @Config(qualifiers = "en")
    fun the_english_texts_of_the_screen_are_the_ones_that_were_checked() = compare(ENGLISH)

    private companion object {
        val SPANISH =
            mapOf(
                R.string.report_save to
                    "Guardar un informe",
                R.string.report_before to
                    "Este archivo recoge lo que EgtKorin ha podido leer de esta app en este momento. Puede " +
                    "ayudar a quien te asesore, pero no es un informe pericial y EgtKorin no puede asegurar " +
                    "qué valor tendrá en una denuncia o en un juicio. No sustituye a conservar el móvil y " +
                    "la app como están. El archivo se puede encontrar en este móvil o en una nube " +
                    "compartida: si puedes, guárdalo en una memoria USB o pide consejo antes.",
                R.string.report_photo to
                    "Si no quieres dejar un archivo en este móvil, puedes abrir la ficha de la app en EgtKorin y " +
                    "hacerle una foto con otro móvil que solo uses tú. La ficha no enseña todo lo que lleva el " +
                    "informe.",
                R.string.report_saved to
                    "Informe guardado. EgtKorin lo ha vuelto a leer y está completo. Huella del archivo " +
                    "(SHA-256): %1\$s. Apúntala fuera de este móvil. Sirve para ver si el archivo ha " +
                    "cambiado desde ahora; no demuestra que su contenido sea cierto.",
                R.string.report_not_touched to
                    "No se ha guardado el informe. El archivo que elegiste ya tenía contenido, o no se pudo " +
                    "comprobar, y EgtKorin no ha escrito en él. Si lo acabas de crear, puede haber quedado " +
                    "vacío. Guárdalo otra vez con un nombre nuevo. Si vuelve a fallar, prueba en otro " +
                    "sitio. Si también falla, reinicia el móvil y vuelve a intentarlo.",
                R.string.report_maybe_left to
                    "No se pudo confirmar que el informe se guardara bien. Puede haber quedado un archivo " +
                    "vacío, con una parte del informe o con todo. No lo uses. Si no quieres que nadie lo " +
                    "encuentre, bórralo tú: antes, mira que sea el que creaste para este informe. Prueba en " +
                    "otro sitio. Si también falla, reinicia el móvil y vuelve a intentarlo.",
                R.string.report_nothing_left to
                    "No se pudo guardar el informe. EgtKorin ha comprobado que el archivo ya no está donde " +
                    "lo ibas a guardar. Si era una nube, mira también su papelera. Prueba en otro sitio. Si " +
                    "también falla, reinicia el móvil y vuelve a intentarlo.",
                R.string.report_not_made to
                    "No se ha guardado el informe: EgtKorin no ha podido prepararlo. No ha escrito nada en el " +
                    "archivo que elegiste. Si lo acabas de crear, puede haber quedado vacío. Vuelve a intentarlo. " +
                    "Si también falla, reinicia el móvil y prueba otra vez.",
                R.string.report_app_gone to
                    "No se ha guardado el informe: Android dice que esta app ya no está instalada. EgtKorin no ha " +
                    "escrito nada en el archivo que elegiste. Si lo acabas de crear, puede haber quedado vacío.",
                R.string.report_picker_not_opened to
                    "No se ha podido abrir la pantalla de Android para elegir dónde guardar. No se ha guardado " +
                    "nada. Puede que la app de archivos del móvil falte o esté desactivada.",
                R.string.report_share_not_opened to
                    "No se ha podido abrir el menú de Android para compartir. EgtKorin no ha enviado nada ni ha " +
                    "cambiado el archivo guardado.",
                R.string.report_saving to
                    "EgtKorin está preparando o guardando un informe. Puede tardar unos minutos. No uses el " +
                    "archivo hasta que EgtKorin diga que está guardado.",
                R.string.report_share to
                    "Compartir el informe",
                R.string.report_share_before to
                    "Compártelo solo con quien te ayude. Lo que envíes desde este móvil puede verse, y " +
                    "puede quedar una copia en la app que uses. Si puedes, llévalo en una memoria USB. " +
                    "Publicarlo puede ponerte en riesgo o causarte problemas legales.",
                R.string.report_share_no to
                    "No compartir",
                R.string.report_share_anyway to
                    "Compartir de todos modos",
            )

        val ENGLISH =
            mapOf(
                R.string.report_save to
                    "Save a report",
                R.string.report_before to
                    "This file contains what EgtKorin could read about this app at this moment. It may help " +
                    "whoever is advising you, but it is not an expert report, and EgtKorin cannot say what " +
                    "value it will have in a police report or in court. It does not replace keeping the " +
                    "phone and the app as they are. The file can be found on this phone or in a shared " +
                    "cloud: if you can, save it on a USB drive or ask for advice first.",
                R.string.report_photo to
                    "If you do not want to leave a file on this phone, you can open the app's page in EgtKorin " +
                    "and take a photo of it with another phone that only you use. That page does not show " +
                    "everything the report contains.",
                R.string.report_saved to
                    "Report saved. EgtKorin has read it again and it is complete. File fingerprint " +
                    "(SHA-256): %1\$s. Write it down somewhere other than this phone. It shows whether the " +
                    "file has changed since now; it does not prove that its contents are true.",
                R.string.report_not_touched to
                    "The report has not been saved. The file you chose already had content, or that could " +
                    "not be checked, and EgtKorin has not written to it. If you have just created it, it " +
                    "may have been left there empty. Save the report again with a new name. If it fails " +
                    "again, try another place. If that fails too, restart the phone and try again.",
                R.string.report_maybe_left to
                    "EgtKorin could not confirm that the report was saved properly. A file may have been " +
                    "left empty, with part of the report or with all of it. Do not use it. If you do not " +
                    "want anyone to find it, delete it yourself: first check that it is the one you created " +
                    "for this report. Try another place. If that fails too, restart the phone and try " +
                    "again.",
                R.string.report_nothing_left to
                    "The report could not be saved. EgtKorin has checked that the file is no longer where " +
                    "you were saving it. If that was a cloud, look in its bin too. Try another place. If " +
                    "that fails too, restart the phone and try again.",
                R.string.report_not_made to
                    "The report has not been saved: EgtKorin could not prepare it. It has not written anything to " +
                    "the file you chose. If you have just created it, it may have been left there empty. Try " +
                    "again. If that fails too, restart the phone and try once more.",
                R.string.report_app_gone to
                    "The report has not been saved: Android says this app is no longer installed. EgtKorin has " +
                    "not written anything to the file you chose. If you have just created it, it may have been " +
                    "left there empty.",
                R.string.report_picker_not_opened to
                    "Android's screen for choosing where to save could not be opened. Nothing has been saved. The " +
                    "phone's files app may be missing or turned off.",
                R.string.report_share_not_opened to
                    "Android's share menu could not be opened. EgtKorin has not sent anything or changed the " +
                    "saved file.",
                R.string.report_saving to
                    "EgtKorin is preparing or saving a report. It may take a few minutes. Do not use the file " +
                    "until EgtKorin says it is saved.",
                R.string.report_share to
                    "Share the report",
                R.string.report_share_before to
                    "Share it only with whoever is helping you. What you send from this phone may be seen, " +
                    "and a copy may stay in the app you use. If you can, take it on a USB drive. Publishing " +
                    "it may put you at risk or cause you legal problems.",
                R.string.report_share_no to
                    "Do not share",
                R.string.report_share_anyway to
                    "Share anyway",
            )
    }
}
