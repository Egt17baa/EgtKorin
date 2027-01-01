// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.res.Configuration
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Locale

/** Word for word, in both languages: «Mirar ahora». */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LargeLookStringsTest {
    private val spanish = of("es")
    private val english = of("en")

    private fun of(language: String): Context {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val to = Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag(language)) }
        return context.createConfigurationContext(to)
    }

    @Suppress("LongMethod") // Fixed texts, one after another.
    @Test
    fun the_texts_of_the_look_are_these() {
        val said =
            mapOf(
                R.string.files_large_look_now to
                    (
                        "Mirar ahora" to
                            "Look now"
                    ),
                R.string.files_large_look_now_battery to
                    (
                        "Puede tardar varios minutos y gastar bastante batería. Mejor con el móvil cargando. " +
                            "Puedes cancelarlo cuando quieras." to
                            "It may take several minutes and use a lot of battery. It is better with the phone " +
                            "charging. You can cancel it at any time."
                    ),
                R.string.files_large_channel_name to
                    (
                        "Archivos grandes" to
                            "Large files"
                    ),
                R.string.files_large_progress_title to
                    (
                        "Mirando dentro de un archivo grande" to
                            "Looking inside a large file"
                    ),
                R.string.files_large_cancelled to
                    (
                        "Cancelado: falta mirar parte de lo que lleva dentro. EgtKorin lo intentará más adelante, " +
                            "desde donde lo dejó si el archivo no ha cambiado." to
                            "Cancelled: part of what is inside has not been examined. EgtKorin will try again " +
                            "later, from where it stopped if the file has not changed."
                    ),
                R.string.files_large_paused_unplugged to
                    (
                        "En pausa: el móvil ya no se está cargando." to
                            "Paused: the phone is no longer charging."
                    ),
                R.string.files_large_paused_heat to
                    (
                        "En pausa: el móvil está caliente." to
                            "Paused: the phone is hot."
                    ),
                R.string.files_large_paused_saver to
                    (
                        "En pausa: el ahorro de batería está activado." to
                            "Paused: battery saver is on."
                    ),
                R.string.files_large_paused_next to
                    (
                        "Falta mirar parte de lo que lleva dentro. EgtKorin lo intentará más adelante, desde " +
                            "donde lo dejó si el archivo no ha cambiado." to
                            "Part of what is inside has not been examined. EgtKorin will try again later, from " +
                            "where it stopped if the file has not changed."
                    ),
                R.string.files_large_picked to
                    (
                        "Es un archivo grande. Su hash ya se ha comparado con la lista de malware conocido. Falta " +
                            "mirar lo que lleva dentro; EgtKorin solo lo hará si tocas «Mirar ahora»." to
                            "This is a large file. Its hash has already been compared with the known-malware " +
                            "list. What is inside has not been examined; EgtKorin will only do it if you tap " +
                            "“Look now”."
                    ),
                R.string.files_large_picked_hash_only to
                    (
                        "Es un archivo grande. Su hash ya se ha comparado con la lista de malware conocido. " +
                            "EgtKorin no puede mirar lo que lleva dentro tal como lo entrega la app de la que viene." to
                            "This is a large file. Its hash has already been compared with the known-malware " +
                            "list. EgtKorin cannot examine what is inside in the way the app it comes from " +
                            "provides it."
                    ),
                R.string.files_large_cancelled_picked to
                    (
                        "Cancelado: falta mirar parte de lo que lleva dentro." to
                            "Cancelled: part of what is inside has not been examined."
                    ),
            )
        for ((key, texts) in said) {
            assertEquals(texts.first, spanish.getString(key))
            assertEquals(texts.second, english.getString(key))
        }
        val examined = R.plurals.files_large_progress_text
        for ((n, text) in mapOf(1 to "1 archivo de dentro mirado", 7 to "7 archivos de dentro mirados")) {
            assertEquals(text, spanish.resources.getQuantityString(examined, n, n))
        }
        assertEquals(
            "1000000 archivos de dentro mirados",
            spanish.resources.getQuantityString(examined, 1_000_000, 1_000_000),
        )
        assertEquals("1 file inside examined", english.resources.getQuantityString(examined, 1, 1))
        assertEquals("7 files inside examined", english.resources.getQuantityString(examined, 7, 7))
    }
}
