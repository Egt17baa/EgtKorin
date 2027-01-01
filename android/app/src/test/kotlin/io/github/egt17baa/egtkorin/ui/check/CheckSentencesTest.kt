// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.ui.LARGEST_LETTER
import io.github.egt17baa.egtkorin.ui.SMALL_PHONE
import io.github.egt17baa.egtkorin.ui.assertReadNext
import io.github.egt17baa.egtkorin.ui.assertSaid
import io.github.egt17baa.egtkorin.ui.assertWhole
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** What the check screen must say in one language, word for word. */
@Suppress("LongParameterList") // One value per sentence.
class CheckSentences(
    val contentRead: String,
    val honestLimit: String,
    val phishingScope: String,
    val messages: String,
    val site: String,
    val oneRead: String,
    val wifiHidden: String,
)

private val SPANISH =
    CheckSentences(
        contentRead = "Contenido leído",
        honestLimit = "EgtKorin solo reconoce los enlaces que ya figuran en sus listas",
        phishingScope = "La lista de phishing se centra sobre todo en estafas",
        messages =
            "En un mensaje, EgtKorin solo entiende las peticiones escritas en español, y un mensaje sin enlaces " +
                "también puede ser una estafa.",
        site =
            "El sitio que se abre puede no ser el que ves aquí, y EgtKorin puede no reconocer uno de sus listas si " +
                "está escrito de otra forma: antes de escribir una contraseña o pagar, mira la dirección en el " +
                "navegador.",
        oneRead =
            "Mira si es el código que querías comprobar: si hay más de uno, EgtKorin puede leer solo uno.",
        wifiHidden =
            "EgtKorin no muestra entero el contenido de este código, porque puede llevar la contraseña de la red.",
    )

private val ENGLISH =
    CheckSentences(
        contentRead = "Content read",
        honestLimit = "EgtKorin only recognises links that are already in its lists",
        phishingScope = "The phishing list focuses mainly on scams",
        messages =
            "In a message, EgtKorin only understands requests written in Spanish, and a message without links can " +
                "also be a scam.",
        site =
            "The site that opens may not be the one you see here, and EgtKorin may miss one from its lists if it is " +
                "written another way: before typing a password or paying, check the address in the browser.",
        oneRead =
            "Check that this is the code you wanted: if there is more than one, EgtKorin may read only one.",
        wifiHidden =
            "EgtKorin does not show the full content of this code, because it may hold the network password.",
    )

/**
 * Counsel's sentences on the check screen, on a small phone with the largest letter: there, whole, and read in their
 * order. One subclass per language.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class CheckSentencesTest(
    private val say: CheckSentences,
) {
    @get:Rule
    val rule = createComposeRule()

    private fun show(view: CheckView?) {
        rule.setContent { AuroraTheme { CheckScreen(CheckUiState(view = view), CheckActions()) } }
    }

    private fun showQr(
        qr: QrInfo,
        content: String?,
    ) = show(CheckView.Result(outcome(CheckLevel.NO_MATCH, qr = qr), content = content))

    /** With no result yet and under one: what it understands of a message, and that another site may open. */
    @Test
    fun the_limits_are_always_there() {
        show(null)
        rule.assertWhole(say.messages)
        rule.assertWhole(say.site)
        rule.assertReadNext(say.honestLimit, say.phishingScope, say.messages, say.site)
    }

    @Test
    fun the_limits_are_there_under_a_result() {
        show(CheckView.Result(outcome(CheckLevel.NO_MATCH)))
        rule.assertWhole(say.messages)
        rule.assertWhole(say.site)
        rule.assertSaid(0, say.oneRead)
    }

    /** TalkBack reads a text whole and in one go: no limit is taller than the screen. */
    @Test
    fun no_limit_is_taller_than_the_screen() {
        show(null)
        for (text in listOf(say.honestLimit, say.phishingScope, say.messages, say.site)) {
            val bounds = rule.assertWhole(text).getUnclippedBoundsInRoot()
            assertTrue("${bounds.bottom - bounds.top}: $text", bounds.bottom - bounds.top <= SCREEN)
        }
    }

    @Test
    fun a_code_read_asks_whether_it_is_the_one() {
        val content = "https://ejemplo.test/a?b"
        showQr(QrInfo("url", emptyMap(), redacted = false), content)
        rule.assertWhole(say.oneRead)
        rule.assertReadNext(say.contentRead, content, say.oneRead)
    }

    @Test
    fun a_wifi_code_says_what_is_not_shown_and_asks_the_same() {
        showQr(QrInfo("wifi", mapOf("ssid" to listOf("red")), redacted = true), "WIFI:S:red;T:WPA;P:secreto;;")
        rule.assertWhole(say.wifiHidden)
        rule.assertWhole(say.oneRead)
        rule.assertReadNext(say.contentRead, say.wifiHidden, say.oneRead)
        rule.assertSaid(1, say.wifiHidden)
        rule.assertSaid(0, "secreto")
    }

    /** A wifi pasted as text: no code was read, so nothing asks which one. */
    @Test
    fun a_wifi_written_as_text_says_what_is_not_shown() {
        showQr(QrInfo("wifi", mapOf("ssid" to listOf("red")), redacted = true), content = null)
        rule.assertWhole(say.wifiHidden)
        rule.assertSaid(0, say.oneRead)
    }

    private companion object {
        /** The height of [SMALL_PHONE]. */
        val SCREEN = 640.dp
    }
}

@Config(sdk = [35], qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class CheckSentencesSpanishTest : CheckSentencesTest(SPANISH)

@Config(sdk = [35], qualifiers = "en-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class CheckSentencesEnglishTest : CheckSentencesTest(ENGLISH)
