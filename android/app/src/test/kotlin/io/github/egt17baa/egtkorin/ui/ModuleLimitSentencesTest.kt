// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.ui.test.junit4.v2.createComposeRule
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.ui.apps.AppDetailActions
import io.github.egt17baa.egtkorin.ui.apps.AppDetailScreen
import io.github.egt17baa.egtkorin.ui.apps.AppDetailState
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsScreen
import io.github.egt17baa.egtkorin.ui.apps.AppScanSettingsState
import io.github.egt17baa.egtkorin.ui.apps.scanRow
import io.github.egt17baa.egtkorin.ui.files.QuarantineScreen
import io.github.egt17baa.egtkorin.ui.files.QuarantineScreenState
import io.github.egt17baa.egtkorin.ui.settings.SettingsScreen
import io.github.egt17baa.egtkorin.ui.settings.SettingsState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** What the limits of the quarantine, the app antivirus and the filter must say in one language, word for word. */
@Suppress("LongParameterList") // One value per sentence.
class ModuleLimitSentences(
    /** The end of the quarantine's limit until now, and what follows it. */
    val quarantineEnd: String,
    val quarantineOtherApp: String,
    val appsTitle: String,
    val trackers: String,
    val malwareList: String,
    val alerts: String,
    val watching: String,
    val notAlerted: String,
    val declared: String,
    val correction: String,
    val level: String,
    val profile: String,
    val filterTitle: String,
    val lists: String,
    val dnsOnly: String,
)

private val SPANISH =
    ModuleLimitSentences(
        quarantineEnd = "Apartar un archivo no lo repara ni lo vuelve a analizar. ",
        quarantineOtherApp =
            "Si un archivo viene de otra app, puede seguir también en ella, y lo que otra app escriba en él " +
                "mientras EgtKorin lo mueve o lo restaura puede perderse.",
        appsTitle = "Lo que el antivirus de apps no cubre",
        trackers = "EgtKorin solo reconoce los rastreadores de su lista.",
        malwareList =
            "La lista de malware conocido no lo tiene todo, y en una versión pueden faltar entradas que " +
                "otra sí tenía. Que una app no coincida no garantiza nada sobre ella.",
        alerts =
            "Un aviso puede no llegarte o desaparecer: abre EgtKorin de vez en cuando y mira el estado y la lista " +
                "de apps.",
        watching =
            "EgtKorin no reconoce todas las apps que sirven para vigilar a una persona. Si crees que alguien te " +
                "vigila, no te fíes solo de lo que diga EgtKorin y pide ayuda desde otro dispositivo de confianza.",
        notAlerted =
            "EgtKorin no avisa de todas las apps que pueden vigilar, tampoco de todas las que se declaran de " +
                "control parental o de supervisión: algunas solo aparecen en la lista de apps, con lo que pueden " +
                "hacer. Mírala de vez en cuando.",
        declared =
            "Que una app se declare de control parental, o venga de una tienda conocida, no demuestra que lo sea ni " +
                "garantiza nada sobre ella. Y una app de control parental puede no declararlo: en ese caso, EgtKorin " +
                "solo muestra lo que ha podido leer de ella.",
        correction =
            "Si crees que EgtKorin muestra algo erróneo sobre una app, en su página de GitHub se explica cómo pedir " +
                "la corrección: «App marcada por error».",
        level = "El nivel de riesgo es una estimación de EgtKorin",
        profile = "EgtKorin solo cubre el usuario o perfil del móvil",
        filterTitle = "Lo que el filtro no cubre",
        lists =
            "El filtro solo bloquea lo que está en sus listas, que no lo tienen todo: algunas entradas se retiran, " +
                "por una reclamación o para no estropear webs. Que una web se abra no quiere decir que sea de fiar.",
        dnsOnly = "El filtro solo ve las consultas DNS",
    )

private val ENGLISH =
    ModuleLimitSentences(
        quarantineEnd = "Setting a file aside does not repair it or analyse it again. ",
        quarantineOtherApp =
            "If a file comes from another app, it may still be there too, and anything another app writes to it " +
                "while EgtKorin moves or restores it may be lost.",
        appsTitle = "What the app antivirus does not cover",
        trackers = "EgtKorin only recognises the trackers in its list.",
        malwareList =
            "The known-malware list does not have everything, and one version may lack entries that " +
                "another one had. An app not matching guarantees nothing about it.",
        alerts =
            "An alert may not reach you or may disappear: open EgtKorin from time to time and look at the status " +
                "and the app list.",
        watching =
            "EgtKorin does not recognise every app that can be used to watch a person. If you think someone is " +
                "watching you, do not rely only on what EgtKorin says, and ask for help from another device you trust.",
        notAlerted =
            "EgtKorin does not alert you about every app that can be used to monitor, nor about every app that " +
                "declares itself a parental control or monitoring app: some only appear in the list of apps, with " +
                "what they can do. Look at it from time to time.",
        declared =
            "An app declaring itself a parental control app, or coming from a known store, does not prove that it is " +
                "one and guarantees nothing about it. And a parental control app may not declare it: in that case, " +
                "EgtKorin only shows what it could read about it.",
        // The heading they will find there is in Spanish.
        correction =
            "If you think EgtKorin shows something wrong about an app, its GitHub page explains how to ask for a " +
                "correction: «App marcada por error».",
        level = "The risk level is EgtKorin's estimate",
        profile = "EgtKorin only covers the phone user or profile",
        filterTitle = "What the filter does not cover",
        lists =
            "The filter only blocks what is in its lists, which do not have everything: some entries are removed, " +
                "because of a complaint or so as not to break websites. A site that opens is not necessarily one " +
                "you can trust.",
        dnsOnly = "The filter only sees the DNS queries",
    )

/**
 * Counsel's sentences in the limits of the quarantine, the app antivirus and the filter, on a small phone with the
 * largest letter: there, whole, and read in their order. One subclass per language.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Suppress("AbstractClassCanBeConcreteClass") // JUnit runs only the languages.
abstract class ModuleLimitSentencesTest(
    private val say: ModuleLimitSentences,
) {
    @get:Rule
    val rule = createComposeRule()

    @Test
    fun the_quarantine_says_what_may_happen_with_another_app() {
        rule.setContent { AuroraTheme { QuarantineScreen(QuarantineScreenState(loaded = true)) } }
        rule.assertWhole(say.quarantineEnd + say.quarantineOtherApp)
    }

    @Test
    fun the_app_antivirus_says_what_may_not_reach_you_and_what_it_may_not_know() {
        rule.setContent { AuroraTheme { AppScanSettingsScreen(AppScanSettingsState()) } }
        rule.assertWhole(say.appsTitle)
        rule.assertWhole(say.malwareList)
        rule.assertWhole(say.alerts)
        rule.assertWhole(say.watching)
        rule.assertWhole(say.notAlerted)
        rule.assertWhole(say.declared)
        rule.assertWhole(say.correction)
        rule.assertReadNext(
            say.trackers,
            say.malwareList,
            say.alerts,
            say.watching,
            say.notAlerted,
            say.declared,
            say.correction,
            say.profile,
        )
    }

    /** Beside the result too, where a person who is worried about it looks: after what the level is. */
    @Test
    fun the_sheet_of_an_app_says_that_not_every_app_used_to_watch_is_recognised() {
        val row = scanRow("com.example.app", verdict = AppVerdict.LOW)
        val state = AppDetailState(packageName = row.packageName, loaded = true, row = row, enabled = true)
        rule.setContent { AuroraTheme { AppDetailScreen(state, row.packageName, AppDetailActions()) } }
        rule.assertWhole(say.watching)
        rule.assertReadNext(say.level, say.watching)
    }

    @Test
    fun the_filter_says_first_that_its_lists_do_not_have_everything() {
        rule.setContent { AuroraTheme { SettingsScreen(SettingsState()) } }
        rule.assertWhole(say.filterTitle)
        rule.assertWhole(say.lists)
        rule.assertReadNext(say.filterTitle, say.lists, say.dnsOnly)
    }
}

@Config(sdk = [35], qualifiers = "es-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class ModuleLimitSentencesSpanishTest : ModuleLimitSentencesTest(SPANISH)

@Config(sdk = [35], qualifiers = "en-$SMALL_PHONE", fontScale = LARGEST_LETTER)
class ModuleLimitSentencesEnglishTest : ModuleLimitSentencesTest(ENGLISH)
