// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.ui.Formats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Locale

/** Counsel's words for each level, whole, in both languages. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchTextsTest {
    private fun resources(language: String): Resources {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val configuration = Configuration(context.resources.configuration)
        configuration.setLocale(Locale.forLanguageTag(language))
        return context.createConfigurationContext(configuration).resources
    }

    private val both = listOf(resources("es"), resources("en"))
    private val sources = HashSources(LIST_AT, listOf("Fuente Uno", "Fuente Dos"))

    /** The title and the lines of [row]. */
    private fun said(
        res: Resources,
        row: AppScanResultEntity,
        from: HashSources = HashSources(),
    ): List<String> = checkNotNull(watchText(res, row, from)).let { listOf(res.getString(it.title)) + it.lines }

    private fun assertSaid(
        row: AppScanResultEntity,
        spanish: List<String>,
        english: List<String>,
        from: HashSources = HashSources(),
    ) {
        assertEquals(spanish, said(both[0], row, from))
        assertEquals(english, said(both[1], row, from))
    }

    @Test
    fun each_level_has_counsels_text() {
        assertNull("no level, no text", watchText(both[0], scanRow(WATCHED), sources))
        assertSaid(declaredRow(MonitoringMark.CHILD), PARENTAL_ES, PARENTAL_EN)
        assertSaid(
            declaredRow(MonitoringMark.ENTERPRISE),
            listOf(
                "Se declara app para gestionar móviles de empresa",
                "Esta app declara que sirve para que una empresa gestione o supervise móviles. $SAYS_ITSELF_ES",
                ADVICE_ES,
            ),
            listOf(
                "Declares itself an app for managing company phones",
                "This app declares that it is for a company to manage or monitor phones. $SAYS_ITSELF_EN",
                ADVICE_EN,
            ),
        )
        assertSaid(
            declaredRow(MonitoringMark.OTHER),
            listOf(
                "Se declara app de supervisión",
                "Esta app declara que es una herramienta de supervisión. $SAYS_ITSELF_ES",
                ADVICE_ES,
            ),
            listOf(
                "Declares itself a monitoring app",
                "This app declares that it is a monitoring tool. $SAYS_ITSELF_EN",
                ADVICE_EN,
            ),
        )
        assertSaid(
            capableRow(),
            listOf(
                "Tiene accesos que también permiten vigilar",
                "Esta app tiene estos accesos: leer la pantalla, SMS y ubicación en segundo plano. Muchas apps " +
                    "legítimas los necesitan. EgtKorin no sabe para qué los usa.",
            ),
            listOf(
                "Has access that can also be used to monitor",
                "This app has this access: reading the screen, SMS and background location. Many legitimate apps " +
                    "need it. EgtKorin does not know what it is used for.",
            ),
        )
        assertSaid(
            hiddenRow(),
            listOf(
                "Sin icono, origen sin comprobar y con accesos delicados",
                "Esta app no tiene icono en el menú de apps, EgtKorin no ha podido comprobar que venga de una tienda " +
                    "conocida y tiene estos accesos: leer la pantalla, SMS y ubicación en segundo plano. Algunas " +
                    "apps legítimas, como las de empresa, también son así. Esto no demuestra que alguien te vigile.",
            ),
            listOf(
                "No icon, unverified source and sensitive access",
                "This app has no icon in the app menu, EgtKorin could not check that it comes from a known " +
                    "store, and " +
                    "it has this access: reading the screen, SMS and background location. Some legitimate apps, such " +
                    "as company apps, are also like this. This does not prove that anyone is watching you.",
            ),
        )
    }

    @Test
    fun the_list_is_named_with_its_source_and_date() {
        val date = Formats.date(LIST_AT)
        assertSaid(
            listedRow(),
            listOf(LISTED_ES, FILE_ES, "Fuente: Fuente Uno y Fuente Dos. Lista de EgtKorin del $date.", MAY_ERR_ES),
            listOf(LISTED_EN, FILE_EN, "Source: Fuente Uno and Fuente Dos. EgtKorin list of $date.", MAY_ERR_EN),
            sources,
        )
        val pair = listedRow(StalkerwareMatch.PAIR)
        // Made with another list than today's: its date stays, and no source is named.
        assertSaid(
            pair,
            listOf(LISTED_ES, PAIR_ES, "Lista de EgtKorin del $date.", MAY_ERR_ES),
            listOf(LISTED_EN, PAIR_EN, "EgtKorin list of $date.", MAY_ERR_EN),
            sources.copy(listAt = LIST_AT + 1),
        )
        // Nothing is said of a date that there is not.
        assertSaid(
            listedRow().copy(stalkerwareListAtUnix = null),
            listOf(LISTED_ES, FILE_ES, MAY_ERR_ES),
            listOf(LISTED_EN, FILE_EN, MAY_ERR_EN),
            sources,
        )
        val undated = pair.copy(stalkerwareListAtUnix = null)
        assertSaid(
            undated,
            listOf(LISTED_ES, PAIR_ES, MAY_ERR_ES),
            listOf(LISTED_EN, PAIR_EN, MAY_ERR_EN),
            sources,
        )
    }

    @Test
    fun declared_app_never_has_the_words_of_the_list() {
        val words = Regex("esp[ií]a|stalkerware|\\bspy", RegexOption.IGNORE_CASE)
        for (res in both) {
            for (mark in MonitoringMark.entries) {
                for (row in listOf(declaredRow(mark), capableRow().copy(monitoringMark = mark))) {
                    val text = said(res, row, sources).joinToString("\n")
                    assertFalse(text, words.containsMatchIn(text))
                    assertTrue("in the list it has them", words.containsMatchIn(said(res, row.listed()).first()))
                }
            }
        }
    }

    @Test
    fun each_mark_has_its_title() {
        val titles = (MonitoringMark.entries - MonitoringMark.NONE).map { watchText(both[0], declaredRow(it), sources) }
        assertEquals(3, titles.map { it?.title }.distinct().size)
        for (level in WatchLevel.entries - WatchLevel.DECLARED) {
            val row = declaredRow().copy(watchLevel = level)
            val title = watchText(both[0], row, sources)?.title
            assertNotEquals("the highest level is the title", titles.first()?.title, title)
        }
    }

    @Test
    fun declares_sentence_is_shown_with_any_level() {
        val first = "Esta app declara que sirve para que madres, padres o tutores supervisen a menores."
        val declares = "$first $SAYS_ITSELF_ES"
        for (row in listOf(capableRow(), hiddenRow(), listedRow(), malwareRow().listed())) {
            assertTrue(declares in said(both[0], row.copy(monitoringMark = MonitoringMark.CHILD)))
            for (none in listOf(MonitoringMark.NONE, null)) {
                assertFalse(said(both[0], row.copy(monitoringMark = none)).any { "declara" in it })
            }
        }
    }

    @Test
    fun access_names_leave_out_what_is_only_declared_or_asked_for() {
        val names =
            listOf(
                RiskReason.ACCESSIBILITY_ACTIVE to "leer la pantalla",
                RiskReason.NOTIFICATION_ACCESS_ACTIVE to "leer las notificaciones",
                RiskReason.KEYBOARD_SELECTED to "ser tu teclado",
                RiskReason.AUTOFILL_SELECTED to "ser tu autorrelleno",
                RiskReason.SMS to "SMS",
                RiskReason.CALLS to "ver o gestionar llamadas",
                RiskReason.BACKGROUND_LOCATION to "ubicación en segundo plano",
                RiskReason.MICROPHONE to "micrófono",
                RiskReason.DECLARES_VPN to "función de VPN",
            )
        assertEquals(names.map { it.second }, accessNames(both[0], RiskReason.entries.map { it.name }.reversed()))
        val english =
            listOf(
                "reading the screen",
                "reading notifications",
                "being your keyboard",
                "being your autofill",
                "SMS",
                "seeing or managing calls",
                "background location",
                "microphone",
                "a VPN function",
            )
        assertEquals(english, accessNames(both[1], RiskReason.entries.map { it.name }))
        val others = RiskReason.entries - names.map { it.first }.toSet()
        assertEquals(emptyList<String>(), accessNames(both[0], others.map { it.name } + names.map { "?" + it.first }))
    }

    /** A level kept because its access could not be read again: said as of before, and no access is named. */
    @Test
    fun no_access_read_is_no_sentence_about_them() {
        fun unread(row: AppScanResultEntity) = row.copy(reasons = listOf("?ACCESSIBILITY_ACTIVE"))
        assertSaid(
            unread(capableRow(AppVerdict.HIGH)),
            listOf(
                "Tiene accesos que también permiten vigilar",
                "En un análisis anterior, esta app tenía accesos que también permiten vigilar. Esta vez no se ha " +
                    "podido leer todo: puede que algo haya cambiado. Muchas apps legítimas necesitan accesos así. " +
                    "EgtKorin no sabe para qué los usa.",
            ),
            listOf(
                "Has access that can also be used to monitor",
                "In an earlier scan, this app had access that can also be used to monitor. This time not everything " +
                    "could be read: something may have changed. Many legitimate apps need access like this. " +
                    "EgtKorin does not know what it is used for.",
            ),
        )
        assertSaid(
            unread(hiddenRow()),
            listOf(
                "Sin icono, origen sin comprobar y con accesos delicados",
                "En un análisis anterior, esta app no tenía icono en el menú de apps, EgtKorin no pudo comprobar que " +
                    "viniera de una tienda conocida y la app tenía accesos delicados. Esta vez no se ha podido leer " +
                    "todo: puede que algo haya cambiado. Algunas apps legítimas, como las de empresa, también son " +
                    "así. Esto no demuestra que alguien te vigile.",
            ),
            listOf(
                "No icon, unverified source and sensitive access",
                "In an earlier scan, this app had no icon in the app menu, EgtKorin could not check that it came " +
                    "from a known store, and the app had sensitive access. This time not everything could be read: " +
                    "something may have changed. Some legitimate apps, such as company apps, are also like this. " +
                    "This does not prove that anyone is watching you.",
            ),
        )
    }

    /** Whole, in both languages: «instalada» goes with the list, never with the apps. */
    @Test
    fun a_list_that_did_not_come_out_whole_has_counsels_text() {
        val texts =
            mapOf(
                SpyListGap.LIST_INCOMPLETE to
                    listOf(
                        "La lista instalada de apps espía salió incompleta: puede no reconocer algo que otra versión " +
                            "sí reconocería.",
                        "The installed list of spy apps was published incomplete: it may miss something another " +
                            "version would recognise.",
                    ),
                SpyListGap.LIST_NOT_KNOWN to
                    listOf(
                        "No se pudo comprobar si la lista instalada de apps espía salió incompleta.",
                        "Could not check whether the installed list of spy apps was published incomplete.",
                    ),
            )
        for ((gap, said) in texts) {
            for (several in listOf(true, false)) {
                assertEquals(said, both.map { it.getString(spyListGapText(gap, several)) })
            }
        }
    }

    private companion object {
        const val SAYS_ITSELF_ES =
            "Es lo que dice la propia app; EgtKorin no ha comprobado si es verdad ni cómo se usa."
        const val SAYS_ITSELF_EN =
            "That is what the app itself says; EgtKorin has not checked whether it is true or how it is used."
        const val ADVICE_ES =
            "Si no sabías que estaba en tu móvil y eso te preocupa, pide consejo antes de cambiar nada."
        const val ADVICE_EN =
            "If you did not know it was on your phone and that worries you, ask for advice before you change anything."
        const val LISTED_ES = "Coincide con una lista pública de apps espía"
        const val LISTED_EN = "Matches a public list of spy apps (stalkerware)"
        const val FILE_ES =
            "Uno de los archivos de esta app es idéntico a una muestra de una lista pública de apps espía " +
                "(stalkerware)."
        const val FILE_EN =
            "One of the files of this app is identical to a sample in a public list of spy apps (stalkerware)."
        const val PAIR_ES =
            "Esta app tiene el mismo nombre de paquete y el mismo certificado que una app de una lista pública de " +
                "apps espía (stalkerware). No se ha encontrado un archivo idéntico: puede ser otra versión."
        const val PAIR_EN =
            "This app has the same package name and the same certificate as an app in a public list of spy apps " +
                "(stalkerware). No identical file was found: it may be another version."
        const val MAY_ERR_ES =
            "Lo dice la lista, que puede tener errores. EgtKorin no sabe quién instaló la app ni para qué se usa."
        const val MAY_ERR_EN =
            "This is what the list says, and it may contain errors. EgtKorin does not know who installed the app or " +
                "what it is used for."
        val PARENTAL_ES =
            listOf(
                "Se declara app de control parental",
                "Esta app declara que sirve para que madres, padres o tutores supervisen a menores. $SAYS_ITSELF_ES",
                "EgtKorin no sabe de quién es este móvil ni quién puso la app. Lo que hagas en él puede verse.",
                "Si eres menor y tienes dudas, puedes hablarlo con un adulto en quien confíes. Si alguien te " +
                    "hace daño " +
                    "o te da miedo, sea quien sea, pide ayuda: a ese adulto o, en España, a ANAR, 900 20 20 10, " +
                    "gratuito y confidencial, mejor desde otro teléfono. No hace falta quitar la app para pedir " +
                    "ayuda. En peligro inmediato, llama al 112 o al número de emergencias de tu país.",
                "Si eres una persona adulta y no la pusiste tú, pide consejo antes de cambiar nada, desde un móvil u " +
                    "ordenador que quien la puso no haya podido tocar.",
                "Si la pusiste tú para cuidar de un menor, EgtKorin solo te muestra lo que la app puede hacer.",
            )
        val PARENTAL_EN =
            listOf(
                "Declares itself a parental control app",
                "This app declares that it is for parents or guardians to monitor children. $SAYS_ITSELF_EN",
                "EgtKorin does not know whose phone this is or who put the app here. What you do on it may be seen.",
                "If you are under 18 and have doubts, you can talk to an adult you trust. If someone hurts you or " +
                    "scares you, whoever it is, ask for help: from that adult or, in Spain, from ANAR, 900 20 20 10, " +
                    "free and confidential, preferably from another phone. You do not need to remove the app to ask " +
                    "for help. In immediate danger, call 112 or the emergency number of your country.",
                "If you are an adult and did not put it here yourself, ask for advice before you change " +
                    "anything, from " +
                    "a phone or computer that whoever put it here could not have had access to.",
                "If you put it here to look after a child, EgtKorin is only showing you what the app can do.",
            )
    }
}
