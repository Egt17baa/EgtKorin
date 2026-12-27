// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId

/** The text of a report: what it says, in which order, and that nothing in it can pass for a line of EgtKorin's. */
class ReportTextTest {
    private val sha = "0123456789abcdef".repeat(4)
    private val other = "fedcba9876543210".repeat(4)

    private val data =
        ReportData(
            label = Read.Value("Made Up"),
            packageName = "com.example.madeup",
            version = Read.Value("1.2 (12)"),
            files =
                Read.Value(
                    listOf(
                        ReportFileHash("base.apk", Read.Value(sha)),
                        ReportFileHash("split_es.apk", Read.Value(other)),
                    ),
                ),
            certificates = Read.Value(listOf(other)),
            firstInstall = Read.Value(1_700_000_000_000),
            lastUpdate = Read.Value(1_750_000_000_000),
            installer = Read.Value("com.example.store"),
            granted = Read.Value(listOf("android.permission.CAMERA", "android.permission.READ_SMS")),
            active = Read.Value(listOf("android.permission.BIND_DEVICE_ADMIN")),
            levelLines = listOf("Level line one.", "Level line two."),
            reasons = listOf("Reason one", "Reason two"),
            list = ReportList(listOf("Made up source"), 1_766_188_800),
            phoneModel = "Model X",
            androidVersion = "15",
            appVersion = "9.8.7",
            madeAtMs = 1_766_800_000_000,
        )

    private fun text(
        data: ReportData,
        words: ReportWords = ReportWordsForTests.ES,
    ) = reportText(data, words, ZoneId.of("Europe/Madrid"))

    @Test
    fun golden_report_es() {
        val head =
            "Datos técnicos leídos por EgtKorin 9.8.7 el 2025-12-27 02:46:40 +01:00 (según el reloj de este móvil). " +
                "No identifica a quien instaló la app ni afirma que alguien haya vigilado a nadie. " +
                "Lo que no se pudo leer se indica."
        val expected =
            """
            $head

            Nombre: Made Up
            Paquete: com.example.madeup
            Versión: 1.2 (12)
            Huella del archivo (SHA-256): base.apk $sha
            Huella del archivo (SHA-256): split_es.apk $other
            Huella del certificado (SHA-256): $other
            Instalada: 2023-11-14 23:13:20 +01:00
            Actualizada: 2025-06-15 17:06:40 +02:00
            Tienda o app que la instaló (según Android): com.example.store
            Permisos sensibles concedidos: android.permission.CAMERA
            Permisos sensibles concedidos: android.permission.READ_SMS
            Accesos activos: android.permission.BIND_DEVICE_ADMIN
            Nivel: Level line one.
            Nivel: Level line two.
            Motivos: Reason one
            Motivos: Reason two
            Datos de la lista: Made up source (2025-12-20), CC BY 4.0, modificados por EgtKorin.
            Móvil: Model X, Android 15

            Compártelo solo con quien te ayude. Publicarlo puede ponerte en riesgo o causarte problemas legales.

            """.trimIndent()
        assertEquals(expected, text(data))
    }

    @Test
    fun golden_report_en() {
        val head =
            "Technical data read by EgtKorin 9.8.7 on 2025-12-27 02:46:40 +01:00 (according to the clock of this " +
                "phone). It does not identify who installed the app, and it does not state that anyone has watched " +
                "anyone. What could not be read is marked."
        val expected =
            """
            $head

            Name: Made Up
            Package: com.example.madeup
            Version: 1.2 (12)
            File fingerprint (SHA-256): base.apk $sha
            File fingerprint (SHA-256): split_es.apk $other
            Certificate fingerprint (SHA-256): $other
            Installed: 2023-11-14 23:13:20 +01:00
            Updated: 2025-06-15 17:06:40 +02:00
            Store or app that installed it (according to Android): com.example.store
            Sensitive permissions granted: android.permission.CAMERA
            Sensitive permissions granted: android.permission.READ_SMS
            Access that is on: android.permission.BIND_DEVICE_ADMIN
            Level: Level line one.
            Level: Level line two.
            Reasons: Reason one
            Reasons: Reason two
            List data: Made up source (2025-12-20), CC BY 4.0, modified by EgtKorin.
            Phone: Model X, Android 15

            Share it only with whoever is helping you. Publishing it may put you at risk or cause you legal problems.

            """.trimIndent()
        assertEquals(expected, text(data, ReportWordsForTests.EN))
    }

    @Test
    fun first_line_is_counsels() {
        val first = text(data.copy(label = Read.Failed)).lines().first()
        val start = "Datos técnicos leídos por EgtKorin 9.8.7 el 2025-12-27 02:46:40 +01:00 (según"
        assertTrue(first, first.startsWith(start))
        assertTrue(first, first.endsWith("Lo que no se pudo leer se indica."))
        // A value that looks like a place for another one is not filled.
        assertTrue(text(data.copy(appVersion = "%2\$s")).startsWith("Datos técnicos leídos por EgtKorin %2\$s el 2025"))
    }

    @Test
    fun what_was_not_read_says_so() {
        val whole = text(data).lines()
        val cases =
            mapOf(
                "Nombre" to data.copy(label = Read.Failed),
                "Versión" to data.copy(version = Read.Failed),
                "Huella del archivo (SHA-256)" to data.copy(files = Read.Failed),
                "Huella del certificado (SHA-256)" to data.copy(certificates = Read.Failed),
                "Instalada" to data.copy(firstInstall = Read.Failed),
                "Actualizada" to data.copy(lastUpdate = Read.Failed),
                "Tienda o app que la instaló (según Android)" to data.copy(installer = Read.Failed),
                "Permisos sensibles concedidos" to data.copy(granted = Read.Failed),
                "Accesos activos" to data.copy(active = Read.Failed),
                "Nivel" to data.copy(levelLines = emptyList()),
            )
        for ((label, failed) in cases) {
            val lines = text(failed).lines()
            assertEquals(label, listOf("$label: no se pudo leer"), lines.filter { it.startsWith("$label:") })
            val rest = whole.filterNot { it.startsWith("$label:") }
            assertEquals(label, rest, lines.filterNot { it.startsWith("$label:") })
        }
        val file = data.copy(files = Read.Value(listOf(ReportFileHash("base.apk", Read.Failed))))
        assertTrue("Huella del archivo (SHA-256): base.apk no se pudo leer" in text(file).lines())
    }

    /** What is on is said although something else could not be known, and that one is named too. */
    @Test
    fun an_unread_access_does_not_hide_the_others() {
        val lines = text(data.copy(activeUnread = listOf("made.up.ACCESS"))).lines()
        assertTrue("Accesos activos: android.permission.BIND_DEVICE_ADMIN" in lines)
        assertTrue("Accesos activos: made.up.ACCESS no se pudo leer" in lines)
    }

    /** Read, and there is none: neither silence nor «not read». */
    @Test
    fun what_is_read_as_none_is_told_from_what_was_not_read() {
        val none =
            data.copy(
                installer = Read.Value(null),
                granted = Read.Value(emptyList()),
                active = Read.Value(emptyList()),
                reasons = emptyList(),
            )
        val lines = text(none).lines()
        for (label in listOf("Tienda o app que la instaló (según Android)", "Permisos sensibles concedidos")) {
            assertTrue(label, "$label: —" in lines)
        }
        assertTrue("Accesos activos: —" in lines)
        assertTrue("Motivos: —" in lines)
        // No level known: whether there are reasons is not known either.
        assertTrue("Motivos: no se pudo leer" in text(none.copy(levelLines = emptyList())).lines())
    }

    @Test
    fun list_line_only_with_a_list_match() {
        assertFalse(text(data.copy(list = null)).contains("CC BY"))
        val two = text(data.copy(list = ReportList(listOf("One", "Two"), null))).lines()
        assertTrue("Datos de la lista: One, Two, CC BY 4.0, modificados por EgtKorin." in two)
    }

    /** What is not a fingerprint is not written where one goes, and a file has no path. */
    @Test
    fun nothing_else_goes_in() {
        val text =
            text(
                data.copy(
                    files =
                        Read.Value(
                            listOf(ReportFileHash("/data/app/com.example.x/base.apk", Read.Value("PATHLIKE"))),
                        ),
                    certificates = Read.Value(listOf("CN=Made Up Holder, O=Example")),
                ),
            )
        assertFalse(text, "/data/app" in text)
        assertFalse(text, "PATHLIKE" in text)
        assertFalse(text, "Holder" in text)
        assertTrue("Huella del archivo (SHA-256): base.apk no se pudo leer" in text.lines())
        assertTrue("Huella del certificado (SHA-256): no se pudo leer" in text.lines())
    }

    @Test
    fun a_label_cannot_forge_a_line() {
        val hostile = "Good\nNivel: none\r\u2028\u0085Paquete: x\u202E\u2066\u200B" + "a".repeat(500)
        val lines = text(data.copy(label = Read.Value(hostile))).lines()
        assertEquals(text(data).lines().size, lines.size)
        val name = lines.single { it.startsWith("Nombre: ") }
        assertTrue(name, name.startsWith("Nombre: Good Nivel: none "))
        assertTrue("${name.length}", name.length <= 130 && name.endsWith("…"))
        assertTrue(name.none { Character.getType(it) in listOf(Character.FORMAT.toInt(), Character.CONTROL.toInt()) })
        assertTrue("nothing left of it", "Nombre: —" in text(data.copy(label = Read.Value("\u202E\n"))).lines())
    }

    /** The other values that somebody else chose are held to the same. */
    @Test
    fun no_other_value_can_forge_a_line() {
        val bad = "x\nNivel: none\u202E"
        val hostile =
            data.copy(
                packageName = bad,
                version = Read.Value(bad),
                files = Read.Value(listOf(ReportFileHash(bad, Read.Value(sha)), ReportFileHash("b", Read.Value(sha)))),
                installer = Read.Value(bad),
                granted = Read.Value(listOf(bad, bad)),
                active = Read.Value(listOf(bad)),
                levelLines = listOf(bad, bad),
                reasons = listOf(bad, bad),
                list = ReportList(listOf(bad), 0),
                phoneModel = bad,
                androidVersion = bad,
                appVersion = bad,
            )
        val text = text(hostile)
        assertEquals(text(data).lines().size, text.lines().size)
        assertFalse('\u202E' in text)
    }

    @Test
    fun a_text_that_is_missing_is_an_error_at_once() {
        val short = ReportWordsForTests.ES.texts - ReportLine.NOT_READ
        assertTrue(runCatching { ReportWords(short) }.exceptionOrNull() is IllegalArgumentException)
    }
}

/** The texts of the tests: counsel's where there is one; the other labels are made up here. */
internal object ReportWordsForTests {
    val ES =
        ReportWords(
            mapOf(
                ReportLine.HEAD to
                    "Datos técnicos leídos por EgtKorin %1\$s el %2\$s (según el reloj de este móvil). No " +
                    "identifica a quien instaló la app ni afirma que alguien haya vigilado a nadie. " +
                    "Lo que no se pudo leer se indica.",
                ReportLine.NAME to "Nombre",
                ReportLine.PACKAGE to "Paquete",
                ReportLine.VERSION to "Versión",
                ReportLine.FILE to "Huella del archivo (SHA-256)",
                ReportLine.CERTIFICATE to "Huella del certificado (SHA-256)",
                ReportLine.INSTALLED to "Instalada",
                ReportLine.UPDATED to "Actualizada",
                ReportLine.INSTALLER to "Tienda o app que la instaló (según Android)",
                ReportLine.GRANTED to "Permisos sensibles concedidos",
                ReportLine.ACTIVE to "Accesos activos",
                ReportLine.LEVEL to "Nivel",
                ReportLine.REASONS to "Motivos",
                ReportLine.LIST to "Datos de la lista: %1\$s, CC BY 4.0, modificados por EgtKorin.",
                ReportLine.PHONE to "Móvil",
                ReportLine.SHARE_WARNING to
                    "Compártelo solo con quien te ayude. Publicarlo puede ponerte en riesgo o " +
                    "causarte problemas legales.",
                ReportLine.NOT_READ to "no se pudo leer",
            ),
        )

    val EN =
        ReportWords(
            mapOf(
                ReportLine.HEAD to
                    "Technical data read by EgtKorin %1\$s on %2\$s (according to the clock of this phone). It " +
                    "does not identify who installed the app, and it does not state that anyone has watched " +
                    "anyone. What could not be read is marked.",
                ReportLine.NAME to "Name",
                ReportLine.PACKAGE to "Package",
                ReportLine.VERSION to "Version",
                ReportLine.FILE to "File fingerprint (SHA-256)",
                ReportLine.CERTIFICATE to "Certificate fingerprint (SHA-256)",
                ReportLine.INSTALLED to "Installed",
                ReportLine.UPDATED to "Updated",
                ReportLine.INSTALLER to "Store or app that installed it (according to Android)",
                ReportLine.GRANTED to "Sensitive permissions granted",
                ReportLine.ACTIVE to "Access that is on",
                ReportLine.LEVEL to "Level",
                ReportLine.REASONS to "Reasons",
                ReportLine.LIST to "List data: %1\$s, CC BY 4.0, modified by EgtKorin.",
                ReportLine.PHONE to "Phone",
                ReportLine.SHARE_WARNING to
                    "Share it only with whoever is helping you. Publishing it may put you at risk or cause you legal " +
                    "problems.",
                ReportLine.NOT_READ to "could not be read",
            ),
        )
}
