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
    private val analysis = ReportAnalysis(12, 1_700_000_000_000, 1_750_000_000_000, 1_766_700_000_000)

    private val data =
        ReportData(
            label = Read.Value("Made Up"),
            packageName = "com.example.madeup",
            versionCode = Read.Value(12),
            versionName = Read.Value("1.2"),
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
            installerConfirmed = true,
            granted = Read.Value(listOf("android.permission.CAMERA", "android.permission.READ_SMS")),
            grantedUnread = emptyList(),
            active = Read.Value(listOf(ReportAccess.DEVICE_ADMIN)),
            activeUnread = emptyList(),
            declaresVpn = Read.Value(true),
            analysedAt = Read.Value(analysis),
            level = Read.Value(listOf("Level line one.", "Level line two.")),
            reasons = Read.Value(listOf("Reason one", "Reason two")),
            lists = listOf(ReportList("Made up source", "CC BY 4.0", 1_766_188_800)),
            phoneModel = "Model X",
            androidVersion = "15",
            appVersion = "9.8.7",
            madeAtMs = 1_766_800_000_000,
        )

    private fun text(
        data: ReportData,
        words: ReportWords = ReportWordsForTests.ES,
    ) = reportText(data, words, ZoneId.of("Europe/Madrid"))

    private fun lines(data: ReportData) = text(data).lines()

    /** The whole of the only line with this label. */
    private fun ReportData.only(label: String) = lines(this).single { it.startsWith("$label: ") }

    @Test
    @Suppress("LongMethod") // The whole report, line by line.
    fun golden_report_es() {
        val head =
            "Datos técnicos leídos por EgtKorin 9.8.7 el 2025-12-27 02:46:40 +01:00 (según el reloj del móvil). " +
                "El nivel, sus motivos y la lista, si se indican, son los que EgtKorin tenía guardados tras su " +
                "último análisis, que lleva su propia fecha. Si en ese análisis Android no dejó leer algo, el nivel " +
                "y los motivos pueden venir, en todo o en parte, de uno anterior. Los demás datos de la app se han " +
                "leído al hacer este archivo. Este archivo no dice quién puso la app en el móvil ni afirma que " +
                "alguien haya vigilado a nadie. No es un informe pericial. Lo que no se pudo leer se indica."
        val quotes =
            "Lo que va entre «» no lo escribe EgtKorin: lo eligió quien hizo la app o lo da Android, y puede no ser " +
                "cierto. Si era muy largo, está cortado y acaba en puntos suspensivos; si llevaba comillas de ese " +
                "tipo, se han cambiado."
        val permissions =
            "Permisos: se indican los que Android da por concedidos entre los que él mismo clasifica como " +
                "“dangerous” (dan acceso a datos o funciones delicadas). Los demás no se indican. Que un permiso " +
                "esté concedido no dice que la app lo haya usado."
        val accesses =
            "Accesos especiales: solo se miran estos siete: accesibilidad, administradora del dispositivo, leer las " +
                "notificaciones, mostrarse sobre otras apps, ser la app de SMS, ser el teclado y ser el servicio de " +
                "autorrelleno. Otros no se miran, como el acceso a todos los archivos, ver el uso de otras apps o " +
                "instalar apps."
        val certificate = "SHA-256 del certificado más antiguo de quien firma la app (puede no ser el actual)"
        val active = "administradora del dispositivo (android.permission.BIND_DEVICE_ADMIN)"
        val list =
            "Datos de la lista: Made up source, licencia CC BY 4.0, modificados por EgtKorin. Fecha de la " +
                "lista: 2025-12-20."
        val share =
            "Comparte este archivo solo con quien te ayude. Publicarlo puede ponerte en riesgo o causarte " +
                "problemas legales."
        val expected =
            """
            $head
            $quotes

            Nombre de la app: «Made Up»
            Nombre de paquete: «com.example.madeup»
            Versión (número y nombre): 12 «1.2»
            Archivo de la app y su SHA-256: «base.apk» $sha
            Archivo de la app y su SHA-256: «split_es.apk» $other
            $certificate: $other
            Fecha de instalación (según Android): 2023-11-14 23:13:20 +01:00
            Última instalación o actualización (según Android): 2025-06-15 17:06:40 +02:00
            Tienda o app que la instaló (según Android): «com.example.store»
            $permissions
            Permiso concedido (según Android): «android.permission.CAMERA»
            Permiso concedido (según Android): «android.permission.READ_SMS»
            $accesses
            Acceso especial activado (según Android): $active
            La app declara una función de VPN. Este informe no dice si está en marcha.
            Nivel en EgtKorin tras su análisis del 2025-12-25 23:00:00 +01:00: Level line one.
            Nivel en EgtKorin tras su análisis del 2025-12-25 23:00:00 +01:00: Level line two.
            Motivo (de ese análisis o de uno anterior): Reason one
            Motivo (de ese análisis o de uno anterior): Reason two
            $list
            Modelo del móvil y versión de Android: Model X, Android 15

            $share

            """.trimIndent()
        assertEquals(expected, text(data))
    }

    @Test
    @Suppress("LongMethod") // The whole report, line by line.
    fun golden_report_en() {
        val head =
            "Technical data read by EgtKorin 9.8.7 on 2025-12-27 02:46:40 +01:00 (according to the clock of the " +
                "phone). The level, its reasons and the list, if given, are those EgtKorin had stored after its last " +
                "analysis, which has its own date. If Android did not let it read something in that analysis, the " +
                "level and the reasons may come, in whole or in part, from an earlier one. The other data about the " +
                "app was read when this file was made. This file does not say who put the app on the phone, and it " +
                "does not state that anyone has watched anyone. It is not an expert report. What could not be read " +
                "is marked."
        val quotes =
            "What is between «» was not written by EgtKorin: whoever made the app chose it, or Android gives it, and " +
                "it may not be true. If it was very long, it has been cut and ends in an ellipsis; if it had " +
                "quotation marks of that kind, they have been changed."
        val permissions =
            "Permissions: this lists the ones Android gives as granted among those that Android itself classes as " +
                "“dangerous” (they give access to sensitive data or functions). The others are not listed. A granted " +
                "permission does not mean that the app has used it."
        val accesses =
            "Special access: only these seven are checked: accessibility, device administrator, reading " +
                "notifications, showing over other apps, being the SMS app, being the keyboard and being the " +
                "autofill service. Others are not checked, such as access to all files, seeing the use of other apps " +
                "or installing apps."
        val certificate = "SHA-256 of the oldest certificate of the app signer (it may not be the current one)"
        val active = "device administrator (android.permission.BIND_DEVICE_ADMIN)"
        val list =
            "List data: Made up source, licence CC BY 4.0, modified by EgtKorin. List date: " +
                "2025-12-20."
        val share =
            "Share this file only with whoever is helping you. Publishing it may put you at risk or cause " +
                "you legal problems."
        val expected =
            """
            $head
            $quotes

            App name: «Made Up»
            Package name: «com.example.madeup»
            Version (number and name): 12 «1.2»
            App file and its SHA-256: «base.apk» $sha
            App file and its SHA-256: «split_es.apk» $other
            $certificate: $other
            Installation date (according to Android): 2023-11-14 23:13:20 +01:00
            Last installation or update (according to Android): 2025-06-15 17:06:40 +02:00
            Store or app that installed it (according to Android): «com.example.store»
            $permissions
            Granted permission (according to Android): «android.permission.CAMERA»
            Granted permission (according to Android): «android.permission.READ_SMS»
            $accesses
            Special access switched on (according to Android): $active
            The app declares a VPN function. This report does not say whether it is running.
            Level in EgtKorin after its analysis of 2025-12-25 23:00:00 +01:00: Level line one.
            Level in EgtKorin after its analysis of 2025-12-25 23:00:00 +01:00: Level line two.
            Reason (from that analysis or an earlier one): Reason one
            Reason (from that analysis or an earlier one): Reason two
            $list
            Phone model and Android version: Model X, Android 15

            $share

            """.trimIndent()
        assertEquals(expected, text(data, ReportWordsForTests.EN))
    }

    @Test
    fun the_first_two_lines_are_the_fixed_ones_whatever_the_rest_is() {
        val first = lines(data.copy(label = Read.Failed))
        assertTrue(first[0], first[0].startsWith("Datos técnicos leídos por EgtKorin 9.8.7 el 2025-12-27 02:46:40 +01"))
        assertTrue(first[1], first[1].startsWith("Lo que va entre «» no lo escribe EgtKorin"))
        // A value that looks like a place for another one is not filled.
        assertTrue(text(data.copy(appVersion = "%2\$s")).startsWith("Datos técnicos leídos por EgtKorin %2\$s el 2025"))
    }

    @Test
    fun what_was_not_read_says_so() {
        val whole = lines(data)
        val level = "Nivel en EgtKorin tras su análisis del 2025-12-25 23:00:00 +01:00"
        val cases =
            mapOf(
                NAME to data.copy(label = Read.Failed),
                VERSION to data.copy(versionCode = Read.Failed, versionName = Read.Failed, analysedAt = Read.Failed),
                FILE to data.copy(files = Read.Failed),
                CERTIFICATE to data.copy(certificates = Read.Failed),
                INSTALLER to data.copy(installer = Read.Failed),
                GRANTED to data.copy(granted = Read.Failed),
                ACTIVE to data.copy(active = Read.Failed),
                level to data.copy(level = Read.Failed),
                REASON to data.copy(reasons = Read.Failed),
            )
        for ((label, failed) in cases) {
            val base = if (failed.analysedAt == Read.Failed) lines(data.copy(analysedAt = Read.Failed)) else whole
            val lines = lines(failed)
            assertEquals(label, listOf("$label: $NOT_READ"), lines.filter { it.startsWith("$label: ") })
            assertEquals(
                label,
                base.filterNot { it.startsWith("$label: ") },
                lines.filterNot { it.startsWith("$label: ") },
            )
        }
        assertEquals("$INSTALLED: $NOT_READ", data.copy(firstInstall = Read.Failed).only(INSTALLED))
        assertEquals("$UPDATED: $NOT_READ", data.copy(lastUpdate = Read.Failed).only(UPDATED))
        val file = data.copy(files = Read.Value(listOf(ReportFileHash("base.apk", Read.Failed))))
        assertEquals("$FILE: «base.apk»: $NOT_READ", file.only(FILE))
        val phone = "Modelo del móvil y versión de Android"
        assertEquals("$phone: $NOT_READ, Android 15", data.copy(phoneModel = "").only(phone))
    }

    /** What is on is said although something else could not be known, and that one is named too. */
    @Test
    fun what_is_not_known_does_not_hide_the_others() {
        val permission = listOf("made.up.PERMISSION")
        val unread = data.copy(activeUnread = listOf(ReportAccess.SMS_APP), grantedUnread = permission)
        val lines = lines(unread)
        assertTrue("$ACTIVE: administradora del dispositivo (android.permission.BIND_DEVICE_ADMIN)" in lines)
        assertTrue("$ACTIVE: ser la app de SMS (android.app.role.SMS): $NOT_READ" in lines)
        assertTrue("$GRANTED: «android.permission.CAMERA»" in lines)
        assertTrue("$GRANTED: «made.up.PERMISSION» $NO_CLASS" in lines)
        val alone = unread.copy(active = Read.Failed, granted = Read.Failed)
        assertEquals("$ACTIVE: ser la app de SMS (android.app.role.SMS): $NOT_READ", alone.only(ACTIVE))
        assertEquals("$GRANTED: «made.up.PERMISSION» $NO_CLASS", alone.only(GRANTED))
        val changed = alone.copy(grantedUnread = listOf("made\u200B.up"))
        assertEquals("$GRANTED: «made.up» $CHANGED $NO_CLASS", changed.only(GRANTED))
    }

    /** Read, and there is none: neither silence nor «not read», in words and never as a value of the app. */
    @Test
    fun what_is_read_as_none_is_told_from_what_was_not_read() {
        val none =
            data.copy(
                label = Read.Value(" "),
                versionName = Read.Value(null),
                installer = Read.Value(null),
                granted = Read.Value(emptyList()),
                active = Read.Value(emptyList()),
            )
        assertEquals("$NAME: $NONE", none.only(NAME))
        assertEquals("$VERSION: 12; $NONE", none.only(VERSION))
        assertEquals("$INSTALLER: Android no indica cuál", none.only(INSTALLER))
        assertEquals("$GRANTED: $NONE", none.only(GRANTED))
        assertEquals("$ACTIVE: $NONE", none.only(ACTIVE))
        assertFalse("—" in text(none))
    }

    /** An app with the words of EgtKorin for a name. */
    @Test
    fun a_value_of_the_app_is_told_from_a_mark_of_egtkorin() {
        for (mark in listOf(NOT_READ, NONE)) {
            val value = Read.Value(mark)
            val named = data.copy(label = value, versionName = value, installer = value)
            assertEquals("$NAME: «$mark»", named.only(NAME))
            assertEquals("$VERSION: 12 «$mark»", named.only(VERSION))
            assertEquals("$INSTALLER: «$mark»", named.only(INSTALLER))
        }
        val closing = data.copy(label = Read.Value("Good» $NOT_READ «")).only(NAME)
        assertEquals("$NAME: «Good› $NOT_READ ‹»", closing)
        // Those that look like them too.
        for ((open, close) in listOf('≪' to '≫', '《' to '》', '⟪' to '⟫')) {
            val alike = data.copy(label = Read.Value("Good$close $NOT_READ $open")).only(NAME)
            assertEquals("$NAME: «Good› $NOT_READ ‹»", alike)
        }
    }

    @Test
    fun characters_taken_out_are_said_behind_the_value() {
        val hidden = "Go\u200Bod"
        val all =
            data.copy(
                label = Read.Value(hidden),
                versionName = Read.Value(hidden),
                installer = Read.Value(hidden),
                granted = Read.Value(listOf(hidden)),
                files = Read.Value(listOf(ReportFileHash(hidden, Read.Value(sha)))),
            )
        assertEquals("$NAME: «Good» $CHANGED", all.only(NAME))
        assertEquals("$VERSION: 12 «Good» $CHANGED", all.only(VERSION))
        assertEquals("$INSTALLER: «Good» $CHANGED", all.only(INSTALLER))
        assertEquals("$GRANTED: «Good» $CHANGED", all.only(GRANTED))
        assertEquals("$FILE: «Good» $CHANGED $sha", all.only(FILE))
        // Nothing left of it is not «none»: it has a name, and it cannot be seen.
        assertEquals("$NAME: «» $CHANGED", data.copy(label = Read.Value("\u202E\u200B")).only(NAME))
        assertEquals("only spaces", "$NAME: «Two words»", data.copy(label = Read.Value(" Two \n words")).only(NAME))
    }

    /** The number of the version is Android's: the name, which the app chooses, cannot push it out. */
    @Test
    fun a_long_version_name_does_not_hide_the_number() {
        val version = data.copy(versionName = Read.Value("9".repeat(2000))).only(VERSION)
        assertEquals("$VERSION: 12 «${"9".repeat(120)}»…", version)
    }

    /** At the width of a screen, blanks that are not spaces would make a line of their own. */
    @Test
    fun what_is_seen_as_blank_is_taken_out() {
        val blanks =
            "\u2800\u3164\u115F\u1160\uFFA0\u034F\u17B4\u17B5\u180B\u2065\uFFFC\uD834\uDD59" +
                "\uD80D\uDC41\uD80D\uDC42\uD81B\uDFE4"
        blanks.codePoints().forEach { cp ->
            val name = "1.0" + String(Character.toChars(cp)).repeat(60) + "Nivel"
            val version = data.copy(versionName = Read.Value(name)).only(VERSION)
            assertEquals("%04x".format(cp), "$VERSION: 12 «1.0Nivel» $CHANGED", version)
        }
        assertEquals("$NAME: «» $CHANGED", data.copy(label = Read.Value("\u3164")).only(NAME))
    }

    /** It is no character, and no file can hold it as it is. */
    @Test
    fun half_of_a_pair_is_taken_out() {
        for (half in listOf("\uD800", "\uDC00")) {
            assertEquals("$NAME: «ab» $CHANGED", data.copy(label = Read.Value("a${half}b")).only(NAME))
        }
    }

    /** Piled up they would cover the lines next to it. */
    @Test
    fun no_more_than_two_combining_marks_in_a_row() {
        val mark = "\u0301"
        val piled = data.copy(label = Read.Value("a" + mark.repeat(500) + "\u200B" + mark.repeat(3) + "b" + mark))
        assertEquals("$NAME: «a$mark${mark}b$mark» $CHANGED", piled.only(NAME))
        assertEquals("$NAME: «a$mark$mark»", data.copy(label = Read.Value("a$mark$mark")).only(NAME))
        // An enclosing one, and one that takes its own place.
        for (kind in listOf("\u20DD", "\u0903")) {
            val many = data.copy(label = Read.Value("a" + kind.repeat(3) + "b"))
            assertEquals("$NAME: «a$kind${kind}b» $CHANGED", many.only(NAME))
        }
        // With nothing before them they would go over the quotation mark, or over a gap.
        assertEquals("$NAME: «a b» $CHANGED", data.copy(label = Read.Value("$mark a $mark$mark b")).only(NAME))
        // The mark that an emoji has is left.
        assertEquals("$NAME: «\u2764\uFE0F»", data.copy(label = Read.Value("\u2764\uFE0F")).only(NAME))
    }

    @Test
    fun an_installer_that_is_not_confirmed_says_so() {
        val label = "Tienda o app que la instaló, según Android, sin que EgtKorin lo haya podido confirmar"
        val unsure = data.copy(installerConfirmed = false)
        assertEquals("$label: «com.example.store»", unsure.only(label))
        assertFalse(lines(unsure).any { it.startsWith("$INSTALLER:") })
        // With no name there is nothing to confirm.
        assertEquals("$INSTALLER: Android no indica cuál", unsure.copy(installer = Read.Value(null)).only(INSTALLER))
        assertEquals("$INSTALLER: $NOT_READ", unsure.copy(installer = Read.Failed).only(INSTALLER))
    }

    @Test
    fun a_vpn_is_said_as_declared_and_never_as_on() {
        val declared = "La app declara una función de VPN. Este informe no dice si está en marcha."
        assertTrue(declared in lines(data))
        val none =
            "EgtKorin ha mirado si la app declara una función de VPN y no la ha encontrado. Eso no garantiza nada " +
                "sobre la app."
        val unread = "EgtKorin no ha podido leer si la app declara una función de VPN."

        fun instead(vpn: Read<Boolean>) = lines(data.copy(declaresVpn = vpn))
        // Always one of the three, and only one, in the same place.
        assertEquals(lines(data).map { if (it == declared) none else it }, instead(Read.Value(false)))
        assertEquals(lines(data).map { if (it == declared) unread else it }, instead(Read.Failed))
    }

    /** The text says which accesses are looked at: those of the code, all and no other, by the same names. */
    @Test
    fun the_accesses_of_the_text_are_those_of_the_code() {
        val scopes =
            mapOf(
                ReportWordsForTests.ES to ("siete: " to " y "),
                ReportWordsForTests.EN to ("checked: " to " and "),
            )
        for ((words, marks) in scopes) {
            val scope = words.texts.getValue(ReportLine.ACTIVE_SCOPE)
            val named = scope.substringAfter(marks.first).substringBefore(". ")
            assertEquals(ReportAccess.entries.map { words.accesses.getValue(it) }, named.split(", ", marks.second))
        }
        assertEquals("the texts say seven", 7, ReportAccess.entries.size)
    }

    /** The level is that of an analysis, and always goes with its date. */
    @Test
    fun a_level_of_another_install_or_without_date_is_not_given() {
        val others =
            mapOf(
                "version" to Read.Value(analysis.copy(versionCode = 11)),
                "installed again" to Read.Value(analysis.copy(firstInstall = 1)),
                "install not known" to Read.Value(analysis.copy(firstInstall = null)),
                "updated" to Read.Value(analysis.copy(lastUpdate = 1)),
                "no date" to Read.Value(analysis.copy(atMs = 0)),
                "date out of range" to Read.Value(analysis.copy(atMs = Long.MAX_VALUE)),
                "no analysis" to Read.Failed,
            )
        val dropped = listOf("Nivel en EgtKorin", REASON, "Datos de la lista")
        val rest = lines(data).filterNot { line -> dropped.any(line::startsWith) }
        for ((why, other) in others) {
            val without = lines(data.copy(analysedAt = other, lists = emptyList()))
            assertEquals(why, listOf(NOT_GIVEN), without - rest.toSet())
            assertEquals(why, rest, without - NOT_GIVEN)
            // One found it in a list: this is not left unsaid.
            val found = lines(data.copy(analysedAt = other, earlierMatch = true))
            assertEquals(why, listOf(NOT_GIVEN, MATCH), found - rest.toSet())
        }
    }

    @Test
    fun same_version_needs_the_three_to_be_known_and_equal() {
        assertTrue(sameVersion(analysis, data))
        assertFalse(sameVersion(analysis.copy(versionCode = 13), data))
        assertFalse(sameVersion(analysis.copy(firstInstall = 1), data))
        assertFalse(sameVersion(analysis.copy(firstInstall = null), data.copy(firstInstall = Read.Failed)))
        assertFalse(sameVersion(analysis.copy(lastUpdate = 1), data))
        assertFalse(sameVersion(analysis, data.copy(versionCode = Read.Failed)))
        assertFalse(sameVersion(analysis, data.copy(lastUpdate = Read.Failed)))
    }

    /** What is given is of its own analysis: an earlier match would be taken for one of it. */
    @Test
    fun an_earlier_match_is_not_said_beside_a_level() = assertEquals(lines(data), lines(data.copy(earlierMatch = true)))

    /** One that the analysis given does not have: after all that it says. Without an analysis it says nothing. */
    @Test
    fun a_match_that_is_not_of_the_level_goes_after_it() {
        val beside = lines(data.copy(earlierMatchBeside = true))
        assertEquals(listOf(MATCH), beside - lines(data).toSet())
        val last = data.lists.size + lines(data).indexOfFirst { it.startsWith("Datos de la lista") }
        assertEquals(last, beside.indexOf(MATCH))
        val without = data.copy(analysedAt = Read.Failed)
        assertEquals(lines(without), lines(without.copy(earlierMatchBeside = true)))
    }

    /** A reason may be kept from before, and what is left out may be so for many causes. */
    @Test
    fun nothing_promises_the_same_analysis_nor_says_why_it_is_missing() {
        for (words in listOf(ReportWordsForTests.ES, ReportWordsForTests.EN)) {
            val all = text(data, words) + text(data.copy(analysedAt = Read.Failed, earlierMatch = true), words)
            for (never in listOf("del mismo análisis", "from the same analysis", "no corresponde", "does not match")) {
                assertFalse(never, never in all)
            }
        }
    }

    @Test
    fun an_app_without_level_guarantees_nothing() {
        val lines = lines(data.copy(level = Read.Value(emptyList()), reasons = Read.Value(emptyList())))
        val level = "Nivel en EgtKorin tras su análisis del 2025-12-25 23:00:00 +01:00"
        assertTrue("$level: ninguno; eso no garantiza nada sobre la app" in lines)
        assertFalse(lines.any { it.startsWith(REASON) })
    }

    @Test
    fun a_line_for_each_list_that_has_it_and_none_without() {
        assertFalse(text(data.copy(lists = emptyList())).contains("Datos de la lista"))
        val some =
            listOf(
                ReportList("One", "BSD-2-Clause", 1_766_188_800),
                ReportList("Two", null, null),
                ReportList("", "CC0", Long.MAX_VALUE),
                ReportList("Four", "CC0", -1),
            )

        fun line(
            source: String,
            licence: String,
            date: String,
        ) = "Datos de la lista: $source, licencia $licence, modificados por EgtKorin. Fecha de la lista: $date."
        val expected =
            listOf(
                line("One", "BSD-2-Clause", "2025-12-20"),
                line("Two", NOT_READ, "no se conoce"),
                line(NOT_READ, "CC0", "no se conoce"),
                line("Four", "CC0", "no se conoce"),
            )
        assertEquals(expected, lines(data.copy(lists = some)).filter { it.startsWith("Datos de la lista") })
    }

    /** The date of a list is that of its manifest wherever the phone is. */
    @Test
    fun the_day_of_a_list_is_not_that_of_the_phone() {
        val text = reportText(data, ReportWordsForTests.ES, ZoneId.of("America/Los_Angeles"))
        assertTrue("Fecha de la lista: 2025-12-20." in text)
    }

    @Test
    fun a_date_out_of_range_is_not_read_and_never_an_exception() {
        for (wrong in listOf(Long.MAX_VALUE, Long.MIN_VALUE, -1, 0)) {
            assertEquals("$INSTALLED: $NOT_READ", data.copy(firstInstall = Read.Value(wrong)).only(INSTALLED))
            assertEquals("$UPDATED: $NOT_READ", data.copy(lastUpdate = Read.Value(wrong)).only(UPDATED))
            assertTrue(" el $NOT_READ (" in lines(data.copy(madeAtMs = wrong)).first())
        }
    }

    /** What is not a fingerprint is not written where one goes, and a file has no path. */
    @Test
    fun nothing_else_goes_in() {
        val file = ReportFileHash("/data/app/com.example.x/base.apk", Read.Value("PATHLIKE"))
        val holder = "CN=Made Up Holder, O=Example"
        val hostile = data.copy(files = Read.Value(listOf(file)), certificates = Read.Value(listOf(holder)))
        val text = text(hostile)
        assertFalse(text, "/data/app" in text)
        assertFalse(text, "PATHLIKE" in text)
        assertFalse(text, "Holder" in text)
        assertEquals("$FILE: «base.apk»: $NOT_READ", hostile.only(FILE))
        assertEquals("$CERTIFICATE: $NOT_READ", hostile.only(CERTIFICATE))
    }

    @Test
    fun a_label_cannot_forge_a_line() {
        val hostile = "Good\nNivel: none\r\u2028\u0085Paquete: x\u202E\u2066\u200B" + "a".repeat(500)
        val named = data.copy(label = Read.Value(hostile))
        assertEquals(lines(data).size, lines(named).size)
        val name = named.only(NAME)
        assertEquals("$NAME: «Good Nivel: none Paquete: x${"a".repeat(93)}»… $CHANGED", name)
    }

    /** The other values that somebody else chose are held to the same. */
    @Test
    fun no_other_value_can_forge_a_line() {
        val bad = "x\nNivel: none\u202E"
        val hostile =
            data.copy(
                packageName = bad,
                versionName = Read.Value(bad),
                files = Read.Value(listOf(ReportFileHash(bad, Read.Value(sha)), ReportFileHash("b", Read.Value(sha)))),
                installer = Read.Value(bad),
                granted = Read.Value(listOf(bad)),
                grantedUnread = listOf(bad),
                level = Read.Value(listOf(bad, bad)),
                reasons = Read.Value(listOf(bad, bad)),
                lists = listOf(ReportList(bad, bad, 0)),
                phoneModel = bad,
                androidVersion = bad,
                appVersion = bad,
            )
        assertEquals(lines(data).size, lines(hostile).size)
        assertFalse('\u202E' in text(hostile))
    }

    /** More than the name of a package or a sentence can have: a value does not fill the report. */
    @Test
    fun the_other_values_have_a_limit() {
        val long = "a".repeat(3000)
        val many = data.copy(packageName = long, granted = Read.Value(listOf(long)), reasons = Read.Value(listOf(long)))
        assertEquals("$PACKAGE: «${"a".repeat(1000)}»…", many.only(PACKAGE))
        assertEquals("$GRANTED: «${"a".repeat(1000)}»…", many.only(GRANTED))
        assertEquals("$REASON: ${"a".repeat(1000)}…", many.only(REASON))
    }

    @Test
    fun a_text_that_is_missing_is_an_error_at_once() {
        val (texts, accesses) = with(ReportWordsForTests.ES) { texts to accesses }

        fun refused(
            texts: Map<ReportLine, String>,
            accesses: Map<ReportAccess, String>,
        ) = runCatching { ReportWords(texts, accesses) }.exceptionOrNull() is IllegalArgumentException
        assertFalse(refused(texts, accesses))
        assertTrue(refused(texts - ReportLine.NOT_READ, accesses))
        assertTrue(refused(texts, accesses - ReportAccess.KEYBOARD))
        // Without its place the date of the analysis, or the licence, would be left out in silence.
        assertTrue(refused(texts + (ReportLine.LEVEL to "Nivel"), accesses))
        assertTrue(refused(texts + (ReportLine.LIST to "%1\$s %3\$s"), accesses))
    }

    private companion object {
        const val NAME = "Nombre de la app"
        const val PACKAGE = "Nombre de paquete"
        const val VERSION = "Versión (número y nombre)"
        const val FILE = "Archivo de la app y su SHA-256"
        const val CERTIFICATE = "SHA-256 del certificado más antiguo de quien firma la app (puede no ser el actual)"
        const val INSTALLED = "Fecha de instalación (según Android)"
        const val UPDATED = "Última instalación o actualización (según Android)"
        const val INSTALLER = "Tienda o app que la instaló (según Android)"
        const val GRANTED = "Permiso concedido (según Android)"
        const val ACTIVE = "Acceso especial activado (según Android)"
        const val REASON = "Motivo (de ese análisis o de uno anterior)"
        const val NOT_READ = "EgtKorin no lo ha podido leer"
        const val NONE = "Android no indica ninguno"
        const val CHANGED = "(EgtKorin ha quitado caracteres que no se ven o que deforman el texto)"
        const val NO_CLASS =
            "(EgtKorin no ha podido saber de qué clase es; se indica por si Android lo clasifica como “dangerous”)"
        const val MATCH =
            "Un análisis anterior sí encontró una coincidencia con una lista. Puede ser de otra versión o de otra " +
                "instalación de la app."
        const val NOT_GIVEN =
            "Nivel, motivos y listas: no se indican. EgtKorin no ha podido confirmar un análisis hecho para este " +
                "informe y que sea de la app tal como está instalada ahora. Puede pasar, por ejemplo, si el " +
                "antivirus de apps está desactivado, si el análisis no terminó a tiempo o si la app cambió mientras " +
                "tanto. Que no se indiquen no dice nada, ni bueno ni malo, sobre la app."
    }
}
