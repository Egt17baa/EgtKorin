// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Plan 5c Task 20 against the real engine (the host build of `libkorin_jni.so`, as KorinNativeHostTest): the
 * configuration [LinkChecker] builds from the shipped `data/` files is accepted by `nativeCheckOpen` (review of
 * Task 10, M8: a never-block name the engine does not see as normalised would fail every open), and a check with no
 * lists is never «Sin coincidencias».
 */
class LinkCheckerHostTest {
    @get:Rule val tmp = TemporaryFolder()

    @Before
    fun libraryLoads() {
        loadHostEngine()
    }

    private fun checker(
        active: ActiveLists? = null,
        allowed: List<UserException> = emptyList(),
    ) = LinkChecker(KorinNative, { active }, { allowed }, ShippedAssets, System::currentTimeMillis)

    @Test
    fun shipped_never_block_brands_and_params_open_a_real_context() {
        val allowed = listOf(UserException("ejemplo.es", setOf(FilterCategory.PHISHING)), UserException("otro.test"))
        val result = runBlocking { checker(allowed = allowed).checkText("mira https://tienda.example/a?utm_source=x") }
        assertTrue("$result", result is CheckResult.Done)
        val outcome = (result as CheckResult.Done).outcome
        // No list given: every slot is missing, never «Sin coincidencias»; the brands asset was read.
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        val all = outcome.issues + outcome.links.flatMap { it.issues }
        assertTrue(all.toString(), "list_missing:phishing" in all)
        assertFalse(all.toString(), "list_missing:brands" in all || "list_unreadable:brands" in all)
        assertFalse(all.toString(), CheckReportParser.REPORT_UNREADABLE in all)
    }

    @Test
    fun unreadable_list_paths_are_never_no_match() {
        val gone = ActiveLists(0, LIST_KINDS.associateWith { File("/nonexistent/$it.kfl") })
        val outcome = (runBlocking { checker(gone).checkText("https://ejemplo.test/") } as CheckResult.Done).outcome
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        val issues = outcome.links.single().issues
        assertTrue(issues.toString(), "list_unreadable:phishing" in issues)
    }

    @Test
    fun a_real_qr_check_hides_the_wifi_password() {
        val result = runBlocking { checker().checkQr("WIFI:S:Casa;T:WPA;P:Secreto-123;;") }
        val outcome = (result as CheckResult.Done).outcome
        assertEquals("wifi", outcome.qr?.kind)
        assertFalse(outcome.toString().contains("Secreto-123"))
    }

    /**
     * What a browser reads as one host is one card: a name with an escape is read whole, and one nobody can read says
     * so, with «Peligro» if a list names what can be read of it. No card is about a piece of it, neither «Sin
     * coincidencias» nor a «Dominio real» nobody wrote.
     */
    @Test
    fun a_name_with_an_escape_is_one_card_and_never_a_clean_piece() {
        val read = CheckHeading.DANGER to "phish.test"
        val danger = CheckHeading.DANGER to null
        val unchecked = CheckHeading.UNCHECKED to null
        val cards =
            mapOf(
                "%70hish.test/acceso" to read,
                "https://%70hish.test/acceso" to read,
                "https://exa%20mple.test/" to unchecked,
                "https://exa%20mple.phish.test/acceso" to danger,
                "https://exa%20mple.%70hish.test/acceso" to danger,
                "https://exa%20mple.phish%2Etest/acceso" to danger,
                "https://www.banco.com%20x.%70hish.test/acceso" to danger,
                "exa%20mple.%70hish.test/acceso" to danger,
                "http://[::01.2.3.4]/" to unchecked,
                "http://[::ffff:01.2.3.4]/x" to unchecked,
                "https://banco.test@[::01.2.3.4]/x" to unchecked,
            )
        val lists = smallLists(tmp, PHISHING_KFL)
        for ((text, card) in cards) {
            for (qr in listOf(false, true)) {
                val result = runBlocking { checker(lists).run { if (qr) checkQr(text) else checkText(text) } }
                val outcome = (result as CheckResult.Done).outcome
                val shown = outcome.links.map { outcome.headingOf(it) to it.registrable }
                assertEquals("$text (QR: $qr)", listOf(card), shown)
                assertEquals("$text (QR: $qr)", card.first, outcome.heading())
                assertEquals("$text (QR: $qr)", card != read, "unparsable" in outcome.links.single().issues)
            }
        }
    }

    /** The reports that `HostCorpusTest` judges for the links with a space in the name are the engine's own. */
    @Test
    fun the_reports_of_the_links_with_a_space_are_the_real_ones() {
        val lists = smallLists(tmp, PHISHING_KFL)

        fun outcomeOf(
            link: String,
            active: ActiveLists?,
        ) = (runBlocking { checker(active).checkText(link) } as CheckResult.Done).outcome
        for (link in AppAnswer.SPACED_LINKS) {
            // As `HostParityTest` does: its class by the engine with no lists, and what is told by the app with them.
            val read = outcomeOf(link, null).links
            val first = read.firstOrNull()
            val hosts = read.mapNotNull { it.hostAscii }
            val chromium = "exa%20mple.test"
            val issues = first?.issues.orEmpty()
            val parity = HostParity.of(link, read.size, first?.text, first?.hostAscii, hosts, issues, chromium)
            val outcome = outcomeOf(link, lists)
            val cards = outcome.links.map { AppAnswer.Card(it.hostAscii, outcome.headingOf(it)) }
            assertEquals(link, SPACED_REPORTS[link], RealReport(parity, outcome.heading(), cards))
        }
    }

    private companion object {
        val LIST_KINDS = listOf("phishing", "malware", "shorteners", "hosting", "psl")

        /** KFL2 (docs/formats.md) of `||phish.test^`, `||sub.listado.test^` and `exacto.test`, with the key `07…07`. */
        const val PHISHING_KFL =
            "4b464c320200000003000000070707070707070707070707070707070300000000000000" +
                "c4d9c7af5477ab2a1dca3668252cf9c85f97ef6b0703bbfc"
    }
}

/** Loads the host build of the engine. It never skips, as KorinNativeHostTest: Gradle builds it (buildHostKorinJni). */
internal fun loadHostEngine() {
    val dir = System.getProperty("korin.jni.libdir").orEmpty()
    assertTrue("host libkorin_jni.so not built", dir.isNotEmpty() && File(dir, "libkorin_jni.so").isFile)
    assertTrue(NativeLoader().ensureLoaded().isSuccess)
}

/** The shipped files, read from the repository (Gradle runs unit tests in android/app). */
internal object ShippedAssets : CheckerAssets {
    private fun data(name: String) = File("../../data/$name").readText()

    override fun neverBlock(): String = data("never-block.txt")

    override fun brands(): String = data("marcas.json")

    override fun params(): String = data("parametros-de-rastreo.txt")
}

/** Current lists of every kind, in [tmp]: the KFL2 [phishing] (in hexadecimal), and the others are empty. */
internal fun smallLists(
    tmp: TemporaryFolder,
    phishing: String,
): ActiveLists {
    fun file(
        kind: String,
        bytes: ByteArray,
    ) = kind to tmp.newFile(kind).apply { writeBytes(bytes) }

    val files =
        mapOf(
            file("phishing", phishing.hexToByteArray()),
            file("malware", EMPTY_KFL.hexToByteArray()),
            file("shorteners", EMPTY_KFL.hexToByteArray()),
            file("hosting", EMPTY_KFL.hexToByteArray()),
            file("psl", "KPS1\ncom\nes\ntest\n".toByteArray()),
        )
    return ActiveLists(System.currentTimeMillis() / MS_PER_S, files, files.keys, emptySet(), incomplete = emptySet())
}

private const val MS_PER_S = 1_000L

/** A KFL2 (docs/formats.md) with no entry. */
private const val EMPTY_KFL = "4b464c320200000000000000070707070707070707070707070707070000000000000000"
