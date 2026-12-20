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
import org.junit.Test
import java.io.File

/**
 * Plan 5c Task 20 against the real engine (the host build of `libkorin_jni.so`, as KorinNativeHostTest): the
 * configuration [LinkChecker] builds from the shipped `data/` files is accepted by `nativeCheckOpen` (review of
 * Task 10, M8: a never-block name the engine does not see as normalised would fail every open), and a check with no
 * lists is never «Sin coincidencias».
 */
class LinkCheckerHostTest {
    @Before
    fun libraryLoads() {
        // Never skips, as KorinNativeHostTest: Gradle builds the library (task buildHostKorinJni).
        val dir = System.getProperty("korin.jni.libdir").orEmpty()
        assertTrue("host libkorin_jni.so not built", dir.isNotEmpty() && File(dir, "libkorin_jni.so").isFile)
        assertTrue(NativeLoader().ensureLoaded().isSuccess)
    }

    /** The shipped files, read from the repository (Gradle runs unit tests in android/app). */
    private object ShippedAssets : CheckerAssets {
        private fun data(name: String) = File("../../data/$name").readText()

        override fun neverBlock(): String = data("never-block.txt")

        override fun brands(): String = data("marcas.json")

        override fun params(): String = data("parametros-de-rastreo.txt")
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

    private companion object {
        val LIST_KINDS = listOf("phishing", "malware", "shorteners", "hosting", "psl")
    }
}
