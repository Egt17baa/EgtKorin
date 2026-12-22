// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.EngineConfig
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * One check with lists of the published size and half as much again (Plan 5c Task 24 Step 4; director §63.5.3, §64.1,
 * R-130; `scripts/make_big_test_lists.py`): the open, the check and the whole, and the native memory. The median of
 * [CostReport.REPETITIONS] is held to each bound, every value is logged, and a bound passed is never loosened here.
 */
@RunWith(AndroidJUnit4::class)
class CheckCostTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val big = E2eBigLists(File(context.cacheDir, "e2e-big-lists-check"))

    @After
    fun tearDown() = big.delete()

    @Test
    fun open_and_one_check_with_big_lists_are_bounded() {
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        val lists = big.load()
        val assets = ApkCheckerAssets(context.assets::open)
        val neverBlock = EngineConfig.parseNeverBlock(checkNotNull(assets.neverBlock()))
        val now = System.currentTimeMillis()
        val config = CheckConfig.of(lists, emptyList(), neverBlock, assets.brands(), assets.params(), now)
        assertEquals("every list is there", emptyList<String>(), config.missing)
        val bytes = CheckConfig.KINDS.sumOf { lists.files.getValue(it).length() }
        val report = CostReport("CheckCostTest", bytes)
        repeat(CostReport.REPETITIONS) {
            report.peak(NativePeak.of { once(config.json, report) })
        }
        report.logAndAssertMemory()
        report.assertAtMost("open_ms", OPEN_MS)
        report.assertAtMost("check_ms", CHECK_BUDGET_MS)
        report.assertAtMost("total_ms", CHECK_WAIT_MS)
        E2e.log(
            "CheckCostTest passed open_and_one_check_with_big_lists_are_bounded: ${report.summary()} " +
                "(API ${Build.VERSION.SDK_INT})",
        )
    }

    private fun once(
        config: String,
        report: CostReport,
    ) {
        val start = SystemClock.elapsedRealtime()
        val check = KorinNative.nativeCheckOpen(config)
        val opened = SystemClock.elapsedRealtime()
        val answer =
            try {
                KorinNative.nativeCheckText(check, MESSAGE, CHECK_BUDGET_MS)
            } finally {
                report.add("open_ms", opened - start)
                report.add("check_ms", SystemClock.elapsedRealtime() - opened)
                KorinNative.nativeCheckClose(check)
            }
        report.add("total_ms", SystemClock.elapsedRealtime() - start)
        assertFalse("the check ran out of time", "\"time_limit\"" in answer)
        val json = JSONObject(answer)
        assertTrue("a whole check: ${json.getJSONArray("issues")}", json.getBoolean("complete"))
        assertEquals("the big list was read", "danger", json.getString("level"))
    }

    private companion object {
        const val OPEN_MS = 2_000L

        /** One name of the big lists and one that is in none, so every list is searched to the end. */
        const val MESSAGE = "Mira https://d7.big.test/acceso y https://sitio-cualquiera.test/pagina?x=1"
    }
}
