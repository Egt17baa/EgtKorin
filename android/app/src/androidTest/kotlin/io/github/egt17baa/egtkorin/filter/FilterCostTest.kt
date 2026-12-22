// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.os.Build
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.check.CostReport
import io.github.egt17baa.egtkorin.check.E2eBigLists
import io.github.egt17baa.egtkorin.check.NativePeak
import io.github.egt17baa.egtkorin.core.KorinNative
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The filter's load with the ads and trackers lists of the size Plan 5c Task 17 gives them, and larger phishing and
 * malware ones (Task 24 Step 4; director §63.5.3, §64.1): from the start of the engine to its first answer to a query,
 * and the native memory, with the rules of `CheckCostTest`.
 */
@RunWith(AndroidJUnit4::class)
class FilterCostTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val big = E2eBigLists(File(context.cacheDir, "e2e-big-lists-filter"))

    @After
    fun tearDown() = big.delete()

    @Test
    fun filter_load_with_enlarged_ads_and_trackers_is_bounded() {
        // The memory is read before the engine starts: nothing else has loaded the library yet.
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        val lists = big.load()
        val inputs = stubInputs(E2e.stubResolver(), lists)
        val bytes = LOADED.sumOf { lists.files.getValue(it).length() }
        val report = CostReport("FilterCostTest", bytes)
        repeat(CostReport.REPETITIONS) { report.peak(NativePeak.of { once(inputs, report) }) }
        report.logAndAssertMemory()
        report.assertAtMost("first_decide_ms", FIRST_DECIDE_MS)
        E2e.log(
            "FilterCostTest passed filter_load_with_enlarged_ads_and_trackers_is_bounded: ${report.summary()} " +
                "(API ${Build.VERSION.SDK_INT})",
        )
    }

    private fun once(
        inputs: FilterInputs,
        report: CostReport,
    ) {
        FakeTun().use { tun ->
            val client = DnsClient(tun, CLIENT_PORT)
            val start = SystemClock.elapsedRealtime()
            val handle = startEngine(tun, inputs)
            try {
                val answer = client.ask(DnsWire.query(BLOCKED, id = 7), timeoutMs = 2 * FIRST_DECIDE_MS)
                report.add("first_decide_ms", SystemClock.elapsedRealtime() - start)
                assertNotNull("no answer to the first query", answer)
                // The sinkhole's address: decided by the big trackers list, not by the resolver.
                val address = checkNotNull(answer).takeLast(IPV4_BYTES)
                assertEquals("blocked by the list", List(IPV4_BYTES) { 0.toByte() }, address)
            } finally {
                KorinNative.nativeFilterStop(handle)
            }
        }
    }

    private companion object {
        val LOADED = listOf("ads", "trackers", "phishing", "malware")
        const val BLOCKED = "t9.big.test"
        const val FIRST_DECIDE_MS = 5_000L
        const val CLIENT_PORT = 42_200
        const val IPV4_BYTES = 4
    }
}
