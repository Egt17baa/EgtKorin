// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.os.Build
import android.os.Debug
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.MemorySamples
import org.junit.Assert.assertTrue
import kotlin.concurrent.thread

/**
 * The native memory of one piece of work over its rest (Plan 5c Task 24 Step 4): the process's native heap
 * (`Debug.getNativeHeapAllocatedSize`), sampled every millisecond or so, and the engine's exact peak by its own counter
 * (debug library only), which no short peak escapes.
 */
internal class NativePeak private constructor(
    val sampled: Long,
    val counted: Long,
) {
    val worst: Long get() = maxOf(sampled, counted)

    companion object {
        fun of(work: () -> Unit): NativePeak {
            val rest = MemorySamples.settledNative()
            val base = KorinNative.nativeHeapLiveBytes()
            assertTrue("the debug library counts its heap", base >= 0)
            KorinNative.nativeHeapTakePeakBytes()
            var highest = rest
            var running = true
            val lock = Any()
            val sampler =
                thread(name = "native-peak") {
                    while (synchronized(lock) { running }) {
                        highest = maxOf(highest, Debug.getNativeHeapAllocatedSize())
                        Thread.sleep(1)
                    }
                }
            try {
                work()
            } finally {
                synchronized(lock) { running = false }
                sampler.join()
            }
            return NativePeak(highest - rest, KorinNative.nativeHeapTakePeakBytes() - base)
        }
    }
}

/** The medians of the repetitions of one cost test, each value logged, and the memory rules both tests share. */
internal class CostReport(
    private val test: String,
    private val listBytes: Long,
) {
    private val values = linkedMapOf<String, MutableList<Long>>()

    fun add(
        name: String,
        value: Long,
    ) {
        values.getOrPut(name) { mutableListOf() } += value
    }

    fun median(name: String): Long {
        val sorted = values.getValue(name).sorted()
        return sorted[sorted.size / 2]
    }

    fun peak(peak: NativePeak) {
        add(PEAK, peak.worst)
        add("sampled_peak", peak.sampled)
        add("counted_peak", peak.counted)
    }

    /**
     * Logs every value first, so the figures are there whatever fails. The median peak is at most three times the lists
     * and 32 MiB (§63.5.3); one over 96 MiB is marked for the director even if that bound holds (§64.1).
     */
    fun logAndAssertMemory() {
        val sdk = Build.VERSION.SDK_INT
        values.forEach { (name, all) -> E2e.log("$test cost $name=$all median=${median(name)} sdk=$sdk") }
        val peak = median(PEAK)
        val bound = LISTS_FACTOR * listBytes + MARGIN
        val director = if (peak > DIRECTOR) " to_director=yes" else ""
        E2e.log("$test peak_mib=${peak / MIB} lists_mib=${listBytes / MIB} bound_mib=${bound / MIB}$director sdk=$sdk")
        assertTrue("native peak $peak B over $bound B: to the director", peak <= bound)
    }

    fun assertAtMost(
        name: String,
        bound: Long,
    ) = assertTrue("$name ${median(name)} over $bound: to the director, not loosened here", median(name) <= bound)

    fun summary(): String = values.keys.joinToString(" ") { "$it=${median(it)}" }

    companion object {
        const val REPETITIONS = 5
        private const val PEAK = "peak"
        private const val MIB = 1024L * 1024
        private const val LISTS_FACTOR = 3
        private const val MARGIN = 32 * MIB
        private const val DIRECTOR = 96 * MIB
    }
}
