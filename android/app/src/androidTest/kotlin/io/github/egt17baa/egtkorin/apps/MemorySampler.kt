// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.os.Debug
import io.github.egt17baa.egtkorin.filter.E2e
import java.io.File

/**
 * The memory of a `FULL` run (director decisions 6 §3.3): the device's free memory when it starts, and the peak PSS
 * of the app's process and of the isolated analyzer while it runs, sampled every [restMs]. The app's own PSS is read
 * in process ([Debug.getPss]); the analyzer's (another uid) with `dumpsys meminfo <pid>` through the shell, its pid
 * from `ps -A` (process name `<package>:analyzer…`). Nothing here asserts.
 */
internal class MemorySampler(
    private val packageName: String,
    private val restMs: Long = REST_MS,
) {
    @Volatile private var sampling = false
    private var sampler: Thread? = null

    @Volatile private var appPeakKb = 0L

    @Volatile private var appSamples = 0

    @Volatile private var analyzerPeakKb = 0L

    @Volatile private var analyzerSamples = 0

    @Volatile private var analyzerUnread = 0
    private var startInfo: Map<String, Long> = emptyMap()

    fun start() {
        startInfo = runCatching { MemInfo.procMeminfo(File("/proc/meminfo").readText()) }.getOrDefault(emptyMap())
        sampling = true
        sampler =
            Thread({
                while (sampling) {
                    sampleOnce()
                    Thread.sleep(restMs)
                }
            }, "memory-sampler").apply {
                isDaemon = true
                start()
            }
    }

    fun stop() {
        sampling = false
        sampler?.join(JOIN_MS)
    }

    private fun sampleOnce() {
        appPeakKb = maxOf(appPeakKb, Debug.getPss())
        appSamples++
        val pid = runCatching { MemInfo.analyzerPid(E2e.shell("ps -A"), packageName) }.getOrNull() ?: return
        val pss = runCatching { MemInfo.totalPssKb(E2e.shell("dumpsys meminfo $pid")) }.getOrNull()
        if (pss == null) {
            analyzerUnread++
        } else {
            analyzerPeakKb = maxOf(analyzerPeakKb, pss)
            analyzerSamples++
        }
    }

    /** One `key=value` line for CI's memory table. */
    fun line(): String {
        val analyzer = if (analyzerSamples > 0) "$analyzerPeakKb" else "none"
        return "appPeakPssKb=$appPeakKb appSamples=$appSamples analyzerPeakPssKb=$analyzer " +
            "analyzerSamples=$analyzerSamples analyzerUnread=$analyzerUnread " +
            "memAvailableStartKb=${startInfo["MemAvailable"] ?: "?"} memFreeStartKb=${startInfo["MemFree"] ?: "?"} " +
            "memTotalKb=${startInfo["MemTotal"] ?: "?"}"
    }

    /** What the «passed» line says. */
    fun summary(): String {
        val analyzer = if (analyzerSamples > 0) "$analyzerPeakKb KB ($analyzerSamples samples)" else "not seen"
        return "memory: app peak PSS $appPeakKb KB ($appSamples samples), analyzer peak PSS $analyzer, " +
            "MemAvailable at start ${startInfo["MemAvailable"] ?: "?"} KB of ${startInfo["MemTotal"] ?: "?"} KB"
    }

    private companion object {
        const val REST_MS = 500L
        const val JOIN_MS = 10_000L
    }
}

/** Parsers of `/proc/meminfo`, `ps -A` and `dumpsys meminfo <pid>`; pure. */
internal object MemInfo {
    private val TOTAL_ROW = Regex("""^\s*TOTAL\s+(\d+)\s""", RegexOption.MULTILINE)
    private val TOTAL_PSS = Regex("""TOTAL PSS:\s+(\d+)""")
    private val MEMINFO_LINE = Regex("""^(\w+):\s+(\d+) kB""", RegexOption.MULTILINE)

    /** The `TOTAL` PSS (KB) of a `dumpsys meminfo <pid>` dump, or null (no such process, or another format). */
    fun totalPssKb(dump: String): Long? {
        val match = TOTAL_ROW.find(dump) ?: TOTAL_PSS.find(dump)
        return match?.groupValues?.get(1)?.toLongOrNull()
    }

    /** The pid of the isolated analyzer in `ps -A` (the last column is the process name), or null. */
    fun analyzerPid(
        ps: String,
        packageName: String,
    ): String? =
        ps
            .lineSequence()
            .map { it.trim().split(Regex("\\s+")) }
            .firstOrNull { cols -> cols.size >= 2 && cols.last().startsWith("$packageName:analyzer") }
            ?.get(1)
            ?.takeIf { pid -> pid.all { it.isDigit() } }

    fun procMeminfo(text: String): Map<String, Long> =
        MEMINFO_LINE.findAll(text).associate { it.groupValues[1] to it.groupValues[2].toLong() }
}
