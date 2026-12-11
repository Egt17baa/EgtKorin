// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.Debug
import io.github.egt17baa.egtkorin.analyzer.AnalyzerHangProbe
import io.github.egt17baa.egtkorin.filter.E2e
import java.io.File

/**
 * The memory of a `FULL` run (director decisions 6 §3.3): the device's free memory when it starts, and the peak PSS
 * of the app's process and of the isolated analyzer while it runs, sampled every [restMs]. The app's own PSS is read
 * in process ([Debug.getPss]); the analyzer's (another uid) with `dumpsys meminfo <pid>` through the shell, its pid
 * from `ps -A` (process name `<package>:analyzer…`). Nothing here asserts; a `ps -A` it cannot read (no `PID` and
 * `NAME` header, or no row for the app's own process) is counted in [psUnknown] with an excerpt, never read as «the
 * analyzer did not run» (review 2 m-c), and the e2e test fails on it.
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

    @Volatile var psUnknown = 0
        private set

    /** The first `ps -A` and `dumpsys meminfo` outputs that could not be read, for the log. */
    @Volatile var unreadExcerpt: String? = null
        private set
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
        val ps = runCatching { E2e.shell("ps -A") }.getOrElse { "ps -A threw ${it.javaClass.simpleName}" }
        val pid =
            when (val read = MemInfo.readPs(ps, packageName)) {
                is PsRead.Unknown -> {
                    psUnknown++
                    keep("ps -A not read (${read.why}): ${ps.lineSequence().take(EXCERPT_LINES).joinToString(" | ")}")
                    return
                }

                is PsRead.Known -> {
                    read.analyzerPid ?: return
                }
            }
        val dump = runCatching { E2e.shell("dumpsys meminfo $pid") }.getOrDefault("")
        val pss = MemInfo.totalPssKb(dump)
        if (pss == null) {
            analyzerUnread++
            keep("dumpsys meminfo $pid not read: ${dump.lineSequence().take(EXCERPT_LINES).joinToString(" | ")}")
        } else {
            analyzerPeakKb = maxOf(analyzerPeakKb, pss)
            analyzerSamples++
        }
    }

    private fun keep(excerpt: String) {
        if (unreadExcerpt == null) unreadExcerpt = excerpt
    }

    /** One `key=value` line for CI's memory table. */
    fun line(): String {
        val analyzer =
            when {
                analyzerSamples > 0 -> "$analyzerPeakKb"
                psUnknown > 0 -> "unknown-ps"
                else -> "none"
            }
        return "appPeakPssKb=$appPeakKb appSamples=$appSamples analyzerPeakPssKb=$analyzer " +
            "analyzerSamples=$analyzerSamples analyzerUnread=$analyzerUnread psUnknown=$psUnknown " +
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
        const val EXCERPT_LINES = 20
    }
}

/** What one `ps -A` said: the analyzer's pid (null: not running), or a format [MemInfo.readPs] does not know. */
internal sealed interface PsRead {
    data class Known(
        val analyzerPid: String?,
    ) : PsRead

    data class Unknown(
        val why: String,
    ) : PsRead
}

/** Parsers of `/proc/meminfo`, `ps -A` and `dumpsys meminfo <pid>`; pure. */
internal object MemInfo {
    private val TOTAL_ROW = Regex("""^\s*TOTAL\s+(\d+)\s""", RegexOption.MULTILINE)
    private val TOTAL_PSS = Regex("""TOTAL PSS:\s+(\d+)""")
    private val WHITESPACE = Regex("""\s+""")
    private val MEMINFO_LINE = Regex("""^(\w+):\s+(\d+) kB""", RegexOption.MULTILINE)

    /** The `TOTAL` PSS (KB) of a `dumpsys meminfo <pid>` dump, or null (no such process, or another format). */
    fun totalPssKb(dump: String): Long? {
        val match = TOTAL_ROW.find(dump) ?: TOTAL_PSS.find(dump)
        return match?.groupValues?.get(1)?.toLongOrNull()
    }

    /**
     * Reads toybox `ps -A`: a header with a `PID` column and `NAME` last, and a row for the app's own process (always
     * running: the test runs in it). Anything else is [PsRead.Unknown], so that a format change cannot pass for «the
     * analyzer is not running».
     */
    fun readPs(
        ps: String,
        packageName: String,
    ): PsRead {
        val rows =
            ps
                .lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { it.split(WHITESPACE) }
                .toList()
        val header = rows.firstOrNull().orEmpty()
        val pidColumn = header.indexOf("PID")
        val pidOf = { cols: List<String> ->
            cols.getOrNull(pidColumn)?.takeIf { pid -> pid.isNotEmpty() && pid.all { it.isDigit() } }
        }
        val body = rows.drop(1)
        val analyzer = body.firstOrNull { AnalyzerHangProbe.isAnalyzer(packageName, it.last()) }
        return when {
            header.isEmpty() -> {
                PsRead.Unknown("no output")
            }

            pidColumn < 0 || header.last() != "NAME" -> {
                PsRead.Unknown("header without PID and a last NAME")
            }

            body.none { it.last() == packageName && pidOf(it) != null } -> {
                PsRead.Unknown("no row for the app's own process $packageName")
            }

            analyzer == null -> {
                PsRead.Known(null)
            }

            else -> {
                pidOf(analyzer)?.let { PsRead.Known(it) } ?: PsRead.Unknown("an analyzer row without a pid")
            }
        }
    }

    fun procMeminfo(text: String): Map<String, Long> =
        MEMINFO_LINE.findAll(text).associate { it.groupValues[1] to it.groupValues[2].toLong() }
}
