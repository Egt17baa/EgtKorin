// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * [MemInfo.readPs] (review 2 m-c): toybox `ps -A` as API 26 and 37 print it gives the analyzer's pid or «not
 * running»; any other output is [PsRead.Unknown], never «not running». Pure: it runs in the instrumented tests and on
 * the JVM.
 */
class MemInfoTest {
    @Test
    fun analyzer_running_gives_its_pid() {
        val read = MemInfo.readPs(PS_HEADER + APP_ROW + ANALYZER_ROW, PKG)
        assertEquals(PsRead.Known("16737"), read)
    }

    /** The name of the isolated analyzer on Android 14+ (push run 48739766636): `<package>:analyzer:<class>`. */
    @Test
    fun isolated_analyzer_with_its_class_gives_its_pid() {
        val name = "$PKG:analyzer:$PKG.analyzer.FileAnalyzerService"
        val row = "u0_i9         6119   300 1134567  45678 binder_thread_read  0 S $name\n"
        assertEquals(PsRead.Known("6119"), MemInfo.readPs(PS_HEADER + APP_ROW + row, PKG))
        val other = "u0_a78        6120   300 1134567  45678 binder_thread_read  0 S $PKG:analyzerx\n"
        assertEquals(PsRead.Known(null), MemInfo.readPs(PS_HEADER + APP_ROW + other, PKG))
    }

    @Test
    fun analyzer_not_running_is_known() = assertEquals(PsRead.Known(null), MemInfo.readPs(PS_HEADER + APP_ROW, PKG))

    @Test
    fun another_header_is_unknown() {
        val ps = "  PID TTY          TIME CMD\n16593 ?        00:00:03 $PKG\n"
        assertEquals(true, MemInfo.readPs(ps, PKG) is PsRead.Unknown)
    }

    @Test
    fun no_row_for_the_app_is_unknown() {
        val read = MemInfo.readPs(PS_HEADER + ANALYZER_ROW, PKG)
        assertEquals(true, read is PsRead.Unknown)
    }

    @Test
    fun empty_output_is_unknown() = assertEquals(true, MemInfo.readPs("", PKG) is PsRead.Unknown)

    @Test
    fun dumpsys_total_row_is_read() {
        val dump =
            "** MEMINFO in pid 16737 [$PKG:analyzer] **\n" +
                "                   Pss  Private  Private  SwapPss     Heap     Heap     Heap\n" +
                "         TOTAL    21234    18000     1200        0    12000     9000     3000\n"
        assertEquals(21_234L, MemInfo.totalPssKb(dump))
    }

    private companion object {
        const val PKG = "io.github.egt17baa.egtkorin"
        const val PS_HEADER = "USER           PID  PPID     VSZ    RSS WCHAN            ADDR S NAME\n"
        const val APP_ROW = "u0_a77       16593  1400 1234567  98765 SyS_epoll_wait      0 S $PKG\n"
        const val ANALYZER_ROW = "u0_i39       16737  1400 1134567  45678 binder_thread_read  0 S $PKG:analyzer\n"
    }
}
