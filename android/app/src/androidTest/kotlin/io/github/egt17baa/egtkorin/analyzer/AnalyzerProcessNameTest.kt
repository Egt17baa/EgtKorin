// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [AnalyzerHangProbe.readPs] and [AnalyzerHangProbe.isAnalyzer]: the `:analyzer` rows of `ps -A -o PID,UID,NAME`.
 * Push run 48739766636 (API 34, 37.0, 37.2) named the isolated process `<package>:analyzer:<service class>`, and the
 * exact name the lookup wanted never matched: «one :analyzer process while bound: []», «pid never seen». Pure: it runs
 * in the instrumented tests and on the JVM.
 */
class AnalyzerProcessNameTest {
    @Test
    fun isolated_name_with_the_service_class_is_the_analyzer() {
        val ps = HEADER + "$APP_ROW\n 6119 90009 $PKG:analyzer:$PKG.analyzer.FileAnalyzerService\n"
        assertEquals(listOf(AnalyzerHangProbe.AnalyzerProcess(6119, 90009)), AnalyzerHangProbe.readPs(PKG, ps))
    }

    @Test
    fun plain_process_name_is_the_analyzer() {
        val ps = HEADER + "$APP_ROW\n 6120 99039 $PKG:analyzer\n"
        assertEquals(listOf(AnalyzerHangProbe.AnalyzerProcess(6120, 99039)), AnalyzerHangProbe.readPs(PKG, ps))
    }

    @Test
    fun other_processes_are_not_the_analyzer() {
        assertFalse(AnalyzerHangProbe.isAnalyzer(PKG, PKG))
        assertFalse(AnalyzerHangProbe.isAnalyzer(PKG, "$PKG:analyzerx"))
        assertFalse(AnalyzerHangProbe.isAnalyzer(PKG, "$PKG.e2etarget:analyzer"))
        assertTrue(AnalyzerHangProbe.isAnalyzer(PKG, "$PKG:analyzer:x"))
        assertEquals(emptyList<AnalyzerHangProbe.AnalyzerProcess>(), AnalyzerHangProbe.readPs(PKG, HEADER + APP_ROW))
    }

    @Test
    fun analyzer_row_not_understood_fails() {
        val failed = runCatching { AnalyzerHangProbe.readPs(PKG, "$HEADER 6119 u0_i9 $PKG:analyzer:C\n") }
        assertTrue(failed.exceptionOrNull()?.message.orEmpty(), failed.exceptionOrNull() is AssertionError)
    }

    private companion object {
        const val PKG = "io.github.egt17baa.egtkorin"
        const val HEADER = "  PID   UID NAME\n"
        const val APP_ROW = " 5134 10192 $PKG"
    }
}
