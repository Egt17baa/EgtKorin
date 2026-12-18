// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VerdictsTest {
    private val hashA = "a".repeat(64)
    private val hashB = "b".repeat(64)
    private val low = Risk(RiskLevel.LOW, null, emptyList())
    private val high = Risk(RiskLevel.HIGH, "accessibility_overlay", listOf(RiskReason.ACCESSIBILITY_ACTIVE))

    private fun ok(
        sha: String = hashA,
        known: Boolean = false,
    ) = FileScan(sha, 10, known, null)

    private fun failed(issue: String) = FileScan(null, 0, false, issue)

    private fun scan(
        vararg files: FileScan,
        hashesLoaded: Boolean = true,
        trackerIssues: List<String> = emptyList(),
    ) = NativeScan(hashesLoaded, files.toList(), emptyList(), trackerIssues)

    @Test
    fun `known_in_split_wins_over_failed_base - a match in any file is known malware, even with a failure`() {
        val s = scan(failed("unreadable"), ok(hashB, known = true))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(s, null, null, true))
        assertEquals(
            ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE,
            Verdicts.decide(s, low, ScanFailure.FILE_UNREADABLE, true),
        )
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(s, null, null, false))
    }

    @Test
    fun `known_with_failed_sibling_is_partial - a sibling without a hash or with an issue never gives COMPLETE`() {
        val noHash = scan(ok(known = true), FileScan(null, 0, false, null))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(noHash, low, null, true))
        val withIssue = scan(ok(known = true), failed("too_large"))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(withIssue, low, null, true))
        val clean = scan(ok(known = true), ok(hashB))
        assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, Verdicts.decide(clean, low, null, true))
    }

    @Test
    fun `known_with_tracker_issue_is_partial - the tracker phase stopped short`() {
        val s = scan(ok(known = true), trackerIssues = listOf("dex_too_large"))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, Verdicts.decide(s, high, null, true))
    }

    @Test
    fun `known_with_tracker_issue_is_partial - a failure passed by the caller also makes it partial`() {
        val s = scan(ok(known = true))
        assertEquals(
            ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE,
            Verdicts.decide(s, low, ScanFailure.ENGINE_ERROR, true),
        )
    }

    @Test
    fun `missing_hash_is_failed_never_low - one file without a hash fails the app`() {
        val unscanned = ScanStatus.FAILED to AppVerdict.UNSCANNED
        assertEquals(unscanned, Verdicts.decide(scan(ok(), failed("unreadable")), low, null, true))
        assertEquals(unscanned, Verdicts.decide(scan(ok(), FileScan(null, 0, false, null)), low, null, true))
        assertEquals(unscanned, Verdicts.decide(scan(ok(), failed("unreadable")), null, null, false))
    }

    @Test
    fun `missing_hash_is_failed_never_low - no scan, a failure, no hash list or no file at all is failed`() {
        val unscanned = ScanStatus.FAILED to AppVerdict.UNSCANNED
        assertEquals(unscanned, Verdicts.decide(null, low, null, true))
        assertEquals(unscanned, Verdicts.decide(null, low, ScanFailure.ENGINE_UNAVAILABLE, true))
        assertEquals(unscanned, Verdicts.decide(scan(ok()), low, ScanFailure.TIME_LIMIT, true))
        assertEquals(unscanned, Verdicts.decide(scan(ok(), hashesLoaded = false), low, null, true))
        assertEquals(unscanned, Verdicts.decide(scan(), low, null, true))
        assertEquals(unscanned, Verdicts.decide(scan(), low, null, false))
    }

    @Test
    fun `missing_hash_is_failed_never_low - a full analysis without a risk score is not rated as low`() {
        assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, Verdicts.decide(scan(ok()), null, null, true))
    }

    @Test
    fun `no_hash_list_is_failed - a scan made without the hash list never passes`() {
        val s = scan(ok(), hashesLoaded = false)
        assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, Verdicts.decide(s, low, null, false))
        assertEquals(
            ScanStatus.FAILED to AppVerdict.UNSCANNED,
            Verdicts.decide(null, null, ScanFailure.NO_HASH_LIST, false),
        )
    }

    @Test
    fun `tracker_issue_is_partial_not_complete - the risk level stays, the status says incomplete`() {
        val s = scan(ok(), ok(hashB), trackerIssues = listOf("time_limit"))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.LOW, Verdicts.decide(s, low, null, true))
        assertEquals(ScanStatus.COMPLETE to AppVerdict.LOW, Verdicts.decide(scan(ok(), ok(hashB)), low, null, true))
        assertEquals(ScanStatus.COMPLETE to AppVerdict.HIGH, Verdicts.decide(scan(ok()), high, null, true))
        val medium = Risk(RiskLevel.MEDIUM, "r", emptyList())
        assertEquals(ScanStatus.COMPLETE to AppVerdict.MEDIUM, Verdicts.decide(scan(ok()), medium, null, true))
    }

    @Test
    fun `system_app_without_full_analysis_is_not_rated - only the hash check, whatever the risk`() {
        assertEquals(ScanStatus.COMPLETE to AppVerdict.NOT_RATED, Verdicts.decide(scan(ok()), high, null, false))
        assertEquals(ScanStatus.COMPLETE to AppVerdict.NOT_RATED, Verdicts.decide(scan(ok()), null, null, false))
    }

    @Test
    fun `unknown_issue_code_maps_to_engine_error - only three codes have their own failure`() {
        assertEquals(ScanFailure.FILE_UNREADABLE, failureOf("unreadable"))
        assertEquals(ScanFailure.FILE_TOO_LARGE, failureOf("too_large"))
        assertEquals(ScanFailure.TIME_LIMIT, failureOf("time_limit"))
        for (code in listOf("not_zip", "zip_limit", "ambiguous", "dex_invalid", "dex_too_large", "ratio", "new", "")) {
            assertEquals(code, ScanFailure.ENGINE_ERROR, failureOf(code))
        }
    }

    @Test
    fun `completeness - the status the tracker step writes, from the stored files and its issues`() {
        assertEquals(ScanStatus.COMPLETE, Verdicts.completeness(scan(ok()), null))
        val died = scan(ok(), trackerIssues = listOf("analyzer_died"))
        assertEquals(ScanStatus.PARTIAL, Verdicts.completeness(died, null))
        assertEquals(ScanStatus.PARTIAL, Verdicts.completeness(scan(ok(known = true), failed("time_limit")), null))
        assertEquals(ScanStatus.PARTIAL, Verdicts.completeness(scan(ok(known = true)), ScanFailure.TIME_LIMIT))
        assertEquals(ScanStatus.PARTIAL, Verdicts.completeness(null, null))
    }

    @Test
    fun `decide - its status for a verdict that stands is completeness`() {
        val cases =
            listOf(scan(ok()), scan(ok(known = true), failed("unreadable")), scan(ok(), trackerIssues = listOf("x")))
        cases.forEach { s ->
            val (status, verdict) = Verdicts.decide(s, low, null, true)
            assertEquals(Verdicts.completeness(s, null), status)
            assertTrue(verdict != AppVerdict.UNSCANNED)
        }
    }

    /**
     * General audit A-I3: a fact that could raise the level and is unknown makes the analysis PARTIAL, never COMPLETE;
     * the verdict from the known facts stands (a HIGH still alerts). A hash match does not rest on the score.
     */
    @Test
    fun `unknown_risk_fact_is_partial - never a complete rating`() {
        val unknown = low.copy(unknown = listOf(RiskReason.ACCESSIBILITY_ACTIVE))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.LOW, Verdicts.decide(scan(ok()), unknown, null, true))
        val highUnknown = high.copy(unknown = listOf(RiskReason.UNKNOWN_SOURCE))
        assertEquals(ScanStatus.PARTIAL to AppVerdict.HIGH, Verdicts.decide(scan(ok()), highUnknown, null, true))
        val known = scan(ok(known = true))
        assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, Verdicts.decide(known, unknown, null, true))
        assertEquals(ScanStatus.PARTIAL, Verdicts.completeness(scan(ok()), null, factsUnknown = true))
        assertEquals(ScanStatus.COMPLETE, Verdicts.completeness(scan(ok()), null, factsUnknown = false))
    }

    /**
     * Decisions-7 §9.2 ruling 2: an undetermined risk (the two scores differ) gives no level: NOT_RATED on a full
     * analysis, never complete. A known match does not rest on the score and stands whole.
     */
    @Test
    fun undetermined_risk_gives_no_level() {
        val admin = listOf(RiskReason.DEVICE_ADMIN_ACTIVE)
        val undetermined = Risk(RiskLevel.MEDIUM, "M4", admin, listOf(RiskReason.UNKNOWN_SOURCE), undetermined = true)
        assertEquals(ScanStatus.PARTIAL to AppVerdict.NOT_RATED, Verdicts.decide(scan(ok()), undetermined, null, true))
        assertEquals(
            ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE,
            Verdicts.decide(scan(ok(known = true)), undetermined, null, true),
        )
        val failedScan = scan(failed("x"))
        assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, Verdicts.decide(failedScan, undetermined, null, true))
    }
}
