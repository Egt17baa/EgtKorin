// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The verdict of a file from its hash, the validated analysis and the analyzer's failure (spec Plan 5b §5.3). */
class FileVerdictsTest {
    private val sha = "ab".repeat(32)

    @Suppress("LongParameterList") // Every field of the hash step, each with its default.
    private fun hash(
        sha256: String? = sha,
        issue: String? = null,
        known: Boolean = false,
        hashesLoaded: Boolean = true,
        nameFlags: Int = 0,
        nameRuleRan: Boolean = true,
    ) = FileHash(hashesLoaded, sha256, if (sha256 == null) 0 else 10, issue, known, nameFlags, nameRuleRan)

    private fun analysis(
        format: String = "zip",
        findings: List<FileFinding> = emptyList(),
        apk: ParsedApk? = null,
        issues: List<String> = emptyList(),
    ) = ParsedAnalysis(format, findings, listOf("a.txt" to "cd".repeat(32)), apk, issues)

    private fun outcome(
        hash: FileHash = hash(),
        analysis: ParsedAnalysis? = analysis(),
        failure: String? = null,
        knownEntries: List<String> = emptyList(),
        apkRisk: Risk? = null,
    ) = FileScanOutcome(hash, analysis, failure, knownEntries, apkRisk)

    private fun decide(o: FileScanOutcome) = FileVerdicts.decide(o)

    @Test
    fun a_copy_nothing_proves_whole_is_never_complete() {
        // CRY-021: the app's own `size_unconfirmed`, after the scan's issues.
        val unconfirmed = listOf(ProviderGate.SIZE_UNCONFIRMED)
        val clean = FileVerdicts.decide(outcome(), unconfirmed)
        assertEquals(FileStatus.PARTIAL, clean.status)
        assertEquals(FileVerdict.NO_MATCH, clean.verdict)
        assertEquals(unconfirmed, clean.issues)
        val known = FileVerdicts.decide(outcome(hash = hash(known = true)), unconfirmed)
        assertEquals("what was read is known malware", FileVerdict.KNOWN_MALWARE, known.verdict)
        assertEquals(FileStatus.PARTIAL, known.status)
        assertEquals("the same scan, confirmed", FileStatus.COMPLETE, decide(outcome()).status)
    }

    @Test
    fun known_entry_wins() {
        val d =
            decide(
                outcome(
                    analysis = analysis(findings = listOf(FileFinding("embedded_apk", "a.apk"))),
                    knownEntries = listOf("a.apk"),
                ),
            )
        assertEquals(FileVerdict.KNOWN_MALWARE, d.verdict)
        assertEquals(FileStatus.COMPLETE, d.status)
        assertEquals(listOf(FileFinding("embedded_apk", "a.apk")), d.findings)
    }

    @Test
    fun known_file_wins_over_analyzer_death() {
        val d = decide(outcome(hash = hash(known = true), analysis = null, failure = "analyzer_died"))
        assertEquals(FileVerdict.KNOWN_MALWARE, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("analyzer_died"), d.issues)
    }

    @Test
    fun rule_finding_is_risk_never_known() {
        val macro = FileFinding("office_macro", "word/vbaProject.bin")
        val d = decide(outcome(analysis = analysis(findings = listOf(macro))))
        assertEquals(FileVerdict.RISK, d.verdict)
        assertEquals(FileStatus.COMPLETE, d.status)
    }

    @Test
    fun apk_high_is_risk_medium_is_not() {
        val apk = ParsedApk("com.example", emptyList(), false, false, false, false, emptyList())
        val high = Risk(RiskLevel.HIGH, "H3", listOf(RiskReason.INSTALLS_APPS))
        val medium = Risk(RiskLevel.MEDIUM, "M3", listOf(RiskReason.OVERLAY))

        val h = decide(outcome(analysis = analysis(format = "apk", apk = apk), apkRisk = high))
        assertEquals(FileVerdict.RISK, h.verdict)
        assertEquals(listOf(FileFinding("apk_high_risk", null)), h.findings)

        val m = decide(outcome(analysis = analysis(format = "apk", apk = apk), apkRisk = medium))
        assertEquals(FileVerdict.NO_MATCH, m.verdict)
        assertEquals(FileStatus.COMPLETE, m.status)
        assertTrue(m.findings.isEmpty())
    }

    @Test
    fun misleading_name_is_risk() {
        val d = decide(outcome(hash = hash(nameFlags = 2)))
        assertEquals(FileVerdict.RISK, d.verdict)
        assertEquals(listOf(FileFinding("misleading_name", null)), d.findings)

        val both = decide(outcome(hash = hash(nameFlags = 3)))
        assertEquals(
            listOf(FileFinding("double_extension", null), FileFinding("misleading_name", null)),
            both.findings,
        )
    }

    @Test
    fun analyzer_death_without_findings_is_failed_never_no_match() {
        for (failure in listOf("analyzer_died", "analyzer_timeout", "analyzer_unavailable", "engine_unavailable")) {
            val d = decide(outcome(analysis = null, failure = failure))
            assertEquals(failure, FileVerdict.UNSCANNED, d.verdict)
            assertEquals(failure, FileStatus.FAILED, d.status)
            assertEquals(listOf(failure), d.issues)
        }
    }

    @Test
    fun invalid_reply_is_failed() {
        val d = decide(outcome(analysis = null, failure = "invalid_reply"))
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
        assertEquals(FileStatus.FAILED, d.status)
    }

    @Test
    fun no_hash_list_is_partial() {
        val d = decide(outcome(hash = hash(hashesLoaded = false)))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("no_hash_list"), d.issues)
    }

    @Test
    fun hash_only_format_is_partial() {
        val d = decide(outcome(analysis = analysis(format = "rar", issues = listOf("hash_only_format"))))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("hash_only_format"), d.issues)
    }

    /** Decisions-7 §42.1, Rule A: a read of 0 bytes hashed whole is a record of what was read, never «complete». */
    @Test
    fun a_read_of_zero_bytes_is_never_complete() {
        val empty = FileHash(true, sha, 0, null, false, 0, true)
        val plain = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
        val d = decide(outcome(hash = empty, analysis = plain))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("read_empty"), d.issues)
        // Bad news of an empty read is still bad news: the list knows its hash, or its name misleads.
        val known = decide(outcome(hash = empty.copy(known = true), analysis = plain))
        assertEquals(FileVerdict.KNOWN_MALWARE, known.verdict)
        assertEquals(FileStatus.PARTIAL, known.status)
        val named = decide(outcome(hash = empty.copy(nameFlags = 1), analysis = plain))
        assertEquals(FileVerdict.RISK, named.verdict)
        assertEquals(FileStatus.PARTIAL, named.status)
        // A short read (no hash) is the failure it was: the floor adds nothing to it.
        val short = decide(outcome(hash = hash(sha256 = null, issue = "unreadable"), analysis = null))
        assertEquals(listOf("unreadable"), short.issues)
    }

    @Test
    fun structure_over_256mib_is_partial() {
        val d = decide(outcome(analysis = analysis(format = "other", issues = listOf("structure_too_large"))))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
    }

    @Test
    fun hash_too_large_without_findings_is_partial() {
        val d = decide(outcome(hash = hash(sha256 = null, issue = "too_large")))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("too_large"), d.issues)
    }

    @Test
    fun no_hash_and_no_analysis_is_failed() {
        val d = decide(outcome(hash = hash(sha256 = null, issue = "unreadable"), analysis = null))
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
        assertEquals(FileStatus.FAILED, d.status)
    }

    /** Round 4 of Tasks 27+28, m-R3-1: a short hash with other issues read nothing of the opened file. */
    @Test
    fun short_hash_with_other_issues_is_unscanned_never_partial() {
        val short = hash(sha256 = null, issue = "unreadable")
        val withEntries = analysis(issues = listOf("unreadable", "directory"))
        val d = decide(outcome(hash = short, analysis = withEntries))
        assertEquals(FileVerdict.UNSCANNED, d.verdict)
        assertEquals(FileStatus.FAILED, d.status)
        assertEquals(listOf("unreadable", "directory"), d.issues)

        // Even an analysis that says nothing is missing: the hash step saw less than the file.
        val clean = decide(outcome(hash = short, analysis = analysis()))
        assertEquals(FileVerdict.UNSCANNED, clean.verdict)
        assertEquals(FileStatus.FAILED, clean.status)

        // A finding still says «Riesgo» (rule 2 before rule 4), partial.
        val macro = listOf(FileFinding("office_macro", "word/vbaProject.bin"))
        val risky = decide(outcome(hash = short, analysis = analysis(findings = macro)))
        assertEquals(FileVerdict.RISK, risky.verdict)
        assertEquals(FileStatus.PARTIAL, risky.status)
    }

    /** A file hashed whole whose analysis says `unreadable` with entries is partial, never unscanned. */
    @Test
    fun whole_hash_with_unreadable_entries_stays_partial() {
        val d = decide(outcome(analysis = analysis(issues = listOf("unreadable"))))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
    }

    @Test
    fun no_analysis_without_a_failure_is_partial_never_complete() {
        val d = decide(outcome(analysis = null))
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
    }

    @Test
    fun complete_without_findings_is_no_match() {
        val d = decide(outcome())
        assertEquals(FileVerdict.NO_MATCH, d.verdict)
        assertEquals(FileStatus.COMPLETE, d.status)
        assertTrue(d.issues.isEmpty())
        assertTrue(d.findings.isEmpty())
    }

    @Test
    fun risk_with_analyzer_failure_is_risk_partial() {
        val d = decide(outcome(hash = hash(nameFlags = 1), analysis = null, failure = "analyzer_timeout"))
        assertEquals(FileVerdict.RISK, d.verdict)
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("analyzer_timeout"), d.issues)
    }

    @Test
    fun unknown_launcher_is_never_complete() {
        val apk = ParsedApk("com.example", emptyList(), false, false, false, null, emptyList())
        val risk = Risk(RiskLevel.LOW, null, emptyList(), unknown = listOf(RiskReason.HIDDEN_FROM_LAUNCHER))
        val d = decide(outcome(analysis = analysis(format = "apk", apk = apk), apkRisk = risk))
        assertNotEquals(FileStatus.COMPLETE, d.status)
        assertEquals(listOf("launcher_unknown"), d.issues)
    }

    @Test
    fun engine_failure_of_the_hash_step_claims_no_missing_list() {
        val d = decide(outcome(hash = hash(sha256 = null, issue = "engine_unavailable", hashesLoaded = false)))
        assertEquals(FileStatus.PARTIAL, d.status)
        assertEquals(listOf("engine_unavailable"), d.issues)
    }
}
