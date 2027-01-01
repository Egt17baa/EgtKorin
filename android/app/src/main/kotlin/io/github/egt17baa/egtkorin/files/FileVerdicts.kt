// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.LARGE_NOT_COMPARED
import io.github.egt17baa.egtkorin.data.LARGE_WAITING
import io.github.egt17baa.egtkorin.data.READ_EMPTY

/**
 * What a file's scan decided: its [status], its [verdict], every finding ([findings]: the analyzer's, the name rule's
 * and the app's own, a null path being the file itself) and every reason it is incomplete ([issues], codes of
 * `AnalyzerCodes.ISSUES`; empty only for [FileStatus.COMPLETE]).
 */
data class FileDecision(
    val status: FileStatus,
    val verdict: FileVerdict,
    val findings: List<FileFinding>,
    val issues: List<String>,
)

/**
 * The verdict of a file (spec Plan 5b §5.3), decided in the app from its hash and the validated analysis; the analyzer
 * never gives one. In this order:
 *
 * 1. a known hash, of the file or of an entry ⇒ [FileVerdict.KNOWN_MALWARE];
 * 2. a rule finding, of the analysis or of the name, an APK of high risk (`apk_high_risk`) or a match with the
 *    stalkerware list (`stalkerware_list_match`), which never makes a known match ⇒ [FileVerdict.RISK];
 * 3. the analyzer died, hung, was unavailable, its reply did not validate or the engine failed ⇒
 *    [FileStatus.FAILED] / [FileVerdict.UNSCANNED];
 * 4. no hash and no analysis ⇒ [FileStatus.FAILED] / [FileVerdict.UNSCANNED]. Over 256 MiB «no analysis» is the
 *    analyzer's own `structure_too_large` alone (nothing of the structure was read), and so is its `unreadable` alone
 *    with nothing found (the file could not be read); the one exception is a file over 4 GiB (`too_large`) whose name
 *    rule ran (spec §5.11: «Demasiado grande», partial). A hash step that could not read the whole file
 *    (`unreadable`, no hash: a short read) read nothing either, whatever the analysis says besides (round 4 of Tasks
 *    27+28, m-R3-1): what it saw is not the file that was opened;
 * 5. no hash list, any issue, no hash or no analysis of the structure ⇒ [FileStatus.PARTIAL] / [FileVerdict.NO_MATCH].
 *    A read of 0 bytes is always here or above (Rule A, the floor): its hash step adds
 *    [READ_EMPTY], for every caller (the queue, a picked or shared file), since through the mount an empty file and
 *    one Android hands over empty cannot be told apart;
 * 6. otherwise [FileStatus.COMPLETE] / [FileVerdict.NO_MATCH].
 *
 * A large file that waits to be read in pages ([FileScanOutcome.waiting]) is partial, by 5, until all of them were
 * read: with `large_waiting`, or `large_not_compared` when it is not even hashed.
 *
 * A known match or a risk with anything missing is [FileStatus.PARTIAL]. Nothing incomplete is ever «Sin
 * coincidencias» complete. [appIssues] are the app's own reasons, after the scan's (`size_unconfirmed`, CRY-021: a
 * picked or shared copy that nothing proves whole); a known hash of what was read still counts.
 */
object FileVerdicts {
    /** `nativeNameFindings` bit 0: a misleading double extension. */
    private const val NAME_DOUBLE_EXTENSION = 1

    /** `nativeNameFindings` bit 1: direction control characters. */
    private const val NAME_DIRECTION_CHARS = 2

    private const val NO_HASH_LIST = "no_hash_list"
    private const val ENGINE_UNAVAILABLE = "engine_unavailable"
    private const val LAUNCHER_UNKNOWN = "launcher_unknown"
    private const val MANIFEST = "manifest"
    private const val STRUCTURE_TOO_LARGE = "structure_too_large"
    private const val TOO_LARGE = "too_large"
    private const val UNREADABLE = "unreadable"
    private const val RESULT_LIMIT = "result_limit"

    @Suppress("CyclomaticComplexMethod") // The table above, in one place.
    fun decide(
        scan: FileScanOutcome,
        appIssues: List<String> = emptyList(),
    ): FileDecision {
        val issues = (issuesOf(scan) + appIssues).distinct()
        val findings = findingsOf(scan)
        val hash = scan.hash
        val known = (hash.known && hash.sha256 != null) || scan.knownEntries.isNotEmpty()
        val waits = scan.waiting != null
        val failed = scan.analyzerFailure != null && !waits
        val nothing = hash.sha256 == null && !readSomething(scan) && !(waits && hash.nameRuleRan)
        val incomplete = issues.isNotEmpty() || hash.sha256 == null || scan.analysis == null || failed || waits
        val partialOrComplete = if (incomplete) FileStatus.PARTIAL else FileStatus.COMPLETE
        return when {
            known -> FileDecision(partialOrComplete, FileVerdict.KNOWN_MALWARE, findings, issues)
            findings.isNotEmpty() -> FileDecision(partialOrComplete, FileVerdict.RISK, findings, issues)
            failed || nothing -> FileDecision(FileStatus.FAILED, FileVerdict.UNSCANNED, findings, issues)
            incomplete -> FileDecision(FileStatus.PARTIAL, FileVerdict.NO_MATCH, findings, issues)
            else -> FileDecision(FileStatus.COMPLETE, FileVerdict.NO_MATCH, findings, issues)
        }
    }

    /**
     * Whether step 2 read anything: a real analysis, or, for a file over 4 GiB (`too_large`), the name rule (spec
     * §5.11). `structure_too_large` alone is the absence of an analysis, not one.
     */
    private fun readSomething(scan: FileScanOutcome): Boolean {
        val analysis = scan.analysis ?: return false
        val nothingFound = analysis.findings.isEmpty() && analysis.entries.isEmpty() && analysis.apk == null
        val structureOnly = analysis.issues == listOf(STRUCTURE_TOO_LARGE) && nothingFound
        // CI cycle 4 (Tasks 27+28): an analysis that could not read the file (`unreadable` alone) read nothing either.
        val unreadableOnly = analysis.issues == listOf(UNREADABLE) && nothingFound
        // Round 4 (m-R3-1): after a short hash, what the analysis read is not the file that was opened.
        val shortHash = scan.hash.sha256 == null && scan.hash.hashIssue == UNREADABLE
        val nameOnly = scan.hash.hashIssue == TOO_LARGE && scan.hash.nameRuleRan
        return !shortHash && !unreadableOnly && (!structureOnly || nameOnly)
    }

    /** Why the scan is incomplete, in order: the hash step's, the list's, the analysis's, then the analyzer's. */
    private fun issuesOf(scan: FileScanOutcome): List<String> {
        val issues = hashIssuesOf(scan.hash)
        // A large file that waits for its turn: what its first look could not do is not why it is incomplete.
        if (scan.waiting != null) {
            issues -= TOO_LARGE
            issues += if (scan.hash.sha256 == null) LARGE_NOT_COMPARED else LARGE_WAITING
        }
        scan.analysis?.let { analysis ->
            issues += analysis.issues
            // The validator already requires it; an unknown launcher must never leave a complete result.
            val unknownLauncher = analysis.apk != null && analysis.apk.launcher == null
            if (unknownLauncher && LAUNCHER_UNKNOWN !in issues && MANIFEST !in issues) issues += LAUNCHER_UNKNOWN
        }
        if (scan.apkRisk?.unknown?.isNotEmpty() == true && LAUNCHER_UNKNOWN !in issues && MANIFEST !in issues) {
            issues += LAUNCHER_UNKNOWN
        }
        scan.analyzerFailure?.takeIf { scan.waiting == null }?.let(issues::add)
        return issues.toList()
    }

    /** The hash step's reasons, in order: its own issue, an empty read, the name rule's, then the list's. */
    private fun hashIssuesOf(hash: FileHash): LinkedHashSet<String> {
        val issues = linkedSetOf<String>()
        hash.hashIssue?.let(issues::add)
        // Rule A (the floor): 0 bytes hashed whole is a record of what was read, never a result.
        if (hash.sha256 != null && hash.size == 0L) issues += READ_EMPTY
        if (!hash.nameRuleRan) issues += ENGINE_UNAVAILABLE
        // Item 20: the name rule saw the name's tail only; the result was shortened.
        if (hash.nameCut) issues += RESULT_LIMIT
        // A hash step the engine could not run says nothing about the list: only a run without one is `no_hash_list`.
        if (!hash.hashesLoaded && hash.hashIssue != ENGINE_UNAVAILABLE) issues += NO_HASH_LIST
        return issues
    }

    /** The analyzer's findings, then the file name's, `apk_high_risk` and the stalkerware list's; each once. */
    private fun findingsOf(scan: FileScanOutcome): List<FileFinding> {
        val findings = linkedSetOf<FileFinding>()
        scan.analysis?.let { findings += it.findings }
        val flags = scan.hash.nameFlags
        if (flags and NAME_DOUBLE_EXTENSION != 0) findings += FileFinding("double_extension", null)
        if (flags and NAME_DIRECTION_CHARS != 0) findings += FileFinding("misleading_name", null)
        if (scan.apkRisk?.level == RiskLevel.HIGH) findings += FileFinding(AnalyzerCodes.APK_HIGH_RISK, null)
        scan.stalkerware?.let { findings += it.findings() }
        return findings.toList()
    }
}
