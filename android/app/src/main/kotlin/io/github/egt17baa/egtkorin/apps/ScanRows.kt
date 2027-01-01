// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.lists.takesNoMarkBack
import io.github.egt17baa.egtkorin.safeLog

private const val SHA256_BYTES = 32
private const val HEX_RADIX = 16

/** Of a scan that failed: nobody looked at the code. */
private val NOT_WORKED_OUT = Watch(null, WatchState.PENDING)

private fun watchOfScan(
    status: ScanStatus,
    facts: AppFacts,
    stored: AppScanResultEntity?,
): Watch = if (status == ScanStatus.FAILED) NOT_WORKED_OUT else watchOf(facts, stored?.watchLevel)

/**
 * The rows one batch of the scanner builds; it writes nothing. [hashesAt]: the batch's hash list time.
 * [requiresFull]: whether an app (system or not) needs the full analysis in this batch. [now]: the scan time.
 */
internal class ScanRows(
    private val hashesAt: Long?,
    private val requiresFull: (system: Boolean) -> Boolean,
    private val now: () -> Long,
) {
    /**
     * The row of a finished hash step (step 1), with the failure rules of Task 9's carries (a) and (b); null keeps
     * [stored]. The verdict is complete (the hash and the score do not depend on trackers). A [full] analysis that did
     * not fail is stored as HASHED: its tracker step (step 2) is still to run, and only it sets COMPLETE or PARTIAL
     * (Plan 5b §5.2 point 1). A hash-only analysis has no step 2: its status is the final one.
     */
    fun scanned(
        facts: AppFacts,
        stored: AppScanResultEntity?,
        scan: NativeScan?,
        thrown: ScanFailure?,
        full: Boolean,
    ): AppScanResultEntity? {
        val summary = facts.summary
        val risk = if (full) RiskScorer.scoreInstalled(facts) else null
        // Only a thrown error or the first file with an issue: the tracker phase never makes a failure.
        val failure =
            thrown ?: scan
                ?.files
                ?.firstOrNull { it.issue != null }
                ?.issue
                ?.let(::failureOf)
        val (status, decided) = Verdicts.decide(scan, risk, failure, full)
        if (staysAsStored(stored, summary, status, decided)) return null
        // With the unknown facts marked ([storedReasons]): the tracker step keeps such a row PARTIAL.
        val reasons = risk?.takeIf { status != ScanStatus.FAILED }?.let(::storedReasons).orEmpty()
        // Neither the risk nor the level of another install is held: it may be another app with the same name.
        val before = stored?.takeUnless { differ(it.firstInstallTime, summary.firstInstallTime) }
        val held = before?.takeIf { full && status != ScanStatus.FAILED && holdsRescan(it, decided, reasons, facts) }
        val watch = watchOfScan(status, facts, before)
        held?.let { safeLog("app scan: a reason lost to an unknown fact on a rescan, stored verdict kept") }
        return AppScanResultEntity(
            packageName = summary.packageName,
            label = facts.label,
            versionName = facts.versionName,
            versionCode = summary.versionCode,
            lastUpdateTime = summary.lastUpdateTime,
            pathsKey = pathsKey(summary.apkPaths),
            files =
                scan?.files.orEmpty().zip(summary.apkPaths) { f, path ->
                    ScannedFile(path.substringAfterLast('/'), f.sha256, f.known, f.issue)
                },
            system = summary.system,
            fullAnalysis = full,
            status = stepOneStatus(status, full),
            failure = failure ?: if (status == ScanStatus.FAILED) failedWithoutCause(scan) else null,
            verdict = held?.verdict ?: decided,
            // A held verdict keeps its reasons but takes the unknown marks of now: the tracker step then sets PARTIAL.
            reasons = held?.let { withUnknownMarks(it.reasons, risk?.unknown.orEmpty()) } ?: reasons,
            trackers = scan?.trackers.orEmpty(),
            trackerIssues = scan?.trackerIssues.orEmpty(),
            signingDigest = facts.signingDigest,
            hashesListAtUnix = if (scan?.hashesLoaded == true) hashesAt else null,
            scannedAtMs = now(),
            firstInstallTime = summary.firstInstallTime,
            watchLevel = watch.level,
            watchState = watch.state,
            monitoringMark = facts.monitoring,
            pairValues = facts.pairValues,
        ).withOldMatch(stored, summary.firstInstallTime)
    }

    /**
     * The scan that [decided] this of [summary] does not replace [stored], of the very same app: it failed, or its list
     * is older than the one that [stored] is a known match by.
     */
    private fun staysAsStored(
        stored: AppScanResultEntity?,
        summary: AppSummary,
        status: ScanStatus,
        decided: AppVerdict,
    ): Boolean {
        val failed = status == ScanStatus.FAILED && keepsValid(stored, summary)
        val known = stored?.verdict == AppVerdict.KNOWN_MALWARE && sameApp(summary, stored)
        val older =
            known && decided != AppVerdict.KNOWN_MALWARE && takesNoMarkBack(hashesAt, stored?.hashesListAtUnix)
        if (failed) safeLog("app scan: scan failed, valid result kept")
        if (older) safeLog("app scan: compared with an older list, known match kept")
        return failed || older
    }

    /**
     * A FAILED row with no scan. The fields come from [facts], [summary] or [stored], in that order; with none of
     * them the label is the package name and the version and paths are empty (0 and ""), never invented. What the app
     * declares and its pair values are only what [facts] have (null without them); its level and its comparison with
     * the list are never those of an earlier read, but for the match that [withOldMatch] keeps.
     */
    fun failed(
        name: String,
        summary: AppSummary?,
        facts: AppFacts?,
        stored: AppScanResultEntity?,
        failure: ScanFailure,
    ): AppScanResultEntity {
        val base = stored ?: unknownRow(name)
        val listed =
            summary?.let {
                base.copy(
                    versionCode = it.versionCode,
                    lastUpdateTime = it.lastUpdateTime,
                    pathsKey = pathsKey(it.apkPaths),
                    system = it.system,
                    fullAnalysis = requiresFull(it.system),
                    firstInstallTime = it.firstInstallTime,
                )
            } ?: base
        val named =
            facts?.let {
                listed.copy(
                    label = it.label,
                    versionName = it.versionName,
                    signingDigest = it.signingDigest,
                )
            } ?: listed
        val failed =
            named.copy(
                files = emptyList(),
                status = ScanStatus.FAILED,
                failure = failure,
                verdict = AppVerdict.UNSCANNED,
                reasons = emptyList(),
                trackers = emptyList(),
                trackerIssues = emptyList(),
                hashesListAtUnix = null,
                scannedAtMs = now(),
                watchLevel = NOT_WORKED_OUT.level,
                watchState = NOT_WORKED_OUT.state,
                monitoringMark = facts?.monitoring,
                pairValues = facts?.pairValues,
            )
        return failed.withOldMatch(stored, (facts?.summary ?: summary)?.firstInstallTime)
    }
}

/** A [full] analysis that did not fail waits for its tracker step as HASHED; any other status is final. */
private fun stepOneStatus(
    status: ScanStatus,
    full: Boolean,
): ScanStatus = if (full && status != ScanStatus.FAILED) ScanStatus.HASHED else status

/** `decide` said FAILED without a failure: say why all the same (Task 9 carry (a)). */
private fun failedWithoutCause(scan: NativeScan?): ScanFailure =
    when {
        scan != null && !scan.hashesLoaded -> ScanFailure.NO_HASH_LIST
        scan == null || scan.files.isEmpty() -> ScanFailure.PACKAGE_UNREADABLE
        else -> ScanFailure.ENGINE_ERROR
    }

/** A valid row of an app that did not change (or whose change cannot be seen): a failure must not replace it. */
internal fun keepsValid(
    stored: AppScanResultEntity?,
    summary: AppSummary?,
): Boolean = stored != null && stored.status != ScanStatus.FAILED && (summary == null || sameApp(summary, stored))

/** A row of a package nothing is known about: its name as the label, no version (0), no paths (""). */
private fun unknownRow(name: String) =
    AppScanResultEntity(
        packageName = name,
        label = name,
        versionName = null,
        versionCode = 0,
        lastUpdateTime = 0,
        pathsKey = "",
        files = emptyList(),
        system = false,
        fullAnalysis = false,
        status = ScanStatus.FAILED,
        failure = null,
        verdict = AppVerdict.UNSCANNED,
        reasons = emptyList(),
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = null,
        hashesListAtUnix = null,
        scannedAtMs = 0,
    )

/** The stored files as the engine reported them, for [Verdicts.decide]; only valid rows had a hash list. */
internal fun storedScan(row: AppScanResultEntity): NativeScan =
    NativeScan(
        hashesLoaded = true,
        files = row.files.map { FileScan(it.sha256, 0, it.known, it.issue) },
        trackers = row.trackers,
        trackerIssues = row.trackerIssues,
    )

/**
 * Same version code, update time, APK paths and install (`firstInstallTime`, audit I2: a row without it, stored before
 * version 5, is scanned again once) as [stored].
 */
internal fun sameApp(
    summary: AppSummary,
    stored: AppScanResultEntity,
): Boolean =
    summary.versionCode == stored.versionCode &&
        summary.lastUpdateTime == stored.lastUpdateTime &&
        pathsKey(summary.apkPaths) == stored.pathsKey &&
        summary.firstInstallTime == stored.firstInstallTime

private fun pathsKey(paths: List<String>): String = paths.joinToString("\n")

internal fun ScannedFile.undecodable(): Boolean = sha256 != null && decodeSha256(sha256) == null

/** Strictly 64 lowercase hex digits to 32 bytes; anything else is null. */
internal fun decodeSha256(hex: String): ByteArray? {
    if (hex.length != SHA256_BYTES * 2 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
    return ByteArray(SHA256_BYTES) { hex.substring(it * 2, it * 2 + 2).toInt(HEX_RADIX).toByte() }
}
