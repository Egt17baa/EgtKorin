// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first

/** Pre-flight ruling 6, the app's one rule of trust: a trust row, a known signer, and the same one. */
fun isTrusted(
    row: AppScanResultEntity,
    trust: TrustedAppEntity?,
): Boolean = trust != null && row.signingDigest != null && trust.signingDigest == row.signingDigest

/**
 * «Ya no confío» (Plan 5a decision D9, kept by Plan 5b): the trust row goes and **no alert is posted**, now or by a
 * later sweep. The user is looking at the app's risk on its detail screen, so what the row merits untrusted is stored
 * as already shown (its `alertedKind`), read and written alone with the sweeps. A later new alert (a new signer, a new
 * known hash) still clears the mark and alerts. A row that merits nothing keeps its mark (the sweep retires it). If the
 * process dies between the two writes, the worst outcome is the alert the row merits: never a lost one.
 */
suspend fun untrustWithoutAlert(
    packageName: String,
    trusted: TrustedAppDao,
    results: AppScanDao,
    sweeper: AlertSweeper,
) = sweeper.exclusive {
    trusted.untrust(packageName)
    val shown = results.get(packageName)?.let { AlertPolicy.standing(it, trusted = false) }
    if (shown != null) results.setAlerted(packageName, shown.name)
}

/**
 * The end of a trust that the person did not take away: the app went. What is kept of it would tell that it was there,
 * and an app that comes back is looked at again. Nothing here throws but cancellation: a failure is logged without the
 * name of the app, the row stays and the next pass tries again.
 */
internal class TrustOfGone(
    private val apps: InstalledApps,
    private val trusted: TrustedAppDao,
) {
    /** The packages that are trusted; none when they cannot be read. */
    suspend fun names(): List<String> = contained(emptyList()) { trusted.observeAll().first().map { it.packageName } }

    /**
     * Takes the trust away from those of [names] that Android, asked for each, does not know. One that it still knows
     * (archived, hidden, of the phone itself) keeps it, and so does one whose read fails.
     */
    suspend fun forgetUnknown(names: List<String>) {
        for (name in names) {
            val gone = contained(false) { trusted.get(name) != null && apps.isKnown(name) == false }
            if (gone) forget(name)
        }
    }

    suspend fun forget(name: String) = contained(Unit) { trusted.untrust(name) }

    @Suppress("TooGenericExceptionCaught") // Contained: the queue goes on.
    private suspend fun <T> contained(
        fallback: T,
        block: suspend () -> T,
    ): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: trust of an app that is gone not read or not deleted", e)
            fallback
        }
}
