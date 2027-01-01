// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.ScanStatus

/**
 * This row with what a FAILED one keeps of the comparison of [stored] with the stalkerware list. A match stays
 * ([takingMatch]), for a failure does not take back bad news, unless the app is known to be another one: by its signer,
 * or by [installedAt], its first install as read now (null: not read). That it was not in the list never stays: nobody
 * looked at the code of now. A row that did not fail is compared again: nothing is kept.
 */
internal fun AppScanResultEntity.withOldMatch(
    stored: AppScanResultEntity?,
    installedAt: Long?,
): AppScanResultEntity =
    if (stored != null && status == ScanStatus.FAILED && isMatchOf(stored, installedAt)) {
        takingMatch(stored)
    } else {
        copy(stalkerwareMatch = null, stalkerwareListAtUnix = null)
    }

/**
 * This row, which nothing was compared with yet, with the match of [stored] ([takingMatch]), unless the app is known to
 * be another one: it stays until a whole comparison says otherwise. That it was not in the list is not kept.
 */
internal fun AppScanResultEntity.keepingMatch(stored: AppScanResultEntity?): AppScanResultEntity =
    if (stalkerwareMatch == null && stored != null && isMatchOf(stored, firstInstallTime)) {
        takingMatch(stored)
    } else {
        this
    }

/**
 * This row with the match of [stored], and with the date of its list while it is of the same thing: a date says that
 * what the row is of was compared with that list. Without it, the row waits for a comparison.
 */
private fun AppScanResultEntity.takingMatch(stored: AppScanResultEntity): AppScanResultEntity {
    val sameFiles =
        versionCode == stored.versionCode &&
            lastUpdateTime == stored.lastUpdateTime &&
            pathsKey == stored.pathsKey
    val vouched = stored.stalkerwareMatch != StalkerwareMatch.FILE || sameFiles
    return copy(
        stalkerwareMatch = stored.stalkerwareMatch,
        stalkerwareListAtUnix = stored.stalkerwareListAtUnix.takeIf { vouched },
    )
}

/** [stored] has a match, and nothing says that its app, installed at [installedAt], is not the one of this row. */
private fun AppScanResultEntity.isMatchOf(
    stored: AppScanResultEntity,
    installedAt: Long?,
): Boolean =
    isListed(stored) &&
        !differ(stored.signingDigest, signingDigest) &&
        !differ(stored.firstInstallTime, installedAt)

/**
 * These facts with what [stored] knows of the very same app ([sameApp]) where it could not be read now: what it
 * declares and its pair values only change with its files. What was read wins, whatever it says.
 */
internal fun AppFacts.keeping(stored: AppScanResultEntity?): AppFacts =
    if (stored == null || !sameApp(summary, stored)) {
        this
    } else {
        copy(
            monitoring = monitoring ?: stored.monitoringMark,
            pairValues = pairValues ?: stored.pairValues,
        )
    }

/** Both known, and not the same. */
internal fun <T : Any> differ(
    before: T?,
    now: T?,
): Boolean = before != null && now != null && before != now
