// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.ScanStatus

/**
 * This row with what a FAILED one keeps of the comparison of [stored] with the stalkerware list. A match stays with its
 * date, for a failure does not take back bad news, unless the app is known to be another one: by its signer, or by
 * [installedAt], its first install as read now (null: not read). That it was not in the list never stays: nobody looked
 * at the code of now. A row that did not fail is compared again: nothing is kept.
 */
internal fun AppScanResultEntity.withOldMatch(
    stored: AppScanResultEntity?,
    installedAt: Long?,
): AppScanResultEntity {
    val old =
        stored?.takeIf {
            status == ScanStatus.FAILED &&
                it.stalkerwareMatch in setOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR) &&
                !differ(it.signingDigest, signingDigest) &&
                !differ(it.firstInstallTime, installedAt)
        }
    return copy(stalkerwareMatch = old?.stalkerwareMatch, stalkerwareListAtUnix = old?.stalkerwareListAtUnix)
}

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
