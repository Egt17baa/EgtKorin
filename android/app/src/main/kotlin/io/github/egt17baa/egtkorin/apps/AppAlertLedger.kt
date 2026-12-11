// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first

/**
 * The app alerts' ledger (spec Plan 5b §5.2): the `alertedKind` marks of `app_scan_results`, read with the same rule
 * of trust as the scanner (a trust row that cannot be read is no trust). The key is the package name, which is also
 * the alert's tag ([AppAlerts.ID_BASE]); the high-risk summary is not owned (it has no row).
 */
class AppAlertLedger(
    private val results: AppScanDao,
    private val trusted: TrustedAppDao,
    private val sink: AppAlertSink,
) : AlertLedger {
    override suspend fun pending(): List<LedgerEntry> {
        val trust = trustRows()
        return results.all().mapNotNull { row ->
            when (val action = AlertPolicy.action(row, isTrusted(row, trust[row.packageName]))) {
                AlertAction.None -> null
                else -> LedgerEntry(row.packageName, action, quietGroup = action == HIGH_RISK)
            }
        }
    }

    override suspend fun publish(
        entry: LedgerEntry,
        quiet: Boolean,
    ): Published {
        val row = results.get(entry.key)
        val isTrusted = row != null && isTrusted(row)
        return when {
            // No row: the app is gone, so its alert can only be retired.
            row == null && entry.action == AlertAction.Retire -> {
                sink.retire(entry.key)
                Published.RETIRED
            }

            // The row changed since it was listed (a trust written meanwhile): the next sweep sees it as it is.
            row == null || AlertPolicy.action(row, isTrusted) != entry.action -> {
                Published.NOTHING
            }

            else -> {
                sink.publish(row, isTrusted, quiet)
            }
        }
    }

    override suspend fun mark(
        key: String,
        kind: String?,
    ) = results.setAlerted(key, kind)

    override suspend fun liveKeys(): Set<String> = results.all().mapTo(HashSet()) { it.packageName }

    override fun owns(n: StatusBarNotification): String? = n.tag?.takeIf { n.id == AppAlerts.ID_BASE }

    @Suppress("TooGenericExceptionCaught") // A trust list that cannot be read is no trust; cancellation is rethrown.
    private suspend fun trustRows() =
        try {
            trusted.observeAll().first().associateBy { it.packageName }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("alert sweep: trust unreadable, alerting as untrusted", e)
            emptyMap()
        }

    @Suppress("TooGenericExceptionCaught") // As trustRows.
    private suspend fun isTrusted(row: AppScanResultEntity): Boolean =
        try {
            isTrusted(row, trusted.get(row.packageName))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("alert sweep: trust unreadable, alerting as untrusted", e)
            false
        }

    private companion object {
        val HIGH_RISK = AlertAction.Post(AlertKind.HIGH_RISK.name)
    }
}
