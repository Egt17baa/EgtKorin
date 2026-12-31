// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.apps.AlertAction
import io.github.egt17baa.egtkorin.apps.AlertLedger
import io.github.egt17baa.egtkorin.apps.LedgerEntry
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineDao
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileDao
import java.util.concurrent.ConcurrentHashMap

/**
 * The file alerts' ledger (spec Plan 5b §5.2, §5.7): the `alertedKind` marks of `file_scan_results` and of the
 * quarantine's `HELD` rows, swept only while [gate] (`Settings.filesEnabled`) says so. A key is the alert's tag
 * ([FileAlerts.pathTag], [FileAlerts.quarantineTag]).
 *
 * Never pending: a path the user restored with that hash (`restored_files`, [S10]: no alert, ever), and a pending move
 * (a known match with no `moveFailure` that was not restored, [S9]: its alert goes with the move's result). A
 * quarantine row alerts only while `HELD` (the queue posts it once the move is done; a restore or a delete in progress
 * is left as it is, and the orphan sweep cancels its alert once the row is gone).
 */
@Suppress("TooManyFunctions") // The five calls of AlertLedger, and one step per kind of row.
class FileAlertLedger(
    private val results: FileScanDao,
    private val quarantine: QuarantineDao,
    private val restored: RestoredFileDao,
    private val alerts: FileAlerts,
    private val gate: suspend () -> Boolean,
) : AlertLedger {
    /** The path of each file key seen in the last listing (a tag is a hash of the path, it cannot be read back). */
    private val paths = ConcurrentHashMap<String, String>()

    override suspend fun enabled(): Boolean = gate()

    override suspend fun pending(): List<LedgerEntry> {
        // Only a row with something to do (its kind and its mark disagree) is looked up and tagged (review I1): a sweep
        // runs at every pass, and most rows (no match, already posted) ask for nothing.
        val files =
            results.all().mapNotNull { row ->
                actionOf(row)?.let { LedgerEntry(remember(row), it, quietGroup = it in RISKS) }
            }
        val held =
            heldRows().mapNotNull { q ->
                actionOf(q)?.let { LedgerEntry(FileAlerts.quarantineTag(q.id), it, quietGroup = false) }
            }
        return files + held
    }

    override suspend fun publish(
        entry: LedgerEntry,
        quiet: Boolean,
    ): Published {
        val key = entry.key
        return if (key.startsWith(QUARANTINE)) publishHeld(entry) else publishFile(entry, quiet)
    }

    override suspend fun mark(
        key: String,
        kind: String?,
    ) {
        if (key.startsWith(QUARANTINE)) {
            quarantine.setAlerted(key.removePrefix(QUARANTINE), kind)
        } else {
            pathOf(key)?.let { results.setAlerted(it, kind) }
        }
    }

    override suspend fun liveKeys(): Set<String> {
        val files = results.all().map(::remember)
        val held = quarantine.inState(QuarantineState.entries).map { FileAlerts.quarantineTag(it.id) }
        return (files + held).toSet()
    }

    override fun owns(n: StatusBarNotification): String? {
        val tag = n.tag
        return tag.takeIf { n.id == FileAlerts.ID && FileAlerts.isTag(it) }
    }

    private suspend fun publishFile(
        entry: LedgerEntry,
        quiet: Boolean,
    ): Published {
        val row = pathOf(entry.key)?.let { results.get(it) }
        return when {
            // No row: the file is gone, so its alert can only be retired.
            row == null && entry.action == AlertAction.Retire -> {
                alerts.cancel(entry.key)
                Published.RETIRED
            }

            // The row changed since it was listed: the next sweep sees it as it is.
            row == null || actionOf(row) != entry.action -> {
                Published.NOTHING
            }

            else -> {
                alerts.publish(row, null, quiet)
            }
        }
    }

    private suspend fun publishHeld(entry: LedgerEntry): Published {
        val q = quarantine.get(entry.key.removePrefix(QUARANTINE))
        return when {
            q == null && entry.action == AlertAction.Retire -> {
                alerts.cancel(entry.key)
                Published.RETIRED
            }

            q == null || q.state != QuarantineState.HELD || actionOf(q) != entry.action -> {
                Published.NOTHING
            }

            else -> {
                alerts.publish(null, q, quiet = false)
            }
        }
    }

    /**
     * What [row] asks for now; null when nothing, or when it is never this ledger's to alert ([S9], [S10]). Decided
     * from the row's kind and mark first: `restored_files` is read only for a row that would otherwise ask for
     * something.
     */
    private suspend fun actionOf(row: FileScanResultEntity): AlertAction? {
        val asked = action(FileAlertKind.of(row), row.alertedKind) ?: return null
        // Review F-I3: an analysis not finished (HASHED) is unknown, never an all-clear: it withdraws no alert.
        val unknown = asked == AlertAction.Retire && row.status == FileStatus.HASHED
        val pendingMove = row.verdict == FileVerdict.KNOWN_MALWARE && row.moveFailure == null
        return if (unknown || pendingMove || restoredAs(row)) null else asked
    }

    private fun actionOf(q: QuarantineEntity): AlertAction? = action(FileAlertKind.of(q), q.alertedKind)

    private suspend fun heldRows(): List<QuarantineEntity> = quarantine.inState(listOf(QuarantineState.HELD))

    /**
     * Whether the user restored [row]'s path with [row]'s hash [S10]: any restore for a risk, and for a known match
     * only the restore of a known match (audit I4, [FileScanRules.restoredMatch]).
     */
    private suspend fun restoredAs(row: FileScanResultEntity): Boolean {
        val sha = row.sha256 ?: return false
        val back = restored.get(row.path)
        return if (row.verdict == FileVerdict.KNOWN_MALWARE) {
            FileScanRules.restoredMatch(back, sha)
        } else {
            back?.sha256.equals(sha, ignoreCase = true)
        }
    }

    private fun remember(row: FileScanResultEntity): String = FileAlerts.pathTag(row.path).also { paths[it] = row.path }

    /** The path of [key]: from the last listing, or found again among the rows (none: null). */
    private suspend fun pathOf(key: String): String? {
        val known = paths[key]
        return known ?: results.all().firstOrNull { remember(it) == key }?.path
    }

    private companion object {
        const val QUARANTINE = "q:"
        val RISKS = FileAlertKind.entries.filter { it.isRisk }.map { AlertAction.Post(it.name) }

        /** Post what is merited and not stored as posted; retire a stored mark no longer merited; else nothing. */
        fun action(
            merits: FileAlertKind?,
            marked: String?,
        ): AlertAction? =
            when {
                merits != null && !FileAlertKind.told(marked, merits) -> AlertAction.Post(merits.name)
                merits == null && marked != null -> AlertAction.Retire
                else -> null
            }
    }
}
