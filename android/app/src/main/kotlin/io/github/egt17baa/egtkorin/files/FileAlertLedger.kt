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
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException

/**
 * The file alerts' ledger (spec Plan 5b §5.2, §5.7): the `alertedKind` marks of `file_scan_results` and of the
 * quarantine's `HELD` rows, swept only while [gate] (`Settings.filesEnabled`) says so. A key is a file's path after
 * `f:`, never in the notification, whose tag is a random one ([FileAlertTags]), or a quarantine row's tag
 * ([FileAlerts.quarantineTag]).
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
    override suspend fun enabled(): Boolean = gate()

    override suspend fun prepare() = replaceOld()

    /**
     * The alerts that an earlier version left up: each is replaced by one as they are now, in silence, or withdrawn
     * when its file merits none. The mark goes first and comes back once the new one is listed, so that one the system
     * drops is posted again by the next sweep. At start also with the module off. Contained: a failure is logged, and
     * the next sweep tries again.
     */
    @Suppress("TooGenericExceptionCaught") // Contained: the start and the sweep go on.
    suspend fun replaceOld() {
        try {
            val old = alerts.oldTagsUp()
            if (old.isEmpty()) return
            val rows = alertable().associateBy { FileAlertTags.oldTag(it.path) }
            for (tag in old) {
                val row = rows[tag]
                val kind = row?.let { standing(it) }
                if (row == null || kind == null) alerts.cancel(tag) else replaceOld(row, kind)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file alert: earlier alerts not replaced", e)
        }
    }

    private suspend fun replaceOld(
        row: FileScanResultEntity,
        kind: FileAlertKind,
    ) {
        results.setAlerted(row.path, null)
        if (alerts.replaceOld(row, kind) == Published.POSTED) results.setAlerted(row.path, kind.name)
    }

    /** What the alert up of [row] stands for now; an analysis not finished leaves it what it was posted for. */
    private suspend fun standing(row: FileScanResultEntity): FileAlertKind? {
        val merited = FileAlertKind.of(row)
        return when {
            pendingMove(row) || restoredAs(row) -> null
            row.status == FileStatus.HASHED -> merited ?: FileAlertKind.entries.find { it.name == row.alertedKind }
            else -> merited
        }
    }

    override suspend fun pending(): List<LedgerEntry> {
        // Only a row with something to do (its kind and its mark disagree) is looked up and tagged (review I1): a sweep
        // runs at every pass, and most rows (no match, already posted) ask for nothing.
        val files =
            alertable().mapNotNull { row ->
                actionOf(row)?.let { LedgerEntry(fileKey(row.path), it, quietGroup = it in RISKS) }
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
            results.setAlerted(key.removePrefix(FILE), kind)
        }
    }

    override suspend fun liveKeys(): Set<String> {
        // An alert up is of a file with a tag, or of nobody known ([owns]).
        val files = withRow(alerts.taggedFiles()).map(::fileKey)
        val held = quarantine.inState(QuarantineState.entries).map { FileAlerts.quarantineTag(it.id) }
        return (files + held).toSet()
    }

    override fun owns(n: StatusBarNotification): String? {
        val tag = n.tag?.takeIf { n.id == FileAlerts.ID } ?: return null
        return if (FileAlerts.isQuarantineTag(tag)) tag else alerts.pathOf(tag)?.let(::fileKey)
    }

    /**
     * Forgets the files that have no row any more, with their alerts. An alert whose file is not known (its record was
     * lost) cannot be told from another's: as many are left as files have a mark and no alert known to be up, and the
     * oldest ones over that go. Known matches are counted apart, and none of theirs is only taken down: when there are
     * too many, all go and each file left is alerted again.
     */
    override suspend fun trimStrays() {
        // Before the rows: an alert is only posted once its row is stored.
        val files = alerts.taggedFiles()
        val risks = alerts.strays(risk = true)
        val matches = alerts.strays(risk = false)
        if (files.isEmpty() && risks.isEmpty() && matches.isEmpty()) return
        (files - withRow(files)).forEach(alerts::cancelFile)
        if (risks.isEmpty() && matches.isEmpty()) return
        val marked = results.markedOr(emptyList()).filter { it.alertedKind != null && !alerts.isFileUp(it.path) }
        val (notMoved, others) = marked.partition { it.alertedKind == FileAlertKind.NOT_MOVED.name }
        risks.drop(others.size).forEach(alerts::cancel)
        if (matches.size > notMoved.size) {
            // The marks first: what is not posted now is left for the next sweep.
            notMoved.forEach { results.setAlerted(it.path, null) }
            matches.forEach(alerts::cancel)
            notMoved.forEach { alertAgain(it.copy(alertedKind = null)) }
        }
    }

    /** The rows that merit an alert or have a mark, the first read first: no other asks for anything ([actionOf]). */
    private suspend fun alertable(): List<FileScanResultEntity> {
        val rows = results.markedOr(FileAlertKind.ALERTED)
        return rows.sortedBy { it.scannedAtMs }
    }

    /** The ones of [paths] that have a row. */
    private suspend fun withRow(paths: Set<String>): Set<String> {
        val found = HashSet<String>()
        paths.chunked(PATHS_AT_ONCE).forEach { found += results.withRow(it) }
        return found
    }

    private suspend fun alertAgain(row: FileScanResultEntity) {
        val action = actionOf(row) as? AlertAction.Post ?: return
        if (alerts.publish(row, null, quiet = false) == Published.POSTED) results.setAlerted(row.path, action.kind)
    }

    private suspend fun publishFile(
        entry: LedgerEntry,
        quiet: Boolean,
    ): Published {
        val path = entry.key.removePrefix(FILE)
        val row = results.get(path)
        return when {
            // No row: the file is gone, so its alert can only be retired.
            row == null && entry.action == AlertAction.Retire -> {
                alerts.cancelFile(path)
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
        return if (unknown || pendingMove(row) || restoredAs(row)) null else asked
    }

    private fun pendingMove(row: FileScanResultEntity): Boolean {
        val known = row.verdict == FileVerdict.KNOWN_MALWARE
        return known && row.moveFailure == null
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

    companion object {
        private const val QUARANTINE = "q:"
        private const val FILE = "f:"

        /** How many paths one statement asks for. */
        private const val PATHS_AT_ONCE = 500

        /** The key of the file at [path]. */
        internal fun fileKey(path: String): String = FILE + path

        private val RISKS = FileAlertKind.entries.filter { it.isRisk }.map { AlertAction.Post(it.name) }

        /** Post what is merited and not stored as posted; retire a stored mark no longer merited; else nothing. */
        private fun action(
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
