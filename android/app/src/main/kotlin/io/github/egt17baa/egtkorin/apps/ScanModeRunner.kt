// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first

/**
 * What one run of the background app scan does (spec Plan 5a §11 bis). Until the first scan is done, only `FULL` owns
 * the full pass; `CHANGES` and `RECONCILE` then only scan what Android says changed (Task 11 fix
 * round 1).
 */
enum class ScanMode {
    /** The packages Android says changed; a full reconcile when that cannot be known, or once a day. */
    CHANGES,

    /** A full reconcile (on app open). */
    RECONCILE,

    /** The first full scan, in the foreground: an unforced reconcile that resumes where it was cut. */
    FULL,
}

/** The three calls of the app scan queue ([AppScanner]) the modes use: a seam for [ScanModeRunner]'s tests. */
interface AppScanQueue {
    suspend fun scanPackages(
        names: Collection<String>,
        force: Boolean = false,
    ): Int

    suspend fun reconcile(): Int

    suspend fun rescore(names: Collection<String>? = null): Int
}

/**
 * The logic of each [ScanMode], without WorkManager ([AppScanWorker] only calls [run]). The runner reads the scan
 * cursor and writes [ScanCursor.sequence], [ScanCursor.bootCount], [ScanCursor.initialScanDoneMs],
 * [ScanCursor.firstScanStartedMs] and (to null) [ScanCursor.firstScanPausedMs]; it never writes
 * [ScanCursor.lastFullReconcileMs] (the queue's `reconcile()` does).
 * Every write is a `cursor.update { it.copy(...) }` of only its own fields, and a write that fails is logged: the next
 * run reconciles again, which is cheap.
 *
 * "The window": the cursor was read and [ScanCursor.initialScanDoneMs] is null. In it `CHANGES` and `RECONCILE` never
 * reconcile: the first pass belongs to `FULL`, so «Pausar» holds. An unreadable cursor is not the window (a cursor that
 * can never be read would otherwise stop every reconcile).
 */
class ScanModeRunner(
    private val scanner: AppScanQueue,
    private val cursor: ScanCursorStore,
    private val apps: InstalledApps,
    private val clock: () -> Long,
) {
    /**
     * Runs [mode]: true = finished; false = it did not finish (logged), and the worker asks to run again. Cancellation
     * is always rethrown. A failure leaves the cursor as it was.
     */
    @Suppress("TooGenericExceptionCaught") // Any failure of the queue or of Android is a run to retry.
    suspend fun run(mode: ScanMode): Boolean =
        try {
            when (mode) {
                ScanMode.CHANGES -> changes()
                ScanMode.RECONCILE -> reconcile()
                ScanMode.FULL -> full()
            }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: $mode run failed", e)
            false
        }

    /**
     * On the boot the stored sequence belongs to: the changed packages (null = nothing changed, no reconcile). Without
     * that (no sequence, boot count unknown or another boot), or when the read fails, or when the last full reconcile
     * is a day old: one reconcile. A run without a reconcile re-scores the apps with an active capability. In the
     * window: [beforeFirstScan].
     */
    private suspend fun changes() {
        val read = readCursor()
        if (read != null && read.initialScanDoneMs == null) return beforeFirstScan(read)
        val stored = read ?: ScanCursor()
        val boot = apps.bootCount()
        val sequence = stored.sequence?.takeIf { sameBoot(stored, boot) }
        // A failed read on this boot keeps the stored sequence: only another boot needs a new anchor.
        val unreadable = sequence != null && !scanChanged(sequence)
        // Once a day; same form as the queue's retry: a clock that went back reconciles too.
        val reconcileDue = stored.lastFullReconcileMs?.let { clock() - it !in 0 until DAY_MS } ?: true
        if (sequence == null || unreadable || reconcileDue) {
            reconcileAnchored(anchored = sequence == null, boot = boot)
        } else {
            rescoreActive()
        }
    }

    private suspend fun reconcile() {
        val read = readCursor()
        if (read != null && read.initialScanDoneMs == null) return beforeFirstScan(read)
        val stored = read ?: ScanCursor()
        val boot = apps.bootCount()
        reconcileAnchored(anchored = !sameBoot(stored, boot), boot = boot)
    }

    /**
     * `CHANGES` and `RECONCILE` in the window: never a reconcile, and no daily rule. On the stored sequence's boot, the
     * changed packages (a read that fails is logged and keeps the sequence); on another boot a new anchor and the boot
     * count, in one write, and nothing scanned: what is not scanned yet belongs to the first pass. But a pass that the
     * person paused may never go on, and a new app is not part of what was paused: then the apps installed or updated
     * since that pass began (or since the pause, if no start is known) are scanned, before that write. Then the
     * re-score of the apps with an active capability.
     */
    private suspend fun beforeFirstScan(stored: ScanCursor) {
        val boot = apps.bootCount()
        val sequence = stored.sequence
        if (sequence != null && sameBoot(stored, boot)) {
            scanChanged(sequence)
        } else {
            val anchor = apps.anchor()
            stored.firstScanPausedMs?.let { paused ->
                val since = minOf(paused, stored.firstScanStartedMs ?: paused)
                val names = apps.summaries().filter { it.lastUpdateTime >= since }.map { it.packageName }
                if (names.isNotEmpty()) scanner.scanPackages(names)
            }
            write { it.copy(sequence = anchor, bootCount = boot) }
        }
        rescoreActive()
    }

    /**
     * The first full scan, or a later one from «Analizar ahora»: an unforced reconcile (an app scanned before is
     * skipped, so a run that was cut resumes). Paused ([ScanCursor.firstScanPausedMs]): nothing at all, the run is
     * finished (a backstop against any enqueue that raced «Pausar»). The anchor and boot count are read **before** the
     * reconcile, and stored with the done time (once) and the pause cleared in one write, only when the reconcile
     * really ran, which its new [ScanCursor.lastFullReconcileMs] proves: with the module off the queue returns 0 and
     * records nothing. Before all that, the time the first pass began is stored, once: a pause may cut it, and an app
     * that comes meanwhile is not in its list of apps ([beforeFirstScan]). An anchor stored by `CHANGES`
     * during the pass would be newer than the pass's list of apps.
     */
    private suspend fun full() {
        val stored = readCursor()
        if (stored?.firstScanPausedMs != null) {
            safeLog("app scan: first scan paused, FULL run skipped")
            return
        }
        if (stored?.initialScanDoneMs == null && stored?.firstScanStartedMs == null) {
            val started = clock()
            write {
                if (it.initialScanDoneMs == null) {
                    it.copy(firstScanStartedMs = it.firstScanStartedMs ?: started)
                } else {
                    it
                }
            }
        }
        val boot = apps.bootCount()
        val anchor = apps.anchor()
        scanner.reconcile()
        val after = readCursor()?.lastFullReconcileMs
        if (after != null && after != stored?.lastFullReconcileMs) {
            val now = clock()
            write {
                it.copy(
                    initialScanDoneMs = it.initialScanDoneMs ?: now,
                    firstScanPausedMs = null,
                    firstScanStartedMs = null,
                    sequence = anchor,
                    bootCount = boot,
                )
            }
        }
    }

    /**
     * The packages changed since [sequence], scanned, then the new sequence stored (null = nothing changed). False =
     * the read failed (logged): the stored sequence is kept.
     */
    @Suppress("TooGenericExceptionCaught") // A failed read of the changed packages is the caller's decision.
    private suspend fun scanChanged(sequence: Int): Boolean {
        val changed =
            try {
                apps.changedSince(sequence)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: changed packages unreadable", e)
                return false
            }
        if (changed != null) {
            if (changed.names.isNotEmpty()) scanner.scanPackages(changed.names)
            write { it.copy(sequence = changed.sequence) }
        }
        return true
    }

    /**
     * One reconcile. [anchored]: the stored sequence is not valid on this boot, so a new one is read **before** the
     * reconcile (a change during it is then seen by the next run) and stored with [boot] after it returned. A read
     * that fails leaves no sequence: the next run reconciles again.
     */
    private suspend fun reconcileAnchored(
        anchored: Boolean,
        boot: Int?,
    ) {
        val anchor = if (anchored) apps.anchor() else null
        scanner.reconcile()
        if (anchored) write { it.copy(sequence = anchor, bootCount = boot) }
    }

    /**
     * The apps with a capability active now, and the ones chosen as keyboard, autofill service and SMS app, re-scored;
     * what cannot be read is left out.
     */
    private suspend fun rescoreActive() {
        val caps = apps.capabilities()
        val active = listOfNotNull(caps.accessibility, caps.deviceAdmins, caps.notificationListeners).flatten()
        val chosen = listOf(caps.keyboard, caps.autofill, caps.smsApp).mapNotNull { it.packageName }
        val names = (active + chosen).toSet()
        if (names.isNotEmpty()) scanner.rescore(names)
    }

    /** The stored cursor; null = unreadable (logged): not the window, and `CHANGES` and `RECONCILE` reconcile. */
    @Suppress("TooGenericExceptionCaught") // An unreadable cursor (IOException) must not fail the run.
    private suspend fun readCursor(): ScanCursor? =
        try {
            cursor.cursor.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor unreadable", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // A cursor not written only makes the next reconcile sooner.
    private suspend fun write(transform: (ScanCursor) -> ScanCursor) {
        try {
            cursor.update(transform)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor not written", e)
        }
    }

    private companion object {
        const val DAY_MS = 24L * 60 * 60 * 1000

        fun sameBoot(
            stored: ScanCursor,
            boot: Int?,
        ): Boolean = stored.sequence != null && boot != null && boot == stored.bootCount
    }
}

/** The current `getChangedPackages` sequence, an anchor for the next run; null = unreadable (logged). */
@Suppress("TooGenericExceptionCaught") // No anchor is safe: the next run reconciles again.
private fun InstalledApps.anchor(): Int? =
    try {
        changedSince(0)?.sequence ?: 0
    } catch (e: Exception) {
        safeLog("app scan: changed packages unreadable, no anchor", e)
        null
    }
