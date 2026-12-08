// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.filter.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first

/** What one run of the background app scan does (spec Plan 5a §11 bis). */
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
 * cursor and writes [ScanCursor.sequence], [ScanCursor.bootCount] and [ScanCursor.initialScanDoneMs]; it never writes
 * [ScanCursor.lastFullReconcileMs] (the queue's `reconcile()` does). Every write is a `cursor.update { it.copy(...) }`
 * of only its own fields, and a write that fails is logged: the next run reconciles again, which is cheap.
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
     * is a day old: one reconcile. A run without a reconcile re-scores the apps with an active capability.
     */
    @Suppress("TooGenericExceptionCaught") // A failed read of the changed packages is a reconcile.
    private suspend fun changes() {
        val stored = readCursor()
        val boot = apps.bootCount()
        val sequence = stored.sequence?.takeIf { sameBoot(stored, boot) }
        var mustReconcile = sequence == null
        if (sequence != null) {
            val changed =
                try {
                    apps.changedSince(sequence)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    safeLog("app scan: changed packages unreadable, reconciling", e)
                    mustReconcile = true
                    null
                }
            if (changed != null) {
                if (changed.names.isNotEmpty()) scanner.scanPackages(changed.names)
                write { it.copy(sequence = changed.sequence) }
            }
        }
        // A failed read on this boot keeps the stored sequence: only another boot needs a new anchor.
        if (mustReconcile || reconcileDue(stored)) {
            reconcileAnchored(anchored = sequence == null, boot = boot)
        } else {
            rescoreActive()
        }
    }

    private suspend fun reconcile() {
        val stored = readCursor()
        val boot = apps.bootCount()
        reconcileAnchored(anchored = !sameBoot(stored, boot), boot = boot)
    }

    /**
     * An unforced reconcile: an app scanned before is skipped, so a run that was cut resumes.
     * [ScanCursor.initialScanDoneMs] is set (once) only when the reconcile really ran, which its new
     * [ScanCursor.lastFullReconcileMs] proves: with the module off the queue returns 0 and records nothing.
     */
    private suspend fun full() {
        val before = readCursor().lastFullReconcileMs
        scanner.reconcile()
        val after = readCursor().lastFullReconcileMs
        if (after != null && after != before) {
            val now = clock()
            write { if (it.initialScanDoneMs == null) it.copy(initialScanDoneMs = now) else it }
        }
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
        val anchor = if (anchored) readAnchor() else null
        scanner.reconcile()
        if (anchored) write { it.copy(sequence = anchor, bootCount = boot) }
    }

    @Suppress("TooGenericExceptionCaught") // No anchor is safe: the next run reconciles again.
    private fun readAnchor(): Int? =
        try {
            apps.changedSince(0)?.sequence ?: 0
        } catch (e: Exception) {
            safeLog("app scan: changed packages unreadable, no anchor", e)
            null
        }

    /** The apps with a capability active now, re-scored; a set that cannot be read is left out. */
    private suspend fun rescoreActive() {
        val caps = apps.capabilities()
        val names = listOfNotNull(caps.accessibility, caps.deviceAdmins, caps.notificationListeners).flatten().toSet()
        if (names.isNotEmpty()) scanner.rescore(names)
    }

    private fun reconcileDue(stored: ScanCursor): Boolean {
        val last = stored.lastFullReconcileMs ?: return true
        // Same form as the queue's retry: a clock that went back reconciles too.
        return clock() - last !in 0 until DAY_MS
    }

    @Suppress("TooGenericExceptionCaught") // An unreadable cursor (IOException) is an empty one: a full reconcile.
    private suspend fun readCursor(): ScanCursor =
        try {
            cursor.cursor.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor unreadable", e)
            ScanCursor()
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
