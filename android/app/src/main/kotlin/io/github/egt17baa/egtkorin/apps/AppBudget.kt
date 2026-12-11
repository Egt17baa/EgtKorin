// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

/**
 * The budget of one app's analysis (spec Plan 5b §5.11, «Plazo para una app entera»): [totalMs] of time and
 * [dexBytes] of uncompressed DEX for the whole app, both steps and every call together, not per call. The engine
 * returns no elapsed time, so the budget measures it itself on [clock] (a monotonic clock in milliseconds, e.g.
 * `SystemClock.elapsedRealtime`), from the moment it is created. One budget per app and per analysis; not
 * thread-safe (the queue uses it from one coroutine at a time).
 */
class AppBudget(
    private val totalMs: Long = TIME_MS,
    dexBytes: Long = DEX_BYTES,
    private val clock: () -> Long,
) {
    private val startMs = clock()
    private var dexLeft = dexBytes.coerceAtLeast(0)

    /**
     * The time left, never below 0 and never above [totalMs] (a clock that went back counts as no time spent). The
     * caller never calls the engine or the analyzer with 0 left [S4].
     */
    fun remainingMs(): Long = (totalMs - (clock() - startMs).coerceAtLeast(0)).coerceIn(0, totalMs)

    /** The uncompressed DEX bytes left for the tracker step's calls. */
    fun remainingDex(): Long = dexLeft

    /**
     * Subtracts what a tracker call read ([bytes], its `dex_bytes`), never below 0: the engine counts a probe byte that
     * can be one past what it was given.
     */
    fun spendDex(bytes: Long) {
        dexLeft = (dexLeft - bytes.coerceAtLeast(0)).coerceAtLeast(0)
    }

    companion object {
        /** The time of one app's analysis: 90 s for the whole app (spec Plan 5b §5.11). */
        const val TIME_MS = 90_000L

        /** The uncompressed DEX of one app's tracker step: 512 MiB for the whole app. */
        const val DEX_BYTES = 512L shl 20
    }
}
