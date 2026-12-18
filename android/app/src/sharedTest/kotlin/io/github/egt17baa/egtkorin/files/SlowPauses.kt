// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Row 3b's check that its two pauses happened (director decisions 7 §18.2; review-mx2 m1, review-mx3 m-a): without
 * them the row is rows 1 and 3 again and proves nothing more. Plain numbers, proven on the JVM (`SlowPausesTest`);
 * `RealtimeMatrixTest.row03b_slow_download` feeds it what the writer and the loopback server measured.
 */
object SlowPauses {
    /**
     * Why the pauses did not happen, or null when both did: the writer's measured gap between its two halves
     * ([writeGapMs]; -1 when the writer did not say) and its call's time ([writeMs]), and every pause the server
     * measured ([serverPausesMs]; at least one, every one) and the download's time ([downloadMs]), each at least
     * [wantMs].
     */
    fun missing(
        writeGapMs: Long,
        writeMs: Long,
        serverPausesMs: List<Long>,
        downloadMs: Long,
        wantMs: Long,
    ): String? {
        val writer = writeGapMs >= wantMs && writeMs >= wantMs
        val server = serverPausesMs.isNotEmpty() && serverPausesMs.all { it >= wantMs } && downloadMs >= wantMs
        return when {
            !writer -> "the writer's pause did not happen: gap $writeGapMs ms, call $writeMs ms, want $wantMs"
            !server -> "the server's pause did not happen: $serverPausesMs ms, download $downloadMs ms, want $wantMs"
            else -> null
        }
    }
}
