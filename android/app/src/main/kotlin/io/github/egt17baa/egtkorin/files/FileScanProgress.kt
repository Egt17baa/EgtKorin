// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Where the file queue stands: [running] while a call holds it, [done] of [total] paths of the current call, and the
 * path in hand ([current], null between files). [IDLE] when nothing runs.
 */
data class FileScanProgress(
    val running: Boolean,
    val done: Int,
    val total: Int,
    val current: String?,
) {
    companion object {
        val IDLE = FileScanProgress(false, 0, 0, null)
    }
}

/**
 * What one pass of [FileScanQueue.scanPaths] did: [examined] paths it looked at (a temporary name or EgtKorin's own
 * folder is not looked at), [written] files whose final result it stored, [found] of those with a known match or a
 * risk, and whether it stopped after three analyzer deaths in a row ([stoppedForCrashes]). [ran] false: the pass did
 * not run at all (the module off or the access unreadable at that moment, review I-1 of lane 2): never «ran, 0
 * files».
 */
data class PassResult(
    val examined: Int,
    val written: Int,
    val found: Int,
    val stoppedForCrashes: Boolean,
    val ran: Boolean = true,
)
