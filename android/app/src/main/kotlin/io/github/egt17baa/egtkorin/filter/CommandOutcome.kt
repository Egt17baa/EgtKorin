// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.Job

/**
 * Calls [finish] exactly once, when [job] (from [SerialCommands.submit]) has ended, however it ended: ran,
 * dropped or abandoned. For a receiver's `goAsync()` result: finished from the command body instead, an
 * abandoned command would finish it late, a second time, and a dropped one never. Whatever [finish]
 * throws is logged and goes no further.
 */
internal fun finishWhenEnded(
    job: Job,
    finish: () -> Unit,
) {
    job.invokeOnCompletion { contained("finish after a filter command", finish) }
}

/**
 * Calls [report] once if [job] (from [SerialCommands.submit]) ends without its command having run to its
 * end: refused, dropped or abandoned. Whatever [report] throws is logged and goes no further.
 */
internal fun reportWhenDropped(
    job: Job,
    report: () -> Unit,
) {
    job.invokeOnCompletion { if (job.isCancelled) contained("report of a dropped filter command", report) }
}

@Suppress("TooGenericExceptionCaught") // a completion handler must never throw into whoever ends the job
private fun contained(
    what: String,
    block: () -> Unit,
) {
    try {
        block()
    } catch (e: Throwable) {
        safeLog("$what failed", e)
    }
}
