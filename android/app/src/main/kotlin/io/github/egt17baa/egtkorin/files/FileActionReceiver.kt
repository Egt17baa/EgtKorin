// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.data.FileScanDao
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.safeLog

/** «Mover a cuarentena» from a risk alert: the stored risk at [path] whose hash was [sha256]. */
data class FileMoveRequest(
    val path: String,
    val sha256: String,
)

/**
 * What the receiver does with a [FileMoveRequest] [S21]: nothing unless [path][FileMoveRequest.path] has a stored row
 * that is still a risk with that hash; then [moveByUser] (`FileScanQueue.moveByUser`), which hashes the file again
 * and moves it only if it still has it. Never a file in the stalkerware list.
 */
class FileMoveAction(
    private val results: FileScanDao,
    private val moveByUser: suspend (String, String) -> MoveResult?,
) {
    suspend fun handle(request: FileMoveRequest): MoveResult? {
        val row = results.get(request.path) ?: return null
        val same = row.verdict == FileVerdict.RISK && row.sha256.equals(request.sha256, ignoreCase = true)
        // Alerted before it was in the stalkerware list: only its own screen moves it, after the warning.
        return if (same && !row.findings.sayListed()) moveByUser(request.path, request.sha256) else null
    }
}

/**
 * The receiver of «Mover a cuarentena» (not exported: only this app's immutable pending intents reach it). It reads
 * the request ([FileIntents.moveRequestOf]; anything else is ignored), then `goAsync` and the graph's
 * [FileMoveAction] in the background; the broadcast is finished when the move ends or after a short wait, whichever is
 * first (the move goes on). Every failure is logged. An alert swiped away, or its «Mover a cuarentena», is first
 * reported to the alerts as seen ([FileIntents.seenOf], I-2).
 */
class FileActionReceiver : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // A bug in the action must never crash the process.
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val app = context.applicationContext as? EgtKorinApplication ?: return
        FileIntents.seenOf(intent)?.let { (tag, token) -> app.graph.fileAlerts.seen(tag, token) }
        val request = FileIntents.moveRequestOf(intent) ?: return
        val pending = goAsync()
        try {
            app.graph.moveFromAlert(request) { pending.finish() }
        } catch (e: RuntimeException) {
            safeLog("file alert: move not started", e)
            pending.finish()
        }
    }
}
