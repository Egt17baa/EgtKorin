// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.egt17baa.egtkorin.EgtKorinApplication

/**
 * A file alert was swiped away (not exported: only this app's immutable pending intents reach it): it is reported to
 * the alerts as seen ([FileIntents.seenOf], I-2). Anything else is ignored; nothing here moves or changes a file.
 */
class FileActionReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val app = context.applicationContext as? EgtKorinApplication ?: return
        FileIntents.seenOf(intent)?.let { (tag, token) -> app.graph.fileAlerts.seen(tag, token) }
    }
}
