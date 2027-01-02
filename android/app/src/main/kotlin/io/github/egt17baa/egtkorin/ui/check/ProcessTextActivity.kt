// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import io.github.egt17baa.egtkorin.ui.theme.enableDarkEdgeToEdge

/**
 * Reads «Comprobar con EgtKorin» (`ACTION_PROCESS_TEXT`) as hostile input: only `EXTRA_PROCESS_TEXT`, as a
 * `CharSequence` kept as plain text (its spans, links included, dropped); `EXTRA_PROCESS_TEXT_READONLY` is ignored
 * (always read-only). Anything else, an empty text or an extra that does not read, is null.
 */
object ProcessTextIntake {
    // A hostile extra may throw anything while it is read: nothing came. Nothing is logged from ui/check (§11 bis.6).
    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    fun read(intent: Intent?): String? =
        try {
            intent
                ?.takeIf { it.action == Intent.ACTION_PROCESS_TEXT }
                ?.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)
                ?.toString()
                ?.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
}

/**
 * «Comprobar con EgtKorin» in the menu of a text selection (Plan 5c Task 23; spec §2.1, §5): exported, `PROCESS_TEXT`
 * of `text/plain` only (`android/expected-exported.txt`). It checks the selected text with the link checker, off the
 * main thread (refused, never cut, over 65 536 bytes), and shows the result itself. It never calls `setResult` (the
 * selection is never replaced), never forwards the intent or starts anything by itself (the camera only on a tap on
 * «Escanear QR», [CheckEntryRoute]), and stores nothing: after a process death the screen opens empty.
 *
 * Android starts it for a result, so it runs in the task of the app the text came from: `excludeFromRecents` and
 * `taskAffinity=""` do not keep it out of that task's entry in the recents. [keepOutOfRecentsThumbnail] does: no
 * snapshot of this screen (the text, the verdict) is taken for the recents, so none of it is written to disk.
 */
class ProcessTextActivity : ComponentActivity() {
    private val model by viewModels<CheckViewModel> { CheckEntry.factory(application) }
    private val liveScan = CheckEntry.liveScan()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        keepOutOfRecentsThumbnail()
        enableDarkEdgeToEdge()
        // A recreated screen already checked its text (the view model kept the result).
        if (savedInstanceState == null) ProcessTextIntake.read(intent)?.let(model::checkShared)
        setContent { AuroraTheme { CheckEntryRoute(model, liveScan, ::finish) } }
    }
}
