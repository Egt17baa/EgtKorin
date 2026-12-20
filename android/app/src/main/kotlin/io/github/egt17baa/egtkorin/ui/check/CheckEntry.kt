// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Application
import android.net.Uri
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.QrRead

/**
 * The checker of the system entries (Plan 5c Task 23): «Compartir» with a text or an image's QR
 * (`ui.files.ShareActivity`) and «Comprobar con EgtKorin» ([ProcessTextActivity]). The same engine, QR reader and
 * clipboard as the app's own screen; its state lives only in the entry's view model, in memory.
 */
internal object CheckEntry {
    fun factory(application: Application): ViewModelProvider.Factory =
        viewModelFactory {
            initializer {
                val seams = overrides
                if (seams != null) {
                    CheckViewModel(seams.checkText, seams.checkQr, seams.readQr)
                } else {
                    val graph = (application as EgtKorinApplication).graph
                    val copy = clipboardCopier(application)
                    CheckViewModel(graph.linkChecker, graph.qrReader, graph.listsStore::active, copy)
                }
            }
        }

    /** Test seams (Robolectric has no app graph or engine); null in the app. */
    internal class Overrides(
        val checkText: suspend (String) -> CheckResult,
        val checkQr: suspend (String) -> CheckResult,
        val readQr: suspend (Uri) -> QrRead,
    )

    @Volatile
    internal var overrides: Overrides? = null
}
