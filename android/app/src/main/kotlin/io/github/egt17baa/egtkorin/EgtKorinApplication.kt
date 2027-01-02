// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Application
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.report.KeptDocuments

/**
 * Holds the main process's single [AppGraph]. The same class also starts the app's other processes: the isolated
 * `:analyzer` (`FileAnalyzerService`, which reads hostile files) and `:scan` (the camera capture of Plan 5c Task 21b,
 * same UID, not isolated). There, and in any process added later, it does nothing at all (no graph, no WorkManager,
 * no alert sweep, no quarantine recovery, no test hooks), and the graph cannot be built: only the process named
 * exactly as the package is the app (in the positive).
 */
class EgtKorinApplication : Application() {
    private val inMainProcess: Boolean by lazy { processNameCheck() == packageName }

    val graph: AppGraph by lazy {
        check(inMainProcess) { "no app graph outside the app's main process" }
        AppGraph(this)
    }

    override fun onCreate() {
        super.onCreate()
        if (!inMainProcess) return
        TestHooks.install(this)
        // Any screen of the app, a share or a selected text too: what runs from then on did not start by itself.
        registerActivityLifecycleCallbacks(ScreenOpened { graph.filter.launch { graph.bootLog.notByItself() } })
        // The app's own process: the alerts a dying process stored but did not post (Plan 5b §5.2), in the background.
        graph.sweepAlerts(SweepReason.APP_START)
        // What a dying process left half done in the quarantine (Plan 5b §5.6), in the background.
        graph.recoverQuarantine()
        // Before any screen: a save that a dying process left half done has no one else to let its document go.
        KeptDocuments(contentResolver).releaseAll()
    }

    internal companion object {
        /** This process's name (`<package>`, `<package>:analyzer…`, `<package>:scan`); replaced only by tests. */
        @Volatile
        internal var processNameCheck: () -> String = Application::getProcessName
    }
}
