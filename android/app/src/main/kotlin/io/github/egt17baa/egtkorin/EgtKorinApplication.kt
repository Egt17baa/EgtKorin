// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Application
import io.github.egt17baa.egtkorin.analyzer.isAnalyzerProcess
import io.github.egt17baa.egtkorin.apps.SweepReason

/**
 * Holds the process's single [AppGraph]. The same class also starts the isolated `:analyzer` process
 * (`FileAnalyzerService`): there it does nothing at all (no graph, no WorkManager, no sweep), and the graph cannot be
 * built, so nothing of the app's data or services can be reached from the process that reads hostile files.
 */
class EgtKorinApplication : Application() {
    private val inAnalyzer: Boolean by lazy { analyzerProcessCheck() }

    val graph: AppGraph by lazy {
        check(!inAnalyzer) { "no app graph in the isolated analyzer process" }
        AppGraph(this)
    }

    override fun onCreate() {
        super.onCreate()
        if (inAnalyzer) return
        TestHooks.install(this)
        // The app's own process: the alerts a dying process stored but did not post (Plan 5b §5.2), in the background.
        graph.sweepAlerts(SweepReason.APP_START)
        // What a dying process left half done in the quarantine (Plan 5b §5.6), in the background.
        graph.recoverQuarantine()
    }

    internal companion object {
        /** Whether this process is the isolated analyzer; replaced only by tests. */
        @Volatile
        internal var analyzerProcessCheck: () -> Boolean = ::isAnalyzerProcess
    }
}
