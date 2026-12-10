// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.app.Application
import io.github.egt17baa.egtkorin.analyzer.isAnalyzerProcess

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
        // The app's own process: nothing starts here yet.
    }

    internal companion object {
        /** Whether this process is the isolated analyzer; replaced only by tests. */
        @Volatile
        internal var analyzerProcessCheck: () -> Boolean = ::isAnalyzerProcess
    }
}
