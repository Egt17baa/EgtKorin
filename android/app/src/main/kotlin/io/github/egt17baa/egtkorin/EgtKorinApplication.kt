// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.app.Application

/** Holds the process's single [AppGraph]. */
class EgtKorinApplication : Application() {
    val graph: AppGraph by lazy { AppGraph(this) }
}
