// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import android.content.Context

/**
 * The debug build's fault points for the emulator tests do nothing here: this build has no way to arm them, and
 * its DEX must not name them (the CI build job checks it).
 */
@Suppress("UNUSED_PARAMETER", "UnusedParameter")
object TestHooks {
    fun install(context: Context) = Unit

    fun point(name: String) = Unit
}
