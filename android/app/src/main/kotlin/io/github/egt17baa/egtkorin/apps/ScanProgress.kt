// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

/**
 * What the app scan queue is doing: [done] apps of [total] in the current call, [current] the package being looked at.
 * Not running: [IDLE].
 */
data class ScanProgress(
    val running: Boolean,
    val done: Int,
    val total: Int,
    val current: String?,
) {
    companion object {
        val IDLE = ScanProgress(running = false, done = 0, total = 0, current = null)
    }
}
