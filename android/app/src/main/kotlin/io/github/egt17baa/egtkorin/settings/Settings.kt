// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.settings

/** DNS resolver the filter forwards allowed queries to. */
enum class Upstream { QUAD9, CLOUDFLARE, OPERATOR }

/** Block-list categories the filter can apply; the names match the engine's `ads|trackers|phishing|malware`. */
enum class FilterCategory { ADS, TRACKERS, PHISHING, MALWARE }

/** User settings (spec Plan 4 §6.6). The defaults are what a fresh install gets. */
data class Settings(
    val filterEnabled: Boolean = false,
    /** 0 = not paused; [PAUSED_UNTIL_REENABLED] = paused until the user turns the filter back on. */
    val pausedUntilMs: Long = 0,
    val upstream: Upstream = Upstream.QUAD9,
    val categories: Set<FilterCategory> = FilterCategory.entries.toSet(),
    /** List updates only on unmetered networks (Wi-Fi); false = on any network. */
    val updateOnlyUnmetered: Boolean = true,
    /** Scan the installed apps (off until the user turns it on). */
    val appScanEnabled: Boolean = false,
    /** Also scan system apps, against the hash list only. */
    val scanSystemApps: Boolean = false,
) {
    companion object {
        const val PAUSED_UNTIL_REENABLED = Long.MAX_VALUE
    }
}
