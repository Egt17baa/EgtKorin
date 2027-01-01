// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
    /**
     * Give system apps the full analysis (permissions, capabilities and trackers, as for the other apps). Off: they are
     * only compared with the known-malware hash list (`NOT_RATED`), unless the batch suspects root.
     */
    val scanSystemApps: Boolean = false,
    /**
     * The file antimalware (Plan 5b): off until the user turns it on (spec §5.9, §5.10): updating EgtKorin never asks
     * for a permission, never moves a file and never lowers the shield.
     */
    val filesEnabled: Boolean = false,
    /** «Vigilancia en tiempo real» (spec §5.4): on; off, new files are checked every 15 minutes instead. */
    val realtimeWatch: Boolean = true,
    /**
     * The person has read, before the filter was turned on for the first time, where its queries go and that they are
     * not encrypted, and has accepted it: asked again at each try until then, and never after.
     */
    val filterNoticeAccepted: Boolean = false,
) {
    companion object {
        const val PAUSED_UNTIL_REENABLED = Long.MAX_VALUE
    }
}
