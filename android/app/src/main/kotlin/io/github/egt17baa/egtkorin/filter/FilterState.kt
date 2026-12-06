// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.MutableStateFlow

/** What the DNS filter is doing right now (spec Plan 4 §6.3, §6.4). */
sealed interface FilterState {
    data object Off : FilterState

    data object Starting : FilterState

    /** Filtering. [missing]: categories that are switched off or have no list installed yet. */
    data class Active(
        val missing: Set<FilterCategory>,
    ) : FilterState

    /** Pass-through inside the tunnel until [untilMs] (`Settings.PAUSED_UNTIL_REENABLED`: until resumed). */
    data class Paused(
        val untilMs: Long,
    ) : FilterState

    /** The filter failed repeatedly under "Block connections without VPN": unfiltered pass-through. */
    data object Fallback : FilterState

    /** The filter stopped because of an error and the tunnel is closed. */
    data class Error(
        val reason: String,
    ) : FilterState
}

/** The process's filter status, written by the VPN service and read by the UI ([FilterController]). */
class FilterStatus {
    val state = MutableStateFlow<FilterState>(FilterState.Off)

    /** Strict private DNS is on: Android sends DNS over TLS to that server and the filter sees nothing. */
    val privateDnsBypass = MutableStateFlow(false)
}

/** Logs a warning; never throws (`android.util.Log` is a throwing stub in plain JVM unit tests). */
internal fun safeLog(
    message: String,
    e: Throwable? = null,
) {
    try {
        android.util.Log.w("EgtKorin", message, e)
    } catch (_: RuntimeException) {
        // Nothing else to do: logging must never be the thing that fails.
    }
}
