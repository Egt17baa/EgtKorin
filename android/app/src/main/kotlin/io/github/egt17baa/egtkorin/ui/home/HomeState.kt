// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.filter.ENGINE_UNAVAILABLE_REASON
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.ListsAge

sealed interface EngineStatus {
    data class Ready(
        val version: String,
    ) : EngineStatus

    data object Unavailable : EngineStatus
}

/**
 * The home screen's module cards, each with the filter category its switch controls. The antivirus card switches
 * the malware-site category (the app scanner joins it in Plan 5).
 */
enum class ModuleKind(
    val category: FilterCategory,
) {
    Antivirus(FilterCategory.MALWARE),
    Antiphishing(FilterCategory.PHISHING),
    Ads(FilterCategory.ADS),
    Trackers(FilterCategory.TRACKERS),
}

enum class ModuleStatus {
    /** Off: the filter is not filtering or the user switched the category off. */
    NotActive,

    /** Filtering. */
    Active,

    /** Switched on, but its list is not installed yet. */
    NotReady,
}

data class ModuleCard(
    val kind: ModuleKind,
    /** The user's switch (settings), whatever the filter is doing. */
    val enabled: Boolean,
    val status: ModuleStatus,
)

/** What the shield says. Only [Protected] says «Estás protegido». */
sealed interface Shield {
    /** The startup check is still running. */
    data object Checking : Shield

    /** The engine cannot run on this device. */
    data object Unavailable : Shield

    /** The filter state or the settings could not be read: never shown as protected. */
    data object Unknown : Shield

    data object Off : Shield

    data object Starting : Shield

    /** Filtering with phishing and malware on and no private DNS bypass (spec Plan 4 §4, §6.5). */
    data object Protected : Shield

    /** Filtering, but phishing or malware is switched off ([disabled]) or has no list yet ([notReady]). */
    data class Partial(
        val disabled: Set<FilterCategory>,
        val notReady: Set<FilterCategory>,
    ) : Shield

    /** Strict private DNS: Android sends DNS elsewhere and the filter sees nothing. */
    data object PrivateDns : Shield

    data class Paused(
        val untilMs: Long,
    ) : Shield

    /** The filter failed and restarts soon; meanwhile DNS works unfiltered (re-review N5). */
    data object Retrying : Shield

    /** Pass-through after repeated failures under "Block connections without VPN": unfiltered internet. */
    data object Fallback : Shield

    /** The filter stopped because of an error ([engineUnavailable]: the native engine is missing). */
    data class Error(
        val engineUnavailable: Boolean,
    ) : Shield
}

/** The categories whose absence means the phone is not protected (ads and trackers are comfort, not safety). */
val DANGEROUS: Set<FilterCategory> = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE)

data class HomeState(
    val engine: EngineStatus = EngineStatus.Unavailable,
    val checking: Boolean = true,
    val filter: FilterState = FilterState.Off,
    val privateDnsBypass: Boolean = false,
    val operatorFallback: Boolean = false,
    val settings: Settings = Settings(),
    /** `generated_at` of the installed lists (seconds), null while none are installed or it is unknown. */
    val listsInstalledAtUnix: Long? = null,
    val nowMs: Long = 0,
    /** Reading the settings failed (logged); retried with backoff, cleared by the next good read. */
    val settingsFailed: Boolean = false,
    /** Following the filter state failed (logged). */
    val filterFailed: Boolean = false,
) {
    /** Part of the state is unknown: the shield and the modules then claim nothing (fail-safe). */
    val failed: Boolean get() = settingsFailed || filterFailed

    val listsStale: Boolean get() = ListsAge.isStale(listsInstalledAtUnix, nowMs)

    val shield: Shield
        get() =
            when {
                checking -> Shield.Checking
                failed -> Shield.Unknown
                filter is FilterState.Error -> Shield.Error(filter.reason == ENGINE_UNAVAILABLE_REASON)
                engine !is EngineStatus.Ready -> Shield.Unavailable
                else -> filterShield(filter)
            }

    private fun filterShield(f: FilterState): Shield =
        when (f) {
            FilterState.Off -> Shield.Off
            FilterState.Starting -> Shield.Starting
            FilterState.Retrying -> Shield.Retrying
            is FilterState.Paused -> Shield.Paused(f.untilMs)
            FilterState.Fallback -> Shield.Fallback
            is FilterState.Error -> Shield.Error(f.reason == ENGINE_UNAVAILABLE_REASON)
            is FilterState.Active -> activeShield(f.missing)
        }

    private fun activeShield(missing: Set<FilterCategory>): Shield {
        val dangerous = missing intersect DANGEROUS
        return when {
            privateDnsBypass -> Shield.PrivateDns
            dangerous.isEmpty() -> Shield.Protected
            else -> Shield.Partial(dangerous - settings.categories, dangerous intersect settings.categories)
        }
    }

    val modules: List<ModuleCard>
        get() =
            ModuleKind.entries.map { kind ->
                val enabled = kind.category in settings.categories
                val active = filter as? FilterState.Active
                val status =
                    when {
                        failed || active == null || !enabled -> ModuleStatus.NotActive
                        kind.category in active.missing -> ModuleStatus.NotReady
                        else -> ModuleStatus.Active
                    }
                ModuleCard(kind, enabled, status)
            }
}
