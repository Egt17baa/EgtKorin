// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.lists.SnapshotState

sealed interface EngineStatus {
    data class Ready(
        val version: String,
    ) : EngineStatus

    data object Unavailable : EngineStatus
}

enum class ModuleKind { Antivirus, Antiphishing, Ads, Trackers }

enum class ModuleStatus { NotActive, Active }

data class ModuleCard(
    val kind: ModuleKind,
    val status: ModuleStatus = ModuleStatus.NotActive,
    val count: Int? = null,
)

sealed interface Shield {
    /** The startup check is still running. */
    data object Checking : Shield

    /**
     * Only when the engine is ready, the lists verified and every module active. Unreachable until Plans 4 and 5
     * activate the modules: do not construct it elsewhere, and do not show "You are protected" before then.
     */
    data object Protected : Shield

    data class Partial(
        val missing: List<ModuleKind>,
    ) : Shield

    data object Unavailable : Shield
}

data class HomeState(
    val engine: EngineStatus,
    val lists: SnapshotState,
    val modules: List<ModuleCard> = ModuleKind.entries.map { ModuleCard(it) },
    val checking: Boolean = true,
) {
    val shield: Shield
        get() =
            when {
                checking -> Shield.Checking
                engine !is EngineStatus.Ready -> Shield.Unavailable
                // Every module feeds on the lists, so unverified lists leave all of them without footing.
                lists !is SnapshotState.Verified -> Shield.Partial(modules.map { it.kind })
                else ->
                    modules.filter { it.status != ModuleStatus.Active }.map { it.kind }.let { missing ->
                        if (missing.isEmpty() && modules.isNotEmpty()) Shield.Protected else Shield.Partial(missing)
                    }
            }
}
