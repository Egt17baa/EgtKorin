// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.filter.AllowResult
import io.github.egt17baa.egtkorin.filter.FilterControls
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

/** [FilterControls] double: records every command as a string, keeps the exceptions in memory. */
internal class FakeFilterControls : FilterControls {
    override val state = MutableStateFlow<FilterState>(FilterState.Off)
    override val privateDnsBypass = MutableStateFlow(StrictPrivateDns.NO)
    override val operatorFallback = MutableStateFlow(false)
    override val listsLoadedAtUnix = MutableStateFlow<Long?>(null)
    val calls = mutableListOf<String>()
    val allowed = MutableStateFlow<List<AllowedDomainEntity>>(emptyList())
    var allowThrows = false
    var allowFull = false

    override fun start() {
        calls += "start"
    }

    override fun stop() {
        calls += "stop"
    }

    override fun pause(untilMs: Long) {
        calls += "pause:$untilMs"
    }

    override fun resume() {
        calls += "resume"
    }

    override fun setCategory(
        c: FilterCategory,
        enabled: Boolean,
    ) {
        calls += "category:$c:$enabled"
    }

    override suspend fun allow(
        domain: String,
        categories: Set<FilterCategory>,
    ): AllowResult {
        check(!allowThrows) { "database closed" }
        val name = DomainNames.normalize(domain)
        val result =
            when {
                name == null -> AllowResult.INVALID
                allowFull -> AllowResult.FULL
                else -> AllowResult.ADDED
            }
        if (name != null && result == AllowResult.ADDED) {
            val others = allowed.value.filter { it.domain != name }
            // As the write path: a union with what the domain had.
            val had =
                allowed.value
                    .firstOrNull { it.domain == name }
                    ?.categories
                    .orEmpty()
            allowed.value = (others + AllowedDomainEntity(name, 1, had + categories)).sortedBy { it.domain }
            calls += if (categories == UserException.DEFAULT) "allow:$name" else "allow:$name:${categories.sorted()}"
        }
        return result
    }
}

/** In-memory [SettingsRepository]. */
internal class MemorySettings(
    initial: Settings = Settings(),
) : SettingsRepository {
    val state = MutableStateFlow(initial)
    override val settings: Flow<Settings> = state

    override suspend fun update(transform: (Settings) -> Settings) {
        state.value = transform(state.value)
    }
}

/** Collects what the code under test logs instead of calling `android.util.Log`. */
internal class RecordingLog : (String, Throwable?) -> Unit {
    val entries = mutableListOf<Pair<String, Throwable?>>()

    override fun invoke(
        message: String,
        error: Throwable?,
    ) {
        entries += message to error
    }
}

internal const val DAY_MS = 24L * 60 * 60 * 1000
