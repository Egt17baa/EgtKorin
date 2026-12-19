// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.update

/**
 * The 15-minute check's stamp and the clocks the ages are read on (audit C-4, K-3). R-115 (decisions-7 §38.1): a stamp
 * is always judged against a clock read at or after it. Each new 15-minute stamp, and each new end of a complete full
 * pass (the weekly stamp, which the module reads from the cursor), collects [FilesSources.clock] again, which reads the
 * clocks at once; a clock read before the stamp is never paired with it (that read a check that had just run as
 * «atrasada» for up to a minute, the age being negative). A stamp truly ahead of a clock read after it stays overdue:
 * no tolerance is widened. An unreadable record or clock is unknown: every age is overdue.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal suspend fun followAges(
    sources: FilesSources,
    state: MutableStateFlow<FilesModuleState>,
) {
    // Only a trigger: a failing cursor here stops nothing (the module's own read reports it); unread, it holds nothing.
    val fullEnds =
        sources.cursor
            .map { it.lastCompleteMs }
            .catch { }
            .onStart { emit(null) }
            .distinctUntilChanged()
    combine(sources.periodicLast, fullEnds) { stamp, _ -> stamp }
        .flatMapLatest { stamp -> sources.clock.map { now -> stamp to now } }
        .catch { emit(null to null) }
        .collect { (stamp, now) -> state.update { it.copy(periodicStamp = stamp, clock = now) } }
}
