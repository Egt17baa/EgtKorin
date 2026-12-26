// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

/** An app was installed, updated or removed (the dynamic receiver, Task 11). */
sealed interface PackageEvent {
    val packageName: String

    data class Changed(
        override val packageName: String,
    ) : PackageEvent

    data class Removed(
        override val packageName: String,
    ) : PackageEvent
}

/**
 * Scans the package of each event as it comes: a removed app has no facts any more, so its row is deleted. A failure
 * is logged and the next event is handled; only cancellation ends the collection. [scanner] is asked for at each
 * event, not when the collection starts (which may be on the main thread, before a service's receiver).
 */
@Suppress("TooGenericExceptionCaught") // A collector contains its exceptions (global constraints).
suspend fun collectPackageEvents(
    events: Flow<PackageEvent>,
    scanner: () -> AppScanner,
) {
    events.collect { event ->
        try {
            scanner().scanPackages(listOf(event.packageName))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: package event failed", e)
        }
    }
}

/**
 * The one collector of [events], started once for all who ask. [start] returns only when it is subscribed, also to one
 * who asks while another is still starting it: a receiver registered after it never sends an event that nobody hears.
 */
class PackageCollector(
    private val scope: CoroutineScope,
    private val events: Flow<PackageEvent>,
    private val scanner: () -> AppScanner,
) {
    // One lock for all who ask: the second one waits here while the first one subscribes.
    private val collecting: Job by lazy {
        scope.launch(start = CoroutineStart.UNDISPATCHED) { collectPackageEvents(events, scanner) }
    }

    fun start() {
        collecting.start()
    }
}
