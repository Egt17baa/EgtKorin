// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.filter.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow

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
 * is logged and the next event is handled; only cancellation ends the collection.
 */
@Suppress("TooGenericExceptionCaught") // A collector contains its exceptions (global constraints).
suspend fun collectPackageEvents(
    events: Flow<PackageEvent>,
    scanner: AppScanner,
) {
    events.collect { event ->
        try {
            scanner.scanPackages(listOf(event.packageName))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: package event failed", e)
        }
    }
}
