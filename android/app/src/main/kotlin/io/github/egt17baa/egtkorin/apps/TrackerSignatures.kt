// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.lists.readBounded
import java.io.IOException
import java.io.InputStream

/**
 * The project's tracker signatures (`data/trackers.json`, shipped as the APK asset `trackers.json` by the Gradle task
 * `copyTrackers`). [open] gives a fresh stream of the asset (AppGraph: `{ assets.open("trackers.json") }`). The format
 * and licence are validated by the engine when a scan context is opened (`nativeScanOpen`), not here.
 */
class TrackerSignatures(
    private val open: () -> InputStream,
) {
    private val text: String by lazy { open().use { String(readBounded(it, MAX_BYTES), Charsets.UTF_8) } }

    /**
     * The document, read once and at most 1 MiB (the limit of `nativeScanOpen`). Throws [IOException] if the asset is
     * missing or longer than that.
     */
    fun json(): String = text

    /** Display name by tracker id, for the app's detail screen. Throws [IOException] if the document is malformed. */
    fun names(): Map<String, String> =
        try {
            val root = MiniJson.parse(text) as? Map<*, *> ?: throw JsonException("document")
            val trackers = root["trackers"] as? List<*> ?: throw JsonException("trackers")
            trackers.associate { entry ->
                val tracker = entry as? Map<*, *> ?: throw JsonException("tracker")
                (tracker["id"] as? String ?: throw JsonException("id")) to
                    (tracker["name"] as? String ?: throw JsonException("name"))
            }
        } catch (e: JsonException) {
            throw IOException("malformed trackers.json: ${e.message}", e)
        }

    private companion object {
        const val MAX_BYTES = 1 shl 20
    }
}
