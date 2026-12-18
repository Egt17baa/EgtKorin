// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.lists.readBounded
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** A tracker's display name and its category in `trackers.json` (`ads`, `analytics`, `crash`, `marketing`). */
data class TrackerInfo(
    val name: String,
    val category: String,
)

/**
 * The project's tracker signatures (`data/trackers.json`, shipped as the APK asset `trackers.json` by the Gradle task
 * `copyTrackers`). [open] gives a fresh stream of the asset (AppGraph: `{ assets.open("trackers.json") }`). The engine
 * validates it again when a scan context is opened (`nativeScanOpen`); [entries] applies the same rules
 * (docs/formats.md, «trackers.json»), so the app and the engine accept and refuse the same documents: the shared
 * fixtures `fixtures/json/trackers/` pin it (decisions-7 §18.4).
 */
class TrackerSignatures(
    private val open: () -> InputStream,
) {
    private val text: String by lazy { open().use { utf8(readBounded(it, MAX_BYTES)) } }

    /**
     * The document, read once and at most 1 MiB (the limit of `nativeScanOpen`). Throws [IOException] if the asset is
     * missing, longer than that, or not UTF-8 (never decoded with replacement characters, which the engine would read
     * as text).
     */
    fun json(): String = text

    /** Name and category by tracker id. Throws [IOException] if the document is malformed. */
    fun entries(): Map<String, TrackerInfo> =
        trackers { tracker, id ->
            TrackerInfo(
                tracker["name"] as? String ?: throw JsonException("name"),
                tracker["category"] as? String ?: throw JsonException("category"),
            ).let { id to it }
        }

    /**
     * Each tracker of the document, by id, through [entry]; a document the engine would refuse (any rule of
     * docs/formats.md, «trackers.json») is an [IOException].
     */
    private fun <T> trackers(entry: (Map<*, *>, String) -> Pair<String, T>): Map<String, T> =
        try {
            val root = MiniJson.parse(text) as? Map<*, *> ?: throw JsonException("document")
            need(root.keys == ROOT_KEYS, "fields")
            need(root["format"] == 1L, "format")
            need(root["license"] == LICENSE, "license")
            val trackers = root["trackers"] as? List<*> ?: throw JsonException("trackers")
            need(trackers.size <= MAX_TRACKERS, "too many trackers")
            val ids = HashSet<String>()
            trackers.associate { item ->
                val tracker = item as? Map<*, *> ?: throw JsonException("tracker")
                val id = valid(tracker)
                need(ids.add(id), "duplicate id")
                entry(tracker, id)
            }
        } catch (e: JsonException) {
            throw IOException("malformed trackers.json: ${e.message}", e)
        }

    private companion object {
        const val MAX_BYTES = 1 shl 20
        const val LICENSE = "Apache-2.0"

        /** The analyzer reply's caps (docs/formats.md, «Respuesta del analizador»). */
        const val MAX_TRACKERS = 256
        const val MAX_ID_BYTES = 64
        const val MIN_PREFIX_BYTES = 3
        const val ASCII = 0x80
        val ROOT_KEYS = setOf("format", "license", "trackers")
        val TRACKER_KEYS = setOf("id", "name", "category", "prefixes")
        val CATEGORIES = setOf("ads", "analytics", "crash", "marketing")
        val ID = Regex("[a-z0-9-]{1,$MAX_ID_BYTES}")

        fun need(
            ok: Boolean,
            what: String,
        ) {
            if (!ok) throw JsonException(what)
        }

        /** The id of [tracker] if it follows every rule of a signature, as `TrackerDb::from_json` checks them. */
        fun valid(tracker: Map<*, *>): String {
            need(tracker.keys == TRACKER_KEYS, "tracker fields")
            val id = tracker["id"] as? String ?: throw JsonException("id")
            need(ID.matches(id), "id")
            need((tracker["name"] as? String)?.isNotEmpty() == true, "name")
            need(tracker["category"] in CATEGORIES, "category")
            val prefixes = tracker["prefixes"] as? List<*> ?: throw JsonException("prefixes")
            need(prefixes.isNotEmpty(), "prefixes")
            for (p in prefixes) {
                need(
                    p is String && p.length >= MIN_PREFIX_BYTES && p.all { it.code < ASCII } && p.startsWith('L') &&
                        p.endsWith('/'),
                    "prefix",
                )
            }
            return id
        }

        /** [bytes] as UTF-8, refusing malformed input instead of replacing it. */
        fun utf8(bytes: ByteArray): String =
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
    }
}
