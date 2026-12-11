// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

/** One list of a signed manifest, as the native verifier reported it. */
internal data class SignedList(
    val kind: String,
    val file: String,
    val sha256: String,
    val size: Long,
)

/** The parts of a verified manifest the updater needs. */
internal data class SignedManifest(
    val generatedAtUnix: Long,
    val lists: List<SignedList>,
) {
    companion object {
        /**
         * Parses the JSON of `nativeVerifyManifest`. Throws [JsonException] if it is malformed or not
         * acceptable to the app: no lists, two lists of one kind, a negative size, or a file name that
         * is not `<kind>-<16 first hex of sha256>.<kfl|khs>` (what `korin manifest check` enforces before
         * signing; refusing anything else here means no signed name reaches the file system unchecked).
         */
        fun parse(json: String): SignedManifest {
            val root = MiniJson.parse(json).asObject("manifest info")
            val generatedAt = root.long("generated_at_unix")
            val lists = (root["lists"] as? List<*> ?: invalid("lists")).map(::parseList)
            if (lists.isEmpty()) invalid("no lists")
            if (lists.map { it.kind }.toSet().size != lists.size) invalid("two lists of one kind")
            return SignedManifest(generatedAt, lists)
        }

        private fun parseList(raw: Any?): SignedList {
            val o = raw.asObject("list")
            val list = SignedList(o.string("kind"), o.string("file"), o.string("sha256"), o.long("size"))
            if (list.size < 0) invalid("negative size")
            val named = ListFileNames.kindOf(list.file) == list.kind
            if (!named || list.file != ListFileNames.expected(list.kind, list.sha256)) invalid("unexpected file name")
            return list
        }

        private fun invalid(what: String): Nothing = throw JsonException(what)

        private fun Any?.asObject(what: String): Map<*, *> = this as? Map<*, *> ?: invalid("$what is not an object")

        private fun Map<*, *>.string(key: String): String = this[key] as? String ?: invalid(key)

        private fun Map<*, *>.long(key: String): Long = this[key] as? Long ?: invalid(key)
    }
}
