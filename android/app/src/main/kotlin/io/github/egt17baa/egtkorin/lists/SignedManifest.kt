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

/**
 * The parts of a verified manifest the updater needs. [ignored] counts the entries of a kind this version does not
 * know: the engine's `ignored`, plus any such entry it still listed. They are never downloaded,
 * loaded or installed. [withheld]: the known kinds the channel withheld in that publication (FP-3, FP-7), never also
 * in [lists]; a fault, never «this generation does not carry that kind». [incomplete]: the kinds of [lists] that were
 * published with considerably less than usual; the manifest does not say why.
 */
internal data class SignedManifest(
    val generatedAtUnix: Long,
    val lists: List<SignedList>,
    val ignored: Int = 0,
    val withheld: Set<String> = emptySet(),
    val incomplete: Set<String> = emptySet(),
) {
    /** The kinds the manifest names in [lists] (FP-7): what this generation checks. */
    val named: Set<String> get() = lists.map { it.kind }.toSet()

    companion object {
        /**
         * Parses the JSON of `nativeVerifyManifest`. Throws [JsonException] if it is malformed or not
         * acceptable to the app: no lists of a known kind, two lists of one kind, a negative size, or a file
         * name that is not `<kind>-<16 first hex of sha256>.<kfl|khs|kps>` (what `korin manifest check`
         * enforces before signing; refusing anything else here means no signed name reaches the file system
         * unchecked). The engine leaves out an entry of a kind it does not know and counts it in `ignored`
         * (absent in an older engine: 0); one it still lists anyway is skipped here too, whole, without reading
         * any other field of it, and counted with them. A known kind stays strict. `withheld` (FP-3,
         * FP-7; absent in an older engine: none) is an array of kind names: one this version does not know is dropped,
         * as the engine does; a repeated kind, or one also in `lists`, is refused.
         * `incomplete` is read by [incompleteKinds].
         */
        fun parse(json: String): SignedManifest {
            val root = MiniJson.parse(json).asObject("manifest info")
            val generatedAt = root.long("generated_at_unix")
            val engineIgnored = root["ignored"]?.let { it as? Long ?: invalid("ignored") } ?: 0L
            if (engineIgnored !in 0..Int.MAX_VALUE) invalid("ignored")
            val raw = root["lists"] as? List<*> ?: invalid("lists")
            val (known, unknown) = raw.partition { it.asObject("list").string("kind") in ListFileNames.KINDS }
            val lists = known.map(::parseList)
            if (lists.isEmpty()) invalid("no lists")
            if (lists.map { it.kind }.toSet().size != lists.size) invalid("two lists of one kind")
            val withheld = withheld(root["withheld"])
            if (lists.any { it.kind in withheld }) invalid("a kind both listed and withheld")
            val ignored = Math.addExact(engineIgnored.toInt(), unknown.size)
            val incomplete = incompleteKinds(root, lists.map { it.kind }.toSet())
            return SignedManifest(generatedAt, lists, ignored, withheld, incomplete)
        }

        private fun withheld(raw: Any?): Set<String> {
            if (raw == null) return emptySet()
            val names = (raw as? List<*> ?: invalid("withheld")).map { it as? String ?: invalid("withheld kind") }
            if (names.toSet().size != names.size) invalid("a kind withheld twice")
            return names.filter { it in ListFileNames.KINDS }.toSet()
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

/**
 * The `incomplete` kinds of the manifest info [root], whose known lists are of the kinds [listed]: those that came out
 * with considerably less than usual. As strict as `withheld`: absent (an older engine) is none; anything but an array
 * of names, `null` included, a name twice, or a known kind that is not [listed] (and so one also withheld) throws
 * [JsonException]. A kind this version does not know is dropped.
 */
internal fun incompleteKinds(
    root: Map<*, *>,
    listed: Set<String>,
): Set<String> {
    if ("incomplete" !in root) return emptySet()
    val names = (root["incomplete"] as? List<*>)?.map { it as? String }
    if (names == null || null in names) throw JsonException("incomplete: not a list of names")
    val known = names.filterNotNull().filter { it in ListFileNames.KINDS }.toSet()
    val bad = names.toSet().size != names.size || !listed.containsAll(known)
    if (bad) throw JsonException("incomplete: a kind twice, or one that is not listed")
    return known
}
