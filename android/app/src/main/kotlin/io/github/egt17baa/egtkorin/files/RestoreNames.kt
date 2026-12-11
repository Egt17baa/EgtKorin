// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * The names a restored file may take (spec Plan 5b §5.6): its own name first, then «name (suffix).ext», then
 * «name (suffix 2).ext» and on; the suffix is the localised `files_restored_name_suffix` («restaurado»). Restoring
 * never overwrites: each candidate is created exclusively, and a taken one moves on to the next.
 */
object RestoreNames {
    /** The most bytes a file name may have in UTF-8 (`NAME_MAX`). */
    const val MAX_NAME_BYTES = 255

    /**
     * Candidate [n] for [original]: [original] itself for 0, «base (suffix).ext» for 1, «base (suffix n).ext» from 2
     * on. The extension is what follows the last dot that is not the first character («.hidden» has none). When the
     * candidate would pass [MAX_NAME_BYTES], the base is shortened, never cutting a character in two.
     */
    fun candidate(
        original: String,
        n: Int,
        suffix: String,
    ): String {
        require(n >= 0) { "n must not be negative" }
        if (n == 0) return original
        val dot = original.lastIndexOf('.')
        val (base, ext) = if (dot > 0) original.substring(0, dot) to original.substring(dot) else original to ""
        val tag = if (n == 1) " ($suffix)" else " ($suffix $n)"
        val room = MAX_NAME_BYTES - utf8Length(tag + ext)
        return shorten(base, room) + tag + ext
    }

    /**
     * Whether [name] may name a file in a folder: not empty, not `.` nor `..`, no `/` and no NUL, and at most
     * [MAX_NAME_BYTES] bytes in UTF-8.
     */
    fun valid(name: String): Boolean =
        name.isNotEmpty() &&
            name != "." &&
            name != ".." &&
            '/' !in name &&
            '\u0000' !in name &&
            utf8Length(name) <= MAX_NAME_BYTES

    private fun utf8Length(s: String): Int = s.toByteArray(Charsets.UTF_8).size

    /** The longest prefix of [s] of whole code points within [maxBytes] UTF-8 bytes. */
    private fun shorten(
        s: String,
        maxBytes: Int,
    ): String {
        if (utf8Length(s) <= maxBytes) return s
        var end = 0
        var bytes = 0
        while (end < s.length) {
            val next = s.offsetByCodePoints(end, 1)
            val width = utf8Length(s.substring(end, next))
            if (bytes + width > maxBytes) break
            bytes += width
            end = next
        }
        return s.substring(0, end)
    }
}
