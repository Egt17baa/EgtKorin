// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import java.net.IDN
import java.util.Locale

/** Domain normalization matching the engine's (`korin-core` `domain::normalize`), plus IDN to punycode. */
object DomainNames {
    private const val MAX_NAME = 253
    private const val MAX_LABEL = 63

    /**
     * Trims, drops one trailing dot, converts internationalized labels to punycode and lowercases.
     * Returns null for anything the engine would reject: empty, longer than 253 characters, an empty
     * or >63-character label, or characters outside `[a-z0-9-_.]`.
     */
    fun normalize(raw: String): String? {
        val trimmed = raw.trim().removeSuffix(".")
        val ascii = if (trimmed.isEmpty()) null else toAscii(trimmed)?.lowercase(Locale.ROOT)
        return ascii?.takeIf(::isEngineValid)
    }

    private fun toAscii(name: String): String? =
        try {
            IDN.toASCII(name)
        } catch (_: IllegalArgumentException) {
            null // label too long, malformed punycode...
        }

    private fun isEngineValid(name: String): Boolean =
        name.length <= MAX_NAME &&
            name.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' || it == '.' } &&
            name.split('.').none { it.isEmpty() || it.length > MAX_LABEL }
}
