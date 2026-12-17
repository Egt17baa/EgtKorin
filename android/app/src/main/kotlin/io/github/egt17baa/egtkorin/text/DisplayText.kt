// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.text

import java.lang.Character.UnicodeScript

/**
 * Text chosen by someone else (an app's label, a file name) as EgtKorin shows it (spec Plan 5b §6, «Resto de
 * CRY-018», and §5.7). Pure: no Android.
 */
object DisplayText {
    private const val ELLIPSIS = "…"

    /** The longest DNS name (RFC 1035): a longer shown domain is cut. */
    private const val DOMAIN_MAX = 253

    /**
     * Control and format characters (bidi overrides and isolates, zero-width marks) are removed, whitespace becomes
     * one space, the result is one line of at most [max] characters (code points; a longer one ends in «…»), and a
     * blank [text] becomes [fallback], cleaned the same way.
     */
    fun clean(
        text: String,
        fallback: String,
        max: Int = 40,
    ): String {
        val clean = oneLine(text).ifBlank { oneLine(fallback) }
        if (clean.codePointCount(0, clean.length) <= max) return clean
        val end = clean.offsetByCodePoints(0, max - 1)
        return clean.substring(0, end).trimEnd() + ELLIPSIS
    }

    /**
     * An app's label as an alert or a log shows it (general audit A-I4): [clean] with its 40 characters; null when
     * [label] is null or nothing of it is left, so the caller says «app desconocida» instead of an empty name.
     */
    fun label(label: String?): String? = label?.let { clean(it, "") }?.ifBlank { null }

    /**
     * A blocked domain as an alert or a log shows it (general audit A-I4): [clean], at most [DOMAIN_MAX] characters
     * (a DNS name's own limit). Only for showing it: the allow action keeps the domain as the filter gave it.
     */
    fun domain(domain: String): String = clean(domain, "?", DOMAIN_MAX)

    /**
     * True when one word (split at whitespace) has letters of more than one alphabet: the scripts of its code points,
     * without COMMON, INHERITED and UNKNOWN (digits, punctuation, emoji, combining marks). Japanese (Han with
     * hiragana and katakana) and Korean (Han with hangul) are one writing system each; Latin with kana is flagged.
     * Only `Character.UnicodeScript`, no confusables table (that is Plan 5c's).
     */
    fun mixesScripts(text: String): Boolean = text.split(WHITESPACE).any { word -> mixed(scriptsOf(word)) }

    private fun scriptsOf(word: String): Set<UnicodeScript> {
        val scripts = mutableSetOf<UnicodeScript>()
        word.codePoints().forEach { cp ->
            val script = UnicodeScript.of(cp)
            if (script !in NEUTRAL) scripts += script
        }
        return scripts
    }

    private fun mixed(scripts: Set<UnicodeScript>): Boolean =
        scripts.size > 1 && !JAPANESE.containsAll(scripts) && !KOREAN.containsAll(scripts)

    private fun oneLine(text: String): String {
        val out = StringBuilder(text.length)
        text.codePoints().forEach { cp ->
            if (Character.isWhitespace(cp) || Character.isSpaceChar(cp)) {
                out.append(' ')
            } else if (Character.getType(cp) !in HIDDEN) {
                out.appendCodePoint(cp)
            }
        }
        return out.toString().trim().replace(MULTI_SPACE, " ")
    }

    /** Control characters and format characters (bidi overrides and isolates, zero-width marks). */
    private val HIDDEN = setOf(Character.CONTROL.toInt(), Character.FORMAT.toInt())

    private val MULTI_SPACE = Regex(" {2,}")

    /** Every Unicode whitespace and space separator, as [oneLine] reads them. */
    private val WHITESPACE = Regex("[\\s\\p{Z}]+")

    private val NEUTRAL = setOf(UnicodeScript.COMMON, UnicodeScript.INHERITED, UnicodeScript.UNKNOWN)

    private val JAPANESE = setOf(UnicodeScript.HAN, UnicodeScript.HIRAGANA, UnicodeScript.KATAKANA)

    private val KOREAN = setOf(UnicodeScript.HAN, UnicodeScript.HANGUL)
}
