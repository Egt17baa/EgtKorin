// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import io.github.egt17baa.egtkorin.text.DisplayText

/**
 * A text that somebody else chose, made fit for one line of a report: [text] has nothing that is not seen, that is seen
 * as a gap without being a space, or that piles up over the lines next to it.
 */
internal class ForeignText private constructor(
    val text: String,
    /** Characters were taken out. A line break, or several spaces, made one space do not count. */
    val changed: Boolean,
    /** It was longer. */
    val cut: Boolean,
) {
    companion object {
        /** Combining marks that one character may have. */
        private const val MARKS_MAX = 2

        /** [raw] with at most [max] characters (code points). */
        fun of(
            raw: String,
            max: Int,
        ): ForeignText {
            val out = StringBuilder(raw.length)
            var changed = false
            // None at the beginning nor after a space: it would go over what is before.
            var marks = MARKS_MAX
            raw.codePoints().forEach { cp ->
                val space = Character.isWhitespace(cp) || Character.isSpaceChar(cp)
                val mark = Character.getType(cp) in MARKS
                if (isUnseen(cp, space) || (mark && marks >= MARKS_MAX)) {
                    changed = true
                } else {
                    out.appendCodePoint(cp)
                    marks =
                        when {
                            space -> MARKS_MAX
                            mark -> marks + 1
                            else -> 0
                        }
                }
            }
            val line = DisplayText.clean(out.toString(), "", Int.MAX_VALUE)
            val cut = line.codePointCount(0, line.length) > max
            val kept = if (cut) line.substring(0, line.offsetByCodePoints(0, max)).trimEnd() else line
            return ForeignText(kept, changed, cut)
        }

        private fun isUnseen(
            cp: Int,
            space: Boolean,
        ): Boolean = !space && (Character.getType(cp) in UNSEEN || SEEN_AS_GAP.any { cp in it })

        /** Control and format characters, and half of a pair, which is not a character. */
        private val UNSEEN =
            setOf(Character.CONTROL.toInt(), Character.FORMAT.toInt(), Character.SURROGATE.toInt())

        private val MARKS =
            setOf(
                Character.NON_SPACING_MARK.toInt(),
                Character.ENCLOSING_MARK.toInt(),
                Character.COMBINING_SPACING_MARK.toInt(),
            )

        /**
         * Letters, marks and symbols that are drawn as nothing or as a gap, and the places that Unicode keeps for more
         * of them. Not the variation selectors (U+FE00 to U+FE0F, U+E0100 to U+E01EF): they count as marks, and many
         * emoji have one.
         */
        private val SEEN_AS_GAP: List<IntRange> =
            listOf(
                0x034F..0x034F, // Combining grapheme joiner
                0x115F..0x1160, // Hangul fillers
                0x17B4..0x17B5, // Khmer inherent vowels
                0x180B..0x180F, // Mongolian selectors
                0x2065..0x2065,
                0x2800..0x2800, // Braille blank
                0x3164..0x3164, // Hangul filler
                0xFFA0..0xFFA0, // Halfwidth Hangul filler
                0xFFF0..0xFFF8,
                0xFFFC..0xFFFC, // The place of an object
                0x13441..0x13442, // Egyptian blanks
                0x16FE4..0x16FE4, // Khitan filler
                0x1D159..0x1D159, // Null notehead
                0xE0000..0xE00FF,
                0xE01F0..0xE0FFF,
            )
    }
}
