// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import io.github.egt17baa.egtkorin.lists.readBounded
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** One part of the NOTICE: [title] is empty for the text before the first title. */
data class NoticeSection(
    val title: String,
    val body: String,
)

/**
 * The `NOTICE` shipped as the APK asset of the same name, byte for byte (Gradle task `copyNotice`): the licences and
 * attributions of the code dependencies and of every data source. [open] gives a fresh stream of the asset (AppGraph:
 * `{ assets.open("NOTICE") }`). Shown whole, never summarised (BSD-2-Clause asks for the full text with the app). The
 * full licence texts shipped next to it ([LegalDocumentKind]) are read the same way, with the same limit and the same
 * strict decoding.
 */
class Notice(
    private val open: () -> InputStream,
) {
    private val text: String by lazy { decode(open().use { readBounded(it, MAX_BYTES) }) }

    /**
     * The file, read once and at most 256 KiB. Throws [IOException] if the asset is missing, longer than that, not
     * valid UTF-8 (never shown with replacement characters: an attribution must not be altered silently) or blank.
     */
    fun text(): String = text

    private fun decode(bytes: ByteArray): String {
        val decoded =
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)) // CharacterCodingException is an IOException
                .toString()
        if (decoded.isBlank()) throw IOException("empty NOTICE")
        return decoded
    }

    /**
     * The file by sections, in order. A title is a line followed by a line of only `-` (three or more); the text
     * before the first title, if any, is a section with an empty title. Throws [IOException] like [text].
     */
    fun sections(): List<NoticeSection> {
        val lines = text.replace("\r\n", "\n").replace('\r', '\n').split('\n')
        val sections = mutableListOf<NoticeSection>()
        var title = ""
        var body = mutableListOf<String>()

        fun close() {
            val joined = body.joinToString("\n").trim('\n')
            if (title.isNotEmpty() || joined.isNotBlank()) sections += NoticeSection(title, joined)
            body = mutableListOf()
        }
        var i = 0
        while (i < lines.size) {
            if (isTitle(lines, i)) {
                close()
                title = lines[i].trim()
                i += 2
            } else {
                body += lines[i]
                i++
            }
        }
        close()
        return sections
    }

    private fun isTitle(
        lines: List<String>,
        i: Int,
    ): Boolean = lines[i].isNotBlank() && !isRule(lines[i]) && i + 1 < lines.size && isRule(lines[i + 1])

    private fun isRule(line: String): Boolean = line.length >= MIN_RULE && line.all { it == '-' }

    private companion object {
        const val MAX_BYTES = 256 * 1024
        const val MIN_RULE = 3
    }
}
