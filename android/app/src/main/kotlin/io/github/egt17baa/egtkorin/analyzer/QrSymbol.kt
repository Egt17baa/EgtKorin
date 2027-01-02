// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import kotlin.math.hypot

/** One code that was read, where its centre is and how long its side is, in pixels of the decoded image. */
internal data class QrSymbol(
    val text: String,
    val x: Int,
    val y: Int,
    val side: Int,
) {
    /** Without the text: what a code holds is never written down. */
    override fun toString() = "QrSymbol($x, $y, $side)"

    /** The same code, seen in both passes: the same text, and the centres less than half a code apart. */
    fun isSameAs(other: QrSymbol): Boolean {
        val apart = hypot((x - other.x).toFloat(), (y - other.y).toFloat())
        return text == other.text && apart < minOf(side, other.side) / 2f
    }
}

/**
 * The codes of [read] as a person reads them, each one once: rows from the top down, and each row from left to right. A
 * row is its highest code and those whose centre is less than half a code below that one's.
 */
internal fun inReadingOrder(read: List<QrSymbol>): List<QrSymbol> {
    val once = mutableListOf<QrSymbol>()
    for (symbol in read) if (once.none(symbol::isSameAs)) once += symbol
    val left = once.sortedWith(compareBy(QrSymbol::y, QrSymbol::x)).toMutableList()
    val ordered = mutableListOf<QrSymbol>()
    while (left.isNotEmpty()) {
        val top = left.first()
        val row = left.filter { it.y - top.y < maxOf(it.side, top.side) / 2f }
        ordered += row.sortedBy(QrSymbol::x)
        left -= row.toSet()
    }
    return ordered
}

/**
 * The reply [QrReply.CHOICE] for [symbols], in the order of their numbers, of an image of [width] x [height]; or
 * [QrReply.TOO_LARGE] if the text of one is over the limit.
 */
internal fun choiceReply(
    symbols: List<QrSymbol>,
    width: Int,
    height: Int,
): ByteArray {
    val texts = symbols.map { it.text.toByteArray(Charsets.UTF_8) }
    if (texts.any { it.size > QrReply.MAX_TEXT_BYTES }) return byteArrayOf(QrReply.TOO_LARGE)
    val reply = ByteArrayOutputStream()
    DataOutputStream(reply).apply {
        writeByte(QrReply.CHOICE.toInt())
        writeByte(symbols.size)
        writeShort(width)
        writeShort(height)
        symbols.zip(texts).forEach { (symbol, text) ->
            writeShort(symbol.x)
            writeShort(symbol.y)
            writeShort(symbol.side)
            writeShort(text.size)
            write(text)
        }
    }
    return reply.toByteArray()
}
