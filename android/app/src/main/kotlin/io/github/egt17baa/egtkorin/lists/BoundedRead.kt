// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

private const val BUFFER_BYTES = 8 * 1024

/**
 * Reads [input] to its end, at most [maxBytes] bytes. Throws [IOException] as soon as one byte more
 * than [maxBytes] has been read (never buffers more than that), with plain `read(buf, off, len)` calls that
 * ask for at most one byte beyond the limit.
 */
internal fun readBounded(
    input: InputStream,
    maxBytes: Int,
): ByteArray {
    if (maxBytes < 0) throw IOException("negative read limit")
    val out = ByteArrayOutputStream(minOf(maxBytes, BUFFER_BYTES))
    val buffer = ByteArray(BUFFER_BYTES)
    var total = 0
    while (true) {
        // Ask for at most one byte beyond the limit, so an over-long input is noticed and nothing more is read.
        val want = minOf(buffer.size.toLong(), maxBytes.toLong() + 1 - total).toInt()
        val n = input.read(buffer, 0, want)
        if (n < 0) break
        total += n
        if (total > maxBytes) throw IOException("input longer than $maxBytes bytes")
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}
