// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

private const val BUFFER_BYTES = 8 * 1024

/**
 * Reads [input] to its end, at most [maxBytes] bytes. Throws [IOException] as soon as one byte more
 * than [maxBytes] has been read (never buffers more than that). Written with plain `read(buf, off, len)`
 * on purpose: `InputStream.readNBytes(int)` only exists from API 33 and minSdk is 26.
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
