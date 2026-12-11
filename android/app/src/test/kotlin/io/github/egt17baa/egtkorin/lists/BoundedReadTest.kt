// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream

/** Delivers at most [chunk] bytes per read, like a real stream; never uses the bulk readNBytes API. */
private class TrickleStream(
    private val data: ByteArray,
    private val chunk: Int,
) : InputStream() {
    private var pos = 0
    var bytesServed = 0

    override fun read(): Int = if (pos < data.size) data[pos++].toInt() and 0xFF else -1

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        if (pos >= data.size) return -1
        val n = minOf(len, chunk, data.size - pos)
        data.copyInto(b, off, pos, pos + n)
        pos += n
        bytesServed += n
        return n
    }
}

class BoundedReadTest {
    @Test
    fun `exactly maxBytes is returned whole`() {
        val data = ByteArray(10) { it.toByte() }
        assertArrayEquals(data, readBounded(TrickleStream(data, 3), 10))
    }

    @Test
    fun `shorter input is returned whole`() {
        val data = ByteArray(4) { it.toByte() }
        assertArrayEquals(data, readBounded(ByteArrayInputStream(data), 10))
    }

    @Test
    fun `empty input gives an empty array`() {
        assertEquals(0, readBounded(ByteArrayInputStream(ByteArray(0)), 10).size)
        assertEquals(0, readBounded(ByteArrayInputStream(ByteArray(0)), 0).size)
    }

    @Test
    fun `one byte over the limit is an IOException and reading stops there`() {
        val stream = TrickleStream(ByteArray(1000), 4)
        try {
            readBounded(stream, 10)
            fail("expected IOException")
        } catch (_: IOException) {
            // expected
        }
        assertEquals(11, stream.bytesServed)
    }

    @Test
    fun `a zero limit rejects any content`() {
        try {
            readBounded(ByteArrayInputStream(ByteArray(1)), 0)
            fail("expected IOException")
        } catch (_: IOException) {
            // expected
        }
    }

    @Test
    fun `a negative limit is rejected`() {
        try {
            readBounded(ByteArrayInputStream(ByteArray(1)), -1)
            fail("expected IOException")
        } catch (_: IOException) {
            // expected
        }
    }
}
