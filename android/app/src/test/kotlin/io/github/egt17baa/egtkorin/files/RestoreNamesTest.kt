// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RestoreNamesTest {
    @Test
    fun `candidates - own name, then restaurado, then restaurado 2 and on`() {
        assertEquals("name.ext", RestoreNames.candidate("name.ext", 0, "restaurado"))
        assertEquals("name (restaurado).ext", RestoreNames.candidate("name.ext", 1, "restaurado"))
        assertEquals("name (restaurado 2).ext", RestoreNames.candidate("name.ext", 2, "restaurado"))
        assertEquals("name (restaurado 999).ext", RestoreNames.candidate("name.ext", 999, "restaurado"))
    }

    @Test
    fun `candidates - no extension, a hidden name and a double extension`() {
        assertEquals("README (restaurado)", RestoreNames.candidate("README", 1, "restaurado"))
        assertEquals(".hidden (restaurado)", RestoreNames.candidate(".hidden", 1, "restaurado"))
        assertEquals("a.tar (restaurado).gz", RestoreNames.candidate("a.tar.gz", 1, "restaurado"))
    }

    @Test
    fun `candidates - a long name is shortened to 255 bytes without splitting a character`() {
        val long = "é".repeat(126) + ".apk" // 252 + 4 bytes = 256: not valid itself, but its candidates must be
        for (n in listOf(1, 2, 999)) {
            val c = RestoreNames.candidate(long, n, "restaurado")
            assertTrue(c, RestoreNames.valid(c))
            assertTrue(c, c.endsWith(".apk"))
            assertFalse(c, c.contains('�'))
        }
    }

    @Test
    fun `valid - rejects slash, NUL, dot, dotdot, empty and over 255 bytes`() {
        assertTrue(RestoreNames.valid("a.apk"))
        assertTrue(RestoreNames.valid("..a"))
        assertTrue(RestoreNames.valid("a".repeat(255)))
        assertFalse(RestoreNames.valid("a/b"))
        assertFalse(RestoreNames.valid("/"))
        assertFalse(RestoreNames.valid("a\u0000b"))
        assertFalse(RestoreNames.valid("."))
        assertFalse(RestoreNames.valid(".."))
        assertFalse(RestoreNames.valid(""))
        assertFalse(RestoreNames.valid("a".repeat(256)))
        assertFalse(RestoreNames.valid("é".repeat(128))) // 256 bytes in 128 characters
    }
}
