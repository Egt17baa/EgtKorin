// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DomainNamesTest {
    @Test
    fun `lowercases, trims and drops one trailing dot`() {
        assertEquals("www.example.com", DomainNames.normalize(" WWW.Example.COM. "))
        assertEquals("_dmarc.example.com", DomainNames.normalize("_DMARC.example.com"))
    }

    @Test
    fun `internationalised names become punycode`() {
        assertEquals("xn--bcher-kva.example", DomainNames.normalize("Bücher.example"))
    }

    @Test
    fun `invalid names are rejected like the engine does`() {
        val tooLong = (1..64).joinToString(".") { "abcd" } // 319 characters
        for (bad in listOf("", " ", ".", "example.com..", "a..b", "-a b", "a/b", "x".repeat(64) + ".com", tooLong)) {
            assertNull(bad, DomainNames.normalize(bad))
        }
    }

    @Test
    fun `limits match the engine`() {
        val label63 = "x".repeat(63)
        assertEquals("$label63.com", DomainNames.normalize("$label63.com"))
        val name253 = List(4) { "y".repeat(61) }.joinToString(".") + ".zzzzz" // 4*61 + 3 + 6 = 253
        assertEquals(253, name253.length)
        assertEquals(name253, DomainNames.normalize(name253))
        assertNull(DomainNames.normalize(name253 + "z"))
    }
}
