// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class MiniJsonTest {
    @Test
    fun `parses objects, arrays, numbers, strings and literals`() {
        val json = """ {"a":[1,-2,3.5,1e2,true,false,null],"b":{"c":"x\n\u00e9\"\\/"},"d":{} } """
        val v = MiniJson.parse(json)
        val expected =
            mapOf(
                "a" to listOf(1L, -2L, 3.5, 100.0, true, false, null),
                "b" to mapOf("c" to "x\n\u00e9\"\\/"),
                "d" to emptyMap<String, Any?>(),
            )
        assertEquals(expected, v)
    }

    @Test
    fun `rejects malformed input`() {
        val bad =
            listOf(
                "",
                "{",
                "}",
                "[1,]",
                "{\"a\":1,}",
                "{\"a\" 1}",
                "01",
                "1.",
                "-",
                "tru",
                "\"abc",
                "\"\\x\"",
                "\"\\u12\"",
                "{\"a\":1,\"a\":2}",
                "[1] x",
                "\"a\tb\"",
                "99999999999999999999",
            )
        for (text in bad) {
            try {
                MiniJson.parse(text)
                fail("accepted: $text")
            } catch (_: JsonException) {
                // expected
            }
        }
    }

    @Test
    fun `surrogate escapes must pair - as serde_json and the engine read them`() {
        // decisions-7 §18.4: a lone surrogate is not a Unicode string; the engine refuses it.
        assertEquals("\uD83D\uDE00", MiniJson.parse(""""\ud83d\ude00""""))
        val lone = listOf(""""\ud800"""", """"\udc00"""", """"\ud800\u0041"""", """"a\ud83d"""", """{"\udfff":1}""")
        for (text in lone) {
            try {
                MiniJson.parse(text)
                fail("accepted: $text")
            } catch (_: JsonException) {
                // expected
            }
        }
    }

    @Test
    fun `bounds nesting depth`() {
        try {
            MiniJson.parse("[".repeat(1000) + "]".repeat(1000))
            fail("accepted deep nesting")
        } catch (_: JsonException) {
            // expected
        }
    }
}
