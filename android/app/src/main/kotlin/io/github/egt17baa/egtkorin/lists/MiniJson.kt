// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

class JsonException(
    message: String,
) : Exception(message)

/**
 * Minimal strict JSON reader for the compact output of the native manifest verifier. It exists
 * because org.json is only a stub in JVM unit tests and no JSON library is a dependency yet.
 * Values: Map, List, String, Long (integers), Double, Boolean, null. Depth is bounded.
 */
internal object MiniJson {
    private const val MAX_DEPTH = 16
    private const val UNICODE_DIGITS = 4
    private const val HEX_RADIX = 16
    private const val HEX_DIGITS = "0123456789abcdefABCDEF"
    private val NUMBER = Regex("-?(?:0|[1-9][0-9]*)((?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)")

    private fun hexChar(hex: String): Char? =
        if (hex.length == UNICODE_DIGITS && hex.all { it in HEX_DIGITS }) hex.toInt(HEX_RADIX).toChar() else null

    /**
     * Whether every surrogate in [s] is paired, as `serde_json` (the engine) requires: a `\u` escape can name half a
     * pair, which is not a Unicode string (decisions-7 §18.4).
     */
    private fun paired(s: CharSequence): Boolean {
        var k = 0
        while (k < s.length) {
            val c = s[k]
            if (Character.isHighSurrogate(c) && k + 1 < s.length && Character.isLowSurrogate(s[k + 1])) {
                k += 2
            } else if (Character.isSurrogate(c)) {
                return false
            } else {
                k++
            }
        }
        return true
    }

    fun parse(text: String): Any? {
        val reader = Reader(text)
        val value = reader.value(0)
        reader.skipSpace()
        if (reader.i < text.length) reader.fail("trailing data")
        return value
    }

    private class Reader(
        private val s: String,
    ) {
        var i = 0

        fun fail(what: String): Nothing = throw JsonException("$what at $i")

        fun skipSpace() {
            while (i < s.length && s[i] in " \t\n\r") i++
        }

        private fun expect(c: Char) {
            if (i >= s.length || s[i] != c) fail("expected '$c'")
            i++
        }

        fun value(depth: Int): Any? {
            if (depth > MAX_DEPTH) fail("nesting too deep")
            skipSpace()
            if (i >= s.length) fail("unexpected end")
            return when (val c = s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> str()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (c == '-' || c in '0'..'9') num() else fail("unexpected '$c'")
            }
        }

        private fun literal(
            word: String,
            result: Any?,
        ): Any? {
            if (!s.startsWith(word, i)) fail("bad literal")
            i += word.length
            return result
        }

        private fun obj(depth: Int): Map<String, Any?> {
            expect('{')
            val map = LinkedHashMap<String, Any?>()
            skipSpace()
            if (i < s.length && s[i] == '}') {
                i++
                return map
            }
            while (true) {
                skipSpace()
                val key = str()
                skipSpace()
                expect(':')
                if (map.containsKey(key)) fail("duplicate key")
                map[key] = value(depth + 1)
                skipSpace()
                if (i < s.length && s[i] == ',') i++ else break
            }
            expect('}')
            return map
        }

        private fun arr(depth: Int): List<Any?> {
            expect('[')
            val list = ArrayList<Any?>()
            skipSpace()
            if (i < s.length && s[i] == ']') {
                i++
                return list
            }
            while (true) {
                list.add(value(depth + 1))
                skipSpace()
                if (i < s.length && s[i] == ',') i++ else break
            }
            expect(']')
            return list
        }

        private fun str(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) fail("unterminated string")
                val c = s[i++]
                when {
                    c == '"' -> return if (paired(sb)) sb.toString() else fail("lone surrogate")
                    c < ' ' -> fail("control character in string")
                    c == '\\' -> sb.append(escape())
                    else -> sb.append(c)
                }
            }
        }

        private fun escape(): Char {
            if (i >= s.length) fail("bad escape")
            return when (val e = s[i++]) {
                '"', '\\', '/' -> {
                    e
                }

                'b' -> {
                    '\b'
                }

                'f' -> {
                    '\u000C'
                }

                'n' -> {
                    '\n'
                }

                'r' -> {
                    '\r'
                }

                't' -> {
                    '\t'
                }

                'u' -> {
                    val hex = s.substring(i, minOf(i + UNICODE_DIGITS, s.length))
                    i += UNICODE_DIGITS
                    hexChar(hex) ?: fail("bad \\u escape")
                }

                else -> {
                    fail("bad escape")
                }
            }
        }

        private fun num(): Any {
            val match = NUMBER.matchAt(s, i) ?: fail("bad number")
            i += match.value.length
            val integral = match.groupValues[1].isEmpty()
            return if (integral) match.value.toLongOrNull() ?: fail("integer out of range") else match.value.toDouble()
        }
    }
}
