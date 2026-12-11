// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

import org.junit.Assert.assertEquals
import org.junit.Test

/** The stable error kinds the engine throws across JNI (spec 5b §6, docs/formats.md «Errores»). */
class KorinExceptionTest {
    @Test
    fun native_constructor_maps_every_code() {
        val codes =
            mapOf(
                "io" to KorinErrorKind.IO,
                "content" to KorinErrorKind.CONTENT,
                "limit" to KorinErrorKind.LIMIT,
                "memory" to KorinErrorKind.MEMORY,
                "argument" to KorinErrorKind.ARGUMENT,
                "internal" to KorinErrorKind.INTERNAL,
            )
        for ((code, kind) in codes) {
            val e = KorinException(code, "cannot read list \"/x\": denied")
            assertEquals(code, kind, e.kind)
            assertEquals("cannot read list \"/x\": denied", e.message)
        }
        assertEquals(codes.values.toSet(), KorinErrorKind.entries.toSet())
    }

    @Test
    fun unknown_kind_code_is_internal() {
        for (code in listOf("bogus", "", "IO", " io", "memory ")) {
            assertEquals(code, KorinErrorKind.INTERNAL, KorinException(code, "m").kind)
        }
    }

    /** [N3]: the code that throws `KorinException(message)` (tests, doubles) keeps compiling, as `INTERNAL`. */
    @Test
    fun message_only_constructor_is_internal() {
        val e = KorinException("bad signature")
        assertEquals(KorinErrorKind.INTERNAL, e.kind)
        assertEquals("bad signature", e.message)
        assertEquals(KorinErrorKind.IO, KorinException("read error", KorinErrorKind.IO).kind)
    }

    /** The native side looks the two-string constructor up by its JNI signature; R8 keeps it by name. */
    @Test
    fun native_constructor_has_the_jni_signature() {
        val ctor = KorinException::class.java.getConstructor(String::class.java, String::class.java)
        val e = ctor.newInstance("limit", "too many hashes")
        assertEquals(KorinErrorKind.LIMIT, e.kind)
        assertEquals("too many hashes", e.message)
    }
}
