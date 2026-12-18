// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** Re-review-2 I-1: the analyzer version is read only once the native library is loaded. */
class AnalyzerVersionReaderTest {
    /** A native library that answers its version only once something has loaded it. */
    private class Native(
        private val loads: Boolean = true,
    ) {
        var loaded = false

        fun available(): Boolean {
            loaded = loads
            return loaded
        }

        fun version(): Int = if (loaded) VERSION else throw UnsatisfiedLinkError("nativeAnalyzerVersion")
    }

    @Test
    fun a_fresh_process_reads_the_version_after_loading_the_library() {
        val native = Native()
        val reader = AnalyzerVersionReader(native::available, native::version)

        assertEquals(VERSION, reader.read())
        assertEquals(VERSION, runBlocking { reader.flow().first() })
    }

    @Test
    fun a_library_that_cannot_load_is_unknown_and_unknown_is_a_failure_of_the_source() {
        val native = Native(loads = false)
        val reader = AnalyzerVersionReader(native::available, native::version)

        assertNull(reader.read())
        val failed = runCatching { runBlocking { reader.flow().first() } }.exceptionOrNull()
        assertTrue(failed.toString(), failed is IOException)
    }

    private companion object {
        const val VERSION = 3
    }
}
