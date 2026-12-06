// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeLoaderTest {
    @Test
    fun `a successful load reports success and asks for korin_jni`() {
        val requested = mutableListOf<String>()
        val loader = NativeLoader { requested += it }

        assertTrue(loader.ensureLoaded().isSuccess)
        assertEquals(listOf("korin_jni"), requested)
    }

    @Test
    fun `UnsatisfiedLinkError becomes a failure instead of crashing`() {
        val error = UnsatisfiedLinkError("no korin_jni in java.library.path")
        val loader = NativeLoader { throw error }

        val result = loader.ensureLoaded()

        assertTrue(result.isFailure)
        assertSame(error, result.exceptionOrNull())
    }

    @Test
    fun `a failed load is not retried in a loop`() {
        var calls = 0
        val loader =
            NativeLoader {
                calls++
                throw UnsatisfiedLinkError("missing")
            }

        repeat(5) { assertTrue(loader.ensureLoaded().isFailure) }

        assertEquals(1, calls)
    }

    @Test
    fun `a successful load happens only once`() {
        var calls = 0
        val loader = NativeLoader { calls++ }

        repeat(5) { assertTrue(loader.ensureLoaded().isSuccess) }

        assertEquals(1, calls)
    }
}
