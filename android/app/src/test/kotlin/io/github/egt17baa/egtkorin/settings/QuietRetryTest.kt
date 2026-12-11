// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.settings

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** Final review M5: the running filter never sees a read error as "filter off". */
class QuietRetryTest {
    @Test
    fun `read errors emit nothing - only the stored value comes, after the retries`() =
        runTest {
            var reads = 0
            val source =
                flow {
                    reads++
                    if (reads <= 2) throw IOException("disk")
                    emit(Settings(filterEnabled = true))
                    emit(Settings(filterEnabled = true, upstream = Upstream.CLOUDFLARE))
                }
            val waits = mutableListOf<Long>()

            val seen = source.retryQuietly { attempt -> (attempt + 1).also { waits += it } }.take(2).toList()

            assertEquals(listOf(Settings(filterEnabled = true), Settings(true, upstream = Upstream.CLOUDFLARE)), seen)
            assertEquals(3, reads)
            assertEquals(listOf(1L, 2L), waits)
        }

    @Test
    fun `other errors end the flow`() =
        runTest {
            val thrown =
                runCatching { flow<Settings> { error("bug") }.retryQuietly { 1 }.first() }.exceptionOrNull()

            assertTrue(thrown is IllegalStateException)
        }
}
