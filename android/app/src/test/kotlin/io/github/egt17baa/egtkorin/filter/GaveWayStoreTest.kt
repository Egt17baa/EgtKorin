// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** What a restart of the phone must still know: that the filter gave way to another VPN ([DataStoreGaveWay]). */
class GaveWayStoreTest {
    @get:Rule
    val folder = TemporaryFolder()

    /** As one process of the app: its store ends with it. */
    private fun process(
        file: File,
        use: suspend (GaveWayStore) -> Unit,
    ) = runBlocking {
        val job = Job()
        use(DataStoreGaveWay(gaveWayDataStore(CoroutineScope(Dispatchers.IO + job)) { file }))
        job.cancelAndJoin()
    }

    @Test
    fun `it outlives the process, until it is forgotten`() {
        val file = File(folder.root, "gave_way.preferences_pb")
        process(file) {
            assertEquals("nothing written", false, it.read())
            it.write(true)
        }
        process(file) {
            assertEquals(true, it.read())
            it.write(false)
        }
        process(file) { assertEquals(false, it.read()) }
    }

    @Test
    fun `a damaged file is not a no, and it can be forgotten`() {
        val file = File(folder.root, "gave_way.preferences_pb").apply { writeBytes(ByteArray(64) { -1 }) }
        process(file) { assertNull(it.read()) }
        process(file) {
            assertNull(it.read())
            it.write(false)
            assertEquals(false, it.read())
        }
    }

    @Test
    fun `a file that cannot be read is not a no`() {
        val file = File(folder.root, "gave_way.preferences_pb").apply { mkdirs() }
        process(file) { assertNull(it.read()) }
    }
}
