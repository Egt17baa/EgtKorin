// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ScanCursorStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val file: File by lazy { File(tmp.root, "app_scan.preferences_pb") }

    /** Runs [block] on a store over [file], closed afterwards so a later one can reopen the file. */
    private fun <T> withStore(block: suspend (ScanCursorStore) -> T): T {
        val job = SupervisorJob()
        return try {
            val store = DataStoreScanCursorStore(scanCursorDataStore(CoroutineScope(Dispatchers.IO + job)) { file })
            runBlocking { block(store) }
        } finally {
            runBlocking { job.cancelAndJoin() }
        }
    }

    @Test
    fun `scan_cursor_defaults_to_empty - a fresh install has no cursor`() {
        assertEquals(ScanCursor(), withStore { it.cursor.first() })
    }

    @Test
    fun `scan_cursor_update_persists_and_null_clears - values survive reopening`() {
        val full = ScanCursor(sequence = 12, bootCount = 3, initialScanDoneMs = 1_000, lastFullReconcileMs = 2_000)
        withStore { it.update { full } }

        assertEquals(full, withStore { it.cursor.first() })

        withStore { it.update { c -> c.copy(sequence = null, bootCount = null) } }

        assertEquals(ScanCursor(null, null, 1_000, 2_000), withStore { it.cursor.first() })
    }

    @Test
    fun `first_scan_paused_persists_and_null_clears - the pause survives reopening`() {
        withStore { it.update { c -> c.copy(sequence = 4, firstScanPausedMs = 3_000) } }

        assertEquals(ScanCursor(sequence = 4, firstScanPausedMs = 3_000), withStore { it.cursor.first() })

        withStore { it.update { c -> c.copy(firstScanPausedMs = null) } }

        assertEquals(ScanCursor(sequence = 4), withStore { it.cursor.first() })
    }

    @Test
    fun `first_scan_started_persists_and_null_clears`() {
        withStore { it.update { c -> c.copy(firstScanStartedMs = 2_000) } }
        assertEquals(ScanCursor(firstScanStartedMs = 2_000), withStore { it.cursor.first() })
        withStore { it.update { c -> c.copy(firstScanStartedMs = null) } }
        assertEquals(ScanCursor(), withStore { it.cursor.first() })
    }

    @Test
    fun `analyzer_version_and_tracker_stop_persist - and null clears them`() {
        withStore { it.update { c -> c.copy(sequence = 4, analyzerVersion = 2, trackerStepStoppedMs = 6_000) } }

        val stored = ScanCursor(sequence = 4, analyzerVersion = 2, trackerStepStoppedMs = 6_000)
        assertEquals(stored, withStore { it.cursor.first() })

        withStore { it.update { c -> c.copy(analyzerVersion = null, trackerStepStoppedMs = null) } }

        assertEquals(ScanCursor(sequence = 4), withStore { it.cursor.first() })
    }

    @Test
    fun `scan_cursor_corrupt_file_falls_back_to_empty - and can be written again`() {
        file.writeBytes(byteArrayOf(0x7f, 0x01, 0x02, 0x03, 0x04, 0x05))

        assertEquals(ScanCursor(), withStore { it.cursor.first() })

        withStore { it.update { c -> c.copy(sequence = 5) } }
        assertEquals(5, withStore { it.cursor.first() }.sequence)
    }
}
