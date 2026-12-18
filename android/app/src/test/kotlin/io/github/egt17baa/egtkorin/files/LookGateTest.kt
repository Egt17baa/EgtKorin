// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Director decisions-7 §25.3: when EgtKorin may look up a name another app may be writing. A listed folder's names may
 * be looked up at once only when the folder (read after the listing) has not changed for [LookGate.xMs]; else X after
 * the listing, which is at least X after each name's creation. A file read empty with no close since is not looked up
 * again but by a periodic check, until an event on it.
 */
class LookGateTest {
    private val dir = File("/storage/emulated/0/Download")
    private var wall = 1_000_000L
    private var mtime: Long? = 0L

    private fun gate() = LookGate(xMs = 3_000, elapsedMs = { 0L }, wallMs = { wall }, folderMtimeMs = { mtime })

    @Test
    fun x_is_not_below_the_debounce_nor_one_second() {
        assertTrue(LookGate.X_MS >= 1_000)
        assertTrue(LookGate.X_MS >= FileWatchHost.RECOVERY_QUIET_MS)
    }

    @Test
    fun a_folder_quiet_for_x_may_be_looked_into_at_once() {
        mtime = wall - 3_000
        assertEquals(500L, gate().namesSafeAt(dir, 500))
    }

    @Test
    fun a_folder_changed_within_x_waits_x_after_its_listing() {
        mtime = wall - 2_999
        assertEquals(3_500L, gate().namesSafeAt(dir, 500))
    }

    @Test
    fun a_folder_dated_ahead_of_the_clock_or_unreadable_waits_x() {
        mtime = wall + 60_000
        assertEquals(3_500L, gate().namesSafeAt(dir, 500))
        mtime = null
        assertEquals(3_500L, gate().namesSafeAt(dir, 500))
    }

    @Test
    fun an_empty_open_file_is_looked_up_again_only_by_a_periodic_check_until_an_event() {
        val g = gate()
        val f = "/storage/emulated/0/Download/a.bin"
        assertTrue(g.mayLookAgain(f, periodic = false))

        g.readEmptyOpen(f)

        assertFalse(g.mayLookAgain(f, periodic = false))
        assertTrue(g.mayLookAgain(f, periodic = true))
        g.event(f)
        assertTrue(g.mayLookAgain(f, periodic = false))
    }

    /**
     * Review m-6 of the look round: a wall clock set forward by more than X right after a create would make a folder
     * changed «just now» (its mtime by the old clock) read as quiet. An event EgtKorin heard in the folder within X,
     * by the monotonic clock, keeps it waiting.
     */
    @Test
    fun a_folder_with_an_event_within_x_waits_x_whatever_the_wall_clock_says() {
        var elapsed = 0L
        wall = 1_000_000L
        mtime = 1_000_000L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        val dir = File("/storage/emulated/0/Download")
        g.event(File(dir, "new.apk").path)
        elapsed = 100L
        wall += 86_400_000L

        assertEquals(3_100L, g.namesSafeAt(dir, 100L))

        elapsed = 3_100L
        assertEquals("quiet once X passed by the monotonic clock too", 3_100L, g.namesSafeAt(dir, 3_100L))
    }

    @Test
    fun the_empty_open_names_are_bounded() {
        val g = gate()
        repeat(LookGate.MAX_EMPTY_OPEN + 10) { g.readEmptyOpen("/d/f$it") }
        assertEquals(LookGate.MAX_EMPTY_OPEN, g.emptyOpenCount())
        // The oldest went first: a name forgotten here may be looked up once more by a walk, never sooner than X.
        assertTrue(g.mayLookAgain("/d/f0", periodic = false))
        assertFalse(g.mayLookAgain("/d/f${LookGate.MAX_EMPTY_OPEN + 9}", periodic = false))
    }
}
