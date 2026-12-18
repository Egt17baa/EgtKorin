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

        g.event(f, LookGate.Seen.CREATED)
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

    /**
     * Director decisions-7 §29.3: «quiet» needs the mtime AND no event seen for X. A folder whose event record was
     * forgotten past the cap while its event was within X is not taken as quiet: every folder waits X then.
     */
    @Test
    fun a_folder_event_forgotten_within_x_still_makes_folders_wait() {
        var elapsed = 0L
        wall = 1_000_000L
        mtime = 0L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        g.event("/d/first/new.apk")
        repeat(LookGate.MAX_EMPTY_OPEN) { g.event("/d/f$it/x.txt") }
        elapsed = 100L

        assertEquals(3_100L, g.namesSafeAt(File("/d/first"), 100L))
        elapsed = 3_100L
        assertEquals("quiet once X passed", 3_100L, g.namesSafeAt(File("/d/first"), 3_100L))
    }

    /**
     * §29.3: a MediaStore change is an event EgtKorin saw with no folder named, so every folder waits X after it; a
     * write that leaves the folder's mtime unmoved is then still waited for.
     */
    @Test
    fun a_media_store_change_makes_every_folder_wait_x() {
        var elapsed = 0L
        wall = 1_000_000L
        mtime = 0L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        g.anyEvent()
        elapsed = 100L

        assertEquals(3_100L, g.namesSafeAt(File("/storage/emulated/0/Download/x"), 100L))
        elapsed = 3_100L
        assertEquals(3_100L, g.namesSafeAt(File("/storage/emulated/0/Download/x"), 3_100L))
    }

    /**
     * Director decisions-7 §31.1 (NI-1, option (a)): only a name whose CREATE this process saw, with no CLOSE_WRITE,
     * MOVED_TO or DELETE since, is recorded empty-open; any other empty read is a normal row.
     */
    @Test
    fun only_a_name_created_and_not_closed_since_is_empty_open() {
        val g = gate()
        assertFalse("never seen created", g.readEmptyOpen("/d/never"))
        g.event("/d/closed", LookGate.Seen.CREATED)
        g.event("/d/closed", LookGate.Seen.ENDED)
        assertFalse("closed since", g.readEmptyOpen("/d/closed"))
        g.event("/d/open", LookGate.Seen.CREATED)
        g.event("/d/open")
        assertTrue("created, no close", g.readEmptyOpen("/d/open"))
        assertTrue("read empty again, still open", g.readEmptyOpen("/d/open"))
        assertEquals(1, g.emptyOpenNow.value)
    }

    @Test
    fun the_empty_open_names_are_bounded() {
        val g = gate()
        repeat(LookGate.MAX_EMPTY_OPEN + 10) {
            g.event("/d/f$it", LookGate.Seen.CREATED)
            g.readEmptyOpen("/d/f$it")
        }
        assertEquals(LookGate.MAX_EMPTY_OPEN, g.emptyOpenCount())
        // Director decisions-7 §31.1: each one pushed out is counted (and traced).
        assertEquals(10, g.emptyOpenEvicted)
        // The oldest went first: a name forgotten here may be looked up once more by a walk, never sooner than X.
        assertTrue(g.mayLookAgain("/d/f0", periodic = false))
        assertFalse(g.mayLookAgain("/d/f${LookGate.MAX_EMPTY_OPEN + 9}", periodic = false))
    }
}
