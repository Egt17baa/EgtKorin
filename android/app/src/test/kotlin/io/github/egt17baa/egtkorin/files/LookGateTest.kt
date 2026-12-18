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
    fun a_file_created_and_never_written_is_looked_up_by_no_pass_until_its_close_or_an_end() {
        val g = gate()
        val f = "/storage/emulated/0/Download/a.bin"
        val moved = "/storage/emulated/0/Download/b.bin"
        assertTrue(g.mayLookAgain(f, periodic = false))

        g.event(f, LookGate.Seen.CREATED)
        g.event(moved, LookGate.Seen.CREATED)

        // §35.1 (m-4): not even the 15-minute check.
        assertTrue(g.unwritten(f))
        assertFalse(g.mayLookAgain(f, periodic = false))
        assertFalse(g.mayLookAgain(f, periodic = true))
        // §35.1: a close ends «unwritten», MODIFY heard or not; so does a move onto the name.
        g.event(f, LookGate.Seen.CLOSED)
        g.event(moved, LookGate.Seen.MOVED_IN)
        assertFalse(g.unwritten(f))
        assertTrue(g.mayLookAgain(f, periodic = false))
        assertTrue(g.mayLookAgain(moved, periodic = false))
    }

    /** §33.1: a walk, periodic or not, skips a name with a MODIFY inside the quiet time; the watch reads it after. */
    @Test
    fun a_name_modified_within_the_quiet_time_is_not_looked_up() {
        var elapsed = 0L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        val f = "/d/a.bin"
        g.event(f, LookGate.Seen.CREATED)
        g.event(f, LookGate.Seen.MODIFIED)
        elapsed = 2_999L

        assertFalse(g.unwritten(f))
        assertTrue(g.written(f))
        assertFalse(g.mayLookAgain(f, periodic = false))
        assertFalse(g.mayLookAgain(f, periodic = true))
        elapsed = 3_000L
        assertTrue(g.mayLookAgain(f, periodic = false))
        assertEquals(0L, g.lastModify(f)?.atMs)
        assertEquals(1L, g.lastModify(f)?.seq)
    }

    /**
     * §35.2: a real gap turns an unwritten name unvouched (all, or under a folder): no pass but the 15-minute check
     * looks it up, and its look settles it (read empty: unwritten again). An event on it or a listing without it ends
     * it too.
     */
    @Test
    fun a_gap_makes_unwritten_names_unvouched_until_an_event_or_the_periodic_look() {
        val g = gate()
        listOf("/d/a", "/d/sub/b", "/e/c", "/d/gone", "/e/m", "/e/x").forEach { g.event(it, LookGate.Seen.CREATED) }

        g.gapUnder(File("/d/sub"))
        assertFalse(g.unwritten("/d/sub/b"))
        assertTrue(g.unvouched("/d/sub/b"))
        assertFalse(g.mayLookAgain("/d/sub/b", periodic = false))
        assertTrue(g.mayLookAgain("/d/sub/b", periodic = true))
        assertTrue(g.unwritten("/d/a"))
        assertFalse(g.unvouched("/d/a"))
        assertTrue(g.anyUnvouched())

        g.gapAll()
        listOf("/d/a", "/e/c", "/d/gone", "/e/m", "/e/x").forEach { assertTrue(it, g.unvouched(it)) }

        g.listed(File("/d"), listOf("a", "sub"), sinceMs = 1L)
        assertFalse("listed gone", g.unvouched("/d/gone"))
        g.event("/e/m", LookGate.Seen.MODIFIED)
        assertFalse("a MODIFY settles it", g.unvouched("/e/m"))
        g.event("/e/x", LookGate.Seen.CLOSED)
        assertFalse("a close settles it", g.unvouched("/e/x"))

        g.settle("/d/a", 0L)
        assertTrue("read empty: unwritten again", g.unwritten("/d/a"))
        g.settle("/e/c", 5L)
        assertFalse(g.unvouched("/e/c"))
        assertFalse(g.unwritten("/e/c"))
        g.settle("/d/sub/b", null)
        assertFalse(g.anyUnvouched())
    }

    /**
     * §35.3 (review I-2): a gap cannot un-write a file. `written` survives a gap under its folder, a gap everywhere (a
     * stop, a burst); only a heard end on the name or a listing that finds it gone clears it.
     */
    @Test
    fun a_modify_heard_is_cleared_only_by_an_end_or_a_listing_without_it() {
        val g = gate()
        listOf("/d/sub/w", "/d/gone", "/d/moved", "/d/kept").forEach { g.event(it, LookGate.Seen.MODIFIED) }

        g.gapUnder(File("/d/sub"))
        g.gapAll()
        listOf("/d/sub/w", "/d/gone", "/d/moved", "/d/kept").forEach { assertTrue(it, g.written(it)) }

        g.listed(File("/d"), listOf("sub", "moved", "kept"), sinceMs = 1L)
        g.event("/d/moved", LookGate.Seen.ENDED)
        assertFalse(g.written("/d/gone"))
        assertFalse(g.written("/d/moved"))
        assertTrue(g.written("/d/kept"))
        assertTrue(g.written("/d/sub/w"))
    }

    /**
     * Re-review m-3: a listing forgets only what the gate heard before the listing started; a name created, written,
     * closed or unvouched while the folder was read is not in its listing, and is not gone.
     */
    @Test
    fun a_listing_forgets_only_names_heard_before_it_started() {
        var elapsed = 0L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        g.event("/d/old", LookGate.Seen.CREATED)
        g.event("/d/oldw", LookGate.Seen.MODIFIED)
        elapsed = 10L
        val since = g.now()
        // Heard while the folder was read: after the listing started, so not in it.
        elapsed = 11L
        g.event("/d/new", LookGate.Seen.CREATED)
        g.event("/d/neww", LookGate.Seen.MODIFIED)

        g.listed(File("/d"), emptyList(), since)

        assertFalse(g.unwritten("/d/old"))
        assertFalse(g.written("/d/oldw"))
        assertTrue(g.unwritten("/d/new"))
        assertTrue(g.written("/d/neww"))
    }

    /**
     * §36.4 m-1: an unvouched name under a subfolder (any depth) the listing no longer has is forgotten only by a
     * listing that started after its gap; one that started before the gap, or that still has the subfolder, keeps it.
     */
    @Test
    fun an_unvouched_name_under_a_gone_subfolder_is_forgotten_only_by_a_listing_begun_after_its_gap() {
        var elapsed = 0L
        val g = LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { wall }, folderMtimeMs = { mtime })
        g.event("/d/sub/deep/x", LookGate.Seen.CREATED)
        g.event("/d/kept/y", LookGate.Seen.CREATED)
        elapsed = 10L
        val before = g.now()
        elapsed = 20L
        g.gapAll()
        assertTrue(g.unvouched("/d/sub/deep/x"))

        g.listed(File("/d"), listOf("kept"), before)
        assertTrue("a listing begun before the gap", g.unvouched("/d/sub/deep/x"))

        elapsed = 30L
        g.listed(File("/d"), listOf("kept"), g.now())
        assertFalse("a listing begun after the gap, without sub", g.unvouched("/d/sub/deep/x"))
        assertTrue("its subfolder is still listed", g.unvouched("/d/kept/y"))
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
        repeat(LookGate.MAX_NAMES) { g.event("/d/f$it/x.txt") }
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

    @Test
    fun the_names_are_bounded_and_each_one_pushed_out_is_counted() {
        val g = gate()
        repeat(LookGate.MAX_NAMES + 10) {
            g.event("/d/f$it", LookGate.Seen.CREATED)
            g.event("/d/w$it", LookGate.Seen.MODIFIED)
        }
        assertEquals(10, g.openedEvicted)
        assertEquals(10, g.writtenEvicted)
        // The oldest went first: a name forgotten here is any other name.
        assertTrue(g.mayLookAgain("/d/f0", periodic = false))
        assertFalse(g.mayLookAgain("/d/f${LookGate.MAX_NAMES + 9}", periodic = false))
        assertFalse(g.written("/d/w0"))
        assertTrue(g.written("/d/w${LookGate.MAX_NAMES + 9}"))
    }
}
