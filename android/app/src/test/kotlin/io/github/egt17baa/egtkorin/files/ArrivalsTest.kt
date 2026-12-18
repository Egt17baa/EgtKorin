// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Director decisions-7 §40.1 (R-108, the twin): what [Arrivals] holds by itself. An arrival one file cannot explain,
 * and a name a listing doubted, which only a listing that started after the doubt settles.
 */
class ArrivalsTest {
    private var now = 1_000L
    private val arrivals = Arrivals { now }
    private val dir = File("/storage/emulated/0/Download")
    private val path = File(dir, "x-mangled").path

    @Test
    fun a_create_on_a_name_that_has_a_file_is_unexplained_and_an_end_between_explains_it() {
        assertFalse(arrivals.heard(path, LookGate.Seen.CREATED))
        assertTrue("created twice", arrivals.heard(path, LookGate.Seen.CREATED))
        assertFalse(arrivals.heard(path, LookGate.Seen.ENDED))
        assertFalse("an end between", arrivals.heard(path, LookGate.Seen.CREATED))
    }

    @Test
    fun a_create_on_a_name_heard_written_or_moved_in_is_unexplained_and_a_rename_over_is_not() {
        assertFalse(arrivals.heard(path, LookGate.Seen.MODIFIED))
        assertTrue("written, then created", arrivals.heard(path, LookGate.Seen.CREATED))
        val other = File(dir, "other").path
        assertFalse(arrivals.heard(other, LookGate.Seen.MOVED_IN))
        assertFalse("a rename over a file is one file's", arrivals.heard(other, LookGate.Seen.MOVED_IN))
        assertTrue("moved in, then created", arrivals.heard(other, LookGate.Seen.CREATED))
    }

    @Test
    fun the_first_look_after_an_arrival_is_marked_once_and_not_after_an_end_heard_before_it() {
        arrivals.heard(path, LookGate.Seen.CREATED)
        assertTrue(arrivals.firstLook(path))
        assertFalse("used up", arrivals.firstLook(path))

        arrivals.heard(path, LookGate.Seen.ENDED)
        arrivals.heard(path, LookGate.Seen.MOVED_IN)
        assertFalse("an end heard before the arrival: the inode may be reused", arrivals.firstLook(path))
    }

    @Test
    fun every_event_on_a_doubtful_name_is_unexplained() {
        arrivals.doubt(path)
        LookGate.Seen.entries.forEach { assertTrue("$it", arrivals.heard(path, it)) }
        assertTrue("no event settles it", arrivals.doubtful(path))
    }

    /** Only a listing that started after the doubt settles it: one made before may not have seen the other entry. */
    @Test
    fun a_listing_that_started_before_the_doubt_does_not_settle_it() {
        val listedAt = now
        now += 10
        arrivals.doubt(path)

        arrivals.settle(path, listedAt)
        assertTrue("found once by a listing older than the doubt", arrivals.doubtful(path))
        arrivals.listed(dir, emptySet(), listedAt)
        assertTrue("absent from a listing older than the doubt", arrivals.doubtful(path))
        arrivals.settle(path, now)
        assertTrue("a listing of the same instant is not after it", arrivals.doubtful(path))

        now += 10
        arrivals.settle(path, now)
        assertFalse("found once, and it opened, by a later listing", arrivals.doubtful(path))
    }

    @Test
    fun a_later_listing_without_the_name_settles_it_and_one_of_another_folder_does_not() {
        arrivals.doubt(path)
        now += 10
        arrivals.listed(File(dir, "sub"), emptySet(), now)
        arrivals.listed(dir.parentFile!!, setOf("Download"), now)
        arrivals.listed(dir, setOf("x-mangled"), now)
        assertTrue(arrivals.doubtful(path))

        arrivals.listed(dir, setOf("other"), now)
        assertFalse(arrivals.doubtful(path))
    }
}
