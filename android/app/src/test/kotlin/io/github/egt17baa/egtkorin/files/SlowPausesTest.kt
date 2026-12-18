// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/** Row 3b's pause check ([SlowPauses.missing]; review-mx3 m-a), with plain numbers: 10 s wanted. */
class SlowPausesTest {
    private fun missing(
        writeGap: Long = PAUSE,
        write: Long = PAUSE + 50,
        server: List<Long> = listOf(PAUSE + 1),
        download: Long = PAUSE + 300,
    ) = SlowPauses.missing(writeGap, write, server, download, PAUSE)

    @Test
    fun both_pauses_measured_pass() {
        assertNull(missing())
        assertNull("two requests, both paused", missing(server = listOf(PAUSE, PAUSE + 2)))
    }

    @Test
    fun no_server_pause_measured_fails() {
        assertNotNull("empty list", missing(server = emptyList()))
    }

    @Test
    fun a_short_server_pause_fails() {
        assertNotNull("one short", missing(server = listOf(PAUSE - 1)))
        assertNotNull("one of two short", missing(server = listOf(PAUSE, 3)))
    }

    @Test
    fun a_short_or_unknown_writer_gap_fails() {
        assertNotNull("short gap", missing(writeGap = PAUSE - 1))
        assertNotNull("writer did not say", missing(writeGap = -1))
        assertNotNull("call shorter than the pause", missing(write = PAUSE - 1))
    }

    @Test
    fun a_download_shorter_than_the_pause_fails() {
        assertNotNull(missing(download = PAUSE - 1))
    }

    private companion object {
        const val PAUSE = 10_000L
    }
}
