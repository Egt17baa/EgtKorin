// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.StatFs
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowStatFs
import java.io.File
import java.io.IOException

/** How much a move may still write: never what Android would have to free from other apps' caches first. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AllocatableSpaceTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var dir: File

    /** 64 GiB with 600 MiB free; «storage low» is at 500 MiB. */
    @Before
    fun volume() {
        dir = tmp.newFolder("quarantine")
        ShadowStatFs.registerStats(dir, blocks(64L * 1024 * MIB), blocks(600 * MIB), blocks(600 * MIB))
        assertEquals(600 * MIB, StatFs(dir.path).availableBytes)
    }

    private fun blocks(bytes: Long) = (bytes / ShadowStatFs.BLOCK_SIZE).toInt()

    @Test
    fun caches_that_could_be_freed_are_no_room() {
        assertEquals(100 * MIB, AndroidQuarantineFs.allocatableOn(dir) { 2_100 * MIB })
    }

    @Test
    fun what_android_allows_is_never_exceeded() {
        assertEquals(7 * MIB, AndroidQuarantineFs.allocatableOn(dir) { 7 * MIB })
    }

    @Test
    fun with_no_answer_it_is_what_is_free_above_the_threshold() {
        assertEquals(100 * MIB, AndroidQuarantineFs.allocatableOn(dir) { throw IOException("no volume") })
    }

    private companion object {
        const val MIB = 1024L * 1024
    }
}
