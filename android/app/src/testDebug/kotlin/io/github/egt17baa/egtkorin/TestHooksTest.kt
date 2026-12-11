// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import android.content.ContextWrapper
import android.os.Process
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowProcess
import java.io.File

/**
 * The debug build's fault points (Plan 5b Task 7, [N17]); these tests run with the debug source set
 * (`testDebugUnitTest`). Robolectric's `Process.killProcess` only records the pid, so an armed point is seen to fire.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TestHooksTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val dir = File(context.filesDir, "test-hooks")

    @Before
    fun setUp() {
        ShadowProcess.clearKilledProcesses()
        dir.deleteRecursively()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
        TestHooks.install(context)
    }

    @Test
    fun an_armed_point_kills_the_process_once() {
        TestHooks.install(context)
        dir.mkdirs()
        val armed = File(dir, "after-verdict-write").also { it.createNewFile() }

        TestHooks.point("after-verdict-write")

        assertTrue("killProcess(myPid())", ShadowProcess.wasKilled(Process.myPid()))
        assertFalse("the point is used up", armed.exists())
        ShadowProcess.clearKilledProcesses()
        TestHooks.point("after-verdict-write")
        assertFalse("fires once", ShadowProcess.wasKilled(Process.myPid()))
    }

    @Test
    fun a_flag_is_read_without_being_used_up_and_never_kills() {
        TestHooks.install(context)
        dir.mkdirs()
        assertFalse("not armed", TestHooks.flag("force-no-realtime"))
        val armed = File(dir, "force-no-realtime").also { it.createNewFile() }

        assertTrue(TestHooks.flag("force-no-realtime"))
        assertTrue("read again: still armed", TestHooks.flag("force-no-realtime"))
        assertTrue("never used up", armed.exists())
        assertFalse(ShadowProcess.wasKilled(Process.myPid()))
        assertFalse("never a path", TestHooks.flag("../test-hooks/force-no-realtime"))
    }

    @Test
    fun an_unarmed_point_does_nothing() {
        TestHooks.install(context)
        dir.mkdirs()
        File(dir, "another-point").createNewFile()

        TestHooks.point("after-verdict-write")

        assertFalse(ShadowProcess.wasKilled(Process.myPid()))
        assertTrue("another point's file is left alone", File(dir, "another-point").exists())
    }

    @Test
    fun without_a_usable_context_it_is_inert_and_never_throws() {
        val broken =
            object : ContextWrapper(context) {
                override fun getFilesDir(): File = error("no files dir")
            }
        TestHooks.install(broken)
        dir.mkdirs()
        val armed = File(dir, "after-verdict-write").also { it.createNewFile() }

        TestHooks.point("after-verdict-write")

        assertFalse(ShadowProcess.wasKilled(Process.myPid()))
        assertTrue("not read at all", armed.exists())
    }

    @Test
    fun a_point_name_that_is_no_plain_name_never_fires() {
        TestHooks.install(context)
        dir.mkdirs() // Empty: File(dir, "") is the directory itself, which delete() would remove.
        File(context.filesDir, "nope").createNewFile()

        TestHooks.point("")
        TestHooks.point("../../nope")
        TestHooks.point("a\u0000b")
        TestHooks.point("../nope")

        assertFalse(ShadowProcess.wasKilled(Process.myPid()))
        assertTrue("the directory is left", dir.isDirectory)
        assertTrue("no file outside it is touched", File(context.filesDir, "nope").delete())
    }
}
