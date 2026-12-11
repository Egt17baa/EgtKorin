// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootSignalsTest {
    private fun signals(
        files: Set<String> = emptySet(),
        installed: Set<String> = emptySet(),
        tags: String? = "release-keys",
        props: Map<String, String?> = emptyMap(),
    ) = RootSignals(
        fileExists = { it in files },
        isInstalled = { it in installed },
        buildTags = { tags },
        systemProperty = { props[it] },
    )

    @Test
    fun no_signals_is_empty_set() {
        assertTrue(signals(props = mapOf("ro.debuggable" to "0", "ro.secure" to "1")).check().isEmpty())
    }

    @Test
    fun su_in_any_path_is_signal() {
        for (path in SU_PATHS) {
            assertEquals(setOf(RootSignal.SU_BINARY), signals(files = setOf(path)).check())
        }
    }

    @Test
    fun root_manager_installed_is_signal() {
        for (pkg in ROOT_MANAGERS) {
            assertEquals(setOf(RootSignal.ROOT_MANAGER), signals(installed = setOf(pkg)).check())
        }
    }

    @Test
    fun test_keys_tag_is_signal() {
        assertEquals(setOf(RootSignal.TEST_KEYS), signals(tags = "release-keys,test-keys").check())
        assertTrue(signals(tags = "release-keys").check().isEmpty())
        assertTrue(signals(tags = null).check().isEmpty())
    }

    @Test
    fun debuggable_or_insecure_is_signal() {
        assertEquals(setOf(RootSignal.DEBUGGABLE_BUILD), signals(props = mapOf("ro.debuggable" to "1")).check())
        assertEquals(setOf(RootSignal.DEBUGGABLE_BUILD), signals(props = mapOf("ro.secure" to "0")).check())
    }

    @Test
    fun unreadable_property_is_not_a_signal() {
        assertTrue(signals(props = mapOf("ro.debuggable" to null, "ro.secure" to null)).check().isEmpty())
        assertTrue(signals(props = mapOf("ro.debuggable" to "", "ro.secure" to "garbage")).check().isEmpty())
    }

    private fun fail(): Nothing = throw java.io.IOException("probe failed")

    @Test
    fun throwing_probe_is_contained_and_ignored() {
        val result =
            RootSignals(
                fileExists = { fail() },
                isInstalled = { fail() },
                buildTags = { fail() },
                systemProperty = { fail() },
            ).check()
        assertTrue(result.isEmpty())
    }

    @Test
    fun failing_probe_does_not_hide_the_others() {
        val perPath =
            RootSignals(
                fileExists = { if (it == SU_PATHS.first()) fail() else true },
                isInstalled = { false },
                buildTags = { null },
                systemProperty = { if (it == "ro.debuggable") fail() else "0" },
            ).check()
        assertEquals(setOf(RootSignal.SU_BINARY, RootSignal.DEBUGGABLE_BUILD), perPath)
        val partial =
            RootSignals(
                fileExists = { fail() },
                isInstalled = { true },
                buildTags = { "test-keys" },
                systemProperty = { fail() },
            ).check()
        assertEquals(setOf(RootSignal.ROOT_MANAGER, RootSignal.TEST_KEYS), partial)
    }

    @Test
    fun a_probe_that_does_not_answer_keeps_that_signals_last_answer() {
        var props: Map<String, String?> = mapOf("ro.debuggable" to "1", "ro.secure" to "1")
        var files: () -> Boolean = { true }
        val signals =
            RootSignals(
                fileExists = { files() },
                isInstalled = { false },
                buildTags = { "release-keys" },
                systemProperty = { props[it] },
            )
        val both = setOf(RootSignal.SU_BINARY, RootSignal.DEBUGGABLE_BUILD)
        assertEquals(both, signals.check())

        // A timeout (null) and a probe that throws are unknown: the last answer stays.
        props = mapOf("ro.debuggable" to null, "ro.secure" to "1")
        files = { fail() }
        assertEquals(both, signals.check())

        // A probe that answers "no" is "no", for each signal on its own.
        props = mapOf("ro.debuggable" to "0", "ro.secure" to "1")
        assertEquals(setOf(RootSignal.SU_BINARY), signals.check())
        files = { false }
        assertTrue(signals.check().isEmpty())

        // "no" is a last answer too.
        props = mapOf("ro.debuggable" to null, "ro.secure" to null)
        files = { fail() }
        assertTrue(signals.check().isEmpty())
    }

    private fun echo(text: String) = { _: String -> ProcessBuilder("/bin/echo", text).start() }

    @Test
    fun property_is_read_from_the_process() {
        assertEquals("1", readSystemProperty("x", { false }, echo("1")))
    }

    @Test
    fun main_thread_or_failed_start_is_null() {
        assertNull(readSystemProperty("x", { true }, echo("1")))
        assertNull(readSystemProperty("x", { throw IllegalStateException("no looper") }, echo("1")))
        assertNull(readSystemProperty("x", { false }, { throw java.io.IOException("no getprop") }))
    }

    @Test
    fun timeout_is_null_and_kills_the_process() {
        var started: Process? = null
        val sleep = { _: String -> ProcessBuilder("/bin/sleep", "30").start().also { started = it } }
        assertNull(readSystemProperty("x", { false }, sleep))
        assertTrue(started!!.waitFor(5, java.util.concurrent.TimeUnit.SECONDS))
    }

    @Test
    fun interrupted_wait_is_null_and_keeps_the_flag() {
        Thread.currentThread().interrupt()
        try {
            assertNull(readSystemProperty("x", { false }, { ProcessBuilder("/bin/sleep", "30").start() }))
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }
}
