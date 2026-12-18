// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.AppOpsManager
import android.app.NotificationManager
import android.content.Context
import android.os.Process
import io.github.egt17baa.egtkorin.ui.RecordingLog
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowEnvironment

/** Spec Plan 5b §5.9: «Acceso a todos los archivos» on Android 14+, and what happens when the user withdraws it. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class StorageAccessTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    private fun setMode(mode: Int) {
        // Environment.isExternalStorageManager() asks about the primary external volume; Robolectric has none.
        ShadowEnvironment.addExternalDir("emulated")
        val ops = context.getSystemService(AppOpsManager::class.java)
        shadowOf(ops).setMode(OPSTR_MANAGE_EXTERNAL_STORAGE, Process.myUid(), context.packageName, mode)
    }

    private companion object {
        /** `AppOpsManager.OPSTR_MANAGE_EXTERNAL_STORAGE` is a system API: its public value. */
        const val OPSTR_MANAGE_EXTERNAL_STORAGE = "android:manage_external_storage"
    }

    /** A permission the test turns on and off; [failure] makes the next reads throw. */
    private class FakeAccess(
        var value: Boolean,
    ) : StorageAccess {
        var failure: RuntimeException? = null

        override fun granted(): Boolean {
            failure?.let { throw it }
            return value
        }
    }

    @Test
    fun access_uses_external_storage_manager() {
        val access = AndroidStorageAccess(context)

        setMode(AppOpsManager.MODE_ALLOWED)
        assertTrue(access.granted())
        setMode(AppOpsManager.MODE_ERRORED)
        assertFalse(access.granted())
        setMode(AppOpsManager.MODE_IGNORED)
        assertFalse(access.granted())
    }

    @Test
    fun all_files_access_intent_names_this_app() {
        val intent = StorageIntents.allFilesAccess(context.packageName)

        assertEquals(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, intent.action)
        assertEquals("package:${context.packageName}", intent.dataString)
    }

    @Test
    fun revoked_access_stops_watch_without_notification() {
        val access = FakeAccess(true)
        val stops = mutableListOf<String>()
        val monitor = StorageAccessMonitor(access)
        monitor.onRevoked { stops += "watch" }

        assertNull(monitor.state.value) // not read yet: neither granted nor missing
        assertTrue(monitor.check())
        assertEquals(true, monitor.state.value)
        assertTrue(stops.isEmpty())

        access.value = false
        assertFalse(monitor.check())
        assertEquals(false, monitor.state.value)
        assertEquals(listOf("watch"), stops)

        // Still missing: no second stop; granted again and withdrawn again: one more.
        assertFalse(monitor.check())
        access.value = true
        assertTrue(monitor.check())
        access.value = false
        monitor.check()
        assertEquals(listOf("watch", "watch"), stops)

        // The user withdrew it: nothing is posted about it.
        val manager = context.getSystemService(NotificationManager::class.java)
        assertTrue(shadowOf(manager).allNotifications.isEmpty())
    }

    @Test
    fun unreadable_access_is_unknown_and_stops_the_watch() {
        val access = FakeAccess(true)
        val log = RecordingLog()
        var stops = 0
        val monitor = StorageAccessMonitor(access, log)
        monitor.onRevoked { stops++ }
        monitor.onRevoked { error("a failing listener") } // contained, logged

        assertTrue(monitor.check())
        access.failure = SecurityException("app ops refused")

        assertFalse(monitor.check())
        assertNull(monitor.state.value) // unknown, never shown as missing or granted
        assertEquals(1, stops)
        assertEquals(2, log.entries.size)
    }

    /** Decisions-7 §30.1: a failed read is told apart from a read not made yet (both leave [state] null). */
    @Test
    fun unreadable_says_the_last_read_failed() {
        val access = FakeAccess(true)
        val monitor = StorageAccessMonitor(access) { _, _ -> }
        assertFalse(monitor.unreadable.value) // not read yet: not a failure
        access.failure = SecurityException("app ops refused")
        monitor.check()
        assertTrue(monitor.unreadable.value)
        access.failure = null
        monitor.check()
        assertFalse(monitor.unreadable.value)
    }

    @Test
    fun never_granted_does_not_stop_anything() {
        var stops = 0
        val monitor = StorageAccessMonitor(FakeAccess(false))
        monitor.onRevoked { stops++ }

        assertFalse(monitor.check())
        assertFalse(monitor.check())
        assertEquals(0, stops)
    }
}
