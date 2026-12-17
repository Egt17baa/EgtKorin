// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PendingAlertsTest {
    private val stored: SharedPreferences =
        RuntimeEnvironment.getApplication().getSharedPreferences("pending_test", Context.MODE_PRIVATE)

    /** The store, whose reads stop once at [pause] until [resume] (or a short timeout) when [armed]. */
    private inner class Paused(
        val pause: CountDownLatch,
        val resume: CountDownLatch,
    ) : SharedPreferences by stored {
        @Volatile var armed = false

        override fun getString(
            key: String?,
            defValue: String?,
        ): String? {
            val value = stored.getString(key, defValue)
            if (armed) {
                armed = false
                pause.countDown()
                resume.await(WAIT_MS, TimeUnit.MILLISECONDS)
            }
            return value
        }
    }

    /**
     * Re-review andc m1: a confirmation of alert T1 that reads the record, while a new post stores T2, must not then
     * write T1 back as confirmed: the read-modify-write is atomic, so T2 stays pending and unconfirmed.
     */
    @Test
    fun a_confirmation_racing_a_new_post_never_marks_the_new_alert_seen() {
        val pause = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val prefs = Paused(pause, resume)
        val alerts = PendingAlerts(prefs)
        alerts.put("com.a", PendingAlert("T1", confirmed = false))

        prefs.armed = true
        val confirming = thread { alerts.confirm("com.a", "T1") }
        assertEquals(true, pause.await(WAIT_MS, TimeUnit.MILLISECONDS))
        val posting = thread { PendingAlerts(prefs).put("com.a", PendingAlert("T2", confirmed = false)) }
        posting.join(WAIT_MS / 2)
        resume.countDown()
        confirming.join()
        posting.join()

        assertEquals(PendingAlert("T2", confirmed = false), alerts.get("com.a"))
    }

    /** Review I1: a record that storage refuses to drop is an error, never a silent «dropped». */
    @Test
    fun a_drop_that_storage_refuses_throws() {
        val refusing =
            object : SharedPreferences by stored {
                override fun edit(): SharedPreferences.Editor =
                    object : SharedPreferences.Editor by stored.edit() {
                        // The removal is never handed to the store, and the commit says so.
                        override fun remove(key: String?): SharedPreferences.Editor = this

                        override fun commit(): Boolean = false
                    }
            }
        PendingAlerts(stored).put("com.a", PendingAlert("T1", confirmed = true))

        assertThrows(IllegalStateException::class.java) { PendingAlerts(refusing).drop("com.a") }
        PendingAlerts(stored).drop("com.a")
        assertEquals(null, PendingAlerts(stored).get("com.a"))
        PendingAlerts(refusing).drop("com.b") // nothing to drop: no write, no error
    }

    private companion object {
        const val WAIT_MS = 1_000L
    }
}
