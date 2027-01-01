// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** What the receiver takes: that an alert was swiped away, and nothing that touches a file. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileActionReceiverTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    @Test
    fun receiver_takes_only_an_alert_swiped_away() {
        val tag = AppAlertTags.newId()
        val good = shadowOf(FileIntents.seen(context, tag, POST)).savedIntent
        assertEquals(tag to POST, FileIntents.seenOf(good))
        // One of an earlier version, still up when the app was updated.
        val old = FileAlertTags.oldTag("/storage/emulated/0/Download/r.pdf")
        assertEquals(old to POST, FileIntents.seenOf(Intent(good).setData(Uri.parse("egtkorin-file:$old"))))

        val others =
            listOf(
                // No action of its own.
                Intent(good).setAction("io.github.egt17baa.egtkorin.files.MOVE"),
                Intent(good).setAction("io.github.egt17baa.egtkorin.files.OTHER"),
                Intent(good).apply { removeExtra(FileIntents.EXTRA_POST) },
                Intent(good).putExtra(FileIntents.EXTRA_POST, "not-a-post"),
                Intent(good).setData(Uri.parse("egtkorin-file:/storage/emulated/0/Download/r.pdf")),
                Intent(good).setData(Uri.parse("egtkorin-alert:$tag")),
                Intent(good).setData(null),
            )
        others.forEach { assertNull(it.toString(), FileIntents.seenOf(it)) }
        // The receiver itself returns at once for each of them (nothing reaches the app's graph).
        others.forEach { FileActionReceiver().onReceive(context, it) }
    }

    private companion object {
        const val POST = "RISK:0b6a1c7e-1111-4c1a-9e7a-000000000001"
    }
}
