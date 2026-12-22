// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Rect
import android.os.SystemClock
import android.util.DisplayMetrics
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.filter.E2e

/**
 * The recents thumbnail Android keeps of a task (Plan 5c Task 23's emulator rows a and N1, run in Task 24): the frame
 * it writes under `/data/system_ce/0/snapshots`, read with `su 0` (the CI images allow it). [take] sends the task to
 * the back and says whether any of the texts given is visible in it: a text is there if the pixels of its place differ
 * in brightness; in the plain frame Android draws for a screen without a thumbnail they do not. A measurement, never a
 * verdict of the test: what it says goes to the director.
 */
internal object RecentsThumbnail {
    /** [shows]: a text can be seen; null when no thumbnail could be read ([detail] says why). */
    class Look(
        val shows: Boolean?,
        val detail: String,
    ) {
        override fun toString() = "shows_text=${shows?.let { if (it) "yes" else "no" } ?: "unread"} $detail"
    }

    /** The task of the activity whose class name ends in [activity], as `dumpsys activity` lists it; null if none. */
    fun taskOf(activity: String): Int? =
        Regex("ActivityRecord\\{[^}]*${Regex.escape(activity)} t(\\d+)")
            .find(E2e.shell("dumpsys activity activities"))
            ?.groupValues
            ?.get(1)
            ?.toInt()

    /** Home, and the thumbnail kept of task [task], looked at where the texts of [places] were on screen. */
    fun take(
        task: Int?,
        places: List<Rect>,
    ): Look {
        if (task == null || places.isEmpty()) return Look(null, "why=no_task_or_text task=$task texts=${places.size}")
        E2e.shell("input keyevent KEYCODE_HOME")
        val image = awaitImage(task)
        return if (image == null) Look(null, "why=no_thumbnail_file") else look(image, places)
    }

    private fun look(
        image: Bitmap,
        places: List<Rect>,
    ): Look {
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION") // The whole display, which is what the task's frame covers.
        InstrumentationRegistry
            .getInstrumentation()
            .targetContext
            .getSystemService(android.hardware.display.DisplayManager::class.java)
            .getDisplay(android.view.Display.DEFAULT_DISPLAY)
            .getRealMetrics(metrics)
        val scale = image.width.toFloat() / metrics.widthPixels
        val seen = places.count { contrast(image, it, scale) >= MIN_CONTRAST }
        return Look(seen > 0, "texts_seen=$seen of=${places.size} image=${image.width}x${image.height}")
    }

    private fun awaitImage(task: Int): Bitmap? {
        val deadline = SystemClock.elapsedRealtime() + WAIT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(POLL_MS)
            val bytes = shellBytes("su 0 cat $FOLDER/$task.jpg")
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.let { return it }
        }
        return null
    }

    /** The largest difference of brightness (0 to 255) between the pixels of [place]. */
    private fun contrast(
        image: Bitmap,
        place: Rect,
        scale: Float,
    ): Int {
        var low = MAX
        var high = 0
        for (y in (place.top * scale).toInt() until (place.bottom * scale).toInt()) {
            for (x in (place.left * scale).toInt() until (place.right * scale).toInt()) {
                if (x !in 0 until image.width || y !in 0 until image.height) continue
                val pixel = image.getPixel(x, y)
                val light = (Color.red(pixel) + Color.green(pixel) + Color.blue(pixel)) / 3
                low = minOf(low, light)
                high = maxOf(high, light)
            }
        }
        return high - low
    }

    private const val FOLDER = "/data/system_ce/0/snapshots"
    private const val WAIT_MS = 15_000L
    private const val POLL_MS = 1_000L
    private const val MIN_CONTRAST = 60
    private const val MAX = 255
}
