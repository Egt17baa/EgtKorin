// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Rect
import android.os.Build
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertEquals
import java.util.Locale
import kotlin.math.abs

/**
 * The recents thumbnail Android keeps of a task (Plan 5c Task 23's emulator rows a and N1, run in Task 24): the image
 * it writes under `/data/system_ce/0/snapshots`, read with `su 0` (the CI images allow it). A text is «seen» if its
 * picture on the screen ([frame], taken while it was there) is at that place of the thumbnail, plain or under a
 * dialog's shade; another window's text over it, or the plain image Android draws for a screen without a thumbnail, is
 * not. What it says is a measurement for the director: a «yes» does not fail a test. An «unread» does ([report]).
 */
internal object RecentsThumbnail {
    /** The screen now and where its texts are. */
    class Frame(
        val screen: Bitmap?,
        val texts: List<Rect>,
    )

    fun frame(ui: CheckUi): Frame {
        val texts = ui.nodes().filter { !it.text.isNullOrBlank() && !it.bounds.isEmpty }.map { it.bounds }
        val screen = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
        return Frame(screen?.copy(Bitmap.Config.ARGB_8888, false), texts)
    }

    /** The task of the activity whose class name ends in [activity], as `dumpsys activity` lists it; null if none. */
    fun taskOf(activity: String): Int? =
        Regex("ActivityRecord\\{[^}]*${Regex.escape(activity)} t(\\d+)")
            .find(E2e.shellWithErrors("dumpsys activity activities"))
            ?.groupValues
            ?.get(1)
            ?.toInt()

    /**
     * Home, and the thumbnail Android writes of task [task] because of it, compared with [frame]. The file of an
     * earlier case is removed first (the cases share a task), so only a new one is read. [rightBefore] is the last thing
     * done before Home, for a case that must not leave time between the two.
     */
    fun take(
        task: Int?,
        frame: Frame,
        rightBefore: () -> Unit = {},
    ): ThumbnailLook {
        if (task == null) return unread("why=no_task")
        val file = "$FOLDER/$task.jpg"
        E2e.shellWithErrors("su 0 rm -f $file")
        val listing = E2e.shellWithErrors("su 0 ls -a $FOLDER").lines().map(String::trim)
        val before = held()
        rightBefore()
        E2e.shell("input keyevent KEYCODE_HOME")
        return when {
            // `-a` lists the folder itself: without it the folder was not read.
            "." !in listing -> unread("why=folder_not_readable")

            "$task.jpg" in listing -> unread("why=old_thumbnail_not_removed")

            else -> awaitImage(file)?.let { look(it, frame) } ?: noNewThumbnail(task, before)
        }
    }

    /**
     * Logs the [control] of a run and its [looks], judged by it (CI, android.yml, warns of each «yes»), and fails if
     * any could not be read: then nothing was measured.
     */
    fun report(
        control: ThumbnailLook,
        looks: Map<String, ThumbnailLook>,
    ) {
        val judged = looks.mapValues { (_, look) -> look.judgedBy(control) }
        (mapOf("control" to control) + judged).forEach { (case, look) ->
            E2e.log("recents_thumbnail case=$case $look sdk=${Build.VERSION.SDK_INT}")
        }
        val unread = judged.filterValues { it.shows == null }.map { (case, look) -> "$case: $look" }
        assertEquals("thumbnails not read: nothing was measured (control: $control)", emptyList<String>(), unread)
    }

    /** Where the image may have gone: what the folder held before HOME and holds now, and the others there are. */
    private fun noNewThumbnail(
        task: Int,
        before: String,
    ): ThumbnailLook {
        val folders = E2e.shellWithErrors("su 0 find $FOLDERS_ROOT -maxdepth 4 -type d -iname *snapshot*")
        val found = folders.lines().map(String::trim).filter(String::isNotEmpty)
        return unread("why=no_new_thumbnail task=$task before=$before after=${held()} folders=$found")
    }

    /** Names, sizes and dates only, newest first. */
    private fun held(): String = FolderListing.oneLine(E2e.shellWithErrors("su 0 ls -allt $FOLDER"))

    private fun unread(why: String) = ThumbnailLook(null, why)

    private fun look(
        image: Bitmap,
        frame: Frame,
    ): ThumbnailLook {
        val size = "image=${image.width}x${image.height}"
        val screen = frame.screen ?: return unread("why=no_screenshot $size")
        val skew = abs(image.height.toFloat() / image.width - screen.height.toFloat() / screen.width)
        val same = gray(Bitmap.createScaledBitmap(screen, image.width, image.height, true))
        val there = gray(image)
        val scale = image.width.toFloat() / screen.width
        val whole = Rect(0, 0, image.width, image.height)
        val likeness =
            frame.texts
                .map { scaled(it, scale) }
                .filter { it.intersect(whole) }
                .mapNotNull { SamePicture.likeness(same, there, Gray.Place(it.left, it.top, it.width(), it.height())) }
        val seen = likeness.count { it >= SamePicture.SEEN }
        return when {
            skew > MAX_SKEW -> {
                unread("why=not_the_whole_screen $size")
            }

            likeness.isEmpty() -> {
                unread("why=no_text_on_screen $size")
            }

            else -> {
                val best = "%.2f".format(Locale.ROOT, likeness.max())
                ThumbnailLook(seen > 0, "texts_seen=$seen of=${likeness.size} best=$best $size")
            }
        }
    }

    private fun scaled(
        place: Rect,
        by: Float,
    ): Rect {
        val (left, top) = (place.left * by).toInt() to (place.top * by).toInt()
        return Rect(left, top, (place.right * by).toInt(), (place.bottom * by).toInt())
    }

    private fun gray(image: Bitmap): Gray {
        val pixels = IntArray(image.width * image.height)
        image.getPixels(pixels, 0, image.width, 0, 0, image.width, image.height)
        for (i in pixels.indices) {
            pixels[i] = (Color.red(pixels[i]) + Color.green(pixels[i]) + Color.blue(pixels[i])) / 3
        }
        return Gray(image.width, image.height, pixels)
    }

    /** The image in [file] once two readings in a row are the same: one still being written would show less. */
    private fun awaitImage(file: String): Bitmap? {
        val deadline = SystemClock.elapsedRealtime() + WAIT_MS
        var last = ByteArray(0)
        while (SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(POLL_MS)
            val bytes = shellBytes("su 0 cat $file")
            if (bytes.isNotEmpty() && bytes.contentEquals(last)) {
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.let { return it }
            }
            last = bytes
        }
        return null
    }

    private const val FOLDER = "/data/system_ce/0/snapshots"
    private const val FOLDERS_ROOT = "/data/system_ce /data/system_de /data/system"
    private const val WAIT_MS = 20_000L
    private const val POLL_MS = 1_000L
    private const val MAX_SKEW = 0.05f
}
