// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Rect
import android.graphics.RectF
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertEquals
import java.io.ByteArrayOutputStream
import java.util.Locale
import kotlin.math.abs

/**
 * The recents thumbnail Android keeps of a task (Plan 5c Task 23's emulator rows a and N1, run in Task 24): the image
 * it writes under `/data/system_ce/0/snapshots`, read with `su 0` (the CI images allow it). A text is «seen» if its
 * picture on the screen ([frame], taken while it was there) is at that place of the thumbnail, plain or under a
 * dialog's shade; another window's text over it, or the plain image Android draws for a screen without a thumbnail, is
 * not. Every screen given to [log] is one the app keeps out of the thumbnail, so a «yes» fails its test, and an
 * «unread» too ([assertNothingSeen]). The log names the app's own texts that were seen and only counts the others.
 */
internal object RecentsThumbnail {
    /** The screen now and where its texts are; [drawn]: they were seen drawn in it, and it was still ([frame]). */
    class Frame(
        val screen: Bitmap?,
        val texts: List<Text>,
        val drawn: Boolean = false,
    )

    /**
     * Where a text is, and the name of the app's own text it is, or null: the content. [lines]: where its own lines
     * are, which in a text field is less than its place.
     */
    data class Text(
        val place: Rect,
        val fixed: String?,
        val lines: List<Gray.Place>,
    )

    /**
     * A look at a screen whose cover was taken off on purpose. [shownIn]: the version where an earlier round
     * saw the text in the image of this [case], when the app did not cover it.
     */
    data class Uncovered(
        val case: String,
        val look: ThumbnailLook,
        val shownIn: Int? = null,
    )

    /** What was read of a thumbnail, and the images themselves. */
    private class Taken(
        val look: ThumbnailLook,
        val images: List<ByteArray> = emptyList(),
    )

    private val fixedNames: Map<String, String> by lazy {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        R.string::class.java.fields.associate { context.getString(it.getInt(null)) to it.name }
    }

    /**
     * The screen as the reference of a thumbnail, for a control and a case alike: the first picture that has the
     * texts drawn in it and is equal to the one before ([DrawnScreen]), for [DRAWN_MS] at most. If there is none, the
     * last one, not [Frame.drawn]: its thumbnail is then unread ([ThumbnailLook.against]).
     */
    fun frame(ui: CheckUi): Frame {
        val deadline = SystemClock.elapsedRealtime() + DRAWN_MS
        var last = shot(ui)
        val shots =
            sequence {
                yield(last)
                while (SystemClock.elapsedRealtime() < deadline) {
                    SystemClock.sleep(SHOT_MS)
                    last = shot(ui)
                    yield(last)
                }
            }
        val still = DrawnScreen.firstStill(shots, ::same, ::hasItsTexts) ?: return last
        return Frame(still.screen, still.texts, drawn = true)
    }

    private fun shot(ui: CheckUi): Frame {
        val texts =
            ui.nodes().filter { !it.bounds.isEmpty }.mapNotNull { node ->
                val text = node.text?.takeIf(String::isNotBlank) ?: return@mapNotNull null
                Text(node.bounds, SeenTexts.nameOf(text, fixedNames), linesOf(node, text))
            }
        val screen = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
        return Frame(screen?.copy(Bitmap.Config.ARGB_8888, false), texts)
    }

    private fun same(
        before: Frame,
        now: Frame,
    ): Boolean = now.screen != null && before.screen?.sameAs(now.screen) == true && before.texts == now.texts

    private fun hasItsTexts(frame: Frame): Boolean {
        val screen = frame.screen ?: return false
        return DrawnScreen.has(frame.texts.map { DrawnScreen.Text(it.fixed == null, it.lines) }, gray(screen))
    }

    /**
     * Where the lines of [text] are, by its characters as Android gives them to an accessibility service. Where it
     * gives none, the place of the node, but none for a text field: its place is more than its text, up to the status
     * bar. Of the app's own field Compose gives them without its inner padding: a little up and left of the text, over
     * the border and the label. They do not say that its text is drawn; the lines of the other content do.
     */
    @Suppress("DEPRECATION") // getParcelableArray with a class needs API 33.
    private fun linesOf(
        node: ScreenNode,
        text: String,
    ): List<Gray.Place> {
        val key = AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_KEY
        val asked = Bundle()
        asked.putInt(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_ARG_START_INDEX, 0)
        asked.putInt(AccessibilityNodeInfo.EXTRA_DATA_TEXT_CHARACTER_LOCATION_ARG_LENGTH, text.length)
        val given = if (node.info.refreshWithExtraData(key, asked)) node.info.extras.getParcelableArray(key) else null
        val characters = given.orEmpty().filterIsInstance<RectF>().map { at -> placeOf(Rect().also(at::roundOut)) }
        val bounds = placeOf(node.bounds)
        return when {
            characters.isNotEmpty() -> DrawnScreen.linesOf(characters, bounds)
            node.info.isEditable -> emptyList()
            else -> listOf(bounds)
        }
    }

    private fun placeOf(at: Rect) = Gray.Place(at.left, at.top, at.width(), at.height())

    /** The task of the activity whose class name ends in [activity], as `dumpsys activity` lists it; null if none. */
    fun taskOf(activity: String): Int? =
        Regex("ActivityRecord\\{[^}]*${Regex.escape(activity)} t(\\d+)")
            .find(E2e.shellWithErrors("dumpsys activity activities"))
            ?.groupValues
            ?.get(1)
            ?.toInt()

    /**
     * Home, and the thumbnail Android writes of task [task] because of it, compared with [frame]. The file of an
     * earlier case is removed first (the cases share a task), so only a new one is read. [rightBefore] is the last
     * thing done before Home, for a case that must not leave time between the two. What was read is logged at once, so
     * that nothing that fails later hides it.
     */
    fun take(
        task: Int?,
        frame: Frame,
        rightBefore: () -> Unit = {},
    ): ThumbnailLook = taken(task, frame, rightBefore).look

    /**
     * [take] for the control of [run], whose text must be seen. If it is not, its image and the screen it was compared
     * with are kept on the device for CI's artifact: the texts are the test's own. Nothing is tried again.
     */
    fun takeControl(
        run: String,
        task: Int?,
        frame: Frame,
    ): ThumbnailLook {
        val taken = taken(task, frame) {}
        // A text seen in an image that is not of the whole screen is a leak in a case, and not enough for a control.
        val good = taken.look.shows == true && !taken.look.detail.startsWith("why=")
        if (!good) {
            val screen = ByteArrayOutputStream()
            frame.screen?.compress(Bitmap.CompressFormat.PNG, PNG_QUALITY, screen)
            E2e.shellWithErrors("mkdir -p $KEPT")
            keep("$KEPT/$run-screen.png", screen.toByteArray())
            taken.images.forEachIndexed { i, image -> keep("$KEPT/$run-thumbnail-$i.jpg", image) }
        }
        return if (good || taken.look.shows != true) taken.look else unread(taken.look.detail)
    }

    private fun taken(
        task: Int?,
        frame: Frame,
        rightBefore: () -> Unit,
    ): Taken {
        val before = held(ACTIVITY_FOLDER)
        val taken = measure(task, frame, rightBefore)
        // Seen, not deduced from our code: what was over the task, by package and class.
        val top = task?.let { TaskTop.of(it, E2e.shellWithErrors("dumpsys activity activities")) }
        E2e.log("recents_look task=$task top=$top ${taken.look}")
        // Another folder of images Android keeps: only its listing, never what they show.
        E2e.log("recents_activity_snapshots task=$task before=$before after=${held(ACTIVITY_FOLDER)}")
        return taken
    }

    private fun measure(
        task: Int?,
        frame: Frame,
        rightBefore: () -> Unit,
    ): Taken {
        if (task == null) return Taken(unread("why=no_task"))
        filesOf(task).forEach { E2e.shellWithErrors("su 0 rm -f $it") }
        val left = filesOf(task)
        val listing = E2e.shellWithErrors("su 0 ls -a $FOLDER").lines().map(String::trim)
        val before = held(FOLDER)
        rightBefore()
        E2e.shell("input keyevent KEYCODE_HOME")
        val images = if (left.isEmpty()) awaitImages(task) else emptyMap()
        val look =
            when {
                // `-a` lists the folder itself: without it the folder was not read.
                "." !in listing -> unread("why=folder_not_readable")

                left.isNotEmpty() -> unread("why=old_thumbnail_not_removed")

                images.isEmpty() -> noNewThumbnail(task, before)

                else -> ThumbnailLook.worstOf(images.values.map { look(it, frame) })
            }
        return Taken(look.against(frame.drawn), images.keys.toList())
    }

    /** The images of [task] there are now, in the folder or one level down. */
    private fun filesOf(task: Int): List<String> =
        ThumbnailFiles.of(task, E2e.shellWithErrors("su 0 find $FOLDER -mindepth 1 -maxdepth 2 -name $task.jpg"))

    /** Writes [bytes] to [path] as the shell user, for `adb pull`; what came of it is only logged. */
    private fun keep(
        path: String,
        bytes: ByteArray,
    ) {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        val (out, input) = automation.executeShellCommandRw("dd of=$path")
        ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write(bytes) }
        ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes() }
        val size = E2e.shellWithErrors("stat -c %s $path").trim()
        E2e.log("recents_control kept=$path bytes=${bytes.size} written=$size")
    }

    /**
     * Logs the [control] of a run and its [looks], judged by it (CI, android.yml, warns of each «yes» and «unread»);
     * the judged ones, for [assertNothingSeen] once everything else of the run is measured too.
     */
    fun log(
        control: ThumbnailLook,
        looks: Map<String, ThumbnailLook>,
    ): Map<String, ThumbnailLook> {
        val judged = looks.mapValues { (_, look) -> look.judgedBy(control) }
        (mapOf("control" to control) + judged).forEach { (case, look) ->
            E2e.log("recents_thumbnail case=$case $look sdk=${Build.VERSION.SDK_INT}")
        }
        return judged
    }

    /**
     * Logs cases measured with the cover taken off on purpose. Only a «yes» there, with the control of the run a «yes»
     * too, makes the «no» of the covered case a proof of the cover; a «no» only says that this version does not show
     * it.
     */
    fun logUncovered(vararg cases: Uncovered) =
        cases.forEach { (case, look, shownIn) ->
            val sdk = Build.VERSION.SDK_INT
            E2e.log("recents_thumbnail_uncovered case=$case $look says=${look.withoutCover(shownIn == sdk)} sdk=$sdk")
        }

    /** Fails if the tap of any of [cases] had not covered the screen: that is the leak, not a scene that went wrong. */
    fun assertCoverWasThere(vararg cases: Uncovered) {
        val bad = cases.filter { it.look.coverMissing }.map { "${it.case}: ${it.look}" }
        assertEquals("taps that did not cover the screen", emptyList<String>(), bad)
    }

    /** Fails if any of [judged] shows a text or could not be read: then nothing was measured. */
    fun assertNothingSeen(judged: Map<String, ThumbnailLook>) {
        val bad = judged.filterValues { it.shows != false }.map { (case, look) -> "$case: $look" }
        assertEquals("thumbnails that show the text or were not read", emptyList<String>(), bad)
    }

    /** Where the image may have gone: what the folder held before HOME and holds now, and the others there are. */
    private fun noNewThumbnail(
        task: Int,
        before: String,
    ): ThumbnailLook {
        val folders = E2e.shellWithErrors("su 0 find $FOLDERS_ROOT -maxdepth 4 -type d -iname *snapshot*")
        val found = folders.lines().map(String::trim).filter(String::isNotEmpty)
        return unread("why=no_new_thumbnail task=$task before=$before after=${held(FOLDER)} folders=$found")
    }

    /** Names, sizes and dates only, newest first, of [folder] and the ones below. */
    private fun held(folder: String): String = FolderListing.perFolder(E2e.shellWithErrors("su 0 ls -alltR $folder"))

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
        val edges = Rect(0, 0, image.width, image.height)
        val likeness =
            frame.texts
                .map { it.fixed to scaled(it.place, scale) }
                .filter { (_, place) -> place.intersect(edges) }
                .mapNotNull { (fixed, at) ->
                    SamePicture.likeness(same, there, placeOf(at))?.let { fixed to it }
                }
        val seen = likeness.filter { (_, like) -> like >= SamePicture.SEEN }.map { (fixed, _) -> fixed }
        return when {
            likeness.isEmpty() -> {
                unread("why=no_text_on_screen $size")
            }

            else -> {
                val best = "%.2f".format(Locale.ROOT, likeness.maxOf { (_, like) -> like })
                val texts = "texts_seen=${seen.size} of=${likeness.size} best=$best ${SeenTexts.oneLine(seen)}"
                val whole = skew <= MAX_SKEW
                ThumbnailLook(seen.isNotEmpty(), "$texts $size").unless(if (whole) null else "why=not_the_whole_screen")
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

    /**
     * The images of [task], as their files have them and decoded, once two readings in a row are the same: one still
     * being written would show less. Empty if there is none in time.
     */
    private fun awaitImages(task: Int): Map<ByteArray, Bitmap> {
        val deadline = SystemClock.elapsedRealtime() + WAIT_MS
        var last = emptyList<ByteArray>()
        while (SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(POLL_MS)
            val now = filesOf(task).map { shellBytes("su 0 cat $it") }
            if (now.isNotEmpty() && now.size == last.size && now.indices.all { now[it].contentEquals(last[it]) }) {
                val images = now.map { BitmapFactory.decodeByteArray(it, 0, it.size) }
                if (images.none { it == null }) return now.zip(images).toMap()
            }
            last = now
        }
        return emptyMap()
    }

    private const val FOLDER = "/data/system_ce/0/snapshots"
    private const val ACTIVITY_FOLDER = "/data/system_ce/0/activity_snapshots"
    private const val FOLDERS_ROOT = "/data/system_ce /data/system_de /data/system"
    private const val KEPT = "/data/local/tmp/egtkorin-recents"
    private const val PNG_QUALITY = 100
    private const val DRAWN_MS = 10_000L

    /** Short of the half second that a text field's cursor is on, and off. */
    private const val SHOT_MS = 100L
    private const val WAIT_MS = 20_000L
    private const val POLL_MS = 1_000L
    private const val MAX_SKEW = 0.05f
}
