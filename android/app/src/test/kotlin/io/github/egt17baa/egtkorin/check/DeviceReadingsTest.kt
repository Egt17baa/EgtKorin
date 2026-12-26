// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.util.Random
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** The readings of the emulator tests can give the bad answer (Plan 5c Task 24, review I-4 to I-6). */
class DeviceReadingsTest {
    @Test
    fun a_thumbnail_is_judged_only_with_a_control_that_shows_its_text() {
        val no = ThumbnailLook(false, "texts_seen=0")
        val yes = ThumbnailLook(true, "texts_seen=2")
        val unread = ThumbnailLook(null, "why=no_new_thumbnail")
        assertEquals("shows_text=no texts_seen=0", no.judgedBy(yes).toString())
        assertEquals("shows_text=yes texts_seen=2", yes.judgedBy(yes).toString())
        assertEquals("shows_text=unread why=no_new_thumbnail", unread.judgedBy(yes).toString())
        for (control in listOf(no, unread)) {
            assertTrue(no.judgedBy(control).toString().startsWith("shows_text=unread why=control"))
            assertEquals("unread why=control", null, unread.judgedBy(control).shows)
        }
    }

    /** A bad control takes certainty from a «no», never a leak from the log. */
    @Test
    fun a_text_seen_is_a_yes_whatever_the_control_or_the_scene_say() {
        val no = ThumbnailLook(false, "texts_seen=0")
        val yes = ThumbnailLook(true, "texts_seen=2")
        val unread = ThumbnailLook(null, "why=no_new_thumbnail")
        assertEquals("shows_text=yes control=no texts_seen=2", yes.judgedBy(no).toString())
        assertEquals("shows_text=yes control=unread texts_seen=2", yes.judgedBy(unread).toString())
        assertEquals("shows_text=yes why=scene texts_seen=2", yes.unless("why=scene").toString())
        assertEquals("shows_text=unread why=scene (shows_text=no texts_seen=0)", no.unless("why=scene").toString())
        assertEquals(null, unread.unless("why=scene").shows)
        assertEquals(no, no.unless(null))
        assertEquals("one of the images shows it", yes, ThumbnailLook.worstOf(listOf(no, unread, yes)))
        assertEquals("one of them was not read", unread, ThumbnailLook.worstOf(listOf(no, unread)))
        assertEquals(no, ThumbnailLook.worstOf(listOf(no, no)))
    }

    /**
     * The flag taken off on purpose after the tap. If the tap had not put it, that is what the case looks for: a
     * failure, and a text seen is told as such. Only a scene that went wrong with the flag taken off is unread.
     */
    @Test
    fun without_the_cover_a_flag_that_was_not_there_is_a_failure_and_its_text_a_yes() {
        val no = ThumbnailLook(false, "texts_seen=0")
        val yes = ThumbnailLook(true, "texts_seen=2")
        val unread = ThumbnailLook(null, "why=no_new_thumbnail")
        for (why in listOf(null, "why=scene")) {
            val leak = yes.uncovered(flagWasOn = false, why)
            assertTrue("$leak", leak.toString().startsWith("shows_text=yes why=there_was_no_flag "))
            assertEquals("a no is not turned into anything", false, no.uncovered(flagWasOn = false, why).shows)
            for (look in listOf(no, yes, unread)) {
                assertTrue("$look $why", look.uncovered(flagWasOn = false, why).coverMissing)
                assertFalse("$look $why", look.uncovered(flagWasOn = true, why).coverMissing)
            }
        }
        for (look in listOf(no, yes, unread)) {
            assertEquals("the scene was the wanted one", look, look.uncovered(flagWasOn = true, null))
            assertEquals("$look", null, look.uncovered(flagWasOn = true, "why=scene").shows)
        }
        val told = yes.uncovered(flagWasOn = true, "why=scene").toString()
        assertEquals("shows_text=unread why=scene (shows_text=yes texts_seen=2)", told)
    }

    /** Without the cover, a «no» says something of the version and nothing of the cover. */
    @Test
    fun a_look_without_the_cover_says_what_the_version_shows() {
        val no = ThumbnailLook(false, "")
        val yes = ThumbnailLook(true, "")
        assertEquals("this_version_shows_it", yes.withoutCover(shownBefore = false))
        assertEquals("this_version_shows_it", yes.withoutCover(shownBefore = true))
        assertEquals("this_version_does_not_show_it", no.withoutCover(shownBefore = false))
        assertEquals("nothing_proven_it_was_shown_here_before", no.withoutCover(shownBefore = true))
        assertEquals("nothing_proven", ThumbnailLook(null, "").withoutCover(shownBefore = true))
        assertEquals("the_cover_was_missing", yes.uncovered(flagWasOn = false, null).withoutCover(shownBefore = true))
    }

    /** The first «yes» ends the tries; without one, a try that was not read counts more than a «no». */
    @Test
    fun a_look_without_the_cover_is_tried_until_the_text_is_seen() {
        val no = ThumbnailLook(false, "")
        val yes = ThumbnailLook(true, "")
        val unread = ThumbnailLook(null, "")
        val missing = no.uncovered(flagWasOn = false, null)
        val cases =
            listOf(
                Triple(listOf(yes, no), yes, 1),
                Triple(listOf(no, unread, yes, no), yes, 3),
                Triple(listOf(no, no, no, no, yes), yes, 5),
                Triple(listOf(no, no, no, no, no, yes), no, 5),
                Triple(listOf(no, unread, no, no, no), unread, 5),
                Triple(listOf(no, missing, yes), missing, 2),
            )
        for ((looks, told, tries) in cases) {
            val asked = mutableListOf<Int>()
            val look =
                ThumbnailLook.untilSeen(5) {
                    asked += it
                    looks[it - 1]
                }
            assertSame("$looks", told, look)
            assertEquals("$looks", (1..tries).toList(), asked)
        }
    }

    @Test
    fun the_activity_on_top_of_a_task_is_told_by_its_package_and_class() {
        val dump =
            """
            ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)
              * Task{1f0c4 #34 type=standard A=10101:other}
                topResumedActivity=ActivityRecord{e1 u0 a.b/.First t34}
                * Hist  #2: ActivityRecord{9a2b3c u0 other.app/other.app.Reader t34}
                  Intent { act=android.intent.action.PROCESS_TEXT cmp=other.app/.Reader (has extras) }
                * Hist  #1: ActivityRecord{77aa u0 io.app/.ShareActivity t34}
              * Task{88 #3 type=home}
                * Hist  #0: ActivityRecord{5d u0 launcher/.Home t3 f}}
            """.trimIndent()
        assertEquals("other.app/other.app.Reader", TaskTop.of(34, dump))
        assertEquals("launcher/.Home", TaskTop.of(3, dump))
        assertEquals("unread", TaskTop.of(4, dump))
    }

    @Test
    fun the_texts_seen_are_told_by_the_name_of_the_fixed_ones_and_the_number_of_the_others() {
        val names = mapOf("Comprobar" to "check_run", "Atrás" to "navigate_back")
        val content = "https://phishing-ejemplo.test"
        val seen = listOf("Comprobar", content, "‹ Atrás", "Comprobar $content").map { SeenTexts.nameOf(it, names) }
        assertEquals(listOf("check_run", null, "navigate_back", null), seen)
        assertEquals("fixed_seen=[check_run,navigate_back] content_seen=2", SeenTexts.oneLine(seen))
        assertEquals("fixed_seen=[] content_seen=0", SeenTexts.oneLine(emptyList()))
    }

    @Test
    fun the_images_of_a_task_are_found_in_the_folder_and_one_level_down() {
        val top = "/data/system_ce/0/snapshots/34.jpg"
        val below = "/data/system_ce/0/snapshots/0f1e-22/34.jpg"
        val others = "/data/system_ce/0/snapshots/134.jpg\n/data/system_ce/0/snapshots/34_reduced.jpg"
        assertEquals(listOf(top, below), ThumbnailFiles.of(34, "$top\n$others\n $below \n"))
        assertEquals(emptyList<String>(), ThumbnailFiles.of(34, "[stderr] find: /x/34.jpg: Permission denied\n"))
    }

    @Test
    fun a_folder_is_told_with_the_ones_below_each_with_its_own_newest_files() {
        val file = "-rw------- 1 system system 20312 2026-12-22 06:10:41.120000000 +0000 34.jpg"
        val many = List(FolderListing.MOST + 3) { file }.joinToString("\n")
        val told = FolderListing.perFolder("/s:\ntotal 9\n$many\n\n/s/0f1e:\ntotal 4\n$file\n")
        assertTrue(told, told.startsWith("/s [34.jpg ") && ", and 3 more] /s/0f1e [34.jpg 20312 " in told)
        assertEquals("[34.jpg 20312 2026-12-22 06:10:41]", FolderListing.perFolder(file))
        assertEquals("[]", FolderListing.perFolder(""))
    }

    @Test
    fun a_folder_is_told_in_one_line_with_names_sizes_and_dates() {
        val file = "-rw------- 1 system system 20312 2026-12-22 06:10:41.120000000 +0000 34.jpg"
        val short = "drwx------ 2 system system  4096 2026-12-22 06:10 ."
        assertEquals(
            "[34.jpg 20312 2026-12-22 06:10:41, . 4096 2026-12-22 06:10]",
            FolderListing.oneLine("total 24\n$file\n$short\n"),
        )
        assertEquals("[]", FolderListing.oneLine("total 0\n"))
        // An error is not hidden, and many files do not fill the log line.
        val error = "[stderr] ls: /data/x: Permission denied"
        assertEquals("[$error]", FolderListing.oneLine(error))
        val many = FolderListing.oneLine(List(FolderListing.MOST + 3) { file }.joinToString("\n"))
        assertTrue(many, many.endsWith(", and 3 more]"))
    }

    @Test
    fun a_text_is_seen_plain_shaded_or_moved_a_little_and_not_under_another_one() {
        val random = Random(5)

        fun text() = IntArray(WIDTH * HEIGHT) { if (random.nextInt(4) == 0) 0 else 255 }
        val text = text()
        val place = Gray.Place(10, 10, 90, 20)

        fun likeness(image: IntArray) =
            SamePicture.likeness(Gray(WIDTH, HEIGHT, text), Gray(WIDTH, HEIGHT, image), place) ?: error("no reference")

        fun moved(by: Int) = IntArray(text.size) { text[(it + by).mod(text.size)] }
        assertEquals("as it was", 1.0, likeness(text), 0.001)
        val shaded = text.map { (it * 2 / 5 + random.nextInt(20)).coerceAtMost(255) }.toIntArray()
        assertTrue("under a dialog's shade, as JPEG leaves it", likeness(shaded) >= SamePicture.SEEN)
        assertEquals("two pixels aside and one down", 1.0, likeness(moved(WIDTH + 2)), 0.001)
        assertTrue("elsewhere", likeness(moved(5)) < SamePicture.SEEN)
        assertTrue("another window's text over it", likeness(text()) < SamePicture.SEEN)
        assertEquals("the plain frame", 0.0, likeness(IntArray(text.size) { 250 }), 0.0)
        val blank = Gray(WIDTH, HEIGHT, IntArray(text.size))
        assertEquals("nothing to look for", null, SamePicture.likeness(blank, Gray(WIDTH, HEIGHT, text), place))
        val corner = Gray.Place(0, 0, WIDTH, HEIGHT)
        val whole = SamePicture.likeness(Gray(WIDTH, HEIGHT, text), Gray(WIDTH, HEIGHT, text), corner)
        assertEquals("a text up to the edges", 1.0, whole ?: 0.0, 0.001)
    }

    /** A screen with its status bar and [ink] below it, drawn at [at]. */
    private fun screenWithBar(
        ink: Random?,
        at: Gray.Place = LINE,
    ): Gray {
        val bar = Random(9)
        return Gray(
            WIDTH,
            HEIGHT,
            IntArray(WIDTH * HEIGHT) {
                val (x, y) = it % WIDTH to it / WIDTH
                val inside = x in at.left until at.right && y in at.top until at.bottom
                val dark = (y < BAR && bar.nextInt(4) == 0) || (inside && ink?.nextInt(4) == 0)
                if (dark) 0 else 255
            },
        )
    }

    /** The control of round 4: a field that reaches the status bar, taken when its text was not drawn yet. */
    @Test
    fun a_blank_screen_with_a_status_bar_is_no_reference() {
        val field = Gray.Place(0, 0, WIDTH, HEIGHT)
        val blank = screenWithBar(null)
        val drawn = screenWithBar(Random(5))
        assertTrue("the whole field has something: the bar", SamePicture.likeness(blank, drawn, field) != null)
        val text = listOf(DrawnScreen.Text(content = true, lines = listOf(LINE)))
        assertFalse("nothing but the bar", DrawnScreen.has(text, blank))
        assertTrue("the text", DrawnScreen.has(text, drawn))
        val icon = screenWithBar(Random(5), Gray.Place(50, 28, 20, 10))
        assertFalse("the start-up icon", DrawnScreen.has(text, icon))

        fun first(vararg shots: Gray) =
            DrawnScreen.firstStill(
                shots.asSequence(),
                { a, b -> a.pixels.contentEquals(b.pixels) },
                { DrawnScreen.has(text, it) },
            )
        val other = screenWithBar(Random(6))
        assertEquals("still, and blank or the icon", null, first(blank, blank, icon, icon))
        assertEquals("drawn, and never still", null, first(blank, drawn, other, drawn))
        assertEquals("drawn once", null, first(blank, drawn))
        val last = screenWithBar(Random(5))
        assertEquals("the second of two equal ones", last, first(blank, blank, icon, drawn, last, other))
    }

    @Test
    fun the_content_must_be_drawn_and_without_it_every_text() {
        val screen = screenWithBar(Random(5))
        val (there, blank) = listOf(LINE) to listOf(Gray.Place(10, 28, 90, 8))

        fun text(
            content: Boolean,
            lines: List<Gray.Place>,
        ) = DrawnScreen.Text(content, lines)
        assertTrue(DrawnScreen.has(listOf(text(true, there), text(false, blank)), screen))
        assertFalse(DrawnScreen.has(listOf(text(true, blank), text(false, there)), screen))
        assertFalse("one of its lines", DrawnScreen.has(listOf(text(true, there + blank)), screen))
        assertTrue(DrawnScreen.has(listOf(text(false, there)), screen))
        assertFalse(DrawnScreen.has(listOf(text(false, there), text(false, blank)), screen))
        val noLine = listOf(text(true, emptyList()), text(false, there))
        assertTrue("a text with no line says nothing", DrawnScreen.has(noLine, screen))
        assertFalse("no line at all", DrawnScreen.has(listOf(text(true, emptyList())), screen))
        assertFalse("no text", DrawnScreen.has(emptyList(), screen))
        assertFalse("off the screen", DrawnScreen.has(listOf(text(true, listOf(Gray.Place(10, 35, 90, 8)))), screen))
    }

    @Test
    fun the_lines_of_a_text_are_those_of_its_characters_that_are_visible() {
        val bounds = Gray.Place(0, 0, 100, 40)

        fun line(
            top: Int,
            count: Int = 3,
            height: Int = 10,
        ) = List(count) { Gray.Place(10 + 5 * it, top, 5, height) }
        assertEquals(listOf(Gray.Place(10, 12, 15, 10)), DrawnScreen.linesOf(line(12), bounds))
        val two = listOf(Gray.Place(10, 12, 15, 10), Gray.Place(10, 22, 10, 10))
        assertEquals(two, DrawnScreen.linesOf(line(12) + line(22, 2), bounds))
        val half = DrawnScreen.linesOf(line(30, height = 20), bounds)
        assertEquals("half of it", listOf(Gray.Place(10, 30, 15, 10)), half)
        assertEquals("less than half", emptyList<Gray.Place>(), DrawnScreen.linesOf(line(31, height = 20), bounds))
        // Compose gives a place already cut, and then only its own height tells that it is a strip.
        val strip = DrawnScreen.linesOf(line(35, height = 5), bounds)
        assertEquals("a strip already cut", emptyList<Gray.Place>(), strip)
        val low = listOf(Gray.Place(10, 34, 15, 6))
        assertEquals("the lowest that counts", low, DrawnScreen.linesOf(line(34, height = 6), bounds))
        assertEquals("outside", emptyList<Gray.Place>(), DrawnScreen.linesOf(line(50), bounds))
        assertEquals("no characters", emptyList<Gray.Place>(), DrawnScreen.linesOf(emptyList(), bounds))
    }

    /** With a reference that was not drawn nothing is told, for a control or a case; what was read stays written. */
    @Test
    fun a_look_against_a_screen_not_drawn_is_unread() {
        for (look in listOf(ThumbnailLook(false, "x"), ThumbnailLook(true, "x"), ThumbnailLook(null, "why=y"))) {
            assertEquals(look, look.against(drawn = true))
            val told = look.against(drawn = false)
            assertEquals(null, told.shows)
            assertEquals("shows_text=unread why=screen_not_drawn ($look)", told.toString())
            assertEquals("nothing_proven", told.withoutCover(shownBefore = false))
        }
    }

    @Test
    fun a_lookup_of_the_app_is_a_new_line_even_when_the_log_is_full() {
        // As `DnsQueryLog::dump` of Android's DnsResolver module writes it.
        fun line(
            second: Int,
            uid: Int,
            initial: Char = 'u',
        ) = "    time=10:00:%02d.123 netId=100 uid=$uid pid=77 hostname=$initial*** answer=[] (3ms)".format(second)

        fun dump(lines: List<String>) = lines.joinToString("\n", "DNS query log:\n")
        val mine = 10_123
        val old = (1..5).map { line(it, mine) }
        val before = DnsQueryLog.linesOf(mine, dump(old))
        assertEquals(5, before.size)

        val quiet = DnsQueryLog.linesOf(mine, dump(old + line(6, uid = 101_234) + line(6, uid = 1_000)))
        assertEquals("other apps do not count", emptySet<String>(), DnsQueryLog.added(before, quiet))
        val full = DnsQueryLog.linesOf(mine, dump(old.drop(1) + line(6, mine)))
        assertEquals("the count did not move", before.size, full.size)
        assertEquals("but one is new", setOf(line(6, mine).trim()), DnsQueryLog.added(before, full))
        val both = setOf(line(6, mine), line(7, mine, 'z'))
        assertEquals("a late lookup is not the control", setOf(line(7, mine, 'z')), DnsQueryLog.startingWith('z', both))
        assertEquals("expired lines are not lookups", emptySet<String>(), DnsQueryLog.added(before, emptySet()))
    }

    @Test
    fun a_library_mapped_from_the_apk_is_found_and_another_one_is_not() {
        val apk = File.createTempFile("mappings", ".apk")
        try {
            val body = ByteArray(40_000) { it.toByte() }
            writeStored(apk, body, listOf("classes.dex", "lib/x86_64/libother.so", "lib/x86_64/$LIB", "z"))
            val (korin, other) =
                RandomAccessFile(apk, "r").use { file ->
                    listOf(LIB, "libother.so").map { LibraryMappings.placesIn(file, it).single() }
                }
            val bytes = apk.readBytes().sliceArray(korin.first.toInt()..korin.last.toInt())
            assertTrue("the entry's own bytes", body.contentEquals(bytes))

            fun code(
                offset: Long,
                perms: String = "r-xp",
                path: String = "/data/app/~~a/b/base.apk",
            ) = LibraryMappings
                .codeOf(LIB, listOf(korin), "7f00-7f10 $perms %08x fe:00 123   $path".format(offset))
                .size
            val inside = korin.first + 4_096
            assertEquals("the engine", 1, code(inside))
            assertEquals("another library", 0, code(other.first + 4_096))
            assertEquals("read, not run", 0, code(inside, perms = "r--p"))
            assertEquals("another file", 0, code(inside, path = "/x/other.apk"))
            assertEquals("a file of its own", 1, code(0, path = "/x/lib/$LIB"))
            assertEquals("no path", 0, code(0, path = ""))
        } finally {
            apk.delete()
        }
    }

    private fun writeStored(
        archive: File,
        body: ByteArray,
        names: List<String>,
    ) = ZipOutputStream(archive.outputStream()).use { zip ->
        for (name in names) {
            val entry = ZipEntry(name)
            entry.method = ZipEntry.STORED
            entry.size = body.size.toLong()
            entry.crc = CRC32().apply { update(body) }.value
            zip.putNextEntry(entry)
            zip.write(body)
            zip.closeEntry()
        }
    }

    private companion object {
        const val WIDTH = 120
        const val HEIGHT = 40

        /** The status bar's height, and the line of the text below it. */
        const val BAR = 6
        val LINE = Gray.Place(10, 12, 90, 10)
        const val LIB = "libkorin_jni.so"
    }
}
