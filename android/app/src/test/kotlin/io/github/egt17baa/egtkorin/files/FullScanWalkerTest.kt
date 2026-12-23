// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes
import java.util.concurrent.atomic.AtomicInteger

/** The full scan's walk (spec Plan 5b §5.5, «Qué recorre»; Task 20) over real folders. */
class FullScanWalkerTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun file(
        root: File,
        rel: String,
    ): File = File(root, rel).apply { parentFile!!.mkdirs() }.also { it.writeText(rel) }

    private fun rel(
        root: File,
        files: Sequence<File>,
    ): List<String> = files.map { it.path.removePrefix(root.path + "/") }.toList()

    @Test
    fun walk_is_ordered_and_resumes_after_last_path() {
        val root = tmp.newFolder("storage")
        // Created out of order: the walk sorts folders and names by code point, a folder's files where it sorts.
        listOf("b.txt", "a/z.txt", "a/b/c.txt", "a.txt", "B.txt", "_.txt").forEach { file(root, it) }
        val walker = FullScanWalker({ listOf(root) }, { emptyList() }, looks = quietLooks())
        val all = rel(root, walker.walk(null))
        assertEquals(listOf("B.txt", "_.txt", "a/b/c.txt", "a/z.txt", "a.txt", "b.txt"), all)
        // Names compare by code point (the test JVM's file names may not be UTF-8): U+FFFD sorts before U+1F600, where
        // a UTF-16 comparison would put the surrogates first.
        assertEquals(
            listOf("a", "\u00E9", "\uFFFD", "\uD83D\uDE00"),
            listOf("\uD83D\uDE00", "\uFFFD", "a", "\u00E9").sortedWith(FullScanWalker.CODE_POINTS),
        )
        assertFalse(walker.truncated)
        // The order is the one of FullScanWalker.ORDER over whole paths.
        assertEquals(all, all.sortedWith { x, y -> FullScanWalker.ORDER.compare("${root.path}/$x", "${root.path}/$y") })

        // Resumed after each path, the walk gives exactly what follows it.
        for ((i, done) in all.withIndex()) {
            assertEquals(all.drop(i + 1), rel(root, walker.walk("${root.path}/$done")))
        }
        // A last path that is gone since: the walk goes on from where it would sort.
        assertEquals(
            listOf("a/z.txt", "a.txt", "b.txt"),
            rel(root, walker.walk("${root.path}/a/b/gone.txt")),
        )
        assertEquals(
            listOf("a.txt", "b.txt"),
            rel(root, walker.walk("${root.path}/a/zz")),
        )
    }

    @Test
    fun walk_skips_symlinks_android_data_obb_and_own_dir() {
        val root = tmp.newFolder("storage")
        val outside = tmp.newFolder("outside")
        file(outside, "secret.txt")
        file(root, "Download/x.apk")
        file(root, "Android/data/com.other/files/d.bin")
        file(root, "Android/obb/com.other/o.obb")
        file(root, "Android/media/io.github.egt17baa.egtkorin/own.bin")
        file(root, "Android/media/com.other/m.bin")
        Files.createSymbolicLink(File(root, "link-dir").toPath(), outside.toPath())
        Files.createSymbolicLink(File(root, "link-file.txt").toPath(), File(outside, "secret.txt").toPath())
        val excluded =
            FullScanRoots.excluded(listOf(root), listOf(File(root, "Android/media/io.github.egt17baa.egtkorin")))
        val walker = FullScanWalker({ listOf(root) }, { excluded }, looks = quietLooks())

        assertEquals(listOf("Android/media/com.other/m.bin", "Download/x.apk"), rel(root, walker.walk(null)))
        assertTrue(walker.excludes("${root.path}/Android/data/com.other/files/d.bin"))
        assertTrue(walker.excludes("${root.path}/android/OBB/x")) // shared storage ignores case
        assertFalse(walker.excludes("${root.path}/Android/database.txt"))
    }

    @Test
    fun symlink_cycle_not_followed() {
        val root = tmp.newFolder("storage")
        file(root, "a/f.txt")
        Files.createSymbolicLink(File(root, "a/loop").toPath(), root.toPath())
        Files.createSymbolicLink(File(root, "a/self").toPath(), File(root, "a").toPath())
        val walker = FullScanWalker({ listOf(root) }, { emptyList() }, looks = quietLooks())
        assertEquals(listOf("a/f.txt"), rel(root, walker.walk(null)))
        assertFalse(walker.truncated)
    }

    @Test
    fun depth_and_file_caps_reported() {
        val root = tmp.newFolder("storage")
        file(root, "1/2/ok.txt")
        file(root, "1/2/3/deep.txt")
        val shallow = FullScanWalker({ listOf(root) }, { emptyList() }, maxDepth = 2, looks = quietLooks())
        assertEquals(listOf("1/2/ok.txt"), rel(root, shallow.walk(null)))
        assertTrue("a folder below the depth cap is said", shallow.truncated)
        val deep = FullScanWalker({ listOf(root) }, { emptyList() }, maxDepth = 3, looks = quietLooks())
        assertEquals(listOf("1/2/3/deep.txt", "1/2/ok.txt"), rel(root, deep.walk(null)))
        assertFalse(deep.truncated)

        listOf("a", "b", "c").forEach { file(root, "$it.txt") }
        val capped = FullScanWalker({ listOf(root) }, { emptyList() }, maxDepth = 3, maxFiles = 4, looks = quietLooks())
        assertEquals(listOf("1/2/3/deep.txt", "1/2/ok.txt", "a.txt", "b.txt"), rel(root, capped.walk(null)))
        assertTrue(capped.truncated)
        // The cap is per pass: a resumed walk counts what the pass already walked.
        assertEquals(listOf("b.txt"), rel(root, capped.walk("${root.path}/a.txt", counted = 3)))
        assertTrue(capped.truncated)
        // Exactly the cap: nothing more to walk, nothing truncated.
        val exact = FullScanWalker({ listOf(root) }, { emptyList() }, maxDepth = 3, maxFiles = 5, looks = quietLooks())
        assertEquals(5, exact.walk(null).count())
        assertFalse(exact.truncated)
    }

    @Test
    fun unlisted_folder_is_said() {
        val root = tmp.newFolder("storage")
        file(root, "a/x.txt")
        file(root, "b/y.txt")
        val walker =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                listDir = { if (it.name == "a") null else it.list() },
                looks = quietLooks(),
            )
        assertEquals(listOf("b/y.txt"), rel(root, walker.walk(null)))
        assertTrue(walker.unlisted)
        assertFalse(walker.truncated)
        assertEquals(2, FullScanWalker({ listOf(root) }, { emptyList() }, looks = quietLooks()).walk(null).count())
    }

    @Test
    fun folder_only_tree_is_capped() {
        val root = tmp.newFolder("storage")

        // A maze of empty folders, 6 wide and 3 deep (258 folders, no file).
        fun maze(
            dir: File,
            depth: Int,
        ) {
            if (depth == 0) return
            repeat(6) { maze(File(dir, "d$it").apply { mkdirs() }, depth - 1) }
        }
        maze(root, 3)
        file(root, "zz.txt")
        val listings = AtomicInteger()
        val walker =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                maxEntries = 50,
                listDir = {
                    listings.incrementAndGet()
                    it.list()
                },
                looks = quietLooks(),
            )
        assertEquals(emptyList<File>(), walker.walk(null).toList())
        assertTrue("a maze of folders ends at the entry cap and says so", walker.truncated)
        assertTrue(listings.get() <= 51)
        // Under the cap, the same maze is walked to its end.
        val whole = FullScanWalker({ listOf(root) }, { emptyList() }, maxEntries = 1_000, looks = quietLooks())
        assertEquals(listOf("zz.txt"), rel(root, whole.walk(null)))
        assertFalse(whole.truncated)
    }

    @Test
    fun huge_folder_is_capped() {
        val root = tmp.newFolder("storage")
        file(root, "a.txt")
        (1..5).forEach { file(root, "big/f$it.txt") }
        file(root, "z.txt")
        val walker = FullScanWalker({ listOf(root) }, { emptyList() }, maxEntriesPerFolder = 3, looks = quietLooks())
        // The big folder is never read whole nor walked; the walk goes on and says it.
        assertEquals(listOf("a.txt", "z.txt"), rel(root, walker.walk(null)))
        assertTrue(walker.truncated)
        assertEquals(4, FullScanWalker.boundedList(File(root, "big"), 4)!!.size)
        assertEquals(5, FullScanWalker.boundedList(File(root, "big"), 100)!!.size)
        assertTrue(FullScanWalker.boundedList(File(root, "missing"), 4) == null)
        val roomy = FullScanWalker({ listOf(root) }, { emptyList() }, maxEntriesPerFolder = 5, looks = quietLooks())
        assertEquals(7, roomy.walk(null).count())
        assertFalse(roomy.truncated)
    }

    @Test
    fun stopped_walk_lists_nothing_more() {
        val root = tmp.newFolder("storage")
        listOf("a/1.txt", "b/2.txt", "c/3.txt").forEach { file(root, it) }
        val listings = AtomicInteger()
        var active = true
        val walker =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                listDir = {
                    listings.incrementAndGet()
                    it.list()
                },
                looks = quietLooks(),
            )
        val walked = mutableListOf<File>()
        for (f in walker.walk(null) { active }) {
            walked += f
            active = false // the run is stopped after its first file
        }
        assertEquals(listOf("a/1.txt"), rel(root, walked.asSequence()))
        assertEquals("the root and `a` only", 2, listings.get())
    }

    /** Director decisions-7 §40.2 (review I-2): the full pass's read of an entry's attributes is traced as a lookup. */
    @Test
    fun an_entrys_attributes_are_traced_as_a_lookup() {
        val root = tmp.newFolder("storage")
        val f = file(root, "walked.txt")
        FullScanWalker({ listOf(root) }, { emptyList() }, looks = quietLooks()).walk(null).toList()
        assertTrue(TestHooks.traced("rt8 lookup attributes path=${f.path}"))
    }

    @Test
    fun unreadable_entry_is_said() {
        val root = tmp.newFolder("storage")
        listOf("a.txt", "bad.txt", "c.txt").forEach { file(root, it) }
        val failing =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                readAttributes = {
                    if (it.name == "bad.txt") throw IOException("EACCES")
                    Files.readAttributes(it.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                },
                looks = quietLooks(),
            )
        assertEquals(listOf("a.txt", "c.txt"), rel(root, failing.walk(null)))
        assertTrue("an entry that cannot be read leaves the pass incomplete", failing.unlisted)

        // A listed name that does not lead to its file (a name that does not decode back) is not a vanished file.
        val ghost =
            FullScanWalker({ listOf(root) }, { emptyList() }, listDir = { it.list()!! + "ghost" }, looks = quietLooks())
        assertEquals(listOf("a.txt", "bad.txt", "c.txt"), rel(root, ghost.walk(null)))
        assertTrue(ghost.unlisted)

        // A file that really vanished since its folder was listed is passed over silently.
        var first = true
        val vanished =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                listDir = {
                    if (first) {
                        first = false
                        it.list()!! + "gone.txt"
                    } else {
                        it.list()
                    }
                },
                looks = quietLooks(),
            )
        assertEquals(listOf("a.txt", "bad.txt", "c.txt"), rel(root, vanished.walk(null)))
        assertFalse(vanished.unlisted)
    }

    /**
     * Director decisions-7 §38.2 (R-108): two entries with the same name in one listing count one unread (the pass is
     * not complete), and the file the name opens is walked once.
     */
    @Test
    fun two_equal_names_in_one_listing_leave_the_pass_incomplete_and_the_file_walked_once() {
        val root = tmp.newFolder("storage")
        listOf("a.txt", "c.txt").forEach { file(root, it) }
        val twice =
            FullScanWalker({ listOf(root) }, { emptyList() }, listDir = { it.list()!! + "a.txt" }, looks = quietLooks())

        assertEquals(listOf("a.txt", "c.txt"), rel(root, twice.walk(null)))
        assertTrue("one of the two is not the file it names", twice.unlisted)
    }

    /**
     * §38.2: the proof listing («listed and then not there») runs once per folder per pass, however many of its names
     * do not open; still listed there, they leave the pass incomplete.
     */
    @Test
    fun the_proof_listing_runs_once_per_folder_per_pass() {
        val root = tmp.newFolder("storage")
        file(root, "a.txt")
        val listings = AtomicInteger()
        val ghosts =
            FullScanWalker(
                { listOf(root) },
                { emptyList() },
                listDir = {
                    listings.incrementAndGet()
                    it.list()!! + arrayOf("g1", "g2", "g3")
                },
                looks = quietLooks(),
            )

        assertEquals(listOf("a.txt"), rel(root, ghosts.walk(null)))
        assertTrue(ghosts.unlisted)
        assertEquals("the listing and one proof listing", 2, listings.get())
    }

    @Test
    fun sd_card_roots_included() {
        val primary = tmp.newFolder("emulated", "0")
        val sd = tmp.newFolder("1234-ABCD")
        file(primary, "Download/p.apk")
        file(sd, "DCIM/s.jpg")
        file(sd, "Android/data/com.other/x.bin")
        // The primary storage, then every mounted volume (an unmounted one has no directory); no root twice.
        val roots = FullScanRoots.of(primary, listOf(primary, null, sd))
        assertEquals(listOf(primary, sd), roots)
        val walker = FullScanWalker({ roots }, { FullScanRoots.excluded(roots, emptyList()) }, looks = quietLooks())
        val walked = walker.walk(null).map { it.path }.toList()
        assertEquals(setOf("${primary.path}/Download/p.apk", "${sd.path}/DCIM/s.jpg"), walked.toSet())
        // Roots are walked in the walk's own order, so a resume after the SD card's file is the end.
        assertEquals(walked.sortedWith(FullScanWalker.ORDER), walked)
        assertEquals(emptyList<File>(), walker.walk(walked.last()).toList())
        assertEquals(listOf(walked.last()), walker.walk(walked.first()).map { it.path }.toList())
    }
}
