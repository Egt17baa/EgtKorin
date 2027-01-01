// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.ui.files.FileTexts
import io.github.egt17baa.egtkorin.ui.files.ListedFile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/** The files whose name is not text: their path in the app, and how they are walked, looked for and opened. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ByteNamesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val names = FakeByteNames()

    private val root by lazy { tmp.newFolder("storage") }

    private fun file(
        rel: String,
        content: String = rel,
    ) = File(root, rel).apply { parentFile!!.mkdirs() }.also { it.writeText(content) }

    /** `x-` and two bytes that are not text. */
    private val odd = "782dfffe"

    /** What the listing of text gives for [odd]. */
    private val mangled = "x-\uFFFD\uFFFD"

    @Test
    fun its_path_is_of_no_other_file() {
        val path = File(root, ByteNames.nameOf(odd))
        assertTrue(path.name.toByteArray().size > 255 && path.name.length > 255)
        assertTrue(ByteNames.holds(path.path))
        assertTrue("after every other name", FullScanWalker.CODE_POINTS.compare(path.name, "\uDBFF\uDFFFzz") > 0)
        assertEquals(mangled, ByteNames.shown(path.name))
        assertEquals(mangled, FileTexts.nameOf(path.path))
        assertEquals(mangled, FileTexts.folderOf(File(path, "a.txt").path))
        assertEquals(mangled, FileAlerts.folderOf(path.path))
        assertEquals(root, ByteNames.textFolder(File(path, "sub/a.txt").path))

        assertTrue("an app to install", ListedFile.installsApps(File(root, ByteNames.nameOf("ff2e61706b")).path, false))

        assertEquals("text is its own name", "\u00F1.txt", ByteNames.nameOf("c3b12e747874"))
        assertEquals("a.txt", ByteNames.shown("a.txt"))
        assertFalse(ByteNames.holds(File(root, "a.txt").path))
        assertNull(FileStamps.read(path))
    }

    /** The engine is asked for each folder from the one before, and every descriptor is closed. */
    @Test
    fun the_engine_lists_and_opens_them_by_their_bytes() {
        val calls = mutableListOf<String>()
        val made = mutableListOf<ParcelFileDescriptor>()
        var answer = ""
        val content = file("content", "x")

        fun pfd() = ParcelFileDescriptor.open(content, ParcelFileDescriptor.MODE_READ_ONLY).also { made += it }
        val reader =
            NativeByteNames(
                { _, all, _ -> answer.also { calls += "list $all" } },
                { _, name, dir -> calls.size.also { calls += "open $name $dir" } },
                { pfd() },
                { pfd() },
            )
        answer = """{"entries":[{"name":"$odd","shown":"?","kind":"file"},{"name":"61","shown":"a","kind":"dir"},""" +
            """{"name":"62ff","shown":"b","kind":"other"}],"complete":false}"""
        val read = reader.list(root, listOf(odd, "62"), all = true)
        assertEquals(listOf("open $odd true", "open 62 true", "list true"), calls)
        assertFalse(read.complete)
        assertEquals(listOf(ByteNames.named(odd), "a", ByteNames.named("62ff")), read.entries.map { it.name })
        assertEquals(NamedByBytes.Kind.entries, read.entries.map { it.kind })
        assertTrue(made.none { it.fileDescriptor.valid() })

        calls.clear()
        made.clear()
        reader.open(root, listOf(odd, "62")).close()
        assertEquals(listOf("open $odd true", "open 62 false"), calls)
        assertTrue(made.none { it.fileDescriptor.valid() })

        val wrong =
            listOf(
                "",
                "{}",
                """{"entries":[]}""",
                """{"entries":[{"name":"FF","shown":"","kind":"file"}],"complete":true}""",
                """{"entries":[{"name":"ff","shown":"","kind":"link"}],"complete":true}""",
            )
        ByteNames.reader = reader
        for (said in wrong) {
            answer = said
            assertNull(said, ByteNames.list(root))
        }
        assertTrue(made.none { it.fileDescriptor.valid() })
    }

    // --- The walk ---

    private fun walker(listed: List<String> = listOf(mangled)) =
        FullScanWalker(
            { listOf(root) },
            { emptyList() },
            listDir = { dir -> dir.list()?.let { if (dir == root) it + listed else it } },
            looks = quietLooks(),
        )

    private fun FullScanWalker.paths(after: String? = null) = walk(after).map { it.path }.toList()

    @Test
    fun the_walk_reaches_them_after_the_rest_and_goes_on_from_any_of_them() {
        val a = file("a.txt")
        val z = file("z/z.txt")
        val content = file("../elsewhere")
        val sub = names.folder(root, "ff")
        val inside = names.file(sub, "612e747874", content)
        val deep = names.file(sub, "fe", content)
        val last = names.file(root, "fffe", content)
        val walker = walker(listOf("\uFFFD", "\uFFFD\uFFFD"))
        val all = listOf(a, z, inside, deep, last).map { it.path }
        assertEquals(all, walker.paths())
        assertFalse("nothing was left", walker.unlisted)
        assertEquals("in the walk's own order", all.sortedWith(FullScanWalker.ORDER), all)
        for (i in all.indices) {
            assertEquals("after $i", all.drop(i + 1), walker.paths(all[i]))
            assertFalse(walker.unlisted)
        }
        names.fails = true
        assertEquals(all.take(2), walker.paths())
        assertTrue(walker.unlisted)
        walker.paths(all[1])
        assertTrue("it cannot tell whether it met such a name before", walker.unlisted)
    }

    /** As many as the names that lead to nothing, and all of them listed: otherwise something was not read. */
    @Test
    fun the_walk_is_whole_only_if_every_strange_name_is_explained() {
        file("a.txt")
        names.file(root, odd, file("../elsewhere"))
        walker().run { assertEquals(2, paths().size).also { assertFalse(unlisted) } }
        walker(listOf("a.txt")).run { assertEquals("a twin", 2, paths().size).also { assertFalse(unlisted) } }
        walker(listOf(mangled, "ghost")).run { assertEquals(2, paths().size).also { assertTrue(unlisted) } }
        walker(listOf(mangled, mangled)).run { assertEquals(2, paths().size).also { assertTrue(unlisted) } }
        names.complete = false
        walker().run { assertEquals(2, paths().size).also { assertTrue(unlisted) } }

        names.lists.clear()
        walker(emptyList()).paths()
        assertEquals("a folder with no such name is not asked", emptyList<String>(), names.lists)
    }

    @Test
    fun the_caps_hold_for_them() {
        val content = file("../elsewhere")
        var dir = names.folder(root, "ff")
        repeat(4) { dir = names.folder(dir, "ff") }
        names.file(dir, "fe", content)
        val listed = { d: File -> d.list()?.plus(if (d == root) listOf("\uFFFD") else emptyList()) }
        val shallow =
            FullScanWalker({ listOf(root) }, { emptyList() }, maxDepth = 3, listDir = listed, looks = quietLooks())
        assertEquals(emptyList<String>(), shallow.paths())
        assertTrue(shallow.truncated)
        names.file(root, "fe", content)
        names.file(root, "fd", content)
        val few =
            FullScanWalker({ listOf(root) }, { emptyList() }, maxFiles = 1, listDir = listed, looks = quietLooks())
        assertEquals(1, few.paths().size)
        assertTrue(few.truncated)
    }

    // --- Absence ---

    @Test
    fun one_is_gone_only_if_its_bytes_are_not_listed() {
        val content = file("../elsewhere")
        val sub = names.folder(root, "ff")
        val deep = names.file(sub, "612e747874", content)
        val gone = { f: File -> Absence.established(f, { true }, { it.list()?.toList() }, root) }
        assertFalse(gone(sub))
        assertFalse(gone(deep))
        assertTrue(gone(File(root, ByteNames.named("fd"))))
        names.remove(deep)
        assertTrue(gone(deep))
        names.complete = false
        assertFalse("there may be more", gone(deep))
        names.complete = true
        names.fails = true
        assertFalse("not known", gone(deep))
        names.fails = false
        names.remove(sub)
        assertFalse("its folder still answers", gone(sub).not())
    }

    /** Hashed and analysed by the descriptor, called as it is shown. */
    @Test
    fun it_is_opened_by_its_bytes() {
        val path = names.file(root, odd, file("../elsewhere", "content"))
        AndroidFileOpening().openPath(path).use { pfd ->
            assertEquals("content", ParcelFileDescriptor.AutoCloseInputStream(pfd).readBytes().decodeToString())
        }
        assertNotNull(path)
        names.remove(path)
        val failed = runCatching { AndroidFileOpening().openPath(path) }.exceptionOrNull()
        assertTrue("$failed", failed is IOException)
    }
}
