// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class FileListsStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var root: File
    private lateinit var store: FileListsStore
    private val ads = testList("ads", "ads")
    private val hashes = testList("hashes", "hashes")

    @Before
    fun setUp() {
        root = File(tmp.root, "lists") // created on demand by stageDir()
        store = FileListsStore(root)
    }

    private fun staged(vararg lists: TestList): File {
        val stage = store.stageDir()
        File(stage, "manifest.json").writeText("{}")
        File(stage, "manifest.sig").writeBytes(ByteArray(64))
        for (l in lists) File(stage, l.file).writeBytes(l.bytes)
        return stage
    }

    @Test
    fun empty_store_has_nothing_active() {
        assertNull(store.active())
        assertNull(store.installedGeneratedAtUnix())
    }

    @Test
    fun stage_dir_is_new_and_empty() {
        val a = store.stageDir()
        val b = store.stageDir()
        assertTrue(b.isDirectory)
        assertEquals(0, b.list().orEmpty().size)
        // A new stage clears the leftovers of an interrupted one.
        assertFalse(a.exists())
        assertEquals(root.canonicalFile, b.parentFile?.canonicalFile)
    }

    @Test
    fun commit_makes_the_stage_active_by_kind() {
        store.commit(staged(ads, hashes), 100)
        val active = checkNotNull(store.active())
        assertEquals(100L, active.generatedAtUnix)
        assertEquals(setOf("ads", "hashes"), active.files.keys)
        assertArrayEquals(ads.bytes, active.files.getValue("ads").readBytes())
        assertEquals(100L, store.installedGeneratedAtUnix())
        // A fresh instance (a new process) reads the same pointer.
        assertEquals(active, FileListsStore(root).active())
    }

    @Test
    fun commit_keeps_the_previous_generation_until_the_next_stage_dir() {
        store.commit(staged(ads), 100)
        val old = checkNotNull(store.active()).files.getValue("ads")
        store.commit(staged(hashes), 200)
        assertEquals(setOf("hashes"), checkNotNull(store.active()).files.keys)
        // Whoever still reads the old generation keeps it until the next update run starts.
        assertArrayEquals(ads.bytes, old.readBytes())
        assertEquals(listOf("active"), root.list().orEmpty().filterNot { it.startsWith("gen-") })
        store.stageDir()
        assertFalse(requireNotNull(old.parentFile).exists())
        assertEquals(1, root.list().orEmpty().count { it.startsWith("gen-") })
    }

    @Test
    fun stage_with_an_unexpected_file_is_refused() {
        store.commit(staged(ads), 100)
        val bad = staged(hashes)
        File(bad, "notes.txt").writeText("x")
        assertThrows(IOException::class.java) { store.commit(bad, 200) }
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun stage_without_manifest_or_with_two_lists_of_a_kind_is_refused() {
        val noManifest = store.stageDir().also { File(it, ads.file).writeBytes(ads.bytes) }
        assertThrows(IOException::class.java) { store.commit(noManifest, 1) }
        val twice = staged(ads, testList("ads", "other ads"))
        assertThrows(IOException::class.java) { store.commit(twice, 1) }
        assertNull(store.active())
    }

    @Test
    fun a_directory_outside_the_store_is_refused() {
        val outside = tmp.newFolder("stage-elsewhere")
        assertThrows(IOException::class.java) { store.commit(outside, 1) }
    }

    @Test
    fun failed_pointer_write_keeps_the_previous_generation() {
        store.commit(staged(ads), 100)
        val stage = staged(hashes)
        // The temporary pointer cannot be created: the switch fails before the pointer changes.
        File(root, "active.tmp").mkdirs()
        File(root, "active.tmp/blocker").writeText("x")
        assertThrows(IOException::class.java) { store.commit(stage, 200) }
        assertEquals(100L, store.installedGeneratedAtUnix())
        assertEquals(setOf("ads"), checkNotNull(store.active()).files.keys)
    }

    @Test
    fun corrupt_or_foreign_pointer_means_nothing_active() {
        store.commit(staged(ads), 100)
        val pointer = File(root, "active")
        val good = pointer.readText()
        val bad =
            listOf(
                "",
                good.replace("egtkorin-lists 1", "egtkorin-lists 2"),
                good.replace("generated_at=100", "generated_at=x"),
                good + "generated_at=5\n",
                good + "list=../../etc/passwd\n",
                good + "list=${testList("ads", "again").file}\n",
                good.replace(Regex("generation=gen-[0-9a-f]+"), "generation=../outside"),
                good + "unknown=1\n",
                "x".repeat(5000),
            )
        for (text in bad) {
            pointer.writeText(text)
            assertNull(text, store.active())
            assertNull(text, store.installedGeneratedAtUnix())
        }
        pointer.writeText(good)
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun missing_list_file_means_nothing_active() {
        store.commit(staged(ads), 100)
        checkNotNull(store.active()).files.getValue("ads").delete()
        assertNull(store.active())
        // The anti-rollback floor is the pointer's, not the files': losing them never lowers it.
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun list_file_names_follow_the_publisher_rule() {
        assertEquals("ads", ListFileNames.kindOf("ads-0123456789abcdef.kfl"))
        assertEquals("hashes", ListFileNames.kindOf("hashes-0123456789abcdef.khs"))
        val bad =
            listOf(
                "ads-0123456789abcdef.khs",
                "hashes-0123456789abcdef.kfl",
                "ads-0123456789ABCDEF.kfl",
                "ads-0123.kfl",
                "exclude-0123456789abcdef.kfl",
                "../ads-0123456789abcdef.kfl",
                "manifest.json",
            )
        for (name in bad) assertNull(name, ListFileNames.kindOf(name))
        val sha = "0123456789abcdef" + "0".repeat(48)
        assertEquals("malware-0123456789abcdef.kfl", ListFileNames.expected("malware", sha))
    }
}
