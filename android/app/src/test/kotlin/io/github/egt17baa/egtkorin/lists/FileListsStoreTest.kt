// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.ui.ListsAge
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
import java.time.Instant

private const val KEYS = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
private const val OTHER_KEYS = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"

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
        store.commit(staged(ads, hashes), 100, KEYS)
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
        store.commit(staged(ads), 100, KEYS)
        val old = checkNotNull(store.active()).files.getValue("ads")
        store.commit(staged(hashes), 200, KEYS)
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
        store.commit(staged(ads), 100, KEYS)
        val bad = staged(hashes)
        File(bad, "notes.txt").writeText("x")
        assertThrows(IOException::class.java) { store.commit(bad, 200, KEYS) }
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun stage_without_manifest_or_with_two_lists_of_a_kind_is_refused() {
        val noManifest = store.stageDir().also { File(it, ads.file).writeBytes(ads.bytes) }
        assertThrows(IOException::class.java) { store.commit(noManifest, 1, KEYS) }
        val twice = staged(ads, testList("ads", "other ads"))
        assertThrows(IOException::class.java) { store.commit(twice, 1, KEYS) }
        assertNull(store.active())
    }

    @Test
    fun a_directory_outside_the_store_is_refused() {
        val outside = tmp.newFolder("stage-elsewhere")
        assertThrows(IOException::class.java) { store.commit(outside, 1, KEYS) }
    }

    @Test
    fun failed_pointer_write_keeps_the_previous_generation() {
        store.commit(staged(ads), 100, KEYS)
        val stage = staged(hashes)
        // The temporary pointer cannot be created: the switch fails before the pointer changes.
        File(root, "active.tmp").mkdirs()
        File(root, "active.tmp/blocker").writeText("x")
        assertThrows(IOException::class.java) { store.commit(stage, 200, KEYS) }
        assertEquals(100L, store.installedGeneratedAtUnix())
        assertEquals(setOf("ads"), checkNotNull(store.active()).files.keys)
    }

    @Test
    fun corrupt_or_foreign_pointer_means_nothing_active_and_fails_closed() {
        store.commit(staged(ads), 100, KEYS)
        val pointer = File(root, "active")
        val good = pointer.readText()
        val bad =
            listOf(
                "",
                good.replace("egtkorin-lists 3", "egtkorin-lists 4"),
                good.replace("egtkorin-lists 3", "egtkorin-lists 1"), // a v1 pointer has no keys line
                good.replace("egtkorin-lists 3", "egtkorin-lists 2"), // nor a v2 one a scope (FP-7)
                good.replace(Regex("named=.*\n"), ""), // a v3 pointer has both scope lines
                good.replace(Regex("withheld=.*\n"), ""),
                good + "named=ads\n",
                good.replace("named=ads", "named=ads,later"),
                good.replace("named=ads", "named=ads,ads"),
                good.replace("named=ads", "named=ads,"),
                good.replace("named=ads", "named=").replace("withheld=", "withheld=malware"), // ads in neither
                good.replace("withheld=", "withheld=ads"), // ads in both
                good.replace(KEYS, "not-hex"),
                good + "keys=$OTHER_KEYS\n",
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
            // Unreadable is not the same as missing: no floor to reopen, so the caller must stop.
            assertThrows(text, IOException::class.java) { store.installedGeneratedAtUnix() }
        }
        pointer.writeText(good)
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    /** FP-7: a pointer written before FP-7 (format 2, or 1) says nothing of the scope: its lists are what it named. */
    @Test
    fun old_pointer_without_named_reads_files_keys() {
        store.commit(staged(ads, hashes), 100, KEYS)
        val pointer = File(root, "active")
        val v3 = pointer.readText()
        val v2 = toPointerV2(v3)
        for (old in listOf(v2, toPointerV1(v3))) {
            pointer.writeText(old)
            val active = checkNotNull(store.active())
            assertEquals(setOf("ads", "hashes"), active.files.keys)
            assertEquals(active.files.keys, active.named)
            assertEquals(emptySet<String>(), active.withheld)
        }
        // A mark of the key set keeps format 2 as it is: the scope is only written by a commit or a repoint.
        pointer.writeText(v2)
        store.markVerified(OTHER_KEYS)
        assertTrue(pointer.readText().startsWith("egtkorin-lists 2\n"))
    }

    /**
     * FP-7: the pointer keeps what the signed manifest names and withholds, apart from the files: a withheld kind may
     * have the copy the previous generation had, an unnamed one has none, and [ActiveLists] gives both as recorded.
     */
    @Test
    fun pointer_records_named_and_withheld() {
        val malware = testList("malware", "kept")
        val stage = withKeptManifest(staged(ads, malware), "malware")
        store.commit(stage, 100, KEYS, named = setOf("ads", "phishing"), withheld = setOf("malware"))
        val active = checkNotNull(store.active())
        // FP-7 fix round 1, C-1: the kept copy is never one of the generation's lists.
        assertEquals(setOf("ads"), active.files.keys)
        assertEquals(setOf("malware"), active.kept.keys)
        assertEquals(malware.file, active.kept.getValue("malware").name)
        assertEquals(setOf("ads", "phishing"), active.named)
        assertEquals(setOf("malware"), active.withheld)
        assertEquals(active, FileListsStore(root).active())
        val text = File(root, "active").readText()
        assertTrue(text, text.contains("named=ads,phishing\n") && text.contains("withheld=malware\n"))
        // Without a scope from the caller, the stage's kinds are what is named.
        store.commit(staged(ads), 200, KEYS)
        assertEquals(setOf("ads"), checkNotNull(store.active()).named)
        assertEquals(emptySet<String>(), checkNotNull(store.active()).withheld)
    }

    /** The pointer keeps which of the named lists came out incomplete; without it, that is not known, never «none». */
    @Test
    fun pointer_format_4_keeps_the_mark() {
        store.commit(staged(ads, hashes), 100, KEYS, incomplete = setOf("hashes"))
        val pointer = File(root, "active")
        val marked = pointer.readText()
        assertTrue(marked, marked.startsWith("egtkorin-lists 4\n") && marked.endsWith("incomplete=hashes\n"))
        assertEquals(setOf("hashes"), checkNotNull(store.active()).incomplete)
        assertEquals(store.active(), FileListsStore(root).active())
        store.markVerified(OTHER_KEYS)
        assertEquals(setOf("hashes"), checkNotNull(store.active()).incomplete)

        // The same through a rewrite of the pointer, and with nothing marked.
        val active = checkNotNull(store.active())
        val dir = checkNotNull(active.files.getValue("ads").parentFile)
        val names = active.files.values.map { it.name }
        store.repoint(dir, 100, names, KEYS, incomplete = setOf("ads"))
        assertEquals(setOf("ads"), checkNotNull(store.active()).incomplete)
        store.repoint(dir, 100, names, KEYS, incomplete = emptySet())
        assertEquals(emptySet<String>(), checkNotNull(store.active()).incomplete)

        // Whoever does not know writes the older format, and so does a pointer of before.
        store.repoint(dir, 100, names, KEYS)
        assertTrue(pointer.readText().startsWith("egtkorin-lists 3\n"))
        assertNull(checkNotNull(store.active()).incomplete)
        for (old in listOf(toPointerV3(marked), toPointerV2(marked), toPointerV1(marked))) {
            pointer.writeText(old)
            assertNull(old, checkNotNull(store.active()).incomplete)
        }

        val bad =
            listOf(
                marked.replace("egtkorin-lists 4", "egtkorin-lists 3"),
                marked.replace("egtkorin-lists 4", "egtkorin-lists 5"),
                marked.replace("incomplete=hashes\n", ""),
                marked + "incomplete=hashes\n",
                marked.replace("incomplete=hashes", "incomplete=later"),
                marked.replace("incomplete=hashes", "incomplete=hashes,hashes"),
                marked.replace("incomplete=hashes", "incomplete=phishing"), // not a named kind
                toPointerV2(marked) + "incomplete=hashes\n",
                toPointerV1(marked) + "incomplete=hashes\n",
            )
        for (text in bad) {
            pointer.writeText(text)
            assertTrue(text, store.pointerUnreadable())
        }
    }

    /** A mark on a kind the manifest does not name is never written. */
    @Test
    fun commit_refuses_a_mark_that_is_not_of_a_named_kind() {
        store.commit(staged(ads), 100, KEYS)
        val stage = staged(ads)
        assertThrows(IOException::class.java) { store.commit(stage, 200, KEYS, incomplete = setOf("hashes")) }
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    /**
     * FP-7 fix round 1, I-1: a kept copy is committed only with the signed manifest and signature that named it, and
     * such a manifest only for a withheld kind with its copy.
     */
    @Test
    fun commit_refuses_a_kept_copy_without_its_signed_manifest() {
        store.commit(staged(ads), 100, KEYS)
        val malware = testList("malware", "kept")
        val noManifest = staged(ads, malware)
        assertThrows(IOException::class.java) { store.commit(noManifest, 200, KEYS, setOf("ads"), setOf("malware")) }
        val noSignature = withKeptManifest(staged(ads, malware), "malware")
        File(noSignature, "kept-malware.manifest.sig").delete()
        assertThrows(IOException::class.java) { store.commit(noSignature, 200, KEYS, setOf("ads"), setOf("malware")) }
        val withoutCopy = withKeptManifest(staged(ads), "malware")
        assertThrows(IOException::class.java) { store.commit(withoutCopy, 200, KEYS, setOf("ads"), setOf("malware")) }
        val named = withKeptManifest(staged(ads), "ads")
        assertThrows(IOException::class.java) { store.commit(named, 200, KEYS, setOf("ads"), emptySet()) }
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    private fun withKeptManifest(
        stage: File,
        kind: String,
        manifest: String = "{}",
    ): File {
        File(stage, "kept-$kind.manifest.json").writeText(manifest)
        File(stage, "kept-$kind.manifest.sig").writeBytes(ByteArray(64))
        return stage
    }

    /**
     * FP-7 round 2: a kept copy carries the `generated_at` of the signed manifest kept with
     * it, never the active generation's; one whose date cannot be read has none (and is then never used).
     */
    @Test
    fun kept_copy_carries_the_date_of_its_own_signed_manifest() {
        val malware = testList("malware", "kept")
        val kept = """{"format":1,"generated_at":"2026-12-01T00:00:00Z","lists":[]}"""
        store.commit(withKeptManifest(staged(ads, malware), "malware", kept), 100, KEYS, setOf("ads"), setOf("malware"))
        val active = checkNotNull(store.active())
        assertEquals(100L, active.generatedAtUnix)
        assertEquals(mapOf("malware" to Instant.parse("2026-12-01T00:00:00Z").epochSecond), active.keptAt)

        for (bad in listOf("{}", "not json", """{"generated_at":"2026-12-01"}""", """{"generated_at":1796342400}""")) {
            val stage = withKeptManifest(staged(ads, malware), "malware", bad)
            store.commit(stage, 200, KEYS, setOf("ads"), setOf("malware"))
            val undated = checkNotNull(store.active())
            assertEquals(bad, setOf("malware"), undated.kept.keys)
            assertEquals(bad, emptyMap<String, Long>(), undated.keptAt)
        }
    }

    /**
     * FP-7 round 2: a kept copy is loaded ([withKept]) only while its own date is current by the
     * app's stale threshold ([ListsAge.STALE_AFTER_SECONDS]); right after it, or with no date or one past the clock,
     * it is not, and its kind (withheld) stays a fault.
     */
    @Test
    fun kept_copy_is_used_up_to_the_stale_threshold_and_never_after() {
        val at = 1_796_000_000L
        val copy = File("/data/lists/gen-1/malware-0123456789abcdef.kfl")
        val adsFile = File("/data/lists/gen-1/ads-0123456789abcdef.kfl")
        val lists =
            ActiveLists(
                at + 3 * 24 * 3600,
                mapOf("ads" to adsFile),
                setOf("ads"),
                setOf("malware"),
                mapOf("malware" to copy),
                mapOf("malware" to at),
            )
        val lastCurrentMs = (at + ListsAge.STALE_AFTER_SECONDS) * 1000 + 999

        assertEquals(mapOf("ads" to adsFile, "malware" to copy), lists.withKept(lastCurrentMs))
        assertEquals(mapOf("ads" to adsFile), lists.withKept(lastCurrentMs + 1))
        assertEquals(mapOf("ads" to adsFile), lists.copy(keptAt = emptyMap()).withKept(at * 1000))
        val future = at + ListsAge.MAX_FUTURE_SECONDS + 1
        assertEquals(mapOf("ads" to adsFile), lists.copy(keptAt = mapOf("malware" to future)).withKept(at * 1000))
    }

    /** FP-7: a list of a kind the manifest neither names nor withholds, or a kind in both, is never committed. */
    @Test
    fun commit_refuses_a_scope_that_does_not_match_the_lists() {
        store.commit(staged(ads), 100, KEYS)
        val cases =
            listOf(
                setOf("hashes") to emptySet(),
                setOf("ads") to setOf("ads"),
                setOf("ads", "later") to emptySet<String>(),
            )
        for ((named, withheld) in cases) {
            val stage = staged(ads)
            assertThrows("$named $withheld", IOException::class.java) {
                store.commit(stage, 200, KEYS, named, withheld)
            }
        }
        assertEquals(100L, store.installedGeneratedAtUnix())
        assertEquals(setOf("ads"), checkNotNull(store.active()).files.keys)
    }

    @Test
    fun missing_list_file_means_nothing_active() {
        store.commit(staged(ads), 100, KEYS)
        checkNotNull(store.active()).files.getValue("ads").delete()
        assertNull(store.active())
        // The anti-rollback floor is the pointer's, not the files': losing them never lowers it.
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun list_file_names_follow_the_publisher_rule() {
        assertEquals("ads", ListFileNames.kindOf("ads-0123456789abcdef.kfl"))
        assertEquals("hashes", ListFileNames.kindOf("hashes-0123456789abcdef.khs"))
        // The «Precaución» kinds (Plan 5c Task 11): KFL2 for shorteners and hosting, KPS1 (`.kps`) for psl.
        assertEquals("shorteners", ListFileNames.kindOf("shorteners-0123456789abcdef.kfl"))
        assertEquals("hosting", ListFileNames.kindOf("hosting-0123456789abcdef.kfl"))
        assertEquals("psl", ListFileNames.kindOf("psl-0123456789abcdef.kps"))
        assertEquals(setOf("shorteners", "hosting", "psl"), CAUTION_KINDS)
        assertEquals(STALKERWARE_KIND, ListFileNames.kindOf("stalkerware-0123456789abcdef.khs"))
        assertEquals("the kinds of the engine, and no other", ENGINE_KINDS, ListFileNames.KINDS)
        assertEquals(9, ENGINE_KINDS.size)
        val bad =
            listOf(
                "ads-0123456789abcdef.khs",
                "hashes-0123456789abcdef.kfl",
                "stalkerware-0123456789abcdef.kfl",
                "psl-0123456789abcdef.kfl",
                "ads-0123456789abcdef.kps",
                "shorteners-0123456789abcdef.khs",
                "hosting-0123456789abcdef.kps",
                "later-0123456789abcdef.kfl",
                "ads-0123456789ABCDEF.kfl",
                "ads-0123.kfl",
                "exclude-0123456789abcdef.kfl",
                "../ads-0123456789abcdef.kfl",
                "manifest.json",
            )
        for (name in bad) assertNull(name, ListFileNames.kindOf(name))
        val sha = "0123456789abcdef" + "0".repeat(48)
        assertEquals("malware-0123456789abcdef.kfl", ListFileNames.expected("malware", sha))
        assertEquals("psl-0123456789abcdef.kps", ListFileNames.expected("psl", sha))
        assertEquals("hosting-0123456789abcdef.kfl", ListFileNames.expected("hosting", sha))
        assertEquals("stalkerware-0123456789abcdef.khs", ListFileNames.expected(STALKERWARE_KIND, sha))
    }

    @Test
    fun commit_records_the_key_set_it_was_verified_with() {
        assertNull(store.verifiedWithKeys())
        store.commit(staged(ads), 100, KEYS)
        assertEquals(KEYS, store.verifiedWithKeys())
        assertEquals(KEYS, FileListsStore(root).verifiedWithKeys())
        assertTrue(File(root, "active").readText().startsWith("egtkorin-lists 3\n"))
    }

    @Test
    fun pointer_v1_is_read_with_unknown_keys_and_mark_verified_upgrades_it() {
        store.commit(staged(ads), 100, KEYS)
        val pointer = File(root, "active")
        pointer.writeText(
            toPointerV1(pointer.readText()),
        )
        val before = checkNotNull(store.active())
        assertEquals(100L, store.installedGeneratedAtUnix())
        assertNull(store.verifiedWithKeys())

        store.markVerified(OTHER_KEYS)

        assertEquals(OTHER_KEYS, store.verifiedWithKeys())
        assertEquals(before, store.active()) // same generation and floor
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun reset_removes_the_pointer_and_every_generation() {
        store.commit(staged(ads), 100, KEYS)
        store.commit(staged(hashes), 200, KEYS)
        File(root, "stage-leftover").mkdirs()

        store.reset()

        assertNull(store.active())
        assertNull(store.installedGeneratedAtUnix())
        assertNull(store.verifiedWithKeys())
        assertEquals(emptyList<String>(), root.list().orEmpty().toList())
        store.commit(staged(ads), 50, KEYS) // usable again, with a floor of its own
        assertEquals(50L, store.installedGeneratedAtUnix())
    }

    @Test
    fun unreadable_pointer_keeps_the_active_generation_on_disk() {
        store.commit(staged(ads), 100, KEYS)
        val generation = checkNotNull(checkNotNull(store.active()).files.getValue("ads").parentFile)
        val pointer = File(root, "active")
        val good = pointer.readText()
        pointer.delete()
        pointer.mkdir() // reading a directory fails: present but unreadable

        assertNull(store.active())
        assertThrows(IOException::class.java) { store.installedGeneratedAtUnix() }
        assertThrows(IOException::class.java) { store.verifiedWithKeys() }
        val stage = store.stageDir() // would have deleted every generation
        assertTrue(generation.isDirectory)
        assertTrue(stage.isDirectory)

        pointer.delete()
        pointer.writeText("garbage")
        File(root, "stage-old").mkdirs()
        store.stageDir()
        assertTrue(generation.isDirectory) // a corrupt pointer is also left alone
        assertFalse(File(root, "stage-old").exists()) // leftovers of staging are still cleaned

        pointer.writeText(good)
        assertEquals(100L, store.installedGeneratedAtUnix())
    }

    @Test
    fun a_missing_pointer_is_not_an_error() {
        assertNull(store.installedGeneratedAtUnix())
        assertNull(store.verifiedWithKeys())
        assertNull(store.active())
    }
}

/** The same pointer in format 3: it does not say which lists came out incomplete. */
internal fun toPointerV3(text: String): String =
    text
        .replace("egtkorin-lists 4", "egtkorin-lists 3")
        .replace(Regex("incomplete=.*\n"), "")

/** The same pointer in format 2 (before FP-7): no scope lines. */
internal fun toPointerV2(text: String): String =
    toPointerV3(text)
        .replace("egtkorin-lists 3", "egtkorin-lists 2")
        .replace(Regex("named=.*\n"), "")
        .replace(Regex("withheld=.*\n"), "")

/** The same pointer in format 1: no keys line either. */
internal fun toPointerV1(text: String): String =
    toPointerV2(text).replace("egtkorin-lists 2", "egtkorin-lists 1").replace(Regex("keys=.*\n"), "")
