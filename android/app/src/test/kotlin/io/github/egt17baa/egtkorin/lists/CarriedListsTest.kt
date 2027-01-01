// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** A publication that has a list of an earlier one again: that list is as old as it says, not as the manifest. */
class CarriedListsTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val signer = TestSigner()
    private val engine = FakeEngine(signer, listOf(KEY))
    private val root by lazy { tmp.newFolder("lists") }
    private val store by lazy { FileListsStore(root) }
    private val ads = testList("ads", "ads")
    private val malware = testList("malware", "malware")
    private val hashes = testList("hashes", "hashes")

    private class Assets(
        private val release: TestRelease,
    ) : AssetSource {
        override fun readListAsset(
            name: String,
            maxBytes: Int,
        ): ByteArray? = release.files()[name]
    }

    private fun install(release: TestRelease): BundledInstall {
        val bundled = BundledLists(Assets(release), engine, listOf(KEY))
        return bundled.installInto(store) { }
    }

    private val release =
        TestRelease(
            "2026-12-10T00:00:00Z",
            listOf(ads, malware, hashes),
            signer,
            carried = mapOf("hashes" to "2026-12-07T06:00:00Z", "ads" to "2026-12-09T00:00:00Z"),
        )
    private val day = 24 * 3600L
    private val hashesAt = release.generatedAtUnix - 3 * day + day / 4

    private fun active() = checkNotNull(store.active())

    @Test
    fun each_list_has_its_own_date_and_the_floor_is_the_manifests() {
        assertEquals(BundledInstall.Installed(release.generatedAtUnix), install(release))
        val lists = active()
        assertEquals(release.generatedAtUnix, lists.generatedAtUnix)
        assertEquals(release.generatedAtUnix, store.installedGeneratedAtUnix())
        assertEquals(mapOf("hashes" to hashesAt, "ads" to release.generatedAtUnix - day), lists.carriedAt)
        assertEquals(hashesAt, lists.hashesListAt())
        assertEquals(hashesAt, hashSources(lists).listAt)
        assertEquals(hashesAt, listOrigin(lists, "hashes")?.dateUnix)
        assertEquals(release.generatedAtUnix, listOrigin(lists, "malware")?.dateUnix)
        assertEquals("what the screens show", hashesAt, store.installedListsAtUnix())
        assertEquals(hashesAt, lists.oldestOf())
        assertEquals(release.generatedAtUnix - day, lists.oldestOf(listOf("ads", "malware", "phishing")))
        assertEquals(release.generatedAtUnix, lists.oldestOf(listOf("malware")))

        // The next one has lists of its own date only: as if there were no such field.
        val next = TestRelease("2026-12-11T00:00:00Z", listOf(ads, malware, hashes), signer)
        install(next)
        assertEquals(emptyMap<String, Long>(), active().carriedAt)
        assertEquals(next.generatedAtUnix, active().hashesListAt())
        assertEquals(next.generatedAtUnix, store.installedListsAtUnix())
        assertTrue(File(root, "active").readText().startsWith("egtkorin-lists 4\n"))
    }

    /** A copy kept after that is as old as it was, though the manifest that named it is newer. */
    @Test
    fun a_copy_kept_of_such_a_list_keeps_its_date() {
        install(release)
        install(TestRelease("2026-12-11T00:00:00Z", listOf(ads, malware), signer, withheld = listOf("hashes")))
        assertEquals(setOf("hashes"), active().kept.keys)
        assertEquals(mapOf("hashes" to hashesAt), active().keptAt)
    }

    /** What rewrites the pointer does not lose it: a damaged one, other keys, or one of an older version. */
    @Test
    fun it_outlives_the_pointer() {
        install(release)
        val pointer = File(root, "active")
        val whole = pointer.readText()
        pointer.writeText("damaged")
        store.recoverPointer(engine, listOf(KEY), { })
        assertEquals(whole, pointer.readText())

        pointer.writeText(whole.replace(ListsKeys.fingerprint(listOf(KEY)), "0".repeat(64)))
        store.revalidate(engine, listOf(KEY), { })
        assertEquals(whole, pointer.readText())

        // Of before, that does not say what came out incomplete either.
        val old = whole.lines().filterNot { it.startsWith("carried=") || it.startsWith("incomplete=") }
        pointer.writeText(old.joinToString("\n").replace("egtkorin-lists 5", "egtkorin-lists 3"))
        assertEquals(emptyMap<String, Long>(), active().carriedAt)
        store.revalidate(engine, listOf(KEY), { })
        assertEquals(whole, pointer.readText())
    }

    /** A pointer that says it wrong is unreadable, never one with newer lists. */
    @Test
    fun a_pointer_with_a_wrong_date_is_not_read() {
        install(release)
        val pointer = File(root, "active")
        val whole = pointer.readText()
        val line = "carried=hashes:$hashesAt"
        assertTrue(whole, line in whole)
        val wrong =
            listOf(
                whole.replace(line, "carried=hashes:${release.generatedAtUnix}"),
                whole.replace(line, "carried=hashes:"),
                whole.replace(line, "carried=phishing:$hashesAt"),
                whole.replace(line, "$line\n$line"),
                whole.replace("egtkorin-lists 5", "egtkorin-lists 4"),
                whole.lines().filterNot { it.startsWith("carried=") }.joinToString("\n"),
            )
        for (text in wrong) {
            pointer.writeText(text)
            assertNull(text, store.active())
            assertTrue(text, store.pointerUnreadable())
        }
    }

    @Test
    fun it_is_read_strictly() {
        val entry = """{"kind":"ads","file":"${ads.file}","sha256":"${ads.sha256}","size":3}"""
        val start = """{"generated_at_unix":1000000,"lists":[$entry],"ignored":0,"withheld":["malware"]"""

        fun parse(carried: String) = SignedManifest.parse("""$start,"carried":$carried}""").carried

        fun one(
            kind: String,
            at: Any,
        ) = """{"kind":"$kind","generated_at_unix":$at}"""
        assertEquals(emptyMap<String, Long>(), SignedManifest.parse("$start}").carried)
        assertEquals(emptyMap<String, Long>(), parse("[]"))
        val oldest = 1_000_000 - 7 * day
        for (at in listOf(999_999L, oldest)) assertEquals(mapOf("ads" to at), parse("[${one("ads", at)}]"))
        assertEquals(mapOf("ads" to 999L * 1000), parse("[${one("later", 5)},${one("ads", 999_000)}]"))
        val bad =
            listOf(
                "null",
                "{}",
                """["ads"]""",
                """[{"kind":"ads"}]""",
                "[${one("ads", "\"1\"")}]",
                "[${one("ads", 1_000_000)}]",
                "[${one("ads", oldest - 1)}]",
                "[${one("ads", 999_999)},${one("ads", 999_998)}]",
                "[${one("ads", 999_999)},${one("ads", 999_999)}]",
                "[${one("malware", 999_999)}]",
                "[${one("phishing", 999_999)}]",
            )
        for (value in bad) {
            val e = assertThrows(value, JsonException::class.java) { parse(value) }
            assertTrue("$value: ${e.message}", "carried" in e.message.orEmpty())
        }
        assertFalse("the floor stays", release.generatedAtUnix == hashesAt)
    }

    private companion object {
        val KEY = "ab".repeat(32)
    }
}
