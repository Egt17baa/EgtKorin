// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.ui.ListsAge
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.OutputStream
import java.time.Instant
import java.util.concurrent.TimeUnit

/** Stands in for the process being killed: an Error that the updater does not catch. */
private class SimulatedKill : Error("killed")

@Suppress("LargeClass") // One test per failure of an update run, with the doubles they share.
class ListsUpdaterTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val signer = TestSigner()
    private val engine = FakeEngine(signer)
    private val server = FakeReleaseServer()
    private val now = Instant.parse("2026-12-06T12:00:00Z").toEpochMilli()
    private lateinit var root: File
    private lateinit var store: FileListsStore
    private val changes = mutableListOf<ActiveLists?>()

    private val ads1 = testList("ads", "ads one")
    private val malware1 = testList("malware", "malware one")
    private val release1 = TestRelease("2026-12-05T00:00:00Z", listOf(ads1, malware1), signer)

    @Before
    fun setUp() {
        root = tmp.newFolder("lists")
        store = FileListsStore(root)
    }

    @After
    fun tearDown() = server.close()

    private fun updater(
        downloader: ListsDownloader = server.downloader(),
        s: ListsStore = store,
    ) = ListsUpdater(s, downloader, engine, { now }, onListsChanged = { changes += it })

    private fun publish(release: TestRelease) {
        server.files = release.files()
    }

    /** Installs [release1] through a normal update, the state most tests start from. */
    private fun installFirst(): ActiveLists {
        publish(release1)
        assertEquals(UpdateResult.Updated(release1.generatedAtUnix), runBlocking { updater().runOnce() })
        server.requests.clear()
        engine.validated.clear()
        changes.clear()
        return checkNotNull(store.active())
    }

    private fun assertActiveIs(
        release: TestRelease,
        s: ListsStore = store,
    ) {
        val active = checkNotNull(s.active())
        assertEquals(release.generatedAtUnix, active.generatedAtUnix)
        assertEquals(release.lists.map { it.kind }.toSet(), active.files.keys)
        for (list in release.lists) assertArrayEquals(list.bytes, active.files.getValue(list.kind).readBytes())
    }

    private fun stagesLeft() = root.listFiles().orEmpty().filter { it.name.startsWith("stage-") }

    private fun generations() = root.listFiles().orEmpty().count { it.name.startsWith("gen-") }

    /** A run tied to one network downloads with it alone, and the next one with the usual again. */
    @Test
    fun a_run_downloads_with_what_it_is_given() {
        val asked = mutableListOf<String>()

        fun named(name: String) =
            ListsDownloader { file, _, _ ->
                asked += "$name $file"
                throw java.io.IOException("no network")
            }
        val updater = updater(named("usual"))
        runBlocking {
            updater.runOnce(named("given"))
            updater.runOnce()
        }
        assertEquals(listOf("given manifest.json", "usual manifest.json"), asked)
    }

    @Test
    fun installs_counts_every_switch_and_nothing_else() {
        val u = updater()
        publish(release1)
        assertEquals(0L, u.installs.value)

        runBlocking { u.runOnce() }
        assertEquals(1L, u.installs.value)

        runBlocking { u.runOnce() } // up to date: nothing switched
        assertEquals(1L, u.installs.value)
    }

    @Test
    fun valid_update_switches_atomically() {
        val first = installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)

        val result = runBlocking { updater().runOnce() }

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), result)
        assertActiveIs(release2)
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
        assertTrue(stagesLeft().isEmpty())
        // The old generation stays readable until the next run's stageDir() (the filter may still use it).
        assertTrue(first.files.getValue("ads").isFile)
        assertEquals(2, generations())
        store.stageDir().delete()
        assertFalse(first.files.getValue("ads").exists())
        assertEquals(1, generations())
        // Every list of the new generation was loaded by the engine before the switch.
        assertEquals(2, engine.validated.count { "/stage-" in it })
        assertEquals(listOf(store.active()), changes)
    }

    @Test
    fun unknown_kind_is_skipped_not_installed() {
        // An entry of a kind this version does not know is ignored whole, whatever its fields; never downloaded,
        // loaded or installed, and never one of the installed lists.
        val later =
            """{"id":"later","kind":"later","file":"later-0123456789abcdef.kfl","mirrors":[1],"meta":{"x":null}}"""
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(ads1, malware1), signer, extraEntries = listOf(later))
        server.files = release.files() + ("later-0123456789abcdef.kfl" to "KFL2 later".toByteArray())

        assertEquals(UpdateResult.Updated(release.generatedAtUnix), runBlocking { updater().runOnce() })

        assertEquals(setOf("ads", "malware"), checkNotNull(store.active()).files.keys)
        assertFalse("never downloaded", server.requested("later-0123456789abcdef.kfl"))
        assertEquals(listOf("ads", "malware"), engine.loads.map { it.first })
        val dir = checkNotNull(checkNotNull(store.active()).files.getValue("ads").parentFile)
        val expected = setOf(ads1.file, malware1.file, ListFileNames.MANIFEST, ListFileNames.SIGNATURE)
        assertEquals("the unknown kind's file never reaches the generation", expected, dir.list()!!.toSet())

        // The app skips such an entry too if a verifier ever hands it over (defence in depth), reading none of its
        // fields, and counts it with the ones the engine left out.
        val info =
            """{"generated_at_unix":7,"ignored":2,"lists":[""" +
                """{"kind":"ads","file":"${ads1.file}","sha256":"${ads1.sha256}","size":3},""" +
                """{"kind":"later","file":7,"size":"x"},{"kind":"later2"}]}"""
        val parsed = SignedManifest.parse(info)
        assertEquals(listOf("ads"), parsed.lists.map { it.kind })
        assertEquals(4, parsed.ignored)
        // Only unknown kinds: nothing to install, a bad file (never an empty generation).
        assertThrows(JsonException::class.java) {
            SignedManifest.parse("""{"generated_at_unix":7,"ignored":1,"lists":[{"kind":"later"}]}""")
        }
        // A known kind stays strict.
        assertThrows(JsonException::class.java) {
            val misnamed = """{"kind":"psl","file":"psl-x.kfl","sha256":"0","size":1}"""
            SignedManifest.parse("""{"generated_at_unix":7,"lists":[$misnamed]}""")
        }
    }

    /** Amendment 67, FP-7: a manifest with `withheld` is read, never a [JsonException]. */
    @Test
    fun signed_manifest_accepts_withheld() {
        val ads = """{"kind":"ads","file":"${ads1.file}","sha256":"${ads1.sha256}","size":3}"""
        val withheld = """"withheld":["malware","phishing"]"""
        val parsed = SignedManifest.parse("""{"generated_at_unix":7,"lists":[$ads],"ignored":0,$withheld}""")
        assertEquals(setOf("malware", "phishing"), parsed.withheld)
        assertEquals(setOf("ads"), parsed.named)
        // Absent (an older engine) or empty: none. A kind this version does not know is dropped, as the engine does.
        assertEquals(emptySet<String>(), SignedManifest.parse("""{"generated_at_unix":7,"lists":[$ads]}""").withheld)
        val later = SignedManifest.parse("""{"generated_at_unix":7,"lists":[$ads],"withheld":["later","malware"]}""")
        assertEquals(setOf("malware"), later.withheld)
        // Never a kind both listed and withheld, nor twice, nor anything but names.
        for (bad in listOf("""["ads"]""", """["malware","malware"]""", """[7]""", """"malware"""")) {
            assertThrows(bad, JsonException::class.java) {
                SignedManifest.parse("""{"generated_at_unix":7,"lists":[$ads],"withheld":$bad}""")
            }
        }
    }

    /** The kinds that came out incomplete are read as strictly as the withheld ones, and are always listed ones. */
    @Test
    fun incomplete_is_read_as_strictly_as_withheld() {
        val ads = """{"kind":"ads","file":"${ads1.file}","sha256":"${ads1.sha256}","size":3}"""
        val start = """{"generated_at_unix":7,"lists":[$ads],"ignored":0,"withheld":["malware"]"""

        fun parse(more: String) = SignedManifest.parse("$start$more}")
        assertEquals(setOf("ads"), parse(""","incomplete":["ads"]""").incomplete)
        assertEquals(setOf("ads"), parse(""","incomplete":["later","ads"]""").incomplete)
        assertEquals(emptySet<String>(), parse(""","incomplete":[]""").incomplete)
        assertEquals(emptySet<String>(), parse("").incomplete)
        val bad =
            listOf(
                "\"ads\"" to "names",
                "null" to "names",
                "{}" to "names",
                "[7]" to "names",
                """["ads",null]""" to "names",
                """["ads","ads"]""" to "twice",
                """["phishing"]""" to "listed",
                """["malware"]""" to "listed", // withheld, so not listed
            )
        for ((value, why) in bad) {
            val e = assertThrows(value, JsonException::class.java) { parse(""","incomplete":$value""") }
            assertTrue("$value: ${e.message}", e.message.orEmpty().let { "incomplete" in it && why in it })
        }
    }

    /** A list that came out incomplete is installed and says so, until a whole publication replaces it. */
    @Test
    fun the_next_whole_publication_takes_it_away() {
        val marked = TestRelease("2026-12-05T00:00:00Z", listOf(ads1, malware1), signer, incomplete = listOf("malware"))
        publish(marked)
        assertEquals(UpdateResult.Updated(marked.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(marked)
        assertEquals(setOf("malware"), checkNotNull(store.active()).incomplete)

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })
        assertEquals(setOf("malware"), checkNotNull(store.active()).incomplete)

        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads1, malware1), signer))
        runBlocking { updater().runOnce() }
        assertEquals(emptySet<String>(), checkNotNull(store.active()).incomplete)
    }

    /**
     * Counsel's opinion on lot 5c, point 9 (a): the «7 days» of T-WITHHELD-1 (`WITHHELD_KIND_LINE` in
     * scripts/publish_lists.py) is the app's stale threshold, the bound past which a kept copy is no longer used
     * ([ListsAge.STALE_AFTER_SECONDS], `usableKept`). If the threshold changes, the text goes back to counsel.
     */
    @Test
    fun withheld_note_days_are_the_kept_copy_threshold() {
        val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "NOTICE").isFile }
        val script = File(root, "scripts/publish_lists.py")
        assertTrue("missing ${script.absolutePath}", script.isFile)
        val line =
            Regex("""(?s)WITHHELD_KIND_LINE = \((.*?)\)\n""")
                .find(script.readText())
                ?.groupValues
                ?.get(1)
                ?.let { Regex("\"\\s*\"").replace(it, "") }
        assertNotNull(line)
        val days = Regex("""may keep using the copy it downloaded for up to (\d+) days after that copy's date\.""")
        val said =
            days
                .find(checkNotNull(line))
                ?.groupValues
                ?.get(1)
                ?.toLong()
        assertEquals(line, ListsAge.STALE_AFTER_SECONDS, TimeUnit.DAYS.toSeconds(checkNotNull(said) { line }))
    }

    /**
     * FP-7 and T-WITHHELD-1 («may keep using the copy it downloaded for up to 7 days»): a publication that
     * withholds `malware` installs, the new generation keeps the active generation's malware file (same bytes, nothing
     * downloaded for it), and the store records that the manifest names `ads` and withholds `malware`.
     */
    @Test
    fun withheld_kind_keeps_the_copy_it_downloaded() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer, withheld = listOf("malware"))
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })

        val active = checkNotNull(store.active())
        assertEquals(release2.generatedAtUnix, active.generatedAtUnix)
        // Fix round 1, C-1: the copy is kept apart, never one of the generation's lists.
        assertEquals(setOf("ads"), active.files.keys)
        assertEquals(setOf("malware"), active.kept.keys)
        assertArrayEquals(malware1.bytes, active.kept.getValue("malware").readBytes())
        assertEquals(malware1.file, active.kept.getValue("malware").name)
        assertEquals(setOf("ads"), active.named)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse(server.requests.any { it.endsWith(malware1.file) })
        // Fix round 1, I-1: with the signed manifest that named it.
        val dir = active.kept.getValue("malware").parentFile
        assertArrayEquals(release1.manifest, File(dir, "kept-malware.manifest.json").readBytes())
        // Kept again by the next publication that still withholds it; dropped by one that names a new list.
        val release3 = TestRelease("2026-12-06T06:00:00Z", listOf(ads2), signer, withheld = listOf("malware"))
        publish(release3)
        assertEquals(UpdateResult.Updated(release3.generatedAtUnix), runBlocking { updater().runOnce() })
        assertArrayEquals(malware1.bytes, checkNotNull(store.active()).kept.getValue("malware").readBytes())
        val malware2 = testList("malware", "malware two")
        val release4 = TestRelease("2026-12-06T07:00:00Z", listOf(ads2, malware2), signer)
        publish(release4)
        assertEquals(UpdateResult.Updated(release4.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(release4)
        assertEquals(emptySet<String>(), checkNotNull(store.active()).withheld)
    }

    /**
     * FP-7 fix round 1, C-1 (Invariant 1): a kept copy of a withheld `hashes` list is never the installed hash list.
     * The app and file modules ([hashSources], [hashesListAt] and [hashesFile], what `AppGraph` gives them) see no
     * `hashes` list, as before FP-7, and say so: never «Protección activa», never «sin coincidencias» against an old
     * list dated as today's.
     */
    @Test
    fun withheld_hashes_is_never_current_for_apps_or_files() {
        val hashes1 = testList("hashes", "hashes one")
        val first = TestRelease("2026-12-05T00:00:00Z", listOf(ads1, hashes1), signer)
        publish(first)
        assertEquals(UpdateResult.Updated(first.generatedAtUnix), runBlocking { updater().runOnce() })
        assertEquals(first.generatedAtUnix, hashSources(store.active()).listAt)
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads1), signer, withheld = listOf("hashes"))
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })

        val active = checkNotNull(store.active())
        assertFalse("hashes" in active.files)
        assertNull(active.hashesFile())
        assertNull(active.hashesListAt())
        assertNull(hashSources(active).listAt)
        assertEquals(emptyList<String>(), knownMatchSources(active))
    }

    // FP-7 fix round 1, I-1: a kept copy travels with the signed manifest that named it and is verified against it,
    // with the keys of now, at every switch; one that does not verify is dropped and its kind stays a fault.

    /** Installs [release1], then a release that withholds `malware`; returns the kept copy. */
    private fun keepMalware(): File {
        installFirst()
        val ads2 = listOf(testList("ads", "ads two"))
        val release2 = TestRelease("2026-12-06T00:00:00Z", ads2, signer, withheld = listOf("malware"))
        publish(release2)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        return checkNotNull(store.active()).kept.getValue("malware")
    }

    /** Publishes and installs a third release that still withholds `malware`; returns the active lists. */
    private fun withholdAgain(): ActiveLists {
        val ads3 = listOf(testList("ads", "ads three"))
        val release3 = TestRelease("2026-12-06T06:00:00Z", ads3, signer, withheld = listOf("malware"))
        publish(release3)
        engine.checkedHashes.clear()
        assertEquals(UpdateResult.Updated(release3.generatedAtUnix), runBlocking { updater().runOnce() })
        val active = checkNotNull(store.active())
        assertEquals(release3.generatedAtUnix, active.generatedAtUnix)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse("malware" in active.files)
        return active
    }

    private fun assertDropped(active: ActiveLists) {
        assertEquals(emptyMap<String, File>(), active.kept)
        val names =
            checkNotNull(
                active.files.values
                    .first()
                    .parentFile,
            ).list().orEmpty().toList()
        assertFalse(names.toString(), names.any { it.startsWith("malware-") || it.startsWith("kept-") })
    }

    @Test
    fun second_withholding_verifies_the_copy_against_its_kept_manifest() {
        keepMalware()
        val active = withholdAgain()
        val copy = active.kept.getValue("malware")
        assertArrayEquals(malware1.bytes, copy.readBytes())
        assertArrayEquals(release1.manifest, File(copy.parentFile, "kept-malware.manifest.json").readBytes())
        assertArrayEquals(release1.sig, File(copy.parentFile, "kept-malware.manifest.sig").readBytes())
        assertTrue(malware1.sha256 in engine.checkedHashes) // its signed size and hash, checked again
    }

    @Test
    fun tampered_kept_manifest_drops_the_copy() {
        val copy = keepMalware()
        val manifest = File(copy.parentFile, "kept-malware.manifest.json")
        manifest.writeText(manifest.readText().replace(malware1.sha256, ads1.sha256))
        assertDropped(withholdAgain())
    }

    @Test
    fun tampered_kept_signature_drops_the_copy() {
        val copy = keepMalware()
        val sig = File(copy.parentFile, "kept-malware.manifest.sig")
        sig.writeBytes(sig.readBytes().also { it[0] = (it[0] + 1).toByte() })
        assertDropped(withholdAgain())
    }

    @Test
    fun altered_kept_copy_of_the_same_size_is_dropped() {
        val copy = keepMalware()
        val bytes = copy.readBytes()
        bytes[bytes.size - 1] = (bytes.last() + 1).toByte()
        copy.writeBytes(bytes)
        assertDropped(withholdAgain())
    }

    @Test
    fun kept_copy_without_its_manifest_is_not_carried() {
        val copy = keepMalware()
        File(copy.parentFile, "kept-malware.manifest.json").delete()
        assertDropped(withholdAgain())
    }

    // FP-7 round 2: a check of a kept copy that cannot finish now (storage, not a verdict) never puts
    // an unverified copy to use. At a switch it installs nothing: the copy in use stays the one verified at its own
    // switch, and the next run verifies it again. The trust of the VPN restart is refused.

    @Test
    fun kept_copy_that_cannot_be_checked_at_a_switch_installs_nothing() {
        val copy = keepMalware()
        val before = checkNotNull(store.active())
        engine.unreadable = { it.name == copy.name }
        val ads3 = listOf(testList("ads", "ads three"))
        val release3 = TestRelease("2026-12-06T06:00:00Z", ads3, signer, withheld = listOf("malware"))
        publish(release3)

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { updater().runOnce() })

        assertEquals(before, store.active())
        assertEquals(mapOf("malware" to copy), before.kept)
        engine.unreadable = { false }
        assertEquals(UpdateResult.Updated(release3.generatedAtUnix), runBlocking { updater().runOnce() })
        assertArrayEquals(malware1.bytes, checkNotNull(store.active()).kept.getValue("malware").readBytes())
    }

    @Test
    fun still_verifies_is_refused_while_a_kept_copy_cannot_be_checked() {
        val copy = keepMalware()
        val active = checkNotNull(store.active())
        assertTrue(active.stillVerifies(engine, ListsKeys.PUBLIC_KEYS_HEX))

        engine.unreadable = { it == copy }

        assertFalse(active.stillVerifies(engine, ListsKeys.PUBLIC_KEYS_HEX))
    }

    /** FP-7: with nothing to keep, a withheld kind has no file; one the manifest simply does not name is not kept. */
    @Test
    fun withheld_kind_without_a_copy_and_unnamed_kind_have_no_file() {
        publish(TestRelease("2026-12-04T00:00:00Z", listOf(ads1), signer, withheld = listOf("malware")))
        runBlocking { updater().runOnce() }
        val first = checkNotNull(store.active())
        assertEquals(setOf("ads"), first.files.keys)
        assertEquals(setOf("malware"), first.withheld)

        installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two")), signer)
        publish(release2)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        val active = checkNotNull(store.active())
        assertEquals(setOf("ads"), active.files.keys)
        assertEquals(setOf("ads"), active.named)
        assertEquals(emptySet<String>(), active.withheld)
    }

    @Test
    fun caution_kinds_are_validated_by_engine() {
        // The «Precaución» kinds (Plan 5c Task 11) go through the same steps as the others: size and hash, then a
        // full load by the engine with their own kind, before the switch; a bad one keeps the previous generation.
        installFirst()
        val caution = listOf(testList("shorteners", "s"), testList("hosting", "h"), testList("psl", "p"))
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads1, malware1) + caution, signer)
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })

        assertActiveIs(release2)
        val staged = engine.loads.filter { "/stage-" in it.second }
        for (list in caution) {
            assertTrue(list.kind, staged.any { (kind, path) -> path.endsWith(list.file) && kind == list.kind })
        }
        assertTrue(
            checkNotNull(store.active())
                .files
                .getValue("psl")
                .name
                .matches(Regex("psl-[0-9a-f]{16}\\.kps")),
        )

        // A psl file that is not a KPS1 list is refused by the load step: a bad file, nothing switched.
        val badPsl = TestList("psl", "KFL2 not a suffix list".toByteArray())
        val release3 = TestRelease("2026-12-07T00:00:00Z", listOf(ads1, malware1, badPsl), signer)
        publish(release3)
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_FILE), runBlocking { updater().runOnce() })
        assertActiveIs(release2)
    }

    @Test
    fun last_result_records_time_and_outcome() {
        publish(release1)
        val u = updater()
        assertNull(u.lastResult.value)
        val result = runBlocking { u.runOnce() }
        assertEquals(now to result, u.lastResult.value)
    }

    @Test
    fun same_manifest_is_up_to_date_and_downloads_no_list() {
        installFirst()
        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })
        assertEquals(listOf("/lists-current/manifest.json", "/lists-current/manifest.sig"), server.requests.toList())
        assertTrue(changes.isEmpty())
    }

    @Test
    fun bad_signature_keeps_previous() {
        installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two")), signer)
        release2.sig = release2.sig.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        publish(release2)

        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
        assertFalse(server.requested(release2.lists.single().file))

        // Signed with another key: also refused.
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two")), TestSigner()))
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun short_signature_is_a_bad_signature() {
        installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads1), signer)
        release2.sig = release2.sig.copyOf(63)
        publish(release2)
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun older_manifest_is_rollback() {
        installFirst()
        publish(TestRelease("2026-12-04T23:59:59Z", listOf(testList("ads", "old ads")), signer))
        assertEquals(UpdateResult.Failed(UpdateFailure.ROLLBACK), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun future_manifest_reports_clock_hint() {
        installFirst()
        // 48 h ahead of the clock is still accepted; one second more is not.
        val limit = Instant.ofEpochMilli(now).plusSeconds(48 * 3600L).toString()
        val beyond = Instant.ofEpochMilli(now).plusSeconds(48 * 3600L + 1).toString()
        publish(TestRelease(beyond, listOf(testList("ads", "future ads")), signer))
        assertEquals(UpdateResult.Failed(UpdateFailure.CLOCK_SKEW), runBlocking { updater().runOnce() })
        assertActiveIs(release1)

        val atLimit = TestRelease(limit, listOf(testList("ads", "limit ads")), signer)
        publish(atLimit)
        assertEquals(UpdateResult.Updated(atLimit.generatedAtUnix), runBlocking { updater().runOnce() })
    }

    @Test
    fun wrong_sha_keeps_previous() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer)
        publish(release2)
        // Same length, other bytes.
        server.files = server.files + (ads2.file to "KFL2 ads TWO".toByteArray())

        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_FILE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
        assertTrue(changes.isEmpty())
    }

    @Test
    fun list_the_engine_cannot_load_keeps_previous() {
        installFirst()
        val broken = TestList("ads", "not a list".toByteArray())
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(broken, malware1), signer))
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_FILE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun file_not_named_after_kind_and_hash_is_refused_before_download() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer)
        val renamed = release2.manifest.decodeToString().replace(ads2.file, "malware-${ads2.sha256.take(16)}.kfl")
        val manifest = renamed.toByteArray()
        server.files = mapOf("manifest.json" to manifest, "manifest.sig" to signer.sign(manifest))
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_FILE), runBlocking { updater().runOnce() })
        assertEquals(2, server.requests.size)
        assertActiveIs(release1)
    }

    @Test
    fun oversized_file_aborts_before_reading_all() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer))
        var sent = 0L
        // An endless body (no Content-Length): the client must stop right after the declared size.
        server.on("/lists-current/${ads2.file}") { exchange ->
            exchange.sendResponseHeaders(200, 0)
            val chunk = ByteArray(64 * 1024) { 'x'.code.toByte() }
            while (sent < 256L shl 20) {
                exchange.responseBody.write(chunk)
                sent += chunk.size
            }
        }

        assertEquals(UpdateResult.Failed(UpdateFailure.TOO_LARGE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
        // Socket buffers hold a few MiB at most; the 256 MiB body was never read.
        assertTrue("server sent $sent bytes", sent < 32L shl 20)
    }

    @Test
    fun announced_oversized_file_is_not_read() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer))
        server.on("/lists-current/${ads2.file}") { exchange ->
            exchange.sendResponseHeaders(200, 64L shl 20)
            exchange.responseBody.write(ByteArray(1024))
        }
        assertEquals(UpdateResult.Failed(UpdateFailure.TOO_LARGE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun manifest_over_one_mib_is_too_large() {
        installFirst()
        server.files = mapOf("manifest.json" to ByteArray((1 shl 20) + 1), "manifest.sig" to ByteArray(64))
        assertEquals(UpdateResult.Failed(UpdateFailure.TOO_LARGE), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun declared_size_over_64_mib_is_too_large_without_download() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer, mapOf(ads2.file to (64L shl 20) + 1)))
        assertEquals(UpdateResult.Failed(UpdateFailure.TOO_LARGE), runBlocking { updater().runOnce() })
        assertFalse(server.requested(ads2.file))
        assertActiveIs(release1)
    }

    @Test
    fun unchanged_file_not_downloaded() {
        val first = installFirst()
        val ads2 = testList("ads", "ads two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer)
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        assertTrue(server.requested(ads2.file))
        assertFalse(server.requested(malware1.file))
        assertActiveIs(release2)
        assertArrayEquals(malware1.bytes, first.files.getValue("malware").readBytes()) // previous kept intact
    }

    @Test
    fun damaged_active_file_is_downloaded_again() {
        val first = installFirst()
        first.files.getValue("malware").writeBytes("KFL2 malware ONE".toByteArray()) // same size, other bytes
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        assertTrue(server.requested(malware1.file))
        assertActiveIs(release2)
    }

    @Test
    fun killed_mid_download_keeps_previous() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        val malware2 = testList("malware", "malware two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware2), signer)
        publish(release2)
        val real = server.downloader()
        val dying =
            ListsDownloader { name: String, maxBytes: Long, out: OutputStream ->
                if (name == malware2.file) throw SimulatedKill()
                real.download(name, maxBytes, out)
            }

        assertThrows(SimulatedKill::class.java) { runBlocking { updater(dying).runOnce() } }
        assertActiveIs(release1)
        // A new process sees the previous generation too, and its next run cleans up and succeeds.
        val restarted = FileListsStore(root)
        assertActiveIs(release1, restarted)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater(s = restarted).runOnce() })
        assertActiveIs(release2, restarted)
        assertTrue(stagesLeft().isEmpty())
        assertEquals(2, generations()) // release1, kept until the next run, and release2
    }

    @Test
    fun unreadable_active_file_is_downloaded_again() {
        installFirst()
        // The active malware file, with its signed name and size, but it cannot be opened (a directory).
        val broken = tmp.newFolder("unreadable", malware1.file)
        val size = malware1.bytes.size.toLong()
        val unreadable =
            object : ListsStore by store {
                override fun active(): ActiveLists? {
                    val active = store.active() ?: return null
                    val malware =
                        object : File(broken.path) {
                            override fun length() = size
                        }
                    return active.copy(files = active.files + ("malware" to malware))
                }
            }
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater(s = unreadable).runOnce() })
        assertTrue(server.requested(malware1.file))
        assertActiveIs(release2)
    }

    // Final review M7: every list is checked by its path; the engine reads it, never through the Java heap.

    @Test
    fun update_checks_lists_by_path_without_loading_them() {
        publish(release1)

        assertEquals(UpdateResult.Updated(release1.generatedAtUnix), runBlocking { updater().runOnce() })

        assertEquals("no list is read into a ByteArray", 0, engine.bytesChecks.get())
        assertEquals("one check per list in the stage", release1.lists.size, engine.pathChecks.get())
        assertActiveIs(release1)
    }

    @Test
    fun reuse_checks_by_path() {
        installFirst()
        engine.bytesChecks.set(0)
        engine.pathChecks.set(0)
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })

        assertFalse("the active malware list is reused", server.requested(malware1.file))
        assertEquals(0, engine.bytesChecks.get())
        assertEquals("the reused active file, then both files in the stage", 3, engine.pathChecks.get())
        assertActiveIs(release2)
    }

    @Test
    fun unreadable_stage_file_is_still_a_storage_failure() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer))
        engine.unreadable = { it.name == ads2.file && it.parentFile?.name?.startsWith("stage-") == true }

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { updater().runOnce() })

        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
    }

    // 15c review I1: a read that fails after the open is a storage failure too, never a bad file.

    @Test
    fun read_error_partway_through_a_staged_list_is_a_storage_failure() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer))
        engine.failsPartway = { it.name == ads2.file && it.parentFile?.name?.startsWith("stage-") == true }

        val result = runBlocking { updater().runOnce() }

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), result)
        assertTrue("worth another attempt soon", (result as UpdateResult.Failed).reason.transient)
        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
    }

    @Test
    fun read_error_partway_through_an_active_file_downloads_it_again() {
        val first = installFirst()
        val active = first.files.getValue("malware")
        engine.failsPartway = { it == active }
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })

        assertTrue(server.requested(malware1.file))
        assertActiveIs(release2)
    }

    @Test
    fun same_generation_with_lost_files_is_installed_again() {
        val first = installFirst()
        first.files.getValue("ads").delete()
        assertNull(store.active())
        assertEquals(release1.generatedAtUnix, store.installedGeneratedAtUnix()) // the floor survives
        assertEquals(UpdateResult.Updated(release1.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun lost_files_never_let_an_older_generation_in() {
        installFirst().files.getValue("ads").delete()
        publish(TestRelease("2026-12-04T00:00:00Z", listOf(ads1), signer))
        assertEquals(UpdateResult.Failed(UpdateFailure.ROLLBACK), runBlocking { updater().runOnce() })
    }

    @Test
    fun signed_manifest_that_is_not_json_is_a_bad_file() {
        installFirst()
        val badJson =
            object : KorinNativeApi by engine {
                override fun nativeVerifyManifest(
                    publicKeysHex: Array<String>,
                    sig: ByteArray,
                    manifest: ByteArray,
                ): String = throw KorinException("invalid manifest JSON")
            }
        val u = ListsUpdater(store, server.downloader(), badJson, { now })
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_FILE), runBlocking { u.runOnce() })
        assertActiveIs(release1)
    }

    // Spec 5b §6 [S19]: in the load step (`checkListAt` and `nativeValidateListFile`, through `engine()`) the
    // engine's kind decides, not its text: IO and MEMORY are a storage failure (worth another attempt soon),
    // anything else a bad file.

    private val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)

    /** [engine], except that loading the [listKind] list throws [failure]. */
    private fun failingLoad(
        listKind: String,
        failure: KorinException,
    ) = object : KorinNativeApi by engine {
        override fun nativeValidateListFile(
            kind: String,
            path: String,
        ) {
            if (kind == listKind) throw failure
            engine.nativeValidateListFile(kind, path)
        }
    }

    /** [engine], except that checking a staged list throws [failure]. */
    private fun failingStageCheck(failure: KorinException) =
        object : KorinNativeApi by engine {
            override fun nativeCheckListFileAt(
                sha256Hex: String,
                size: Long,
                path: String,
            ) {
                if (File(path).parentFile?.name?.startsWith("stage-") == true) throw failure
                engine.nativeCheckListFileAt(sha256Hex, size, path)
            }
        }

    private fun runWith(native: KorinNativeApi): UpdateResult =
        runBlocking { ListsUpdater(store, server.downloader(), native, { now }).runOnce() }

    @Test
    fun load_step_unreadable_list_is_storage_not_bad_file() {
        installFirst()
        publish(release2)
        val text = "cannot read list \"/data/x/ads.kfl\": Permission denied (os error 13)"

        val result = runWith(failingLoad("ads", KorinException(text, KorinErrorKind.IO)))

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), result)
        assertTrue("worth another attempt soon", (result as UpdateResult.Failed).reason.transient)
        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
        // By the kind, not the text: the same message as content is a bad file.
        assertEquals(
            UpdateResult.Failed(UpdateFailure.BAD_FILE),
            runWith(failingLoad("ads", KorinException(text, KorinErrorKind.CONTENT))),
        )
        assertActiveIs(release1)
    }

    @Test
    fun load_step_out_of_memory_is_storage() {
        installFirst()
        publish(release2)
        val loading = KorinException("invalid list \"/x\": not enough memory for the list", KorinErrorKind.MEMORY)
        val checking = KorinException("cannot read list \"/x\": out of memory", KorinErrorKind.MEMORY)

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runWith(failingLoad("malware", loading)))
        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runWith(failingStageCheck(checking)))
        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
        assertActiveIs(release1)
    }

    /**
     * Task 26 out of scope (Task 19 carry): only a verdict on the list itself ([KorinErrorKind.judgesInput]: content or
     * a limit) is a bad file. Any other kind (storage, memory, a bad argument, a panic or an unknown code) says nothing
     * about the list: a storage failure, worth another attempt soon.
     */
    @Test
    fun load_step_only_content_or_limit_is_a_bad_file() {
        installFirst()
        publish(release2)
        for (kind in KorinErrorKind.entries) {
            val failure = KorinException("refused", kind)
            val expected = UpdateResult.Failed(if (kind.judgesInput) UpdateFailure.BAD_FILE else UpdateFailure.STORAGE)
            assertEquals("$kind", expected, runWith(failingLoad("ads", failure)))
            assertEquals("$kind", expected, runWith(failingStageCheck(failure)))
        }
        assertActiveIs(release1)
        assertTrue(stagesLeft().isEmpty())
    }

    /** [S19]: the signature and JSON step of the manifest (`BAD_SIGNATURE` or `BAD_FILE`) does not look at the kind. */
    @Test
    fun manifest_signature_step_unchanged() {
        installFirst()
        publish(release2)
        for (kind in KorinErrorKind.entries) {
            fun verifying(message: String) =
                object : KorinNativeApi by engine {
                    override fun nativeVerifyManifest(
                        publicKeysHex: Array<String>,
                        sig: ByteArray,
                        manifest: ByteArray,
                    ): String = throw KorinException(message, kind)
                }
            val badSignature = UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE)
            assertEquals("$kind", badSignature, runWith(verifying("bad signature")))
            val badFile = UpdateResult.Failed(UpdateFailure.BAD_FILE)
            assertEquals("$kind", badFile, runWith(verifying("invalid manifest JSON")))
        }
        val tampered = TestRelease("2026-12-06T00:00:00Z", release2.lists, signer)
        tampered.sig = tampered.sig.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        publish(tampered)
        assertEquals(UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE), runWith(engine))
        assertActiveIs(release1)
        assertTrue(changes.isEmpty())
    }

    @Test
    fun unexpected_failure_is_a_result_and_cleans_the_stage() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2, malware1), signer))
        val real = server.downloader()
        val buggy =
            ListsDownloader { name: String, maxBytes: Long, out: OutputStream ->
                if (name == ads2.file) error("bug")
                real.download(name, maxBytes, out)
            }
        val u = updater(buggy)
        val result = runBlocking { u.runOnce() }
        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), result)
        assertEquals(now to result, u.lastResult.value)
        assertTrue(stagesLeft().isEmpty())
        assertActiveIs(release1)
    }

    @Test
    fun cancellation_is_not_swallowed() {
        installFirst()
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer))
        val cancelled = ListsDownloader { _: String, _: Long, _: OutputStream -> throw CancellationException("stop") }
        assertThrows(CancellationException::class.java) { runBlocking { updater(cancelled).runOnce() } }
        assertActiveIs(release1)
    }

    @Test
    fun listener_failure_does_not_undo_the_update() {
        installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)
        val u =
            ListsUpdater(store, server.downloader(), engine, { now }, onListsChanged = { error("listener bug") })
        val result = runBlocking { u.runOnce() }
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), result)
        assertEquals(now to result, u.lastResult.value)
        assertActiveIs(release2)
    }

    @Test
    fun engine_that_cannot_load_downloads_nothing() {
        installFirst()
        val noEngine =
            object : KorinNativeApi by engine {
                override fun isEngineAvailable() = false
            }
        val u = ListsUpdater(store, server.downloader(), noEngine, { now })
        assertEquals(UpdateResult.Failed(UpdateFailure.ENGINE_UNAVAILABLE), runBlocking { u.runOnce() })
        assertTrue(server.requests.isEmpty())
        assertActiveIs(release1)
    }

    @Test
    fun network_failure_keeps_previous() {
        installFirst()
        server.files = emptyMap()
        assertEquals(UpdateResult.Failed(UpdateFailure.NETWORK), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
    }

    @Test
    fun pointer_written_last() {
        installFirst()
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)
        publish(release2)
        val events = mutableListOf<String>()
        val recording =
            object : ListsStore by store {
                override fun stageDir(): File = store.stageDir().also { events += "stage" }

                override fun commit(
                    stage: File,
                    generatedAtUnix: Long,
                    verifiedWithKeys: String,
                    named: Set<String>?,
                    withheld: Set<String>,
                    incomplete: Set<String>?,
                    carried: Map<String, Long>,
                ) {
                    // Everything is in place and verified before the switch is asked for.
                    val names = stage.list().orEmpty().toSet()
                    assertEquals(setOf("manifest.json", "manifest.sig") + release2.lists.map { it.file }, names)
                    assertEquals(release2.lists.size, engine.validated.count { it.startsWith(stage.path) })
                    assertActiveIs(release1)
                    events += "commit"
                    assertEquals(release2.lists.map { it.kind }.toSet(), named)
                    store.commit(stage, generatedAtUnix, verifiedWithKeys, named, withheld, incomplete, carried)
                }
            }

        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater(s = recording).runOnce() })
        assertEquals(listOf("stage", "commit"), events)
        assertActiveIs(release2)
    }

    @Test
    fun redirect_to_foreign_host_rejected() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer))
        FakeReleaseServer().use { foreign ->
            foreign.files = mapOf(ads2.file to ads2.bytes)
            server.on("/lists-current/${ads2.file}") { exchange ->
                exchange.responseHeaders.add("Location", "${foreign.base}${ads2.file}")
                exchange.sendResponseHeaders(302, -1)
            }
            // Only the release server's own port is an allowed redirect target here (CRY-015: not "no network").
            assertEquals(UpdateResult.Failed(UpdateFailure.REDIRECT_REFUSED), runBlocking { updater().runOnce() })
            assertTrue(foreign.requests.isEmpty())
        }
        assertActiveIs(release1)
    }

    @Test
    fun allowed_redirect_is_followed() {
        installFirst()
        val ads2 = testList("ads", "ads two")
        val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(ads2), signer)
        publish(release2)
        server.on("/lists-current/${ads2.file}") { exchange ->
            exchange.responseHeaders.add("Location", "/assets/${ads2.file}")
            exchange.sendResponseHeaders(302, -1)
        }
        server.on("/assets/${ads2.file}") { exchange ->
            exchange.sendResponseHeaders(200, ads2.bytes.size.toLong())
            exchange.responseBody.write(ads2.bytes)
        }
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(release2)
    }

    @Test
    fun first_update_without_any_installed_generation_installs() {
        publish(release1)
        assertNull(store.active())
        assertEquals(UpdateResult.Updated(release1.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(release1)
        assertNotNull(changes.singleOrNull())
    }

    // CRY-007: the installed generation is only as trustworthy as the key set that verified it.

    private val oldKeys = listOf("1a".repeat(32))
    private val newKeys = listOf("2b".repeat(32))

    private fun updaterWith(
        withEngine: KorinNativeApi,
        keys: List<String>,
    ) = ListsUpdater(
        store,
        server.downloader(),
        withEngine,
        { now },
        publicKeys = keys,
        onListsChanged = { changes += it },
    )

    private fun toPointerV1() {
        val pointer = File(root, "active")
        pointer.writeText(
            toPointerV1(pointer.readText()),
        )
    }

    @Test
    fun revoked_key_drops_the_lists_it_installed() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        assertNotNull(store.active())
        server.files = emptyMap() // nothing to download: the drop must not depend on a successful update

        val rotated = updaterWith(FakeEngine(TestSigner(), newKeys), newKeys)
        assertEquals(UpdateResult.Failed(UpdateFailure.NETWORK), runBlocking { rotated.runOnce() })

        assertNull(store.active())
        assertNull(store.installedGeneratedAtUnix())
        assertEquals(0, generations())
    }

    private val revoked = mutableListOf<Long?>()

    private fun rotated(onRevoked: OnListsRevoked) =
        ListsUpdater(
            store,
            server.downloader(),
            FakeEngine(TestSigner(), newKeys),
            { now },
            publicKeys = newKeys,
            onRevoked = onRevoked,
        )

    /** What was compared with the lists is forgotten before they go: a cut between the two does it again. */
    @Test
    fun what_a_revoked_list_sealed_is_told_before_the_list_goes() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        server.files = emptyMap()

        val stuck = rotated { throw IllegalStateException("database is locked") }
        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { stuck.runOnce() })
        assertNotNull("nothing changes until it is forgotten", store.active())
        assertNull("and it counts for nothing", store.trusted(newKeys))

        val there = mutableListOf<Boolean>()
        val next =
            rotated {
                revoked += it
                there += store.active() != null
            }
        runBlocking { next.runOnce() }
        runBlocking { next.runOnce() }

        assertEquals("once", listOf<Long?>(release1.generatedAtUnix), revoked)
        assertEquals(listOf(true), there)
        assertNull(store.active())
    }

    @Test
    fun lists_dropped_with_their_pointer_unreadable_are_told_too() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        File(root, "active").writeText("garbage")
        server.files = emptyMap()

        runBlocking { rotated { revoked += it }.runOnce() }

        assertEquals("their date is not known", listOf<Long?>(null), revoked)
        assertEquals(0, generations())
    }

    /**
     * An older generation still verifies and is taken back, but the pointer may have named the one that does not: what
     * that one sealed is forgotten, or a list of its very date would pass for compared.
     */
    @Test
    fun a_generation_that_does_not_verify_is_told_though_another_one_is_taken_back() {
        val both = oldKeys + newKeys
        val newSigner = TestSigner()
        val older = TestRelease("2026-12-04T00:00:00Z", listOf(testList("ads", "older")), newSigner)
        publish(older)
        runBlocking { updaterWith(FakeEngine(newSigner, both), both).runOnce() }
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, both), both).runOnce() }
        assertEquals(2, generations())
        File(root, "active").writeText("garbage")
        server.files = emptyMap()

        val u =
            ListsUpdater(
                store,
                server.downloader(),
                FakeEngine(newSigner, newKeys),
                { now },
                publicKeys = newKeys,
                onRevoked = { revoked += it },
            )
        runBlocking { u.runOnce() }

        assertEquals(older.generatedAtUnix, store.trusted(newKeys)?.generatedAtUnix)
        assertEquals(listOf<Long?>(null), revoked)
    }

    /** Lists installed with other keys count once they verify with those of now, and whoever waits is told then. */
    @Test
    fun lists_of_another_key_set_count_once_they_verify_again() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        assertEquals(store.active(), store.trusted(oldKeys))
        val both = oldKeys + newKeys
        assertNull(store.trusted(both))
        changes.clear()

        val u = updaterWith(FakeEngine(signer, both), both)
        runBlocking { u.runOnce() }

        assertEquals(store.active(), store.trusted(both))
        assertNotNull(store.trusted(both))
        assertEquals(listOf(store.active()), changes)
        assertTrue(u.installs.value > 0)
        assertTrue(revoked.isEmpty())
    }

    @Test
    fun revoked_key_with_a_v1_pointer_drops_the_lists_too() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        toPointerV1()
        server.files = emptyMap()

        runBlocking { updaterWith(FakeEngine(TestSigner(), newKeys), newKeys).runOnce() }

        assertNull(store.active())
        assertNull(store.installedGeneratedAtUnix())
    }

    @Test
    fun a_stolen_keys_future_manifest_cannot_block_the_new_keys_manifest() {
        val future = TestRelease("2026-12-08T11:00:00Z", listOf(testList("ads", "attacker")), signer) // now + 47 h
        publish(future)
        assertEquals(
            UpdateResult.Updated(future.generatedAtUnix),
            runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() },
        )
        val newSigner = TestSigner()
        val genuine = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "genuine"), malware1), newSigner)
        publish(genuine)

        val result = runBlocking { updaterWith(FakeEngine(newSigner, newKeys), newKeys).runOnce() }

        assertEquals(UpdateResult.Updated(genuine.generatedAtUnix), result)
        assertActiveIs(genuine)
        assertEquals(ListsKeys.fingerprint(newKeys), store.verifiedWithKeys())
    }

    @Test
    fun a_key_set_that_still_verifies_keeps_the_lists_and_is_recorded() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val both = oldKeys + newKeys // a new key was added; the signing one stays
        server.requests.clear()

        val result = runBlocking { updaterWith(FakeEngine(signer, both), both).runOnce() }

        assertEquals(UpdateResult.UpToDate, result)
        assertActiveIs(release1)
        assertEquals(ListsKeys.fingerprint(both), store.verifiedWithKeys())
    }

    /** Accepts a manifest signed by [signer] or by [other]: a key set with both keys. */
    private class TwoSignerEngine(
        signer: TestSigner,
        other: TestSigner,
        keys: List<String>,
    ) : FakeEngine(signer, keys) {
        private val second = FakeEngine(other, keys)

        override fun nativeVerifyManifest(
            publicKeysHex: Array<String>,
            sig: ByteArray,
            manifest: ByteArray,
        ): String =
            try {
                super.nativeVerifyManifest(publicKeysHex, sig, manifest)
            } catch (_: KorinException) {
                second.nativeVerifyManifest(publicKeysHex, sig, manifest)
            }
    }

    /**
     * FP-7 fix round 1, I-1: after a key change, a kept copy whose manifest was signed by the revoked key is dropped;
     * the generation the new key signed stays, with its floor, and the kind stays withheld (a fault).
     */
    @Test
    fun key_change_drops_a_kept_copy_signed_by_the_revoked_key() {
        val newSigner = TestSigner()
        val both = oldKeys + newKeys
        publish(release1)
        runBlocking { updaterWith(TwoSignerEngine(signer, newSigner, both), both).runOnce() }
        val ads2 = listOf(testList("ads", "ads two"))
        val release2 = TestRelease("2026-12-06T00:00:00Z", ads2, newSigner, withheld = listOf("malware"))
        publish(release2)
        assertEquals(
            UpdateResult.Updated(release2.generatedAtUnix),
            runBlocking { updaterWith(TwoSignerEngine(signer, newSigner, both), both).runOnce() },
        )
        assertEquals(setOf("malware"), checkNotNull(store.active()).kept.keys)

        val result = runBlocking { updaterWith(FakeEngine(newSigner, newKeys), newKeys).runOnce() }

        assertEquals(UpdateResult.UpToDate, result)
        val active = checkNotNull(store.active())
        assertEquals(release2.generatedAtUnix, active.generatedAtUnix)
        assertEquals(emptyMap<String, File>(), active.kept)
        assertEquals(setOf("malware"), active.withheld)
        assertEquals(ListsKeys.fingerprint(newKeys), store.verifiedWithKeys())
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
    }

    /**
     * FP-7 round 2: at a key change, a kept copy that cannot be checked now (storage, not a verdict)
     * changes nothing: the pointer keeps the copy verified at its switch and the old fingerprint, so the next run
     * verifies it again with the keys of now, and keeps it only then.
     */
    @Test
    fun kept_copy_that_cannot_be_checked_at_a_key_change_changes_nothing_until_it_verifies() {
        val both = oldKeys + newKeys
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val ads2 = listOf(testList("ads", "ads two"))
        val release2 = TestRelease("2026-12-06T00:00:00Z", ads2, signer, withheld = listOf("malware"))
        publish(release2)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val before = checkNotNull(store.active())
        val copy = before.kept.getValue("malware")
        val rotated = FakeEngine(signer, both).apply { unreadable = { it == copy } }

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { updaterWith(rotated, both).runOnce() })

        assertEquals(before, store.active())
        assertEquals(ListsKeys.fingerprint(oldKeys), store.verifiedWithKeys())
        rotated.unreadable = { false }
        assertEquals(UpdateResult.UpToDate, runBlocking { updaterWith(rotated, both).runOnce() })
        assertEquals(mapOf("malware" to copy), checkNotNull(store.active()).kept)
        assertEquals(ListsKeys.fingerprint(both), store.verifiedWithKeys())
    }

    @Test
    fun pointer_v1_with_a_current_key_is_upgraded_without_downloading_lists() {
        publish(release1)
        val e = FakeEngine(signer, oldKeys)
        runBlocking { updaterWith(e, oldKeys).runOnce() }
        toPointerV1()
        assertNull(store.verifiedWithKeys())
        server.requests.clear()

        assertEquals(UpdateResult.UpToDate, runBlocking { updaterWith(e, oldKeys).runOnce() })

        assertEquals(ListsKeys.fingerprint(oldKeys), store.verifiedWithKeys())
        assertEquals(listOf("/lists-current/manifest.json", "/lists-current/manifest.sig"), server.requests.toList())
    }

    @Test
    fun an_unchanged_key_set_is_not_reverified() {
        installFirst()
        val before = engine.verifications.get()
        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })
        assertEquals(before + 1, engine.verifications.get()) // only the freshly downloaded manifest
    }

    // Final review I4: a server with an eMudhra/emSign certificate is refused before anything is read.

    @Test
    fun untrusted_certificate_keeps_previous_and_reads_nothing() {
        installFirst()
        publish(TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two")), signer))
        val refusing = ChainCheck { _, host -> throw UntrustedCertificateException("$host: distrusted key") }
        val policy = UrlPolicy(server.base, setOf("127.0.0.1"), scheme = "http", ports = setOf(server.port))

        val result = runBlocking { updater(downloader = HttpsListsDownloader(policy, chainCheck = refusing)).runOnce() }

        assertEquals(UpdateResult.Failed(UpdateFailure.UNTRUSTED_CERTIFICATE), result)
        assertTrue(server.requests.isEmpty()) // not even the request was sent
        assertFalse(UpdateFailure.UNTRUSTED_CERTIFICATE.transient)
        assertActiveIs(release1)
    }

    // CRY-015: a permanent failure is not retried like a flaky network.

    @Test
    fun only_network_and_storage_failures_are_worth_retrying() {
        val retried = UpdateFailure.entries.filter { it.transient }.toSet()
        assertEquals(setOf(UpdateFailure.NETWORK, UpdateFailure.STORAGE), retried)
        assertFalse(UpdateFailure.REDIRECT_REFUSED.transient)
    }
}
