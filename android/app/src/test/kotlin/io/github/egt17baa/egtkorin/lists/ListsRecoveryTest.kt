// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.check.CheckConfig
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import kotlinx.coroutines.runBlocking
import org.junit.After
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

/** What the updater does when the store on disk is damaged or its lists change without a new download. */
class ListsRecoveryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val signer = TestSigner()
    private val engine = FakeEngine(signer)
    private val server = FakeReleaseServer()
    private val now = Instant.parse("2026-12-06T12:00:00Z").toEpochMilli()
    private lateinit var root: File
    private lateinit var store: FileListsStore
    private val changes = mutableListOf<ActiveLists?>()

    private val malware1 = testList("malware", "malware one")
    private val release1 = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "ads one"), malware1), signer)
    private val oldKeys = listOf("1a".repeat(32))
    private val newKeys = listOf("2b".repeat(32))

    @Before
    fun setUp() {
        root = tmp.newFolder("lists")
        store = FileListsStore(root)
    }

    @After
    fun tearDown() = server.close()

    private fun updater() = updaterWith(engine, ListsKeys.PUBLIC_KEYS_HEX)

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

    private fun publish(release: TestRelease) {
        server.files = release.files()
    }

    private fun installFirst() {
        publish(release1)
        assertEquals(UpdateResult.Updated(release1.generatedAtUnix), runBlocking { updater().runOnce() })
        server.requests.clear()
        changes.clear()
    }

    private fun assertActiveIs(release: TestRelease) {
        val active = checkNotNull(store.active())
        assertEquals(release.generatedAtUnix, active.generatedAtUnix)
        assertEquals(release.lists.map { it.kind }.toSet(), active.files.keys)
        for (list in release.lists) assertArrayEquals(list.bytes, active.files.getValue(list.kind).readBytes())
    }

    private fun generations() = root.listFiles().orEmpty().count { it.name.startsWith("gen-") }

    // CRY-008: an unreadable pointer is not an empty store; once per process it is rebuilt from the
    // generations that still verify with the current keys (final review I7).

    private val release2 = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "ads two"), malware1), signer)

    /** Two generations on disk (release1, then the active release2), and the published release is release2. */
    private fun twoGenerations() {
        installFirst()
        publish(release2)
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        assertEquals(2, generations())
        server.requests.clear()
        changes.clear()
    }

    private fun corruptPointer(how: String) {
        val pointer = File(root, "active")
        when (how) {
            "truncated" -> {
                pointer.writeText(pointer.readText().take(20))
            }

            "garbage" -> {
                pointer.writeBytes(ByteArray(300) { (it * 7).toByte() })
            }

            "directory" -> {
                pointer.delete()
                File(pointer, "x").mkdirs()
            }
        }
        assertNull(store.active())
        assertThrows(IOException::class.java) { store.installedGeneratedAtUnix() }
    }

    /**
     * FP-7 fix round 1, I-1: a rebuilt pointer takes back a kept copy only if it verifies against the signed manifest
     * kept with it; otherwise it is left out (fail closed) and the kind stays withheld.
     */
    private fun keepMalwareThenCorrupt(): File {
        installFirst()
        val ads2 = listOf(testList("ads", "ads two"))
        val withheld = TestRelease("2026-12-06T00:00:00Z", ads2, signer, withheld = listOf("malware"))
        publish(withheld)
        assertEquals(UpdateResult.Updated(withheld.generatedAtUnix), runBlocking { updater().runOnce() })
        val copy = checkNotNull(store.active()).kept.getValue("malware")
        corruptPointer("truncated")
        return copy
    }

    @Test
    fun recovery_takes_back_a_kept_copy_that_verifies() {
        val copy = keepMalwareThenCorrupt()

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })

        val active = checkNotNull(store.active())
        assertEquals(mapOf("malware" to copy), active.kept)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse("malware" in active.files)
    }

    @Test
    fun recovery_leaves_out_a_kept_copy_that_does_not_verify() {
        val copy = keepMalwareThenCorrupt()
        val sig = File(copy.parentFile, "kept-malware.manifest.sig")
        sig.writeBytes(sig.readBytes().also { it[0] = (it[0] + 1).toByte() })

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })

        val active = checkNotNull(store.active())
        assertEquals(emptyMap<String, File>(), active.kept)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse("malware" in active.files)
    }

    /** FP-7 round 2: a kept copy that cannot be checked now is left out of a rebuilt pointer. */
    @Test
    fun recovery_leaves_out_a_kept_copy_that_cannot_be_checked_now() {
        val copy = keepMalwareThenCorrupt()
        engine.unreadable = { it == copy }

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })

        val active = checkNotNull(store.active())
        assertEquals(emptyMap<String, File>(), active.kept)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse("malware" in active.files)
    }

    @Test
    fun truncated_pointer_is_rebuilt_from_the_newest_generation_that_verifies() {
        twoGenerations()
        corruptPointer("truncated")

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })

        assertActiveIs(release2)
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
        assertEquals(ListsKeys.fingerprint(ListsKeys.PUBLIC_KEYS_HEX), store.verifiedWithKeys())
        assertEquals(listOf(store.active()), changes) // the filter learns the lists are back
    }

    @Test
    fun garbage_pointer_is_rebuilt_and_the_floor_still_refuses_an_older_manifest() {
        twoGenerations()
        corruptPointer("garbage")
        publish(release1) // a rollback attempt right after the recovery

        assertEquals(UpdateResult.Failed(UpdateFailure.ROLLBACK), runBlocking { updater().runOnce() })

        assertActiveIs(release2)
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
    }

    @Test
    fun a_directory_in_place_of_the_pointer_is_replaced() {
        twoGenerations()
        corruptPointer("directory")

        assertEquals(UpdateResult.UpToDate, runBlocking { updater().runOnce() })

        assertActiveIs(release2)
    }

    // Re-review N2: the recovery never lowers the anti-rollback floor. The floor is the newest generated_at of
    // a generation whose signed manifest verifies, even if one of its lists no longer does.

    /** release2 (the newest) is on disk with a broken list, release1 is intact, the pointer is garbage. */
    private fun newestBroken() {
        twoGenerations()
        checkNotNull(store.active()).files.getValue("ads").writeText("KFL2 tampered")
        corruptPointer("garbage")
        server.files = emptyMap()
    }

    private fun updaterWithBundled(release: TestRelease) =
        ListsUpdater(
            store,
            server.downloader(),
            engine,
            { now },
            bundled = BundledLists(releaseAssets(release), engine),
            onListsChanged = { changes += it },
        )

    private fun releaseAssets(release: TestRelease) =
        object : AssetSource {
            override fun readListAsset(
                name: String,
                maxBytes: Int,
            ): ByteArray? = release.files()[name]
        }

    @Test
    fun a_newer_generation_with_a_broken_list_keeps_its_floor_until_a_download_heals_it() {
        newestBroken()

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { updater().runOnce() })
        assertNull("the older intact generation is not chosen", store.active())
        assertEquals(2, generations())

        publish(release1) // older than the floor
        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { updater().runOnce() })
        assertNull(store.active())

        publish(release2) // the floor's own generation, downloaded again: the store is whole again
        assertEquals(UpdateResult.Updated(release2.generatedAtUnix), runBlocking { updater().runOnce() })
        assertActiveIs(release2)
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
        assertEquals(listOf(store.active()), changes)
    }

    @Test
    fun a_bundled_snapshot_at_least_as_new_as_the_floor_replaces_the_broken_store() {
        newestBroken()

        runBlocking { updaterWithBundled(release2).installBundled() }

        assertActiveIs(release2)
        assertEquals(release2.generatedAtUnix, store.installedGeneratedAtUnix())
    }

    @Test
    fun an_older_bundled_snapshot_is_not_installed_below_the_floor() {
        newestBroken()

        runBlocking { updaterWithBundled(release1).installBundled() }

        assertNull(store.active())
        assertEquals(2, generations())
    }

    @Test
    fun an_unreadable_generation_leaves_everything_as_it_is() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads").parentFile
        corruptPointer("garbage")

        val outcome =
            store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX) { file, max ->
                if (file.parentFile == newest) throw IOException("bad sector") else readFileBounded(file, max)
            }

        assertEquals("its generated_at is unknown: nothing older may be chosen", PointerRecovery.Inconclusive, outcome)
        assertNull(store.active())
        assertEquals(2, generations())
    }

    @Test
    fun no_generation_verifies_so_the_store_is_reset_and_reinstalled() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() } // signed with a revoked key
        corruptPointer("garbage")
        val newSigner = TestSigner()
        val genuine = TestRelease("2026-12-04T00:00:00Z", listOf(testList("ads", "genuine")), newSigner)
        publish(genuine) // older than the dropped lists: allowed, their floor went with them

        val result = runBlocking { updaterWith(FakeEngine(newSigner, newKeys), newKeys).runOnce() }

        assertEquals(UpdateResult.Updated(genuine.generatedAtUnix), result)
        assertActiveIs(genuine)
    }

    @Test
    fun the_recovery_runs_once_per_process() {
        twoGenerations()
        val u = updater()
        corruptPointer("garbage")
        assertEquals(UpdateResult.UpToDate, runBlocking { u.runOnce() })
        corruptPointer("garbage")

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { u.runOnce() })

        assertNull(store.active()) // left alone: the next process tries again
        assertEquals(2, generations())
    }

    @Test
    fun without_the_engine_nothing_is_recovered_or_deleted() {
        twoGenerations()
        corruptPointer("garbage")
        val noEngine =
            object : KorinNativeApi by engine {
                override fun isEngineAvailable() = false
            }
        val u = ListsUpdater(store, server.downloader(), noEngine, { now })

        assertEquals(UpdateResult.Failed(UpdateFailure.STORAGE), runBlocking { u.runOnce() })

        assertEquals(2, generations())
        assertNull(store.active())
    }

    @Test
    fun install_bundled_recovers_the_pointer_too() {
        twoGenerations()
        corruptPointer("truncated")

        runBlocking { updater().installBundled() }

        assertActiveIs(release2)
        assertEquals(listOf(store.active()), changes)
    }

    // Final review I3 (a): the filter hears of every change of the active lists, also when none is left.

    @Test
    fun a_reset_with_nothing_to_install_tells_the_filter_there_are_no_lists() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        changes.clear()
        server.files = emptyMap()

        runBlocking { updaterWith(FakeEngine(TestSigner(), newKeys), newKeys).runOnce() }

        assertNull(store.active())
        assertEquals(listOf<ActiveLists?>(null), changes)
    }

    // Final review M1: only a signature that no longer verifies means "revoked".

    @Test
    fun a_read_error_while_revalidating_keeps_the_lists_and_is_a_storage_failure() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val both = oldKeys + newKeys

        assertThrows(IOException::class.java) {
            store.revalidate(FakeEngine(signer, both), both) { _, _ -> throw IOException("EIO") }
        }

        assertActiveIs(release1)
        assertEquals(release1.generatedAtUnix, store.installedGeneratedAtUnix())
        assertEquals(ListsKeys.fingerprint(oldKeys), store.verifiedWithKeys()) // nothing rewritten either
    }

    /**
     * Task 26 out of scope (Task 19 carry): an engine failure that is not a verdict on the manifest (storage, memory, a
     * bad argument, a panic) is not a revocation: nothing is dropped and the caller reports a storage failure. Only a
     * content refusal or a limit drops the generation.
     */
    @Test
    fun revalidate_transient_engine_errors_never_drop_the_lists() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val both = oldKeys + newKeys
        for (kind in KorinErrorKind.entries.filterNot { it.judgesInput }) {
            assertThrows("$kind", IOException::class.java) {
                store.revalidate(failingVerifyWith(both, KorinException("no", kind)), both)
            }
            assertActiveIs(release1)
            assertEquals("$kind", release1.generatedAtUnix, store.installedGeneratedAtUnix())
            assertEquals("$kind", ListsKeys.fingerprint(oldKeys), store.verifiedWithKeys())
        }

        store.revalidate(failingVerifyWith(both, KorinException("bad signature", KorinErrorKind.CONTENT)), both)

        assertNull("a content refusal is a revocation", store.installedGeneratedAtUnix())
    }

    private fun failingVerifyWith(
        keys: List<String>,
        failure: KorinException,
    ) = object : KorinNativeApi by FakeEngine(signer, keys) {
        override fun nativeVerifyManifest(
            publicKeysHex: Array<String>,
            sig: ByteArray,
            manifest: ByteArray,
        ): String = throw failure
    }

    @Test
    fun a_generation_without_a_readable_manifest_file_is_dropped_like_a_revoked_one() {
        publish(release1)
        runBlocking { updaterWith(FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val generation = checkNotNull(store.active()).files.getValue("ads").parentFile
        val manifest = File(generation, "manifest.json")
        manifest.delete()
        manifest.mkdir() // not a file at all: it can never be verified again, so it is not trusted
        server.files = emptyMap()
        val both = oldKeys + newKeys

        runBlocking { updaterWith(FakeEngine(signer, both), both).runOnce() }

        assertNull(store.installedGeneratedAtUnix())
    }

    // Which lists came out incomplete: a pointer that does not say it takes it from the signed manifest beside it.

    private val marked =
        TestRelease(release1.generatedAt, release1.lists, signer, incomplete = listOf("malware"))

    /** [marked] installed, with a pointer as an app of before wrote it ([old]). */
    private fun installMarked(old: (String) -> String): File {
        publish(marked)
        runBlocking { updater().runOnce() }
        val pointer = File(root, "active")
        pointer.writeText(old(pointer.readText()))
        assertNull(checkNotNull(store.active()).incomplete)
        server.files = emptyMap()
        changes.clear()
        return checkNotNull(checkNotNull(store.active()).files.getValue("ads").parentFile)
    }

    @Test
    fun pointer_format_3_is_rebuilt_from_the_signed_manifest() {
        for (old in listOf(::toPointerV3, ::toPointerV2, ::toPointerV1)) {
            installMarked(old)
            runBlocking { updater().runOnce() } // nothing to download: only the pointer changes
            assertActiveIs(marked)
            assertEquals(old.name, setOf("malware"), checkNotNull(store.active()).incomplete)
            assertEquals("the screens learn it", listOf(store.active()), changes)
            store.reset()
        }
    }

    /** After an update of the app the screens know it before the snapshot and the download, which may take long. */
    @Test
    fun the_screens_learn_the_mark_before_anything_is_installed() {
        installMarked(::toPointerV3)
        var seen: Pair<Long, Set<String>?>? = null
        lateinit var updater: ListsUpdater
        val slow =
            object : KorinNativeApi by engine {
                override fun nativeValidateListFile(
                    kind: String,
                    path: String,
                ) {
                    seen = seen ?: (updater.installs.value to store.active()?.incomplete)
                    engine.nativeValidateListFile(kind, path)
                }
            }
        val newer = TestRelease("2026-12-07T00:00:00Z", release1.lists, signer)
        publish(newer)
        updater = updaterWith(slow, ListsKeys.PUBLIC_KEYS_HEX)
        assertEquals(UpdateResult.Updated(newer.generatedAtUnix), runBlocking { updater.runOnce() })
        assertEquals(1L to setOf("malware"), seen)
        assertEquals("and the new lists after", 2L, updater.installs.value)
        assertEquals("the filter is told once", listOf(store.active()), changes)
    }

    /** Format 3 again, with `malware` withheld and, if [kept], the copy of before. What the filter then uses. */
    private fun relearnWithheld(kept: Boolean): ActiveLists {
        if (kept) installFirst()
        val ads = listOf(testList("ads", "ads two"))
        val held = listOf("malware")
        val news = TestRelease("2026-12-06T00:00:00Z", ads, signer, withheld = held, incomplete = listOf("ads"))
        publish(news)
        assertEquals(UpdateResult.Updated(news.generatedAtUnix), runBlocking { updater().runOnce() })
        val pointer = File(root, "active")
        pointer.writeText(toPointerV3(pointer.readText()))
        assertNull(checkNotNull(store.active()).incomplete)
        store.revalidate(engine, ListsKeys.PUBLIC_KEYS_HEX)
        return checkNotNull(store.active()).also { assertEquals(setOf("ads"), it.incomplete) }
    }

    /** A kind withheld is a fault of the publication; without it, it would read as one that never was in it. */
    @Test
    fun learning_the_mark_keeps_what_was_withheld() {
        val active = relearnWithheld(kept = false)
        assertEquals(setOf("malware"), active.withheld)
        assertFalse("out of the scope", CheckConfig.absentByManifest(active))
    }

    /** The filter goes on blocking with the copy, and the mark is learnt once: nothing is verified again. */
    @Test
    fun learning_the_mark_keeps_the_kept_copy_and_happens_once() {
        val active = relearnWithheld(kept = true)
        assertEquals(setOf("malware"), active.kept.keys)
        assertTrue(active.kept.getValue("malware").isFile)
        val verified = engine.verifications.get()
        store.revalidate(engine, ListsKeys.PUBLIC_KEYS_HEX)
        assertEquals(verified, engine.verifications.get())
        assertEquals(active, store.active())
    }

    /** Whatever stops it, the lists stay and what came out incomplete stays not known: never «none». */
    @Test
    fun mark_that_cannot_be_verified_is_not_known_and_stops_nothing() {
        val keys = ListsKeys.PUBLIC_KEYS_HEX
        val sigs =
            mapOf<String, (File) -> Unit>(
                "bad signature" to { sig -> sig.writeBytes(ByteArray(64)) },
                "no signature" to { sig -> sig.delete() },
                "another manifest" to { sig ->
                    val other = TestRelease("2026-12-04T00:00:00Z", marked.lists, signer, incomplete = listOf("ads"))
                    File(sig.parentFile, "manifest.json").writeBytes(other.manifest)
                    sig.writeBytes(other.sig)
                },
            )
        for ((what, spoil) in sigs) {
            spoil(File(installMarked(::toPointerV3), "manifest.sig"))
            store.revalidate(engine, keys)
            assertActiveIs(marked)
            assertNull(what, checkNotNull(store.active()).incomplete)
            store.reset()
        }

        installMarked(::toPointerV3)
        store.revalidate(engine, keys) { _, _ -> throw IOException("EIO") }
        assertNull("not read now", checkNotNull(store.active()).incomplete)
        store.revalidate(failingVerifyWith(keys, KorinException("no", KorinErrorKind.MEMORY)), keys)
        assertNull("not verified now", checkNotNull(store.active()).incomplete)
        val noEngine =
            object : KorinNativeApi by engine {
                override fun isEngineAvailable() = false
            }
        store.revalidate(noEngine, keys)
        assertNull("no engine", checkNotNull(store.active()).incomplete)
        store.revalidate(engine, keys)
        assertEquals("tried again", setOf("malware"), checkNotNull(store.active()).incomplete)
    }

    /** A kind the pointer of before did not name (that version did not know it) is not marked; the rest is learnt. */
    @Test
    fun rebuilt_pointer_keeps_the_kinds_it_had() {
        installMarked { text -> toPointerV3(text).replace("named=ads,malware", "named=ads").replace(MALWARE_LINE, "") }
        store.revalidate(engine, ListsKeys.PUBLIC_KEYS_HEX)
        val active = checkNotNull(store.active())
        assertEquals(setOf("ads"), active.named)
        assertEquals(setOf("ads"), active.files.keys)
        assertEquals(emptySet<String>(), active.incomplete)
    }

    /**
     * [release] installed by a version that did not know the stalkerware list, and learnt again by this one: what the
     * app says of that list afterwards. Every other kind stays as that pointer had it.
     */
    private fun learntFrom(release: TestRelease): StalkerwareList {
        publish(release)
        runBlocking { updater().runOnce() }
        val pointer = File(root, "active")
        val before =
            toPointerV3(pointer.readText())
                .replace(Regex("list=$STALKERWARE_KIND-.*\n"), "")
                .replace("named=ads,malware,$STALKERWARE_KIND", "named=ads,malware")
                .replace("withheld=$STALKERWARE_KIND", "withheld=")
        assertFalse(before, STALKERWARE_KIND in before)
        pointer.writeText(before)
        assertTrue("what that version left", stalkerwareList(store.active()).unpublished)

        store.revalidate(engine, ListsKeys.PUBLIC_KEYS_HEX)
        val active = checkNotNull(store.active())
        assertEquals(setOf("ads", "malware"), active.named.orEmpty() - STALKERWARE_KIND)
        assertEquals(setOf("ads", "malware"), active.files.keys)
        return stalkerwareList(active)
    }

    /** Published and never installed by the version of before is not a list that never was published. */
    @Test
    fun a_list_that_the_version_before_did_not_know_is_learnt_as_named() {
        val lists = release1.lists + testList(STALKERWARE_KIND, "second")
        assertEquals(StalkerwareList(), learntFrom(TestRelease(release1.generatedAt, lists, signer)))
        assertEquals(emptySet<String>(), checkNotNull(store.active()).withheld)
    }

    @Test
    fun a_list_that_the_version_before_did_not_know_is_learnt_as_withheld() {
        val withheld = listOf(STALKERWARE_KIND)
        val release = TestRelease(release1.generatedAt, release1.lists, signer, withheld = withheld)
        assertEquals(StalkerwareList(), learntFrom(release))
        assertEquals(setOf("ads", "malware"), checkNotNull(store.active()).named)
    }

    @Test
    fun recovery_and_new_keys_keep_the_mark() {
        publish(marked)
        runBlocking { updater().runOnce() }
        corruptPointer("garbage")
        store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX) // by itself: nothing else would look at the manifest
        assertEquals(setOf("malware"), checkNotNull(store.active()).incomplete)

        val both = ListsKeys.PUBLIC_KEYS_HEX + newKeys
        store.revalidate(FakeEngine(signer, both), both)
        assertEquals(ListsKeys.fingerprint(both), store.verifiedWithKeys())
        assertEquals(setOf("malware"), checkNotNull(store.active()).incomplete)
    }

    /** With new keys that drop a kept copy, the pointer is written again whole: the mark goes with it. */
    @Test
    fun new_keys_that_drop_a_kept_copy_keep_the_mark() {
        installFirst()
        val ads2 = listOf(testList("ads", "ads two"))
        val withheld = listOf("malware")
        val release = TestRelease("2026-12-06T00:00:00Z", ads2, signer, withheld = withheld, incomplete = listOf("ads"))
        publish(release)
        runBlocking { updater().runOnce() }
        val copy = checkNotNull(store.active()).kept.getValue("malware")
        File(copy.parentFile, "kept-malware.manifest.sig").writeBytes(ByteArray(64))
        val both = ListsKeys.PUBLIC_KEYS_HEX + newKeys

        // Only the generation's own manifest verifies, and once: only the pointer of before can give the mark.
        var checks = 0
        val twice =
            object : KorinNativeApi by FakeEngine(signer, both) {
                override fun nativeVerifyManifest(
                    publicKeysHex: Array<String>,
                    sig: ByteArray,
                    manifest: ByteArray,
                ): String {
                    if (checks++ >= 1) throw KorinException("bad signature", KorinErrorKind.CONTENT)
                    return FakeEngine(signer, both).nativeVerifyManifest(publicKeysHex, sig, manifest)
                }
            }
        store.revalidate(twice, both)

        val active = checkNotNull(store.active())
        assertEquals(emptyMap<String, File>(), active.kept)
        assertEquals(setOf("ads"), active.incomplete)
    }

    // Re-review N6: lists the filter used are kept on a restart only while they still verify.

    @Test
    fun lists_still_verify_until_a_list_or_the_key_changes() {
        installFirst()
        val active = checkNotNull(store.active())

        assertTrue(active.stillVerifies(engine, ListsKeys.PUBLIC_KEYS_HEX))
        assertFalse("a revoked key", active.stillVerifies(FakeEngine(TestSigner(), newKeys), newKeys))
        active.files.getValue("ads").writeText("KFL2 tampered")
        assertFalse("a list that no longer matches", active.stillVerifies(engine, ListsKeys.PUBLIC_KEYS_HEX))
    }

    // Final review M7: the recovery checks every list by its path too.

    @Test
    fun recovery_checks_by_path() {
        twoGenerations()
        corruptPointer("garbage")
        engine.bytesChecks.set(0)
        engine.pathChecks.set(0)

        val outcome = store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX)

        assertEquals(PointerRecovery.Repointed(release2.generatedAtUnix), outcome)
        assertEquals("both lists of each generation", 4, engine.pathChecks.get())
        assertTrue(checkNotNull(store.active()).stillVerifies(engine, ListsKeys.PUBLIC_KEYS_HEX))
        assertEquals("and both active lists again", 6, engine.pathChecks.get())
        assertEquals("no list is read into a ByteArray", 0, engine.bytesChecks.get())
    }

    @Test
    fun recovery_unreadable_list_stays_inconclusive() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        corruptPointer("garbage")
        engine.unreadable = { it == newest }

        val outcome = store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX)

        assertEquals("a list that cannot be read is not a broken one", PointerRecovery.Inconclusive, outcome)
        assertNull(store.active())
        assertEquals(2, generations())
    }

    @Test
    fun recovery_read_error_partway_stays_inconclusive() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        corruptPointer("garbage")
        engine.failsPartway = { it == newest }

        val outcome = store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX)

        assertEquals("a list whose read failed is not a broken one", PointerRecovery.Inconclusive, outcome)
        assertNull("nothing reinstalled", store.active())
        assertEquals("nothing deleted", 2, generations())
        assertThrows("the floor untouched: the pointer is still unreadable", IOException::class.java) {
            store.installedGeneratedAtUnix()
        }
        assertTrue(newest.isFile)
    }

    // Spec 5b §6: the recovery tells a list it cannot read from one that does not match by the engine's kind
    // (IO), never by the text of its message.

    /** [engine], except that checking [file] throws [failure]. */
    private fun failingCheck(
        file: File,
        failure: KorinException,
    ) = object : KorinNativeApi by engine {
        override fun nativeCheckListFileAt(
            sha256Hex: String,
            size: Long,
            path: String,
        ) {
            if (File(path) == file) throw failure
            engine.nativeCheckListFileAt(sha256Hex, size, path)
        }
    }

    @Test
    fun recovery_detects_storage_by_kind_not_prefix() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        corruptPointer("garbage")

        val io = failingCheck(newest, KorinException("EIO without the usual words", KorinErrorKind.IO))
        val outcome = store.recoverPointer(io, ListsKeys.PUBLIC_KEYS_HEX)
        assertEquals("IO, whatever the text", PointerRecovery.Inconclusive, outcome)
        assertEquals(2, generations())

        val content = failingCheck(newest, KorinException("cannot read list \"$newest\": no", KorinErrorKind.CONTENT))
        assertEquals(
            "content, even with the old storage prefix: a list that does not match",
            PointerRecovery.Blocked(release2.generatedAtUnix),
            store.recoverPointer(content, ListsKeys.PUBLIC_KEYS_HEX),
        )
        assertNull(store.active())
        assertEquals(2, generations())
    }

    // Task 8 review (fail-open): a manifest check that fails for storage or memory says nothing about the
    // generation; only a content refusal (a bad signature, a bad JSON) may count it as untrusted and reset the store.

    /** [engine], except that verifying any manifest throws [failure]. */
    private fun failingVerify(failure: KorinException) =
        object : KorinNativeApi by engine {
            override fun nativeVerifyManifest(
                publicKeysHex: Array<String>,
                sig: ByteArray,
                manifest: ByteArray,
            ): String = throw failure
        }

    @Test
    fun recovery_transient_manifest_errors_never_reset() {
        twoGenerations()
        corruptPointer("garbage")

        for (kind in listOf(KorinErrorKind.IO, KorinErrorKind.MEMORY)) {
            val outcome = store.recoverPointer(failingVerify(KorinException("no", kind)), ListsKeys.PUBLIC_KEYS_HEX)
            assertEquals("$kind is not a bad signature", PointerRecovery.Inconclusive, outcome)
            assertEquals("$kind: nothing deleted", 2, generations())
        }

        val content = failingVerify(KorinException("bad signature", KorinErrorKind.CONTENT))
        assertEquals(PointerRecovery.Reset, store.recoverPointer(content, ListsKeys.PUBLIC_KEYS_HEX))
    }

    // Fix round 1 (I1): only a content refusal (or a limit, a property of the file) is a verdict on a generation. A
    // panic, a JNI failure, an unknown code or a bad argument says nothing about the lists: the store, its
    // generations and its anti-rollback floor stay untouched, and the run reports an error.
    @Test
    fun recovery_internal_or_argument_errors_never_reset() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        corruptPointer("garbage")
        val pointer = File(root, "active").readBytes()

        for (kind in listOf(KorinErrorKind.INTERNAL, KorinErrorKind.ARGUMENT)) {
            val verify = failingVerify(KorinException("JNI error: x", kind))
            assertEquals("$kind on every manifest", PointerRecovery.Inconclusive, store.recoverPointer(verify, keys()))
            val check = failingCheck(newest, KorinException("internal error (panic in native code)", kind))
            assertEquals("$kind on a list", PointerRecovery.Inconclusive, store.recoverPointer(check, keys()))
            assertEquals("$kind: nothing deleted", 2, generations())
            assertArrayEquals("$kind: the pointer (and its floor) untouched", pointer, File(root, "active").readBytes())
        }
        val limit = failingVerify(KorinException("manifest larger than 1 MiB", KorinErrorKind.LIMIT))
        assertEquals("a limit is a verdict on the file", PointerRecovery.Reset, store.recoverPointer(limit, keys()))
    }

    private fun keys() = ListsKeys.PUBLIC_KEYS_HEX

    @Test
    fun recovery_list_check_out_of_memory_is_not_a_broken_list() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        corruptPointer("garbage")

        val memory = failingCheck(newest, KorinException("out of memory", KorinErrorKind.MEMORY))
        val outcome = store.recoverPointer(memory, ListsKeys.PUBLIC_KEYS_HEX)

        assertEquals(PointerRecovery.Inconclusive, outcome)
        assertEquals(2, generations())
    }

    /** Fixture #15 (pendientes 5a): a list with the signed size and another SHA-256 reaches the engine's hash check. */
    @Test
    fun recovery_with_right_size_wrong_hash_is_bad_file() {
        twoGenerations()
        val newest = checkNotNull(store.active()).files.getValue("ads")
        val bytes = newest.readBytes()
        newest.writeBytes(bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        corruptPointer("garbage")
        engine.pathChecks.set(0)

        val outcome = store.recoverPointer(engine, ListsKeys.PUBLIC_KEYS_HEX)

        assertEquals(bytes.size.toLong(), newest.length())
        assertTrue("the size matched, so the engine checked the hash", engine.pathChecks.get() > 0)
        val floor = PointerRecovery.Blocked(release2.generatedAtUnix)
        assertEquals("a bad file keeps its generation's floor", floor, outcome)
        assertNull("nothing older chosen", store.active())
        assertEquals("nothing deleted", 2, generations())
        val signed = release2.lists.first { it.kind == "ads" }
        val refusal =
            assertThrows(KorinException::class.java) {
                engine.nativeCheckListFileAt(signed.sha256, signed.bytes.size.toLong(), newest.absolutePath)
            }
        assertEquals(KorinErrorKind.CONTENT, refusal.kind)
    }

    private companion object {
        val MALWARE_LINE = Regex("list=malware-.*\n")
    }
}
