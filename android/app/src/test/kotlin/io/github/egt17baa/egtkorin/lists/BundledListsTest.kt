// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NoFilterNative
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.time.Instant

private const val KEY = "abababababababababababababababababababababababababababababababab"

private class FakeAssets(
    val files: MutableMap<String, ByteArray> = mutableMapOf(),
    val unreadable: Set<String> = emptySet(),
) : AssetSource {
    override fun readListAsset(
        name: String,
        maxBytes: Int,
    ): ByteArray? {
        if (name in unreadable) throw IOException("boom")
        val data = files[name] ?: return null
        if (data.size > maxBytes) throw IOException("too long")
        return data
    }
}

private class FakeNative(
    var available: Boolean = true,
    var manifestJson: String = MANIFEST_INFO,
    var verifyError: KorinException? = null,
    var checkError: KorinException? = null,
    var linkError: Boolean = false,
) : NoFilterNative() {
    val checked = mutableListOf<Triple<String, Long, Int>>()
    var verifiedWith: Triple<String, Int, Int>? = null

    override fun isEngineAvailable() = available

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String {
        if (linkError) throw UnsatisfiedLinkError("no lib")
        verifyError?.let { throw it }
        verifiedWith = Triple(publicKeysHex.single(), sig.size, manifest.size)
        return manifestJson
    }

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) {
        checkError?.let { throw it }
        checked += Triple(sha256Hex, size, bytes.size)
    }
}

private const val SHA_A = "0d9b5eb890fcffdbf8b499241db23a9f5970d0af26abc3b16c006fda104baeab"
private const val MANIFEST_INFO =
    """{"generated_at_unix":1796342400,"lists":[""" +
        """{"id":"ads","kind":"ads","file":"ads-0d9b.kfl","sha256":"$SHA_A","size":5,""" +
        """"sources":[{"name":"Src \"A\"","url":"https://example.org/a","license":"MIT"}]}]}"""

private fun fullAssets() =
    FakeAssets(
        mutableMapOf(
            "manifest.json" to "{}".toByteArray(),
            "manifest.sig" to ByteArray(64),
            "ads-0d9b.kfl" to ByteArray(5),
        ),
    )

private fun bundled(
    assets: AssetSource,
    native: KorinNativeApi,
) = BundledLists(assets, native, listOf(KEY))

class BundledListsTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val signer = TestSigner()

    /** The APK assets of [release], verified with the engine double and the test key. */
    private fun snapshot(release: TestRelease) =
        BundledLists(
            FakeAssets(release.files().toMutableMap()),
            FakeEngine(signer, expectedKeys = listOf(KEY)),
            listOf(KEY),
        )

    @Test
    fun first_run_installs_bundled_snapshot() {
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "a"), testList("hashes", "h")), signer)
        val store = FileListsStore(tmp.newFolder("lists"))

        assertEquals(BundledInstall.Installed(release.generatedAtUnix), snapshot(release).installInto(store) { })

        val active = checkNotNull(store.active())
        assertEquals(release.generatedAtUnix, active.generatedAtUnix)
        assertEquals(setOf("ads", "hashes"), active.files.keys)
        for (l in release.lists) assertArrayEquals(l.bytes, active.files.getValue(l.kind).readBytes())
        // The anti-rollback floor is the snapshot: installing it again (or an older one) changes nothing.
        assertEquals(BundledInstall.NotNewer, snapshot(release).installInto(store) { })
        val older = TestRelease("2026-12-01T00:00:00Z", listOf(testList("ads", "old")), signer)
        assertEquals(BundledInstall.NotNewer, snapshot(older).installInto(store) { })
        assertEquals(release.generatedAtUnix, store.installedGeneratedAtUnix())
    }

    @Test
    fun snapshot_without_caution_kinds_still_installs() {
        // A snapshot made before the «Precaución» kinds (Plan 5c Task 11) is still a whole snapshot: it installs.
        val old = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "a"), testList("phishing", "p")), signer)
        val store = FileListsStore(tmp.newFolder("lists"))

        assertEquals(BundledInstall.Installed(old.generatedAtUnix), snapshot(old).installInto(store) { })
        assertEquals(setOf("ads", "phishing"), checkNotNull(store.active()).files.keys)

        // One with them installs too, each list under its own name (`.kps` for the public suffixes), and one that
        // also names a kind this version does not know installs the rest and never that one.
        val caution =
            listOf("ads", "phishing", "shorteners", "hosting", "psl").map { testList(it, "$it list") }
        val later = """{"id":"later","kind":"later","file":"later-0123456789abcdef.kfl","weight":3}"""
        val newer = TestRelease("2026-12-06T00:00:00Z", caution, signer, extraEntries = listOf(later))
        val laterFile = "later-0123456789abcdef.kfl" to "KFL2 x".toByteArray()
        val assets = FakeAssets((newer.files() + laterFile).toMutableMap())
        val engine = FakeEngine(signer, expectedKeys = listOf(KEY))

        val installed = BundledLists(assets, engine, listOf(KEY)).installInto(store) { }
        assertEquals(BundledInstall.Installed(newer.generatedAtUnix), installed)
        val active = checkNotNull(store.active())
        assertEquals(setOf("ads", "phishing", "shorteners", "hosting", "psl"), active.files.keys)
        assertTrue(
            active.files
                .getValue("psl")
                .name
                .endsWith(".kps"),
        )
        assertEquals(listOf("ads", "phishing", "shorteners", "hosting", "psl"), engine.loads.map { it.first })
        assertTrue(active.files.values.none { it.name.startsWith("later-") })
        val dir = checkNotNull(active.files.getValue("ads").parentFile)
        assertTrue("the unknown kind's file is never copied", dir.list().orEmpty().none { it.startsWith("later-") })
    }

    @Test
    fun bundled_install_records_the_key_set_that_verified_it() {
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "a")), signer)
        val store = FileListsStore(tmp.newFolder("lists"))
        snapshot(release).installInto(store) { }
        assertEquals(ListsKeys.fingerprint(listOf(KEY)), store.verifiedWithKeys())
    }

    @Test
    fun bundled_snapshot_replaces_lists_installed_with_a_revoked_key_even_below_their_floor() {
        val store = FileListsStore(tmp.newFolder("lists"))
        // Installed with the old key set, dated far ahead (a stolen key's future manifest).
        val future = TestRelease("2026-12-30T00:00:00Z", listOf(testList("ads", "attacker")), signer)
        snapshot(future).installInto(store) { }
        val newKey = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        val newSigner = TestSigner()
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "genuine")), newSigner)
        val assets = FakeAssets(release.files().toMutableMap())
        val rotated = BundledLists(assets, FakeEngine(newSigner, listOf(newKey)), listOf(newKey))

        assertEquals(BundledInstall.Installed(release.generatedAtUnix), rotated.installInto(store) { })

        assertArrayEquals(release.lists.single().bytes, checkNotNull(store.active()).files.getValue("ads").readBytes())
        assertEquals(release.generatedAtUnix, store.installedGeneratedAtUnix())
        assertEquals(ListsKeys.fingerprint(listOf(newKey)), store.verifiedWithKeys())
    }

    @Test
    fun bundled_snapshot_is_installed_again_if_its_files_were_lost() {
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "a")), signer)
        val store = FileListsStore(tmp.newFolder("lists"))
        snapshot(release).installInto(store) { }
        checkNotNull(store.active()).files.getValue("ads").delete()

        assertEquals(BundledInstall.Installed(release.generatedAtUnix), snapshot(release).installInto(store) { })
        assertArrayEquals(release.lists.single().bytes, checkNotNull(store.active()).files.getValue("ads").readBytes())
        // Never below the floor, even with nothing intact on disk.
        checkNotNull(store.active()).files.getValue("ads").delete()
        val older = TestRelease("2026-12-01T00:00:00Z", listOf(testList("ads", "old")), signer)
        assertEquals(BundledInstall.NotNewer, snapshot(older).installInto(store) { })
        assertNull(store.active())
    }

    @Test
    fun newer_bundled_snapshot_replaces_older_lists() {
        val store = FileListsStore(tmp.newFolder("lists"))
        val old = TestRelease("2026-12-01T00:00:00Z", listOf(testList("ads", "old")), signer)
        snapshot(old).installInto(store) { }
        val newer = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "new")), signer)
        assertEquals(BundledInstall.Installed(newer.generatedAtUnix), snapshot(newer).installInto(store) { })
        assertArrayEquals(newer.lists.single().bytes, checkNotNull(store.active()).files.getValue("ads").readBytes())
    }

    @Test
    fun bundled_snapshot_that_fails_verification_installs_nothing() {
        val store = FileListsStore(tmp.newFolder("lists"))
        val release = TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "a")), signer)
        release.sig = ByteArray(64)
        assertTrue(snapshot(release).installInto(store) { } is BundledInstall.Failed)
        val unloadable = TestRelease("2026-12-05T00:00:00Z", listOf(TestList("ads", "junk".toByteArray())), signer)
        assertTrue(snapshot(unloadable).installInto(store) { } is BundledInstall.Failed)
        assertEquals(null, store.active())
        val listsDir = tmp.root.resolve("lists")
        val left = listsDir.list().orEmpty()
        assertTrue(left.none { it.startsWith("stage-") || it.startsWith("gen-") })
    }

    @Test
    fun `a valid snapshot is Verified with the parsed lists`() {
        val native = FakeNative()
        val state = bundled(fullAssets(), native).verify()
        val expected =
            SnapshotState.Verified(
                Instant.ofEpochSecond(1_796_342_400L),
                listOf(
                    ListInfo(
                        "ads",
                        "ads",
                        "ads-0d9b.kfl",
                        SHA_A,
                        5,
                        listOf(ListSource("Src \"A\"", "https://example.org/a", "MIT")),
                    ),
                ),
            )
        assertEquals(expected, state)
        assertEquals(Triple(KEY, 64, 2), native.verifiedWith)
        assertEquals(listOf(Triple(SHA_A, 5L, 5)), native.checked)
    }

    /** FP-7 fix round 1, m-2: the snapshot reads `withheld` as [SignedManifest] does: names only, each once. */
    @Test
    fun withheld_is_read_like_the_signed_manifest() {
        fun verify(withheld: String): SnapshotState {
            val json = MANIFEST_INFO.dropLast(1) + ""","withheld":$withheld}"""
            return bundled(fullAssets(), FakeNative(manifestJson = json)).verify()
        }
        assertEquals(setOf("malware"), (verify("""["malware","later"]""") as SnapshotState.Verified).withheld)
        for (bad in listOf("""["malware","malware"]""", """["ads"]""", """[7]""", """"malware"""")) {
            assertFalse(bad, verify(bad) is SnapshotState.Verified)
        }
    }

    /** The snapshot reads `incomplete` as [SignedManifest] does, and its install keeps it. */
    @Test
    fun snapshot_keeps_which_lists_came_out_incomplete() {
        fun verify(incomplete: String): SnapshotState {
            val json = MANIFEST_INFO.dropLast(1) + ""","incomplete":$incomplete}"""
            return bundled(fullAssets(), FakeNative(manifestJson = json)).verify()
        }
        assertEquals(setOf("ads"), (verify("""["ads","later"]""") as SnapshotState.Verified).incomplete)
        for (bad in listOf("null", """["ads","ads"]""", """["malware"]""", """[7]""", "\"ads\"")) {
            assertFalse(bad, verify(bad) is SnapshotState.Verified)
        }

        val lists = listOf(testList("ads", "a"), testList("hashes", "h"))
        val release = TestRelease("2026-12-05T00:00:00Z", lists, signer, incomplete = listOf("hashes"))
        val store = FileListsStore(tmp.newFolder("lists"))
        assertEquals(BundledInstall.Installed(release.generatedAtUnix), snapshot(release).installInto(store) { })
        assertEquals(setOf("hashes"), checkNotNull(store.active()).incomplete)
    }

    @Test
    fun `a KorinException from manifest verification is Invalid with its message`() {
        val native = FakeNative(verifyError = KorinException("bad signature", KorinErrorKind.CONTENT))
        assertEquals(SnapshotState.Invalid("bad signature"), bundled(fullAssets(), native).verify())
    }

    @Test
    fun `a KorinException from a list check is Invalid`() {
        val refusal = KorinException("file hash does not match manifest", KorinErrorKind.CONTENT)
        val native = FakeNative(checkError = refusal)
        assertEquals(
            SnapshotState.Invalid("file hash does not match manifest"),
            bundled(fullAssets(), native).verify(),
        )
    }

    /**
     * Task 26 out of scope (Task 19 carry): a failure that is not a verdict on the snapshot (storage, memory, a bad
     * argument, a panic) never calls it Invalid: it is [SnapshotState.Unchecked], and the install fails without
     * changing anything. A limit is a verdict, like content.
     */
    @Test
    fun `only a content or limit refusal makes the snapshot Invalid`() {
        for (kind in KorinErrorKind.entries) {
            val verify = bundled(fullAssets(), FakeNative(verifyError = KorinException("no", kind))).verify()
            val check = bundled(fullAssets(), FakeNative(checkError = KorinException("no", kind))).verify()
            for (state in listOf(verify, check)) {
                if (kind.judgesInput) {
                    assertEquals("$kind", SnapshotState.Invalid("no"), state)
                } else {
                    assertEquals("$kind", SnapshotState.Unchecked("no"), state)
                }
            }
        }
    }

    @Test
    fun `a missing manifest is Invalid and the engine is never asked`() {
        val assets = fullAssets().apply { files.remove("manifest.json") }
        val native = FakeNative()
        val state = bundled(assets, native).verify()
        assertTrue(state is SnapshotState.Invalid)
        assertEquals(null, native.verifiedWith)
    }

    @Test
    fun `a missing signature or list file is Invalid`() {
        val noSig = fullAssets().apply { files.remove("manifest.sig") }
        assertTrue(bundled(noSig, FakeNative()).verify() is SnapshotState.Invalid)
        val state = bundled(fullAssets().apply { files.remove("ads-0d9b.kfl") }, FakeNative()).verify()
        assertTrue(state is SnapshotState.Invalid && "ads-0d9b.kfl" in state.reason)
    }

    @Test
    fun `an unreadable or oversized asset is Invalid, not an exception`() {
        val unreadable = FakeAssets(fullAssets().files, unreadable = setOf("manifest.json"))
        assertTrue(bundled(unreadable, FakeNative()).verify() is SnapshotState.Invalid)
        val longer = fullAssets().apply { files["ads-0d9b.kfl"] = ByteArray(6) }
        assertTrue(bundled(longer, FakeNative()).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `an engine that cannot load is EngineUnavailable`() {
        val notLoaded = FakeNative(available = false)
        assertEquals(SnapshotState.EngineUnavailable, bundled(fullAssets(), notLoaded).verify())
        val linkFailure = FakeNative(linkError = true)
        assertEquals(SnapshotState.EngineUnavailable, bundled(fullAssets(), linkFailure).verify())
    }

    @Test
    fun `malformed native output is Invalid`() {
        val bad =
            listOf(
                "",
                "{",
                "[]",
                """{"generated_at_unix":"x","lists":[]}""",
                """{"generated_at_unix":1,"lists":[{"id":1}]}""",
            )
        for (json in bad) {
            val state = bundled(fullAssets(), FakeNative(manifestJson = json)).verify()
            assertTrue("json=$json -> $state", state is SnapshotState.Invalid)
        }
    }

    @Test
    fun `an absurd list size is Invalid without reading it`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":99999999999")
        val state = bundled(fullAssets(), FakeNative(manifestJson = json)).verify()
        assertTrue(state is SnapshotState.Invalid)
    }

    @Test
    fun `a negative list size is Invalid`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":-1")
        assertTrue(bundled(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `a size above the cap is Invalid`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":${64L * 1024 * 1024 + 1}")
        assertTrue(bundled(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `an out-of-range generated_at is Invalid`() {
        val json = MANIFEST_INFO.replace("1796342400", "9223372036854775807")
        assertTrue(bundled(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `an unexpected runtime failure from the engine is Invalid, not thrown`() {
        val native =
            object : KorinNativeApi by FakeNative() {
                override fun nativeCheckListFile(
                    sha256Hex: String,
                    size: Long,
                    bytes: ByteArray,
                ): Unit = error("surprise")
            }
        assertTrue(bundled(fullAssets(), native).verify() is SnapshotState.Invalid)
    }
}
