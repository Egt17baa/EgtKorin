// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NoFilterNative
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.time.Instant

private class FakeAssets(
    val files: MutableMap<String, ByteArray> = mutableMapOf(),
    var key: String? = "ab".repeat(32),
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

    override fun readPublicKeyHex(): String? = key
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

class BundledListsTest {
    @Test
    fun `a valid snapshot is Verified with the parsed lists`() {
        val native = FakeNative()
        val state = BundledLists(fullAssets(), native).verify()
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
        assertEquals(Triple("ab".repeat(32), 64, 2), native.verifiedWith)
        assertEquals(listOf(Triple(SHA_A, 5L, 5)), native.checked)
    }

    @Test
    fun `a KorinException from manifest verification is Invalid with its message`() {
        val native = FakeNative(verifyError = KorinException("bad signature"))
        assertEquals(SnapshotState.Invalid("bad signature"), BundledLists(fullAssets(), native).verify())
    }

    @Test
    fun `a KorinException from a list check is Invalid`() {
        val native = FakeNative(checkError = KorinException("file hash does not match manifest"))
        assertEquals(
            SnapshotState.Invalid("file hash does not match manifest"),
            BundledLists(fullAssets(), native).verify(),
        )
    }

    @Test
    fun `a missing manifest is Invalid and the engine is never asked`() {
        val assets = fullAssets().apply { files.remove("manifest.json") }
        val native = FakeNative()
        val state = BundledLists(assets, native).verify()
        assertTrue(state is SnapshotState.Invalid)
        assertEquals(null, native.verifiedWith)
    }

    @Test
    fun `a missing signature, key or list file is Invalid`() {
        val noSig = fullAssets().apply { files.remove("manifest.sig") }
        assertTrue(BundledLists(noSig, FakeNative()).verify() is SnapshotState.Invalid)
        val noKey = fullAssets().apply { key = null }
        assertTrue(BundledLists(noKey, FakeNative()).verify() is SnapshotState.Invalid)
        val state = BundledLists(fullAssets().apply { files.remove("ads-0d9b.kfl") }, FakeNative()).verify()
        assertTrue(state is SnapshotState.Invalid && "ads-0d9b.kfl" in state.reason)
    }

    @Test
    fun `an unreadable or oversized asset is Invalid, not an exception`() {
        val unreadable = FakeAssets(fullAssets().files, unreadable = setOf("manifest.json"))
        assertTrue(BundledLists(unreadable, FakeNative()).verify() is SnapshotState.Invalid)
        val longer = fullAssets().apply { files["ads-0d9b.kfl"] = ByteArray(6) }
        assertTrue(BundledLists(longer, FakeNative()).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `an engine that cannot load is EngineUnavailable`() {
        val notLoaded = FakeNative(available = false)
        assertEquals(SnapshotState.EngineUnavailable, BundledLists(fullAssets(), notLoaded).verify())
        val linkFailure = FakeNative(linkError = true)
        assertEquals(SnapshotState.EngineUnavailable, BundledLists(fullAssets(), linkFailure).verify())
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
            val state = BundledLists(fullAssets(), FakeNative(manifestJson = json)).verify()
            assertTrue("json=$json -> $state", state is SnapshotState.Invalid)
        }
    }

    @Test
    fun `an absurd list size is Invalid without reading it`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":99999999999")
        val state = BundledLists(fullAssets(), FakeNative(manifestJson = json)).verify()
        assertTrue(state is SnapshotState.Invalid)
    }

    @Test
    fun `a negative list size is Invalid`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":-1")
        assertTrue(BundledLists(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `a size above the cap is Invalid`() {
        val json = MANIFEST_INFO.replace("\"size\":5", "\"size\":${64L * 1024 * 1024 + 1}")
        assertTrue(BundledLists(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
    }

    @Test
    fun `an out-of-range generated_at is Invalid`() {
        val json = MANIFEST_INFO.replace("1796342400", "9223372036854775807")
        assertTrue(BundledLists(fullAssets(), FakeNative(manifestJson = json)).verify() is SnapshotState.Invalid)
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
        assertTrue(BundledLists(fullAssets(), native).verify() is SnapshotState.Invalid)
    }
}
