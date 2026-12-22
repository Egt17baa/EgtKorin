// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.ListsKeys
import io.github.egt17baa.egtkorin.lists.SignedManifest
import io.github.egt17baa.egtkorin.lists.SnapshotState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * Smoke test on a real device or emulator: the `libkorin_jni.so` packaged in the debug APK loads
 * through [NativeLoader], answers over JNI and verifies the lists snapshot bundled in the APK.
 * Nothing here skips: an engine that does not load is a failure.
 */
@RunWith(AndroidJUnit4::class)
class EngineSmokeTest {
    @Test
    fun engineLoadsAndVerifiesTheBundledSnapshot() {
        val loaded = KorinNative.loader.ensureLoaded()
        assertTrue("libkorin_jni.so did not load: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        assertTrue("KorinNative reports the engine as unavailable", KorinNative.isEngineAvailable())

        // Same value as the host test KorinNativeHostTest: the core workspace version.
        assertEquals("0.1.0", KorinNative.nativeVersion())

        val context = InstrumentationRegistry.getInstrumentation().targetContext
        when (val state = BundledLists(AndroidAssetSource(context.assets), KorinNative).verify()) {
            is SnapshotState.Verified -> assertEveryBundledListLoads(context, state)
            else -> fail("bundled snapshot did not verify on the device: $state")
        }
    }

    /**
     * No count of lists (a count ties the test to one release): the kinds of [state] are exactly the ones the
     * bundled signed manifest names, `phishing` is among them, and the engine loads every named list as the filter
     * would, from a copy in `cacheDir`.
     */
    private fun assertEveryBundledListLoads(
        context: Context,
        state: SnapshotState.Verified,
    ) {
        val assets = AndroidAssetSource(context.assets)
        val manifest = checkNotNull(assets.readListAsset("manifest.json", MAX_MANIFEST)) { "no bundled manifest" }
        val sig = checkNotNull(assets.readListAsset("manifest.sig", SIGNATURE_BYTES)) { "no bundled signature" }
        val keys = ListsKeys.PUBLIC_KEYS_HEX.toTypedArray()
        val signed = SignedManifest.parse(KorinNative.nativeVerifyManifest(keys, sig, manifest))

        val named = signed.lists.map { it.kind }.sorted()
        assertEquals("the verified lists are exactly the manifest's", named, state.lists.map { it.kind }.sorted())
        assertTrue("the bundled manifest names no phishing list: $named", "phishing" in named)

        val dir = File(context.cacheDir, "smoke-lists").apply { deleteRecursively() }
        try {
            assertTrue("cannot create $dir", dir.mkdirs())
            for (list in signed.lists) {
                require(list.size in 0..LIST_LIMIT) { "list ${list.file} has an invalid size: ${list.size}" }
                val bytes = checkNotNull(assets.readListAsset(list.file, list.size.toInt())) { "no ${list.file}" }
                val copy = File(dir, list.file).apply { writeBytes(bytes) }
                // As production does: the copy's size and SHA-256 first (catches a short write), then a full load.
                KorinNative.nativeCheckListFileAt(list.sha256, list.size, copy.absolutePath)
                KorinNative.nativeValidateListFile(list.kind, copy.absolutePath)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    /**
     * In the job that installs the APK of the `build` job (scripts/engine_smoke.sh, director §131.3): the keys it
     * trusts are the project's own, so the snapshot the test above verifies is a published one, not test lists.
     */
    @Test
    fun trustsOnlyTheProjectsKeys() {
        val keys = InstrumentationRegistry.getArguments().getString(KEYS_ARGUMENT)
        assumeTrue("only with `-e $KEYS_ARGUMENT <data/keys/*.pub, by name, with commas>`", keys != null)
        assertEquals(keys?.split(','), ListsKeys.PUBLIC_KEYS_HEX.toList())
    }

    /** Final M5: a tampered manifest or signature, or bad keys, throw KorinException and the process lives on. */
    @Test
    fun hostile_manifest_throws_korin_exception() {
        assertTrue(KorinNative.loader.ensureLoaded().isSuccess)
        val assets = AndroidAssetSource(InstrumentationRegistry.getInstrumentation().targetContext.assets)
        val manifest = checkNotNull(assets.readListAsset("manifest.json", MAX_MANIFEST)) { "no bundled manifest" }
        val sig = checkNotNull(assets.readListAsset("manifest.sig", SIGNATURE_BYTES)) { "no bundled signature" }
        val keys = ListsKeys.PUBLIC_KEYS_HEX.toTypedArray()
        // The untouched pair verifies, so each failure below is caused by its one change.
        KorinNative.nativeVerifyManifest(keys, sig, manifest)

        assertThrows(KorinException::class.java) { KorinNative.nativeVerifyManifest(keys, flipped(sig, 0), manifest) }
        assertThrows(KorinException::class.java) {
            KorinNative.nativeVerifyManifest(keys, sig, flipped(manifest, manifest.size / 2))
        }
        assertThrows(KorinException::class.java) { KorinNative.nativeVerifyManifest(keys, sig.copyOf(32), manifest) }
        assertThrows(KorinException::class.java) { KorinNative.nativeVerifyManifest(arrayOf("zz"), sig, manifest) }
        assertThrows(KorinException::class.java) { KorinNative.nativeVerifyManifest(emptyArray(), sig, manifest) }
        assertEquals("the process and the engine are still alive", "0.1.0", KorinNative.nativeVersion())
    }

    /** Final M5: a list whose size does not match, or that is over 64 MiB, throws KorinException. */
    @Test
    fun hostile_list_size_throws_korin_exception() {
        assertTrue(KorinNative.loader.ensureLoaded().isSuccess)
        val bytes = "example.com\n".toByteArray()
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        KorinNative.nativeCheckListFile(sha, bytes.size.toLong(), bytes)

        for (size in listOf(bytes.size + 1L, bytes.size - 1L, 0L, -1L, Long.MAX_VALUE, Long.MIN_VALUE)) {
            assertThrows("size $size", KorinException::class.java) { KorinNative.nativeCheckListFile(sha, size, bytes) }
        }
        // A sparse file one byte over the 64 MiB limit: refused by its size, without being read.
        val big = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "hostile-ads.kfl")
        try {
            RandomAccessFile(big, "rw").use { it.setLength(LIST_LIMIT + 1) }
            assertThrows(KorinException::class.java) { KorinNative.nativeValidateListFile("ads", big.absolutePath) }
        } finally {
            big.delete()
        }
        assertEquals("the process and the engine are still alive", "0.1.0", KorinNative.nativeVersion())
    }

    private fun flipped(
        bytes: ByteArray,
        at: Int,
    ): ByteArray = bytes.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    private companion object {
        const val KEYS_ARGUMENT = "e2eProjectKeys"
        const val MAX_MANIFEST = 1 shl 20
        const val SIGNATURE_BYTES = 64
        const val LIST_LIMIT = 64L shl 20
    }
}
