// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.SnapshotState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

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
        when (val state = BundledLists(AndroidAssetSource(context.assets, context.resources), KorinNative).verify()) {
            is SnapshotState.Verified -> assertEquals(EXPECTED_LISTS, state.lists.size)
            else -> fail("bundled snapshot did not verify on the device: $state")
        }
    }

    private companion object {
        /** ads, trackers, phishing, malware and hashes: the five lists of the `lists-current` release. */
        const val EXPECTED_LISTS = 5
    }
}
