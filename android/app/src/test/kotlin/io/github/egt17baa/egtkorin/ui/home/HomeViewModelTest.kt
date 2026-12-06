// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.core.NativeLoader
import io.github.egt17baa.egtkorin.lists.AssetSource
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.SnapshotState
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeAssets : AssetSource {
    override fun readListAsset(
        name: String,
        maxBytes: Int,
    ): ByteArray? =
        when (name) {
            "manifest.json" -> "{}".toByteArray()
            "manifest.sig" -> ByteArray(64)
            else -> ByteArray(0)
        }

    override fun readPublicKeyHex(): String = "ab".repeat(32)
}

private class FakeNative(
    private val available: Boolean = true,
    private val verifyError: KorinException? = null,
) : NoFilterNative() {
    override fun isEngineAvailable() = available

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String {
        verifyError?.let { throw it }
        return """{"generated_at_unix":1796342400,"lists":[]}"""
    }

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) = Unit
}

@OptIn(ExperimentalCoroutinesApi::class)
class HomeViewModelTest {
    private fun TestScope.viewModel(
        native: KorinNativeApi,
        loaded: Boolean = native.isEngineAvailable(),
        version: () -> String = { "0.1.0" },
    ) = HomeViewModel(
        loader = NativeLoader { if (!loaded) throw UnsatisfiedLinkError("no lib") },
        bundledLists = BundledLists(FakeAssets(), native),
        dispatcher = StandardTestDispatcher(testScheduler),
        engineVersion = version,
    )

    @Test
    fun `before the check finishes the shield is only Checking`() =
        runTest {
            val vm = viewModel(FakeNative())
            assertEquals(Shield.Checking, vm.state.value.shield)
            vm.close()
        }

    @Test
    fun `engine unavailable gives Unavailable and never Protected`() =
        runTest {
            val vm = viewModel(FakeNative(available = false))
            testScheduler.advanceUntilIdle()
            val state = vm.state.value
            assertEquals(EngineStatus.Unavailable, state.engine)
            assertEquals(SnapshotState.EngineUnavailable, state.lists)
            assertEquals(Shield.Unavailable, state.shield)
            vm.close()
        }

    @Test
    fun `a loader that fails with a linkage error still leaves Checking`() =
        runTest {
            val broken = NativeLoader { throw NoClassDefFoundError("io/github/egt17baa/egtkorin/core/KorinNative") }
            val lists = BundledLists(FakeAssets(), FakeNative())
            val vm = HomeViewModel(broken, lists, StandardTestDispatcher(testScheduler)) { "1" }
            testScheduler.advanceUntilIdle()
            assertEquals(Shield.Unavailable, vm.state.value.shield)
            assertFalse(vm.state.value.checking)
            vm.close()
        }

    @Test
    fun `an initializer failure while verifying the lists still leaves Checking`() =
        runTest {
            val native =
                object : KorinNativeApi by FakeNative() {
                    override fun isEngineAvailable(): Boolean = throw ExceptionInInitializerError("init")
                }
            val vm =
                HomeViewModel(
                    NativeLoader {},
                    BundledLists(FakeAssets(), native),
                    StandardTestDispatcher(testScheduler),
                ) { "1" }
            testScheduler.advanceUntilIdle()
            assertFalse(vm.state.value.checking)
            assertFalse(vm.state.value.shield is Shield.Protected)
            vm.close()
        }

    @Test
    fun `an engine whose version call fails is Unavailable`() =
        runTest {
            val vm = viewModel(FakeNative(), version = { throw UnsatisfiedLinkError("no symbol") })
            testScheduler.advanceUntilIdle()
            assertEquals(EngineStatus.Unavailable, vm.state.value.engine)
            assertEquals(Shield.Unavailable, vm.state.value.shield)
            vm.close()
        }

    @Test
    fun `invalid lists are never Protected`() =
        runTest {
            val vm = viewModel(FakeNative(verifyError = KorinException("bad signature")))
            testScheduler.advanceUntilIdle()
            val state = vm.state.value
            assertTrue(state.lists is SnapshotState.Invalid)
            assertFalse(state.shield is Shield.Protected)
            assertTrue(state.shield is Shield.Partial)
            vm.close()
        }

    @Test
    fun `everything fine but modules not active is Partial`() =
        runTest {
            val vm = viewModel(FakeNative())
            testScheduler.advanceUntilIdle()
            val state = vm.state.value
            assertEquals(EngineStatus.Ready("0.1.0"), state.engine)
            assertTrue(state.lists is SnapshotState.Verified)
            assertEquals(Shield.Partial(ModuleKind.entries), state.shield)
            assertTrue(state.modules.all { it.status == ModuleStatus.NotActive && it.count == null })
            assertEquals(ModuleKind.entries, state.modules.map { it.kind })
            vm.close()
        }

    @Test
    fun `Protected needs engine, verified lists and every module active`() {
        val verified = SnapshotState.Verified(java.time.Instant.EPOCH, emptyList())
        val active = ModuleKind.entries.map { ModuleCard(it, ModuleStatus.Active) }
        val ready = EngineStatus.Ready("1")

        assertEquals(Shield.Protected, HomeState(ready, verified, active, checking = false).shield)
        val oneInactive = active.drop(1) + ModuleCard(ModuleKind.Antivirus)
        val partial = HomeState(ready, verified, oneInactive, false)
        assertEquals(Shield.Partial(listOf(ModuleKind.Antivirus)), partial.shield)
        assertTrue(HomeState(ready, SnapshotState.Invalid("x"), active, false).shield is Shield.Partial)
        assertEquals(Shield.Unavailable, HomeState(EngineStatus.Unavailable, verified, active, false).shield)
    }
}
