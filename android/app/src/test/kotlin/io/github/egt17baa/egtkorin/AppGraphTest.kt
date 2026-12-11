// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import io.github.egt17baa.egtkorin.core.KorinNative
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppGraphTest {
    @Test
    fun `single_native_loader_instance - the graph and KorinNative share one loader`() {
        val app = RuntimeEnvironment.getApplication() as EgtKorinApplication
        val graph = app.graph

        assertSame(KorinNative.loader, graph.nativeLoader)
        assertSame(KorinNative, graph.native)
        assertSame(graph, app.graph)
        // A second graph (never built in the app, but possible in tests) still cannot load the library twice.
        assertSame(graph.nativeLoader, AppGraph(app).nativeLoader)
    }
}
