// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.work.ListenableWorker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.files.FileScreenRequest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/** «Salir ya» on the real activity: what was open is not there the next time, and the protection goes on. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MainActivityLeaveTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val context: Context = RuntimeEnvironment.getApplication()
    private val graph get() = (context as EgtKorinApplication).graph
    private val opened = mutableListOf<ActivityController<MainActivity>>()

    /** As in [MainActivityAlertTest]: the engine belongs to the loader of the plain tests. */
    @Before
    fun hostLoaderOwnsTheEngine() {
        val loader = Class.forName(NATIVE_LOADER, true, Test::class.java.classLoader)
        val ensureLoaded = loader.methods.single { it.name.startsWith("ensureLoaded") }
        ensureLoaded.invoke(loader.getDeclaredConstructor().newInstance())
    }

    /**
     * The screens ask WorkManager what is running; no worker of this test is a double. It is one for the whole run and
     * keeps the language of the first class that starts it: hence no other language than the usual one in this class.
     */
    @Before
    fun workManagerIsThere() = TestWorkManager.ensure(context, NoWorkers)

    private object NoWorkers : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? = null
    }

    private fun start(): ActivityController<MainActivity> {
        val launcher = Intent(context, MainActivity::class.java).setAction(Intent.ACTION_MAIN)
        val controller = Robolectric.buildActivity(MainActivity::class.java, launcher).setup()
        opened += controller
        rule.waitForIdle()
        return controller
    }

    private fun shown(text: String) = rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().size

    @Test
    fun after_leaving_opening_again_gives_home_and_nothing_of_before() {
        graph.appDetailRequests.request(APP)
        val first = start()
        rule.waitUntil(WAIT_MS) { shown(APP) > 0 }
        val settings = runBlocking { graph.settings.settings.first() }
        shadowOf(context as EgtKorinApplication).clearStartedServices()

        rule.onNodeWithText("Leave now").assertIsDisplayed().performClick()
        assertTrue(first.get().isFinishing)
        first.pause().stop().destroy()

        val second = start()
        assertNotEquals(first.get(), second.get())
        assertEquals(0, shown(APP))
        rule.onNodeWithText("Home").assertIsDisplayed()
        assertEquals("the first tab, that leaves nothing to hide", 0, shown("Leave now"))
        assertEquals("the protection as it was", settings, runBlocking { graph.settings.settings.first() })
        assertNull("nothing was stopped", shadowOf(context as EgtKorinApplication).nextStoppedService)
    }

    /** One that no screen has taken yet would open by itself in the next start. */
    @Test
    fun requests_that_wait_go_with_the_app() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        opened += controller
        graph.appDetailRequests.request(APP)
        graph.fileScreenRequests.request(FileScreenRequest.FilesList)
        controller.get().finishAndRemoveTask()
        assertNull(graph.appDetailRequests.pending.value)
        assertNull(graph.fileScreenRequests.pending.value)
        assertTrue(controller.get().isFinishing)
    }

    private companion object {
        const val NATIVE_LOADER = "io.github.egt17baa.egtkorin.core.NativeLoader"
        const val APP = "com.example.watcher"
        const val WAIT_MS = 10_000L
    }
}
