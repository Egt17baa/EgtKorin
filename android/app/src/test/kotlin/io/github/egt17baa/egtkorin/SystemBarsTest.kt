// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.core.view.WindowCompat
import androidx.work.ListenableWorker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.ui.check.ProcessTextActivity
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * The screens are dark whatever the phone is set to, so the icons of the system bars are always the light ones: with
 * the phone in light mode they were dark on dark.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SystemBarsTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    /** As in [MainActivityLeaveTest]: the engine belongs to the loader of the plain tests. */
    @Before
    fun hostLoaderOwnsTheEngine() {
        val loader = Class.forName(NATIVE_LOADER, true, Test::class.java.classLoader)
        val ensureLoaded = loader.methods.single { it.name.startsWith("ensureLoaded") }
        ensureLoaded.invoke(loader.getDeclaredConstructor().newInstance())
    }

    @Before
    fun workManagerIsThere() = TestWorkManager.ensure(context, NoWorkers)

    private object NoWorkers : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? = null
    }

    /** The bars of [screen] whose icons are dark. */
    private fun darkIcons(screen: Class<out ComponentActivity>): List<String> {
        val controller = Robolectric.buildActivity(screen, Intent(context, screen)).create()
        val window = controller.get().window
        val bars = WindowCompat.getInsetsController(window, window.decorView)
        return listOfNotNull(
            "status".takeIf { bars.isAppearanceLightStatusBars },
            "navigation".takeIf { bars.isAppearanceLightNavigationBars },
        ).also { controller.destroy() }
    }

    private fun darkIcons() =
        listOf(MainActivity::class.java, ShareActivity::class.java, ProcessTextActivity::class.java)
            .associate { it.simpleName to darkIcons(it) }
            .filterValues { it.isNotEmpty() }

    @Test
    @Config(qualifiers = "notnight")
    fun the_icons_are_light_with_the_phone_in_light_mode() = assertEquals(emptyMap<String, Any>(), darkIcons())

    @Test
    @Config(qualifiers = "night")
    fun the_icons_are_light_with_the_phone_in_dark_mode() = assertEquals(emptyMap<String, Any>(), darkIcons())

    private companion object {
        const val NATIVE_LOADER = "io.github.egt17baa.egtkorin.core.NativeLoader"
    }
}
