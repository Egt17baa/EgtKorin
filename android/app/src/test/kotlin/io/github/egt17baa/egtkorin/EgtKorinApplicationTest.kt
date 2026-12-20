// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.res.AssetManager
import android.content.res.Resources
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * Only the process named exactly as the package is the app (Plan 5c Task 21b, director decisions-7 §87.2.1): in
 * `:scan`, `:analyzer` (either of its names) or any other process the application does nothing and has no graph.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class EgtKorinApplicationTest {
    @After
    fun reset() {
        EgtKorinApplication.processNameCheck = Application::getProcessName
    }

    @Test
    fun graph_is_built_only_in_the_main_process() {
        for (name in OTHER_PROCESSES) {
            EgtKorinApplication.processNameCheck = { name }
            val app = attached(NoContext())

            val e = assertThrows(name, IllegalStateException::class.java) { app.graph }
            assertEquals("no app graph outside the app's main process", e.message)
        }
        // The main process: the graph is built (on a real context).
        EgtKorinApplication.processNameCheck = { PKG }
        val app = attached(RuntimeEnvironment.getApplication().baseContext)
        assertSame(app.graph, app.graph)
    }

    @Test
    fun the_default_process_check_names_the_robolectric_app_as_main() {
        // What every other Robolectric test relies on: the real check, in the test's process, is the package.
        assertEquals(PKG, EgtKorinApplication.processNameCheck())
    }

    @Test
    fun scan_process_starts_nothing_on_create() {
        // A context that answers only its package name and records any other use: test hooks (filesDir), the graph,
        // Room (getDatabasePath, applicationContext), WorkManager, the alert sweep and the quarantine recovery all
        // need one of these, and anything not overridden throws (a ContextWrapper over nothing).
        for (name in OTHER_PROCESSES) {
            EgtKorinApplication.processNameCheck = { name }
            val context = NoContext()

            attached(context).onCreate()

            assertEquals(name, emptyList<String>(), context.used)
        }
        // The control: the same context in the main process is used at once (the test would see a start-up).
        EgtKorinApplication.processNameCheck = { PKG }
        val context = NoContext()
        runCatching { attached(context).onCreate() }
        assertTrue(context.used.toString(), "getFilesDir" in context.used)
    }

    @Test
    fun scan_process_creates_no_database_file() {
        // The same on the real context: onCreate in `:scan` leaves the databases directory as it was.
        val real = RuntimeEnvironment.getApplication().baseContext
        val databases = real.getDatabasePath("x").parentFile!!
        val before = databases.list()?.toSet().orEmpty()
        EgtKorinApplication.processNameCheck = { "$PKG:scan" }

        attached(real).onCreate()

        assertEquals(before, databases.list()?.toSet().orEmpty())
    }

    private companion object {
        const val PKG = "io.github.egt17baa.egtkorin"
        val OTHER_PROCESSES =
            listOf(
                "$PKG:scan",
                "$PKG:analyzer",
                "$PKG:analyzer:$PKG.analyzer.FileAnalyzerService",
                "$PKG:other",
                "$PKG.other",
                "",
            )
    }
}

/** An [EgtKorinApplication] attached to [base], as Android attaches it before `onCreate`. */
internal fun attached(base: Context): EgtKorinApplication =
    EgtKorinApplication().also { app ->
        ContextWrapper::class.java
            .getDeclaredMethod("attachBaseContext", Context::class.java)
            .apply { isAccessible = true }
            .invoke(app, base)
    }

/** A context with only a package name: every other use is recorded and throws (and the rest has no base at all). */
internal class NoContext : ContextWrapper(null) {
    val used = mutableListOf<String>()

    private fun use(what: String): Nothing {
        used += what
        error("context used: $what")
    }

    override fun getPackageName(): String = "io.github.egt17baa.egtkorin"

    override fun getApplicationContext(): Context = use("getApplicationContext")

    override fun getFilesDir(): File = use("getFilesDir")

    override fun getNoBackupFilesDir(): File = use("getNoBackupFilesDir")

    override fun getCacheDir(): File = use("getCacheDir")

    override fun getDataDir(): File = use("getDataDir")

    override fun getDatabasePath(name: String?): File = use("getDatabasePath")

    override fun getSharedPreferences(
        name: String?,
        mode: Int,
    ): SharedPreferences = use("getSharedPreferences")

    override fun getSystemService(name: String): Any = use("getSystemService")

    override fun getResources(): Resources = use("getResources")

    override fun getAssets(): AssetManager = use("getAssets")
}
