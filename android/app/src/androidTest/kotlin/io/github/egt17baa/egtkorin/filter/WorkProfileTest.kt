// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.net.VpnService
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * What EgtKorin, installed in the main profile, sees of a work profile: whether the filter blocks a listed name that
 * an app of the profile asks for, whether that app is among the installed ones, and whether a file of the profile can
 * be read. A measurement: it logs one `work_profile …` line and requires none of the answers. The shell makes the
 * profile, puts the helper app (e2e-writer.apk, `-e e2eProfileApk <device path>`) in it alone, and removes it. An image
 * that makes no profile is logged as `work_profile unavailable: …`. CI runs it alone, last.
 */
@RunWith(AndroidJUnit4::class)
class WorkProfileTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph

    @Test
    fun what_is_seen_of_a_work_profile_is_measured() {
        val apk = InstrumentationRegistry.getArguments().getString(APK_ARGUMENT).orEmpty()
        assumeTrue("CI step `-e $APK_ARGUMENT <device path>` only", apk.isNotEmpty())
        val made = E2e.shellWithErrors("pm create-user --profileOf 0 --managed egtkorin-e2e").trim()
        val user = CREATED.find(made)?.groupValues?.get(1)
        if (user == null) {
            passed("unavailable: ${made.lineSequence().firstOrNull()}")
            return
        }
        try {
            passed(measure(user, apk))
        } finally {
            E2e.log("work profile removed: ${E2e.shellWithErrors("pm remove-user $user").trim()}")
        }
    }

    private fun measure(
        user: String,
        apk: String,
    ): String {
        val started = E2e.shellWithErrors("am start-user -w $user").trim()
        val installed = E2e.shellWithErrors("pm install -r --user $user $apk").trim()
        assertTrue("pm install --user $user: $installed (start-user: $started)", "Success" in installed)
        E2e.shell("appops set --user $user $HELPER MANAGE_EXTERNAL_STORAGE allow")
        ActivityScenario.launch(MainActivity::class.java).use {
            E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
            assertNull("VPN consent still needed after appops", VpnService.prepare(context))
            graph.filter.start()
            try {
                // The control: in the main profile the filter blocks a listed name.
                var control = ""
                E2e.waitUntil("a listed name blocked in the main profile", WAIT_MS, diagnose = { control }) {
                    control = E2e.shellWithErrors("ping -c 1 -W 2 ${E2e.blockedName(0)}")
                    SINKHOLE.containsMatchIn(control)
                }
                val dns = dnsOf(helper(user, "resolve", E2e.blockedName(1)))
                val listed = graph.installedApps.summaries().any { app -> app.packageName == HELPER }
                return "dns=$dns app_listed=$listed file_seen=${fileSeen(user)}"
            } finally {
                graph.filter.stop()
                E2e.waitUntil("filter off", WAIT_MS) { graph.filterStatus.state.value == FilterState.Off }
            }
        }
    }

    /** `blocked` (the filter's own answer), `not_blocked` (any other address) or `no_answer`. */
    private fun dnsOf(said: String): String {
        val address = ADDRESS.find(said)?.groupValues?.get(1)
        E2e.log("work profile resolver: $said")
        return when (address) {
            null -> "no_answer"
            "0.0.0.0", "::", "127.0.0.1", "::1" -> "blocked"
            else -> "not_blocked"
        }
    }

    /** Whether this process can see the file that the profile's app wrote in its own `Download`; `unknown` if none. */
    private fun fileSeen(user: String): String {
        assertTrue("«Acceso a todos los archivos» of the main profile", graph.storageAccess.check())
        val said = helper(user, "write", "Download/$FILE")
        E2e.log("work profile write: $said")
        if ("ok=true" !in said) return "unknown"
        val places = listOf("/storage/emulated/$user/Download/$FILE", "/storage/emulated/0/Download/$FILE")
        return places.any { File(it).exists() }.toString()
    }

    private fun helper(
        user: String,
        method: String,
        arg: String,
    ): String {
        val call = "content call --user $user --uri content://$HELPER --method $method --arg $arg"
        return E2e.shellWithErrors(call).trim()
    }

    private fun passed(detail: String) {
        E2e.log("work_profile $detail (API ${Build.VERSION.SDK_INT})")
        E2e.log("WorkProfileTest passed what_is_seen_of_a_work_profile_is_measured: $detail")
    }

    private companion object {
        const val APK_ARGUMENT = "e2eProfileApk"
        const val HELPER = "io.github.egt17baa.e2ewriter"
        const val FILE = "egtkorin-e2e-profile.txt"
        const val WAIT_MS = 60_000L
        val CREATED = Regex("created user id (\\d+)")
        val SINKHOLE = Regex("\\((0\\.0\\.0\\.0|::|127\\.0\\.0\\.1|::1)\\)")
        val ADDRESS = Regex("address=([0-9a-fA-F.:]+)")
    }
}
