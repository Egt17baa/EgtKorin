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
import java.util.UUID

/**
 * What EgtKorin, installed in the main profile, sees of a work profile: whether the filter blocks a listed name that
 * an app of the profile asks for, whether that app is among the installed ones, and whether a file of the profile can
 * be read. A measurement: it logs one `work_profile …` line and requires none of the answers. A step that fails is
 * noted there (`failed=…`) and what hangs on it is `unknown`; an image that makes no profile is logged as
 * `work_profile unavailable: …`. The shell makes the profile, puts the helper app (e2e-writer.apk, `-e e2eProfileApk
 * <device path>`) in it alone, and removes it: the one thing required is that no profile of its own is left behind.
 * It never removes one that it did not make: only the id that this run created, and those with a name that this test
 * wrote down before it made them (each run has its own, so that a profile left by a cut run is told apart). CI runs it
 * alone, last.
 */
@RunWith(AndroidJUnit4::class)
class WorkProfileTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val failed = mutableListOf<String>()

    /** The names of the profiles this test made and did not see gone yet, one per line, kept over a cut run. */
    private val named = File(context.noBackupFilesDir, "e2e-work-profiles")
    private val name = "$NAME-${UUID.randomUUID().toString().take(NAME_CHARS)}"
    private var created: String? = null

    @Test
    fun what_is_seen_of_a_work_profile_is_measured() {
        val apk = InstrumentationRegistry.getArguments().getString(APK_ARGUMENT).orEmpty()
        assumeTrue("CI step `-e $APK_ARGUMENT <device path>` only", apk.isNotEmpty())
        var seen = "unavailable: not made"
        try {
            named.appendText("$name\n")
            val made = step("create") { E2e.shellWithErrors("pm create-user --profileOf 0 --managed $name").trim() }
            val user = CREATED.find(made.orEmpty())?.groupValues?.get(1)
            created = user
            seen = if (user == null) "unavailable: ${made?.lineSequence()?.firstOrNull()}" else measure(user, apk)
        } finally {
            val notes = if (failed.isEmpty()) "" else " failed=${failed.joinToString("; ")}"
            E2e.log("work_profile $seen$notes (API ${Build.VERSION.SDK_INT})")
            requireNoProfileLeft()
        }
        E2e.log("WorkProfileTest passed what_is_seen_of_a_work_profile_is_measured: $seen")
    }

    /** [block]'s answer; null, with [name] noted in one line, when it fails: a measurement is not red for it. */
    @Suppress("TooGenericExceptionCaught") // An assertion, a time that ran out or whatever Android throws.
    private fun <T> step(
        name: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: Throwable) {
            failed += "$name: ${e.message.orEmpty().lineSequence().first().take(NOTE_CHARS)}"
            E2e.log("work profile step $name: $e")
            null
        }

    /**
     * Removes the profile that this run created (by its id) and those of its own earlier runs (by the names in
     * [named]), and requires that none is left. Another one is only noted, whatever its name.
     */
    private fun requireNoProfileLeft() {
        val names = if (named.exists()) named.readLines().filter { it.isNotEmpty() }.toSet() else emptySet()
        var users = ""
        E2e.waitUntil("no profile of this test left", WAIT_MS, REMOVE_POLL_MS, diagnose = { users }) {
            users = E2e.shellWithErrors("pm list users")
            val all = USER.findAll(users).map { it.groupValues[1] to it.groupValues[2] }.toList()
            val left = all.filter { (user, name) -> user == created || name in names }.map { (user, _) -> user }
            for (user in left) E2e.log("work profile removed: ${E2e.shellWithErrors("pm remove-user $user").trim()}")
            // The main user must be in the list: one that could not be read is not one without the profile.
            left.isEmpty() && all.any { (user, _) -> user == "0" }
        }
        named.delete()
        val others = users.lines().filter { ":$NAME" in it }
        if (others.isNotEmpty()) E2e.log("work profile not of this test's record, left alone: $others")
    }

    private fun measure(
        user: String,
        apk: String,
    ): String {
        val installed =
            step("install") {
                val started = E2e.shellWithErrors("am start-user -w $user").trim()
                val said = E2e.shellWithErrors("pm install -r --user $user $apk").trim()
                assertTrue("pm install --user $user: $said (start-user: $started)", "Success" in said)
                E2e.shell("appops set --user $user $HELPER MANAGE_EXTERNAL_STORAGE allow")
            } != null
        if (!installed) return "dns=unknown app_listed=unknown file_seen=unknown"
        val dns = step("filter") { dnsWithFilter(user) } ?: "unknown"
        val listed = step("apps") { graph.installedApps.summaries().any { app -> app.packageName == HELPER } }
        val file = step("file") { fileSeen(user) } ?: "unknown"
        return "dns=$dns app_listed=${listed ?: "unknown"} file_seen=$file"
    }

    private fun dnsWithFilter(user: String): String =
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
                dnsOf(helper(user, "resolve", E2e.blockedName(1)))
            } finally {
                graph.filter.stop()
                step("filter off") {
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

    private companion object {
        const val APK_ARGUMENT = "e2eProfileApk"
        const val HELPER = "io.github.egt17baa.e2ewriter"
        const val FILE = "egtkorin-e2e-profile.txt"
        const val NAME = "egtkorin-e2e"
        const val NAME_CHARS = 8
        const val WAIT_MS = 60_000L
        const val REMOVE_POLL_MS = 2_000L
        const val NOTE_CHARS = 200
        val CREATED = Regex("created user id (\\d+)")

        /** A line of `pm list users`: `UserInfo{10:the name:flags} running`. */
        val USER = Regex("UserInfo\\{(\\d+):(.*):[0-9a-fA-F]+\\}")
        val SINKHOLE = Regex("\\((0\\.0\\.0\\.0|::|127\\.0\\.0\\.1|::1)\\)")
        val ADDRESS = Regex("address=([0-9a-fA-F.:]+)")
    }
}
