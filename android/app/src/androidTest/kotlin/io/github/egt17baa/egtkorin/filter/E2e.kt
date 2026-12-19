// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.ActivityOptions
import android.content.pm.PackageManager
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.fail
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.Locale

/** Helpers shared by the on-device end-to-end tests (docs/android.md, "Pruebas en el emulador"). */
object E2e {
    /** Logcat tag of the measurements; CI prints these lines after the run. */
    const val TAG = "EgtKorinE2E"

    /** Instrumentation argument with the address of the fixed-answer resolver (scripts/e2e_dns_stub.py). */
    const val STUB_ARGUMENT = "e2eStubResolver"

    /** Names the stub answers (see scripts/e2e_dns_stub.py). */
    const val STUB_OK = "ok.e2e.test"
    const val STUB_BIG = "big.e2e.test"
    const val STUB_HUGE = "huge.e2e.test"
    const val STUB_BIG_RECORDS = 60
    const val STUB_HUGE_RECORDS = 100
    val STUB_OK_V4 = DnsWire.bytes(192, 0, 2, 1)

    /**
     * Names of `data/lists/ads.txt`, so they are in the snapshot bundled in the APK. That list (format
     * `domains`) holds exact names: a subdomain of one of them is not blocked.
     */
    val BLOCKED_NAMES =
        listOf(
            "ad.doubleclick.net",
            "googleads.g.doubleclick.net",
            "securepubads.g.doubleclick.net",
            "pagead2.googlesyndication.com",
            "tpc.googlesyndication.com",
            "googleadservices.com",
            "www.googleadservices.com",
            "an.facebook.com",
            "unityads.unity3d.com",
            "auction.unityads.unity3d.com",
            "config.unityads.unity3d.com",
            "webview.unityads.unity3d.com",
        )
    val BLOCKED = BLOCKED_NAMES.first()

    /** One of [BLOCKED_NAMES], by [index] (any value). */
    fun blockedName(index: Int): String = BLOCKED_NAMES[Math.floorMod(index, BLOCKED_NAMES.size)]

    /**
     * Instrumentation argument CI passes (`true`) to the run made after `pm revoke … ACCESS_LOCAL_NETWORK`
     * (final review I5); the tests that need the permission revoked are skipped without it.
     */
    const val LOCAL_NETWORK_REVOKED_ARGUMENT = "e2eLocalNetworkRevoked"

    private const val PROBE_TIMEOUT_MS = 2_000
    private const val PROBE_ATTEMPTS = 5
    private const val MAX_NODES = 2_000
    private const val PROBE_BUFFER = 4096
    private const val DIAGNOSTIC_LINES = 40
    private const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
    private const val LOCAL_NETWORK_API = 37
    private const val SYSTEM_PACKAGE = "android"
    private const val ANR_CLOSE_ID = "android:id/aerr_close"
    private const val ANR_WAIT_ID = "android:id/aerr_wait"
    private const val DIALOG_TITLE_ID = "android:id/alertTitle"
    private const val ANR_CLOSE_TEXT = "Close app"
    private const val ANR_WAIT_TEXT = "Wait"
    private const val ANR_TITLE_END = "isn't responding"
    private const val ANR_GONE_MS = 10_000L
    private const val ANR_POLL_MS = 250L

    /** The line [ForeignAnrGuard] logs when it dismissed a dialog; CI counts these lines in the job summary. */
    const val FOREIGN_ANR_DISMISSED = "e2e-foreign-anr-dismissed"

    fun log(message: String) {
        Log.i(TAG, message)
    }

    /** The kinds of fault a test may declare (scripts/e2e_faults.py reads each its own way). */
    enum class FaultKind(
        val token: String,
    ) {
        /** A Java crash (`AndroidRuntime`: «Process: <name>, PID: <pid>»). */
        CRASH("crash"),

        /** A fatal signal, tombstone or debuggerd report (a native crash, `abort()`). */
        SIGNAL("signal"),

        /** An ANR. */
        ANR("anr"),

        /** A death with no other fault and no kill by ActivityManager or the low-memory killer (`killProcess`). */
        KILL("kill"),
    }

    /**
     * Director decisions 6 §4.2 and §5 (n-3, o-2): a test that makes one of the app's processes fault on purpose
     * declares it here, **before** the fault. CI (scripts/e2e_faults.py) reads every crash, fatal signal, tombstone,
     * ANR or unexplained death of the app (`main`) or of its `analyzer` process in the step's logs and accepts exactly
     * the declared ones: per process and [kind], each fault must come after a declaration with a count left, and the
     * process instances that faulted must use the sum of [count]. An undeclared fault, one of another kind or
     * process, one before its declaration, and a declared one that does not happen are all red. Director decisions-7
     * §44.2: with [atLeast] below [count], the count is an upper bound: at most [count] faults, at least [atLeast].
     */
    fun declareFault(
        process: String,
        kind: FaultKind,
        count: Int,
        what: String,
        atLeast: Int = count,
    ) {
        require(process.matches(Regex("[a-z][a-z0-9_]*"))) { "process: main, analyzer or another suffix" }
        require(count > 0) { "count > 0" }
        require(atLeast in 1..count) { "0 < atLeast <= count" }
        val floor = if (atLeast < count) " min=$atLeast" else ""
        log("e2e-declared-fault process=$process kind=${kind.token} count=$count$floor what=$what")
    }

    /** `ip` of the stub resolver, from `am instrument -e e2eStubResolver <ip>`; fails without it. */
    fun stubResolver(): String {
        val ip = InstrumentationRegistry.getArguments().getString(STUB_ARGUMENT)
        if (ip.isNullOrEmpty()) {
            fail("run with `-e $STUB_ARGUMENT <ip>` and scripts/e2e_dns_stub.py on <ip>:53 (CI: 10.0.2.2)")
        }
        return ip.orEmpty()
    }

    /**
     * Fails unless the stub answers a direct query from this process (the app is outside its own VPN).
     * A refused send (EPERM: Android's firewall blocks the app's network, e.g. in the background) fails
     * at once, with the app's process and network-policy state.
     */
    fun requireStubReachable(ip: String) {
        grantLocalNetwork()
        val query = DnsWire.query(STUB_OK, id = 0x5151)
        DatagramSocket().use { socket ->
            socket.soTimeout = PROBE_TIMEOUT_MS
            repeat(PROBE_ATTEMPTS) {
                try {
                    socket.send(DatagramPacket(query, query.size, InetAddress.getByName(ip), DnsWire.DNS_PORT))
                } catch (e: IOException) {
                    fail("cannot send to the stub resolver $ip:53: $e\n${networkDiagnostics()}")
                }
                val buffer = ByteArray(PROBE_BUFFER)
                val reply = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(reply)
                    return
                } catch (_: SocketTimeoutException) {
                    log("stub resolver $ip:53 did not answer, attempt ${it + 1}")
                }
            }
        }
        fail("the stub resolver $ip:53 does not answer (is scripts/e2e_dns_stub.py running on the host?)")
    }

    /**
     * Android 17+ (local network protection): without `ACCESS_LOCAL_NETWORK` (declared by the debug build
     * only) the app's packets to private addresses such as 10.0.2.2 are refused with EPERM.
     */
    private fun grantLocalNetwork() {
        if (Build.VERSION.SDK_INT < LOCAL_NETWORK_API) return
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        try {
            val pkg = instrumentation.targetContext.packageName
            instrumentation.uiAutomation.grantRuntimePermission(pkg, LOCAL_NETWORK)
        } catch (e: SecurityException) {
            log("cannot grant $LOCAL_NETWORK: $e")
        }
    }

    /** True in the CI run made after `pm revoke` of the local network permission ([LOCAL_NETWORK_REVOKED_ARGUMENT]). */
    fun localNetworkRevokedRun(): Boolean {
        val value = InstrumentationRegistry.getArguments().getString(LOCAL_NETWORK_REVOKED_ARGUMENT)
        return value == "true"
    }

    /** Android 17+ local network protection applies (`ACCESS_LOCAL_NETWORK` exists). */
    fun hasLocalNetworkProtection(): Boolean = Build.VERSION.SDK_INT >= LOCAL_NETWORK_API

    fun localNetworkGranted(): Boolean =
        InstrumentationRegistry.getInstrumentation().targetContext.checkSelfPermission(LOCAL_NETWORK) ==
            PackageManager.PERMISSION_GRANTED

    /**
     * One DNS query for [name] from this process (outside its own VPN) straight to [server]:53, as a line for
     * the log: answered, refused at the send (EPERM: local network protection) or no answer. A measurement
     * for the diagnosis, not a check.
     */
    fun probeDns(
        server: InetAddress,
        name: String,
    ): String {
        val query = DnsWire.query(name, id = 0x5252)
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = PROBE_TIMEOUT_MS
                socket.send(DatagramPacket(query, query.size, server, DnsWire.DNS_PORT))
                val buffer = ByteArray(PROBE_BUFFER)
                val reply = DatagramPacket(buffer, buffer.size)
                socket.receive(reply)
                "answered (${reply.length} bytes)"
            }
        } catch (_: SocketTimeoutException) {
            "no answer in $PROBE_TIMEOUT_MS ms"
        } catch (e: IOException) {
            "refused: $e"
        }
    }

    /** The app's process state and the network-policy lines about its uid (why its sockets may be refused). */
    fun networkDiagnostics(): String {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val uid = context.applicationInfo.uid.toString()
        val policy =
            shell("dumpsys netpolicy")
                .lineSequence()
                .filter { line -> uid in line || "estrict" in line || "hain" in line }
                .take(DIAGNOSTIC_LINES)
                .joinToString("\n")
        val process =
            shell("dumpsys activity processes ${context.packageName}")
                .lineSequence()
                .filter { line -> "procState" in line || "curProcState" in line || "ProcessRecord" in line }
                .take(DIAGNOSTIC_LINES)
                .joinToString("\n")
        val local = context.checkSelfPermission(LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED
        return "uid $uid API ${Build.VERSION.SDK_INT} $LOCAL_NETWORK granted=$local\n" +
            "process:\n$process\nnetpolicy:\n$policy"
    }

    /**
     * What the system's notification shade passes when it sends a tap on a notification or one of its actions: the
     * sender lets the activity start through (Android asks the sender of a `PendingIntent` to say so). A plain
     * `PendingIntent.send()` from the test leaves that out, and the start may be refused.
     */
    fun tapOptions(): Bundle =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA) {
            val always = ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOW_ALWAYS
            ActivityOptions.makeBasic().setPendingIntentBackgroundActivityStartMode(always).toBundle()
        } else {
            @Suppress("DEPRECATION") // replaced by ALLOW_ALWAYS in API 36, used above from there
            val allowed = ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
            ActivityOptions.makeBasic().setPendingIntentBackgroundActivityStartMode(allowed).toBundle()
        }

    /** The screen on and the keyguard dismissed, so an activity started now is resumed. */
    fun wakeAndUnlock() {
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
    }

    /**
     * Every text of the active window with its bounds on screen, walked node by node from the root (at most [MAX_NODES]
     * nodes). Not `findAccessibilityNodeInfosByText` (CI cycle 5 of Tasks 27+28): Compose's node provider does not
     * answer a search by text (its `ComposeAccessibilityNodeProvider` overrides no `findAccessibilityNodeInfosByText`),
     * so that search finds nothing on a Compose screen, whatever it shows.
     */
    fun windowTexts(): List<Pair<String, Rect>> {
        val root = InstrumentationRegistry.getInstrumentation().uiAutomation.rootInActiveWindow ?: return emptyList()
        val found = mutableListOf<Pair<String, Rect>>()
        val queue = ArrayDeque(listOf(root))
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val node = queue.removeFirst()
            visited++
            node.text?.toString()?.let { found += it to Rect().also(node::getBoundsInScreen) }
            for (i in 0 until node.childCount) node.getChild(i)?.let(queue::addLast)
        }
        return found
    }

    /** The resumed activities as `dumpsys activity activities` lists them (diagnostics). */
    fun resumedActivities(): String =
        shell("dumpsys activity activities")
            .lineSequence()
            .filter { "ResumedActivity" in it }
            .joinToString("\n") { it.trim() }

    /**
     * Polls [condition] every [pollMs] until it holds; fails with [what] after [timeoutMs], adding
     * [diagnose]'s report (taken at that moment) to the message.
     */
    fun waitUntil(
        what: String,
        timeoutMs: Long,
        pollMs: Long = 100,
        diagnose: () -> String = { "" },
        condition: () -> Boolean,
    ) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (!condition()) {
            if (SystemClock.elapsedRealtime() > deadline) {
                fail("timed out after $timeoutMs ms waiting for $what\n${diagnose()}")
            }
            SystemClock.sleep(pollMs)
        }
    }

    /**
     * One test's guard against a system «isn't responding» dialog of **another** package over a UI step (director
     * decisions 7 §18.3; run 50203408560, API 35: «Pixel Launcher isn't responding | Close app | Wait» over the wait
     * for the quarantine). [step] runs the step; if it fails and such a dialog is on screen, the dialog is closed
     * («Close app», the other package) and the step runs once more. Never for EgtKorin's packages or the e2e helpers,
     * never when the package is unknown, at most once per test (a second dialog fails the test): [ForeignAnr.decide].
     * It logs [FOREIGN_ANR_DISMISSED] with the test, the step and the package; the test's pass line carries [note]; CI
     * counts the lines in the job summary, so that the rate can be seen (more than one run in three on a version goes
     * to the director: an app that starves the launcher would look the same). One guard per test instance.
     */
    class ForeignAnrGuard(
        private val test: String,
    ) {
        /** What was dismissed in this test (`<packages>@<step>`), or null. */
        var dismissed: String? = null
            private set

        /** For the test's pass line: ` foreign_anr_retry=<packages>@<step>`, or nothing. */
        fun note(): String = dismissed?.let { " foreign_anr_retry=$it" }.orEmpty()

        /**
         * Runs [block] (a UI step that may be run twice: it must find what it needs again); once more after a foreign
         * dialog was closed. [block] is told whether it is that retry: only then may it skip what the screen already
         * shows done (review-mx2 m2); the first run does every check of the step. A step that fails with no such
         * dialog, or with one that may not be closed, fails as it would without the guard (with the refusal's reason
         * added when a dialog was there).
         */
        fun <T> step(
            what: String,
            block: (retry: Boolean) -> T,
        ): T {
            val failure =
                try {
                    return block(false)
                } catch (e: AssertionError) {
                    e
                } catch (e: NoSuchElementException) {
                    e // a node the step looked for is not on screen: the dialog covers it
                } catch (e: IllegalArgumentException) {
                    e
                }
            when (val decision = dismissIfForeign(what) ?: throw failure) {
                is ForeignAnr.Decision.Dismiss -> {
                    return block(true)
                }

                is ForeignAnr.Decision.Refuse -> {
                    log("e2e-foreign-anr-refused test=$test step=${token(what)} reason=${decision.reason}")
                    throw AssertionError("${failure.message}\n(system ANR dialog left: ${decision.reason})", failure)
                }
            }
        }

        /** Null when no system ANR dialog is on screen (the step's own failure stands, unchanged). */
        private fun dismissIfForeign(what: String): ForeignAnr.Decision? {
            val dialog = anrDialog() ?: return null
            val packages = ForeignAnr.packages(shell("dumpsys window windows"), shell("dumpsys activity processes"))
            val decision = ForeignAnr.decide(dialogShown = true, dialog.title, packages, used = dismissed != null)
            if (decision is ForeignAnr.Decision.Dismiss) close(dialog, decision.packages, what)
            return decision
        }

        /** «Close app» on [dialog] (of [packages]), then waits for it to go; logged, and the test's one retry used. */
        private fun close(
            dialog: AnrDialog,
            packages: Set<String>,
            what: String,
        ) {
            val clicked = dialog.close.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            if (!clicked) fallbackTap(dialog, packages, what)
            val deadline = SystemClock.elapsedRealtime() + ANR_GONE_MS
            while (anrDialog() != null && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(ANR_POLL_MS)
            val gone = anrDialog() == null
            val pkgs = packages.sorted().joinToString("+")
            dismissed = "$pkgs@${token(what)}"
            log(
                "$FOREIGN_ANR_DISMISSED test=$test step=${token(what)} packages=$pkgs gone=$gone " +
                    "clicked=$clicked sdk=${Build.VERSION.SDK_INT} title=«${dialog.title}»",
            )
            if (!gone) throw AssertionError("the system ANR dialog of $pkgs did not go within $ANR_GONE_MS ms")
        }

        /**
         * The click was not taken: a tap at the button, only if the dialog on screen is still the one decided on and
         * still another package's (review-mx2 m5: in between, an ANR dialog of ours may have taken its place).
         */
        private fun fallbackTap(
            dialog: AnrDialog,
            packages: Set<String>,
            what: String,
        ) {
            // The packages first (two dumpsys calls, hundreds of ms), then the dialog, read last before the tap: the
            // tap goes only to bounds from that last read (review-mx3 m-c).
            val nowPackages = ForeignAnr.packages(shell("dumpsys window windows"), shell("dumpsys activity processes"))
            val now = anrDialog()
            if (!ForeignAnr.stillForeign(dialog.title, packages, now != null, now?.title, nowPackages)) {
                log(
                    "e2e-foreign-anr-refused test=$test step=${token(what)} reason=the_dialog_changed_before_the_tap " +
                        "now=«${now?.title}» packages=${nowPackages.sorted().joinToString("+")}",
                )
                throw AssertionError("the ANR dialog changed before the fallback tap: «${now?.title}» $nowPackages")
            }
            val bounds = Rect().also(checkNotNull(now).close::getBoundsInScreen)
            shell("input tap ${bounds.centerX()} ${bounds.centerY()}")
        }

        private fun token(what: String): String = what.replace(Regex("\\s+"), "_")
    }

    /** A system ANR dialog on screen: its «Close app» button and its title. */
    private class AnrDialog(
        val close: AccessibilityNodeInfo,
        val title: String?,
    )

    /** What one walk of a window finds of the ANR dialog's parts. */
    private class AnrParts {
        var close: AccessibilityNodeInfo? = null
        var wait = false
        var title: String? = null

        fun see(node: AccessibilityNodeInfo) {
            val id = node.viewIdResourceName
            val text = node.text?.toString()
            when {
                id == ANR_CLOSE_ID || (id == null && text == ANR_CLOSE_TEXT) -> close = node
                id == ANR_WAIT_ID || (id == null && text == ANR_WAIT_TEXT) -> wait = true
                id == DIALOG_TITLE_ID -> title = text
                title == null && isAnrTitle(text) -> title = text
            }
        }

        private fun isAnrTitle(text: String?): Boolean = text?.lowercase(Locale.ROOT)?.endsWith(ANR_TITLE_END) == true

        fun dialog(): AnrDialog? = close?.takeIf { wait }?.let { AnrDialog(it, title) }
    }

    /**
     * The system's «isn't responding» dialog, when it is the active window: a window of the `android` package with
     * the ANR dialog's buttons (`aerr_close` and `aerr_wait`, by id, else by their English texts on the emulator).
     */
    private fun anrDialog(): AnrDialog? {
        val root =
            InstrumentationRegistry
                .getInstrumentation()
                .uiAutomation.rootInActiveWindow
                ?.takeIf { it.packageName?.toString() == SYSTEM_PACKAGE }
        val parts = AnrParts()
        val queue = ArrayDeque(listOfNotNull(root))
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_NODES) {
            val node = queue.removeFirst()
            visited++
            parts.see(node)
            for (i in 0 until node.childCount) node.getChild(i)?.let(queue::addLast)
        }
        return parts.dialog()
    }

    /** Runs [command] as the shell user (no shell syntax: arguments are split on spaces) and returns its stdout. */
    fun shell(command: String): String {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    /** Like [shell], with stderr after stdout (`executeShellCommandRwe`). */
    fun shellWithErrors(command: String): String {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        val (out, input, err) = automation.executeShellCommandRwe(command)
        input.close()
        val stdout = ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
        val stderr = ParcelFileDescriptor.AutoCloseInputStream(err).use { it.readBytes().toString(Charsets.UTF_8) }
        return if (stderr.isEmpty()) stdout else "$stdout[stderr] $stderr"
    }
}
