// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

/**
 * Whether the e2e helper may dismiss a system «isn't responding» dialog and retry a step once (director decisions 7
 * §18.3; run 50203408560, API 35: «Pixel Launcher isn't responding | Close app | Wait» on screen over
 * `FileScanEndToEndTest`'s wait for the quarantine). Only for **another** package: never for EgtKorin's packages or
 * the e2e helpers (every package under [OWN_PREFIX]), never when the package that does not respond is unknown, and at
 * most once per test. The faults verdict for our packages (scripts/e2e_faults.py) stays the authority; this never
 * touches it. Proven on the JVM (`ForeignAnrTest`); the device side is `E2e.ForeignAnrGuard`.
 */
object ForeignAnr {
    /** Every package of this project: the app (all builds), its test APK, e2e-writer, the decoy, the e2e target. */
    const val OWN_PREFIX = "io.github.egt17baa."

    /** What the helper does with a dialog on screen. */
    sealed interface Decision {
        /** Dismiss the dialog of [packages] (none of them ours) and retry the step once. */
        data class Dismiss(
            val packages: Set<String>,
        ) : Decision

        /** Leave it: the step's own failure stands, with [reason] added. */
        data class Refuse(
            val reason: String,
        ) : Decision
    }

    /** The ANR dialog's window: `Window{… u0 Application Not Responding: <process>}` (`dumpsys window windows`). */
    private val ANR_WINDOW = Regex("""Application Not Responding: ([A-Za-z0-9_.:]+)""")

    /** A process record's head (`dumpsys activity processes`): `ProcessRecord{<hash> <pid>:<process>/<user>}`. */
    private val PROCESS_RECORD = Regex("""ProcessRecord\{\S+ \d+:([A-Za-z0-9_.:]+)/""")

    /** The record's not-responding flag: `mNotResponding=true` (Android 12+) or `notResponding=true` (older). */
    private val NOT_RESPONDING = Regex("""\b(?:mNotResponding|notResponding)=true\b""")

    /** A title that names us is never another package's dialog, whatever the dumps say. */
    private val OUR_NAMES = listOf("egtkorin", "egt17baa")

    /**
     * The packages that do not respond now: each ANR dialog window's process ([windows]) and each process record
     * marked not responding ([processes]); a process name's `:suffix` is dropped.
     */
    fun packages(
        windows: String,
        processes: String,
    ): Set<String> {
        val fromWindows = ANR_WINDOW.findAll(windows).map { it.groupValues[1] }
        var current: String? = null
        val fromProcesses = mutableListOf<String>()
        processes.lineSequence().forEach { line ->
            PROCESS_RECORD.find(line)?.let { current = it.groupValues[1] }
            if (NOT_RESPONDING.containsMatchIn(line)) current?.let(fromProcesses::add)
        }
        return (fromWindows + fromProcesses).map { it.substringBefore(':') }.toSet()
    }

    fun ours(pkg: String): Boolean = pkg.startsWith(OWN_PREFIX) || pkg == OWN_PREFIX.trimEnd('.')

    /**
     * Whether to dismiss: a dialog on screen ([dialogShown], its [title]), the [packages] not responding, and whether
     * this test already [used] its one dismissal.
     */
    @Suppress("ReturnCount") // One refusal per rule, each with its own reason.
    fun decide(
        dialogShown: Boolean,
        title: String?,
        packages: Set<String>,
        used: Boolean,
    ): Decision {
        if (!dialogShown) return Decision.Refuse("no system ANR dialog on screen")
        val named = title.orEmpty().lowercase()
        if (OUR_NAMES.any { it in named }) return Decision.Refuse("the dialog names EgtKorin: «$title»")
        if (packages.isEmpty()) return Decision.Refuse("the package that does not respond is not known («$title»)")
        val own = packages.filter(::ours)
        if (own.isNotEmpty()) return Decision.Refuse("EgtKorin's own package does not respond: $own")
        if (used) return Decision.Refuse("a second system ANR dialog in this test ($packages): at most one retry")
        return Decision.Dismiss(packages)
    }

    /**
     * Review-mx2 m5: whether the dialog on screen now ([nowShown], [nowTitle], [nowPackages] read again) is still the
     * one decided on ([title], [packages]) and still another package's, before the fallback tap at its button: the
     * same title, the same packages, and [decide] would still dismiss it.
     */
    fun stillForeign(
        title: String?,
        packages: Set<String>,
        nowShown: Boolean,
        nowTitle: String?,
        nowPackages: Set<String>,
    ): Boolean =
        nowTitle == title &&
            nowPackages == packages &&
            decide(nowShown, nowTitle, nowPackages, used = false) is Decision.Dismiss
}
