// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.DownloadManager
import android.media.MediaScannerConnection
import android.os.FileObserver
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Row 8's step 0, extended by director decisions-7 §22.2 (row8-report.md «Step 0 diagnostic»). It decides nothing
 * and fails on nothing: it logs, tag `EgtKorinE2E`, prefix `rt8 s0` (and `rt8 probe` through [Row8Probe]), lines that
 * realtime_matrix.sh keeps in `row8-probe.txt`. It runs in EgtKorin's process (the instrumentation's), which is the
 * process whose view is in question; the watch is not started here, the test itself looks.
 *
 * 1. Census (§22.2.6): the zero-byte files under shared storage, and how many MediaProvider opens.
 * 2. Two-part writes (§22.2.3): per way of writing (the writer's file API, its MediaStore stream, a `DownloadManager`
 *    download, the shell), one file in two parts [PAUSE_MS] apart, with this process looking in between and without:
 *    what it sees during the pause, and whether its final read is the whole file (sha256 against the shell's).
 * 3. Looked bursts (§22.2.2, .4): four folders, [BURST] files each, a `FileObserver` here `stat`-ing each file at its
 *    CREATE (as the watch's lookup does); the files this process then sees empty («stuck»), against what the first
 *    look saw; and what refreshes the view: `run-as` (another process, same uid) then the other readers (D), listing
 *    the folder (B), `MediaScannerConnection.scanFile` (C), 30 and 60 minutes (A).
 *
 * Runs only when `e2eStep0=run` is given (the script's own phase, at the end: it takes over an hour).
 */
@RunWith(AndroidJUnit4::class)
class Row8Step0Test {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val writer = E2eWriter(context)
    private val probe = Row8Probe(context, writer)
    private val log = Row8Probe::log

    @Test
    fun step0() {
        assumeTrue("step 0 runs only in its own phase", InstrumentationRegistry.getArguments().getString(ARG) == "run")
        val made = mutableListOf<String>()
        try {
            contained("census") { census() }
            for (way in WAYS) {
                for (looked in listOf(true, false)) contained("part $way") { twoPart(way, looked, made) }
            }
            contained("bursts") { bursts(made) }
        } finally {
            made.forEach { rel -> contained("cleanup") { writer.deleteTree(rel) } }
            log("rt8 s0 end")
        }
    }

    // --- 1. Census ---

    private fun census() {
        val root = writer.storage.path
        val out = Row8Probe.sh("find '$root' -type f -size 0 2>/dev/null | grep -v '/egtkorin-'")
        val empties =
            out
                .lineSequence()
                .map { it.trim() }
                .filter { it.startsWith("/") }
                .toList()
        var norow = 0
        var opened = 0
        var unopened = 0
        val samples = mutableListOf<String>()
        for (path in empties.take(CENSUS_OPENED)) {
            val seen = probe.provider(File(path))
            when {
                seen == "norow" -> norow++
                seen.contains("unopened") -> unopened++.also { if (samples.size < SAMPLES) samples += path }
                else -> opened++
            }
        }
        log(
            "rt8 s0 census zero_files=${empties.size} asked=${minOf(empties.size, CENSUS_OPENED)} " +
                "provider_opened=$opened provider_unopened=$unopened provider_norow=$norow " +
                "unopened_first=${samples.joinToString(",")}",
        )
    }

    // --- 2. Two-part writes ---

    private fun twoPart(
        way: String,
        looked: Boolean,
        made: MutableList<String>,
    ) {
        val token = "egtkorin-s0-$way-${if (looked) "looked" else "unlooked"}-${System.nanoTime()}"
        val name = "$token.txt"
        val relative = "Download/$name"
        made += relative
        val folder = writer.file("Download")
        val seen = ConcurrentHashMap.newKeySet<String>()
        val stop = CountDownLatch(1)
        val looker =
            if (looked) {
                thread(name = "s0-looker") {
                    while (!stop.await(LOOK_EVERY_MS, TimeUnit.MILLISECONDS)) {
                        folder.list().orEmpty().filter { it.contains(token) }.forEach { n ->
                            seen += "$n:${sizes(File(folder, n))}"
                        }
                    }
                }
            } else {
                null
            }
        val start = SystemClock.elapsedRealtime()
        val path =
            try {
                write(way, relative, name)
            } finally {
                stop.countDown()
                looker?.join()
            }
        val writeMs = SystemClock.elapsedRealtime() - start
        SystemClock.sleep(SETTLE_MS)
        val file = path ?: writer.file(relative)
        val own = probe.own(file)
        val ownSha = sha(file)
        val shell = Row8Probe.sh("wc -c < '${file.path}'; sha256sum '${file.path}'").lines().map { it.trim() }
        val shellBytes = shell.getOrNull(0).orEmpty()
        val shellSha =
            shell
                .getOrNull(1)
                .orEmpty()
                .substringBefore(' ')
                .take(SHA_SHOWN)
        log(
            "rt8 s0 part way=$way looked=$looked write_ms=$writeMs seen=${seen.sorted().joinToString(";")} " +
                "own=$own own_sha=$ownSha shell_wc=$shellBytes shell_sha=$shellSha " +
                "match=${ownSha.isNotEmpty() && ownSha == shellSha} path=${file.path}",
        )
    }

    /** One file in two parts [PAUSE_MS] apart, by [way]; its path when the way names it. */
    private fun write(
        way: String,
        relative: String,
        name: String,
    ): File? =
        when (way) {
            "file" -> {
                writer.writeSlow(relative, PAUSE_MS, eicar = false)
                null
            }

            "mediastore" -> {
                writer.mediaStoreSlow(name, "Download/", PAUSE_MS)
            }

            "download" -> {
                val body = "EgtKorin step 0 download $name, two parts with a pause\n".toByteArray()
                LoopbackHttpServer(body, pauseAfterHalfMs = PAUSE_MS).use { server ->
                    val id = writer.download(server.url(name), name)
                    var status = 0 to 0
                    E2e.waitUntil("the download $id done", DOWNLOAD_TIMEOUT_MS, LOOK_EVERY_MS, { "status $status" }) {
                        status = writer.downloadStatus(id)
                        status.first in listOf(DownloadManager.STATUS_SUCCESSFUL, DownloadManager.STATUS_FAILED)
                    }
                }
                null
            }

            else -> {
                val target = writer.file(relative).path
                Row8Probe.sh(
                    "( printf 'EgtKorin step 0 shell, part one\\n'; sleep ${PAUSE_MS / MS_PER_S}; " +
                        "printf 'part two\\n' ) > '$target'",
                )
                null
            }
        }

    // --- 3. Looked bursts and what refreshes the view ---

    private fun bursts(made: MutableList<String>) {
        val sets = listOf("A", "B", "C", "D")
        val stuck = HashMap<String, List<File>>()
        val whole = HashMap<String, List<File>>()
        for (set in sets) {
            val (empty, full) = burst(set, made)
            stuck[set] = empty
            whole[set] = full
        }
        val done = SystemClock.elapsedRealtime()
        // D: another process with EgtKorin's uid, then the other readers.
        contained("run-as") {
            Row8Probe.sh(
                stuck.getValue("D").joinToString("\n") { "run-as ${context.packageName} wc -c '${it.path}'" },
            )
            refreshed("run-as", "D", stuck)
            probe.probe("s0-D", stuck.getValue("D"), whole.getValue("D").take(CONTROLS))
            refreshed("views", "D", stuck)
        }
        // B: the folder listed, every entry stat-ed.
        contained("list") {
            stuck
                .getValue("B")
                .firstOrNull()
                ?.parentFile
                ?.listFiles()
                ?.forEach { it.length() }
            refreshed("list", "B", stuck)
        }
        // C: the media scanner asked for each stuck file.
        contained("scan") {
            val paths = stuck.getValue("C").map { it.path }.toTypedArray()
            val latch = CountDownLatch(paths.size)
            if (paths.isNotEmpty()) MediaScannerConnection.scanFile(context, paths, null) { _, _ -> latch.countDown() }
            val all = latch.await(SCAN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            log("rt8 s0 scan asked=${paths.size} answered_all=$all")
            refreshed("scan", "C", stuck)
        }
        // A (and the others, for the record): time alone.
        for ((minutes, how) in listOf(WAIT_FIRST_MIN to "wait30", WAIT_SECOND_MIN to "wait60")) {
            val until = done + minutes * MS_PER_MIN
            while (SystemClock.elapsedRealtime() < until) SystemClock.sleep(TICK_MS)
            sets.forEach { refreshed(how, it, stuck) }
        }
        for (set in listOf("A", "B", "C")) {
            contained("views $set") { probe.probe("s0-$set", stuck.getValue(set), whole.getValue(set).take(CONTROLS)) }
        }
    }

    /** One looked burst into a new folder for [set]: its files this process then sees empty, and the whole ones. */
    private fun burst(
        set: String,
        made: MutableList<String>,
    ): Pair<List<File>, List<File>> {
        val relative = "Download/egtkorin-s0-burst-$set-${System.nanoTime()}"
        made += relative
        val dir = writer.mkdirs(relative)
        val firstLook = ConcurrentHashMap<String, Long>()
        val observer =
            object : FileObserver(dir, CREATE) {
                override fun onEvent(
                    event: Int,
                    path: String?,
                ) {
                    if (path != null) firstLook.putIfAbsent(path, probe.ownSize(File(dir, path)))
                }
            }
        observer.startWatching()
        val ms =
            try {
                writer.burst(relative, BURST, eicarLast = false)
            } finally {
                SystemClock.sleep(SETTLE_MS)
                observer.stopWatching()
            }
        val files =
            dir
                .listFiles()
                .orEmpty()
                .filter { it.isFile }
                .sortedBy { it.name }
        val (empty, full) = files.partition { probe.ownSize(it) == 0L }
        val lookedZero = firstLook.filterValues { it == 0L }.keys
        log(
            "rt8 s0 burst set=$set files=${files.size} write_ms=$ms stuck=${empty.size} " +
                "firstlook=${firstLook.size} firstlook_zero=${lookedZero.size} " +
                "stuck_firstlook_zero=${empty.count { it.name in lookedZero }} " +
                "stuck_not_looked=${empty.count { !firstLook.containsKey(it.name) }} " +
                "whole_firstlook_zero=${full.count { it.name in lookedZero }} " +
                "stuck_first=${empty.take(SAMPLES).joinToString(",") { it.name }}",
        )
        return empty to full
    }

    /** After [how], how many of [set]'s stuck files this process still sees empty. */
    private fun refreshed(
        how: String,
        set: String,
        stuck: Map<String, List<File>>,
    ) {
        val files = stuck.getValue(set)
        val still = files.filter { probe.ownSize(it) == 0L }
        val reads = files.count { sizes(it).endsWith(":0") }
        log("rt8 s0 refresh how=$how set=$set stuck=${files.size} still_zero_stat=${still.size} still_zero_read=$reads")
    }

    /** `<stat size>:<bytes read>` of [f] in this process (`x` for a failure). */
    private fun sizes(f: File): String {
        val stat =
            try {
                Os.stat(f.path).st_size.toString()
            } catch (_: ErrnoException) {
                "x"
            }
        val read =
            try {
                FileInputStream(f).use { it.readBytes().size.toString() }
            } catch (_: IOException) {
                "x"
            }
        return "$stat:$read"
    }

    private fun sha(f: File): String =
        try {
            val digest = MessageDigest.getInstance("SHA-256").digest(f.readBytes())
            digest.joinToString("") { "%02x".format(Locale.ROOT, it) }.take(SHA_SHOWN)
        } catch (_: IOException) {
            ""
        }

    @Suppress("TooGenericExceptionCaught") // A diagnostic: a step that fails is logged and the next runs.
    private fun contained(
        what: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: Throwable) {
            log("rt8 s0 failed step=$what error=$e")
        }
    }

    private companion object {
        const val ARG = "e2eStep0"
        val WAYS = listOf("file", "mediastore", "download", "shell")
        const val PAUSE_MS = 10_000L
        const val LOOK_EVERY_MS = 100L
        const val SETTLE_MS = 3_000L
        const val DOWNLOAD_TIMEOUT_MS = 120_000L
        const val BURST = 1_000
        const val CONTROLS = 3
        const val SAMPLES = 20
        const val SHA_SHOWN = 16
        const val CENSUS_OPENED = 500
        const val SCAN_TIMEOUT_MS = 120_000L
        const val WAIT_FIRST_MIN = 30L
        const val WAIT_SECOND_MIN = 60L
        const val MS_PER_MIN = 60_000L
        const val MS_PER_S = 1_000L
        const val TICK_MS = 10_000L
    }
}
