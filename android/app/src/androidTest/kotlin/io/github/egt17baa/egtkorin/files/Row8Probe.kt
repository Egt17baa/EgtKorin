// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentUris
import android.content.Context
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import android.system.ErrnoException
import android.system.Os
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.FileInputStream
import java.io.IOException

/**
 * Row 8's step-0 diagnostic (director decisions-7 §18.1, §22.2; row8-report.md «Step 0 diagnostic»): files read
 * five ways, one line per file (tag `EgtKorinE2E`, kept by realtime_matrix.sh in `row8-probe.txt`):
 *
 * `rt8 probe set=<set> kind=<stuck|control> name=<file> own=<own> shell=<shell> sameuid=<shell> writer=<writer>
 * provider=<provider> path=<path>`
 *
 * - `own` ([own]): this process (EgtKorin's, where the instrumentation runs): `s=<stat size>,m=<mtime ns>,c=<ctime
 *   ns>,i=<inode>,fstat=<size of a new descriptor>,read=<bytes read from it>`;
 * - `shell`: the shell user, another process through the same mount: `stat=<size>,<mtime s>,<ctime s>,<inode>,wc=<n>`;
 * - `sameuid`: the same, run with `run-as` as EgtKorin's uid in another process (the debug build is debuggable);
 * - `writer`: the e2e-writer's own process (`WriterProvider.readBack`): `s=… m=… c=… i=… read=…`;
 * - `provider`: MediaStore's row for the path, `size=<SIZE column>`, and the descriptor
 *   `ContentResolver.openFileDescriptor` hands back (opened by MediaProvider):
 *   `fstat=<size>,m=<mtime ns>,read=<bytes>`.
 *
 * A way that failed says why (`none`, `norow`, `unopened`, `errno<n>`, an exception's name). It reads and logs; it
 * never fails a test.
 */
internal class Row8Probe(
    private val context: Context,
    private val writer: E2eWriter,
) {
    fun probe(
        set: String,
        stuck: List<File>,
        control: List<File>,
    ) {
        val files = stuck.take(MAX_STUCK) + control.take(MAX_CONTROL)
        val probed = minOf(stuck.size, MAX_STUCK)
        log("rt8 probe start set=$set stuck=${stuck.size} probed=$probed control=${control.size}")
        if (files.isEmpty()) return
        val shell = safely { shell(files, sameUid = false) } ?: emptyMap()
        val sameUid = safely { shell(files, sameUid = true) } ?: emptyMap()
        val written =
            safely {
                val relatives = files.map { it.path.removePrefix(writer.storage.path + "/") }
                files.zip(writer.readBack(relatives)).toMap()
            } ?: emptyMap()
        val stuckSet = stuck.toSet()
        for (f in files) {
            val kind = if (f in stuckSet) "stuck" else "control"
            log(
                "rt8 probe set=$set kind=$kind name=${f.name} own=${own(f)} shell=${shell[f] ?: "none"} " +
                    "sameuid=${sameUid[f] ?: "none"} writer=${written[f] ?: "none"} provider=${provider(f)} " +
                    "path=${f.path}",
            )
        }
        log("rt8 probe end set=$set")
    }

    /** This process's view of [f]: `stat` of the path, then a new descriptor's `fstat` and the bytes it reads. */
    fun own(f: File): String {
        val stat =
            try {
                val st = Os.stat(f.path)
                "s=${st.st_size},m=${nanos(st.st_mtim.tv_sec, st.st_mtim.tv_nsec)}," +
                    "c=${nanos(st.st_ctim.tv_sec, st.st_ctim.tv_nsec)},i=${st.st_ino}"
            } catch (e: ErrnoException) {
                "errno${e.errno}"
            }
        val read =
            try {
                FileInputStream(f).use { input -> "fstat=${Os.fstat(input.fd).st_size},read=${input.readBytes().size}" }
            } catch (e: IOException) {
                "read=${e.javaClass.simpleName}"
            } catch (e: ErrnoException) {
                "fstat=errno${e.errno}"
            }
        return "$stat,$read"
    }

    /** The size this process reads for [f] now (`stat`), or -1. */
    fun ownSize(f: File): Long =
        try {
            Os.stat(f.path).st_size
        } catch (_: ErrnoException) {
            -1L
        }

    /**
     * One shell script for every file, as the shell user or ([sameUid]) as EgtKorin's uid through `run-as`:
     * `<path>|<size> <mtime s> <ctime s> <inode>|<wc -c>`.
     */
    private fun shell(
        files: List<File>,
        sameUid: Boolean,
    ): Map<File, String> {
        val lines =
            files.joinToString("\n") { f ->
                "echo \"${f.path}|\$(stat -c '%s %Y %Z %i' '${f.path}' 2>&1)|\$(wc -c < '${f.path}' 2>&1)\""
            }
        val script = if (sameUid) "run-as ${context.packageName} sh <<'R8EOF'\n$lines\nR8EOF" else lines
        val byPath = files.associateBy { it.path }
        return sh(script)
            .lineSequence()
            .mapNotNull { line ->
                val parts = line.trim().split("|")
                val file = byPath[parts.first()] ?: return@mapNotNull null
                file to "stat=${parts.getOrNull(1)?.trim()?.replace(' ', ',')},wc=${parts.getOrNull(2)?.trim()}"
            }.toMap()
    }

    /** MediaStore's row for the path: its `SIZE`, then the descriptor MediaProvider opens for it. */
    fun provider(f: File): String {
        val files = MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL)
        val found =
            safely {
                context.contentResolver
                    .query(
                        files,
                        arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE),
                        "${MediaStore.MediaColumns.DATA} = ?",
                        arrayOf(f.path),
                        null,
                    )?.use { c -> if (c.moveToFirst()) c.getLong(0) to c.getLong(1) else null }
            } ?: return "norow"
        val (id, size) = found
        val opened =
            safely {
                context.contentResolver.openFileDescriptor(ContentUris.withAppendedId(files, id), "r")?.use { pfd ->
                    val st = Os.fstat(pfd.fileDescriptor)
                    val bytes = FileInputStream(pfd.fileDescriptor).readBytes().size
                    "fstat=${st.st_size},m=${nanos(st.st_mtim.tv_sec, st.st_mtim.tv_nsec)},read=$bytes"
                }
            } ?: "unopened"
        return "size=$size,$opened"
    }

    private fun nanos(
        sec: Long,
        nsec: Long,
    ): Long = sec * NS_PER_S + nsec

    @Suppress("TooGenericExceptionCaught") // A diagnostic: any failure is logged and the probe goes on.
    private fun <T> safely(block: () -> T): T? =
        try {
            block()
        } catch (e: Exception) {
            log("rt8 probe failed: $e")
            null
        }

    companion object {
        private const val TAG = "EgtKorinE2E"
        private const val MAX_STUCK = 300
        private const val MAX_CONTROL = 3
        private const val NS_PER_S = 1_000_000_000L

        fun log(text: String) {
            Log.i(TAG, text)
        }

        /** Runs [script] with the shell user's `sh`, fed on its standard input; its output. */
        fun sh(script: String): String {
            val (out, input) = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommandRw("sh")
            ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write("$script\n".toByteArray()) }
            return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().toString(Charsets.UTF_8) }
        }
    }
}
