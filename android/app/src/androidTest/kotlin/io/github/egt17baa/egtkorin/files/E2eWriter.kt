// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import java.io.File

/**
 * The client of «the other app» of [RealtimeMatrixTest]: `e2e-writer.apk` (package [PACKAGE], android/e2e-writer,
 * built by scripts/build_e2e_target.sh and installed by CI with «Acceso a todos los archivos»). Every call runs in the
 * writer's own process and uid, through its provider's `call()`; a call that the writer could not do fails the test
 * with the writer's reason. Paths are relative to the primary shared storage ([storage]).
 */
class E2eWriter(
    private val context: Context,
) {
    val storage: File = Environment.getExternalStorageDirectory()

    fun file(relative: String): File = File(storage, relative)

    /** Whether the writer is installed (CI installs it; checked first, with the reason). */
    fun installed(): Boolean = runCatching { context.packageManager.getPackageInfo(PACKAGE, 0) }.isSuccess

    fun write(
        relative: String,
        eicar: Boolean = true,
        mkdirs: Boolean = false,
    ): File {
        call("write", relative) {
            putBoolean("eicar", eicar)
            putBoolean("mkdirs", mkdirs)
        }
        return file(relative)
    }

    /** The whole file under [temp], then renamed to [relative] (a browser's download). */
    fun writeRename(
        temp: String,
        relative: String,
    ): File {
        call("write_rename", relative) {
            putString("temp", temp)
            putBoolean("eicar", true)
        }
        return file(relative)
    }

    /**
     * EICAR written slowly into [relative] by one open stream (row 3b): the first half, synced, a pause of [pauseMs],
     * the rest, synced, then closed. The call returns when the file is whole, with the writer's own measure of the time
     * between the end of the first half and the start of the rest, in ms (review-mx2 m1).
     */
    fun writeSlow(
        relative: String,
        pauseMs: Long,
        eicar: Boolean = true,
    ): Long =
        call("write_slow", relative) {
            putLong("pauseMs", pauseMs)
            putBoolean("eicar", eicar)
        }.getLong("gapMs", -1L)

    fun mkdirs(relative: String): File {
        call("mkdirs", relative)
        return file(relative)
    }

    fun move(
        from: String,
        to: String,
    ): File {
        call("move", from) { putString("to", to) }
        return file(to)
    }

    fun deleteTree(relative: String) {
        call("delete_tree", relative)
    }

    /** [count] files written back to back into [relative], then `f-last.com` (EICAR) if [eicarLast]; its ms. */
    fun burst(
        relative: String,
        count: Int,
        eicarLast: Boolean = true,
    ): Long =
        call("burst", relative) {
            putInt("count", count)
            putBoolean("eicarLast", eicarLast)
        }.getLong("ms")

    /** EICAR inserted through MediaStore's Downloads under [relativeDir] and written by its stream; its path. */
    fun mediaStore(
        name: String,
        relativeDir: String,
    ): File {
        val path =
            call("media_store", name) {
                putString("relative", relativeDir)
                putBoolean("eicar", true)
            }.getString("path")
        assertNotNull("MediaStore gave no path for $name", path)
        return File(checkNotNull(path))
    }

    /** A DownloadManager download of [url] into `Download/<name>`, enqueued by the writer; its id. */
    fun download(
        url: String,
        name: String,
    ): Long = call("download", url) { putString("name", name) }.getLong("id")

    /** The writer's download [id]: `DownloadManager.COLUMN_STATUS` and `COLUMN_REASON`. */
    fun downloadStatus(id: Long): Pair<Int, Int> {
        val answer = call("download_status", id.toString())
        return answer.getInt("status") to answer.getInt("reason")
    }

    /**
     * Row 8's step 0 (director decisions-7 §22.2.3): a line of text inserted through MediaStore under [relativeDir],
     * written by one descriptor in two synced parts [pauseMs] apart, then published; its path.
     */
    fun mediaStoreSlow(
        name: String,
        relativeDir: String,
        pauseMs: Long,
    ): File {
        val path =
            call("media_store_slow", name) {
                putString("relative", relativeDir)
                putLong("pauseMs", pauseMs)
            }.getString("path")
        assertNotNull("MediaStore gave no path for $name", path)
        return File(checkNotNull(path))
    }

    /**
     * Row 8's diagnostic (director decisions-7 §18.1, step 0): [relatives] as the writer's own process sees them, one
     * line each, in order (`s=… m=… c=… i=… read=…`, see `WriterProvider.readBack`).
     */
    fun readBack(relatives: List<String>): List<String> =
        call("read_back", "-") { putStringArray("paths", relatives.toTypedArray()) }
            .getStringArray("lines")
            ?.toList()
            .orEmpty()

    private fun call(
        method: String,
        arg: String,
        extras: Bundle.() -> Unit = {},
    ): Bundle {
        val reply = context.contentResolver.call(AUTHORITY_URI, method, arg, Bundle().apply(extras))
        assertNotNull("the e2e writer did not answer $method($arg): is e2e-writer.apk installed?", reply)
        val answer = checkNotNull(reply)
        assertTrue("the e2e writer failed $method($arg): ${answer.getString("error")}", answer.getBoolean("ok"))
        return answer
    }

    companion object {
        const val PACKAGE = "io.github.egt17baa.e2ewriter"

        /**
         * The bytes the writer puts in [file], as `WriterProvider.content` makes them: EICAR for a `.com` name (every
         * arrival of the matrix, the shell's fallback and the test's own server too), else its line of text (the
         * burst's `.txt` files).
         */
        fun bytesOf(file: File): ByteArray =
            if (file.name.endsWith(".com")) {
                E2eSamples.eicar()
            } else {
                "EgtKorin e2e writer ${file.name}\n".toByteArray(Charsets.UTF_8)
            }

        private val AUTHORITY_URI: Uri = Uri.parse("content://$PACKAGE")
    }
}
