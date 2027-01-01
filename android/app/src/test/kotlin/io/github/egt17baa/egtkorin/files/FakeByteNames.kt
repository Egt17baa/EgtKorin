// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import org.junit.rules.ExternalResource
import java.io.File
import java.io.IOException

/** Files whose name is not text, that the test machine could not make: each is a real file somewhere else. */
class FakeByteNames :
    ExternalResource(),
    ByteNameReader {
    private val before = ByteNames.reader

    /** By its path in the app: the file, or null for a folder. */
    private val made = sortedMapOf<String, File?>()
    var complete = true
    var fails = false
    val lists = mutableListOf<String>()

    override fun before() {
        ByteNames.reader = this
    }

    override fun after() {
        ByteNames.reader = before
    }

    /** One of the name [hex] in [dir], with the bytes of [file]; its path in the app. */
    fun file(
        dir: File,
        hex: String,
        file: File,
    ): File = File(dir, ByteNames.nameOf(hex)).also { made[it.path] = file }

    fun folder(
        dir: File,
        hex: String,
    ): File = File(dir, ByteNames.nameOf(hex)).also { made[it.path] = null }

    fun remove(file: File) = made.remove(file.path)

    /** The file behind [path], if it is one of these. */
    fun behind(path: String): File? = made[path]

    private fun path(
        folder: File,
        steps: List<String>,
    ): File = steps.fold(folder) { dir, hex -> File(dir, ByteNames.nameOf(hex)) }

    override fun list(
        folder: File,
        steps: List<String>,
        all: Boolean,
    ): NamesRead {
        if (fails) throw IOException("made up")
        val dir = path(folder, steps).path
        lists += dir
        val entries =
            made.entries.filter { File(it.key).parent == dir }.map { (path, file) ->
                val kind = if (file == null) NamedByBytes.Kind.FOLDER else NamedByBytes.Kind.FILE
                NamedByBytes(File(path).name, kind)
            }
        return NamesRead(entries.filter { all || ByteNames.holds(it.name) }, complete)
    }

    override fun open(
        folder: File,
        steps: List<String>,
    ): ParcelFileDescriptor {
        val file = made[path(folder, steps).path] ?: throw IOException("no such entry")
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }
}
