// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.content.res.Resources
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowApplicationPackageManager
import org.robolectric.util.ReflectionHelpers.ClassParameter
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** APK files with a manifest compiled by aapt2: the ones of `resources/apps/manifests.txt`, by their name there. */
internal object CompiledManifests {
    private const val LINES_PER_ENTRY = 3

    /** Of the binary format: the bytes before the first chunk, and the type of the one that starts an element. */
    private const val FILE_HEADER = 8
    private const val START_ELEMENT: Short = 0x102

    /** The package of all of them but `overlay`. */
    const val NAME = "com.example.mark"

    private val entries: Map<String, ByteArray> by lazy {
        val text = checkNotNull(javaClass.getResource("/apps/manifests.txt")).readText()
        val lines = text.lines().filter { it.isNotBlank() && !it.startsWith("#") }
        lines.chunked(LINES_PER_ENTRY).associate { (name, _, gzip) ->
            name to GZIPInputStream(Base64.getDecoder().decode(gzip).inputStream()).use { it.readBytes() }
        }
    }

    fun bytes(name: String): ByteArray = entries.getValue(name)

    /** The manifest [name] with the first element under its root, which holds none, there [times] times. */
    fun repeated(
        name: String,
        times: Int,
    ): ByteArray {
        val bytes = bytes(name)
        val data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        /** The chunk after the one at [chunk]: its size is its second word. */
        fun after(chunk: Int): Int = chunk + data.getInt(chunk + Int.SIZE_BYTES)
        val chunks = generateSequence(FILE_HEADER) { after(it) }.takeWhile { it < bytes.size }.toList()
        val start = chunks.filter { data.getShort(it) == START_ELEMENT }[1]
        val end = after(after(start))
        val element = bytes.copyOfRange(start, end)
        val more = ByteArray(element.size * (times - 1)) { element[it % element.size] }
        val all = bytes.copyOf(end) + more + bytes.copyOfRange(end, bytes.size)
        ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN).putInt(Int.SIZE_BYTES, all.size)
        return all
    }

    /** Writes at [file] an APK with the manifest [bytes] and, if [resources], the table it takes its texts from. */
    fun apk(
        file: File,
        bytes: ByteArray?,
        resources: Boolean = false,
    ): String {
        val content = listOf("AndroidManifest.xml" to bytes, "resources.arsc" to bytes("arsc").takeIf { resources })
        ZipOutputStream(file.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("other"))
            for ((name, data) in content) {
                if (data == null) continue
                zip.putNextEntry(ZipEntry(name))
                zip.write(data)
            }
        }
        return file.path
    }
}

/** Android's own answer, from the files of the app; Robolectric's has none of them. */
@Implements(className = "android.app.ApplicationPackageManager", isInAndroidSdk = false)
open class RealAppResources : ShadowApplicationPackageManager() {
    @RealObject private lateinit var real: PackageManager

    @Implementation
    override fun getResourcesForApplication(app: ApplicationInfo): Resources =
        Shadow.directlyOn(
            real,
            "android.app.ApplicationPackageManager",
            "getResourcesForApplication",
            ClassParameter.from(ApplicationInfo::class.java, app),
            ClassParameter.from(Configuration::class.java, null),
        )
}
