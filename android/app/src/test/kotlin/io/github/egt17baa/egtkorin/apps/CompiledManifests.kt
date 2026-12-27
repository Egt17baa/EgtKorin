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
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** APK files with a manifest compiled by aapt2: the ones of `resources/apps/manifests.txt`, by their name there. */
internal object CompiledManifests {
    private const val LINES_PER_ENTRY = 3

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
