// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Resources
import android.content.res.XmlResourceParser
import android.util.TypedValue
import org.xmlpull.v1.XmlPullParser
import java.io.FileNotFoundException
import java.util.zip.ZipFile

/**
 * What [name] declares, in the metadata of its application or directly under its manifest ([ManifestMark]); both places
 * weigh alike. The manifest is read when there is no mark in the metadata, and when it is [MonitoringMark.CHILD], the
 * one that can lower a risk: another one beside it makes it [MonitoringMark.OTHER]. Null when a manifest that had to be
 * read does not tell. A read of its own: with the metadata of every service, the one of [InstalledApps.facts] could
 * outgrow what Android can answer. A read that fails throws.
 */
internal fun PackageManager.monitoringMarkOf(name: String): MonitoringMark? {
    val flags = PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong())
    val app = getApplicationInfo(name, flags)
    return when (val declared = MonitoringMark.of(app.metaData)) {
        MonitoringMark.NONE -> {
            markUnderManifest(app)
        }

        MonitoringMark.CHILD -> {
            when (markUnderManifest(app)) {
                null -> null
                MonitoringMark.NONE, MonitoringMark.CHILD -> declared
                MonitoringMark.ENTERPRISE, MonitoringMark.OTHER -> MonitoringMark.OTHER
            }
        }

        MonitoringMark.ENTERPRISE, MonitoringMark.OTHER -> {
            declared
        }
    }
}

private fun PackageManager.markUnderManifest(app: ApplicationInfo): MonitoringMark? {
    val files = listOf(app.publicSourceDir) + app.splitPublicSourceDirs.orEmpty()
    if (!ManifestMark.fits(files)) return null
    // The file of Android itself is among those of every app, and comes again as its own.
    val copies = files.count { it == app.publicSourceDir } + if (app.packageName == ANDROID) 1 else 0
    // By its files of now: the context of a package may still be the one of before an update.
    return ManifestMark.of(getResourcesForApplication(app), app.packageName, copies)
}

private const val ANDROID = "android"

/**
 * The mark an app writes in its manifest directly under `<manifest>`: Android skips it there, and does not give it with
 * the metadata of the application. It is read from the compiled manifest of the base APK.
 */
internal object ManifestMark {
    /** Files looked at in the assets of an app. */
    const val MAX_FILES = 256

    /** Tags and texts read of one manifest. */
    const val MAX_EVENTS = 200_000

    /** Files in a row without a manifest that end the search: Android does not tell how many files there are. */
    const val MAX_MISSES = 8

    /** Of one manifest, unpacked: Android reads it whole into memory. */
    private const val MAX_BYTES = 4L * 1024 * 1024

    /** Of one element: it can say that it has thousands without holding them, and each would be looked at. */
    private const val MAX_ATTRIBUTES = 64

    private const val MANIFEST = "AndroidManifest.xml"
    private const val CHILD_DEPTH = 2

    /**
     * Whether no manifest of [files], the APK files of an app, is too big to be opened, by the size that the directory
     * of the archive gives, which is the one Android unpacks. A file that cannot be read throws.
     */
    fun fits(files: List<String>): Boolean = files.all { manifestSize(it) in 0..MAX_BYTES }

    /** 0: the archive [file] has no manifest, so there is none to open. */
    private fun manifestSize(file: String): Long = ZipFile(file).use { it.getEntry(MANIFEST)?.size ?: 0L }

    /**
     * What the base APK of [packageName] declares, [resources] being those of that app: [MonitoringMark.NONE] when its
     * manifest was read to the end and says nothing. The assets of an app also hold the manifests of Android itself, of
     * its splits and of overlays, so the base is told by its content: its package, and no split name. Its file may be
     * there up to [copies] times. Null when none is, when there are more, or when there is too much to read; a manifest
     * that breaks off, or that has an element with more than [MAX_ATTRIBUTES], throws.
     */
    fun of(
        resources: Resources,
        packageName: String,
        copies: Int = 1,
        maxEvents: Int = MAX_EVENTS,
    ): MonitoringMark? {
        val bases = mutableListOf<Int>()
        var cookie = 0
        var misses = 0
        while (misses < MAX_MISSES && cookie < MAX_FILES) {
            cookie++
            val isBase = open(resources, cookie)?.use { isBase(it, packageName) }
            misses = if (isBase == null) misses + 1 else 0
            if (isBase == true) bases += cookie
        }
        val base = bases.lastOrNull()?.takeIf { bases.size <= copies && misses == MAX_MISSES }
        return base?.let { open(resources, it) }?.use {
            if (isBase(it, packageName)) marksOf(it, resources, maxEvents) else null
        }
    }

    /** The manifest of the file number [cookie]; null when there is no such file, or it has none. */
    private fun open(
        resources: Resources,
        cookie: Int,
    ): XmlResourceParser? =
        try {
            resources.assets.openXmlResourceParser(cookie, MANIFEST)
        } catch (_: FileNotFoundException) {
            null
        }

    private fun next(parser: XmlResourceParser): Int =
        parser.next().also {
            check(it != XmlPullParser.START_TAG || parser.attributeCount <= MAX_ATTRIBUTES) { "too many attributes" }
        }

    /** Leaves [parser] at its root. */
    private fun isBase(
        parser: XmlResourceParser,
        packageName: String,
    ): Boolean {
        var event = next(parser)
        while (event != XmlPullParser.START_TAG && event != XmlPullParser.END_DOCUMENT) event = next(parser)
        return event == XmlPullParser.START_TAG &&
            parser.name == "manifest" &&
            parser.getAttributeValue(null, "package") == packageName &&
            parser.getAttributeValue(null, "split") == null
    }

    /** The mark under the root [parser] is at; two that differ are [MonitoringMark.OTHER]. Null: too long. */
    private fun marksOf(
        parser: XmlResourceParser,
        resources: Resources,
        maxEvents: Int,
    ): MonitoringMark? {
        val marks = mutableSetOf<MonitoringMark>()
        repeat(maxEvents) {
            val event = next(parser)
            if (event == XmlPullParser.END_DOCUMENT) {
                return if (marks.isEmpty()) MonitoringMark.NONE else marks.singleOrNull() ?: MonitoringMark.OTHER
            }
            if (event == XmlPullParser.START_TAG && isMark(parser, resources)) {
                // A mark whose value is missing, or is a resource that cannot be resolved, is still a mark.
                val value = attribute(parser, resources, android.R.attr.value)
                marks += value?.let(MonitoringMark::of) ?: MonitoringMark.OTHER
            }
        }
        return null
    }

    private fun isMark(
        parser: XmlResourceParser,
        resources: Resources,
    ): Boolean =
        parser.depth == CHILD_DEPTH &&
            parser.name == "meta-data" &&
            attribute(parser, resources, android.R.attr.name) == MonitoringMark.KEY

    /** The text of the attribute with the resource id [id], whatever its name says; null: none, or not resolved. */
    private fun attribute(
        parser: XmlResourceParser,
        resources: Resources,
        id: Int,
    ): String? {
        val index = (0 until parser.attributeCount).firstOrNull { parser.getAttributeNameResource(it) == id }
        val reference = index?.let { parser.getAttributeResourceValue(it, 0) } ?: 0
        return when {
            index == null -> null
            reference == 0 -> parser.getAttributeValue(index)
            else -> textOf(resources, reference)
        }
    }

    private fun textOf(
        resources: Resources,
        reference: Int,
    ): String? =
        try {
            TypedValue().also { resources.getValue(reference, it, true) }.coerceToString()?.toString()
        } catch (_: Resources.NotFoundException) {
            null
        }
}
