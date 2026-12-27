// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.pm.PackageManager
import android.content.res.Resources
import android.content.res.XmlResourceParser
import android.util.TypedValue
import org.xmlpull.v1.XmlPullParser
import java.io.FileNotFoundException

/**
 * What [name] declares, in the metadata of its application or, with none there, directly under its manifest
 * ([ManifestMark]); null when its manifest does not tell. A read of its own: with the metadata of every service, the
 * one of [InstalledApps.facts] could outgrow what Android can answer. A read that fails throws.
 */
internal fun PackageManager.monitoringMarkOf(name: String): MonitoringMark? {
    val flags = PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong())
    val app = getApplicationInfo(name, flags)
    val declared = MonitoringMark.of(app.metaData)
    // By its files of now: the context of a package may still be the one of before an update.
    return if (declared != MonitoringMark.NONE) declared else ManifestMark.of(getResourcesForApplication(app), name)
}

/**
 * The mark an app writes in its manifest directly under `<manifest>`: Android skips it there, and does not give it with
 * the metadata of the application. It is read from the compiled manifest of the base APK.
 */
internal object ManifestMark {
    /** Files looked at in the assets of an app, and tags and texts read of one manifest. */
    const val MAX_FILES = 256
    private const val MAX_EVENTS = 200_000

    /** Files in a row without a manifest that end the search: Android does not tell how many files there are. */
    private const val MAX_MISSES = 8

    private const val MANIFEST = "AndroidManifest.xml"
    private const val CHILD_DEPTH = 2

    /**
     * What the base APK of [packageName] declares, [resources] being those of that app: [MonitoringMark.NONE] when its
     * manifest was read to the end and says nothing. The assets of an app also hold the manifests of Android itself, of
     * its splits and of overlays, so the base is told by its content: its package, and no split name. Null when none
     * is, when more than one is, or when there is too much to read; a manifest that breaks off throws.
     */
    fun of(
        resources: Resources,
        packageName: String,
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
        val base = bases.singleOrNull()?.takeIf { misses == MAX_MISSES }
        return base?.let { open(resources, it) }?.use { if (isBase(it, packageName)) marksOf(it, resources) else null }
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

    /** Leaves [parser] at its root. */
    private fun isBase(
        parser: XmlResourceParser,
        packageName: String,
    ): Boolean {
        var event = parser.next()
        while (event != XmlPullParser.START_TAG && event != XmlPullParser.END_DOCUMENT) event = parser.next()
        return event == XmlPullParser.START_TAG &&
            parser.name == "manifest" &&
            parser.getAttributeValue(null, "package") == packageName &&
            parser.getAttributeValue(null, "split") == null
    }

    /** The mark under the root [parser] is at; two that differ are [MonitoringMark.OTHER]. Null: too long. */
    private fun marksOf(
        parser: XmlResourceParser,
        resources: Resources,
    ): MonitoringMark? {
        val marks = mutableSetOf<MonitoringMark>()
        repeat(MAX_EVENTS) {
            val event = parser.next()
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
