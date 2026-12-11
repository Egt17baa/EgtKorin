// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson

/**
 * The data of a top-level APK in a file's analysis (docs/formats.md, «Respuesta del analizador», `apk`). [packageName]
 * is null when it was not read; [launcher] is null when it is **unknown** (never «hidden» nor «shown»), and the
 * reply then has `launcher_unknown` or `manifest` in its issues.
 */
data class ParsedApk(
    val packageName: String?,
    val permissions: List<String>,
    val accessibilityService: Boolean,
    val notificationListener: Boolean,
    val deviceAdmin: Boolean,
    val launcher: Boolean?,
    val trackers: List<String>,
)

/**
 * The isolated analyzer's `file` reply, once validated by `nativeParseAnalysis(…, "file")` and read strictly here.
 * [findings]: a path `""` (the file itself) is a null [FileFinding.path] [N5]. [entries]: (inner path, lowercase hex
 * SHA-256) of each entry read whole. [apk]: only with [format] `apk`. [issues]: why the analysis is incomplete; empty
 * means complete.
 */
data class ParsedAnalysis(
    val format: String,
    val findings: List<FileFinding>,
    val entries: List<Pair<String, String>>,
    val apk: ParsedApk?,
    val issues: List<String>,
)

/**
 * Strict reader of the canonical JSON `nativeParseAnalysis(…, "file")` returns: exact fields, exact types, and the
 * code tables of [AnalyzerCodes] (a code only the app adds, such as `apk_high_risk` or `analyzer_died`, can never come
 * in a reply). Anything else is a [JsonException]: the reply then counts as invalid, never as a clean result.
 */
internal object FileReplyJson {
    private val ROOT_KEYS = setOf("v", "kind", "analyzer", "format", "findings", "entries", "apk", "issues")
    private val FINDING_KEYS = setOf("code", "path")
    private val ENTRY_KEYS = setOf("path", "sha256")
    private val APK_KEYS =
        setOf(
            "package",
            "permissions",
            "accessibility_service",
            "notification_listener",
            "device_admin",
            "launcher",
            "trackers",
        )
    private val FORMATS =
        setOf("zip", "apk", "officeopenxml", "pdf", "elf", "pe", "rar", "sevenzip", "gzip", "tar", "ole2", "other")
    private val SHA256_HEX = Regex("[0-9a-f]{64}")
    private const val APP_FINDING = "apk_high_risk"
    private const val APK_FORMAT = "apk"
    private val UNKNOWN_LAUNCHER_ISSUES = setOf("launcher_unknown", "manifest")

    fun read(json: String): ParsedAnalysis {
        val root = obj(MiniJson.parse(json), ROOT_KEYS, "reply")
        ensure(root["kind"] == "file", "kind")
        val format = root["format"] as? String ?: throw JsonException("format")
        ensure(format in FORMATS, "format")
        val findings = list(root["findings"], "findings").map(::finding)
        val entries = list(root["entries"], "entries").map(::entry)
        val apk = root["apk"]?.let(::apk)
        val issues = strings(root["issues"], "issues")
        ensure(issues.all { it in AnalyzerCodes.ISSUES && it !in AnalyzerCodes.APP_QUEUE }, "issue code")
        ensure(issues.toSet().size == issues.size, "duplicate issue")
        // The engine checks these too; a reply whose facts disagree is never read as complete.
        ensure((apk != null) == (format == APK_FORMAT), "apk without its format")
        ensure(apk?.launcher != null || apk == null || issues.any { it in UNKNOWN_LAUNCHER_ISSUES }, "launcher")
        return ParsedAnalysis(format, findings, entries, apk, issues)
    }

    private fun finding(value: Any?): FileFinding {
        val map = obj(value, FINDING_KEYS, "finding")
        val code = map["code"] as? String ?: throw JsonException("finding code")
        ensure(code in AnalyzerCodes.FINDINGS && code != APP_FINDING, "finding code")
        val path = map["path"] as? String ?: throw JsonException("finding path")
        return FileFinding(code, path.ifEmpty { null })
    }

    private fun entry(value: Any?): Pair<String, String> {
        val map = obj(value, ENTRY_KEYS, "entry")
        val path = map["path"] as? String ?: throw JsonException("entry path")
        val sha = map["sha256"] as? String ?: throw JsonException("entry hash")
        ensure(SHA256_HEX.matches(sha), "entry hash")
        return path to sha
    }

    private fun apk(value: Any): ParsedApk {
        val map = obj(value, APK_KEYS, "apk")
        val pkg = map["package"]
        ensure(pkg == null || pkg is String, "package")
        val launcher = map["launcher"]
        ensure(launcher == null || launcher is Boolean, "launcher")
        return ParsedApk(
            packageName = pkg as String?,
            permissions = strings(map["permissions"], "permissions"),
            accessibilityService = bool(map["accessibility_service"], "accessibility_service"),
            notificationListener = bool(map["notification_listener"], "notification_listener"),
            deviceAdmin = bool(map["device_admin"], "device_admin"),
            launcher = launcher as Boolean?,
            trackers = strings(map["trackers"], "trackers"),
        )
    }

    private fun obj(
        value: Any?,
        keys: Set<String>,
        what: String,
    ): Map<*, *> {
        ensure(value is Map<*, *> && value.keys == keys, "$what fields")
        return value as Map<*, *>
    }

    private fun list(
        value: Any?,
        what: String,
    ): List<*> = value as? List<*> ?: throw JsonException(what)

    private fun strings(
        value: Any?,
        what: String,
    ): List<String> = list(value, what).map { it as? String ?: throw JsonException(what) }

    private fun bool(
        value: Any?,
        what: String,
    ): Boolean = value as? Boolean ?: throw JsonException(what)

    private fun ensure(
        ok: Boolean,
        what: String,
    ) {
        if (!ok) throw JsonException(what)
    }
}
