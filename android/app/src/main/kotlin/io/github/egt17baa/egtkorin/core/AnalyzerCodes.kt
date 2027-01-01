// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

/**
 * The app's copy of the code tables of docs/formats.md («Códigos de `issues`» and «Códigos de hallazgos»), whole and in
 * their order [S16]: what the analyzer may answer, what `nativeHashFd` adds and what the app's queue adds. Every code
 * here has a text (`files_issue_<code>`, `files_finding_<code>`); `AnalyzerCodesTest` compares this with the file and
 * `FileStringsTest` asks for the texts, so a new code fails until both exist. The engine validates the codes of a
 * reply ([KorinNativeApi.nativeParseAnalysis]); the app never invents another.
 */
object AnalyzerCodes {
    /** An APK of high risk, by the app's own scorer. */
    const val APK_HIGH_RISK = "apk_high_risk"

    /** The file, or one inside it, is in the stalkerware list: a risk pointed out, for which nothing is ever moved. */
    const val STALKERWARE_LIST_MATCH = "stalkerware_list_match"

    /** Why a file's analysis is incomplete: the whole table, in its order. */
    val ISSUES: Set<String> =
        linkedSetOf(
            "structure_too_large",
            "hash_only_format",
            "depth",
            "entries",
            "total",
            "entry_size",
            "ratio",
            "directory",
            "zip64_locator",
            "unicode_path",
            "duplicate_names",
            "name_too_long",
            "dex_invalid",
            "dex_too_large",
            "manifest",
            "launcher_unknown",
            "unreadable",
            "time_limit",
            "findings_cap",
            "result_limit",
            "too_large",
            "analyzer_died",
            "analyzer_timeout",
            "analyzer_unavailable",
            "invalid_reply",
            "no_hash_list",
            "engine_unavailable",
            "size_unconfirmed",
            "read_empty",
            "large_waiting",
            "large_not_compared",
            "large_media_hash_only",
            "changed",
            "analyzer_killed_retry",
            "analyzer_killed",
        )

    /** What the rules found: the analyzer's codes, then `apk_high_risk`, which the app adds from `RiskScorer`. */
    val FINDINGS: Set<String> =
        linkedSetOf(
            "office_macro",
            "embedded_apk",
            "embedded_executable",
            "pdf_javascript",
            "double_extension",
            "misleading_name",
            APK_HIGH_RISK,
            STALKERWARE_LIST_MATCH,
        )

    /** The [FINDINGS] that only the app adds: a reply that brings one is refused. */
    val APP_FINDINGS: Set<String> = setOf(APK_HIGH_RISK, STALKERWARE_LIST_MATCH)

    /** The [ISSUES] that never come in a reply: the hash step's (`nativeHashFd`) and the app queue's. */
    val APP_QUEUE: Set<String> =
        linkedSetOf(
            "too_large",
            "analyzer_died",
            "analyzer_timeout",
            "analyzer_unavailable",
            "invalid_reply",
            "no_hash_list",
            "engine_unavailable",
            "size_unconfirmed",
            "read_empty",
            "large_waiting",
            "large_not_compared",
            "large_media_hash_only",
            "changed",
            "analyzer_killed_retry",
            "analyzer_killed",
        )
}
