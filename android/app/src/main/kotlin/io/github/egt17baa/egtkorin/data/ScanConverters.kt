// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.TypeConverter
import io.github.egt17baa.egtkorin.safeLog
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Room converters: the lists of an [AppScanResultEntity], a [FileScanResultEntity] and a [QuarantineEntity] are stored
 * as JSON text (`org.json`, part of Android). Reading
 * never throws: a cell that does not decode is an empty list, so one corrupt row cannot break every query. The app
 * scanner treats a valid row with no files as never scanned and scans it again.
 */
class ScanConverters {
    @TypeConverter
    fun filesToJson(files: List<ScannedFile>): String =
        JSONArray()
            .also { array ->
                for (f in files) {
                    array.put(
                        JSONObject()
                            .put("name", f.name)
                            .put("sha256", f.sha256 ?: JSONObject.NULL)
                            .put("known", f.known)
                            .put("issue", f.issue ?: JSONObject.NULL),
                    )
                }
            }.toString()

    @TypeConverter
    fun jsonToFiles(json: String): List<ScannedFile> =
        decoded {
            val array = JSONArray(json)
            List(array.length()) { i ->
                val o = array.getJSONObject(i)
                ScannedFile(
                    name = o.getString("name"),
                    sha256 = o.optNullable("sha256"),
                    known = o.getBoolean("known"),
                    issue = o.optNullable("issue"),
                )
            }
        }

    @TypeConverter
    fun findingsToJson(findings: List<FileFinding>): String =
        JSONArray()
            .also { array ->
                for (f in findings) {
                    array.put(JSONObject().put("code", f.code).put("path", f.path ?: JSONObject.NULL))
                }
            }.toString()

    @TypeConverter
    fun jsonToFindings(json: String): List<FileFinding> =
        decoded {
            val array = JSONArray(json)
            List(array.length()) { i ->
                val o = array.getJSONObject(i)
                FileFinding(code = o.getString("code"), path = o.optNullable("path"))
            }
        }

    @TypeConverter
    fun stringsToJson(values: List<String>): String = JSONArray(values).toString()

    @TypeConverter
    fun jsonToStrings(json: String): List<String> =
        decoded {
            val array = JSONArray(json)
            List(array.length()) { array.getString(it) }
        }

    private fun JSONObject.optNullable(key: String): String? = if (isNull(key)) null else getString(key)

    private inline fun <T> decoded(block: () -> List<T>): List<T> =
        try {
            block()
        } catch (e: JSONException) {
            safeLog("scan results: unreadable JSON cell read as empty", e)
            emptyList()
        }
}
