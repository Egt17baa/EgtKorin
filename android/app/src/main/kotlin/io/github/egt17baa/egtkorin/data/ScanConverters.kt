// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.TypeConverter
import io.github.egt17baa.egtkorin.filter.safeLog
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Room converters: the lists of an [AppScanResultEntity] are stored as JSON text (`org.json`, part of Android). Reading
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
