// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.TypeConverter
import org.json.JSONArray
import org.json.JSONObject

/** Room converters: the lists of an [AppScanResultEntity] are stored as JSON text (`org.json`, part of Android). */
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
    fun jsonToFiles(json: String): List<ScannedFile> {
        val array = JSONArray(json)
        return List(array.length()) { i ->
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
    fun jsonToStrings(json: String): List<String> {
        val array = JSONArray(json)
        return List(array.length()) { array.getString(it) }
    }

    private fun JSONObject.optNullable(key: String): String? = if (isNull(key)) null else getString(key)
}
