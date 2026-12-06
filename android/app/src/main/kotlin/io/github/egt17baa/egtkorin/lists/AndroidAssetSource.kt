// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import android.content.res.AssetManager
import java.io.FileNotFoundException

/** [AssetSource] over the APK: `assets/lists/<name>`. */
class AndroidAssetSource(
    private val assets: AssetManager,
) : AssetSource {
    override fun readListAsset(
        name: String,
        maxBytes: Int,
    ): ByteArray? =
        try {
            assets.open("$DIR/$name").use { readBounded(it, maxBytes) }
        } catch (_: FileNotFoundException) {
            null
        }

    private companion object {
        const val DIR = "lists"
    }
}
