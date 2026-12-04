// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import android.content.res.AssetManager
import android.content.res.Resources
import io.github.egt17baa.egtkorin.R
import java.io.FileNotFoundException

/** [AssetSource] over the APK: `assets/lists/<name>` and the `raw/lists_pub` resource. */
class AndroidAssetSource(
    private val assets: AssetManager,
    private val resources: Resources,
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

    override fun readPublicKeyHex(): String? =
        try {
            resources
                .openRawResource(R.raw.lists_pub)
                .use { readBounded(it, MAX_KEY_BYTES) }
                .decodeToString()
                .trim()
        } catch (_: Resources.NotFoundException) {
            null
        }

    private companion object {
        const val DIR = "lists"
        const val MAX_KEY_BYTES = 256
    }
}
