// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
