// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.lists

import java.io.IOException

/** Read access to the bundled snapshot (APK assets under `lists/`). */
interface AssetSource {
    /**
     * Returns the bytes of the snapshot file [name], or null if it does not exist.
     * Throws [IOException] if it is longer than [maxBytes] (without reading it all) or unreadable.
     */
    fun readListAsset(
        name: String,
        maxBytes: Int,
    ): ByteArray?
}
