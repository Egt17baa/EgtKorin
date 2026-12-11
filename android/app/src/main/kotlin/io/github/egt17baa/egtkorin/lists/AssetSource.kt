// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
