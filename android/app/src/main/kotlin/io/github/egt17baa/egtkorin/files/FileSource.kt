// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import java.io.File

/**
 * Where a file to scan or to quarantine comes from: a [Path] EgtKorin found by itself (watching, periodic or full
 * scan), or a document the user [Picked] or shared, which has no folder EgtKorin knows (spec Plan 5b §5.8).
 */
sealed interface FileSource {
    data class Path(
        val file: File,
    ) : FileSource

    data class Picked(
        val uri: Uri,
    ) : FileSource
}
