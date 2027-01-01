// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.ContentResolver
import java.io.File

// For the tests that need one of these alone, with a door of its own. In the app there is one door, which knows every
// write and delete still inside a provider: AppGraph gives the same one to all of them.

fun AndroidDocumentCalls(r: ContentResolver): AndroidDocumentCalls = AndroidDocumentCalls(ForeignProviders(r))

fun AndroidQuarantineFs(r: ContentResolver): AndroidQuarantineFs {
    val doors = ForeignProviders(r)
    return AndroidQuarantineFs(doors, own = File("own"))
}

fun ProviderGate(
    resolver: ContentResolver,
    cacheDir: File,
): ProviderGate = ProviderGate(ForeignProviders(resolver), cacheDir)
