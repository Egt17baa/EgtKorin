// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Rereview m-3 (director decisions-7 §26): a name the platform cannot turn into a path (here an unpaired surrogate,
 * which the file-name charset cannot encode) is UNKNOWN, never a crash of the walk that asked and never GONE.
 */
class FileStampsEntryTest {
    @get:Rule val tmp = TemporaryFolder()

    @Test fun a_name_that_cannot_become_a_path_is_unknown() {
        assertEquals(EntryType.UNKNOWN, FileStamps.entry(File(tmp.root, "x\uD800.apk")))
    }

    @Test fun a_name_that_is_not_there_is_still_gone() {
        assertEquals(EntryType.GONE, FileStamps.entry(File(tmp.root, "none.apk")))
    }
}
