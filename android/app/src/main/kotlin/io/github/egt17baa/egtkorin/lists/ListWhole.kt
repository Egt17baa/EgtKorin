// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

/** Whether an installed list came out whole, as the signed manifest of its generation says ([wholeness]). */
enum class ListWhole {
    WHOLE,

    /** It came out with considerably less than usual: it may miss something that another version has. */
    INCOMPLETE,

    /** Nobody knows (yet): never read as [WHOLE]. */
    NOT_KNOWN,
}

/** Whether the list of [kind] installed now came out whole. With nothing installed it is not known either. */
fun ActiveLists?.wholeness(kind: String): ListWhole {
    val incomplete = this?.incomplete ?: return ListWhole.NOT_KNOWN
    return if (kind in incomplete) ListWhole.INCOMPLETE else ListWhole.WHOLE
}
