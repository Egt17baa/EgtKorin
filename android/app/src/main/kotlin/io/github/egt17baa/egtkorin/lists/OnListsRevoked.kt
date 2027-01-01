// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import java.io.IOException

/**
 * Told when the installed lists are about to be dropped because no key of now signed them, before anything is deleted:
 * what was compared with them must be forgotten by then. If it throws [IOException] nothing is dropped, the lists stay
 * out of use ([trusted]) and the next run tells it again; so it may be told twice of the same lists.
 */
fun interface OnListsRevoked {
    /** [generatedAtUnix]: the date of those lists; null if it is not known (their pointer could not be read). */
    fun onListsRevoked(generatedAtUnix: Long?)
}

/**
 * The active lists, if they were verified with exactly [publicKeys]: their pointer says so, or [revalidate] saw it in
 * this process and could not write it ([ListsStore.vouched]; then without a kept copy that did not verify). Null if
 * not, until [revalidate] settles it. So lists of a key that is revoked count for no scan nor check from the start of
 * the version that revokes it.
 */
fun ListsStore.trusted(publicKeys: List<String> = ListsKeys.PUBLIC_KEYS_HEX): ActiveLists? {
    // The keys first: a switch between the two reads can only give lists of a later, verified generation.
    val keys =
        try {
            verifiedWithKeys()
        } catch (_: IOException) {
            null
        }
    val now = ListsKeys.fingerprint(publicKeys)
    if (keys == now) return active()
    val seen = vouched?.takeIf { it.keys == now }
    return active()?.takeIf { seen != null && it.directory() == seen.generation }?.let { lists ->
        val kept = seen?.kept.orEmpty()
        lists.copy(kept = lists.kept.filterKeys { it in kept }, keptAt = lists.keptAt.filterKeys { it in kept })
    }
}

/**
 * Whether the list of [listAt] is older than the one a mark (known malware, or a match with the stalkerware list) is
 * of, [markedAt]: then that the list does not have it takes nothing back. After a change of keys the phone may go back
 * to an older list; what a newer one marked waits for one that is not older ([OnListsRevoked]). False if either is not
 * known.
 */
fun takesNoMarkBack(
    listAt: Long?,
    markedAt: Long?,
): Boolean = listAt != null && markedAt != null && listAt < markedAt
