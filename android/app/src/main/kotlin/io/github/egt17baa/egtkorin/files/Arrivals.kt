// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import java.io.File

/**
 * Director decisions-7 §40.1 (R-108, the twin): one name can stand for two entries (on Android 14 and 15 a name that
 * is not UTF-8 is listed, and its events are named, as a valid name another file may have), and an event on that name
 * cannot say which one. So, by what the watch heard ([LookGate.event] tells it, nothing is looked up):
 * - **an arrival one file cannot explain is a loss** ([heard] answers true; the watch asks for a recovery, whose
 *   listing shows the duplicate): a `CREATE` on a name that already has a file by what was heard (created, written,
 *   closed or moved in, no `DELETE` or `MOVED_FROM` since); and a `CREATE` or `MOVED_TO` whose first look finds the
 *   file the stored row already describes, same device and inode, no end heard before it ([firstLook]; the queue
 *   compares). A rename over a file (another inode) is no loss;
 * - **a name counted unread or duplicate by a listing is doubtful** ([doubt]) **and is settled only by a listing of its
 *   folder** that started after the doubt ([settle]: one entry that opens; [listed]: none). No event settles it, not a
 *   look that opens (it may be the twin), not a `DELETE` or `MOVED_FROM` (it may be the twin that went); any event on
 *   it is a loss, and a listing that has it and does not look it up counts it unread again. This narrows §38.2's
 *   «gone on a heard `DELETE` or `MOVED_FROM`» to names that are not doubtful.
 *
 * Each set keeps at most [LookGate.MAX_NAMES] names, the oldest forgotten first: a forgotten doubt is counted again by
 * the next listing that has the name; a forgotten arrival is no longer judged at the event (its stored row still is).
 * Declared limit, by its effect (R-108, RT-L5; decisions-7 §41.2 m-3): on Android 14 and 15, an app that makes on
 * purpose two entries whose name the system hands over as one can keep «Tiempo real» shown for up to 15 minutes (the
 * next listing) while one of them is unread; no file is reported clean by it. Known shapes: the unreadable file renamed
 * in with its twin replaced in the same instant; the unreadable file made by a `CREATE` on a name with no file heard
 * and a twin with another inode renamed in inside the debounce; a twin nobody heard arrive that has no row yet; a heard
 * name fallen out of the [LookGate.MAX_NAMES] kept with no row. A listing does not mark names here (not adopted: it
 * would push heard names out of the names kept); reading names by bytes (Plan 6 gate) ends the class.
 */
class Arrivals(
    private val elapsedMs: () -> Long,
) {
    private val lock = Any()

    /** The names with a file by what was heard (created, written, closed or moved in), no end heard since. */
    private val present = LinkedHashSet<String>()

    /**
     * The names whose `CREATE` or `MOVED_TO` waits for its first look, each with whether an end (`DELETE` or
     * `MOVED_FROM`) was heard on the name before it (then a reused inode is no contradiction).
     */
    private val arrived = LinkedHashMap<String, Boolean>()

    /** The names an end was heard on, with no arrival since. */
    private val ends = LinkedHashSet<String>()

    /** The names a listing counted unread or duplicate, with when (by [elapsedMs]); settled only by a listing. */
    private val doubtful = LinkedHashMap<String, Long>()

    /**
     * An event on [path] ([seen]). True when one file cannot explain it: a `CREATE` on a name that already has a
     * file, or any event on a doubtful name. Nothing is looked up.
     */
    fun heard(
        path: String,
        seen: LookGate.Seen,
    ): Boolean {
        val unexplained =
            synchronized(lock) {
                val twin = seen == LookGate.Seen.CREATED && path in present
                when (seen) {
                    LookGate.Seen.CREATED, LookGate.Seen.MOVED_IN -> {
                        val endBefore = ends.remove(path)
                        add(present, path)
                        arrived.remove(path)
                        arrived[path] = endBefore
                        if (arrived.size > LookGate.MAX_NAMES) arrived.remove(arrived.keys.first())
                    }

                    LookGate.Seen.MODIFIED, LookGate.Seen.CLOSED -> {
                        if (path !in present) add(present, path)
                    }

                    LookGate.Seen.ENDED -> {
                        present.remove(path)
                        arrived.remove(path)
                        add(ends, path)
                    }

                    LookGate.Seen.OTHER -> {
                        Unit
                    }
                }
                twin || path in doubtful
            }
        if (unexplained && TestHooks.TRACING) TestHooks.trace("rt8 arrival unexplained seen=$seen path=$path")
        return unexplained
    }

    /**
     * The queue's first look at [path] since its arrival: true when a `CREATE` or `MOVED_TO` waited for it with no end
     * heard before it (then finding the stored row's own file is a contradiction). The mark is used up, as an end
     * heard before it is.
     */
    fun firstLook(path: String): Boolean =
        synchronized(lock) {
            ends.remove(path)
            arrived.remove(path) == false
        }

    /** A listing counted [path] unread or duplicate (§38.2): doubtful until a listing settles it. */
    fun doubt(path: String) {
        synchronized(lock) {
            doubtful.remove(path)
            doubtful[path] = elapsedMs()
            if (doubtful.size > LookGate.MAX_NAMES) doubtful.remove(doubtful.keys.first())
        }
    }

    /**
     * A listing of its folder that started at [listedAtMs] (by [elapsedMs], taken before the folder was read) found
     * [path] once, and it opened: no longer doubtful, if it was doubted before that listing started (a listing made
     * before the doubt may not have had the other entry).
     */
    fun settle(
        path: String,
        listedAtMs: Long,
    ) {
        val was =
            synchronized(lock) {
                val at = doubtful[path]
                (at != null && older(at, listedAtMs)).also { if (it) doubtful.remove(path) }
            }
        if (was && TestHooks.TRACING) TestHooks.trace("rt8 arrival settled path=$path")
    }

    /** Whether [path] is doubtful (a listing counted it unread or duplicate and none settled it since). */
    fun doubtful(path: String): Boolean = synchronized(lock) { path in doubtful }

    /**
     * A listing of [folder] that started at [sinceMs] found only [names]: a doubtful name directly in it, doubted
     * before that listing started and not in it, is settled (none there).
     */
    fun listed(
        folder: File,
        names: Set<String>,
        sinceMs: Long,
    ) {
        val prefix = folder.path.trimEnd('/') + "/"
        synchronized(lock) {
            doubtful.entries.removeAll { (p, at) ->
                older(at, sinceMs) &&
                    p.startsWith(prefix) &&
                    p.indexOf('/', prefix.length) < 0 &&
                    p.substring(prefix.length) !in names
            }
        }
    }

    private fun add(
        set: LinkedHashSet<String>,
        path: String,
    ) {
        set.remove(path)
        set.add(path)
        if (set.size > LookGate.MAX_NAMES) set.remove(set.first())
    }

    // Whether a doubt raised at [at] is older than a listing that started at [listedAtMs]: strictly, so a listing of
    // the same instant (it may have been read before the other entry came) settles nothing.
    private fun older(
        at: Long,
        listedAtMs: Long,
    ): Boolean = at < listedAtMs
}
