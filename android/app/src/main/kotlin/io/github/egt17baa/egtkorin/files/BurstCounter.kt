// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * The process's count of inotify events delivered back to back (audit C-5, director decisions-7 §26.4, §30.4, §33.1.2):
 * the system's queue overflow reaches no watch, so it is seen as its reader drains the full queue. Every `FileObserver`
 * of the process feeds this one counter ([process]; the observer is made in one place, [FileWatcher.androidObserver],
 * pinned by `scripts/check_one_file_observer.py`), because «one after the other» is a fact of the one descriptor.
 */
class BurstCounter {
    private var lastNs = Long.MIN_VALUE
    private var run = 0

    /** The last event delivered: its folder (its watch descriptor), mask and name. */
    private var last: Triple<String, Int, String?>? = null

    /**
     * An event [mask] on [name] in [folder], delivered at [nowNs]: true when it completes a burst ([BURST_EVENTS]
     * events back to back, each within [BURST_GAP_NS] of the one before; again at every further [BURST_EVENTS]).
     *
     * Reading (c) (decisions-7 §29, §33.1.2): the kernel merges an event identical to the **last unread** one in its
     * queue (`fs/notify/inotify/inotify_fsnotify.c` `inotify_merge`, after the overflow test of
     * `fs/notify/notification.c` `fsnotify_insert_event`). So an event identical to the one delivered just before it
     * (same folder, mask and name) proves the queue was empty when it was queued: a drained full queue never holds
     * such a twin, and it is not counted. It still continues the run (its time is the last). O(1), no I/O.
     */
    @Synchronized
    fun heard(
        folder: String,
        mask: Int,
        name: String?,
        nowNs: Long,
    ): Boolean {
        val gap = nowNs - lastNs
        if (lastNs == Long.MIN_VALUE || gap < 0 || gap > BURST_GAP_NS) run = 0
        lastNs = nowNs
        val event = Triple(folder, mask, name)
        val twin = event == last
        last = event
        return !twin && ++run % BURST_EVENTS == 0
    }

    companion object {
        /** The process's one counter (§30.4). */
        val process = BurstCounter()

        /**
         * Events delivered back to back that make a burst: a quarter of the lowest `max_queued_events` seen (Android's
         * default 16 384), so a full queue drained is always seen.
         */
        const val BURST_EVENTS = 4_096

        /** The longest gap between two events of one run: 100 ms (§26.4). */
        const val BURST_GAP_NS = 100_000_000L
    }
}
