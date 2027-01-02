// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException

/** What may start the protection after the phone is turned on. */
enum class BootEntry {
    /** Android told the app of the boot ([BootReceiver]). */
    BROADCAST,

    /** Android started the filter itself («VPN siempre activa»). */
    SYSTEM,

    /** The person opened the app. */
    APP,

    /** An update of the app, a 15-minute check, or a service that Android brought back. */
    OTHER,
}

/**
 * How long the other starts of a boot are waited for: Android's word to the app, before the card says that it did not
 * come ([BootCard]); another VPN that connects at the same time, before a check may take its place ([VpnTurn]).
 */
internal const val BOOT_WAIT_MS = 10 * 60_000L

/** What is kept of the last boot in which the app ran (one at a time), and two facts of all of them. */
data class BootRecord(
    /** `Settings.Global.BOOT_COUNT` of that boot; null: none yet. */
    val boot: Int? = null,
    /** What first tried to start the filter in it, and when, since the boot; null: nothing yet. */
    val first: BootEntry? = null,
    val firstMs: Long? = null,
    /** When Android told the app of it, first or later, since the boot; null: not yet. */
    val toldMs: Long? = null,
    /** The switches as they were at [first]; null: they could not be read then. */
    val filterOn: Boolean? = null,
    val filesOn: Boolean? = null,
    /** What runs from then on is not by itself: a start did not go well, or the person had a hand in it. */
    val failed: Boolean = false,
    /** The file watch started before [first] ([BootLog.watchStarts]). */
    val watchBefore: Boolean = false,
    /** The app had run in a boot before this one. */
    val seenBefore: Boolean = false,
    /** The filter has started by itself in some boot, and run. */
    val everByItself: Boolean = false,
    /** The person tapped «Entendido». */
    val understood: Boolean = false,
)

/**
 * Whether the protection starts by itself when the phone is turned on ([BootRecord]), for the card that says what to
 * do ([BootCard]): never why it did not, which cannot be known. The same hours tell a check whether another VPN may
 * still be connecting ([settled]). Without Android's count of boots ([ClockNow.boot]
 * negative) nothing is kept. The writes never throw (logged).
 */
class BootLog(
    private val store: DataStore<Preferences>,
    private val clock: () -> ClockNow,
    /** The filter's switch and the files module's, as stored. */
    private val switches: suspend () -> Pair<Boolean, Boolean>,
) {
    /** May throw: a record that cannot be read is unknown. */
    val record: Flow<BootRecord> = store.data.map(::read).distinctUntilChanged()

    /**
     * [entry] came in: the first of each boot is kept, and when Android's word came; neither is ever written again in
     * that boot, so no later process starts the count anew. The hours go first and alone: the switches may not be read
     * in time.
     */
    suspend fun entered(entry: BootEntry) {
        // Android's word is asked for twice at most, seconds apart: the second may read what the first could not.
        var fresh = entry == BootEntry.BROADCAST
        note("entry") { now ->
            change { r ->
                var next = r.of(now)
                if (next.first == null) {
                    fresh = true
                    next = next.copy(first = entry, firstMs = now.elapsedMs)
                }
                if (entry == BootEntry.BROADCAST && next.toldMs == null) next = next.copy(toldMs = now.elapsedMs)
                // If the filter ran before, that is already noted.
                if (entry == BootEntry.APP) next.copy(failed = true) else next
            }
        }
        if (fresh) noteSwitches(entry)
    }

    /** The record of the boot of [now]: this one, or a new one. */
    private fun BootRecord.of(now: ClockNow) =
        if (boot == now.boot) {
            this
        } else {
            BootRecord(
                boot = now.boot,
                seenBefore = boot != null,
                everByItself = everByItself,
                understood = understood,
            )
        }

    /**
     * The file watch starts with a change of the clock. It tries nothing of the filter, so it is no entry: it neither
     * starts the count of [settled] nor spoils a good start that comes after it.
     */
    suspend fun watchStarts() =
        note("watch start") { now ->
            change { r -> r.of(now).let { if (it.first == null) it.copy(watchBefore = true) else it } }
        }

    private suspend fun noteSwitches(entry: BootEntry) =
        note("switches") { now ->
            val (filter, files) = switches()
            change { r ->
                if (r.boot == now.boot && r.filterOn == null) {
                    r.copy(filterOn = filter || entry == BootEntry.SYSTEM, filesOn = files)
                } else {
                    r
                }
            }
        }

    /**
     * Whether [BOOT_WAIT_MS] have gone by since the later of the two hours of this boot: another VPN starts with the
     * same word from Android, which may come long after our first entry. Not known: no.
     */
    suspend fun settled(): Boolean =
        try {
            val r = record.first()
            val now = clock()
            val last = r.firstMs?.let { maxOf(it, r.toldMs ?: 0) }
            r.boot == now.boot && last != null && now.elapsedMs - last >= BOOT_WAIT_MS
        } catch (e: IOException) {
            safeLog("boot record unreadable", e)
            false
        }

    /** The filter runs: by itself if Android came first in this boot, with the switch on, and it went well. */
    suspend fun filterRuns() =
        note("filter running") { now ->
            change { r ->
                val alone = r.first == BootEntry.BROADCAST || r.first == BootEntry.SYSTEM
                val good = r.boot == now.boot && alone && r.filterOn == true && !r.failed
                if (good) r.copy(everByItself = true) else r
            }
        }

    /** The filter did not start, or stopped by an error, or the person did something that may start it. */
    suspend fun notByItself() = note("not by itself") { now -> change { r -> r.of(now).copy(failed = true) } }

    /** «Entendido». Throws if it cannot be written. */
    suspend fun understood() {
        store.edit { it[UNDERSTOOD] = true }
    }

    @Suppress("TooGenericExceptionCaught") // Whatever fails: this boot is not recorded, and nothing is said of it.
    private suspend fun note(
        what: String,
        write: suspend (ClockNow) -> Unit,
    ) {
        try {
            val now = clock()
            if (now.boot >= 0) write(now)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("boot record not written: $what", e)
        }
    }

    private suspend fun change(next: (BootRecord) -> BootRecord) {
        store.edit { prefs ->
            val before = read(prefs)
            val after = next(before)
            if (after != before) write(prefs, after)
        }
    }

    private companion object {
        val BOOT = intPreferencesKey("boot")
        val FIRST = stringPreferencesKey("first")
        val FIRST_MS = longPreferencesKey("first_ms")
        val TOLD_MS = longPreferencesKey("told_ms")
        val FILTER_ON = booleanPreferencesKey("filter_on")
        val FILES_ON = booleanPreferencesKey("files_on")
        val FAILED = booleanPreferencesKey("failed")
        val WATCH_BEFORE = booleanPreferencesKey("watch_before")
        val SEEN_BEFORE = booleanPreferencesKey("seen_before")
        val EVER_BY_ITSELF = booleanPreferencesKey("ever_by_itself")
        val UNDERSTOOD = booleanPreferencesKey("understood")

        fun read(prefs: Preferences) =
            BootRecord(
                boot = prefs[BOOT],
                first = BootEntry.entries.firstOrNull { it.name == prefs[FIRST] },
                firstMs = prefs[FIRST_MS],
                toldMs = prefs[TOLD_MS],
                filterOn = prefs[FILTER_ON],
                filesOn = prefs[FILES_ON],
                failed = prefs[FAILED] == true,
                watchBefore = prefs[WATCH_BEFORE] == true,
                seenBefore = prefs[SEEN_BEFORE] == true,
                everByItself = prefs[EVER_BY_ITSELF] == true,
                understood = prefs[UNDERSTOOD] == true,
            )

        fun write(
            prefs: MutablePreferences,
            r: BootRecord,
        ) {
            prefs.put(BOOT, r.boot)
            prefs.put(FIRST, r.first?.name)
            prefs.put(FIRST_MS, r.firstMs)
            prefs.put(TOLD_MS, r.toldMs)
            prefs.put(FILTER_ON, r.filterOn)
            prefs.put(FILES_ON, r.filesOn)
            prefs[FAILED] = r.failed
            prefs[WATCH_BEFORE] = r.watchBefore
            prefs[SEEN_BEFORE] = r.seenBefore
            prefs[EVER_BY_ITSELF] = r.everByItself
            prefs[UNDERSTOOD] = r.understood
        }

        private fun <T : Any> MutablePreferences.put(
            key: Preferences.Key<T>,
            value: T?,
        ) {
            if (value == null) remove(key) else this[key] = value
        }
    }
}

/** [record], and the clocks of now to judge it by. */
data class BootSeen(
    val record: BootRecord,
    val now: ClockNow,
)

/** What the home screen says of it, one at a time: the failure first, then what has not been seen yet. */
enum class BootCard {
    /** The filter runs, and was never seen to start by itself. «Entendido» ends it. */
    UNSEEN,

    /** In this boot the filter did not start until the app was opened. */
    FILTER_FAILED,

    /** The same of the file watch, with the filter's switch off. */
    WATCH_FAILED,
    ;

    companion object {
        /**
         * The card for what was [seen], with the filter and the watch as they run. [PrivateDnsServer] set: that goes
         * first, and is no failure of a start.
         */
        fun of(
            seen: BootSeen?,
            filterRuns: Boolean,
            watchRuns: Boolean,
            privateDns: Boolean,
        ): BootCard? {
            val known = seen?.takeIf { it.record.boot == it.now.boot } ?: return null
            val told = known.record.everByItself || known.record.understood
            return failure(known, filterRuns, watchRuns) ?: UNSEEN.takeIf { filterRuns && !privateDns && !told }
        }

        /**
         * A failure is one only if the switch was on, the app had run in an earlier boot, its opening came first and
         * the broadcast did not come in [BOOT_WAIT_MS] after it, whenever that was (a late one withdraws it); of the
         * watch, only if nothing had started it before.
         */
        private fun failure(
            seen: BootSeen,
            filterRuns: Boolean,
            watchRuns: Boolean,
        ): BootCard? {
            val (record, now) = seen
            val waited = record.firstMs?.let { now.elapsedMs - it >= BOOT_WAIT_MS } == true
            val failed = record.seenBefore && record.first == BootEntry.APP && record.toldMs == null && waited
            val watchOnly = record.filterOn == false && record.filesOn == true
            return when {
                failed && record.filterOn == true && filterRuns -> FILTER_FAILED
                failed && watchOnly && !record.watchBefore && watchRuns -> WATCH_FAILED
                else -> null
            }
        }
    }
}
