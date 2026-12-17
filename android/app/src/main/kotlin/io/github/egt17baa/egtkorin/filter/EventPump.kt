// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.data.BLOCK_EVENT_RETENTION_MS
import io.github.egt17baa.egtkorin.data.BlockEventDao
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.lists.JsonException
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.text.DisplayText
import kotlinx.coroutines.CancellationException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.UnknownHostException

/** Finds the app (UID) that sent a DNS query: `ConnectivityManager.getConnectionOwnerUid`. */
fun interface UidLookup {
    /** The owner's UID, or null if unknown. */
    fun ownerUid(
        src: InetSocketAddress,
        dst: InetSocketAddress,
    ): Int?
}

/**
 * Best-effort attribution of an event to an app («app desconocida» when the owner is unknown).
 * Labels are cached per UID (at most [MAX_LABELS], least recently used dropped first): a burst of events
 * from one app costs one package lookup, not one per event. The owner UID itself is looked up per query.
 */
class Attribution(
    private val lookup: UidLookup,
    private val label: (Int) -> String?,
) {
    private val labels =
        object : LinkedHashMap<Int, String?>(MAX_LABELS, LOAD_FACTOR, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, String?>?) = size > MAX_LABELS
        }

    /** UID and label of the app behind the query from [src] to [dst]; (null, null) when unknown. */
    fun of(
        src: String,
        dst: String,
    ): Pair<Int?, String?> {
        val from = parseEndpoint(src)
        val to = parseEndpoint(dst)
        val uid = if (from != null && to != null) lookup.ownerUid(from, to) else null
        return uid to uid?.let(::labelOf)
    }

    /** Drops every cached label: an app installed, updated or removed may now have another one (or none). */
    fun forgetLabels() {
        labels.clear()
    }

    /** The app's label, cleaned ([DisplayText.label], general audit A-I4): it is text the app's author chose. */
    private fun labelOf(uid: Int): String? {
        if (labels.containsKey(uid)) return labels[uid]
        return DisplayText.label(label(uid)).also { labels[uid] = it }
    }

    private companion object {
        const val MAX_LABELS = 64
        const val LOAD_FACTOR = 0.75f
    }
}

/** Shows a danger alert for a blocked phishing or malware domain. */
fun interface DangerNotifier {
    fun danger(
        domain: String,
        category: FilterCategory,
        appLabel: String?,
    )
}

/**
 * Collects block events from the native filter about once a second (spec Plan 4 §6.3): at most
 * [MAX_EVENTS] per poll, stored in one Room batch, danger alerts through [gate], and a purge of events
 * older than 7 days once a day. Every failure is logged and contained: the pump never stops the filter.
 *
 * A flood is bounded (general audit A-I5): the owner of a query is looked up once per distinct sender in a poll, at
 * most [MAX_LOOKUPS] times; the same domain, category and app is stored at most once every [COALESCE_MS]; at most
 * [MAX_ROWS_PER_MINUTE] ads and tracker rows are stored a minute (a danger row is never dropped by it); and the table
 * is cut to [MAX_ROWS] after each batch. Only the log is bounded so: every danger still goes to [gate].
 */
class EventPump(
    private val native: KorinNativeApi,
    private val dao: BlockEventDao,
    private val attribution: Attribution,
    private val gate: DangerAlertGate,
    private val notifier: DangerNotifier,
) {
    private var lastPurgeMs = Long.MIN_VALUE

    /** When each (domain, category, app) was last stored: at most [MAX_COALESCED] remembered, oldest dropped. */
    private val lastStored =
        object : LinkedHashMap<StoredKey, Long>(MAX_COALESCED, LOAD_FACTOR, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<StoredKey, Long>?) = size > MAX_COALESCED
        }
    private var minuteStartMs = Long.MIN_VALUE
    private var rowsThisMinute = 0

    /**
     * A package was installed, updated or removed: the next event of each UID looks its label up again. Call it on
     * the thread that calls [pump] (the cache is not thread-safe).
     */
    fun forgetLabels() {
        attribution.forgetLabels()
    }

    /** Takes the pending events of filter [handle] (0: none running), stores them and raises alerts. */
    suspend fun pump(
        handle: Long,
        nowMs: Long,
    ) {
        contained("purge") { purgeIfDue(nowMs) }
        if (handle == 0L) return
        val events = contained("poll") { parse(native.nativeFilterPollEvents(handle, MAX_EVENTS)) }.orEmpty()
        if (events.isEmpty()) return
        val owners = HashMap<Pair<String, String>, Pair<Int?, String?>>()
        val attributed = events.map { e -> e to ownerOf(e, owners) }
        val entities = attributed.filter { (e, who) -> stores(e, who.first, nowMs) }.map { (e, who) -> e.toEntity(who) }
        if (entities.isNotEmpty()) {
            contained("store") { dao.insertAll(entities) }
            contained("trim") { dao.trimTo(MAX_ROWS) }
        }
        // Only phishing and malware are dangers; ads and trackers are blocked silently. Never bounded by the log.
        for ((e, who) in attributed.filter { (e, _) -> e.category in DANGERS }) {
            if (!gate.shouldNotify(e.domain, nowMs)) continue
            contained("alert") { notifier.danger(e.domain, e.category, who.second) }
        }
    }

    /** The owner of [e]: one lookup per distinct sender in a poll ([owners]), at most [MAX_LOOKUPS]; then unknown. */
    private fun ownerOf(
        e: Event,
        owners: MutableMap<Pair<String, String>, Pair<Int?, String?>>,
    ): Pair<Int?, String?> {
        val key = e.src to e.dst
        val known = owners[key]
        return when {
            known != null -> known
            owners.size >= MAX_LOOKUPS -> null to null
            else -> lookUp(e).also { owners[key] = it }
        }
    }

    private fun lookUp(e: Event): Pair<Int?, String?> {
        val who = contained("attribution") { attribution.of(e.src, e.dst) }
        return who ?: (null to null)
    }

    /**
     * Whether [e] is stored: not a repeat within [COALESCE_MS], and within this minute's [MAX_ROWS_PER_MINUTE] unless
     * it is a danger (phishing, malware), which the budget never drops; [MAX_ROWS] still bounds the table.
     */
    private fun stores(
        e: Event,
        uid: Int?,
        nowMs: Long,
    ): Boolean {
        val key = StoredKey(e.domain, e.category, uid)
        val last = lastStored[key]
        if (minuteStartMs == Long.MIN_VALUE || nowMs - minuteStartMs !in 0 until MINUTE_MS) {
            minuteStartMs = nowMs
            rowsThisMinute = 0
        }
        val repeat = last != null && nowMs - last in 0 until COALESCE_MS
        // A phishing or malware block is never dropped by the budget (review andc M1): an ads flood cannot hide it.
        val stored = !repeat && (e.category in DANGERS || rowsThisMinute < MAX_ROWS_PER_MINUTE)
        if (stored) {
            rowsThisMinute++
            lastStored[key] = nowMs
        }
        return stored
    }

    private data class StoredKey(
        val domain: String,
        val category: FilterCategory,
        val uid: Int?,
    )

    private suspend fun purgeIfDue(nowMs: Long) {
        if (lastPurgeMs != Long.MIN_VALUE && nowMs - lastPurgeMs in 0 until PURGE_EVERY_MS) return
        lastPurgeMs = nowMs
        dao.deleteOlderThan(nowMs - BLOCK_EVENT_RETENTION_MS)
    }

    private class Event(
        val timeMs: Long,
        val domain: String,
        val category: FilterCategory,
        val src: String,
        val dst: String,
    )

    private fun Event.toEntity(who: Pair<Int?, String?>) =
        BlockEventEntity(
            timeMs = timeMs,
            domain = domain,
            category = category,
            appUid = who.first,
            appLabel = who.second,
        )

    /** `{"dropped":n,"events":[{t,domain,category,src,dst}]}`; a malformed event is skipped. */
    private fun parse(json: String): List<Event> {
        val root = MiniJson.parse(json) as? Map<*, *> ?: throw JsonException("events: not an object")
        val list = root["events"] as? List<*> ?: throw JsonException("events: no array")
        return list.take(MAX_EVENTS).mapNotNull(::event)
    }

    private fun event(raw: Any?): Event? {
        val m = raw as? Map<*, *> ?: return null
        val kind = m["category"] as? String
        val category = FilterCategory.entries.firstOrNull { EngineConfig.kindOf(it) == kind }
        val time = m["t"] as? Long
        val domain = m["domain"] as? String
        return if (category != null && time != null && domain != null) {
            Event(time, domain, category, m["src"] as? String ?: "", m["dst"] as? String ?: "")
        } else {
            null
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private inline fun <T> contained(
        what: String,
        block: () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("event pump $what failed", e)
            null
        }

    companion object {
        /** Events per poll: the engine's queue capacity, so one poll a second drains it. */
        const val MAX_EVENTS = 1024
        const val PURGE_EVERY_MS = 24L * 60 * 60 * 1000

        /** The most rows the block log keeps (about 2 MB); the oldest go first. */
        const val MAX_ROWS = 20_000

        /** The most rows stored in one minute, whatever the flood. */
        const val MAX_ROWS_PER_MINUTE = 600

        /** The most owner lookups (binder calls) in one poll. */
        const val MAX_LOOKUPS = 32

        /** The same domain, category and app is stored at most once in this time. */
        const val COALESCE_MS = 60_000L
        private const val MINUTE_MS = 60_000L
        private const val MAX_COALESCED = 1024
        private const val LOAD_FACTOR = 0.75f
        private val DANGERS = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE)
    }
}

/**
 * `ip:port` or `[ipv6]:port` from the engine, parsed without any DNS lookup (only numeric literals are
 * accepted); null if malformed.
 */
internal fun parseEndpoint(s: String): InetSocketAddress? {
    val v6 = s.startsWith("[")
    val host = if (v6) s.substringAfter('[').substringBefore("]:", "") else s.substringBeforeLast(':', "")
    val port = s.substringAfterLast(':').toIntOrNull()?.takeIf { it in 0..MAX_PORT }
    val literal = if (v6) isIpv6Literal(host) else IPV4.matches(host)
    return if (port != null && literal) {
        try {
            InetSocketAddress(InetAddress.getByName(host), port)
        } catch (_: UnknownHostException) {
            null
        }
    } else {
        null
    }
}

private const val MAX_PORT = 65_535
private val IPV4 = Regex("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")

private fun isIpv6Literal(host: String): Boolean =
    host.contains(':') && host.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
