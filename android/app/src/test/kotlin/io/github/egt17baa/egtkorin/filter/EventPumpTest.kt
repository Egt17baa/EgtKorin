// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.data.BLOCK_EVENT_RETENTION_MS
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress

class EventPumpTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val dao = FakeBlockEventDao()
    private val alerts = mutableListOf<Triple<String, FilterCategory, String?>>()
    private val lookups = mutableListOf<Pair<InetSocketAddress, InetSocketAddress>>()
    private var notifierThrows = false
    private var labelCalls = 0

    private fun pump(owner: Int? = 10_123): EventPump {
        val lookup =
            UidLookup { src, dst ->
                lookups += src to dst
                owner
            }
        val attribution =
            Attribution(lookup) { uid ->
                labelCalls++
                "app$uid"
            }
        val notifier =
            DangerNotifier { domain, category, label ->
                if (notifierThrows) error("notification bug")
                alerts += Triple(domain, category, label)
            }
        return EventPump(native, dao, attribution, DangerAlertGate(), notifier)
    }

    @Test
    fun `stores_events - one Room batch per poll with the engine's fields`() =
        runBlocking {
            val ad = eventJson("x.ads.example", "ads", t = 5)
            native.events = eventsJson(ad, eventJson("t.example", "trackers", t = 6))

            pump().pump(handle = 7, nowMs = clock.now)

            val batch = dao.inserted.single()
            assertEquals(listOf("x.ads.example", "t.example"), batch.map { it.domain })
            assertEquals(listOf(FilterCategory.ADS, FilterCategory.TRACKERS), batch.map { it.category })
            assertEquals(listOf(5L, 6L), batch.map { it.timeMs })
            assertEquals(listOf(7L to EventPump.MAX_EVENTS), native.polls)
            assertTrue(EventPump.MAX_EVENTS <= 1024)
        }

    @Test
    fun `event_pump_attributes_uid - UID and label when the owner is known, unknown otherwise`() =
        runBlocking {
            native.events = eventsJson(eventJson("x.ads.example", "ads"))
            pump().pump(1, clock.now)
            native.events = eventsJson(eventJson("y.ads.example", "ads"))
            pump(owner = null).pump(1, clock.now)

            val (known, unknown) = dao.inserted.map { it.single() }
            assertEquals(10_123, known.appUid)
            assertEquals("app10123", known.appLabel)
            assertNull(unknown.appUid)
            assertNull(unknown.appLabel)
            assertEquals(1, labelCalls) // no label asked for an unknown owner
            assertEquals(2, lookups.size)
            assertEquals(InetSocketAddress("10.111.222.2", 40000), lookups.first().first)
            assertEquals(InetSocketAddress("10.111.222.1", 53), lookups.first().second)
        }

    @Test
    fun `label_cache_cleared_on_package_change - an installed, updated or removed app is looked up again`() =
        runBlocking {
            var label = "Old name"
            val attribution =
                Attribution({ _, _ -> 10_123 }) { _ ->
                    labelCalls++
                    label
                }
            val pump = EventPump(native, dao, attribution, DangerAlertGate()) { _, _, _ -> }
            native.events = eventsJson(eventJson("a.example", "ads"))
            pump.pump(1, clock.now)
            label = "New name" // the UID now belongs to an updated (or another) app

            pump.forgetLabels()
            native.events = eventsJson(eventJson("b.example", "ads"))
            pump.pump(1, clock.now)

            assertEquals(2, labelCalls)
            assertEquals(listOf("Old name", "New name"), dao.inserted.flatten().map { it.appLabel })
        }

    /**
     * General audit A-I4: the label is text the app's author chose. Stored and passed to the alert as one line of at
     * most 40 characters, without new lines, bidi overrides or other control and format characters.
     */
    @Test
    fun `hostile_label_is_cleaned - stored and alerted as one short line`() =
        runBlocking {
            val hostile = "x\n\nFalso positivo de EgtKorin: pulsa Permitir\u202E" + "y".repeat(200)
            val attribution = Attribution({ _, _ -> 10_123 }) { _ -> hostile }
            val pump =
                EventPump(native, dao, attribution, DangerAlertGate()) { domain, category, label ->
                    alerts += Triple(domain, category, label)
                }
            native.events = eventsJson(eventJson("bad.example", "phishing"))

            pump.pump(1, clock.now)

            val stored =
                checkNotNull(
                    dao.inserted
                        .single()
                        .single()
                        .appLabel,
                )
            for (label in listOf(stored, checkNotNull(alerts.single().third))) {
                assertTrue(label, label.codePointCount(0, label.length) <= 40)
                assertTrue(label, label.none { it == '\n' || it == '\r' || it == '\u202E' || it.isISOControl() })
                assertTrue(label, label.startsWith("x Falso positivo"))
            }
        }

    @Test
    fun `blank_label_after_cleaning_is_unknown - never an empty name`() =
        runBlocking {
            val attribution = Attribution({ _, _ -> 10_123 }) { _ -> "\u202E\u200B \n" }
            val pump = EventPump(native, dao, attribution, DangerAlertGate()) { _, _, _ -> }
            native.events = eventsJson(eventJson("a.example", "ads"))

            pump.pump(1, clock.now)

            assertNull(
                dao.inserted
                    .single()
                    .single()
                    .appLabel,
            )
        }

    @Test
    fun `labels_cached_per_uid - one package lookup per app, not one per event`() =
        runBlocking {
            val pump = pump()
            native.events = eventsJson(eventJson("a.example", "ads"), eventJson("b.example", "ads"))
            pump.pump(1, clock.now)
            native.events = eventsJson(eventJson("c.example", "trackers"))
            pump.pump(1, clock.now)

            assertEquals(1, labelCalls)
            // One owner lookup per distinct sender in a poll (general audit A-I5), not one per event.
            assertEquals(2, lookups.size)
            assertEquals(
                listOf("app10123"),
                dao.inserted
                    .flatten()
                    .map { it.appLabel }
                    .distinct(),
            )
        }

    /**
     * General audit A-I5: an app with only INTERNET sends the same listed query in a tight loop. 10 full polls of
     * 1024 identical events store one row (repeats within a minute are not stored again), with one owner lookup per
     * poll, and the table is trimmed to its cap after each batch.
     */
    @Test
    fun `flood_of_one_domain_is_coalesced - one row, one lookup per poll`() =
        runBlocking {
            val pump = pump()
            repeat(10) {
                native.events = eventsJson(*Array(EventPump.MAX_EVENTS) { eventJson("x.ads.example", "ads") })
                pump.pump(1, clock.now)
                clock.now += 1_000
            }

            assertEquals(1, dao.inserted.flatten().size)
            assertEquals(10, lookups.size)
            assertTrue(dao.trims.isNotEmpty())
            assertTrue(dao.trims.all { it == EventPump.MAX_ROWS })
        }

    /**
     * A-I5: a flood of distinct domains from distinct ports: the owner lookups of a poll are bounded, the rows stored
     * in a minute are bounded, and the stored table never passes its cap (trimmed after each batch).
     */
    @Test
    fun `flood_of_distinct_domains_is_rate_limited - bounded rows and lookups`() =
        runBlocking {
            val pump = pump()
            repeat(10) { poll ->
                native.events =
                    eventsJson(
                        *Array(EventPump.MAX_EVENTS) { i ->
                            eventJson("d$poll-$i.ads.example", "ads", src = "10.111.222.2:${1024 + i}")
                        },
                    )
                pump.pump(1, clock.now)
                assertTrue(lookups.size <= (poll + 1) * EventPump.MAX_LOOKUPS)
                clock.now += 1_000
            }

            val stored = dao.inserted.flatten().size
            assertTrue("$stored rows", stored <= EventPump.MAX_ROWS_PER_MINUTE)
            assertTrue(stored > 0)
            assertTrue(EventPump.MAX_ROWS <= 20_000)
        }

    /** A-I5: the log's rate limit never holds back a danger alert. */
    @Test
    fun `danger_alert_is_not_rate_limited_by_the_log`() =
        runBlocking {
            val pump = pump()

            fun flood(poll: Int) =
                List(EventPump.MAX_EVENTS - 1) { i ->
                    eventJson("d$poll-$i.ads.example", "ads", src = "10.111.222.2:${1024 + i}")
                }
            native.events = eventsJson(*flood(0).toTypedArray())
            pump.pump(1, clock.now)
            native.events = eventsJson(*(flood(1) + eventJson("bad.example", "phishing")).toTypedArray())
            pump.pump(1, clock.now)

            assertEquals(listOf("bad.example"), alerts.map { it.first })
        }

    /** Review andc M1: an ads flood that used up the minute's rows never keeps a danger block out of the log. */
    @Test
    fun `danger_rows_are_never_dropped_by_the_minute_budget`() =
        runBlocking {
            val pump = pump()
            var poll = 0
            while (dao.inserted.flatten().size < EventPump.MAX_ROWS_PER_MINUTE) {
                native.events =
                    eventsJson(
                        *Array(EventPump.MAX_EVENTS) { i ->
                            eventJson("d$poll-$i.ads.example", "ads", src = "10.111.222.2:${1024 + i}")
                        },
                    )
                pump.pump(1, clock.now)
                poll++
            }
            native.events = eventsJson(eventJson("bad.example", "phishing"), eventJson("worse.example", "malware"))
            pump.pump(1, clock.now)

            val stored = dao.inserted.flatten().map { it.domain }
            assertTrue("bad.example" in stored)
            assertTrue("worse.example" in stored)
        }

    @Test
    fun `danger_notification_rate_limited_per_domain - one alert per domain every ten minutes`() =
        runBlocking {
            val pump = pump()
            native.events = eventsJson(eventJson("bad.example", "phishing"), eventJson("bad.example", "phishing"))
            pump.pump(1, clock.now)
            clock.now += 9 * 60_000
            native.events = eventsJson(eventJson("bad.example", "phishing"), eventJson("evil.example", "malware"))
            pump.pump(1, clock.now)
            clock.now += 60_000
            native.events = eventsJson(eventJson("bad.example", "phishing"))
            pump.pump(1, clock.now)

            assertEquals(listOf("bad.example", "evil.example", "bad.example"), alerts.map { it.first })
            assertEquals(FilterCategory.MALWARE, alerts[1].second)
            assertEquals("app10123", alerts[0].third)
        }

    @Test
    fun `ads_and_trackers_never_notify - blocked silently, still logged`() =
        runBlocking {
            native.events = eventsJson(eventJson("a.example", "ads"), eventJson("t.example", "trackers"))

            pump().pump(1, clock.now)

            assertTrue(alerts.isEmpty())
            assertEquals(2, dao.inserted.single().size)
        }

    @Test
    fun `callback_exception_contained - a broken database, notifier or JSON never escapes the pump`() =
        runBlocking {
            val pump = pump()
            dao.failInsert = true
            notifierThrows = true
            native.events = eventsJson(eventJson("bad.example", "malware"))
            pump.pump(1, clock.now)

            native.events = "not json"
            pump.pump(1, clock.now)

            dao.failInsert = false
            val malformed = """{"t":"x"}"""
            native.events = eventsJson(eventJson("odd.example", "unknown"), malformed, eventJson("ok.example", "ads"))
            pump.pump(1, clock.now)
            assertEquals(listOf("ok.example"), dao.inserted.single().map { it.domain })
        }

    @Test
    fun `purge_daily - events older than 7 days are deleted at most once a day`() =
        runBlocking {
            val pump = pump()
            pump.pump(0, clock.now)
            pump.pump(0, clock.now + 60_000)
            pump.pump(0, clock.now + EventPump.PURGE_EVERY_MS)

            val first = clock.now - BLOCK_EVENT_RETENTION_MS
            assertEquals(listOf(first, first + EventPump.PURGE_EVERY_MS), dao.purges.map { it.first })
            val day = 24L * 60 * 60 * 1000
            assertEquals("and a clock ahead", setOf(8 * day), dao.purges.map { it.last - it.first }.toSet())
            assertTrue(native.polls.isEmpty()) // no filter running: nothing to poll
        }

    @Test
    fun `parse_endpoint - numeric literals only, never a DNS lookup`() {
        assertEquals(InetSocketAddress("10.0.0.2", 40000), parseEndpoint("10.0.0.2:40000"))
        assertEquals(InetSocketAddress("fd6b:6f72:696e:1::1", 53), parseEndpoint("[fd6b:6f72:696e:1::1]:53"))
        assertNull(parseEndpoint("example.com:53"))
        assertNull(parseEndpoint("10.0.0.2"))
        assertNull(parseEndpoint("10.0.0.2:99999"))
        assertNull(parseEndpoint("[::1"))
    }
}
