// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import io.github.egt17baa.egtkorin.filter.AllowEntry
import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppDatabaseTest {
    private lateinit var db: AppDatabase

    @Before
    fun open() {
        db =
            Room
                .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                .allowMainThreadQueries()
                .build()
    }

    @After
    fun close() = db.close()

    private fun event(
        timeMs: Long,
        domain: String = "ads.example",
    ) = BlockEventEntity(
        timeMs = timeMs,
        domain = domain,
        category = FilterCategory.ADS,
        appUid = null,
        appLabel = null,
    )

    @Test
    fun `delete_older_than_7_days - only events past the retention or of a clock ahead go`() =
        runBlocking {
            val now = 1_800_000_000_000L
            val cutoff = now - BLOCK_EVENT_RETENTION_MS
            db.blockEvents().insertAll(
                listOf(
                    event(cutoff - 86_400_000L, "old.example"),
                    event(cutoff - 1, "just-old.example"),
                    event(cutoff, "edge.example"),
                    event(now, "new.example"),
                    event(now + 86_400_000L, "ahead.example"),
                    event(now + 86_400_001L, "clock.example"),
                    event(now + 90 * 86_400_000L, "far.example"),
                ),
            )

            val deleted = db.blockEvents().deleteExpired(now)

            assertEquals(4, deleted)
            assertEquals(
                listOf("ahead.example", "new.example", "edge.example"),
                db
                    .blockEvents()
                    .recent(10)
                    .first()
                    .map { it.domain },
            )
            assertEquals(7L * 24 * 60 * 60 * 1000, BLOCK_EVENT_RETENTION_MS)
        }

    /** General audit A-I5: the block log has a row cap; the oldest rows go first. */
    @Test
    fun `trim_to - keeps the newest rows only`() =
        runBlocking {
            db.blockEvents().insertAll((1..50L).map { event(it, "d$it.example") })

            assertEquals(0, db.blockEvents().trimTo(100))
            assertEquals(40, db.blockEvents().trimTo(10))

            val left = db.blockEvents().recent(100).first()
            assertEquals((50L downTo 41L).toList(), left.map { it.timeMs })
            assertEquals(0, db.blockEvents().trimTo(10))
        }

    @Test
    fun `delete_all - the whole block log goes, the exceptions stay`() =
        runBlocking {
            db.allowedDomains().add(AllowedDomainEntity("keep.example", 1))
            db.blockEvents().insertAll(listOf(event(10, "a.example"), event(20, "b.example")))

            assertEquals(2, db.blockEvents().deleteAll())

            val log = db.blockEvents().recent(10).first()
            assertTrue(log.isEmpty())
            val exceptions = db.allowedDomains().all().first()
            assertEquals(listOf("keep.example"), exceptions.map { it.domain })
        }

    @Test
    fun `recent returns the newest events first, at most limit, with every field`() =
        runBlocking {
            val stored =
                BlockEventEntity(
                    timeMs = 30,
                    domain = "phish.example",
                    category = FilterCategory.PHISHING,
                    appUid = 10_123,
                    appLabel = "Browser",
                )
            db.blockEvents().insertAll(listOf(event(10, "a.example"), stored, event(20, "b.example")))

            val recent = db.blockEvents().recent(2).first()

            assertEquals(listOf("phish.example", "b.example"), recent.map { it.domain })
            assertEquals(stored.copy(id = recent[0].id), recent[0])
        }

    @Test
    fun `allowed_domain_add_remove - add, list and remove an exception`() =
        runBlocking {
            val dao = db.allowedDomains()
            dao.add(AllowedDomainEntity("example.com", addedMs = 1))
            dao.add(AllowedDomainEntity("example.org", addedMs = 2))
            dao.add(AllowedDomainEntity("example.com", addedMs = 3)) // re-adding replaces, no duplicate

            assertEquals(
                listOf(AllowedDomainEntity("example.com", 3), AllowedDomainEntity("example.org", 2)),
                dao.all().first(),
            )

            dao.remove("example.com")

            assertEquals(listOf(AllowedDomainEntity("example.org", 2)), dao.all().first())
        }

    @Test
    fun `allowed_domain_is_normalized_lowercase - stored as the engine expects`() =
        runBlocking {
            val dao = db.allowedDomains()
            dao.add(AllowedDomainEntity("  WWW.Example.COM.  ", addedMs = 1))
            dao.add(AllowedDomainEntity("Bücher.example", addedMs = 2))

            assertEquals(
                listOf("www.example.com", "xn--bcher-kva.example"),
                dao
                    .all()
                    .first()
                    .map { it.domain }
                    .sorted(),
            )

            dao.remove("WWW.EXAMPLE.com.")
            dao.remove("BÜCHER.example")

            assertEquals(emptyList<AllowedDomainEntity>(), dao.all().first())
        }

    @Test
    fun `allowed_domain_usage_and_capped_add - counts in SQL as the policy does, refuses past the cap`() =
        runBlocking {
            val dao = db.allowedDomains()
            assertEquals(AllowListUsage(0, 0), dao.usage())
            dao.add(AllowedDomainEntity("a.example", addedMs = 1))
            dao.add(AllowedDomainEntity("bb.example", addedMs = 1))
            // The bytes of two user entries as the engine's object JSON (AllowListPolicy.cost), counted in SQL.
            val bytes = AllowListPolicy.cost("a.example") + AllowListPolicy.cost("bb.example")
            assertEquals(AllowListUsage(2, bytes.toLong()), dao.usage())
            assertEquals(AllowEntry.user("a.example").json().length + 1, AllowListPolicy.cost("a.example"))

            val seen = mutableListOf<Pair<AllowListUsage, String>>()
            val refuse = { u: AllowListUsage, name: String, _: Set<FilterCategory> ->
                seen += u to name
                false
            }
            assertFalse(dao.addIfFits(AllowedDomainEntity("New.Example.", addedMs = 2), refuse))
            assertEquals(listOf(dao.usage() to "new.example"), seen)
            assertTrue(dao.addIfFits(AllowedDomainEntity("A.EXAMPLE", addedMs = 3), refuse)) // already there
            assertTrue(dao.addIfFits(AllowedDomainEntity("c.example", addedMs = 4)) { _, _, _ -> true })

            assertEquals(
                listOf(
                    AllowedDomainEntity("a.example", 3),
                    AllowedDomainEntity("bb.example", 1),
                    AllowedDomainEntity("c.example", 4),
                ),
                dao.all().first(),
            )
        }

    /** Lane D step 0: each exception keeps the categories it was granted; a new one is ads and trackers by default. */
    @Test
    fun `allowed_domain_categories - stored per exception, ads and trackers by default`() =
        runBlocking {
            val dao = db.allowedDomains()
            dao.add(AllowedDomainEntity("ads.example", addedMs = 1))
            dao.add(AllowedDomainEntity("bad.example", addedMs = 2, categories = setOf(FilterCategory.MALWARE)))

            assertEquals(
                listOf(
                    AllowedDomainEntity("ads.example", 1, setOf(FilterCategory.ADS, FilterCategory.TRACKERS)),
                    AllowedDomainEntity("bad.example", 2, setOf(FilterCategory.MALWARE)),
                ),
                dao.all().first(),
            )
        }

    @Test
    fun `an invalid allowed domain is refused`() {
        val dao = db.allowedDomains()
        for (bad in listOf("", ".", "a..b", "space here.com", "x".repeat(64) + ".com", "a/b.com")) {
            assertThrows(bad, IllegalArgumentException::class.java) {
                runBlocking { dao.add(AllowedDomainEntity(bad, addedMs = 1)) }
            }
        }
        runBlocking { assertEquals(emptyList<AllowedDomainEntity>(), dao.all().first()) }
    }

    /**
     * Lane D0 concern 4: the SQL price of each exception is its real categories' JSON (as [AllowListPolicy.cost] and
     * the engine's object), and a re-add never narrows what is stored: the categories are the union of the stored ones
     * and the new grant. Only a grant that adds a category is priced and may be refused; a refused one leaves the row.
     */
    @Test
    fun `allowed_domain_real_categories - priced as sent, merged as a union, never narrowed`() =
        runBlocking {
            val dao = db.allowedDomains()
            val malware = setOf(FilterCategory.MALWARE)
            val all = FilterCategory.entries.toSet()
            dao.add(AllowedDomainEntity("ads.example", addedMs = 1))
            dao.add(AllowedDomainEntity("bad.example", addedMs = 1, categories = malware))
            dao.add(AllowedDomainEntity("all.example", addedMs = 1, categories = all))
            val bytes =
                AllowListPolicy.cost("ads.example") + AllowListPolicy.cost("bad.example", malware) +
                    AllowListPolicy.cost("all.example", all)
            assertEquals(AllowListUsage(3, bytes.toLong()), dao.usage())

            val ok = { _: AllowListUsage, _: String, _: Set<FilterCategory> -> true }
            // A plain re-add (ads and trackers) keeps the malware grant: never narrowed.
            assertTrue(dao.addIfFits(AllowedDomainEntity("bad.example", addedMs = 2), ok))
            val merged = setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE)
            assertEquals(
                merged,
                dao
                    .all()
                    .first()
                    .single { it.domain == "bad.example" }
                    .categories,
            )
            // The same grant again adds nothing: not even asked to fit.
            val never = { _: AllowListUsage, _: String, _: Set<FilterCategory> -> error("not asked") }
            assertTrue(dao.addIfFits(AllowedDomainEntity("ads.example", addedMs = 3), never))
            // A grant that adds a category is asked to fit with the row's new price, the row itself left out.
            val asked = mutableListOf<Triple<AllowListUsage, String, Set<FilterCategory>>>()
            val refuse = { u: AllowListUsage, d: String, c: Set<FilterCategory> ->
                asked += Triple(u, d, c)
                false
            }
            val phishing = AllowedDomainEntity("ads.example", addedMs = 4, categories = setOf(FilterCategory.PHISHING))
            assertFalse(dao.addIfFits(phishing, refuse))
            val others = AllowListPolicy.cost("bad.example", merged) + AllowListPolicy.cost("all.example", all)
            val wanted = setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.PHISHING)
            assertEquals(listOf(Triple(AllowListUsage(2, others.toLong()), "ads.example", wanted)), asked)
            assertEquals(
                UserException.DEFAULT,
                dao
                    .all()
                    .first()
                    .single { it.domain == "ads.example" }
                    .categories,
            )
        }

    /**
     * Review m5: a cell the lenient JSON reader still decodes (unquoted `[MALWARE]`, 9 bytes) is sent as `["malware"]`
     * (11): the usage prices what is sent, from the decoded categories, never the raw cell.
     */
    @Test
    fun allowed_domain_usage_prices_the_decoded_categories() =
        runBlocking {
            db.openHelper.writableDatabase.execSQL(
                "INSERT INTO allowed_domains (domain, addedMs, categories) VALUES ('bad.example', 1, '[MALWARE]')",
            )
            val dao = db.allowedDomains()
            val malware = setOf(FilterCategory.MALWARE)
            assertEquals(
                malware,
                dao
                    .all()
                    .first()
                    .single()
                    .categories,
            )
            val sent = AllowListPolicy.cost("bad.example", malware)
            assertEquals(AllowListUsage(1, sent.toLong()), dao.usage())
        }
}
