// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.CAUTION_KINDS
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.ListsAge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress

class EngineConfigTest {
    private val now = 1_800_000_000_000L

    private fun parse(i: FilterInputs) = MiniJson.parse(EngineConfig.json(i, now)) as Map<*, *>

    @Test
    fun `config_json_matches_settings - categories, resolver, lists and allowlist union never-block`() {
        val settings = Settings(filterEnabled = true, categories = setOf(FilterCategory.PHISHING))
        val allowed = listOf("mine.example", "github.com")
        val config = parse(inputs(settings, allowed, lists = testLists("ads", "phishing")))

        assertEquals(
            setOf("upstream", "block_mode", "categories", "paused", "lists", "allow"),
            config.keys,
        )
        assertEquals(listOf("9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53"), config["upstream"])
        assertEquals("zero", config["block_mode"])
        val categories = mapOf("ads" to false, "trackers" to false, "phishing" to true, "malware" to false)
        assertEquals(categories, config["categories"])
        assertEquals(false, config["paused"])
        assertEquals(
            listOf(
                mapOf("kind" to "ads", "path" to "/data/lists/gen-0/ads-0123456789abcdef.kfl"),
                mapOf("kind" to "phishing", "path" to "/data/lists/gen-0/phishing-0123456789abcdef.kfl"),
            ),
            config["lists"],
        )
        // Engine stale-trust M5 (eng3): an object per entry. A user exception covers ads and trackers only (the
        // per-exception category column comes later); never-block covers all four, also when the user added it too.
        val all = listOf("ads", "trackers", "phishing", "malware")
        assertEquals(
            listOf(
                mapOf("domain" to "github.com", "categories" to all),
                mapOf("domain" to "mine.example", "categories" to listOf("ads", "trackers")),
            ),
            config["allow"],
        )
    }

    /**
     * Engine stale-trust M5: the byte budget counts the object JSON. Every exception [AllowListPolicy] lets in, at its
     * caps, still reaches the engine next to the repository's never-block list: nothing is dropped from the array.
     */
    @Test
    fun `allow_budget_counts_the_object_json - every accepted exception reaches the engine`() {
        val neverBlock = EngineConfig.parseNeverBlock(File("../../data/never-block.txt").readText())
        val label = "a".repeat(60)
        val accepted = mutableListOf<String>()
        var bytes = 0L
        var n = 0
        while (true) {
            val name = "$n.$label.$label.example"
            if (!AllowListPolicy.fits(accepted.size, bytes, name)) break
            accepted += name
            bytes += AllowListPolicy.cost(name)
            n++
        }
        val shortNames = List(AllowListPolicy.MAX_ENTRIES) { "d$it.example" }

        for (allowed in listOf(accepted, shortNames)) {
            val config = EngineConfig.json(inputs(allowed = allowed, neverBlock = neverBlock), now)
            val allow = (MiniJson.parse(config) as Map<*, *>)["allow"] as List<*>
            assertEquals(neverBlock.size + allowed.size, allow.size)
            val array = config.substringAfter("\"allow\":").removeSuffix("}")
            assertTrue(array.toByteArray().size <= EngineConfig.MAX_ALLOW_BYTES)
            assertTrue(config.toByteArray().size <= 1024 * 1024)
        }
    }

    @Test
    fun engine_config_never_contains_caution_kinds() {
        // Plan 5c Task 11: the «Precaución» lists block nothing. With them installed, the configuration is the one
        // without them: no kind, no path, the same categories, the same missing set and the same allow array (they
        // never go through never-block).
        val filterKinds = arrayOf("ads", "trackers", "phishing", "malware", "hashes")
        val without = inputs(lists = testLists(*filterKinds))
        val with = inputs(lists = testLists(*filterKinds, "shorteners", "hosting", "psl"))

        val json = EngineConfig.json(with, now)
        assertEquals(EngineConfig.json(without, now), json)
        for (kind in CAUTION_KINDS) assertFalse(kind, json.contains(kind))
        assertEquals(EngineConfig.missing(without), EngineConfig.missing(with))
        assertEquals(EngineConfig.allow(without), EngineConfig.allow(with))
        assertEquals(EngineConfig.upstreams(without), EngineConfig.upstreams(with))
    }

    @Test
    fun caution_kinds_named_or_withheld_never_reach_the_engine_config() {
        // R2-m3 (FP-7): a «Precaución» kind the signed manifest names, withholds or leaves out changes nothing the
        // filter receives: not the JSON, not the missing set, not the categories without a list.
        val filterKinds = setOf("ads", "trackers", "phishing", "malware", "hashes")
        val files = filterKinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }
        val base = inputs(lists = ActiveLists(1_796_000_000L, files, filterKinds, emptySet()))
        val variants =
            listOf(
                ActiveLists(1_796_000_000L, files, filterKinds + CAUTION_KINDS, emptySet()),
                ActiveLists(1_796_000_000L, files, filterKinds, CAUTION_KINDS.toSet()),
                ActiveLists(
                    1_796_000_000L,
                    files + CAUTION_KINDS.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") },
                    filterKinds + CAUTION_KINDS,
                    emptySet(),
                ),
            )
        for (lists in variants) {
            val with = inputs(lists = lists)
            val json = EngineConfig.json(with, now)
            assertEquals(EngineConfig.json(base, now), json)
            for (kind in CAUTION_KINDS) assertFalse(kind, json.contains(kind))
            assertEquals(EngineConfig.missing(base), EngineConfig.missing(with))
            assertEquals(EngineConfig.noList(base), EngineConfig.noList(with))
        }
    }

    @Test
    fun malware_the_manifest_does_not_name_is_no_list_never_missing() {
        val kinds = setOf("ads", "trackers", "phishing", "hashes")
        val files = kinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }
        val absent = inputs(lists = ActiveLists(1_796_000_000L, files, kinds, emptySet()))

        assertEquals(setOf(FilterCategory.MALWARE), EngineConfig.noList(absent))
        assertFalse(FilterCategory.MALWARE in EngineConfig.missing(absent))
        // The engine gets no malware list: nothing is claimed for it.
        assertFalse(EngineConfig.json(absent, now).contains("malware-"))
    }

    @Test
    fun malware_named_unreadable_withheld_or_unknown_is_missing_never_no_list() {
        val kinds = setOf("ads", "trackers", "phishing", "hashes")
        val files = kinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }
        val named = ActiveLists(1_796_000_000L, files, kinds + "malware", emptySet())
        val withheld = ActiveLists(1_796_000_000L, files, kinds, setOf("malware"))
        val unknown = ActiveLists(1_796_000_000L, files, null, null)
        for (lists in listOf(named, withheld, unknown)) {
            val i = inputs(lists = lists)
            assertEquals(emptySet<FilterCategory>(), EngineConfig.noList(i))
            assertTrue(FilterCategory.MALWARE in EngineConfig.missing(i))
        }
        // A withheld kind whose kept copy is installed is still missing (a fault, never scope), and
        // the copy still filters (FP-7 fix round 1, C-1: it is kept apart, in ActiveLists.kept).
        val copy = File("/data/lists/gen-0/malware-0123456789abcdef.kfl")
        val keptAt = mapOf("malware" to now / 1000 - 3600)
        val keptLists = ActiveLists(1_796_000_000L, files, kinds, setOf("malware"), mapOf("malware" to copy), keptAt)
        val keptCopy = inputs(lists = keptLists)
        assertTrue(FilterCategory.MALWARE in EngineConfig.missing(keptCopy))
        assertEquals(emptySet<FilterCategory>(), EngineConfig.noList(keptCopy))
        assertTrue(EngineConfig.json(keptCopy, now).contains(copy.path))
        assertEquals(emptySet<FilterCategory>(), EngineConfig.noList(inputs(lists = null)))
    }

    /**
     * FP-7 round 2: the kept copy filters only while its own signed manifest's date is current by the
     * app's stale threshold ([ListsAge.STALE_AFTER_SECONDS]); one second past it, the engine no longer gets it. Its
     * kind is missing either way.
     */
    @Test
    fun kept_copy_past_the_stale_threshold_is_not_loaded_and_stays_missing() {
        val kinds = setOf("ads", "trackers", "phishing", "hashes")
        val files = kinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }
        val copy = File("/data/lists/gen-0/malware-0123456789abcdef.kfl")
        val keptAt = 1_796_000_000L
        val kept = mapOf("malware" to copy)
        val lists = ActiveLists(keptAt + 3600, files, kinds, setOf("malware"), kept, mapOf("malware" to keptAt))
        val i = inputs(lists = lists)
        val lastCurrentMs = (keptAt + ListsAge.STALE_AFTER_SECONDS) * 1000 + 999

        assertTrue(EngineConfig.json(i, lastCurrentMs).contains(copy.path))
        assertFalse(EngineConfig.json(i, lastCurrentMs + 1).contains(copy.path))
        assertTrue(FilterCategory.MALWARE in EngineConfig.missing(i))
    }

    @Test
    fun phishing_the_manifest_does_not_name_is_always_missing() {
        val kinds = setOf("ads", "trackers", "malware", "hashes")
        val files = kinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") }
        val i = inputs(lists = ActiveLists(1_796_000_000L, files, kinds, emptySet()))
        assertTrue(FilterCategory.PHISHING in EngineConfig.missing(i))
        assertEquals(emptySet<FilterCategory>(), EngineConfig.noList(i))
    }

    @Test
    fun `missing_categories - switched off or without a list`() {
        val settings = Settings(filterEnabled = true, categories = setOf(FilterCategory.ADS, FilterCategory.MALWARE))

        val missing = EngineConfig.missing(inputs(settings, lists = testLists("ads", "phishing")))

        assertEquals(setOf(FilterCategory.TRACKERS, FilterCategory.PHISHING, FilterCategory.MALWARE), missing)
        assertEquals(FilterCategory.entries.toSet(), EngineConfig.missing(inputs(lists = null)))
    }

    @Test
    fun `resolvers - Cloudflare, operator and the Quad9 stand-in while the operator has no DNS`() {
        val cloudflare = inputs(Settings(filterEnabled = true, upstream = Upstream.CLOUDFLARE))
        val fixed = listOf("1.1.1.1:53", "1.0.0.1:53", "[2606:4700:4700::1111]:53")
        assertEquals(fixed, EngineConfig.upstreams(cloudflare))

        val five = List(5) { "192.0.2.${it + 1}:53" }
        val operator = Settings(filterEnabled = true, upstream = Upstream.OPERATOR)
        assertEquals(five.take(4), EngineConfig.upstreams(inputs(operator, network = DefaultNetwork(five))))
        assertEquals("9.9.9.9:53", EngineConfig.upstreams(inputs(operator)).first())
        val quad9 = "[\"9.9.9.9:53\",\"149.112.112.112:53\",\"[2620:fe::fe]:53\"]"
        assertEquals(quad9, EngineConfig.upstreamJson(inputs()))
    }

    @Test
    fun `allow_cap_and_escaping - at most 10000 entries, paths escaped as JSON`() {
        val many = List(EngineConfig.MAX_ALLOW + 5) { "d$it.example" }
        assertEquals(EngineConfig.MAX_ALLOW, EngineConfig.allow(inputs(allowed = many)).size)

        val odd = ActiveLists(1, mapOf("ads" to File("/data/a\"b\\c\n.kfl")))
        val lists = parse(inputs(lists = odd))["lists"] as List<*>
        assertEquals("/data/a\"b\\c\n.kfl", (lists.single() as Map<*, *>)["path"])
    }

    /**
     * Re-review andc N4: whatever `never-block.txt` holds within its 64 KiB read limit, the user's exceptions are never
     * pushed out of the engine's array. Worst cases: the most short names the file can hold, and 256 of the longest.
     */
    @Test
    fun `a worst_case never_block file never pushes user exceptions out`() {
        val shortest = List(EngineConfig.MAX_NEVER_BLOCK_BYTES / "a0.bc\n".length) { "a$it.bc" }
        val label = "b".repeat(63)
        val longest = List(256) { "$it.$label.$label.$label".take(249) + ".com" }
        val users = List(AllowListPolicy.MAX_ENTRIES) { "u$it.example" }
        assertTrue(users.sumOf { AllowListPolicy.cost(it).toLong() } <= AllowListPolicy.MAX_BYTES)

        for (neverBlock in listOf(shortest, longest)) {
            val sent = EngineConfig.allow(inputs(allowed = users, neverBlock = neverBlock)).map { it.domain }.toSet()
            assertTrue("${users.count { it !in sent }} exceptions dropped", sent.containsAll(users))
        }
    }

    @Test
    fun `allow_byte_cap - long names never push the configuration past the engine's 1 MiB limit`() {
        val label = "a".repeat(60)
        val long = List(EngineConfig.MAX_ALLOW) { "$it.$label.$label.$label.example" } // about 200 bytes each
        val config = EngineConfig.json(inputs(allowed = long), now)

        assertTrue(config.toByteArray().size <= 1024 * 1024)
        val allow = EngineConfig.allow(inputs(allowed = long)).map { it.domain }
        assertTrue(allow.size < EngineConfig.MAX_ALLOW)
        assertEquals("github.com", allow.first()) // never-block always comes first
        assertEquals(long.take(allow.size - 1), allow.drop(1))
    }

    @Test
    fun `paused_flag - a future pause is paused, a past one is not`() {
        assertEquals(true, parse(inputs(Settings(filterEnabled = true, pausedUntilMs = now + 1)))["paused"])
        assertEquals(false, parse(inputs(Settings(filterEnabled = true, pausedUntilMs = now)))["paused"])
    }

    @Test
    fun `never_block_parse - comments and invalid names dropped, names normalized`() {
        val text = "# header\nGitHub.com\n\n  dns.quad9.net # resolver\nnot a domain\ngithub.com\n"

        assertEquals(listOf("github.com", "dns.quad9.net"), EngineConfig.parseNeverBlock(text))
    }

    @Test
    fun `never_block_asset_source - the repository list parses into valid names`() {
        val file = File("../../data/never-block.txt") // Gradle runs unit tests in android/app
        val names = EngineConfig.parseNeverBlock(file.readText())

        assertTrue(names.size >= 10)
        assertTrue("connectivitycheck.gstatic.com" in names)
    }

    @Test
    fun `never_block_asset_fits_the_read_limit - a larger file would be dropped on the device`() {
        val file = File("../../data/never-block.txt")

        assertTrue(file.length() <= EngineConfig.MAX_NEVER_BLOCK_BYTES)
    }

    @Test
    fun `operator_dns - tunnel, loopback and link-local servers are dropped, IPv6 bracketed`() {
        val servers =
            listOf("10.111.222.1", "192.0.2.53", "127.0.0.1", "fe80::1", "2001:db8::53", "fd6b:6f72:696e:1::1")
                .map(InetAddress::getByName)

        val network = DefaultNetwork.of(servers, StrictPrivateDns.of(active = true, serverName = null))

        // Android prints IPv6 compressed, the JVM in full: compare the addresses, not the text.
        assertEquals(
            listOf(InetSocketAddress("192.0.2.53", 53), InetSocketAddress("2001:db8::53", 53)),
            network.operatorDns.map(::parseEndpoint),
        )
        assertTrue(network.operatorDns[1].startsWith("[2001:db8:"))
        // Opportunistic private DNS still goes through the tunnel.
        assertEquals(StrictPrivateDns.NO, network.privateDnsStrict)
        assertEquals(StrictPrivateDns.YES, StrictPrivateDns.of(active = true, serverName = "dns.example"))
    }

    @Test
    fun `vpn_builder_config - DNS-only routes, MTU, own package excluded, not metered`() {
        val calls = mutableListOf<String>()
        val builder =
            object : TunBuilder {
                override fun addAddress(
                    address: String,
                    prefixLength: Int,
                ) {
                    calls += "address $address/$prefixLength"
                }

                override fun addRoute(
                    address: String,
                    prefixLength: Int,
                ) {
                    calls += "route $address/$prefixLength"
                }

                override fun addDnsServer(address: String) {
                    calls += "dns $address"
                }

                override fun setMtu(mtu: Int) {
                    calls += "mtu $mtu"
                }

                override fun allowFamily(ipv6: Boolean) {
                    calls += "family ${if (ipv6) 6 else 4}"
                }

                override fun addDisallowedApplication(packageName: String) {
                    calls += "exclude $packageName"
                }

                override fun setMetered(metered: Boolean) {
                    calls += "metered $metered"
                }
            }

        VpnConfig.applyTo(builder, "io.github.egt17baa.egtkorin")

        val routes = calls.filter { it.startsWith("route") }
        assertEquals(listOf("route 10.111.222.1/32", "route fd6b:6f72:696e:1::1/128"), routes)
        assertEquals(listOf("dns 10.111.222.1", "dns fd6b:6f72:696e:1::1"), calls.filter { it.startsWith("dns") })
        assertTrue("mtu 1500" in calls)
        assertTrue(VpnConfig.MTU >= 1232 + 40 + 8)
        assertTrue("exclude io.github.egt17baa.egtkorin" in calls)
        assertTrue("metered false" in calls)
        assertTrue(calls.containsAll(listOf("family 4", "family 6")))
    }

    /**
     * Allow-categories (progress line 564; lane D0 concern 4): each exception sends the categories it was granted, not
     * ads and trackers for all; one with none (a cell that did not decode) is not sent, since it lets nothing through.
     * Never-block keeps all four. The policy's price of an exception is its object JSON and comma, for every subset.
     */
    @Test
    fun `each exception sends its own categories, and is priced as sent`() {
        val malware = setOf(FilterCategory.MALWARE)
        val exceptions =
            listOf(
                UserException("ads.example"),
                UserException("bad.example", malware),
                UserException("all.example", FilterCategory.entries.toSet()),
                UserException("none.example", emptySet()),
            )
        val config = parse(inputs(exceptions = exceptions, neverBlock = listOf("github.com")))

        val allow = (config["allow"] as List<*>).associate { (it as Map<*, *>)["domain"] to it["categories"] }
        assertEquals(listOf("ads", "trackers"), allow["ads.example"])
        assertEquals(listOf("malware"), allow["bad.example"])
        assertEquals(listOf("ads", "trackers", "phishing", "malware"), allow["all.example"])
        assertEquals(listOf("ads", "trackers", "phishing", "malware"), allow["github.com"])
        assertFalse("none.example" in allow)
        for (mask in 1 until 16) {
            val categories = FilterCategory.entries.filterIndexed { i, _ -> mask and (1 shl i) != 0 }.toSet()
            val entry = AllowEntry.user("x.example", categories)
            assertEquals(categories.toString(), entry.json().length + 1, AllowListPolicy.cost("x.example", categories))
        }
        assertEquals(AllowEntry.user("x.example").json().length + 1, AllowListPolicy.cost("x.example"))
    }
}
