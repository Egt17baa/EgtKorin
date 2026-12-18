// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import org.junit.Assert.assertTrue
import java.util.concurrent.TimeUnit

/** One client of the engine on a [FakeTun]: its own UDP source [port], one query at a time. */
class DnsClient(
    private val tun: FakeTun,
    private val port: Int,
) {
    private val replies = tun.register(port)

    /** Sends [dns] (IPv6 if [ipv6]) and returns the DNS reply with the same ID, or null after [timeoutMs]. */
    fun ask(
        dns: ByteArray,
        ipv6: Boolean = false,
        timeoutMs: Long = REPLY_TIMEOUT_MS,
    ): ByteArray? {
        val id = dns.u16(0)
        tun.send(if (ipv6) DnsWire.ipv6(dns, port) else DnsWire.ipv4(dns, port))
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var found: ByteArray? = null
        while (found == null) {
            val left = deadline - System.nanoTime()
            val packet = (if (left > 0) replies.poll(left, TimeUnit.NANOSECONDS) else null) ?: break
            // A reply with another ID is a late answer to an earlier query that timed out here: skip it.
            found = DnsWire.udpPayload(packet)?.second?.takeIf { it.size >= 2 && it.u16(0) == id }
        }
        return found
    }

    companion object {
        /** The engine answers SERVFAIL after 3 s without an upstream reply; 5 s leaves room for a slow emulator. */
        const val REPLY_TIMEOUT_MS = 5_000L
    }
}

/** Engine inputs that forward to the stub resolver at [stubIp] («Operador» with that one server). */
fun stubInputs(
    stubIp: String,
    lists: ActiveLists? = null,
    allowed: List<String> = emptyList(),
): FilterInputs =
    FilterInputs(
        settings = Settings(filterEnabled = true, upstream = Upstream.OPERATOR),
        allowed = allowed.map { UserException(it) },
        lists = lists,
        network = DefaultNetwork(operatorDns = listOf("$stubIp:${DnsWire.DNS_PORT}")),
        neverBlock = emptyList(),
    )

/** Starts the real engine on [tun] with [inputs]; returns its handle. */
fun startEngine(
    tun: FakeTun,
    inputs: FilterInputs,
): Long {
    assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
    return KorinNative.nativeFilterStart(tun.takeEngineFd(), EngineConfig.json(inputs, System.currentTimeMillis()))
}
