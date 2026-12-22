// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.system.ErrnoException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/** What the flood saw; every counter is updated by several sender threads. */
class SoakStats {
    val queries = AtomicLong()
    val blockedSent = AtomicLong()
    val sinkholed = AtomicLong()
    val allowedSent = AtomicLong()
    val allowedAnswered = AtomicLong()
    val servfail = AtomicLong()
    val nxdomain = AtomicLong()
    val lost = AtomicLong()
    val malformedSent = AtomicLong()
    private val violationCount = AtomicLong()
    private val firstViolations = ConcurrentLinkedQueue<String>()

    val violations: Long get() = violationCount.get()

    fun violation(message: String) {
        if (violationCount.incrementAndGet() <= MAX_KEPT) firstViolations += message
    }

    fun firstViolations(): List<String> = firstViolations.toList()

    override fun toString(): String =
        "queries=${queries.get()} blocked=${blockedSent.get()} sinkholed=${sinkholed.get()} " +
            "allowed=${allowedSent.get()} answered=${allowedAnswered.get()} servfail=${servfail.get()} " +
            "nxdomain=${nxdomain.get()} lost=${lost.get()} malformed=${malformedSent.get()} violations=$violations"

    private companion object {
        const val MAX_KEPT = 20
    }
}

/**
 * One closed-loop client of the flood: sends a query, checks the reply, sends the next. The mix (out of
 * 20): 8 blocked A, 5 allowed A, 4 unknown names (NXDOMAIN), 1 allowed AAAA over IPv6, 1 blocked AAAA
 * over IPv6, 1 EDNS0 query with a ~990-byte answer.
 */
class SoakSender(
    tun: FakeTun,
    private val port: Int,
    private val stats: SoakStats,
    private val stop: AtomicBoolean,
    /** A name of the lists the engine has, by index (any value). */
    private val blockedName: (Int) -> String,
) : Runnable {
    private val client = DnsClient(tun, port)
    private val random = Random(port)

    override fun run() {
        var i = 0
        // An exception escaping a thread would kill the process: record it as a violation instead.
        try {
            while (!stop.get()) {
                one(i % MIX, i and 0xffff, i / MIX)
                i++
            }
        } catch (e: IllegalStateException) {
            stats.violation("sender $port stopped: $e")
        } catch (e: ErrnoException) {
            stats.violation("sender $port stopped: $e")
        }
    }

    private fun one(
        kind: Int,
        id: Int,
        round: Int,
    ) {
        val blocked = kind < 8 || kind == 18
        val ipv6 = kind >= 17 && kind != 19
        val type = if (kind == 17 || kind == 18) DnsWire.TYPE_AAAA else DnsWire.TYPE_A
        val name = nameFor(kind, blocked, round)
        val query = DnsWire.query(name, id, type, if (kind == 19) EDNS else null)
        stats.queries.incrementAndGet()
        if (blocked) stats.blockedSent.incrementAndGet() else stats.allowedSent.incrementAndGet()
        val raw = client.ask(query, ipv6)
        if (raw == null) {
            stats.lost.incrementAndGet()
            stats.violation("no reply to $name")
            return
        }
        val reply = DnsMessage.parse(raw)
        when {
            reply == null -> stats.violation("malformed reply to $name (${raw.size} bytes)")
            blocked -> checkBlocked(name, type, reply)
            else -> checkForwarded(name, kind, reply)
        }
    }

    private fun nameFor(
        kind: Int,
        blocked: Boolean,
        round: Int,
    ): String =
        when {
            blocked -> blockedName(round + kind)
            kind < 13 || kind == 17 -> E2e.STUB_OK
            kind == 19 -> E2e.STUB_BIG
            else -> "r${random.nextLong().toULong()}.e2e.test"
        }

    private fun checkBlocked(
        name: String,
        type: Int,
        reply: DnsMessage,
    ) {
        val sinkhole = ByteArray(if (type == DnsWire.TYPE_A) 4 else 16)
        val answer = reply.answers.singleOrNull()
        if (reply.rcode == DnsWire.RCODE_NOERROR && answer?.type == type && answer.data.contentEquals(sinkhole)) {
            stats.sinkholed.incrementAndGet()
        } else {
            stats.violation("$name not sinkholed: rcode=${reply.rcode} answers=${reply.answers.size}")
        }
    }

    private fun checkForwarded(
        name: String,
        kind: Int,
        reply: DnsMessage,
    ) {
        if (reply.rcode == DnsWire.RCODE_SERVFAIL) {
            stats.servfail.incrementAndGet() // an upstream datagram lost on the way: allowed, but counted
            return
        }
        val ok =
            when {
                kind == 19 -> {
                    !reply.truncated && reply.answers.size == E2e.STUB_BIG_RECORDS
                }

                kind == 17 -> {
                    reply.answers
                        .singleOrNull()
                        ?.data
                        ?.size == IPV6_SIZE
                }

                name == E2e.STUB_OK -> {
                    reply.answers
                        .singleOrNull()
                        ?.data
                        ?.contentEquals(E2e.STUB_OK_V4) == true
                }

                else -> {
                    reply.rcode == DnsWire.RCODE_NXDOMAIN
                }
            }
        if (!ok) {
            stats.violation("$name: wrong answer rcode=${reply.rcode} answers=${reply.answers.size}")
            return
        }
        if (reply.rcode == DnsWire.RCODE_NXDOMAIN) stats.nxdomain.incrementAndGet()
        stats.allowedAnswered.incrementAndGet()
    }

    private companion object {
        const val MIX = 20
        const val EDNS = 1232
        const val IPV6_SIZE = 16
    }
}

/**
 * Hostile packets the engine must drop or refuse without failing: none of them is a well-formed query
 * for a blocked name to port 53, so none may produce a block event.
 */
class MalformedSender(
    private val tun: FakeTun,
    private val stats: SoakStats,
    private val stop: AtomicBoolean,
    private val blockedName: String,
) : Runnable {
    private val random = Random(MALFORMED_PORT)

    private val fixed: List<ByteArray> =
        run {
            val blocked = DnsWire.query(blockedName, 0x7777)
            val asResponse = blocked.copyOf().also { it[2] = (it[2].toInt() or 0x80).toByte() }
            val longLabel = DnsWire.query("x".repeat(64) + ".e2e.test", 0x7778)
            val v4 = DnsWire.ipv4(blocked, MALFORMED_PORT)
            listOf(
                DnsWire.ipv4(asResponse, MALFORMED_PORT), // a response: dropped
                DnsWire.ipv4(blocked, MALFORMED_PORT, dstPort = 54), // not port 53: dropped
                DnsWire.ipv4(longLabel, MALFORMED_PORT), // invalid name: REFUSED
                v4.copyOf(10), // truncated IP header
                v4.copyOf(v4.size - 5), // shorter than its UDP length
                v4.copyOf().also { it[0] = 0x75 }, // IP version 7
                v4.copyOf().also { it[9] = 6 }, // TCP
                v4.copyOf().also { it[6] = 0x20 }, // a fragment (MF)
            )
        }

    override fun run() {
        var i = 0
        try {
            while (!stop.get()) {
                tun.send(if (i % 3 == 0) random.nextBytes(1 + random.nextInt(GARBAGE_MAX)) else fixed[i % fixed.size])
                stats.malformedSent.incrementAndGet()
                i++
                Thread.sleep(PACE_MS) // a steady trickle beside the flood
            }
        } catch (e: IllegalStateException) {
            stats.violation("malformed sender stopped: $e")
        } catch (e: ErrnoException) {
            stats.violation("malformed sender stopped: $e")
        }
    }

    companion object {
        const val MALFORMED_PORT = 9
        private const val GARBAGE_MAX = 600
        private const val PACE_MS = 5L
    }
}

/** The real engine, counting the calls that would reveal a restart, a fallback or a failed reload. */
class CountingNative(
    private val inner: KorinNativeApi = KorinNative,
) : KorinNativeApi by inner {
    val starts = AtomicInteger()
    val passthroughStarts = AtomicInteger()
    val updates = AtomicInteger()
    val failedUpdates = AtomicInteger()

    override fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long {
        starts.incrementAndGet()
        return inner.nativeFilterStart(tunFd, configJson)
    }

    override fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long {
        passthroughStarts.incrementAndGet()
        return inner.nativePassthroughStart(tunFd, upstreamJson)
    }

    override fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    ) {
        updates.incrementAndGet()
        try {
            inner.nativeFilterUpdate(handle, configJson)
        } catch (e: RuntimeException) {
            failedUpdates.incrementAndGet()
            throw e
        }
    }
}

/** A [FilterHost] whose tunnel is a [FakeTun] that can be opened once: a second open is a restart. */
class SoakHost(
    private val tun: FakeTun,
) : FilterHost {
    val opens = AtomicInteger()
    val fallbacks = AtomicInteger()
    val errors = AtomicInteger()
    val shutdowns = AtomicInteger()

    override fun openTunFd(): Int? = if (opens.incrementAndGet() == 1) tun.takeEngineFd() else null

    override fun closeTunnel() = Unit

    override fun closeFd(fd: Int) = Unit

    override fun isLockdown(): Boolean = false

    override fun scheduleResume(atMs: Long) = Unit

    override fun cancelResume() = Unit

    override fun onPauseExpired() = Unit

    override fun notifyFallback() {
        fallbacks.incrementAndGet()
    }

    override fun notifyStoppedByError() {
        errors.incrementAndGet()
    }

    override fun shutdown() {
        shutdowns.incrementAndGet()
    }

    override fun vpnNetworkReady(): Boolean = true // no VPN network here: the fake tunnel is the whole route

    override fun reinstallLists() = Unit // the soak's lists are fixed
}
