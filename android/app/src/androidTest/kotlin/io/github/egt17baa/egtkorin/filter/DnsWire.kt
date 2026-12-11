// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import java.io.ByteArrayOutputStream

/**
 * DNS queries as an app's stub resolver writes them into the tun (IPv4 or IPv6, UDP to port 53 of the
 * virtual DNS address), and a strict reader for the engine's replies. Test data only.
 */
object DnsWire {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_OPT = 41
    const val RCODE_NOERROR = 0
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3
    const val DNS_PORT = 53

    private val CLIENT_V4 = bytes(10, 111, 222, 2)
    private val SERVER_V4 = bytes(10, 111, 222, 1)
    private val CLIENT_V6 = bytes(0xfd, 0x6b, 0x6f, 0x72, 0x69, 0x6e, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2)
    private val SERVER_V6 = bytes(0xfd, 0x6b, 0x6f, 0x72, 0x69, 0x6e, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1)

    /** A recursive query for [name] with ID [id]; with an OPT record advertising [ednsPayload] if given. */
    fun query(
        name: String,
        id: Int,
        type: Int = TYPE_A,
        ednsPayload: Int? = null,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.u16(id)
        out.u16(0x0100) // RD
        out.u16(1)
        out.u16(0)
        out.u16(0)
        out.u16(if (ednsPayload != null) 1 else 0)
        name.trimEnd('.').split('.').forEach { label ->
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.u16(type)
        out.u16(1) // IN
        if (ednsPayload != null) {
            out.write(0)
            out.u16(TYPE_OPT)
            out.u16(ednsPayload)
            out.u16(0)
            out.u16(0)
            out.u16(0)
        }
        return out.toByteArray()
    }

    /** [dns] in an IPv4/UDP packet from 10.111.222.2:[srcPort] to [dstPort] of 10.111.222.1. */
    fun ipv4(
        dns: ByteArray,
        srcPort: Int,
        dstPort: Int = DNS_PORT,
    ): ByteArray {
        val udp = udp(dns, srcPort, dstPort)
        val total = 20 + udp.size
        val header = bytes(0x45, 0, total shr 8, total and 0xff, 0, 0, 0x40, 0, 64, 17, 0, 0) + CLIENT_V4 + SERVER_V4
        val sum = checksum(header)
        header[10] = (sum shr 8).toByte()
        header[11] = sum.toByte()
        return header + udp
    }

    /** [dns] in an IPv6/UDP packet from fd6b:6f72:696e:1::2 to fd6b:6f72:696e:1::1. */
    fun ipv6(
        dns: ByteArray,
        srcPort: Int,
    ): ByteArray {
        val udp = udp(dns, srcPort, DNS_PORT)
        return bytes(0x60, 0, 0, 0, udp.size shr 8, udp.size and 0xff, 17, 64) + CLIENT_V6 + SERVER_V6 + udp
    }

    /** Destination port and DNS payload of an IPv4 or IPv6 UDP packet, or null if it is not one. */
    @Suppress("ReturnCount") // a strict parser of hostile bytes: one early return per check
    fun udpPayload(packet: ByteArray): Pair<Int, ByteArray>? {
        val version = packet.firstOrNull()?.toInt()?.shr(4) ?: return null
        val ipHeader =
            when (version) {
                4 -> (packet[0].toInt() and 0x0f) * 4
                6 -> 40
                else -> return null
            }
        if (packet.size < ipHeader + 8) return null
        val dstPort = packet.u16(ipHeader + 2)
        val udpLength = packet.u16(ipHeader + 4)
        if (udpLength < 8 || ipHeader + udpLength > packet.size) return null
        return dstPort to packet.copyOfRange(ipHeader + 8, ipHeader + udpLength)
    }

    private fun udp(
        dns: ByteArray,
        srcPort: Int,
        dstPort: Int,
    ): ByteArray {
        val length = 8 + dns.size
        // Checksum 0: "none" for IPv4; the engine does not verify it for either family.
        val ports = bytes(srcPort shr 8, srcPort and 0xff, dstPort shr 8, dstPort and 0xff)
        return ports + bytes(length shr 8, length and 0xff, 0, 0) + dns
    }

    private fun checksum(header: ByteArray): Int {
        var sum = 0
        for (i in header.indices step 2) sum += header.u16(i)
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
        return sum.inv() and 0xffff
    }

    private fun ByteArrayOutputStream.u16(v: Int) {
        write(v shr 8 and 0xff)
        write(v and 0xff)
    }

    fun bytes(vararg v: Int): ByteArray = ByteArray(v.size) { v[it].toByte() }
}

internal fun ByteArray.u16(at: Int): Int = (this[at].toInt() and 0xff shl 8) or (this[at + 1].toInt() and 0xff)

/** One resource record: its type and RDATA. */
class DnsRecord(
    val type: Int,
    val data: ByteArray,
)

/**
 * A DNS message read strictly: every count in the header is walked and the last record must end exactly
 * at the end of the message, so a truncated, padded or miscounted reply fails to parse ([parse] is null).
 */
class DnsMessage(
    val id: Int,
    val flags: Int,
    /** The question section as sent (name, type and class bytes). */
    val question: ByteArray,
    val answers: List<DnsRecord>,
    val additional: List<DnsRecord>,
    val size: Int,
) {
    val rcode: Int get() = flags and 0x0f
    val truncated: Boolean get() = flags and 0x0200 != 0
    val isResponse: Boolean get() = flags and 0x8000 != 0

    companion object {
        private const val HEADER = 12

        @Suppress("ReturnCount") // a strict parser of hostile bytes: one early return per check
        fun parse(dns: ByteArray): DnsMessage? {
            if (dns.size < HEADER) return null
            val counts = IntArray(4) { dns.u16(4 + 2 * it) }
            if (counts[0] != 1) return null
            val questionEnd = skipName(dns, HEADER)?.plus(4) ?: return null
            if (questionEnd > dns.size) return null
            var pos = questionEnd
            val sections = List(3) { mutableListOf<DnsRecord>() }
            for (section in 0 until 3) {
                repeat(counts[section + 1]) {
                    val nameEnd = skipName(dns, pos) ?: return null
                    if (nameEnd + 10 > dns.size) return null
                    val length = dns.u16(nameEnd + 8)
                    val end = nameEnd + 10 + length
                    if (end > dns.size) return null
                    sections[section] += DnsRecord(dns.u16(nameEnd), dns.copyOfRange(nameEnd + 10, end))
                    pos = end
                }
            }
            if (pos != dns.size) return null
            return DnsMessage(
                dns.u16(0),
                dns.u16(2),
                dns.copyOfRange(HEADER, questionEnd),
                sections[0],
                sections[2],
                dns.size,
            )
        }

        /** Offset after the name at [start] (a compression pointer ends it), or null if malformed. */
        @Suppress("ReturnCount") // a strict parser of hostile bytes: one early return per check
        private fun skipName(
            dns: ByteArray,
            start: Int,
        ): Int? {
            var pos = start
            while (pos < dns.size) {
                val len = dns[pos].toInt() and 0xff
                when {
                    len == 0 -> return pos + 1
                    len >= 0xc0 -> return if (pos + 2 <= dns.size) pos + 2 else null
                    len > 63 -> return null
                    else -> pos += 1 + len
                }
            }
            return null
        }
    }
}
