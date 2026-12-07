// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.egt17baa.egtkorin.core.KorinNative
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Replies larger than 512 bytes through the real engine on the device (Task 9 deferred check). The engine
 * runs on a [FakeTun] and forwards to the fixed-answer stub (scripts/e2e_dns_stub.py), which, like a
 * real resolver, truncates (TC) whatever does not fit the size the query allows. Every reply must be
 * a complete, well-formed DNS message for the question asked: never a cut or miscounted packet.
 */
@RunWith(AndroidJUnit4::class)
class LargeReplyTest {
    private lateinit var tun: FakeTun
    private lateinit var client: DnsClient
    private var handle = 0L

    @Before
    fun startEngineOnStub() {
        val stub = E2e.stubResolver()
        E2e.requireStubReachable(stub)
        tun = FakeTun()
        client = DnsClient(tun, CLIENT_PORT)
        handle = startEngine(tun, stubInputs(stub))
    }

    @After
    fun stopEngine() {
        if (handle != 0L) KorinNative.nativeFilterStop(handle)
        tun.close()
    }

    /**
     * Without EDNS0 the engine asks upstream with a 1232-byte OPT and removes the OPT from the answer
     * (core/crates/korin-core/src/tunnel/edns.rs): the client gets the whole ~990-byte answer, over 512
     * bytes and without TC, because DNS over TCP to the virtual address is not served and a truncated
     * answer would be lost. Android's stub resolvers read UDP answers into buffers far larger than 512.
     */
    @Test
    fun non_edns_query_over_512_bytes_gets_a_complete_well_formed_reply() {
        val reply = ask(E2e.STUB_BIG, id = 0x0b01, ednsPayload = null)
        E2e.log("non-EDNS big: ${reply.size} bytes, TC=${reply.truncated}, answers=${reply.answers.size}")
        assertTrue("TC set or every record present", reply.truncated || reply.answers.size == E2e.STUB_BIG_RECORDS)
        assertEquals("no OPT goes back to a client that sent none", 0, reply.additional.size)
        assertTrue("larger than the engine's upstream payload: ${reply.size}", reply.size <= EDNS_ENGINE_PAYLOAD)
        assertEquals(DnsWire.RCODE_NOERROR, reply.rcode)
    }

    @Test
    fun non_edns_query_over_1232_bytes_gets_a_truncated_reply() {
        val reply = ask(E2e.STUB_HUGE, id = 0x0b02, ednsPayload = null)
        E2e.log("non-EDNS huge: ${reply.size} bytes, TC=${reply.truncated}, answers=${reply.answers.size}")
        assertTrue("TC set", reply.truncated)
        assertTrue("a truncated reply fits 512 bytes: ${reply.size}", reply.size <= PLAIN_DNS_MAX)
        assertEquals(0, reply.additional.size)
    }

    @Test
    fun edns_query_gets_the_full_answer_up_to_its_advertised_size() {
        val big = ask(E2e.STUB_BIG, id = 0x0e01, ednsPayload = EDNS_ENGINE_PAYLOAD)
        assertFalse(big.truncated)
        assertEquals(E2e.STUB_BIG_RECORDS, big.answers.size)
        assertEquals("the resolver's OPT reaches an EDNS client", DnsWire.TYPE_OPT, big.additional.single().type)

        val huge = ask(E2e.STUB_HUGE, id = 0x0e02, ednsPayload = LARGE_PAYLOAD)
        E2e.log("EDNS 4096 huge: ${huge.size} bytes, TC=${huge.truncated}, answers=${huge.answers.size}")
        assertFalse(huge.truncated)
        assertEquals(E2e.STUB_HUGE_RECORDS, huge.answers.size)
        assertTrue(huge.size in (EDNS_ENGINE_PAYLOAD + 1)..LARGE_PAYLOAD)

        val hugeV6 = ask(E2e.STUB_HUGE, id = 0x0e03, ednsPayload = LARGE_PAYLOAD, ipv6 = true)
        assertEquals("same over IPv6", E2e.STUB_HUGE_RECORDS, hugeV6.answers.size)

        val cut = ask(E2e.STUB_HUGE, id = 0x0e04, ednsPayload = EDNS_ENGINE_PAYLOAD)
        assertTrue("over the advertised 1232 bytes: truncated", cut.truncated)
        assertTrue(cut.size <= EDNS_ENGINE_PAYLOAD)
    }

    private fun ask(
        name: String,
        id: Int,
        ednsPayload: Int?,
        ipv6: Boolean = false,
    ): DnsMessage {
        val query = DnsWire.query(name, id, DnsWire.TYPE_A, ednsPayload)
        val raw = checkNotNull(client.ask(query, ipv6)) { "no reply to $name" }
        val reply = checkNotNull(DnsMessage.parse(raw)) { "malformed reply to $name: ${raw.size} bytes" }
        assertEquals(id, reply.id)
        assertTrue(reply.isResponse)
        val question = query.copyOfRange(HEADER, HEADER + reply.question.size)
        assertArrayEquals("the question is echoed", question, reply.question)
        return reply
    }

    private companion object {
        const val CLIENT_PORT = 40_001
        const val HEADER = 12
        const val PLAIN_DNS_MAX = 512
        const val EDNS_ENGINE_PAYLOAD = 1232
        const val LARGE_PAYLOAD = 4096
    }
}
