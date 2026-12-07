// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.fail
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/** Helpers shared by the on-device end-to-end tests (docs/android.md, "Pruebas en el emulador"). */
object E2e {
    /** Logcat tag of the measurements; CI prints these lines after the run. */
    const val TAG = "EgtKorinE2E"

    /** Instrumentation argument with the address of the fixed-answer resolver (scripts/e2e_dns_stub.py). */
    const val STUB_ARGUMENT = "e2eStubResolver"

    /** Names the stub answers (see scripts/e2e_dns_stub.py). */
    const val STUB_OK = "ok.e2e.test"
    const val STUB_BIG = "big.e2e.test"
    const val STUB_HUGE = "huge.e2e.test"
    const val STUB_BIG_RECORDS = 60
    const val STUB_HUGE_RECORDS = 100
    val STUB_OK_V4 = DnsWire.bytes(192, 0, 2, 1)

    /**
     * A name of `data/lists/ads.txt`, so it is in the snapshot bundled in the APK; its subdomains are
     * blocked too, which gives every query a fresh name (no cache anywhere on the way).
     */
    const val BLOCKED = "ad.doubleclick.net"

    private const val PROBE_TIMEOUT_MS = 2_000
    private const val PROBE_ATTEMPTS = 5
    private const val PROBE_BUFFER = 4096

    fun log(message: String) {
        Log.i(TAG, message)
    }

    /** `ip` of the stub resolver, from `am instrument -e e2eStubResolver <ip>`; fails without it. */
    fun stubResolver(): String {
        val ip = InstrumentationRegistry.getArguments().getString(STUB_ARGUMENT)
        if (ip.isNullOrEmpty()) {
            fail("run with `-e $STUB_ARGUMENT <ip>` and scripts/e2e_dns_stub.py on <ip>:53 (CI: 10.0.2.2)")
        }
        return ip.orEmpty()
    }

    /** Fails unless the stub answers a direct query from this process (the app is outside its own VPN). */
    fun requireStubReachable(ip: String) {
        val query = DnsWire.query(STUB_OK, id = 0x5151)
        DatagramSocket().use { socket ->
            socket.soTimeout = PROBE_TIMEOUT_MS
            repeat(PROBE_ATTEMPTS) {
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName(ip), DnsWire.DNS_PORT))
                val buffer = ByteArray(PROBE_BUFFER)
                val reply = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(reply)
                    return
                } catch (_: SocketTimeoutException) {
                    log("stub resolver $ip:53 did not answer, attempt ${it + 1}")
                }
            }
        }
        fail("the stub resolver $ip:53 does not answer (is scripts/e2e_dns_stub.py running on the host?)")
    }

    /** Polls [condition] every [pollMs] until it holds; fails with [what] after [timeoutMs]. */
    fun waitUntil(
        what: String,
        timeoutMs: Long,
        pollMs: Long = 100,
        condition: () -> Boolean,
    ) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (!condition()) {
            if (SystemClock.elapsedRealtime() > deadline) fail("timed out after $timeoutMs ms waiting for $what")
            SystemClock.sleep(pollMs)
        }
    }

    /** Runs [command] as the shell user (no shell syntax: arguments are split on spaces) and returns its output. */
    fun shell(command: String): String {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().toString(Charsets.UTF_8) }
    }
}
