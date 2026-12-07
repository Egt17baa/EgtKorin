// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.Closeable
import java.io.FileDescriptor
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * A stand-in for the VPN's tun descriptor, so the real engine runs on the device without the system's VPN
 * consent: one end of a `SOCK_SEQPACKET` socket pair goes to `nativeFilterStart`, the test keeps the
 * other. Like a tun, it carries whole IP packets, one per read or write, and the engine's end is
 * non-blocking (Android opens the tun with `O_NONBLOCK`). A reader thread hands each reply to the queue
 * of its UDP destination port ([register]).
 */
class FakeTun : Closeable {
    private val ours = FileDescriptor()
    private val theirs = FileDescriptor()
    private val engineFdTaken = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val queues = ConcurrentHashMap<Int, LinkedBlockingQueue<ByteArray>>()
    private val readerError = AtomicReference<Throwable?>(null)

    /** Replies whose destination port had no queue. */
    val unrouted = AtomicLong()

    private val reader = Thread(::readLoop, "fake-tun-reader")

    init {
        // SOCK_NONBLOCK in the type is O_NONBLOCK on Linux; OsConstants.SOCK_NONBLOCK only exists from API 29.
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_SEQPACKET or OsConstants.O_NONBLOCK, 0, ours, theirs)
        reader.isDaemon = true
        reader.start()
    }

    /** The engine's end, detached: `nativeFilterStart` owns and closes it. Only once. */
    fun takeEngineFd(): Int {
        check(engineFdTaken.compareAndSet(false, true)) { "the engine end was already taken" }
        val fd = ParcelFileDescriptor.dup(theirs).detachFd()
        Os.close(theirs)
        return fd
    }

    /** A queue that receives every reply sent to UDP [port]. */
    fun register(port: Int): LinkedBlockingQueue<ByteArray> = queues.getOrPut(port) { LinkedBlockingQueue() }

    /** Writes one packet; waits (bounded) while the socket buffer is full. */
    fun send(packet: ByteArray) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(SEND_TIMEOUT_MS)
        while (true) {
            try {
                Os.write(ours, packet, 0, packet.size)
                return
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw e
            }
            check(System.nanoTime() < deadline) { "the engine did not read from the tun for $SEND_TIMEOUT_MS ms" }
            poll(OsConstants.POLLOUT.toShort())
        }
    }

    /** What ended the reader thread early, if anything. */
    fun readerFailure(): Throwable? = readerError.get()

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        reader.join(READER_JOIN_MS)
        Os.close(ours)
        if (!engineFdTaken.get()) Os.close(theirs)
    }

    private fun readLoop() {
        val buffer = ByteArray(MAX_PACKET)
        try {
            var open = true
            while (open && !closed.get()) {
                if (poll(OsConstants.POLLIN.toShort())) open = readOne(buffer)
            }
        } catch (e: ErrnoException) {
            readerError.set(e)
        }
    }

    /** Reads and routes one packet; false once the engine closed its end. */
    private fun readOne(buffer: ByteArray): Boolean {
        val n =
            try {
                Os.read(ours, buffer, 0, buffer.size)
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw e
                return true
            }
        if (n > 0) {
            val packet = buffer.copyOf(n)
            val queue = DnsWire.udpPayload(packet)?.first?.let { queues[it] }
            if (queue == null) unrouted.incrementAndGet() else queue.add(packet)
        }
        return n > 0
    }

    /** Waits up to [POLL_MS] for [events] on our end; true if one is ready. */
    private fun poll(events: Short): Boolean {
        val fd = StructPollfd()
        fd.fd = ours
        fd.events = events
        return try {
            Os.poll(arrayOf(fd), POLL_MS) > 0
        } catch (e: ErrnoException) {
            if (e.errno != OsConstants.EINTR) throw e
            false
        }
    }

    private companion object {
        const val MAX_PACKET = 65_536
        const val POLL_MS = 100
        const val SEND_TIMEOUT_MS = 5_000L
        const val READER_JOIN_MS = 2_000L
    }
}
