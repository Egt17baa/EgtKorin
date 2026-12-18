// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * The smallest HTTP/1.1 server that a `DownloadManager` download needs (row 3 of [RealtimeMatrixTest]; no library):
 * on 127.0.0.1, a random port, every `GET` answered `200` with [body] and `Connection: close`, each connection on its
 * own thread. The device's download service reaches it on the loopback, so the download needs no
 * internet. [requests] counts the requests answered.
 *
 * With [pauseAfterHalfMs] > 0 (row 3b, director decisions 7 §18.2: the ordinary slow download) the body is sent in two
 * halves: the first, flushed, then a pause of that long, then the rest, on the same connection (the length is the
 * whole body's from the start, as a real server sends it). Each request's pause, as measured around it, is kept in
 * [pausesMs] (review-mx2 m1: row 3b asserts the pause happened).
 */
class LoopbackHttpServer(
    private val body: ByteArray,
    private val pauseAfterHalfMs: Long = 0,
) : Closeable {
    private val socket = ServerSocket(0, BACKLOG, InetAddress.getByName(LOOPBACK))
    val requests = AtomicInteger()

    /** Each answered request's measured pause between the two halves, in ms (none when [pauseAfterHalfMs] is 0). */
    val pausesMs: MutableList<Long> = CopyOnWriteArrayList()

    /** The URL of [path] on this server. */
    fun url(path: String): String = "http://$LOOPBACK:${socket.localPort}/$path"

    private val acceptor =
        thread(name = "e2e-http", isDaemon = true) {
            while (!socket.isClosed) {
                val client =
                    try {
                        socket.accept()
                    } catch (_: SocketException) {
                        break // closed
                    }
                // Each client on its own thread (decisions-7 §33.4: 100 downloads a server, each pausing up to X +
                // 100 ms, would otherwise queue behind one another past the download service's timeouts).
                thread(name = "e2e-http-client", isDaemon = true) {
                    try {
                        client.use(::answer)
                    } catch (_: IOException) {
                        // A client that went away: the download service tries again.
                    }
                }
            }
        }

    private fun answer(client: Socket) {
        client.soTimeout = READ_TIMEOUT_MS
        val request = readHead(client.getInputStream())
        val head =
            if (request.startsWith("GET ")) {
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: ${body.size}\r\n" +
                    "Connection: close\r\n\r\n"
            } else {
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        val out = client.getOutputStream()
        out.write(head.toByteArray(Charsets.US_ASCII))
        if (request.startsWith("GET ")) {
            val half = if (pauseAfterHalfMs > 0) body.size / 2 else body.size
            out.write(body, 0, half)
            out.flush()
            if (half < body.size) {
                val paused = System.nanoTime()
                Thread.sleep(pauseAfterHalfMs)
                pausesMs += (System.nanoTime() - paused) / NANOS_PER_MS
                out.write(body, half, body.size - half)
            }
        }
        out.flush()
        requests.incrementAndGet()
    }

    /** The request's head, up to the blank line (at most [MAX_HEAD] bytes). */
    private fun readHead(input: InputStream): String {
        val head = StringBuilder()
        while (head.length < MAX_HEAD && !head.endsWith("\r\n\r\n")) {
            val b = input.read()
            if (b < 0) break
            head.append(b.toChar())
        }
        return head.toString()
    }

    override fun close() {
        socket.close()
        acceptor.join(JOIN_MS)
    }

    private companion object {
        const val LOOPBACK = "127.0.0.1"
        const val BACKLOG = 128
        const val READ_TIMEOUT_MS = 10_000
        const val MAX_HEAD = 16_384
        const val JOIN_MS = 2_000L
        const val NANOS_PER_MS = 1_000_000L
    }
}
