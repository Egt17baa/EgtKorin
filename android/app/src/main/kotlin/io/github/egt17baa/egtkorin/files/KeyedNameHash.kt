// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Director decisions-7 §37.2: the hash of a path for [EvictedNames], keyed so that no app can choose two names that
 * collide: HMAC-SHA256 (`javax.crypto`, the platform's) over the path's UTF-16 code units, with a 32-byte key from
 * [SecureRandom] made at the first use and held by this object only (one per [LookGate], so one per process), cut to
 * its first 64 bits; 0 is kept for an empty slot and becomes 1. With the key unknown, a collision is chance only.
 * Neither the key nor a hash value is ever traced, logged or stored.
 */
internal class KeyedNameHash(
    private val random: SecureRandom = SecureRandom(),
) {
    private val mac: Mac by lazy {
        val key = ByteArray(KEY_BYTES)
        random.nextBytes(key)
        try {
            Mac.getInstance(ALGORITHM).apply { init(SecretKeySpec(key, ALGORITHM)) }
        } finally {
            key.fill(0)
        }
    }

    /** [path]'s keyed 64-bit hash, never 0. */
    fun of(path: String): Long {
        // UTF-16 code units, two bytes each: one-to-one for every String, unpaired surrogates included.
        val bytes = ByteArray(path.length * 2)
        for (i in path.indices) {
            val c = path[i].code
            bytes[2 * i] = (c ushr BYTE_BITS).toByte()
            bytes[2 * i + 1] = c.toByte()
        }
        val digest = synchronized(this) { mac.doFinal(bytes) }
        var h = 0L
        for (i in 0 until Long.SIZE_BYTES) h = (h shl BYTE_BITS) or (digest[i].toLong() and BYTE_MASK)
        return if (h == 0L) 1L else h
    }

    private companion object {
        const val ALGORITHM = "HmacSHA256"
        const val KEY_BYTES = 32
        const val BYTE_BITS = 8
        const val BYTE_MASK = 0xffL
    }
}
