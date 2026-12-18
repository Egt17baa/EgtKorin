// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * R-111's claims (director decisions-7 §30.2.2, §33.3; re-review of lane 1 round 2, m-2): a live holder is taken over
 * only when its path is known to lead elsewhere now. A holder's path whose identity cannot be read (a transient EIO or
 * EACCES on `stat`) is unknown, so the claim is TAKEN (the folder goes to the overflow and a recovery), never a
 * takeover that would create a second observer of the same inode.
 */
class WatchClaimsTest {
    private val key = WatchClaims.Key(1, 42)
    private val first = File("/storage/emulated/0/Download")
    private val second = File("/sdcard/Download")

    @Test
    fun a_holder_whose_path_cannot_be_read_is_not_taken_over() {
        val claims = WatchClaims()
        assertEquals(WatchClaims.Claim.WON, claims.claim(key, "run 1", first) { key })

        assertEquals(WatchClaims.Claim.TAKEN, claims.claim(key, "run 2", second) { null })
    }

    @Test
    fun a_holder_whose_path_now_leads_elsewhere_is_taken_over_and_one_that_still_leads_there_is_not() {
        val claims = WatchClaims()
        claims.claim(key, "run 1", first) { key }

        assertEquals(WatchClaims.Claim.TAKEN, claims.claim(key, "run 2", second) { key })
        assertEquals(WatchClaims.Claim.WON, claims.claim(key, "run 2", second) { WatchClaims.Key(1, 43) })
        assertEquals(WatchClaims.Claim.MINE, claims.claim(key, "run 2", second) { key })
    }

    @Test
    fun a_holder_whose_path_is_gone_is_taken_over() {
        val claims = WatchClaims()
        claims.claim(key, "run 1", first) { key }

        assertEquals(WatchClaims.Claim.WON, claims.claim(key, "run 2", second) { WatchClaims.GONE })
    }
}
