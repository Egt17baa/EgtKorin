// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.analyzer

import android.os.Build
import android.os.Process

/**
 * Version of the AIDL contract and of the reply's shape: equal to the engine's `scan::reply::PROTOCOL_VERSION`
 * (KorinNativeHostTest checks it against the real library). The client refuses a service that reports another one.
 */
const val ANALYZER_PROTOCOL = 1

/** Android's per-user uid range and its isolated app ids (`Process.FIRST_ISOLATED_UID..LAST_ISOLATED_UID`, hidden). */
private const val PER_USER_RANGE = 100_000
private const val FIRST_ISOLATED_APP_ID = 99_000
private const val LAST_ISOLATED_APP_ID = 99_999

/**
 * True in the isolated `:analyzer` process, the only isolated process of this app (`FileAnalyzerService`). From API 28
 * Android says so ([Process.isIsolated]); on 26 and 27 the uid tells it: an isolated uid's app id is 99000..99999 in
 * every user, so a secondary user's uid (e.g. 1099005) counts too [N16].
 */
fun isAnalyzerProcess(): Boolean =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) Process.isIsolated() else isIsolatedUid(Process.myUid())

/** Whether [uid], in any user, is one of Android's isolated uids. */
internal fun isIsolatedUid(uid: Int): Boolean = uid % PER_USER_RANGE in FIRST_ISOLATED_APP_ID..LAST_ISOLATED_APP_ID
