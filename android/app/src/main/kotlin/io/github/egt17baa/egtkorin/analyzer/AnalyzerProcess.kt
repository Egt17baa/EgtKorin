// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.Process

/**
 * Version of the AIDL contract and of the reply's shape: equal to the engine's `scan::reply::PROTOCOL_VERSION`
 * (KorinNativeHostTest checks it against the real library). The client refuses a service that reports another one.
 */
const val ANALYZER_PROTOCOL = 1

/**
 * True in the isolated `:analyzer` process, the only isolated process of this app (`FileAnalyzerService`): Android says
 * so ([Process.isIsolated]), from the uid's app id in every user, so a secondary user's isolated uid counts too [N16].
 */
fun isAnalyzerProcess(): Boolean = Process.isIsolated()
