// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer

import android.os.Process

/**
 * Version of the AIDL contract (`IFileAnalyzer`), which `protocolVersion()` reports: the client refuses a service that
 * reports another one. 2 since Plan 5c Task 21 (`decodeQr`). Not the engine's `ANALYZER_VERSION` (unchanged, so no
 * stored file is read again; R-99, R-100) nor the reply's format ([ANALYZER_REPLY_VERSION]).
 */
const val ANALYZER_PROTOCOL = 2

/**
 * The `"v"` of the analyzer's file and app replies: equal to the engine's `scan::reply::PROTOCOL_VERSION`
 * (`core/crates/korin-core/src/scan/reply.rs`; KorinNativeHostTest checks it against the real library). It matched
 * [ANALYZER_PROTOCOL] by chance until Task 21; the reply's format did not change.
 */
const val ANALYZER_REPLY_VERSION = 1

/**
 * True in the isolated `:analyzer` process, the only isolated process of this app (`FileAnalyzerService`): Android says
 * so ([Process.isIsolated]), from the uid's app id in every user, so a secondary user's isolated uid counts too [N16].
 */
fun isAnalyzerProcess(): Boolean = Process.isIsolated()
