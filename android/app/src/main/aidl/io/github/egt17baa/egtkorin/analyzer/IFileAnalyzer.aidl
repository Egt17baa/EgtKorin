// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.analyzer;

import android.os.ParcelFileDescriptor;

/**
 * The isolated analyzer (FileAnalyzerService, process ":analyzer"; spec Plan 5b §5.1). Only this app may call it.
 * Every descriptor is read-only and opened by the app; the analyzer never gets a path, a name, the hash list or app
 * data. A reply is untrusted: the app validates it with nativeParseAnalysis. A refused call throws
 * SecurityException (another uid), IllegalArgumentException (a value out of range) or IllegalStateException (the
 * engine is not available, or the call is not supported yet).
 */
interface IFileAnalyzer {
    /** ANALYZER_PROTOCOL: the app checks it once per binding, before the first call. */
    int protocolVersion();

    /** One file, within budgetMs (1 to 600 000). Refused until the engine has it (Plan 5b Task 11). */
    byte[] analyzeFile(in ParcelFileDescriptor fd, long budgetMs);

    /**
     * The trackers of one app's APK files: 1 to 64 descriptors, budgetMs 1 to 600 000, dexBudgetBytes 0 to 512 MiB.
     * Returns the "app" reply of docs/formats.md, "Respuesta del analizador".
     */
    byte[] analyzeAppFiles(in ParcelFileDescriptor[] fds, long budgetMs, long dexBudgetBytes);

    /**
     * ANALYZER_PROTOCOL 2 (Plan 5c Task 21): the QR codes of one image (at most 32 MiB), within budgetMs (1 to
     * 600 000). Never refused for what the image holds: byte 0 is the status (0 text, 1 none, 2 several + byte 1 the
     * count, 3 unreadable, 4 too large, 5 out of time) and, only with 0, the text as UTF-8 (at most 4 096 bytes).
     */
    byte[] decodeQr(in ParcelFileDescriptor fd, long budgetMs);
}
