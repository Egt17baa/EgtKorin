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
     * ANALYZER_PROTOCOL 2 (Plan 5c Task 21), and 4 for status 6: the QR codes of one image (at most 32 MiB), within
     * budgetMs (1 to 600 000). Never refused for what the image holds: byte 0 is the status (0 text, 1 none, 2 more than
     * ten + byte 1 the count, 3 unreadable, 4 too large, 5 out of time, 6 two to ten to choose among); with 0, the text
     * as UTF-8 (at most 4 096 bytes); with 6, the codes, their places and their texts as QrReply says.
     */
    byte[] decodeQr(in ParcelFileDescriptor fd, long budgetMs);

    /**
     * ANALYZER_PROTOCOL 3: one page of a large file's analysis, from cursor ("" for the first page, then the "next" of
     * the page before; at most 400 bytes), of about pageMs (1 to 600 000), within budgetMs (1 to 900 000), what is left
     * of the whole file's time. Returns the "page" reply of docs/formats.md, which the app validates with
     * nativeParsePage and the same cursor.
     */
    byte[] analyzeFilePage(in ParcelFileDescriptor fd, String cursor, long pageMs, long budgetMs);
}
