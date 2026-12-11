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
}
