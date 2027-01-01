// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Why the file queue scans a set of paths: a watcher saw them ([WATCH]), a recovery scan found them new or changed
 * ([RECOVERY]), the 15-minute check ([PERIODIC]) or a full scan ([FULL]). Every cause follows the same rules
 * (spec Plan 5b §5.1, §5.5) but one: only [FULL] reads a temporary name, once its file has not changed for a day.
 */
enum class ScanCause { WATCH, RECOVERY, PERIODIC, FULL }
