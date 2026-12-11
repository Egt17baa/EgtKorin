// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.files

/**
 * Why the file queue scans a set of paths: a watcher saw them ([WATCH]), a recovery scan found them new or changed
 * ([RECOVERY]), the 15-minute check ([PERIODIC]) or a full scan ([FULL]). Every cause follows the same rules
 * (spec Plan 5b §5.1, §5.5); the cause names the pass for its caller and the logs.
 */
enum class ScanCause { WATCH, RECOVERY, PERIODIC, FULL }
