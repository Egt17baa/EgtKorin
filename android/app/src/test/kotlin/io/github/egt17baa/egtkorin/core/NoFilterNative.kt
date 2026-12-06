// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.core

/**
 * Base for test doubles of [KorinNativeApi] that only exercise manifest and list checks: every
 * filter entry point fails loudly, so a test that reaches one by mistake does not pass silently.
 */
abstract class NoFilterNative : KorinNativeApi {
    private fun unused(): Nothing = throw UnsupportedOperationException("filter not used by this test")

    override fun nativeValidateListFile(
        kind: String,
        path: String,
    ): Unit = unused()

    override fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long = unused()

    override fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long = unused()

    override fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    ): Unit = unused()

    override fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String = unused()

    override fun nativeFilterStatus(handle: Long): Int = unused()

    override fun nativeFilterStop(handle: Long): Unit = unused()
}
