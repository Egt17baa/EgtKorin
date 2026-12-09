// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.e2etarget.tracker;

/**
 * Stands in for a tracker SDK: its type descriptor starts with the prefix of the test's own signature
 * ({@code Lio/github/egt17baa/e2etarget/tracker/}, id {@code e2e-test}). It does nothing; no third-party prefix.
 */
public final class Probe {
    private Probe() {}

    public static String id() {
        return "e2e-test";
    }
}
