// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
