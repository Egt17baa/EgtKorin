// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2etarget;

import io.github.egt17baa.e2etarget.tracker.Probe;

/** The fabricated target's own class: nothing runs it (the APK has no component). */
public final class Marker {
    private Marker() {}

    /** A fixed text that names the tracker class, so the DEX refers to it from outside its package too. */
    public static String describe() {
        return "EgtKorin end-to-end target, " + Probe.id();
    }
}
