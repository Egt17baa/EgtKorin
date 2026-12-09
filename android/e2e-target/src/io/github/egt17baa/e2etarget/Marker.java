// SPDX-License-Identifier: Apache-2.0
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
