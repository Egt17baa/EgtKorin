// SPDX-License-Identifier: Apache-2.0
// Test-only harness: calls KorinNative from Java and reports the outcome as a
// string, so the Rust test sees exactly what Kotlin code would catch.
package io.github.egt17baa.egtkorin.core;

public final class JvmHarness {
    private JvmHarness() {}

    private static String describe(Throwable t) {
        if (t instanceof KorinException) {
            return "KorinException: " + t.getMessage();
        }
        return "OTHER " + t.getClass().getName() + ": " + t.getMessage();
    }

    public static String version() {
        try {
            return "OK " + KorinNative.INSTANCE.nativeVersion();
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String verifyManifest(String publicHex, byte[] sig, byte[] manifest) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeVerifyManifest(publicHex, sig, manifest);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String checkListFile(String sha256Hex, long size, byte[] bytes) {
        try {
            KorinNative.INSTANCE.nativeCheckListFile(sha256Hex, size, bytes);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String forcePanic() {
        try {
            KorinNative.INSTANCE.nativeForcePanic();
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }
}
