// SPDX-License-Identifier: Apache-2.0
// Test-only Java stand-in for the app's Kotlin `KorinNative` object: same
// package, class name and native method signatures (Kotlin `ByteArray` is
// `byte[]`, `Long` is `long`), so the JVM resolves the real exported
// `Java_io_github_egt17baa_egtkorin_core_KorinNative_*` symbols.
package io.github.egt17baa.egtkorin.core;

public final class KorinNative {
    static {
        System.loadLibrary("korin_jni");
    }

    private KorinNative() {}

    public static native String nativeVersion();

    public static native String nativeVerifyManifest(String publicHex, byte[] sig, byte[] manifest);

    public static native void nativeCheckListFile(String sha256Hex, long size, byte[] bytes);

    // Exported only with the `jvm-test` feature.
    public static native void nativeForcePanic();
}
