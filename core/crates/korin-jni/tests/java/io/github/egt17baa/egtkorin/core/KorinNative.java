// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
// Test-only Java stand-in for the app's Kotlin `object KorinNative`: same
// package, class name and native method signatures (Kotlin `ByteArray` is
// `byte[]`, `Long` is `long`), so the JVM resolves the real exported
// `Java_io_github_egt17baa_egtkorin_core_KorinNative_*` symbols.
//
// A Kotlin `object` compiles to a final class with a static `INSTANCE`, and
// its `external fun`s (without @JvmStatic) are *instance* methods: the native
// side receives the singleton as `this` (jobject), not a jclass. This
// stand-in mirrors exactly that shape.
package io.github.egt17baa.egtkorin.core;

public final class KorinNative {
    public static final KorinNative INSTANCE = new KorinNative();

    static {
        System.loadLibrary("korin_jni");
    }

    private KorinNative() {}

    public native String nativeVersion();

    public native String nativeVerifyManifest(String[] publicKeysHex, byte[] sig, byte[] manifest);

    public native void nativeCheckListFile(String sha256Hex, long size, byte[] bytes);

    public native void nativeValidateListFile(String kind, String path);

    public native void nativeCheckListFileAt(String sha256Hex, long size, String path);

    public native long nativeScanOpen(String trackersJson, String hashesPath);

    public native String nativeHashApp(long scan, String[] paths, long budgetMs);

    // Test-only overloads with a looser array type: same short JNI symbol as the real methods (the
    // JVM tries the short name first), so the native side receives arrays holding a non-String /
    // non-byte[] element, which a String[] / byte[][] cannot hold (M10).
    public native String nativeHashApp(long scan, Object[] paths, long budgetMs);

    public native byte[] nativeAnalyzeAppFds(long scan, int[] fds, long budgetMs, long dexBudgetBytes);

    public native String nativeHashFd(long scan, int fd, long budgetMs);

    public native byte[] nativeAnalyzeFileFd(long scan, int fd, long budgetMs);

    public native String nativeHashLargeFd(long scan, int fd, long budgetMs);

    public native byte[] nativeAnalyzeFilePage(long scan, int fd, String cursor, long pageMs, long budgetMs);

    public native String nativeParsePage(byte[] reply, String cursor);

    public native String nativeListNames(int dirFd, boolean all, long budgetMs);

    public native int nativeOpenName(int dirFd, String name, boolean dir);

    public native int nativeNameFindings(String name);

    public native String nativeParseAnalysis(byte[] reply, String kind);

    public native int nativeAnalyzerVersion();

    public native boolean[] nativeMatchHashes(long scan, byte[][] hashes);

    public native boolean[] nativeMatchHashes(long scan, Object[] hashes);

    public native void nativeScanClose(long scan);

    public native long nativeCheckOpen(String configJson);

    public native String nativeCheckText(long check, String text, long budgetMs);

    public native String nativeCheckQr(long check, String payload, long budgetMs);

    public native void nativeCheckClose(long check);

    public native long nativeFilterStart(int tunFd, String configJson);

    public native long nativePassthroughStart(int tunFd, String upstreamJson);

    public native void nativeFilterUpdate(long handle, String configJson);

    public native String nativeFilterPollEvents(long handle, int max);

    public native int nativeFilterStatus(long handle);

    public native void nativeFilterStop(long handle);

    // Exported only with the `jvm-test` feature.
    public native void nativeForcePanic();
}
