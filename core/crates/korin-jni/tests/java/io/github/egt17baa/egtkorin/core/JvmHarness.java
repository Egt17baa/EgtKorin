// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
// Test-only harness: calls KorinNative from Java and reports the outcome as a
// string, so the Rust test sees exactly what Kotlin code would catch.
package io.github.egt17baa.egtkorin.core;

public final class JvmHarness {
    private JvmHarness() {}

    /** The kind of the last KorinException [describe] saw on this thread, until [lastKind] reads it. */
    private static final ThreadLocal<String> LAST_KIND = new ThreadLocal<>();

    private static String describe(Throwable t) {
        if (t instanceof KorinException) {
            LAST_KIND.set(((KorinException) t).kind);
            return "KorinException: " + t.getMessage();
        }
        LAST_KIND.set("-");
        return "OTHER " + t.getClass().getName() + ": " + t.getMessage();
    }

    /** The kind of the KorinException of the last call on this thread ("-": another exception; "none": no exception), then forgets it. */
    public static String lastKind() {
        String kind = LAST_KIND.get();
        LAST_KIND.remove();
        return kind == null ? "none" : kind;
    }

    /** `new KorinException(code, message)`'s kind, as the native side builds it. */
    public static String kindOfCode(String code) {
        return new KorinException(code, "m").kind;
    }

    public static String version() {
        try {
            return "OK " + KorinNative.INSTANCE.nativeVersion();
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String verifyManifest(String[] publicKeysHex, byte[] sig, byte[] manifest) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeVerifyManifest(publicKeysHex, sig, manifest);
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

    public static String validateListFile(String kind, String path) {
        try {
            KorinNative.INSTANCE.nativeValidateListFile(kind, path);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String checkListFileAt(String sha256Hex, long size, String path) {
        try {
            KorinNative.INSTANCE.nativeCheckListFileAt(sha256Hex, size, path);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String scanOpen(String trackersJson, String hashesPath) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeScanOpen(trackersJson, hashesPath);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String hashApp(long scan, String[] paths, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeHashApp(scan, paths, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    /** `paths` = { path, Integer 7 }: the second element is not a String. */
    public static String hashAppNonString(long scan, String path) {
        try {
            Object[] paths = {path, Integer.valueOf(7)};
            return "OK " + KorinNative.INSTANCE.nativeHashApp(scan, paths, 90000L);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    /** The reply bytes as UTF-8 text (the reply is JSON). */
    public static String analyzeAppFds(long scan, int[] fds, long budgetMs, long dexBudgetBytes) {
        try {
            byte[] reply = KorinNative.INSTANCE.nativeAnalyzeAppFds(scan, fds, budgetMs, dexBudgetBytes);
            return "OK " + new String(reply, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String hashFd(long scan, int fd, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeHashFd(scan, fd, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    /** The reply bytes as UTF-8 text (the reply is JSON). */
    public static String analyzeFileFd(long scan, int fd, long budgetMs) {
        try {
            byte[] reply = KorinNative.INSTANCE.nativeAnalyzeFileFd(scan, fd, budgetMs);
            return "OK " + new String(reply, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String hashLargeFd(long scan, int fd, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeHashLargeFd(scan, fd, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String analyzeFilePage(long scan, int fd, String cursor, long pageMs, long budgetMs) {
        try {
            byte[] reply = KorinNative.INSTANCE.nativeAnalyzeFilePage(scan, fd, cursor, pageMs, budgetMs);
            return "OK " + new String(reply, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String parsePage(byte[] reply, String cursor) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeParsePage(reply, cursor);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String listNames(int dirFd, int all, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeListNames(dirFd, all != 0, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String openName(int dirFd, String name, int dir) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeOpenName(dirFd, name, dir != 0);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String nameFindings(String name) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeNameFindings(name);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String parseAnalysis(byte[] reply, String kind) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeParseAnalysis(reply, kind);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String analyzerVersion() {
        try {
            return "OK " + KorinNative.INSTANCE.nativeAnalyzerVersion();
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String matchHashes(long scan, byte[][] hashes) {
        try {
            return "OK " + java.util.Arrays.toString(KorinNative.INSTANCE.nativeMatchHashes(scan, hashes));
        } catch (Throwable t) {
            return describe(t);
        }
    }

    /** `hashes` = { 32 zero bytes, "x" }: the second element is not a byte[]. */
    public static String matchHashesNonBytes(long scan) {
        try {
            Object[] hashes = {new byte[32], "x"};
            return "OK " + java.util.Arrays.toString(KorinNative.INSTANCE.nativeMatchHashes(scan, hashes));
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String scanClose(long scan) {
        try {
            KorinNative.INSTANCE.nativeScanClose(scan);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String checkOpen(String configJson) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeCheckOpen(configJson);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String checkText(long check, String text, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeCheckText(check, text, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String checkQr(long check, String payload, long budgetMs) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeCheckQr(check, payload, budgetMs);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    /** `text` with a lone high surrogate after it, then `x`: not valid UTF-16 (Rust strings cannot hold it). */
    public static String checkTextLoneSurrogate(long check, String text, long budgetMs) {
        return checkText(check, text + '\uD83D' + "x", budgetMs);
    }

    /** The same for a QR code's content, with a lone low surrogate. */
    public static String checkQrLoneSurrogate(long check, String payload, long budgetMs) {
        return checkQr(check, payload + '\uDE00', budgetMs);
    }

    /** `count` copies of `unit` (a char, or a surrogate pair written as one string). */
    public static String checkTextRepeated(long check, String unit, int count, long budgetMs) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < count; i++) {
            b.append(unit);
        }
        return checkText(check, b.toString(), budgetMs);
    }

    public static String checkClose(long check) {
        try {
            KorinNative.INSTANCE.nativeCheckClose(check);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String filterStart(int tunFd, String configJson) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeFilterStart(tunFd, configJson);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String passthroughStart(int tunFd, String upstreamJson) {
        try {
            return "OK " + KorinNative.INSTANCE.nativePassthroughStart(tunFd, upstreamJson);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String filterUpdate(long handle, String configJson) {
        try {
            KorinNative.INSTANCE.nativeFilterUpdate(handle, configJson);
            return "OK";
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String filterPollEvents(long handle, int max) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeFilterPollEvents(handle, max);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String filterStatus(long handle) {
        try {
            return "OK " + KorinNative.INSTANCE.nativeFilterStatus(handle);
        } catch (Throwable t) {
            return describe(t);
        }
    }

    public static String filterStop(long handle) {
        try {
            KorinNative.INSTANCE.nativeFilterStop(handle);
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
