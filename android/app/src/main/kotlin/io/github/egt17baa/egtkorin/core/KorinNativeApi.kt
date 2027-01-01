// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.core

/**
 * What the app needs from the native engine, so production code can use [KorinNative] and tests a
 * double. Methods throw [KorinException] on every failure, with its [KorinException.kind]: decide by
 * the kind, never by the message. Contract, limits and kinds: docs/formats.md, "Interfaz JNI" and
 * "Errores".
 */
@Suppress("TooManyFunctions") // One function per native entry point.
interface KorinNativeApi {
    /** True when `libkorin_jni.so` is loaded (and so the other methods can be called). */
    fun isEngineAvailable(): Boolean

    /**
     * Verifies the Ed25519 signature of [manifest] against a set of 1 to 8 public keys (64
     * lowercase hex characters each; valid if any of them verifies) and returns the manifest info
     * as JSON. A JSON error in the signed manifest is reported as the fixed `invalid manifest JSON`.
     */
    fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String

    /** Returns normally only if [bytes] has exactly [size] bytes and the SHA-256 [sha256Hex]. */
    fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    )

    /**
     * Same check as [nativeCheckListFile] (same order and messages), but the file is read by the
     * engine from the absolute [path] in 64 KiB chunks, never loaded into the Java heap. At most
     * 64 MiB; the path must name a regular file. Reads the file: call it off the main thread.
     *
     * Kind [KorinErrorKind.IO] means the file could not be read, not that it is wrong (`cannot
     * read list …`: it cannot be opened, or is not a regular file; `read error: …`: a read failed
     * after the open), and `lists.checkListAt` reports it as a storage failure instead of a bad
     * file. Every other kind (size or hash mismatch, bad arguments) means the file does not match.
     */
    fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    )

    /**
     * Loads the list file at the absolute [path] exactly as the filter would and discards it:
     * [kind] `ads`, `trackers`, `phishing` or `malware` is a KFL2 domain set, `hashes` a KHS1 hash
     * set. At most 64 MiB. Returns normally only if it loads. Reads the file: call it off the main
     * thread.
     */
    fun nativeValidateListFile(
        kind: String,
        path: String,
    )

    /**
     * Starts the DNS filter on the tun descriptor [tunFd] with [configJson] (at most 1 MiB) and
     * returns its handle (> 0).
     *
     * **Ownership of [tunFd] passes to the native side on every call, success or failure**: pass
     * `ParcelFileDescriptor.detachFd()` and never use or close that descriptor again. On any error
     * the native side closes it before throwing; on success the filter thread closes it when it
     * stops. Only a negative [tunFd] is refused without closing anything. Reads every list file
     * (up to 64 MiB each): call it off the main thread.
     */
    fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long

    /**
     * Starts the unfiltered pass-through fallback on [tunFd] with [upstreamJson], a JSON array of
     * 1 to 4 `"ip:53"` resolvers (at most 1 MiB). Same ownership rules as [nativeFilterStart].
     */
    fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long

    /**
     * Reloads lists, allowlist and configuration of a running filter without cutting the tunnel.
     * A pass-through handle has no engine to reload: it throws `filter is a pass-through`.
     * On any error (thrown) the filter keeps running with its previous engine and configuration.
     * Reads every list file: call it off the main thread.
     */
    fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    )

    /**
     * Takes up to [max] (≥ 0, capped at 1024) block events as JSON:
     * `{"dropped":n,"events":[{"t":ms,"domain":"…","category":"ads|trackers|phishing|malware",
     * "src":"ip:port","dst":"ip:port"}]}`. A stopped filter returns no events.
     */
    fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String

    /** 0 running, 1 stopped, 2 failed (the thread ended abnormally: stop it and restart). */
    fun nativeFilterStatus(handle: Long): Int

    /**
     * Stops the filter and closes its tun descriptor. Stopping a stopped handle does nothing. Only
     * the call that actually stops the filter waits for its thread to end: a concurrent second call
     * on the same handle returns at once, possibly before the descriptor is closed.
     */
    fun nativeFilterStop(handle: Long)

    /**
     * Opens an app scan context and returns its handle (> 0): validates [trackersJson] (the
     * `trackers.json` asset, at most 1 MiB, format and licence of docs/formats.md) and loads the
     * KHS1 list at the absolute [hashesPath] (at most 64 MiB), or none if it is null. At most 4
     * contexts are open at once (`too many scan contexts`). Reads the hash list: call it off the
     * main thread.
     */
    fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long

    /**
     * Step 1 of an app scan, in the app's process: the SHA-256 of each of one app's APK files (base and splits: 1 to
     * 64 absolute [paths], each at most 4096 bytes), read by the engine from its path, matched against the hash list of
     * the context [scan]. No file is read as a ZIP: the tracker step ([nativeAnalyzeAppFds]) runs only in the isolated
     * analyzer. Returns JSON (docs/formats.md, "Análisis de apps"), with no tracker field:
     * `{"hashes":true,"files":[{"sha256":"<64 hex>"|null,"size":n,"known":false,"issue":null|"<code>"}]}`, `files` in
     * the order of [paths]. A file that cannot be read is reported in `files`, not thrown. [budgetMs] (1 to 600 000,
     * else `budget out of range`; at most 90 s are used) is what is left of the app's time: the deadline is checked
     * before every 64 KiB, so a file still being hashed then is reported with `time_limit` and no hash. Blocks: call it
     * off the main thread.
     */
    fun nativeHashApp(
        scan: Long,
        paths: Array<String>,
        budgetMs: Long,
    ): String

    /**
     * Step 2 of an app scan, **only in the isolated `:analyzer` process**: the trackers in the top-level DEX of the APK
     * files behind [fds] (1 to 64 descriptors, none negative), with the context [scan]'s tracker signatures and what is
     * left of the app's budget: [budgetMs] (1 to 600 000) and [dexBudgetBytes] (0 to 512 MiB). Returns the analyzer's
     * reply (docs/formats.md, "Respuesta del analizador"), which the app must validate with [nativeParseAnalysis]
     * before reading it.
     *
     * **The descriptors are borrowed**: the engine duplicates each one and reads the duplicate with positional reads,
     * so it never closes them and never uses or moves their offsets. The caller owns them (e.g.
     * `ParcelFileDescriptor.getFd()`), keeps them open until this returns and closes them itself. A descriptor that
     * is not a regular file is reported as `unreadable` in the reply. Blocks for at most [budgetMs] plus one DEX: call
     * it off the main thread.
     */
    fun nativeAnalyzeAppFds(
        scan: Long,
        fds: IntArray,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray

    /**
     * The SHA-256 of one file behind [fd], in the app's process, matched against the hash list of the context [scan]
     * (none if it was opened without one). Returns JSON (docs/formats.md, «Interfaz JNI»):
     * `{"hashes":b,"sha256":"<64 hex>"|null,"size":n,"known":b,"issue":null|"<code>"}`. A regular file is read with
     * positional reads; a pipe (what a picker may hand out) is read in order. Over 4 GiB is `too_large`, a deadline
     * met is `time_limit` and a read error is `unreadable`, each with no hash: never a made-up one. [budgetMs] is 1 to
     * 600 000 (at most 120 s are used).
     *
     * **The descriptor is borrowed**: the engine duplicates it, never closes it and never moves its offset (a pipe's
     * data is consumed, as with any read). The caller owns it, keeps it open until this returns and closes it. Blocks:
     * call it off the main thread.
     */
    fun nativeHashFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String

    /**
     * The full analysis of one file, **only in the isolated `:analyzer` process**: rules, entry hashes, APK manifest
     * and trackers, with the context [scan]'s tracker signatures and [budgetMs] (1 to 600 000; the analysis uses at
     * most 60 s). Returns the analyzer's `file` reply (docs/formats.md, «Respuesta del analizador», at most 256 KiB),
     * which the app must validate with [nativeParseAnalysis] before reading it. Only a regular file is analysed;
     * anything else is reported as `unreadable` in the reply. The descriptor is borrowed, as in [nativeHashFd].
     * Blocks: call it off the main thread.
     */
    fun nativeAnalyzeFileFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): ByteArray

    /**
     * The entries of the folder open at [dirFd] (borrowed) by the bytes of their names: with [all], every one; else,
     * only those whose name is not UTF-8. JSON of docs/formats.md, «Nombres que no son UTF-8»; at most 1024 entries
     * and [budgetMs] (1 to 600 000), and it says whether there may be more.
     */
    fun nativeListNames(
        dirFd: Int,
        all: Boolean,
        budgetMs: Long,
    ): String

    /**
     * Opens to read the entry of the folder open at [dirFd] (borrowed) whose [name] is these bytes, in lowercase
     * hexadecimal: a normal file or, with [dir], a folder; never a link. The descriptor is the caller's to close.
     */
    fun nativeOpenName(
        dirFd: Int,
        name: String,
        dir: Boolean,
    ): Int

    /**
     * As [nativeHashFd], for a file of any size (never `too_large`) and for at most 10 minutes: [budgetMs] is 1 to
     * 600 000. In the app's process. It cannot be stopped before its time.
     */
    fun nativeHashLargeFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String

    /**
     * One page of a large file's analysis, **only in the isolated `:analyzer` process**: what about [pageMs] (1 to
     * 600 000) give of it, then a `next` cursor if there is more. [cursor] is `""` for the first page, then the last
     * page's `next` as it came. [budgetMs] (1 to 900 000) is what is left of the time of the whole file. Returns the
     * analyzer's `page` reply (at most 256 KiB), which the app must validate with [nativeParsePage] and the same
     * [cursor]. The descriptor is borrowed, as in [nativeHashFd]. Blocks: call it off the main thread.
     */
    fun nativeAnalyzeFilePage(
        scan: Long,
        fd: Int,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray

    /**
     * Validates, in the app's process, the `page` [reply] that the analyzer gave for [cursor], and returns it as
     * canonical JSON (docs/formats.md). As [nativeParseAnalysis], it throws [KorinException] for anything else.
     */
    fun nativeParsePage(
        reply: ByteArray,
        cursor: String,
    ): String

    /**
     * The name rules on a file's display [name] (at most 4096 UTF-16 units, else kind [KorinErrorKind.LIMIT]): bit 0
     * a misleading double extension, bit 1 direction control characters (U+202A–U+202E, U+2066–U+2069).
     */
    fun nativeNameFindings(name: String): Int

    /**
     * Validates a reply of the isolated analyzer of the [kind] `app` or `file` in the app's
     * process, and returns it as canonical JSON (docs/formats.md, "Respuesta del analizador"). The analyzer is not
     * trusted: a reply over 256 KiB (checked before it is copied), of another kind, protocol or analyzer version, with
     * an unknown field or a value out of its schema throws [KorinException], and the file then counts as not analysed.
     */
    fun nativeParseAnalysis(
        reply: ByteArray,
        kind: String,
    ): String

    /**
     * The engine's `ANALYZER_VERSION`: raised with every change to the analyzer's rules or limits that can alter a
     * result. The app keeps no copy of its own.
     */
    fun nativeAnalyzerVersion(): Int

    /**
     * Whether each of [hashes] (32 bytes each, at most 200 000) is in the context's hash list, in
     * the same order: stored hashes re-matched against a new list without reading any APK again.
     * Throws `scan has no hash list` for a context opened without one. Call it off the main thread.
     */
    fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray

    /**
     * Closes the scan context. Closing a closed handle does nothing; a scan still running on it
     * finishes first. An id never handed out throws `unknown scan handle`.
     */
    fun nativeScanClose(scan: Long)

    /**
     * Opens a phishing checker context and returns its handle (> 0): parses [configJson] (at most
     * 1 MiB, «Comprobador» in docs/formats.md) and loads its lists. A list that is null, cannot be
     * read or does not validate does not fail the open: every check then reports it and is never
     * complete. `allow` must be the user entries `EngineConfig.allow()` sends and `never_block`
     * the output of `EngineConfig.parseNeverBlock`. At most 4 contexts are open at once (`too many
     * check contexts`). Reads the lists: call it off the main thread.
     */
    fun nativeCheckOpen(configJson: String): Long

    /**
     * Checks [text] (at most 65 536 UTF-8 bytes) with the context's lists and returns the report
     * JSON (docs/formats.md, «Comprobador»). [budgetMs] (1..=600 000) starts when the call is
     * entered, not at [nativeCheckOpen]; the links not reached in time are reported, never
     * dropped. A text that is not valid UTF-16 (a lone surrogate) throws `content`. Call it off
     * the main thread.
     */
    fun nativeCheckText(
        check: Long,
        text: String,
        budgetMs: Long,
    ): String

    /**
     * Checks a QR code's content [payload] (at most 4 096 UTF-8 bytes) like [nativeCheckText]:
     * its kind and fields, then its links. A Wi-Fi password never reaches the report.
     */
    fun nativeCheckQr(
        check: Long,
        payload: String,
        budgetMs: Long,
    ): String

    /**
     * Closes the checker context. Closing a closed handle does nothing; a check still running on
     * it finishes first. An id never handed out throws `unknown check handle`.
     */
    fun nativeCheckClose(check: Long)
}
