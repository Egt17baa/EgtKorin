// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2ewriter;

import android.app.DownloadManager;
import android.content.ContentProvider;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.FileObserver;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.system.ErrnoException;
import android.system.Os;
import android.system.StructStat;
import android.util.Log;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * «The other app» of RealtimeMatrixTest (director decisions 7 §12.2): each {@link #call} method makes a file arrive
 * the way another app makes it arrive, as this app's own uid and process. Paths are relative to the primary shared
 * storage ({@code /storage/emulated/0}) and never hold {@code ..}. Every method answers a Bundle with {@code ok}
 * (and {@code error} when false), never throws for an I/O failure, so that CI's {@code adb shell content call} prints
 * the reason. Files hold a short text, or the EICAR test string (built here from two halves, never stored whole).
 *
 * <p>Methods: {@code write} (arg: path; extras {@code eicar}, {@code mkdirs}), {@code write_eicar} (arg: path, its
 * folders made: for the shell), {@code write_rename} (arg: final path; extra {@code temp}: the temporary path),
 * {@code write_slow} (arg: path; extras {@code pauseMs}, {@code eicar}, true when absent: EICAR or the file's line of
 * text by one open stream, half, a pause, the rest; answers {@code gapMs}),
 * {@code mkdirs}, {@code move} (arg: from; extra {@code to}), {@code delete_tree}, {@code burst} (arg: folder; extras
 * {@code count}, {@code eicarLast}; answers {@code ms}), {@code media_store} (arg: display name; extras
 * {@code relative}, {@code eicar}; answers {@code path}), {@code download} (arg: URL; extra {@code name}; answers
 * {@code id}), {@code download_status} (arg: id; answers {@code status}, {@code reason}, {@code uri}) and
 * {@code read_back} (extra {@code paths}; answers {@code lines}: each path's stat and bytes read, row 8's diagnostic),
 * {@code media_store_slow} (arg: display name; extras {@code relative}, {@code pauseMs}; answers {@code path}),
 * and director decisions-7 §25.4/§25.5's {@code writes} (arg: folder; extras {@code pausesMs}, {@code each},
 * {@code emptyFirst}; answers {@code count}), §48.4's {@code save_as} (arg: folder; extras {@code pausesMs},
 * {@code each}, {@code reopenMs}; answers {@code count}), {@code hold} / {@code release} (arg: path),
 * {@code hold_late} (arg: path; extra {@code waitMs}), {@code hold_part} / {@code hold_rest} (arg: path),
 * {@code self_look} (arg: folder; extra {@code tries}; answers {@code name}, {@code tries}, {@code stuck}) and
 * {@code media_row} (arg: path; answers {@code uri}, {@code size}), and §27.3's {@code looked_burst} (arg: folder;
 * extra {@code count}; answers {@code looked}; extra {@code prefixCount}: §43.6's two-write files under {@code two/}
 * with a second looker, answers {@code prefix}), and the looker's {@code looker_start} (arg: folder; extra
 * {@code look}: §36.2, read each new name's attributes at its CREATE), {@code looker_state} and {@code looker_stop}
 * (arg: folder; answer its state, with {@code looked}; extra {@code modifyByName}: also the MODIFY count of each name)
 * and {@code looker_lines} (arg: folder; extras {@code from}, {@code count}; answers {@code lines}, a piece of the
 * names' events, and {@code total}). A stopped looker still answers both until the next {@code looker_start} on its
 * folder (director decisions-7 §42.2 H-2: one answer with every name was larger than a binder transaction).
 * {@code resolve} (arg: a name; answers {@code address}) asks Android's resolver as this app: WorkProfileTest.
 */
public final class WriterProvider extends ContentProvider {
    private static final long MAX_PAUSE_MS = 60_000L;
    /** How long the positive control's looker may still read the burst's last names after it ends. */
    private static final long LOOKER_DRAIN_MS = 2_000L;
    private static final long SELF_LOOK_PAUSE_MS = 50L;
    /** Director decisions-7 §33.2: the most files {@code self_look} writes until one is stuck by its own look. */
    private static final int MAX_SELF_LOOK_TRIES = 2_000;
    /**
     * Director decisions-7 §33.2: the positive control's looker writes each name's events here (this app's files),
     * read by the host as root, so the oracle tells a stuck file that showed MODIFY from one that did not.
     */
    static final String PC_EVENTS = "pc-events.txt";
    /**
     * Director decisions-7 §42.2 H-4: the positive control is a race; per name, the microseconds from just before
     * its create to the looker's stat of it, and whether that stat ended before the file's close. This app's files.
     */
    static final String PC_TIMING = "pc-timing.txt";
    /** §43.6: what the second looker read of each two-write file of the positive control. */
    static final String PC_PREFIX = "pc-prefix.txt";
    /**
     * Director decisions-7 §44.5 H-C: how long a two-write file's writer waits for the looker's answer (its stat of
     * the file, asked after the first write) before its second write. A later answer is not «between the writes».
     */
    private static final long PREFIX_ANSWER_MS = 2_000L;
    /** §42.2 H-2: the most names one {@code looker_lines} answer carries (about 100 KB of a 1 MB transaction). */
    private static final int LOOKER_PAGE_MAX = 500;
    private static final String TAG = "EgtKorinE2E";
    /** §28.1.2: the size of each write of {@code big_writes}, and the largest file it writes. */
    private static final int BIG_CHUNK = 8 * 1024;
    private static final long BIG_MAX = 64L * 1024 * 1024;
    private static final Map<String, FileOutputStream> HELD = new ConcurrentHashMap<>();
    private static final Map<String, Looker> LOOKERS = new ConcurrentHashMap<>();
    /** §42.2 H-2: the lookers stopped and not started again: their state is still read, in pieces. */
    private static final Map<String, Looker> STOPPED = new ConcurrentHashMap<>();
    private static final List<String> CALLERS = Arrays.asList("io.github.egt17baa.egtkorin", "com.android.shell");

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        String caller = getCallingPackage();
        if (caller == null || !CALLERS.contains(caller)) {
            throw new SecurityException("e2e writer: caller " + caller + " not allowed");
        }
        Bundle in = extras == null ? new Bundle() : extras;
        Bundle out = new Bundle();
        try {
            dispatch(method, arg, in, out);
            out.putBoolean("ok", true);
        } catch (IOException | RuntimeException e) {
            out.putBoolean("ok", false);
            out.putString("error", method + ": " + e);
        }
        return out;
    }

    private void dispatch(String method, String arg, Bundle in, Bundle out) throws IOException {
        switch (method) {
            case "write":
                write(file(arg), in.getBoolean("eicar"), in.getBoolean("mkdirs"));
                break;
            case "write_eicar":
                write(file(arg), true, true);
                break;
            case "write_rename":
                writeRename(file(in.getString("temp")), file(arg), in.getBoolean("eicar"));
                break;
            case "write_slow":
                out.putLong("gapMs", writeSlow(file(arg), in.getLong("pauseMs"), in.getBoolean("eicar", true)));
                break;
            case "mkdirs":
                mkdirs(file(arg));
                break;
            case "move":
                move(file(arg), file(in.getString("to")));
                break;
            case "delete_tree":
                deleteTree(file(arg));
                break;
            case "burst":
                out.putLong("ms", burst(file(arg), in.getInt("count"), in.getBoolean("eicarLast")));
                break;
            case "looked_burst":
                out.putInt("looked", lookedBurst(arg, in.getInt("count"), new File(getContext().getFilesDir(), PC_EVENTS),
                        new File(getContext().getFilesDir(), PC_TIMING), out));
                // Director decisions-7 §43.6: after the burst, the two-write files and their own looker.
                out.putString("prefix", twoWrites(new File(file(arg), "two"), in.getInt("prefixCount", 0),
                        new File(getContext().getFilesDir(), PC_PREFIX)));
                break;
            case "media_store":
                out.putString("path", mediaStore(arg, in.getString("relative"), in.getBoolean("eicar")));
                break;
            case "download":
                out.putLong("id", download(arg, in.getString("name")));
                break;
            case "media_store_slow":
                out.putString("path", mediaStoreSlow(arg, in.getString("relative"), in.getLong("pauseMs")));
                break;
            case "read_back":
                out.putStringArray("lines", readBack(in.getStringArray("paths")));
                break;
            case "download_status":
                downloadStatus(Long.parseLong(arg), out);
                break;
            case "writes":
                out.putInt("count", writes(file(arg), in.getLongArray("pausesMs"), in.getInt("each", 1),
                        in.getBoolean("emptyFirst")));
                break;
            case "save_as":
                out.putInt("count", saveAs(file(arg), in.getLongArray("pausesMs"), in.getInt("each", 1),
                        in.getLong("reopenMs")));
                break;
            case "hold":
                hold(file(arg));
                break;
            case "release":
                release(file(arg));
                break;
            case "hold_late":
                holdLate(file(arg), in.getLong("waitMs"));
                break;
            case "hold_part":
                holdPart(file(arg));
                break;
            case "hold_rest":
                holdRest(file(arg));
                break;
            case "self_look":
                selfLook(file(arg), in.getInt("tries", 1), out);
                break;
            case "resolve":
                out.putString("address", InetAddress.getByName(arg).getHostAddress());
                break;
            case "media_row":
                mediaRow(file(arg), out);
                break;
            case "media_burst":
                out.putLong("ms", mediaBurst(arg, in.getInt("count"), in.getString("prefix", "m"),
                        in.getBoolean("pending")));
                break;
            case "media_writes":
                out.putInt("count", mediaWrites(arg, in.getLongArray("pausesMs"), in.getInt("each", 1),
                        in.getBoolean("openFirst")));
                break;
            case "looker_start":
                lookerStart(arg, in.getBoolean("look", false));
                break;
            case "looker_state":
                lookerState(arg, false, in.getBoolean("modifyByName", false), out);
                answered(method, arg, out);
                break;
            case "looker_stop":
                lookerState(arg, true, in.getBoolean("modifyByName", false), out);
                answered(method, arg, out);
                break;
            case "looker_lines":
                lookerLines(arg, in.getInt("from", 0), in.getInt("count", LOOKER_PAGE_MAX), out);
                answered(method, arg, out);
                break;
            case "big_writes":
                out.putLong("ms", bigWrites(file(arg), in.getInt("files", 1), in.getLong("bytes"),
                        in.getInt("chunk", BIG_CHUNK)));
                break;
            default:
                throw new IllegalArgumentException("unknown method " + method);
        }
    }

    /**
     * Row 8's diagnostic (director decisions-7 §18.1, step 0): each path as this app sees it, one line each, in order:
     * {@code s=<stat size> m=<mtime ns> c=<ctime ns> i=<inode> read=<bytes read>}, or {@code stat=<error>} and
     * {@code read=<error>}. It only reads.
     */
    private static String[] readBack(String[] relatives) {
        if (relatives == null) throw new IllegalArgumentException("no paths");
        String[] lines = new String[relatives.length];
        for (int i = 0; i < relatives.length; i++) {
            File file = file(relatives[i]);
            String stat;
            try {
                StructStat st = Os.stat(file.getPath());
                stat = "s=" + st.st_size + " m=" + (st.st_mtim.tv_sec * 1_000_000_000L + st.st_mtim.tv_nsec)
                        + " c=" + (st.st_ctim.tv_sec * 1_000_000_000L + st.st_ctim.tv_nsec) + " i=" + st.st_ino;
            } catch (ErrnoException e) {
                stat = "stat=" + e.errno;
            }
            String read;
            try (FileInputStream input = new FileInputStream(file)) {
                long n = 0;
                byte[] buffer = new byte[4096];
                for (int r = input.read(buffer); r >= 0; r = input.read(buffer)) n += r;
                read = "read=" + n;
            } catch (IOException e) {
                read = "read=" + e.getClass().getSimpleName();
            }
            lines[i] = stat + " " + read;
        }
        return lines;
    }

    /** A path under the primary shared storage; {@code ..}, an absolute path or nothing is refused. */
    private static File file(String relative) {
        if (relative == null || relative.isEmpty() || relative.startsWith("/")) {
            throw new IllegalArgumentException("not a relative path: " + relative);
        }
        for (String part : relative.split("/")) {
            if (part.equals("..")) throw new IllegalArgumentException("no ..: " + relative);
        }
        return new File(Environment.getExternalStorageDirectory(), relative);
    }

    static byte[] eicar() {
        String head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        String tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$" + "H+H*";
        return (head + tail).getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] content(File file, boolean eicar) {
        if (eicar) return eicar();
        return ("EgtKorin e2e writer " + file.getName() + "\n").getBytes(StandardCharsets.UTF_8);
    }

    private static void mkdirs(File dir) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("mkdirs failed: " + dir);
    }

    private static void write(File file, boolean eicar, boolean makeDirs) throws IOException {
        if (makeDirs) mkdirs(file.getParentFile());
        writeBytes(file, content(file, eicar), true);
    }

    private static void writeBytes(File file, byte[] bytes, boolean sync) throws IOException {
        try (FileOutputStream stream = new FileOutputStream(file)) {
            stream.write(bytes);
            if (sync) stream.getFD().sync();
        }
    }

    /** A browser's download: the whole file under [temp], then renamed to [file] in one step. */
    private static void writeRename(File temp, File file, boolean eicar) throws IOException {
        writeBytes(temp, content(file, eicar), true);
        if (!temp.renameTo(file)) throw new IOException("rename failed: " + temp + " -> " + file);
    }

    /**
     * The ordinary slow download (director decisions 7 §18.2, row 3b): EICAR into [file] by one open stream, the first
     * half written and synced, then [pauseMs] (at most a minute) with the file open, then the rest, synced, closed.
     * Returns the time between the end of the first half and the start of the rest, in ms, as measured here.
     */
    private static long writeSlow(File file, long pauseMs, boolean eicar) throws IOException {
        if (pauseMs < 0 || pauseMs > MAX_PAUSE_MS) throw new IllegalArgumentException("pauseMs: " + pauseMs);
        byte[] bytes = content(file, eicar);
        int half = bytes.length / 2;
        try (FileOutputStream stream = new FileOutputStream(file)) {
            stream.write(bytes, 0, half);
            stream.getFD().sync();
            long paused = SystemClock.elapsedRealtime();
            SystemClock.sleep(pauseMs);
            long gap = SystemClock.elapsedRealtime() - paused;
            stream.write(bytes, half, bytes.length - half);
            stream.getFD().sync();
            return gap;
        }
    }

    private static void move(File from, File to) throws IOException {
        if (!from.renameTo(to)) throw new IOException("move failed: " + from + " -> " + to);
    }

    private static void deleteTree(File file) throws IOException {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (file.exists() && !file.delete()) throw new IOException("delete failed: " + file);
    }

    /** [count] files written back to back into [dir] (made first), the EICAR one last when asked; the time taken. */
    private static long burst(File dir, int count, boolean eicarLast) throws IOException {
        return burst(dir, count, eicarLast, null, null);
    }

    /**
     * {@link #burst(File, int, boolean)}; with [createdNs] and [closedNs] (§42.2 H-4), each file's
     * {@link System#nanoTime} just before its create and just after its close, by its number.
     */
    private static long burst(File dir, int count, boolean eicarLast, long[] createdNs, long[] closedNs)
            throws IOException {
        mkdirs(dir);
        long start = SystemClock.elapsedRealtime();
        for (int i = 0; i < count; i++) {
            File file = new File(dir, String.format(java.util.Locale.ROOT, "f-%05d.txt", i));
            byte[] bytes = content(file, false);
            if (createdNs != null) createdNs[i] = System.nanoTime();
            writeBytes(file, bytes, false);
            if (closedNs != null) closedNs[i] = System.nanoTime();
        }
        if (eicarLast) writeBytes(new File(dir, "f-last.com"), eicar(), true);
        return SystemClock.elapsedRealtime() - start;
    }

    /**
     * Director decisions-7 §27.3, the positive control of the device oracle: [count] files written back to back into
     * [dir] (made first) as {@link #burst} does, while a {@link FileObserver} in this app (a process other than
     * EgtKorin's) reads each new name's attributes once at its CREATE. Measured afterwards by the host: files whose
     * size through the mount differs from their size on the lower file system. Answers how many names were read. The
     * looker also records CREATE, MODIFY and CLOSE_WRITE by name (director decisions-7 §33.2: whether a stuck file
     * showed MODIFY, `stuck_modify`), written as the oracle's event lines into [events].
     */
    private static int lookedBurst(String relative, int count, File events, File timing, Bundle answer)
            throws IOException {
        File dir = file(relative);
        mkdirs(dir);
        Looker observer = new Looker(dir, relative, true);
        long[] createdNs = new long[count];
        long[] closedNs = new long[count];
        observer.startWatching();
        try {
            burst(dir, count, false, createdNs, closedNs);
            SystemClock.sleep(LOOKER_DRAIN_MS);
        } finally {
            observer.stopWatching();
        }
        try (FileOutputStream out = new FileOutputStream(events)) {
            for (String line : observer.allLines()) out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        }
        answer.putString("timing", timing(observer, createdNs, closedNs, timing));
        return observer.looked();
    }

    /**
     * §42.2 H-4: one line per file into [file] ({@code t <name> create_to_stat_us=<n> stat_before_close=<yes|no>}, or
     * {@code stat=none} for a name the looker did not read), and the summary the script logs.
     */
    private static String timing(Looker observer, long[] createdNs, long[] closedNs, File file) throws IOException {
        List<Long> micros = new ArrayList<>();
        int beforeClose = 0;
        int unread = 0;
        try (FileOutputStream out = new FileOutputStream(file)) {
            for (int i = 0; i < createdNs.length; i++) {
                String name = String.format(java.util.Locale.ROOT, "f-%05d.txt", i);
                Long statNs = observer.statNs(name);
                String line;
                if (statNs == null) {
                    unread++;
                    line = "t " + name + " stat=none";
                } else {
                    long us = (statNs - createdNs[i]) / 1_000L;
                    boolean early = statNs < closedNs[i];
                    if (early) beforeClose++;
                    micros.add(us);
                    line = "t " + name + " create_to_stat_us=" + us + " stat_before_close=" + (early ? "yes" : "no");
                }
                out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            }
        }
        Collections.sort(micros);
        if (micros.isEmpty()) return "timed=0,unread=" + unread;
        return "timed=" + micros.size() + ",unread=" + unread + ",min_us=" + micros.get(0) + ",p50_us="
                + micros.get(micros.size() / 2) + ",max_us=" + micros.get(micros.size() - 1) + ",before_close="
                + beforeClose;
    }

    /**
     * Director decisions-7 §43.6 («no frozen prefix» was never established; the positive control's looker reads at the
     * CREATE, before any byte): [count] files written into [dir] (made first) in two parts by one open stream. §44.5
     * H-C, a handshake (facts run 093ad8b: with a looker driven by MODIFY and a 200 ms wait, 0 to 31 of 500 stats came
     * between the writes): after the first part the writer asks a second looker in this app to stat the name, waits
     * for its answer (at most {@link #PREFIX_ANSWER_MS}), then writes the second part and closes. Measured afterwards
     * by the host: a file whose size through the mount is above 0 and below its size on the lower file system. One
     * line per
     * file into [file] ({@code p <name> first=<bytes> full=<bytes> stat_size=<n|none> stat_between=<yes|no>}); answers
     * the summary: files, names read, reads that came between the two writes, and reads that gave 0 or the first part.
     */
    private static String twoWrites(File dir, int count, File file) throws IOException {
        if (count <= 0) return "files=0";
        mkdirs(dir);
        PrefixLooker looker = new PrefixLooker(dir);
        int stat = 0;
        int between = 0;
        int zero = 0;
        int first = 0;
        try (FileOutputStream out = new FileOutputStream(file)) {
            for (int i = 0; i < count; i++) {
                String name = String.format(java.util.Locale.ROOT, "p-%05d.txt", i);
                File target = new File(dir, name);
                byte[] bytes = content(target, false);
                int half = bytes.length / 2;
                boolean asked;
                try (FileOutputStream stream = new FileOutputStream(target)) {
                    stream.write(bytes, 0, half);
                    asked = looker.ask(name, PREFIX_ANSWER_MS);
                    stream.write(bytes, half, bytes.length - half);
                }
                Long size = looker.size(name);
                // Review hz M-4: an answer with no size (the stat failed: -1) is no stat between the writes.
                boolean early = asked && size != null && size >= 0L;
                if (size != null) stat++;
                if (early) between++;
                if (size != null && size == 0L) zero++;
                if (size != null && size == half) first++;
                out.write(("p " + name + " first=" + half + " full=" + bytes.length + " stat_size="
                        + (size == null ? "none" : String.valueOf(size)) + " stat_between=" + (early ? "yes" : "no")
                        + "\n").getBytes(StandardCharsets.UTF_8));
            }
        } finally {
            looker.stop(LOOKER_DRAIN_MS);
        }
        return "files=" + count + ",stat=" + stat + ",between=" + between + ",stat_zero=" + zero + ",stat_first="
                + first;
    }

    /**
     * §43.6's second looker, §44.5 H-C: asked by the writer after a file's first write, it reads that name's attributes
     * once, on its own thread, and answers; the writer's second write waits for the answer.
     */
    private static final class PrefixLooker {
        private final File dir;
        private final Map<String, Long> sizes = new java.util.HashMap<>();
        private final ExecutorService thread = Executors.newSingleThreadExecutor();

        PrefixLooker(File dir) {
            this.dir = dir;
        }

        /** Whether the looker read [name] and answered within [ms]; a later answer is still recorded. */
        boolean ask(String name, long ms) {
            Future<?> answer = thread.submit(() -> look(name));
            try {
                answer.get(ms, TimeUnit.MILLISECONDS);
                return true;
            } catch (TimeoutException | ExecutionException e) {
                return false;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        private void look(String name) {
            long size;
            try {
                size = Os.stat(new File(dir, name).getPath()).st_size;
            } catch (ErrnoException e) {
                size = -1L;
            }
            synchronized (this) {
                sizes.put(name, size);
            }
        }

        synchronized Long size(String name) {
            return sizes.get(name);
        }

        /** No more asks; the answers still owed get at most [ms]. */
        void stop(long ms) {
            thread.shutdown();
            try {
                thread.awaitTermination(ms, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** A file inserted through MediaStore's Downloads and written by its stream, as a pending item then published. */
    private String mediaStore(String name, String relative, boolean eicar) throws IOException {
        ContentResolver resolver = getContext().getContentResolver();
        Uri collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, relative == null ? "Download/" : relative);
        values.put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri item = resolver.insert(collection, values);
        if (item == null) throw new IOException("MediaStore insert refused");
        try (OutputStream stream = resolver.openOutputStream(item, "w")) {
            if (stream == null) throw new IOException("MediaStore stream not opened");
            stream.write(content(new File(name), eicar));
        }
        ContentValues published = new ContentValues();
        published.put(MediaStore.MediaColumns.IS_PENDING, 0);
        resolver.update(item, published, null, null);
        try (Cursor c = resolver.query(item, new String[] {MediaStore.MediaColumns.DATA}, null, null, null)) {
            return c != null && c.moveToFirst() ? c.getString(0) : null;
        }
    }

    /**
     * Row 8's step 0 (director decisions-7 §22.2.3): a text file inserted through MediaStore under [relative] and
     * written by one descriptor in two parts, synced, with a pause of [pauseMs] between them, then published; its path.
     */
    private String mediaStoreSlow(String name, String relative, long pauseMs) throws IOException {
        if (pauseMs < 0 || pauseMs > MAX_PAUSE_MS) throw new IllegalArgumentException("pauseMs: " + pauseMs);
        ContentResolver resolver = getContext().getContentResolver();
        Uri collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, relative == null ? "Download/" : relative);
        values.put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri item = resolver.insert(collection, values);
        if (item == null) throw new IOException("MediaStore insert refused");
        byte[] bytes = content(new File(name), false);
        int half = bytes.length / 2;
        try (ParcelFileDescriptor pfd = resolver.openFileDescriptor(item, "w")) {
            if (pfd == null) throw new IOException("MediaStore descriptor not opened");
            FileOutputStream stream = new FileOutputStream(pfd.getFileDescriptor());
            stream.write(bytes, 0, half);
            stream.getFD().sync();
            SystemClock.sleep(pauseMs);
            stream.write(bytes, half, bytes.length - half);
            stream.getFD().sync();
        }
        ContentValues published = new ContentValues();
        published.put(MediaStore.MediaColumns.IS_PENDING, 0);
        resolver.update(item, published, null, null);
        try (Cursor c = resolver.query(item, new String[] {MediaStore.MediaColumns.DATA}, null, null, null)) {
            return c != null && c.moveToFirst() ? c.getString(0) : null;
        }
    }

    /** A real DownloadManager download of [url] into Download/[name]; its id. */
    private long download(String url, String name) {
        DownloadManager manager = getContext().getSystemService(DownloadManager.class);
        DownloadManager.Request request =
                new DownloadManager.Request(Uri.parse(url))
                        .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name)
                        .setAllowedOverMetered(true)
                        .setAllowedOverRoaming(true);
        return manager.enqueue(request);
    }

    private void downloadStatus(long id, Bundle out) throws IOException {
        DownloadManager manager = getContext().getSystemService(DownloadManager.class);
        try (Cursor c = manager.query(new DownloadManager.Query().setFilterById(id))) {
            if (c == null || !c.moveToFirst()) throw new IOException("no download " + id);
            out.putInt("status", c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS)));
            out.putInt("reason", c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON)));
            out.putString("uri", c.getString(c.getColumnIndexOrThrow(DownloadManager.COLUMN_LOCAL_URI)));
        }
    }

    /**
     * Director decisions-7 §25.4 T2: for each pause of [pausesMs] (each at most a minute), [each] writers into [dir]
     * (made first), all at once, one thread each: a file created, the pause, its line of text written, closed
     * ({@code p<pause>-<i>.txt}); with [emptyFirst], created and closed empty, the pause, then opened again, written and
     * closed ({@code e<pause>-<i>.txt}). Answers how many were written.
     */
    private static int writes(File dir, long[] pausesMs, int each, boolean emptyFirst) throws IOException {
        if (pausesMs == null || each < 1) throw new IllegalArgumentException("pausesMs and each");
        for (long p : pausesMs) {
            if (p < 0 || p > MAX_PAUSE_MS) throw new IllegalArgumentException("pauseMs: " + p);
        }
        mkdirs(dir);
        List<Thread> threads = new ArrayList<>();
        List<IOException> failed = Collections.synchronizedList(new ArrayList<>());
        for (long pause : pausesMs) {
            for (int i = 0; i < each; i++) {
                File file = new File(dir, (emptyFirst ? "e" : "p") + pause + "-" + i + ".txt");
                Thread t = new Thread(() -> {
                    try {
                        if (emptyFirst) {
                            new FileOutputStream(file).close();
                            SystemClock.sleep(pause);
                            writeBytes(file, content(file, false), false);
                        } else {
                            try (FileOutputStream stream = new FileOutputStream(file)) {
                                SystemClock.sleep(pause);
                                stream.write(content(file, false));
                            }
                        }
                    } catch (IOException e) {
                        failed.add(e);
                    }
                });
                threads.add(t);
                t.start();
            }
        }
        for (Thread t : threads) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        if (!failed.isEmpty()) throw failed.get(0);
        return threads.size();
    }

    /**
     * Director decisions-7 §48.4 (M-10), the «Guardar como» pattern: for each pause of [pausesMs] (each at most a
     * minute), [each] writers into [dir] (made first), all at once, one thread each: a file created and closed empty,
     * [reopenMs] later opened again, then, with it open, its line of text written [pause] ms after the empty close
     * (§53.2: at the reopen when the pause is shorter), closed ({@code s<pause>-<i>.txt}). Each file's reopen and first
     * write are logged ({@code rt8 save_as reopen|write path=}), so the host can count the files EgtKorin looked at in
     * between. Answers how many were written.
     */
    private static int saveAs(File dir, long[] pausesMs, int each, long reopenMs) throws IOException {
        if (pausesMs == null || each < 1) throw new IllegalArgumentException("pausesMs and each");
        if (reopenMs < 0 || reopenMs > MAX_PAUSE_MS) throw new IllegalArgumentException("reopenMs: " + reopenMs);
        for (long p : pausesMs) {
            if (p < 0 || p > MAX_PAUSE_MS) throw new IllegalArgumentException("pauseMs: " + p);
        }
        mkdirs(dir);
        List<Thread> threads = new ArrayList<>();
        List<IOException> failed = Collections.synchronizedList(new ArrayList<>());
        for (long pause : pausesMs) {
            for (int i = 0; i < each; i++) {
                File file = new File(dir, "s" + pause + "-" + i + ".txt");
                Thread t = new Thread(() -> {
                    try {
                        new FileOutputStream(file).close();
                        SystemClock.sleep(reopenMs);
                        try (FileOutputStream stream = new FileOutputStream(file)) {
                            Log.i(TAG, "rt8 save_as reopen path=" + file.getPath());
                            SystemClock.sleep(Math.max(0L, pause - reopenMs));
                            Log.i(TAG, "rt8 save_as write path=" + file.getPath());
                            stream.write(content(file, false));
                        }
                    } catch (IOException e) {
                        failed.add(e);
                    }
                });
                threads.add(t);
                t.start();
            }
        }
        for (Thread t : threads) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        if (!failed.isEmpty()) throw failed.get(0);
        return threads.size();
    }

    /** §25.4 T3: EICAR written into [file] and synced, its descriptor kept open until {@code release}. */
    private static void hold(File file) throws IOException {
        mkdirs(file.getParentFile());
        FileOutputStream stream = new FileOutputStream(file);
        stream.write(eicar());
        stream.getFD().sync();
        FileOutputStream before = HELD.put(file.getPath(), stream);
        if (before != null) before.close();
    }

    /**
     * Director decisions-7 §33.1.4, the first dropper: [file] created and kept open empty for [waitMs], then EICAR
     * written and synced, its descriptor kept open until {@code release}.
     */
    private static void holdLate(File file, long waitMs) throws IOException {
        mkdirs(file.getParentFile());
        FileOutputStream stream = new FileOutputStream(file);
        FileOutputStream before = HELD.put(file.getPath(), stream);
        if (before != null) before.close();
        try {
            Thread.sleep(waitMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
        stream.write(eicar());
        stream.getFD().sync();
    }

    /**
     * §33.1.4, the second dropper, its first half: the first {@link #PART} bytes of EICAR written into [file] and
     * synced, the descriptor kept open; {@code hold_rest} appends the rest after EgtKorin read this part.
     */
    private static void holdPart(File file) throws IOException {
        mkdirs(file.getParentFile());
        FileOutputStream stream = new FileOutputStream(file);
        stream.write(eicar(), 0, PART);
        stream.getFD().sync();
        FileOutputStream before = HELD.put(file.getPath(), stream);
        if (before != null) before.close();
    }

    /** §33.1.4: the rest of EICAR appended to the held [file] ({@code hold_part}), synced, still open. */
    private static void holdRest(File file) throws IOException {
        FileOutputStream stream = HELD.get(file.getPath());
        if (stream == null) throw new IOException("not held: " + file);
        byte[] all = eicar();
        stream.write(all, PART, all.length - PART);
        stream.getFD().sync();
    }

    /** How many bytes of EICAR the second dropper writes before EgtKorin's read. */
    private static final int PART = 20;

    private static void release(File file) throws IOException {
        FileOutputStream stream = HELD.remove(file.getPath());
        if (stream == null) throw new IOException("not held: " + file);
        stream.close();
    }

    /**
     * §25.5.2, as director decisions-7 §33.2 rules it: EICAR into {@code self-look-<i>.com} in [dir], this app reading
     * its own file's attributes once between creating it and writing it, then, closed, its size once more through the
     * mount. Repeated, at most [tries] times, until that size reads 0 (the file stuck by its own writer's look): that
     * file is kept; every other one is deleted at once. Answers {@code name}, {@code tries} and {@code stuck}. Measured
     * by the host and EgtKorin: the row, MediaStore's row, what another process reads.
     */
    private static void selfLook(File dir, int tries, Bundle out) throws IOException {
        if (tries < 1 || tries > MAX_SELF_LOOK_TRIES) throw new IllegalArgumentException("tries: " + tries);
        mkdirs(dir);
        for (int i = 0; i < tries; i++) {
            File file = new File(dir, "self-look-" + i + ".com");
            try (FileOutputStream stream = new FileOutputStream(file)) {
                stat(file);
                SystemClock.sleep(SELF_LOOK_PAUSE_MS);
                stream.write(eicar());
                stream.getFD().sync();
            }
            long size = stat(file).st_size;
            boolean stuck = size == 0;
            if (stuck || i == tries - 1) {
                out.putString("name", file.getName());
                out.putInt("tries", i + 1);
                out.putBoolean("stuck", stuck);
                out.putLong("statSize", size);
                return;
            }
            if (!file.delete()) throw new IOException("not deleted: " + file);
        }
    }

    private static android.system.StructStat stat(File file) throws IOException {
        try {
            return Os.stat(file.getPath());
        } catch (ErrnoException e) {
            throw new IOException("stat: " + e.errno);
        }
    }

    /**
     * Review I-4 of the look round: [count] text files inserted one after another through MediaStore's Downloads into
     * [relative] (a folder under Download, made first) as {@code <prefix>-<i>.txt}, each published at once (no
     * IS_PENDING) and written by the stream MediaStore opens; the time taken. The files are created and written by
     * MediaStore, not through this app's own view of the mount. With [pending] (director decisions-7 §31.4, re-review
     * m-C), as apps normally write through MediaStore: each item inserted with IS_PENDING (its file a hidden
     * {@code .pending-…} name), written, then published (IS_PENDING 0, which gives the file its name).
     */
    private long mediaBurst(String relative, int count, String prefix, boolean pending) throws IOException {
        if (count < 1) throw new IllegalArgumentException("count: " + count);
        if (!prefix.matches("[A-Za-z0-9]+")) throw new IllegalArgumentException("prefix: " + prefix);
        mkdirs(file(relative));
        long start = SystemClock.elapsedRealtime();
        for (int i = 0; i < count; i++) {
            String name = String.format(java.util.Locale.ROOT, "%s-%05d.txt", prefix, i);
            Uri item = pending ? mediaInsertPending(relative, name) : mediaInsert(relative, name);
            mediaWrite(item, content(new File(name), false));
            if (pending) {
                ContentValues published = new ContentValues();
                published.put(MediaStore.MediaColumns.IS_PENDING, 0);
                if (getContext().getContentResolver().update(item, published, null, null) != 1) {
                    throw new IOException("MediaStore publish refused: " + name);
                }
            }
        }
        return SystemClock.elapsedRealtime() - start;
    }

    /**
     * Review I-4, §25.4 T2 by MediaStore: for each pause of [pausesMs], [each] writers into [relative] at once, one
     * thread each: an item inserted (published, so its file exists), then with [openFirst] its stream opened, the
     * pause, the line written ({@code mo<pause>-<i>.txt}); else the pause, then the stream opened and the line written
     * ({@code me<pause>-<i>.txt}). Answers how many were written.
     */
    private int mediaWrites(String relative, long[] pausesMs, int each, boolean openFirst) throws IOException {
        if (pausesMs == null || each < 1) throw new IllegalArgumentException("pausesMs and each");
        for (long p : pausesMs) {
            if (p < 0 || p > MAX_PAUSE_MS) throw new IllegalArgumentException("pauseMs: " + p);
        }
        mkdirs(file(relative));
        List<Thread> threads = new ArrayList<>();
        List<IOException> failed = Collections.synchronizedList(new ArrayList<>());
        for (long pause : pausesMs) {
            for (int i = 0; i < each; i++) {
                String name = (openFirst ? "mo" : "me") + pause + "-" + i + ".txt";
                Thread t = new Thread(() -> {
                    try {
                        Uri item = mediaInsert(relative, name);
                        byte[] bytes = content(new File(name), false);
                        if (openFirst) {
                            try (OutputStream stream = openStream(item)) {
                                SystemClock.sleep(pause);
                                stream.write(bytes);
                            }
                        } else {
                            SystemClock.sleep(pause);
                            mediaWrite(item, bytes);
                        }
                    } catch (IOException e) {
                        failed.add(e);
                    }
                });
                threads.add(t);
                t.start();
            }
        }
        join(threads);
        if (!failed.isEmpty()) throw failed.get(0);
        return threads.size();
    }

    /** A pending Downloads item named [name] under [relative] (re-review m-C): MediaStore creates its hidden file. */
    private Uri mediaInsertPending(String relative, String name) throws IOException {
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, relative + "/");
        values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri item = getContext().getContentResolver().insert(
                MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY), values);
        if (item == null) throw new IOException("MediaStore insert refused: " + name);
        return item;
    }

    /** A published Downloads item named [name] under [relative]: MediaStore creates its file, empty. */
    private Uri mediaInsert(String relative, String name) throws IOException {
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, relative + "/");
        values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
        Uri item = getContext().getContentResolver().insert(
                MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY), values);
        if (item == null) throw new IOException("MediaStore insert refused: " + name);
        return item;
    }

    private OutputStream openStream(Uri item) throws IOException {
        OutputStream stream = getContext().getContentResolver().openOutputStream(item, "w");
        if (stream == null) throw new IOException("MediaStore stream not opened: " + item);
        return stream;
    }

    private void mediaWrite(Uri item, byte[] bytes) throws IOException {
        try (OutputStream stream = openStream(item)) {
            stream.write(bytes);
        }
    }

    /**
     * Director decisions-7 §28.1.2 (a measurement): [files] files of [bytes] each written into [dir] (made first) in
     * writes of [chunk] bytes; with two, one write to each in turn. Answers the time taken.
     */
    private static long bigWrites(File dir, int files, long bytes, int chunk) throws IOException {
        if (files < 1 || files > 2 || bytes < 1 || bytes > BIG_MAX || chunk < 1 || chunk > bytes) {
            throw new IllegalArgumentException("files, bytes or chunk");
        }
        mkdirs(dir);
        byte[] block = new byte[chunk];
        Arrays.fill(block, (byte) 'k');
        FileOutputStream[] streams = new FileOutputStream[files];
        long start = SystemClock.elapsedRealtime();
        try {
            for (int f = 0; f < files; f++) {
                streams[f] = new FileOutputStream(new File(dir, "big-" + files + "-" + f + ".bin"));
            }
            for (long done = 0; done < bytes; done += chunk) {
                int n = (int) Math.min(chunk, bytes - done);
                for (FileOutputStream stream : streams) stream.write(block, 0, n);
            }
        } finally {
            for (FileOutputStream stream : streams) {
                if (stream != null) stream.close();
            }
        }
        return SystemClock.elapsedRealtime() - start;
    }

    private static void join(List<Thread> threads) throws IOException {
        for (Thread t : threads) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
    }

    /**
     * The look oracle's test looker (director decisions-7 §25.5.1, §28.1.2), in this app's process: Android's
     * FileObserver shares one inotify descriptor per process and adds each watch without IN_MASK_ADD, so a second
     * observer of a folder in EgtKorin's process would replace EgtKorin's own watch of it (its mask and its observer),
     * and stopping it would end EgtKorin's watch. Here it has its own descriptor. It records CREATE, MODIFY and
     * CLOSE_WRITE by name, never looks a file up, and counts every event, the MODIFY events by name and when the last
     * came ({@link SystemClock#elapsedRealtime}, the same clock in every process).
     */
    private static final class Looker extends FileObserver {
        private final String relative;
        private final Map<String, StringBuilder> kinds = new java.util.LinkedHashMap<>();
        private final Map<String, Integer> modifies = new java.util.TreeMap<>();
        private final File dir;
        /** The positive control (§27.3): each new name's attributes read once at its CREATE. */
        private final boolean statAtCreate;
        /** §42.2 H-4: when ({@link System#nanoTime}) the stat of each name read at its CREATE returned. */
        private final Map<String, Long> statNs = new java.util.HashMap<>();
        private int events;
        private int looked;
        private long lastAtMs;

        Looker(File dir, String relative) {
            this(dir, relative, false);
        }

        Looker(File dir, String relative, boolean statAtCreate) {
            super(dir, CREATE | MODIFY | CLOSE_WRITE);
            this.dir = dir;
            this.relative = relative;
            this.statAtCreate = statAtCreate;
        }

        synchronized int looked() {
            return looked;
        }

        @Override
        public synchronized void onEvent(int event, String path) {
            if (path == null) return;
            if (statAtCreate && (event & ALL_EVENTS) == CREATE) {
                try {
                    Os.stat(new File(dir, path).getPath());
                    statNs.put(path, System.nanoTime());
                    looked++;
                } catch (ErrnoException e) {
                    // Gone already: nothing was read.
                }
            }
            events++;
            lastAtMs = SystemClock.elapsedRealtime();
            int kind = event & ALL_EVENTS;
            char k;
            if (kind == CREATE) {
                k = 'C';
            } else if (kind == MODIFY) {
                k = 'M';
                modifies.merge(path, 1, Integer::sum);
            } else if (kind == CLOSE_WRITE) {
                k = 'W';
            } else {
                return;
            }
            StringBuilder seen = kinds.computeIfAbsent(path, x -> new StringBuilder());
            if (seen.length() == 0 || seen.charAt(seen.length() - 1) != k) {
                if (seen.length() > 0) seen.append(',');
                seen.append(k);
            }
        }

        synchronized Long statNs(String name) {
            return statNs.get(name);
        }

        /**
         * The counts. The names are not in it (§42.2 H-2: with one string per name the answer for 6 050 names was
         * larger than a binder transaction): {@link #lines} hands them over in pieces; with [byName], the MODIFY count
         * of each name (the case that asks for it has a few names).
         */
        synchronized void state(Bundle out, boolean byName) {
            int total = 0;
            StringBuilder each = new StringBuilder();
            for (Map.Entry<String, Integer> e : modifies.entrySet()) {
                total += e.getValue();
                if (!byName) continue;
                if (each.length() > 0) each.append(',');
                each.append(e.getKey()).append(':').append(e.getValue());
            }
            out.putInt("events", events);
            out.putInt("modify", total);
            if (byName) out.putString("modifyByName", each.toString());
            out.putLong("lastAtMs", lastAtMs);
            out.putInt("names", kinds.size());
            out.putInt("looked", looked);
        }

        /** Every name's events, one line each, in the order the names were first heard. */
        synchronized List<String> allLines() {
            List<String> lines = new ArrayList<>(kinds.size());
            for (Map.Entry<String, StringBuilder> e : kinds.entrySet()) {
                lines.add("ev " + relative + "/" + e.getKey() + " " + e.getValue());
            }
            return lines;
        }

        /** §42.2 H-2: at most [count] of the names' lines from the [from]-th on, and how many there are. */
        synchronized void lines(int from, int count, Bundle out) {
            List<String> all = allLines();
            int start = Math.max(0, Math.min(from, all.size()));
            int end = Math.min(all.size(), start + Math.max(0, Math.min(count, LOOKER_PAGE_MAX)));
            out.putStringArray("lines", all.subList(start, end).toArray(new String[0]));
            out.putInt("total", all.size());
        }
    }

    /**
     * Starts the looker on [relative] (made first: inotify cannot watch a folder that is not there yet). With [look]
     * (director decisions-7 §36.2, the case {@code stuck_watched}), it reads each new name's attributes once at its
     * CREATE, as the positive control's looker does, while EgtKorin watches the same folder.
     */
    private static void lookerStart(String relative, boolean look) throws IOException {
        File dir = file(relative);
        mkdirs(dir);
        Looker looker = new Looker(dir, relative, look);
        Looker before = LOOKERS.put(relative, looker);
        if (before != null) before.stopWatching();
        STOPPED.remove(relative);
        looker.startWatching();
    }

    /**
     * The looker's counts on [relative]; with [stop], it stops. A stopped looker is kept until the next
     * {@code looker_start} on its folder, so its counts and its lines are still read (§42.2 H-2).
     */
    private static void lookerState(String relative, boolean stop, boolean byName, Bundle out) throws IOException {
        Looker looker = stop ? LOOKERS.remove(relative) : LOOKERS.get(relative);
        if (looker == null) looker = STOPPED.get(relative);
        if (looker == null) throw new IOException("no looker on " + relative);
        if (stop) {
            looker.stopWatching();
            STOPPED.put(relative, looker);
        }
        looker.state(out, byName);
    }

    /** §42.2 H-2: a piece of the lines of the looker on [relative], running or stopped. */
    private static void lookerLines(String relative, int from, int count, Bundle out) throws IOException {
        Looker looker = LOOKERS.get(relative);
        if (looker == null) looker = STOPPED.get(relative);
        if (looker == null) throw new IOException("no looker on " + relative);
        looker.lines(from, count, out);
    }

    /**
     * §42.2 H-2: the size of a looker's answer, logged before it leaves this process (a transaction too large gives
     * the caller null and no reason): its lines and the characters of its strings.
     */
    private static void answered(String method, String relative, Bundle out) {
        String[] lines = out.getStringArray("lines");
        long chars = 0;
        if (lines != null) {
            for (String line : lines) chars += line.length();
        }
        String byName = out.getString("modifyByName");
        if (byName != null) chars += byName.length();
        Log.i(TAG, "rt8 look looker_answer method=" + method + " dir=" + relative + " lines="
                + (lines == null ? 0 : lines.length) + " chars=" + chars);
    }

    /** MediaStore's row for [file] (by its path): {@code uri} and {@code size}, or {@code uri} null when it has none. */
    private void mediaRow(File file, Bundle out) {
        Uri files = MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
        String[] columns = {MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE};
        try (Cursor c = getContext().getContentResolver().query(
                files, columns, MediaStore.MediaColumns.DATA + "=?", new String[] {file.getPath()}, null)) {
            if (c != null && c.moveToFirst()) {
                out.putString("uri", ContentUris.withAppendedId(files, c.getLong(0)).toString());
                out.putLong("size", c.isNull(1) ? -1 : c.getLong(1));
            }
        }
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] args) {
        return 0;
    }
}
