// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.e2ewriter;

import android.app.DownloadManager;
import android.content.ContentProvider;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.system.ErrnoException;
import android.system.Os;
import android.system.StructStat;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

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
 * {@code media_store_slow} (arg: display name; extras {@code relative}, {@code pauseMs}; answers {@code path}).
 */
public final class WriterProvider extends ContentProvider {
    private static final long MAX_PAUSE_MS = 60_000L;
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
        mkdirs(dir);
        long start = SystemClock.elapsedRealtime();
        for (int i = 0; i < count; i++) {
            File file = new File(dir, String.format(java.util.Locale.ROOT, "f-%05d.txt", i));
            writeBytes(file, content(file, false), false);
        }
        if (eicarLast) writeBytes(new File(dir, "f-last.com"), eicar(), true);
        return SystemClock.elapsedRealtime() - start;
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
