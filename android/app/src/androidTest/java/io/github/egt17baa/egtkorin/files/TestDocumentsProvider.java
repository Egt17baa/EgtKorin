// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * «Another app's» documents for the emulator tests of «Analizar archivo» and «Compartir con EgtKorin» (spec Plan 5b
 * §5.8, Task 27; Task 24's device items). It lives in the test APK only ({@code src/androidTest/AndroidManifest.xml}),
 * so it runs in the test package's own process and uid: for the app it is a foreign provider.
 *
 * <p>Written in Java on purpose: in its own process only the test APK's dex is loaded, and the build leaves out of the
 * test APK every library the app already ships, the Kotlin standard library included (CI cycle 1 of Tasks 27+28: a
 * Kotlin version died in its static initializer with {@code NoClassDefFoundError: kotlin/text/Regex}, so every call
 * read «Unknown authority» and the app's process, holding the provider, was killed with it). This class uses the
 * Android framework and {@code java.*} only.
 *
 * <p>It is a plain exported {@link ContentProvider} with the {@code DOCUMENTS_PROVIDER} filter (so
 * {@code DocumentsContract.isDocumentUri} is true for its URIs) that answers the few calls the app makes: {@code query}
 * ({@code DISPLAY_NAME}, {@code SIZE}, {@code FLAGS}), {@code openFile} and {@code DocumentsContract.deleteDocument}
 * ({@code call("android:deleteDocument")}). A real {@code DocumentsProvider} would refuse the app (its reads need
 * {@code MANAGE_DOCUMENTS} unless granted by a picker); this one lets the tests reach each path.
 *
 * <p>A document's id says how it behaves:
 * <ul>
 *   <li>{@code doc-…}: an ordinary document, deletable and writable;</li>
 *   <li>{@code nowt-…}: refuses modes {@code "rw"} and {@code "wt"} ({@code FileNotFoundException}), as some providers do: the app must
 *   fall back to {@code "w"};</li>
 *   <li>{@code ro-…}: says it can be deleted but refuses the delete with a {@code SecurityException} (a share granted
 *   read-only);</li>
 *   <li>{@code nodelete-…}: no {@code FLAG_SUPPORTS_DELETE};</li>
 *   <li>{@code stuck-…}: its read never ends (a pipe nobody writes) until {@link #METHOD_RELEASE};</li>
 *   <li>{@code holdread-…}: its read is a pipe with the first half of the document, and no end until the test closes
 *   what {@link #METHOD_HOLD} gives it, not even when this process dies;</li>
 *   <li>{@code holdwrite-…}: its write is a pipe that nobody empties, until the same;</li>
 *   <li>{@code diedelete-…}: its delete ends this process, and the document stays.</li>
 * </ul>
 *
 * <p>The documents are files, so they are still there after this process has died ({@link #METHOD_DIE}, the
 * {@code diedelete-} documents): the system starts it again for the next call.
 *
 * <p>The test drives it with {@link #call}: {@link #METHOD_PUT} (bytes), {@link #METHOD_CREATE} (empty),
 * {@link #METHOD_READ}, {@link #METHOD_EXISTS}, {@link #METHOD_MODES} (the open modes asked of a document, in order),
 * {@link #METHOD_GRANT} (the provider grants the app read access to a document, as a sharing app does),
 * {@link #METHOD_RELEASE}, {@link #METHOD_RESET}, {@link #METHOD_PID} (this process), {@link #METHOD_HOLD} (this
 * process's end of the pipe of a {@code hold…-} document, once it is open and its half written) and
 * {@link #METHOD_DIE} (ends this process; the caller gets a {@code DeadObjectException}). Test-only: never in the app.
 */
public final class TestDocumentsProvider extends ContentProvider {
    public static final String AUTHORITY = "io.github.egt17baa.egtkorin.test.documents";
    public static final String MIME = "application/octet-stream";
    public static final String DELETE_DOCUMENT = "android:deleteDocument";

    /** {@code DocumentsContract.EXTRA_URI} (hidden): the document {@code deleteDocument} names. */
    public static final String EXTRA_URI = "uri";
    public static final String METHOD_PUT = "e2e-put";
    public static final String METHOD_CREATE = "e2e-create";
    public static final String METHOD_READ = "e2e-read";
    public static final String METHOD_EXISTS = "e2e-exists";
    public static final String METHOD_MODES = "e2e-modes";
    public static final String METHOD_GRANT = "e2e-grant";
    public static final String METHOD_RELEASE = "e2e-release";
    public static final String METHOD_RESET = "e2e-reset";
    public static final String METHOD_PID = "e2e-pid";
    public static final String METHOD_HOLD = "e2e-hold";
    public static final String METHOD_DIE = "e2e-die";
    public static final String EXTRA_BYTES = "bytes";
    public static final String EXTRA_EXISTS = "exists";
    public static final String EXTRA_MODES = "modes";
    public static final String EXTRA_PACKAGE = "package";
    public static final String EXTRA_COUNT = "count";
    public static final String EXTRA_PID = "pid";
    public static final String EXTRA_FD = "fd";
    public static final String DOC = "doc-";
    public static final String NO_WT = "nowt-";
    public static final String READ_ONLY = "ro-";
    public static final String NO_DELETE = "nodelete-";
    public static final String STUCK = "stuck-";
    public static final String HOLD_READ = "holdread-";
    public static final String HOLD_WRITE = "holdwrite-";
    public static final String DIE_DELETE = "diedelete-";

    private static final Pattern ID = Pattern.compile("[a-z0-9][a-z0-9.-]{0,63}");
    private static final String[] DEFAULT_COLUMNS = {
        Document.COLUMN_DOCUMENT_ID,
        Document.COLUMN_DISPLAY_NAME,
        Document.COLUMN_SIZE,
        Document.COLUMN_FLAGS,
        Document.COLUMN_MIME_TYPE,
    };
    private static final Object LOCK = new Object();
    private static final Map<String, List<String>> MODES = new HashMap<>();
    private static final List<ParcelFileDescriptor> STUCK_PIPES = new ArrayList<>();
    private static final Map<String, ParcelFileDescriptor> HELD_PIPES = new HashMap<>();

    /** The document URI of {@code id} ({@code content://<authority>/document/<id>}). */
    public static Uri uriOf(String id) {
        return DocumentsContract.buildDocumentUri(AUTHORITY, id);
    }

    /** The name a document shows: its id without the behaviour prefix. */
    public static String nameOf(String id) {
        int dash = id.indexOf('-');
        return dash < 0 ? id : id.substring(dash + 1);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        String id = idOf(uri);
        File file;
        try {
            file = fileOf(id);
        } catch (IllegalArgumentException e) {
            return null;
        }
        boolean stuck = id.startsWith(STUCK);
        if (!file.exists() && !stuck) {
            return null; // As a provider without the document: the app reads no row.
        }
        String[] columns = projection != null ? projection : DEFAULT_COLUMNS;
        Object[] row = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            String column = columns[i];
            if (OpenableColumns.DISPLAY_NAME.equals(column) || Document.COLUMN_DISPLAY_NAME.equals(column)) {
                row[i] = nameOf(id);
            } else if (OpenableColumns.SIZE.equals(column) || Document.COLUMN_SIZE.equals(column)) {
                row[i] = stuck ? null : file.length();
            } else if (Document.COLUMN_FLAGS.equals(column)) {
                row[i] = flagsOf(id);
            } else if (Document.COLUMN_DOCUMENT_ID.equals(column)) {
                row[i] = id;
            } else if (Document.COLUMN_MIME_TYPE.equals(column)) {
                row[i] = MIME;
            } else {
                row[i] = null;
            }
        }
        MatrixCursor cursor = new MatrixCursor(columns);
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        return MIME;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        String id = idOf(uri);
        synchronized (LOCK) {
            List<String> asked = MODES.get(id);
            if (asked == null) {
                asked = new ArrayList<>();
                MODES.put(id, asked);
            }
            asked.add(mode);
        }
        if (id.startsWith(STUCK) && "r".equals(mode)) {
            ParcelFileDescriptor[] pipe = pipe();
            synchronized (LOCK) {
                STUCK_PIPES.add(pipe[1]);
            }
            return pipe[0];
        }
        if (id.startsWith(NO_WT) && ("rw".equals(mode) || "wt".equals(mode))) {
            throw new FileNotFoundException("mode " + mode + " is not supported here");
        }
        File file;
        try {
            file = fileOf(id);
        } catch (IllegalArgumentException e) {
            throw new FileNotFoundException(e.getMessage());
        }
        if ("r".equals(mode) && !file.exists()) {
            throw new FileNotFoundException("no document " + id);
        }
        if (id.startsWith(HOLD_READ) && "r".equals(mode)) {
            return halfOf(id, file);
        }
        if (id.startsWith(HOLD_WRITE) && !"r".equals(mode)) {
            ParcelFileDescriptor[] pipe = pipe();
            hold(id, pipe[0]);
            return pipe[1];
        }
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode));
    }

    /** A pipe with the first half of {@code file}, whose other end is held once that half is in it. */
    private static ParcelFileDescriptor halfOf(String id, File file) throws FileNotFoundException {
        byte[] bytes = read(file);
        ParcelFileDescriptor[] pipe = pipe();
        new Thread(() -> {
            try {
                // Not closed here: the reader must not see an end while this process lives, nor when it dies.
                new FileOutputStream(pipe[1].getFileDescriptor()).write(bytes, 0, bytes.length / 2);
                hold(id, pipe[1]);
            } catch (IOException e) {
                // The reader gave up: nothing is held, and the test says so.
            }
        }, "e2e-half").start();
        return pipe[0];
    }

    private static ParcelFileDescriptor[] pipe() throws FileNotFoundException {
        try {
            return ParcelFileDescriptor.createPipe();
        } catch (IOException e) {
            throw new FileNotFoundException("no pipe: " + e);
        }
    }

    private static void hold(String id, ParcelFileDescriptor end) {
        synchronized (LOCK) {
            HELD_PIPES.put(id, end);
        }
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        if (DELETE_DOCUMENT.equals(method)) {
            delete(extras);
            return new Bundle(); // As DocumentsProvider answers: never null, which is «I do not know that call».
        }
        Bundle out = new Bundle();
        switch (method) {
            case METHOD_PUT:
                write(fileOf(required(arg)), extras != null ? extras.getByteArray(EXTRA_BYTES) : null);
                break;
            case METHOD_CREATE:
                write(fileOf(required(arg)), null);
                break;
            case METHOD_READ: {
                File file = fileOf(required(arg));
                if (file.exists()) {
                    out.putByteArray(EXTRA_BYTES, read(file));
                }
                break;
            }
            case METHOD_EXISTS:
                out.putBoolean(EXTRA_EXISTS, fileOf(required(arg)).exists());
                break;
            case METHOD_MODES: {
                ArrayList<String> list;
                synchronized (LOCK) {
                    List<String> asked = MODES.get(required(arg));
                    list = asked == null ? new ArrayList<>() : new ArrayList<>(asked);
                }
                out.putStringArrayList(EXTRA_MODES, list);
                break;
            }
            case METHOD_GRANT: {
                String target = extras != null ? extras.getString(EXTRA_PACKAGE) : null;
                if (target == null) {
                    throw new IllegalArgumentException("no package");
                }
                context().grantUriPermission(target, uriOf(required(arg)), Intent.FLAG_GRANT_READ_URI_PERMISSION);
                break;
            }
            case METHOD_RELEASE: {
                List<ParcelFileDescriptor> pipes;
                synchronized (LOCK) {
                    pipes = new ArrayList<>(STUCK_PIPES);
                    STUCK_PIPES.clear();
                }
                for (ParcelFileDescriptor pipe : pipes) {
                    try {
                        pipe.close();
                    } catch (IOException e) {
                        // Already closed: the reader gave up.
                    }
                }
                out.putInt(EXTRA_COUNT, pipes.size());
                break;
            }
            case METHOD_PID:
                out.putInt(EXTRA_PID, Process.myPid());
                break;
            case METHOD_HOLD: {
                ParcelFileDescriptor held;
                synchronized (LOCK) {
                    held = HELD_PIPES.get(required(arg));
                }
                if (held != null) {
                    out.putParcelable(EXTRA_FD, held); // The binder gives the caller a descriptor of its own.
                }
                break;
            }
            case METHOD_DIE:
                Process.killProcess(Process.myPid());
                break;
            case METHOD_RESET:
                deleteRecursively(docsDir());
                synchronized (LOCK) {
                    MODES.clear();
                }
                break;
            default:
                return super.call(method, arg, extras);
        }
        return out;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }

    /** {@code DocumentsContract.deleteDocument}: the exceptions a binder carries (security, state, argument). */
    @SuppressWarnings("deprecation") // getParcelable(String, Class) needs API 33; this runs on 34+ anyway.
    private void delete(Bundle extras) {
        Uri target = extras != null ? extras.getParcelable(EXTRA_URI) : null;
        if (target == null) {
            throw new IllegalArgumentException("no document URI");
        }
        String id = idOf(target);
        if (id.startsWith(READ_ONLY)) {
            throw new SecurityException("read-only grant: " + id + " cannot be deleted");
        }
        if (id.startsWith(DIE_DELETE)) {
            Process.killProcess(Process.myPid());
        }
        // As DocumentsProvider.call does with a FileNotFoundException.
        if (!fileOf(id).delete()) {
            throw new IllegalStateException("Failed call " + DELETE_DOCUMENT + ": no document " + id);
        }
    }

    private Context context() {
        Context context = getContext();
        if (context == null) {
            throw new IllegalStateException("no context");
        }
        return context;
    }

    private File docsDir() {
        return new File(context().getFilesDir(), "e2e-documents");
    }

    private File fileOf(String id) {
        if (!ID.matcher(id).matches()) {
            throw new IllegalArgumentException("not a test document id: " + id);
        }
        return new File(docsDir(), id);
    }

    private static int flagsOf(String id) {
        if (id.startsWith(NO_DELETE)) {
            return Document.FLAG_SUPPORTS_WRITE;
        }
        return Document.FLAG_SUPPORTS_DELETE | Document.FLAG_SUPPORTS_WRITE;
    }

    private static String idOf(Uri uri) {
        return DocumentsContract.getDocumentId(uri);
    }

    private static String required(String arg) {
        if (arg == null) {
            throw new IllegalArgumentException("no document id");
        }
        return arg;
    }

    private static void write(File file, byte[] bytes) {
        File parent = file.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IllegalStateException("cannot make " + parent);
        }
        try (OutputStream out = new FileOutputStream(file)) {
            out.write(bytes != null ? bytes : new byte[0]);
        } catch (IOException e) {
            throw new IllegalStateException("cannot write " + file + ": " + e);
        }
    }

    private static byte[] read(File file) {
        try (InputStream in = new FileInputStream(file)) {
            return in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("cannot read " + file + ": " + e);
        }
    }

    private static void deleteRecursively(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteRecursively(child);
            }
        }
        if (file.exists() && !file.delete()) {
            throw new IllegalStateException("cannot delete " + file);
        }
    }
}
