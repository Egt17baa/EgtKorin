// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.imageio.ImageIO
import kotlin.random.Random

/**
 * The ordinary files of the F7 corpus (decisions-7 §46.2), written for the host test [FileCorpusHostTest]: each is a
 * file an ordinary person has in Descargas, built here so that no binary fixture is committed. [nativeLib] is a real
 * ELF shared library (the host `libkorin_jni.so`), packed as an APK's native library.
 */
@Suppress("TooManyFunctions") // One writer per kind of file of §46.2.
internal class FileCorpus(
    private val dir: File,
    private val nativeLib: File,
) {
    /** An APK with a launcher activity, a DEX and a native library (stored, as `extractNativeLibs=false` packs it). */
    fun apkWithNativeLibs(): File =
        zip("app-release.apk") { out ->
            apkBase(out)
            out.stored("lib/x86_64/libcorpus.so", nativeLib.readBytes())
        }

    /** An APK whose assets hold a gzip file. */
    fun apkWithGzipAsset(): File =
        zip("game.apk") { out ->
            apkBase(out)
            out.deflated("assets/levels.json.gz", gzip(text("{\"level\": 1}\n", 200)))
        }

    /** A PDF of one page whose content stream is compressed (`FlateDecode`). */
    fun compressedPdf(): File {
        val content = deflate(text("BT /F1 12 Tf 72 712 Td (Factura de la luz) Tj ET\n", 40))
        val out = ByteArrayOutputStream()
        val offsets = mutableListOf<Int>()

        fun obj(body: ByteArray) {
            offsets += out.size()
            out.write("${offsets.size} 0 obj\n".toByteArray())
            out.write(body)
            out.write("\nendobj\n".toByteArray())
        }
        out.write("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n".toByteArray(Charsets.ISO_8859_1))
        obj("<< /Type /Catalog /Pages 2 0 R >>".toByteArray())
        obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>".toByteArray())
        obj("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".toByteArray())
        obj(
            "<< /Length ${content.size} /Filter /FlateDecode >>\nstream\n".toByteArray() + content +
                "\nendstream".toByteArray(),
        )
        val xref = out.size()
        out.write("xref\n0 ${offsets.size + 1}\n0000000000 65535 f \n".toByteArray())
        offsets.forEach { out.write("%010d 00000 n \n".format(it).toByteArray()) }
        out.write("trailer\n<< /Size ${offsets.size + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n".toByteArray())
        return write("factura.pdf", out.toByteArray())
    }

    /** A Word document (Office Open XML). */
    fun docx(): File =
        zip("informe.docx") { out ->
            out.deflated(
                "[Content_Types].xml",
                (
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/" +
                        "package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/" +
                        "vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=" +
                        "\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/" +
                        "vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>"
                ).toByteArray(),
            )
            out.deflated(
                "_rels/.rels",
                (
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"http://schemas.openxmlformats" +
                        ".org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas." +
                        "openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/" +
                        "document.xml\"/></Relationships>"
                ).toByteArray(),
            )
            out.deflated(
                "word/document.xml",
                (
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"http://schemas.openxmlformats" +
                        ".org/wordprocessingml/2006/main\"><w:body>" +
                        "<w:p><w:r><w:t>Informe trimestral</w:t></w:r></w:p>".repeat(50) +
                        "</w:body></w:document>"
                ).toByteArray(),
            )
        }

    /** A photo: a real JPEG written by the JDK's encoder. */
    fun jpeg(): File {
        val image = BufferedImage(320, 240, BufferedImage.TYPE_INT_RGB)
        for (x in 0 until image.width) {
            for (y in 0 until image.height) image.setRGB(x, y, (x * 0x10000) xor (y * 0x100) xor (x + y))
        }
        val file = File(dir, "IMG_20261201_101500.jpg")
        check(ImageIO.write(image, "jpg", file)) { "no JPEG writer" }
        return file
    }

    /** A video: an ISO base media file (`ftyp`, `moov` with `mvhd`, `mdat`). */
    fun mp4(): File {
        val out = ByteArrayOutputStream()
        out.box("ftyp", "isom".toByteArray() + u32(0x200) + "isomiso2avc1mp41".toByteArray())
        val mvhd =
            ByteArray(100).also {
                it[19] = 0x03
                it[18] = 0xE8.toByte()
                it[24] = 0x01
            }
        out.box("moov", ByteArrayOutputStream().apply { box("mvhd", mvhd) }.toByteArray())
        out.box("mdat", Random(7).nextBytes(256 * 1024))
        return write("VID_20261201_101500.mp4", out.toByteArray())
    }

    /** A disk image over the structure cap (256 MiB): sparse, so it costs no disk. */
    fun overStructureCap(): File {
        val file = File(dir, "disco.img")
        RandomAccessFile(file, "rw").use { it.setLength(NativeFileScanEngine.STRUCTURE_CAP + 4096) }
        return file
    }

    /** A compressed tar archive of three files. */
    fun tarGz(): File {
        val tar = ByteArrayOutputStream()
        for (i in 1..3) {
            val body = text("linea $i de la copia\n", 30)
            tar.write(tarHeader("copia/archivo$i.txt", body.size))
            tar.write(body)
            tar.write(ByteArray((512 - body.size % 512) % 512))
        }
        tar.write(ByteArray(1024))
        return write("copia.tar.gz", gzip(tar.toByteArray()))
    }

    /** A RAR 5 archive's signature and main header, then data. */
    fun rar(): File {
        val head = byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00)
        val main = byteArrayOf(0x33, 0x92.toByte(), 0xB5.toByte(), 0xE5.toByte(), 0x0A, 0x01, 0x05, 0x06, 0x00, 0x05)
        return write("fotos.rar", head + main + Random(11).nextBytes(4096))
    }

    /** A ZIP of [count] small text files, each different. */
    fun zipOf(count: Int): File =
        zip("archivos-$count.zip") { out ->
            for (i in 1..count) out.deflated("carpeta/archivo-%05d.txt".format(i), "archivo $i\n".toByteArray())
        }

    // --- Pieces ---

    private fun apkBase(out: ZipOutputStream) {
        out.deflated("AndroidManifest.xml", TestAxml.launcherManifest("org.example.corpus"))
        out.deflated("classes.dex", TestDex.of(listOf("Lorg/example/corpus/Main;", "Landroid/app/Activity;")))
        val strings = "<resources><string name=\"app\">Corpus</string></resources>"
        out.deflated("res/values/strings.xml", strings.toByteArray())
    }

    private fun zip(
        name: String,
        entries: (ZipOutputStream) -> Unit,
    ): File {
        val file = File(dir, name)
        ZipOutputStream(file.outputStream()).use(entries)
        return file
    }

    private fun ZipOutputStream.deflated(
        name: String,
        bytes: ByteArray,
    ) {
        putNextEntry(ZipEntry(name))
        write(bytes)
        closeEntry()
    }

    private fun ZipOutputStream.stored(
        name: String,
        bytes: ByteArray,
    ) {
        val entry = ZipEntry(name)
        entry.method = ZipEntry.STORED
        entry.size = bytes.size.toLong()
        entry.compressedSize = bytes.size.toLong()
        entry.crc = CRC32().apply { update(bytes) }.value
        putNextEntry(entry)
        write(bytes)
        closeEntry()
    }

    private fun write(
        name: String,
        bytes: ByteArray,
    ): File = File(dir, name).apply { writeBytes(bytes) }

    private fun tarHeader(
        name: String,
        size: Int,
    ): ByteArray {
        val h = ByteArray(512)

        fun put(
            at: Int,
            value: String,
        ) = value.toByteArray().copyInto(h, at)
        put(0, name)
        put(100, "0000644\u0000")
        put(108, "0001750\u0000")
        put(116, "0001750\u0000")
        put(124, "%011o\u0000".format(size))
        put(136, "%011o\u0000".format(1_764_000_000L))
        put(148, "        ")
        h[156] = '0'.code.toByte()
        put(257, "ustar\u000000")
        val sum = h.sumOf { it.toInt() and 0xFF }
        put(148, "%06o\u0000 ".format(sum))
        return h
    }

    private fun ByteArrayOutputStream.box(
        type: String,
        body: ByteArray,
    ) {
        write(u32(8 + body.size))
        write(type.toByteArray())
        write(body)
    }

    private fun u32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun text(
        line: String,
        times: Int,
    ) = line.repeat(times).toByteArray()

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().also { GZIPOutputStream(it).use { gz -> gz.write(bytes) } }.toByteArray()

    private fun deflate(bytes: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(bytes)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (!deflater.finished()) out.write(buf, 0, deflater.deflate(buf))
        deflater.end()
        return out.toByteArray()
    }

    companion object {
        /** A `KHS1` hash list (docs/formats.md) of one hash that no file of the corpus has. */
        fun unrelatedHashList(file: File): File {
            val hash = MessageDigest.getInstance("SHA-256").digest("F7 corpus: no file has this".toByteArray())
            val header = "KHS1".toByteArray() + byteArrayOf(1, 0, 0, 0) + byteArrayOf(1, 0, 0, 0)
            file.writeBytes(header + hash)
            return file
        }
    }
}

/** A minimal binary manifest (AXML), ported from the engine's test writer (`tests/support/axml_writer.rs`). */
internal object TestAxml {
    private const val ANDROID_NAME_RES_ID = 0x0101_0003
    private const val NONE = -1
    private const val ANDROID_URI = "http://schemas.android.com/apk/res/android"

    /** An attribute: in the android namespace with its resource id, or [plain] (no namespace, no id). */
    class Attr(
        val name: String,
        val resId: Int,
        val plain: Boolean,
    )

    class El(
        val name: String,
        val attrs: List<Pair<Attr, String>> = emptyList(),
        val children: List<El> = emptyList(),
    )

    /** `<manifest package=…><application><activity android:name=".Main">` with the launcher intent filter. */
    fun launcherManifest(pkg: String): ByteArray {
        val name = Attr("name", ANDROID_NAME_RES_ID, plain = false)
        val filter =
            El(
                "intent-filter",
                children =
                    listOf(
                        El("action", listOf(name to "android.intent.action.MAIN")),
                        El("category", listOf(name to "android.intent.category.LAUNCHER")),
                    ),
            )
        val activity = El("activity", listOf(name to ".Main"), listOf(filter))
        val application = El("application", children = listOf(activity))
        return build(El("manifest", listOf(Attr("package", 0, plain = true) to pkg), listOf(application)))
    }

    private fun build(root: El): ByteArray {
        val pool = mutableListOf<String>()
        val ids = mutableListOf<Int>()
        internAttrs(root, pool, ids)
        val attrNames = pool.size
        val prefix = intern(pool, "android")
        val uri = intern(pool, ANDROID_URI)
        internValues(root, pool)
        val chunks = Le()
        chunks.bytes(stringPool(pool))
        chunks.u16(0x0180).u16(8).u32(8 + 4 * attrNames)
        ids.forEach { chunks.u32(it) }
        chunks.bytes(namespace(0x0100, prefix, uri))
        emit(chunks, pool, ids, uri, root)
        chunks.bytes(namespace(0x0101, prefix, uri))
        val body = chunks.bytes()
        return Le()
            .u16(0x0003)
            .u16(8)
            .u32(8 + body.size)
            .bytes(body)
            .bytes()
    }

    private fun intern(
        pool: MutableList<String>,
        s: String,
    ): Int {
        val at = pool.indexOf(s)
        if (at >= 0) return at
        pool += s
        return pool.size - 1
    }

    private fun internAttrs(
        e: El,
        pool: MutableList<String>,
        ids: MutableList<Int>,
    ) {
        for ((a, _) in e.attrs) {
            val id = if (a.plain) 0 else a.resId
            if (pool.indices.none { pool[it] == a.name && ids[it] == id }) {
                pool += a.name
                ids += id
            }
        }
        e.children.forEach { internAttrs(it, pool, ids) }
    }

    private fun internValues(
        e: El,
        pool: MutableList<String>,
    ) {
        intern(pool, e.name)
        e.attrs.forEach { (_, v) -> intern(pool, v) }
        e.children.forEach { internValues(it, pool) }
    }

    private fun stringPool(strings: List<String>): ByteArray {
        val data = Le()
        val offsets =
            strings.map { s ->
                val at = data.size
                data.u16(s.length)
                s.forEach { data.u16(it.code) }
                data.u16(0)
                at
            }
        while (data.size % 4 != 0) data.u8(0)
        val start = 28 + offsets.size * 4
        val out =
            Le()
                .u16(0x0001)
                .u16(28)
                .u32(start + data.size)
                .u32(strings.size)
                .u32(0)
                .u32(0)
                .u32(start)
                .u32(0)
        offsets.forEach { out.u32(it) }
        return out.bytes(data.bytes()).bytes()
    }

    private fun nodeHeader(
        type: Int,
        size: Int,
    ) = Le()
        .u16(type)
        .u16(16)
        .u32(size)
        .u32(1)
        .u32(NONE)

    private fun namespace(
        type: Int,
        prefix: Int,
        uri: Int,
    ) = nodeHeader(type, 24).u32(prefix).u32(uri).bytes()

    private fun emit(
        out: Le,
        pool: List<String>,
        ids: List<Int>,
        uri: Int,
        e: El,
    ) {
        val name = pool.indexOf(e.name)
        val start = nodeHeader(0x0102, 16 + 20 + 20 * e.attrs.size).u32(NONE).u32(name)
        start
            .u16(20)
            .u16(20)
            .u16(e.attrs.size)
            .u16(0)
            .u16(0)
            .u16(0)
        for ((a, v) in e.attrs) {
            val id = if (a.plain) 0 else a.resId
            val index = pool.indices.first { pool[it] == a.name && ids[it] == id }
            val value = pool.indexOf(v)
            start
                .u32(if (a.plain) NONE else uri)
                .u32(index)
                .u32(value)
                .u16(8)
                .u8(0)
                .u8(0x03)
                .u32(value)
        }
        out.bytes(start.bytes())
        e.children.forEach { emit(out, pool, ids, uri, it) }
        out.bytes(nodeHeader(0x0103, 24).u32(NONE).u32(name).bytes())
    }
}

/** A minimal DEX (header, string ids, type ids, string data), ported from the engine's `tests/support/dex.rs`. */
internal object TestDex {
    fun of(names: List<String>): ByteArray {
        val idsOff = 0x70
        val typeIdsOff = idsOff + names.size * 4
        val dataOff = typeIdsOff + names.size * 4
        val data = ByteArrayOutputStream()
        val offsets =
            names.map { s ->
                val at = dataOff + data.size()
                var n = s.length
                while (n >= 0x80) {
                    data.write((n and 0x7F) or 0x80)
                    n = n ushr 7
                }
                data.write(n)
                data.write(s.toByteArray())
                data.write(0)
                at
            }
        val b = ByteArray(dataOff)
        "dex\n039\u0000".toByteArray().copyInto(b)

        fun put(
            at: Int,
            v: Int,
        ) = Le().u32(v).bytes().copyInto(b, at)
        put(0x24, 0x70)
        put(0x28, 0x1234_5678)
        put(0x38, names.size)
        put(0x3C, idsOff)
        put(0x40, names.size)
        put(0x44, typeIdsOff)
        offsets.forEachIndexed { i, o ->
            put(idsOff + i * 4, o)
            put(typeIdsOff + i * 4, i)
        }
        val out = b + data.toByteArray()
        Le().u32(out.size).bytes().copyInto(out, 0x20)
        return out
    }
}

/** Little-endian bytes. */
internal class Le {
    private val out = ByteArrayOutputStream()
    val size: Int get() = out.size()

    fun u8(v: Int) = apply { out.write(v) }

    fun u16(v: Int) = apply { u8(v and 0xFF).u8((v ushr 8) and 0xFF) }

    fun u32(v: Int) = apply { u16(v and 0xFFFF).u16((v ushr 16) and 0xFFFF) }

    fun bytes(b: ByteArray) = apply { out.write(b) }

    fun bytes(): ByteArray = out.toByteArray()
}
