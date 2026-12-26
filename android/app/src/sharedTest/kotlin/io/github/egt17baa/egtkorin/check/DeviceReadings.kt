// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.sqrt

/*
 * How the link checker's emulator tests (Plan 5c Task 24) read what the device says. Pure, so that `DeviceReadingsTest`
 * proves on the JVM that each reading can give the bad answer too.
 */

/**
 * What a recents thumbnail shows: [shows] a text, or null when it could not be told ([detail] says why).
 * [coverMissing]: the tap had not put the flag that was to be taken off ([uncovered]), which fails the test whatever
 * was seen.
 */
internal class ThumbnailLook(
    val shows: Boolean?,
    val detail: String,
    val coverMissing: Boolean = false,
) {
    private val answer = shows?.let { if (it) "yes" else "no" } ?: "unread"

    override fun toString() = "shows_text=$answer $detail"

    /**
     * This look, judged by the [control] of the same run: if that did not show its text, a «no» says nothing and is
     * unread; a text seen stays seen, with what the control was in the detail.
     */
    fun judgedBy(control: ThumbnailLook): ThumbnailLook =
        when {
            control.shows == true -> this
            shows == true -> ThumbnailLook(true, "control=${control.answer} $detail")
            else -> ThumbnailLook(null, "why=control ($this)")
        }

    /** This look of a scene that was not the wanted one ([why]; null if it was): only a text seen in it counts. */
    fun unless(why: String?): ThumbnailLook =
        when {
            why == null -> this
            shows == true -> ThumbnailLook(true, "$why $detail")
            else -> ThumbnailLook(null, "$why ($this)")
        }

    /**
     * This look of a screen whose flag the test took off right after the tap; [why] the rest of the scene was not the
     * wanted one, or null. With no flag there to take off ([flagWasOn]) the app did not cover its screen: a text seen
     * is a leak, a «yes». With it taken off, a text seen in a wrong scene is no proof of anything: unread.
     */
    fun uncovered(
        flagWasOn: Boolean,
        why: String?,
    ): ThumbnailLook =
        when {
            !flagWasOn -> ThumbnailLook(shows, listOfNotNull(NO_FLAG, why, detail).joinToString(" "), true)
            why == null -> this
            else -> ThumbnailLook(null, "$why ($this)")
        }

    /**
     * This look, compared with a picture of the screen that did not have its texts [drawn]: nothing was measured,
     * whatever it says, and that stays in the detail. It fails the test, as a text seen would.
     */
    fun against(drawn: Boolean): ThumbnailLook = if (drawn) this else ThumbnailLook(null, "$NOT_DRAWN ($this)")

    /**
     * What this look, taken without the cover, says of the version it was taken on; a «no» never says anything of the
     * cover. [shownBefore]: this version did show the text once, so a «no» is not explained either.
     */
    fun withoutCover(shownBefore: Boolean): String =
        when {
            coverMissing -> "the_cover_was_missing"
            shows == true -> "this_version_shows_it"
            shows == null -> "nothing_proven"
            shownBefore -> "nothing_proven_it_was_shown_here_before"
            else -> "this_version_does_not_show_it"
        }

    companion object {
        private const val NO_FLAG = "why=there_was_no_flag"
        private const val NOT_DRAWN = "why=screen_not_drawn"

        /** Of the [looks] of the images of one task, the one that counts: a text seen, or one not read, or none. */
        fun worstOf(looks: List<ThumbnailLook>): ThumbnailLook =
            looks.firstOrNull { it.shows == true } ?: looks.firstOrNull { it.shows == null } ?: looks.first()

        /**
         * A look without the cover, [take]n up to [times] times: the first text seen ends it, because one is enough to
         * know that it can be seen; so does a cover that was missing. If neither comes, the [worstOf] them all.
         */
        fun untilSeen(
            times: Int,
            take: (Int) -> ThumbnailLook,
        ): ThumbnailLook {
            val looks = mutableListOf<ThumbnailLook>()
            for (time in 1..times) {
                val look = take(time)
                if (look.shows == true || look.coverMissing) return look
                looks += look
            }
            return worstOf(looks)
        }
    }
}

/** Which texts of a screen were seen in its thumbnail, told without writing any that is not the app's own. */
internal object SeenTexts {
    /** The name of the fixed text of the app that [text] is ([names], by their text), or null: it is content. */
    fun nameOf(
        text: String,
        names: Map<String, String>,
    ): String? = names[text] ?: names[text.removePrefix(BACK)]

    /** The fixed ones by their names and the number of the others: [seen] has [nameOf] each. */
    fun oneLine(seen: List<String?>): String {
        val fixed = seen.filterNotNull().joinToString(",", "[", "]")
        return "fixed_seen=$fixed content_seen=${seen.count { it == null }}"
    }

    /** What the back button puts before its text. */
    private const val BACK = "‹ "
}

/** The images of a task that `find` lists in the thumbnails' folder and in the ones right below it (Android 17). */
internal object ThumbnailFiles {
    fun of(
        task: Int,
        found: String,
    ): List<String> = found.lines().map(String::trim).filter { it.startsWith("/") && it.endsWith("/$task.jpg") }
}

/** The activity on top of a task, in what `dumpsys activity activities` says. */
internal object TaskTop {
    /** Its package and class only (`Hist` lists the activities of a task from the top); «unread» if there is none. */
    fun of(
        task: Int,
        dump: String,
    ): String {
        val record = Regex("Hist +#\\d+: ActivityRecord\\{\\S+ \\S+ (\\S+) t$task\\b").find(dump)
        return record?.groupValues?.get(1) ?: "unread"
    }
}

/** A folder as `ls -allt` prints it (newest first), in one short line for the log. */
internal object FolderListing {
    /** `[name size date time, …]` of the newest [MOST] entries and how many more there are; any other line as it is. */
    fun oneLine(listing: String): String {
        val lines = listing.lines().map(String::trim).filter { it.isNotEmpty() && !it.startsWith("total ") }
        val more = if (lines.size > MOST) ", and ${lines.size - MOST} more" else ""
        return lines.take(MOST).joinToString(", ", "[", "$more]") { ENTRY.replace(it, "$4 $1 $2 $3") }
    }

    /** The same of `ls -alltR`: each folder after its path, with its own newest entries, so that none hides another. */
    fun perFolder(listing: String): String {
        val folders = mutableListOf<Pair<String, MutableList<String>>>()
        for (line in listing.lines()) {
            val header = HEADER.matchEntire(line.trim())
            if (header != null) folders += "${header.groupValues[1]} " to mutableListOf()
            if (header == null && folders.isEmpty()) folders += "" to mutableListOf()
            if (header == null) folders.last().second += line
        }
        return folders.joinToString(" ") { (path, lines) -> path + oneLine(lines.joinToString("\n")) }
    }

    const val MOST = 12

    private val HEADER = Regex("(/.*):")

    /** Mode, links, owner, group, then size, date, time (its fraction and zone apart: by version) and name. */
    private val ENTRY =
        Regex(
            """^\S+\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\d{4}-\d\d-\d\d)\s+""" +
                """(\d\d:\d\d(?::\d\d)?)\S*(?:\s+[+-]\d{4})?\s+(.+)$""",
        )
}

/** A picture by the brightness of its pixels (0 to 255), row by row. */
internal class Gray(
    val width: Int,
    val height: Int,
    val pixels: IntArray,
) {
    init {
        require(pixels.size == width * height) { "${pixels.size} pixels, not $width x $height" }
    }

    /** The pixels of [place] moved by [right] and [down]; null if part of it falls outside. */
    fun at(
        place: Place,
        right: Int = 0,
        down: Int = 0,
    ): IntArray? {
        val (left, top) = place.left + right to place.top + down
        val inside = left >= 0 && top >= 0 && left + place.width <= width && top + place.height <= height
        if (!inside) return null
        return IntArray(place.width * place.height) { i ->
            pixels[(top + i / place.width) * width + left + i % place.width]
        }
    }

    data class Place(
        val left: Int,
        val top: Int,
        val width: Int,
        val height: Int,
    ) {
        val right get() = left + width
        val bottom get() = top + height
    }
}

/**
 * When a picture of the screen may be what a thumbnail is compared with: a node exists before its text is drawn, and a
 * picture taken in between shows the start-up icon or nothing.
 */
internal object DrawnScreen {
    /** A text of the screen: whether it is [content] (not one of the app's fixed ones) and its own [lines]. */
    class Text(
        val content: Boolean,
        val lines: List<Gray.Place>,
    )

    /** Compose gives a character's place already cut to what is visible: a strip lower than this may have no ink. */
    private const val MIN_VISIBLE = 6

    /**
     * The lines of a text by the places of its characters ([characters]), each cut to [bounds], what is visible of its
     * node; one with less than half of its height there, or less than [MIN_VISIBLE], is left out: it may have nothing
     * drawn in it.
     */
    fun linesOf(
        characters: List<Gray.Place>,
        bounds: Gray.Place,
    ): List<Gray.Place> =
        characters.groupBy { it.top to it.bottom }.values.mapNotNull { line ->
            val left = maxOf(line.minOf { it.left }, bounds.left)
            val right = minOf(line.maxOf { it.right }, bounds.right)
            val (top, bottom) = maxOf(line[0].top, bounds.top) to minOf(line[0].bottom, bounds.bottom)
            val enough = right > left && bottom - top >= MIN_VISIBLE && 2 * (bottom - top) >= line[0].height
            if (enough) Gray.Place(left, top, right - left, bottom - top) else null
        }

    /**
     * Whether [screen] has [texts] drawn: every line of the content, or of the fixed ones where there is no content.
     * With no line to look at it is not drawn.
     */
    fun has(
        texts: List<Text>,
        screen: Gray,
    ): Boolean {
        val known = texts.filter { it.lines.isNotEmpty() }
        val wanted = known.filter { it.content }.ifEmpty { known }
        return wanted.isNotEmpty() && wanted.all { text -> text.lines.all { SamePicture.isDrawn(screen, it) } }
    }

    /**
     * The first of [shots] that is the [same] as the one before it and is [drawn], or null if none is. [shots] ends by
     * itself: it is what bounds the wait.
     */
    fun <T> firstStill(
        shots: Sequence<T>,
        same: (T, T) -> Boolean,
        drawn: (T) -> Boolean,
    ): T? = shots.zipWithNext().firstOrNull { (before, now) -> same(before, now) && drawn(now) }?.second
}

/** Whether a picture of a text is in another one of the same size, at its place or a little moved by the scaling. */
internal object SamePicture {
    /** From this correlation on, a text is seen. */
    const val SEEN = 0.5

    /** A text in black on white has a range of brightness of nearly 255; one under a dialog's shade, about half. */
    private const val MIN_RANGE = 40

    /** One pixel off halves the correlation of a small text, so the best of these moves counts. */
    private const val MOVE = 2

    /**
     * How much [image] shows at [place] what [screen] does, as bright or shaded (their pixels rise and fall together):
     * 1 the same, about 0 something else, 0 nothing drawn. Null if [screen] has nothing drawn there to look for.
     */
    fun likeness(
        screen: Gray,
        image: Gray,
        place: Gray.Place,
    ): Double? {
        val reference = screen.at(place)?.takeIf { range(it) >= MIN_RANGE } ?: return null
        return (-MOVE..MOVE)
            .flatMap { right -> (-MOVE..MOVE).map { down -> right to down } }
            .mapNotNull { (right, down) -> image.at(place, right, down) }
            .maxOfOrNull { if (range(it) < MIN_RANGE) 0.0 else correlation(reference, it) }
    }

    /** Whether [screen] has something drawn at [place], as [likeness] asks of its reference. */
    fun isDrawn(
        screen: Gray,
        place: Gray.Place,
    ): Boolean = screen.at(place)?.let { range(it) >= MIN_RANGE } == true

    private fun range(pixels: IntArray): Int = if (pixels.isEmpty()) 0 else pixels.max() - pixels.min()

    private fun correlation(
        a: IntArray,
        b: IntArray,
    ): Double {
        val meanA = a.average()
        val meanB = b.average()
        var both = 0.0
        var onlyA = 0.0
        var onlyB = 0.0
        for (i in a.indices) {
            val x = a[i] - meanA
            val y = b[i] - meanB
            both += x * y
            onlyA += x * x
            onlyB += y * y
        }
        return both / sqrt(onlyA * onlyB)
    }
}

/** Android's record of the names it was asked for (`dumpsys dnsresolver querylog`): names masked, uid whole. */
internal object DnsQueryLog {
    /** What every version writes over the record, empty or not; without it the record was not read. */
    const val HEADER = "DNS query log"

    /** The lines of [uid] in [dump]. Each carries its time and its pid, so two lookups are two lines. */
    fun linesOf(
        uid: Int,
        dump: String,
    ): Set<String> {
        val mine = Regex("\\buid=$uid\\b")
        return dump
            .lineSequence()
            .map(String::trim)
            .filter { "hostname=" in it && mine.containsMatchIn(it) }
            .toSet()
    }

    /** What [after] has and [before] had not. The log is bounded: lines that expired meanwhile do not count. */
    fun added(
        before: Set<String>,
        after: Set<String>,
    ): Set<String> = after - before

    /** Those of [lines] that asked for a name starting with [initial]: all the record keeps of a name. */
    fun startingWith(
        initial: Char,
        lines: Set<String>,
    ): Set<String> = lines.filter { "hostname=$initial***" in it }.toSet()
}

/** Which of a process's mappings are the code of one library, loaded from a file of its own or from inside the APK. */
internal object LibraryMappings {
    private const val TAIL = 65_557L
    private const val END_BYTES = 22
    private const val END_SIGNATURE = 0x06054b50
    private const val END_COUNT = 10
    private const val END_START = 16
    private const val ENTRY_BYTES = 46
    private const val ENTRY_SIZE = 20
    private const val ENTRY_NAME = 28
    private const val ENTRY_EXTRA = 30
    private const val ENTRY_COMMENT = 32
    private const val ENTRY_LOCAL = 42
    private const val LOCAL_BYTES = 30
    private const val LOCAL_NAME = 26
    private const val LOCAL_EXTRA = 28
    private const val SHORT = 0xFFFF
    private const val INT = 0xFFFFFFFFL
    private const val COLUMNS = 6
    private const val HEX = 16

    /** Where in the archive [apk] the bytes of each `lib/<abi>/[library]` are. */
    fun placesIn(
        apk: RandomAccessFile,
        library: String,
    ): List<LongRange> {
        val tail = apk.read(maxOf(0, apk.length() - TAIL), minOf(TAIL, apk.length()).toInt())
        val end = (tail.limit() - END_BYTES downTo 0).first { tail.getInt(it) == END_SIGNATURE }
        var at = tail.getInt(end + END_START).toLong() and INT
        val places = mutableListOf<LongRange>()
        repeat(tail.short(end + END_COUNT)) {
            val entry = apk.read(at, ENTRY_BYTES)
            val length = entry.short(ENTRY_NAME)
            val name = String(apk.read(at + ENTRY_BYTES, length).array(), Charsets.UTF_8)
            if (name.startsWith("lib/") && name.endsWith("/$library")) {
                val local = entry.getInt(ENTRY_LOCAL).toLong() and INT
                val header = apk.read(local, LOCAL_BYTES)
                val start = local + LOCAL_BYTES + header.short(LOCAL_NAME) + header.short(LOCAL_EXTRA)
                places += start until start + (entry.getInt(ENTRY_SIZE).toLong() and INT)
            }
            at += ENTRY_BYTES + length + entry.short(ENTRY_EXTRA) + entry.short(ENTRY_COMMENT)
        }
        return places
    }

    /** The lines of [maps] (`/proc/<pid>/maps`) that are executable code of [library], in the APK at [places]. */
    fun codeOf(
        library: String,
        places: List<LongRange>,
        maps: String,
    ): List<String> =
        maps.lines().filter { line ->
            val columns = line.trim().split(Regex("\\s+"), COLUMNS)
            columns.size == COLUMNS && 'x' in columns[1] && isOf(library, places, columns)
        }

    private fun isOf(
        library: String,
        places: List<LongRange>,
        columns: List<String>,
    ): Boolean {
        val path = columns.last()
        val offset = columns[2].toLong(HEX)
        return library in path || (path.endsWith("/base.apk") && places.any { offset in it })
    }

    private fun RandomAccessFile.read(
        from: Long,
        count: Int,
    ): ByteBuffer {
        val bytes = ByteArray(count)
        seek(from)
        readFully(bytes)
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    }

    private fun ByteBuffer.short(at: Int): Int = getShort(at).toInt() and SHORT
}
