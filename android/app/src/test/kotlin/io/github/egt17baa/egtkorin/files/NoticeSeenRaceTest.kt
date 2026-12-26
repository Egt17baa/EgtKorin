// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import org.robolectric.util.ReflectionHelpers.ClassParameter
import java.io.File
import kotlin.concurrent.thread

/** [QuarantineNotices.shown] compares and takes away in one step: nothing told in between goes with the old notice. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], shadows = [ComparedNotice::class])
class NoticeSeenRaceTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @After
    fun noSeam() {
        ComparedNotice.afterNext = null
    }

    @Test
    fun a_notice_told_while_an_older_one_is_taken_away_stays() {
        val notices = QuarantineNotices(File(tmp.root, "notices")) {}
        val tell = { notices.tell(NoticeKind.NOT_MOVED, "a.pdf", "content://ejemplo.test/a") }
        tell()
        val older = notices.ref(NoticeKind.NOT_MOVED, "content://ejemplo.test/a")
        var newer: Thread? = null
        ComparedNotice.afterNext = {
            val teller = thread { tell() }
            newer = teller
            // Held here, the notices let nobody in before `shown` ends, and waiting for it would never end.
            if (!Thread.holdsLock(notices)) teller.join(WAIT_MS)
        }

        notices.shown(older)

        assertNull("the two were compared", ComparedNotice.afterNext)
        val teller = checkNotNull(newer)
        teller.join(WAIT_MS)
        assertFalse("the newer one was told", teller.isAlive)
        assertEquals(listOf("a.pdf"), notices.read().notMoved.names)
        notices.shown(notices.ref(NoticeKind.NOT_MOVED, "content://ejemplo.test/a"))
        assertEquals("seen, it goes", Notices(), notices.read())
    }

    private companion object {
        const val WAIT_MS = 10_000L
    }
}

/** A [NoticeRef] that, once compared with another one, runs [afterNext] before its answer is known; only once. */
@Implements(NoticeRef::class)
class ComparedNotice {
    @RealObject
    private lateinit var real: NoticeRef

    @Implementation
    override fun equals(other: Any?): Boolean {
        val same =
            Shadow.directlyOn<Boolean, NoticeRef>(
                real,
                NoticeRef::class.java,
                "equals",
                ClassParameter.from(Any::class.java, other),
            )
        afterNext?.let {
            afterNext = null
            it()
        }
        return same
    }

    @Implementation
    override fun hashCode(): Int = Shadow.directlyOn<Int, NoticeRef>(real, NoticeRef::class.java, "hashCode")

    companion object {
        var afterNext: (() -> Unit)? = null
    }
}
