// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.files.LargeLook
import io.github.egt17baa.egtkorin.files.LargeLooks
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/** What the sheet of a file asks of «Mirar ahora». */
@OptIn(ExperimentalCoroutinesApi::class)
class LargeLookViewModelTest {
    /** «Mirar ahora» is asked for the file shown, once, and only while it waits to be read inside. */
    @Test
    fun the_sheet_looks_at_the_file_shown() =
        runTest {
            val waiting = storedRow("/sdcard/a.zip", status = FileStatus.PARTIAL).copy(issues = listOf("large_waiting"))
            val row = MutableStateFlow(waiting.copy(issues = listOf("depth")))
            val look = MutableStateFlow<LargeLook?>(null)
            val said = mutableListOf<String>()
            val sources =
                FileDetailSources(
                    row = { row },
                    moveByUser = { _, _ -> null },
                    looks =
                        LargeLooks(look, start = {
                            said += it
                            look.value = LargeLook(it)
                        }, cancel = { said += "cancel" }),
                )
            val vm = FileDetailViewModel(sources, StandardTestDispatcher(testScheduler))
            vm.look()
            vm.show(waiting.path)
            testScheduler.runCurrent()
            vm.look()
            vm.cancelLook()
            assertEquals(emptyList<String>(), said)
            row.value = waiting
            testScheduler.runCurrent()
            vm.look()
            testScheduler.runCurrent()
            assertEquals(LargeLook(waiting.path), vm.state.value.lookHere)
            vm.look()
            vm.show("/sdcard/b.zip")
            assertEquals("carried at once", look.value, vm.state.value.look)
            vm.cancelLook()
            testScheduler.runCurrent()
            vm.cancelLook()
            assertEquals(listOf(waiting.path, "cancel"), said)
            vm.close()
        }
}
