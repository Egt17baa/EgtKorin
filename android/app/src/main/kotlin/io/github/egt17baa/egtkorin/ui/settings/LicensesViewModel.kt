// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.IOException

data class LicensesState(
    val sections: List<NoticeSection> = emptyList(),
    /** The full licence texts, in [LegalDocumentKind] order (each one null-sectioned if unreadable). */
    val documents: List<LegalDocument> = emptyList(),
    val loading: Boolean = true,
    /** The NOTICE could not be read (logged); the screen says so. */
    val failed: Boolean = false,
    /** The app's versionName, and where the source code of this build is ([sourceUrl]). */
    val version: String = "",
    val sourceUrl: String = SOURCE_REPOSITORY,
    /** The licence of each bundled list ([LIST_LICENCES_ASSET]); null when the APK has none or it is unverified. */
    val listLicences: List<ListLicence>? = null,
    /** The release of this version ([releaseUrl]), which attaches the sources of its copyleft lists; null if none. */
    val releaseUrl: String? = null,
)

/**
 * Reads the [notice], the full licence [documents] and the [listLicences] off the main thread, once; a failure is
 * logged and shown, never thrown. A document that cannot be read does not hide the others.
 */
class LicensesViewModel(
    private val notice: Notice,
    private val documents: Map<LegalDocumentKind, Notice> = emptyMap(),
    private val version: String = "",
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val listLicences: Notice? = null,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> fail(e) })
    private val mutableState =
        MutableStateFlow(
            LicensesState(version = version, sourceUrl = sourceUrl(version), releaseUrl = releaseUrl(version)),
        )
    val state: StateFlow<LicensesState> = mutableState.asStateFlow()

    init {
        scope.launch {
            val sections =
                try {
                    notice.sections()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IOException) {
                    log("NOTICE unreadable", e)
                    null
                }
            val docs = LegalDocumentKind.entries.mapNotNull { kind -> documents[kind]?.let { read(kind, it) } }
            mutableState.value =
                mutableState.value.copy(
                    sections = sections.orEmpty(),
                    documents = docs,
                    loading = false,
                    failed = sections == null,
                    listLicences = listLicences?.let(::readListLicences),
                )
        }
    }

    private fun read(
        kind: LegalDocumentKind,
        text: Notice,
    ): LegalDocument =
        try {
            LegalDocument(kind, text.sections())
        } catch (e: CancellationException) {
            throw e
        } catch (e: IOException) {
            log("${kind.asset} unreadable", e)
            LegalDocument(kind, null)
        }

    private fun readListLicences(file: Notice): List<ListLicence>? {
        val parsed =
            try {
                parseListLicences(file.text())
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                log("$LIST_LICENCES_ASSET unreadable", e)
                return null
            }
        if (parsed == null) log("$LIST_LICENCES_ASSET unreadable", null)
        return parsed
    }

    private fun fail(e: Throwable) {
        log("licences unreadable", e)
        mutableState.value = mutableState.value.copy(sections = emptyList(), loading = false, failed = true)
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            notice: () -> Notice,
            documents: () -> Map<LegalDocumentKind, Notice>,
            version: String,
            listLicences: () -> Notice? = { null },
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer { LicensesViewModel(notice(), documents(), version, listLicences = listLicences()) }
            }
    }
}

/** What the licences screen can ask for. */
class LicensesActions(
    val onBack: () -> Unit = {},
)
