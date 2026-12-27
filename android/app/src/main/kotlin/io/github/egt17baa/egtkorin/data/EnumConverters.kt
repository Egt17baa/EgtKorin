// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.TypeConverter
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState

/**
 * Room converters for every enum column of the scan, file and quarantine tables (spec §5.6, «Columnas enum
 * tolerantes»). Room uses these instead of its own enum converters, which throw on a name they do not know (a row
 * written by a newer version, or a renamed value). Reading never throws: an unknown name reads as the value that does
 * least harm, which is "not analysed" for a verdict, "failed" for a status (the scanner analyses the row again) and
 * "no automatic action" for the quarantine. Values are stored as their [Enum.name], as Room's own converters did.
 */
@Suppress("TooManyFunctions") // One pair per enum column type, as Room needs them.
class EnumConverters {
    @TypeConverter
    fun fromScanStatus(v: ScanStatus): String = v.name

    @TypeConverter
    fun toScanStatus(v: String): ScanStatus = known(v) ?: ScanStatus.FAILED

    @TypeConverter
    fun fromAppVerdict(v: AppVerdict): String = v.name

    @TypeConverter
    fun toAppVerdict(v: String): AppVerdict = known(v) ?: AppVerdict.UNSCANNED

    @TypeConverter
    fun fromScanFailure(v: ScanFailure?): String? = v?.name

    @TypeConverter
    fun toScanFailure(v: String?): ScanFailure? = v?.let { known<ScanFailure>(it) }

    @TypeConverter
    fun fromFileVerdict(v: FileVerdict): String = v.name

    @TypeConverter
    fun toFileVerdict(v: String): FileVerdict = known(v) ?: FileVerdict.UNSCANNED

    @TypeConverter
    fun fromFileStatus(v: FileStatus): String = v.name

    @TypeConverter
    fun toFileStatus(v: String): FileStatus = known(v) ?: FileStatus.FAILED

    @TypeConverter
    fun fromMoveFailure(v: MoveFailure?): String? = v?.name

    @TypeConverter
    fun toMoveFailure(v: String?): MoveFailure? = v?.let { known<MoveFailure>(it) }

    @TypeConverter
    fun fromQuarantineOrigin(v: QuarantineOrigin): String = v.name

    /** Unknown: [QuarantineOrigin.PICKED], restored with «Guardar como», never to a folder made up for it. */
    @TypeConverter
    fun toQuarantineOrigin(v: String): QuarantineOrigin = known(v) ?: QuarantineOrigin.PICKED

    @TypeConverter
    fun fromQuarantineReason(v: QuarantineReason): String = v.name

    @TypeConverter
    fun toQuarantineReason(v: String): QuarantineReason = known(v) ?: QuarantineReason.RISK_BY_USER

    @TypeConverter
    fun fromQuarantineState(v: QuarantineState): String = v.name

    /** Unknown: [QuarantineState.HELD], the one state start-up never acts on. */
    @TypeConverter
    fun toQuarantineState(v: String): QuarantineState = known(v) ?: QuarantineState.HELD

    @TypeConverter
    fun fromWatchLevel(v: WatchLevel?): String? = v?.name

    @TypeConverter
    fun toWatchLevel(v: String?): WatchLevel? = v?.let { known<WatchLevel>(it) }

    @TypeConverter
    fun fromWatchState(v: WatchState): String = v.name

    /** Unknown: [WatchState.PENDING], the one state that says nothing of the app. */
    @TypeConverter
    fun toWatchState(v: String): WatchState = known(v) ?: WatchState.PENDING

    @TypeConverter
    fun fromMonitoringMark(v: MonitoringMark?): String? = v?.name

    @TypeConverter
    fun toMonitoringMark(v: String?): MonitoringMark? = v?.let { known<MonitoringMark>(it) }

    @TypeConverter
    fun fromStalkerwareMatch(v: StalkerwareMatch?): String? = v?.name

    @TypeConverter
    fun toStalkerwareMatch(v: String?): StalkerwareMatch? = v?.let { known<StalkerwareMatch>(it) }

    private inline fun <reified E : Enum<E>> known(name: String): E? = enumValues<E>().firstOrNull { it.name == name }
}
