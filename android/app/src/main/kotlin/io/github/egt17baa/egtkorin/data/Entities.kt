// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import io.github.egt17baa.egtkorin.settings.FilterCategory

/** One blocked DNS query. Kept [BLOCK_EVENT_RETENTION_MS] (7 days), then deleted. */
@Entity(tableName = "block_events", indices = [Index("timeMs")])
data class BlockEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timeMs: Long,
    val domain: String,
    val category: FilterCategory,
    /** UID of the app that asked, when Android can tell (null otherwise). */
    val appUid: Int?,
    val appLabel: String?,
)

/**
 * A user exception: [domain] (normalized, see [DomainNames]) and its subdomains are not blocked for [categories]
 * (version 6). Ads and trackers unless the user granted more; every version-5 exception was ads and trackers only
 * (`AllowEntry.user`), and the migration keeps it so.
 */
@Entity(tableName = "allowed_domains")
data class AllowedDomainEntity(
    @PrimaryKey val domain: String,
    val addedMs: Long,
    @ColumnInfo(defaultValue = ALLOWED_DEFAULT_CATEGORIES_SQL)
    val categories: Set<FilterCategory> = setOf(FilterCategory.ADS, FilterCategory.TRACKERS),
)

/** The `categories` of an exception stored before version 6, as SQL (the JSON of [ScanConverters.categoriesToJson]). */
internal const val ALLOWED_DEFAULT_CATEGORIES_SQL = "'[\"ADS\",\"TRACKERS\"]'"
