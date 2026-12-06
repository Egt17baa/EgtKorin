// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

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

/** A user exception: [domain] (normalized, see [DomainNames]) and its subdomains are never blocked. */
@Entity(tableName = "allowed_domains")
data class AllowedDomainEntity(
    @PrimaryKey val domain: String,
    val addedMs: Long,
)
