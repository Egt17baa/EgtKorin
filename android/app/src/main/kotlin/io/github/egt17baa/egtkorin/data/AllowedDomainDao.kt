// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

/**
 * User exceptions. Every domain goes through [DomainNames.normalize] before it touches the table, so
 * the stored names are exactly what the engine compares against. An abstract class (not an
 * interface) so the normalizing [add] and [remove] are final and the raw queries stay protected.
 */
@Dao
abstract class AllowedDomainDao {
    /** All exceptions, by domain. */
    @Query("SELECT * FROM allowed_domains ORDER BY domain")
    abstract fun all(): Flow<List<AllowedDomainEntity>>

    /**
     * Adds (or re-adds, replacing the date) an exception for the normalized [AllowedDomainEntity.domain].
     * Throws [IllegalArgumentException] if it is not a valid domain: check user input with
     * [DomainNames.normalize] first.
     */
    suspend fun add(d: AllowedDomainEntity) {
        val domain = requireNotNull(DomainNames.normalize(d.domain)) { "invalid domain" }
        insert(d.copy(domain = domain))
    }

    /** Removes the exception for [domain] (normalized first); an unknown or invalid one does nothing. */
    suspend fun remove(domain: String) {
        DomainNames.normalize(domain)?.let { delete(it) }
    }

    /**
     * Adds the exception (normalized) if it is already there or [fits] allows one more, in one transaction, so two
     * adds can never both squeeze past the cap. [fits] gets the current [AllowListUsage] and the normalized name.
     * True if stored. Throws [IllegalArgumentException] for an invalid domain, like [add].
     */
    @Transaction
    open suspend fun addIfFits(
        d: AllowedDomainEntity,
        fits: (AllowListUsage, String) -> Boolean,
    ): Boolean {
        val domain = requireNotNull(DomainNames.normalize(d.domain)) { "invalid domain" }
        if (!exists(domain) && !fits(usage(), domain)) return false
        insert(d.copy(domain = domain))
        return true
    }

    /**
     * How many exceptions there are, and the bytes they take in the engine's JSON `allow` array: each name plus 46
     * (its object `{"domain":…,"categories":["ads","trackers"]}` and a comma; names are ASCII), as
     * `AllowListPolicy.cost` (`JSON_OVERHEAD`).
     */
    @Query("SELECT COUNT(*) AS entries, COALESCE(SUM(LENGTH(domain) + 46), 0) AS bytes FROM allowed_domains")
    abstract suspend fun usage(): AllowListUsage

    @Query("SELECT EXISTS(SELECT 1 FROM allowed_domains WHERE domain = :domain)")
    protected abstract suspend fun exists(domain: String): Boolean

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    protected abstract suspend fun insert(d: AllowedDomainEntity)

    @Query("DELETE FROM allowed_domains WHERE domain = :domain")
    protected abstract suspend fun delete(domain: String)
}

/** Size of the allow list: rows and the bytes of their names in the engine's JSON (see [AllowedDomainDao.usage]). */
data class AllowListUsage(
    val entries: Int,
    val bytes: Long,
)
