// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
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

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    protected abstract suspend fun insert(d: AllowedDomainEntity)

    @Query("DELETE FROM allowed_domains WHERE domain = :domain")
    protected abstract suspend fun delete(domain: String)
}
