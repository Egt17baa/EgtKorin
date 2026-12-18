// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import io.github.egt17baa.egtkorin.settings.FilterCategory
import kotlinx.coroutines.flow.Flow

/**
 * User exceptions. Every domain goes through [DomainNames.normalize] before it touches the table, so
 * the stored names are exactly what the engine compares against. [add] replaces a row (tests and imports); every
 * grant from the app goes through [addIfFits], which never narrows a row's categories. An abstract class (not an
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
     * Grants the exception (normalized) [AllowedDomainEntity.categories], in one transaction, so two grants can never
     * both squeeze past the cap. A domain already there keeps its categories and gains [d]'s (a union: a re-add never
     * narrows what is stored, and widens only by what this grant names). A grant that adds nothing is stored (its
     * date) without asking; one that adds a domain or a category is stored only if [fits] allows it, given the usage
     * of the other exceptions, the normalized name and the categories it would then have. True if stored. Throws
     * [IllegalArgumentException] for an invalid domain, like [add].
     */
    @Transaction
    open suspend fun addIfFits(
        d: AllowedDomainEntity,
        fits: (AllowListUsage, String, Set<FilterCategory>) -> Boolean,
    ): Boolean {
        val domain = requireNotNull(DomainNames.normalize(d.domain)) { "invalid domain" }
        val stored = find(domain)
        val categories = stored?.categories.orEmpty() + d.categories
        val grows = stored == null || categories != stored.categories
        if (grows && !fits(usageExcept(domain), domain, categories)) return false
        insert(d.copy(domain = domain, categories = categories))
        return true
    }

    /**
     * How many exceptions there are, and the bytes they take in the engine's JSON `allow` array: each name, its
     * categories as decoded (what is sent, review m5: never the raw cell; `["ADS","TRACKERS"]` is exactly as long as
     * the `["ads","trackers"]` sent) and 28 for the rest of its object and a comma (names are ASCII), as
     * `AllowListPolicy.cost` (`OBJECT_OVERHEAD`). A row whose categories decode to none is not sent, and still priced.
     */
    open suspend fun usage(): AllowListUsage = usageOf(rows())

    /** [usage] of every exception but [domain]'s. */
    protected open suspend fun usageExcept(domain: String): AllowListUsage {
        val others = rows().filter { it.domain != domain }
        return usageOf(others)
    }

    @Query("SELECT * FROM allowed_domains")
    protected abstract suspend fun rows(): List<AllowedDomainEntity>

    @Query("SELECT * FROM allowed_domains WHERE domain = :domain")
    protected abstract suspend fun find(domain: String): AllowedDomainEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    protected abstract suspend fun insert(d: AllowedDomainEntity)

    @Query("DELETE FROM allowed_domains WHERE domain = :domain")
    protected abstract suspend fun delete(domain: String)
}

/** The bytes of [AllowedDomainDao.usage] (`AllowListPolicy.OBJECT_OVERHEAD` is the 28). */
private fun usageOf(rows: List<AllowedDomainEntity>): AllowListUsage =
    AllowListUsage(
        rows.size,
        rows.sumOf { it.domain.length + OBJECT_OVERHEAD + jsonBytes(it.categories).toLong() },
    )

private const val OBJECT_OVERHEAD = 28

/** `["ADS","TRACKERS"]` as stored, as long as the `["ads","trackers"]` sent: each name quoted, commas, brackets. */
private fun jsonBytes(categories: Set<FilterCategory>): Int =
    2 + categories.sumOf { it.name.length + 2 } + (categories.size - 1).coerceAtLeast(0)

/** Size of the allow list: rows and the bytes of their names in the engine's JSON (see [AllowedDomainDao.usage]). */
data class AllowListUsage(
    val entries: Int,
    val bytes: Long,
)
