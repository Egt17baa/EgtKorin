// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import io.github.egt17baa.egtkorin.safeLog

/**
 * The permissions that an app has at a moment, as Android names them: the [dangerous] ones, and those that it has and
 * of which Android did not say whether they are ([unread]). In the order of the alphabet: none is said to be worse.
 */
data class Granted(
    val dangerous: List<String>,
    val unread: List<String>,
)

/** Reads the permissions granted to an app: all that Android calls dangerous, not only those that a score looks at. */
fun interface GrantedPermissions {
    /** Those of [packageName] now; null when they could not be read. Never on the main thread. */
    fun of(packageName: String): Granted?
}

/** What the analysis of an app logs of one that it cannot read: a line of another kind would say who was reading. */
internal const val UNREADABLE = "app scan: package unreadable"

/** [GrantedPermissions] over `PackageManager`. */
class AndroidGrantedPermissions(
    private val pm: PackageManager,
) : GrantedPermissions {
    @Suppress("TooGenericExceptionCaught") // Any failure of a read is logged and gives "not read".
    override fun of(packageName: String): Granted? =
        try {
            val flag = PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
            grantedIn(pm.getPackageInfo(packageName, flag))
        } catch (e: Exception) {
            safeLog(UNREADABLE, e)
            null
        }

    /** Null when Android names permissions and does not say of each whether it is granted. */
    private fun grantedIn(info: PackageInfo): Granted? {
        val names = info.requestedPermissions.orEmpty()
        val flags = info.requestedPermissionsFlags ?: IntArray(0)
        if (flags.size != names.size) return null
        val granted = names.filterIndexed { i, _ -> flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
        val dangerous = granted.sorted().associateWith(::isDangerous)
        return Granted(
            dangerous = dangerous.filterValues { it == true }.keys.toList(),
            unread = dangerous.filterValues { it == null }.keys.toList(),
        )
    }

    /** Null when Android does not say. */
    @Suppress("TooGenericExceptionCaught") // Any failure of a read is logged and gives "not read".
    private fun isDangerous(permission: String): Boolean? =
        try {
            pm.getPermissionInfo(permission, 0).protection == PermissionInfo.PROTECTION_DANGEROUS
        } catch (e: Exception) {
            safeLog(UNREADABLE, e)
            null
        }
}
