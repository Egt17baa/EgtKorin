// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.res.Resources
import io.github.egt17baa.egtkorin.R

/** The fixed texts of a report in the language of [res]; each keeps the places of its values. */
fun reportWords(res: Resources): ReportWords =
    ReportWords(
        ReportLine.entries.associateWith { res.getString(textOf(it)) },
        ReportAccess.entries.associateWith { res.getString(nameOf(it)) },
    )

@Suppress("CyclomaticComplexMethod", "LongMethod") // One text per line, and no `else`.
private fun textOf(line: ReportLine): Int =
    when (line) {
        ReportLine.HEAD -> R.string.report_head
        ReportLine.HEAD_QUOTES -> R.string.report_head_quotes
        ReportLine.NAME -> R.string.report_name
        ReportLine.PACKAGE -> R.string.report_package
        ReportLine.VERSION -> R.string.report_version
        ReportLine.FILE -> R.string.report_file
        ReportLine.CERTIFICATE -> R.string.report_certificate
        ReportLine.INSTALLED -> R.string.report_installed
        ReportLine.UPDATED -> R.string.report_updated
        ReportLine.INSTALLER -> R.string.report_installer
        ReportLine.INSTALLER_UNCONFIRMED -> R.string.report_installer_unconfirmed
        ReportLine.GRANTED_SCOPE -> R.string.report_granted_scope
        ReportLine.GRANTED -> R.string.report_granted
        ReportLine.GRANTED_CLASS_UNKNOWN -> R.string.report_granted_class_unknown
        ReportLine.ACTIVE_SCOPE -> R.string.report_active_scope
        ReportLine.ACTIVE -> R.string.report_active
        ReportLine.DECLARES_VPN -> R.string.report_declares_vpn
        ReportLine.NO_VPN -> R.string.report_no_vpn
        ReportLine.VPN_NOT_READ -> R.string.report_vpn_not_read
        ReportLine.LEVEL -> R.string.report_level
        ReportLine.LEVEL_OTHER_VERSION -> R.string.report_level_other_version
        ReportLine.EARLIER_MATCH -> R.string.report_earlier_match
        ReportLine.REASONS -> R.string.report_reasons
        ReportLine.LIST -> R.string.report_list
        ReportLine.PHONE -> R.string.report_phone
        ReportLine.SHARE_WARNING -> R.string.report_share_warning
        ReportLine.NONE -> R.string.report_none
        ReportLine.INSTALLER_NONE -> R.string.report_installer_none
        ReportLine.NOT_READ -> R.string.report_not_read
        ReportLine.NAME_CHANGED -> R.string.report_name_changed
        ReportLine.LEVEL_NONE -> R.string.report_level_none
        ReportLine.LIST_DATE_UNKNOWN -> R.string.report_list_date_unknown
    }

private fun nameOf(access: ReportAccess): Int =
    when (access) {
        ReportAccess.ACCESSIBILITY -> R.string.report_access_accessibility
        ReportAccess.DEVICE_ADMIN -> R.string.report_access_device_admin
        ReportAccess.NOTIFICATIONS -> R.string.report_access_notifications
        ReportAccess.OVERLAY -> R.string.report_access_overlay
        ReportAccess.SMS_APP -> R.string.report_access_sms_app
        ReportAccess.KEYBOARD -> R.string.report_access_keyboard
        ReportAccess.AUTOFILL -> R.string.report_access_autofill
    }
