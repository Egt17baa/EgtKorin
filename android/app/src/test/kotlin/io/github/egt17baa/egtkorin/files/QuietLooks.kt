// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * A [LookGate] whose folders all read unchanged for longer than X (a folder's date at the epoch), so a walk may look
 * into them at once, whatever events it heard: for the tests of what a walk does, not of when it may look (those build
 * their own gate).
 */
fun quietLooks(elapsedMs: () -> Long = { 0L }): LookGate =
    LookGate(elapsedMs = elapsedMs, wallMs = { LookGate.X_MS * 1_000 }, folderMtimeMs = { 0L }, eventsWait = false)
