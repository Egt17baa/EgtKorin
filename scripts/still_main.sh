#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Fails unless the commit of this run is the head of main now (lists.yml, right before signing and before publishing).
# A run started again keeps its commit: with old data and today's date, a name that has left the lists since would be
# back in them, and they would look new. Also fails if the head cannot be read.
# Needs gh, GH_TOKEN, REPO (owner/name) and SHA (the commit of the run).
set -euo pipefail
if ! head="$(gh api "repos/$REPO/git/ref/heads/main" --jq .object.sha)" || ! [[ $head =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
  echo "::error::the head of main cannot be read: nothing is signed or published"
  exit 1
fi
if [ "$head" != "$SHA" ]; then
  echo "::error::main has moved since the commit of this run ($SHA): its data may be old; nothing is signed or published. Do not run this one again: start a new run (Actions, lists, Run workflow), or wait for the next scheduled one"
  exit 1
fi
echo "ok: $SHA is the head of main"
