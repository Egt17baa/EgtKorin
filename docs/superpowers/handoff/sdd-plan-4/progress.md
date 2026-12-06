# SDD ledger — plan: docs/superpowers/plans/2026-12-06-plan-4-filtro-dns-y-actualizador.md
Spec: docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md (approved by user 2026-12-06). Branch claude/android-antimalware-app-mzchz4 (restarted from main 5fb3eb0 after PR #3 merged). Execution: subagent-driven (user standing order).

## Pre-flight scan
| Pair / task | Shared file or interface | Finding | Ruling |
|---|---|---|---|
| T2–T3 | lists.yml, build.rs, docs/formats.md | sequential edits, no contradiction | none |
| T4–T5 | FilterConfig/ListFile/FilterHandle ↔ JSON config | upstream 1..=4 vs OPERATOR DNS may list more | Ruling: T9 passes the first 4 operator servers — keeps the T4 cap — cost if wrong: a 5th server unused |
| T5–T8 / T5 vs existing | nativeVerifyManifest signature changes to Array<String> | BundledLists (Plan 3) calls old signature | Ruling: T5 updates every caller (BundledLists, tests) to arrayOf(key) — plan implies, brief says so — cost: none |
| T5–T6 | KorinNative.kt | both modify (T6: single NativeLoader) | sequential, none |
| T6–T9/T10 | Settings, DAOs, AppGraph | consistent names | none |
| T7–T11 | variant prueba vs emulator test variant | T11 tests the variant the emulator job already installs (debug) | none; T7 adds prueba checks separately |
| T8–T9 | OnListsChanged, ActiveLists | consistent | none |
| T4 global | forbid(unsafe_code) in korin-core vs poll/eventfd | needs syscalls | Ruling: safe crate (rustix) in korin-core; fd ownership unsafe only in korin-jni — keeps constraint — cost: a dep to license-check |
| T1 | warm-up job must not rename required checks | constraint | carried in brief |
| Each task self-consistency | T1..T12 | tests named match code produced; T12 audit-only | clean |
- Task 1: BASE 111415d, implementer dispatched (opus, aa63f2482b9a91ff4). Ruling: implementer commits locally and reports needs-CI; controller pushes and verifies 3 runs — CI is the only proof — cost: an extra round.
- Note: controller commit f08445d (handoff copy) landed after BASE; use BASE f08445d for Task 1 review package.
- Task 1: commit b624246 pushed (implementer DONE_WITH_CONCERNS needs CI). Review dispatched (opus). Watching CI run 1/3.
- Task 1 review: Approved, 0 C/I; minors: duplicated task list in gradle-deps, doc lacks cache invalidation (bump v1), push+PR double warm, metadata step checks cached bytes → Ruling: park to plan-4 pendientes (Gradle re-verifies sha256 of cached artifacts on every resolution) — cost if wrong: weaker metadata drift check. Awaiting 3 green CI runs.
- Task 1: CI runs 1 and 2 green (47633233830 attempts 1-2; 0 Maven downloads in required jobs, offline check passes). Run 3 in progress.
- Ruling: Task 2 dispatched (opus, a29eaca13918fa39b, BASE b624246) while Task 1 run 3 is pending — Task 1 is approved and only verification remains; Task 2 touches no Android CI files — cost if wrong: a Task 1 fix round lands between Task 2 commits.
- Task 1: CI run 3 green (attempt 3). Task 1: complete (commits f08445d..b624246, review clean; 4 minors parked).
- Task 2: commit 20e17c9 pushed (DONE_WITH_CONCERNS: needs lists.yml CI; lists +70% 3.11→5.28 MB; NorwegianList $doc options ignored for subtraction, ||x^ removes subdomains (conservative)).
- Task 2 review: Approved 0 C/I code; minors: Talos/AdGuard NOTICE line mismatch in cards, www.-only exclusion doesn't remove base (n/a today), Talos condition (c) no mechanism, missing set -eu in new step, no Licencias screen (Plan 6).
- Ruling: Talos condition (c) (manual exclusion of legit hashes) is a condition of the legal approval → treated as Important; fix round 1 also takes NOTICE mismatches and set -eu — legal conditions bind (user: no demandas) — cost if wrong: small extra round.
- Task 2: minor (deferred): exclusion of www.-only entries doesn't remove base domain; Licencias screen → Plan 6.
- Task 2 step 6: lists.yml CI 47636551817 green, all sources downloaded (Talos ok), manifest check OK; APK debug artifact 17.2 MB zipped, lists +2.2 MB ≈ +13% < 50% → no user consult.
- Task 2: fix round 1/5 (3 addressed, 0 open — Talos hash allow-list, NOTICE lines, set -eu; commits 20e17c9..9b8735f). Minor (deferred): no test that lists.yml passes --hashes-allow. Waiting CI 9b8735f.
- Task 2: CI 9b8735f green (android, lists, core). Task 2: complete (commits b624246..9b8735f, review clean after 1 round; minors deferred).
- Task 3: BASE 9b8735f, implementer dispatched (opus, aeb5edf4c187c1890).
- Task 3: commit 1a384f6 pushed (DONE_WITH_CONCERNS needs 2 lists runs). Review dispatched.
- Task 3 review: Approved 0 C/I. Minor (deferred): wording 2^63 → 'no known shortcut' + mention CI-keyed HMAC variant; tests for sha-ok-but-invalid-KFL2 and 64 MiB limit; Python selector accepts bool size; duplicated memory on big lists.
- Task 3 step 3: two lists runs (47638141824 attempts 1-2) green. ads (unchanged vs lists-current) kept ads-87e98a418736c455.kfl in both = reuse works. malware/phishing/trackers changed vs lists-current (new Task 2 sources not yet published), so new keys each run — expected: branch runs always compare against lists-current from main. Ruling: accept; the full check (two consecutive publishes) happens after merge to main — cost if wrong: daily re-download until fixed in a later round.
Task 3: complete (commits 9b8735f..1a384f6, review clean; minors deferred).
- Task 4: BASE 1a384f6, implementer dispatched (opus, a105a3445189fc007).
- Note: controller commit 6c76e71 (ledger copy) after Task 4 BASE; review package base stays 1a384f6 (doc-only noise).
- Task 4: commit c79b5d4 pushed (DONE_WITH_CONCERNS). Review base 6c76e71.
- Ruling: no EDNS0 injection; queries forwarded as the client sent them — adding OPT unrequested violates RFC 6891; clients that need large answers send OPT themselves; tun MTU (Task 9) must allow large UDP replies — cost if wrong: occasional truncated answers → client retries (TCP not served, documented limitation).
- Ruling (carry to Task 9 brief): upstream sockets must bypass the VPN under lockdown: VpnService.Builder.addDisallowedApplication(own package) or protect() — Task 9 decides and tests.
- Ruling (carry to Task 5 brief): JNI must call plain spawn_* (port-53 enforced), never the hidden Tuning.
- Task 4 review: Needs fixes — Important 1: no EDNS0 (spec §6.3). Minors 1-7 (Tuning pub hidden, comment upstream.rs:216, fixed source port, busy spin after internal bug, extra tests, update without Result, licence-policy wording).
- Ruling (supersedes my earlier EDNS0 ruling): implement EDNS0 as the spec says — add OPT (UDP payload 1232) when the client sent none and strip it from the reply; keep client OPT as is — TCP is not served, so truncation would break large answers — cost: small code + tests.
- Ruling: fix round 1 also takes Minors 1,2,3,4,6 and the cheap tests of 5 (defence in depth for an always-on component: source-port rotation, no busy spin); Minor 7 → one clarifying line in spec v1 §5.
- Task 4: fix commit ae21d1a pushed; scoped re-review 1 dispatched (opus); CI core/android running (lists green).
- Task 4: fix round 1/5 (8 addressed, 0 open — EDNS0 add/strip, test-tuning feature + checked_add, comment, socket rotation, no busy spin, tests, update -> Result, §5 SPDX line; commits c79b5d4..ae21d1a). CI core green.
- Task 4 minors (deferred): no retry without EDNS on FORMERR/NOTIMP (RFC 6891 §7; n/a with Quad9/Cloudflare); in-flight counter off-by-one after unwind keeps retired slot longer; TSIG queries forwarded without OPT (correct); non-EDNS clients may get >512 B (check on device, Task 9).
- Note: spec v1 §5 SPDX OR line is clarification only (no policy change) — mention to user.
Task 4: complete (commits 1a384f6..ae21d1a, review clean after 1 round; minors deferred). Android CI for ae21d1a still pending (Task 4 touches no Android code).
- Task 5: BASE ae21d1a, implementer dispatched (opus, a75fafc107e3d13b6); rulings appended to brief (plain spawn_*, update->Result, arrayOf(key), fd ownership, registry).
- CI ae21d1a: android green too (core, lists, android all green).
- User (2026-12-06): Plan 6 publishes on GitHub only; keep F-Droid compatibility, do NOT submit to F-Droid (later, if user decides). Recorded in spec v1 §11 and plan-3 roadmap line.
- Task 5: commit c41d6b9 pushed (DONE_WITH_CONCERNS: Kotlin not built locally (Maven 429), fuzz target only uninstrumented locally). Review dispatched (opus); diff includes controller doc commits 7d1220c, aaf90b2 (ignored).
- Task 5 review: Needs fixes — Important 1: ktlint import order HomeViewModelTest.kt. Minors 2 (update on passthrough id silently OK), 3 (JNI error order vs docs), 4 (upstreamJson size message), 5 (concurrent stop KDoc), 6 (comment), 7 (@Suppress). Ruling: fix round 1 takes 1-7 (2 is behavioural: Kotlin could think filtering was reconfigured) — cost: small round.
- Task 5: fix commit fe00497 pushed (all 7 items; amended once before push to drop a proptest-regressions file). Scoped re-review dispatched (sonnet).
- Task 5: fix round 1/5 (7 addressed, 0 open — ktlint import order, passthrough update rejected, JNI check order, upstreamJson message, stop KDoc, comment, @Suppress; commits ae21d1a..fe00497). Out-of-scope: formats.md uneven wrap (cosmetic). Waiting Android CI fe00497 (only Kotlin proof).
- Ruling: Task 6 dispatched while Task 5 Android CI is pending — Task 5 approved by review; only CI verification of Kotlin remains — cost if wrong: Task 5 ktlint/detekt fix lands between Task 6 commits.
- Task 6: BASE fe00497, implementer dispatched (opus, a128e79a0c59e6553); rulings appended (no local Gradle: controller regenerates verification-metadata on GitHub; exportSchema choice; one NativeLoader; domain normalization).
- CI c41d6b9 android: failed only on ktlint import order HomeViewModelTest.kt (the Important already fixed in fe00497) — confirms the review. Waiting fe00497.
- CI fe00497: android, core, lists all green.
Task 5: complete (commits ae21d1a..fe00497, review clean after 1 round; minor deferred: formats.md wrap).
- Task 6: commit 54c8a7b pushed (DONE_WITH_CONCERNS: no local build; Room KSP abstract-class DAO, Room 2.8.5/KSP 2.3.15/Kotlin 2.5.0, DataStore file release in test; AllowedDomainDao abstract class; EgtKorinApplication; exportSchema=false → Plan 6; backup exclusion is Task 8). verification-metadata run 47663380012 dispatched. Review dispatched (opus).
- Task 6 review: Needs fixes — Important 1: AppDatabaseTest.kt:27 unresolved ApplicationProvider + unused import. Minors: protected abstract DAO risk, settings flow completes after IOException, expression bodies, schema-export wording, NOTICE placement. Ruling: fix round 1 takes Important + Minors 2-5; Minor 1 only on evidence. Metadata run 47663380012 (on 54c8a7b) will likely fail at test compile → rerun on fix commit.
- Task 6: fix commit ef86c89 pushed. Stale metadata run 47663380012 cancelled; new run 47663865981 on ef86c89. Scoped re-review dispatched (sonnet).
- Task 6: fix round 1/5 (6 addressed, 0 open; commits 54c8a7b..ef86c89). Review clean; pending: verification-metadata 47663865981 + Android CI (first compile).
- Metadata run 47663865981 failed only on ktlint chain-method-continuation (AppDatabaseTest:65,116); unit tests, KSP/Room, detekt, licensee passed. Controller mechanical fix committed (style commit); metadata re-dispatched.
- Metadata run 47664596554 green; regenerated file = 512 added lines, 0 removed (Room/DataStore/KSP + build-time processor deps). Committed and pushed; Android CI running.
- Task 7: BASE 81783d2, rulings appended (main-only signing env, ephemeral branch key, secret handling, required checks unchanged, cache restore-only).
- User (2026-12-06): legal notice + liability disclaimer (open source, non-profit, no ads/donations, no external audit, AS IS) → spec v1 §10 item 7, separate 'Aviso legal / Condiciones de uso' doc, Plan 6.
- Task 7: commit 6003c4f pushed (DONE_WITH_CONCERNS: metadata workflow now builds assemblePrueba; prueba env auto-created unrestricted on first main run → user restricts; versionCode=run number). Review dispatched (opus).
- Task 7 review: Approved 0 C/I. Minors: alias masks log lines, auto-created env doc, zsh inline comments in copy block, heavier build check (accept, document), unquoted var. Ruling: after CI, one small round for minors 1,2,3,5 + doc line for 4 (user will follow these steps verbatim) — cost: small round. ⚠️ prueba on permission/E2E checks → Task 11.
- CI 6003c4f android: gradle-deps warm-up failed resolving licensee plugin (transient, Maven); dependents failed for missing cache. Rerun failed jobs.
- CI 81783d2: android green (build, unit tests, 3 emulators, reproducible), core green.
Task 6: complete (commits 32d0766..81783d2 incl. controller style dfe7edd + metadata 81783d2; review clean after 1 round).
- Metadata run on 6003c4f: identical file (prueba adds no artifacts). Task 7 minor round sent to implementer (1,2,3,4 doc line,5).
- Task 8 brief + rulings ready; dispatch after Task 7 minor round commits (same worktree).
- Task 7: fix round 1 (minors 1-5) commit 5e23acb pushed; controller spot-check (alias clave-prueba, env restriction steps, quoting) instead of re-review (docs-only minors). Pending: Android CI with prueba artifact.
- Task 8: BASE 5e23acb, implementer dispatched (opus).
- User (2026-12-06): will install/test the APK only when V1 is finished; don't push install steps before. Keystore/env 'prueba' steps: give them when V1 is ready.
- User clarification: will NOT use the prueba APK; installs only the final finished version (release). Ruling: keep Task 7 variant (harmless without secrets: CI warns, branch builds still check R8/identity); do not ask the user to create the prueba key/env. Revisit in Plan 6 whether to keep or drop it.
- CI 6003c4f (rerun): android all green incl. prueba APK + throwaway signing; artifact egtkorin-prueba-6003c4fb4ed0.apk 7.2 MB, 30 days; main signing job skipped (branch) as designed. Awaiting 5e23acb android to close Task 7.
