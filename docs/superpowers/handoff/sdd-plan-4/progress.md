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
