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
- CI 5e23acb: android + core green.
Task 7: complete (commits 81783d2..5e23acb, review Approved; minors fixed in round 1).
- Task 8: implementer hit 5-h limit mid-task (code written, docs pending); resumed after 19:20 UTC reset.
- Task 8: commit 9138977 pushed (DONE_WITH_CONCERNS: exact-match lock breaks CI after daily lists publish; ENGINE_UNAVAILABLE added; Kotlin JVM parts compiled with kotlinc + 73 tests vs real libkorin_jni; Android parts CI-only; release notes SHA not done; TDD order slipped for Kotlin (mutation evidence)). Metadata regen dispatched (WorkManager 2.12.0). Review dispatched (opus).
- Ruling (CRY-004): the lock is a FLOOR, not an exact match — fetch_snapshot accepts a verified manifest with lock.generated_at ≤ generated_at ≤ now+48h (equal generated_at requires equal sha256); release.yml writes the bundled manifest sha256 + generated_at into the release notes (pendientes CRY-004 point 3, which already said "reject older than the last packaged"). Exact match breaks every build daily — cost if wrong: a build may embed a newer (still signed, verified) snapshot than the lock.
- Ruling: ENGINE_UNAVAILABLE accepted (no crash when native lib not loaded); Task 10 needs its text.
- CI 9138977: android failed — (1) verification metadata missing for WorkManager deps (expected), (2) real compile error: Unresolved reference 'ListsKeys' at BundledLists.kt:40 and ListsUpdater.kt:136 (generated source not wired into the variant). Metadata regen also failed at compileDebugKotlin. Fix goes into Task 8 fix round 1 with the review findings.
- Task 8 review: Needs fixes — Important 1 detekt LongParameterList (ListsUpdater ctor 7), Important 2 ktlint chains (ListsUpdater:181, BundledListsTest:137); Minors 1-9. Ruling: fix round 1 = CI compile error (ListsKeys generated source not wired under AGP 9) + CRY-004 floor + release notes + Importants + all Minors (always-on security component) — cost: one larger round.
- Task 8: fix commit 2d44015 pushed (ListsKeys via BuildConfig field; CRY-004 floor + release notes; all Importants/Minors). Metadata regen re-dispatched; scoped re-review dispatched.
- CI 2d44015 android: failed only on dependency verification (13 WorkManager-related artifacts not pinned yet) — expected; awaiting metadata regen.
- Task 8: fix round 1/5 (11 + A + B addressed; 1 new Important: detekt TooManyFunctions ListsUpdater 11 fns). Fix round 2 sent to implementer.
- Metadata run 47693862390 (2d44015): detekt failed — TooManyFunctions (fixed in f6137b3) + UseCheckOrError ListsUpdaterTest:380; compiler warnings FileListsStoreTest:54,79 (nullable parentFile). Unit tests passed. Controller mechanical fix committed; metadata re-dispatched on HEAD.
- Metadata run 47694583533: unit tests, detekt, lint, licensee passed; only ktlintKotlinScriptCheck build.gradle.kts:65 (newline before '.' after multiline lambda). Controller style fix; metadata re-dispatched.
- Metadata run 47695363587: only ktlint function-signature ListsTestSupport.kt:22 (fits in 140). Controller fix; scanned all Task 8 Kotlin for the same pattern (none other). Running the ktlint CLI locally was denied by the permission classifier — not worked around.
- Metadata run 47696242959: detekt MaxLineLength 120 vs ktlint 140 conflict on ListsTestSupport:22 → shortened with toHexString(). Re-dispatched.
- Metadata run 47697058939: unit tests, detekt, ktlint, lint passed; androidTest compile error EngineSmokeTest:34 (AndroidAssetSource lost its Resources param). Controller fix; re-dispatched.
- Metadata run 47698171531 green: +80 lines, 0 removed (WorkManager 2.12.0 + lifecycle/concurrent/tracing). Committed; full CI running.
- CI a1006df: android green (build, unit, lint, detekt, ktlint, 3 emulators, reproducible, prueba), core green.
- Ruling: no separate re-review for fix round 2 — its only open item (detekt TooManyFunctions) is proven by green detekt in CI; controller fixes d6eae8d/a8d41e7/8b3925c/77e1460/e684fbc were mechanical lint/compile fixes proven by CI — cost if wrong: final whole-branch review catches it.
Task 8: complete (commits e62080c..a1006df, review clean after 2 rounds + CI lint fixes).
- Task 8 note: release.yml notes step not exercised (only runs on tags) — final review / Task 12 check. Task 9: BASE a1006df, rulings appended; implementer dispatched (opus).
- User (2026-12-06): «vamos a tratar lo máximo posible que no falle» — prevention first, fallback last resort. Ruling: (a) Task 9 implementer told: no main-thread blocking, every callback contains its exceptions, failed reload keeps the running filter, bounded event pump, early startForeground, idempotent stop/close; (b) Task 11 adds an emulator soak/stress test (sustained DNS flood + list reloads + network changes, no restart/ANR/crash, memory stable); (c) Task 12 adds a longer fuzz run of the tunnel/packet and config targets (beyond fuzz-smoke) and checks restart counters stay 0 in the soak test — cost: longer CI for those tasks.
- Task 9: commit 195d090 pushed (DONE_WITH_CONCERNS: specialUse FGS type; extra files EngineConfig/FilterRunner/ManifestTest; MY_PACKAGE_REPLACED; fd closed by runner if native lib missing; TDD order slipped (mutation evidence); local ktlint 1.5.0 + detekt pass). Review dispatched (opus).
- Task 9 review: Needs fixes — Important: 1 onRevoke/restart race, 2 stale instance overwrites FilterStatus, 3 native lib not ensured loaded, 4 resolver lists add 4th addresses (not fixed values). 14 Minors. Ruling: fix all Importants (resolvers exactly the fixed values) + Minors 1-11, 13; Minor 12: accept WorkManager-merged WAKE_LOCK etc. (removal can break WorkManager), merged-manifest check in Task 11 — cost: larger round.
- 01:03 UTC: Task 9 implementer lost on worker restart (no WIP in tree). Wrote task-9-findings-r1.md; fresh implementer dispatched (opus) for fix round 1.
- 01:14 UTC: Task 9 fix round 1 commit 2633d73 pushed (DONE_WITH_CONCERNS: service wiring untested by JVM; LinkageError → Error no restarts; onLost keeps last operator DNS; attribution timing → Task 11). Scoped re-review dispatched (opus).
- 01:17 UTC: Task 9 re-review 1: all findings addressed, no new C/I; deviations (LinkageError→Error, keep operator DNS on onLost) accepted. New cosmetic Minors (label cache never cleared EventPump:38-55; strict private-DNS warning stale with no network PrivateDnsMonitor:55-57) → ledgered for final review. Awaiting android CI 2633d73.
- CI 2633d73: android green (build, lint, detekt, ktlint, unit, 3 emulators, reproducible, prueba), core green.
Task 9: complete (commits a1006df..2633d73, review clean after 1 round).
- Task 10: BASE 2633d73, rulings appended (locales values+values-es, ENGINE_UNAVAILABLE + all UpdateFailure texts, not-available-yet wording, Operador Quad9 stand-in visibility, in-context POST_NOTIFICATIONS, no navigation-compose dep → small sealed navigator, prevention ruling, bounded log list). Implementer dispatched (opus).
- User rule (2026-12-07): no attribution lines in commits from now on (no Claude-Session, no Co-Authored-By); pushed commits untouched. common-rules.md updated; Task 10 implementer notified.
- 01:52 UTC: Task 10 commit 1a44c22 pushed (first commit without attribution lines). DONE_WITH_CONCERNS: Robolectric/Compose + Android lint CI-only; Antivirus card = malware category until Plan 5; allow-list cap 256/96 KiB; notif permission asked on each enable while missing; per-module figure not implemented; new read-only FilterStatus.operatorFallback. Review dispatched (opus).
- 02:02 UTC: Task 10 review: Needs fixes — Important 1 (shield can stay Protected if settings flow fails); 10 Minors. CI 1a44c22: core green; android build failed only on 2 Robolectric HomeScreenTest clicks (lines 122, 135); everything else green. Ruling: fix I1 + Minors 1,2,3,5,6,7,8,10 + CI failures; Minor 4 accepted; Minor 9 deferred to Plan 5. Fix round 1 sent to implementer.
- 02:20 UTC: Task 10 fix commit 2e06f27 pushed (root cause of CI clicks: bottom bar overlaid scrolling content — real bug, fixed). Re-review 1: all addressed, no new C/I. New Minors → final review: (a) settings-only failure shows Unknown even when filter state is Fallback/Error; (b) 'in this process' wording vs activity-scoped refusal memory. Awaiting android CI 2e06f27.
- 02:26 UTC: CI 2e06f27 android: only LogScreenTest:66 failed (performScrollTo on back button outside LazyColumn — test bug). Controller mechanical fix 5d3b3b5 pushed; HomeScreenTest 122/135 now pass (fix confirmed). Task 11 brief + rulings ready (merged-manifest perms, soak/stress, non-EDNS >512 B, attribution hit rate, private DNS/lockdown).
- CI 5d3b3b5: android green (all jobs), core green.
Task 10: complete (commits cc21d1f..5d3b3b5, review clean after 1 round + controller test fix).
- Task 11: BASE 5d3b3b5, rulings appended. Implementer dispatched (opus).
