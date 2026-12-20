# SDD ledger — plan: docs/superpowers/plans/2026-12-04-plan-3-esqueleto-app-android.md
Spec: docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md. Carry-overs: docs/superpowers/plans/2026-12-04-pendientes-plan-3.md.
USER 2026-12-04: plan approved ("Te parece bien el plan, sigue"); use user's plugins (ingeniero móvil, abogado, PhD, auditor); ask the user if a new plugin is needed.

## Pre-flight scan
| Pair / task | Produces vs consumes | Finding |
|---|---|---|
| T1→T2,T3,T6 | sdk-versions.properties (ndk, cargoNdk, compileSdk) | consistent; T1 must add `cargoNdk=` key (Step 4 says so) |
| T2→T3 | JNI names `io.github.egt17baa.egtkorin.core.KorinNative.native*`, KorinException | consistent |
| T2→T4 | nativeVerifyManifest JSON (ManifestInfo/ListInfo) | ListInfo lists `entries`; manifest schema has no per-list entries field |
| T3→T4 | KorinNative object; T4 introduces KorinNativeApi | T4 must make KorinNative implement it (no conflict) |
| T3/T4→T5 | NativeLoader, BundledLists/SnapshotState | consistent |
| T3→T6 | detekt/ktlint/licensee configured in T3 | consistent |
| T4→T7 | real snapshot in release build | consistent |
| T7 self | dry-run fingerprint check | expected fingerprint must differ in dry-run (throwaway key) |
| T2 self | jvm-test feature needs libjvm | JDK present locally and in CI (setup-java) |
| T5 self | Robolectric/Roborazzi optional | allowed only if MIT/Apache; else pure tests |
| Global | "versions latest stable at execution" | implementer records versions + sources |
- Ruling: ListInfo carries only fields the manifest actually has (per docs/formats.md); drop `entries` if absent — the JNI JSON mirrors the manifest — cost if wrong: one field added later.
- Ruling: in release.yml dry-run, the expected fingerprint is the throwaway key's (computed in-job); real runs compare against the README constant — keeps the gate testable without real secrets — cost if wrong: none, real path unchanged.
- Ruling: abogado-digital (propiedad-intelectual-ia skill) confirms every new Gradle/cargo dependency licence inside the task that adds it (T2, T3, T5) — user's plugin rule — cost: small time.
- Task 1 dispatched (sonnet) BASE 78afc25 -> ab19986395d8bf65b.
- Task 1 implementer DONE_WITH_CONCERNS 195ed5e (pushed): SDK 36, build-tools 36.0.0, NDK r29, cargo-ndk 4.1.2; held back from API 37/NDK 30 for AGP compat; cmdline-tools sha256 TOFU (Google publishes SHA-1).
- Task 1 review: spec ❌ (API 36 < latest stable 37; AGP 9.5 supports 37), unpinned platform-tools + 5 Minor. Ruling: fix all; bump to API 37 + latest NDK. Fix round 1 -> ab19986395d8bf65b BASE 195ed5e.
- Task 1 fix round 1: 6f65325 (pushed): API 37, build-tools 37.0.0, NDK 30.0.16248370.
- Task 1 re-review 1: Approved (ubuntu-latest run verified in Task 6).
- Task 1: complete (commits 78afc25..6f65325, review clean).
- Task 2 dispatched (opus, Doctor Rust + abogado) BASE 6f65325 -> aee813c6f4f3ee78c.
- Task 2 implementer DONE_WITH_CONCERNS 0ba090a (pushed): jni 0.22.4, 347 tests, jvm 7/7, 16KB align OK. ListInfo omits sources (spec §8.4 needs source/licence in app) -> raise in review.
- Task 2 review: spec ❌ (ListInfo lacks sources, §8.4) + 6 Minor. Ruling: fix Important + Minors 1,3,4,5,6; Minor 2 (readelf CI check) -> Task 6; R8 keep for KorinException(String) -> Task 3 dispatch note; KORIN_REQUIRE_JVM=1 -> Task 6. Fix round 1 -> aee813c6f4f3ee78c BASE 0ba090a.
- Task 2 fix round 1: de64b0f (pushed).
- Task 2 re-review 1: Approved.
- Task 2: complete (commits 6f65325..de64b0f, review clean; deferred: readelf CI check -> T6, R8 keep KorinException(String) -> T3, KORIN_REQUIRE_JVM=1 -> T6).
- Task 3 dispatched (sonnet) BASE de64b0f -> a8f1e0d972652a6a7 (incl. R8 keep rules, host .so JVM test).
- Task 3 implementer DONE_WITH_CONCERNS 84a80ba (pushed). JUnit 4.13.2 EPL-1.0 test-only -> asked USER. Compose BOM 2026.09.00 (newer need compileSdk 37.1). Maven mirror env var optional. wrapper jar unverified.
- USER 2026-12-04: JUnit (EPL) approved as named exception, test-only, never in APK -> record in spec §5.
- Task 3 review: spec ❌ (no data-extraction rules) + Important: mirror env var w/o verification, no dependency verification, stale wrapper jar (8.14.3 vs 9.9.3); Minors. Ruling: drop mirror, add verification-metadata, backup xml, regen wrapper, move to latest platform minor + newest BOM, record JUnit exception in spec. Fix round 1 -> a8f1e0d972652a6a7 BASE 84a80ba.
- Task 3 fix round 1: commits 70fada5, f1082f7 (pushed). Scoped re-review dispatched → task-3-rereview-1.md
Task 3: complete (commits de64b0f..f1082f7, review clean; 2 Minor parked: verify-signatures off (sha256 only), wrapper retries lines)
- Task 4: BASE f1082f7, implementer dispatched (sonnet). Ruling: -PlistsSnapshotDir for offline builds via --from; no skip-verification hatch; trackers/multi-key/far-future deferred to later plans — per pendientes list — cost if wrong: small follow-up task.
- Task 4: implementer DONE_WITH_CONCERNS, commit 98c4f6b (pushed). Review dispatched (opus) → task-4-review.md
- Task 4 review: spec ❌, Important 1 (readNBytes API 33 vs minSdk 26), Minor 6. Fix round 1 dispatched (resume implementer): I1 + M1 (never-throw hardening), M2 (relative snapshot dir), M3 (stage dirs outside assets).
Task 4: minor (deferred): M4 --from lstat/copy race (bounded copy) — not exploitable, sha256 catches
Task 4: minor (deferred): M5 no Kotlin RED recorded in initial commit — accepted, fix round records RED
Task 4: minor (deferred): M6 python tests build korin-cli implicitly — make explicit KORIN_BIN step in Task 6 CI
Task 4: fix round 1/5 (4 addressed, 0 open; commits 98c4f6b..c8056f9)
Task 4: complete (commits f1082f7..c8056f9, review clean; 3 minors deferred)
- Task 5: BASE c8056f9
- Task 5: implementer DONE_WITH_CONCERNS, commit b2f5184 (pushed). Review dispatched (sonnet) → task-5-review.md
- Task 5 review: spec ✅, quality needs fixes. Important 1 (Robolectric android-all outside sha256 verification), 7 Minor. Ruling: resolve android-all via a Gradle configuration (verified) + robolectric.offline=true — keeps supply-chain rule absolute — cost if wrong: one more fix round. Fix round 1 dispatched: I1, M1, M2, M3, M4, M6.
Task 5: minor (deferred): M5 detekt MagicNumber excluded for all ui/** — acceptable for Compose geometry
Task 5: minor (deferred): M7 spec §7 header settings entry + "último análisis" — Plans 4/6
- USER (2026-12-04): "No quiero que el motor falle". Ruling: add to Task 6 an emulator smoke test (API 26 and 37, x86_64) that loads the real libkorin_jni.so and calls nativeVersion + nativeVerifyManifest on the bundled snapshot; add to Task 8 a Doctor Rust fuzz/property pass over korin-jni api (verify_manifest, check_list_file) with no panics/crashes allowed. Engine-unavailable UI stays as last-resort safety net only.
- Task 5 fix round 1: commit 9712d0b (pushed). android-all sha256 taken from Central-downloaded jars (sha512 matched published); Central 429'd. Ruling: Task 6 CI's clean resolution from Central against verification-metadata is the proof — mismatch would fail CI. Scoped re-review dispatched → task-5-rereview-1.md
Task 5: fix round 1/5 (6 addressed, 0 open; commits b2f5184..9712d0b)
Task 5: complete (commits c8056f9..9712d0b, review clean; 2 minors deferred)
Task 5: minor (deferred): onGlass contrast + MotionTest Settings.Global read untested
- Task 6: BASE 9712d0b
- Task 6: implementer dispatched (opus). Included carried items: KORIN_REQUIRE_JVM=1, readelf+zipalign 16KB, wrapper-validation, explicit KORIN_BIN, verification-metadata repro diff, Gradle retry flags, emulator smoke test API 26 + newest x86_64 (user requirement). Controller pushes and watches GitHub run.
- Task 6: commit 780bda2 pushed; CI run android 47446802382 watching. Fix round 1 sent (x86 ABI gap: abiFilters + CI check every lib/<abi> has libkorin_jni.so). Ruling: JUnit EPL in androidTest APK covered by test-only exception (never published).
- Task 6 CI run 47446802382: FAIL all android jobs — dependency verification on buildscript 'classpath' (10 BOM .module/.pom from Plugin Portal missing on clean runner). Sent to implementer with clean-GRADLE_USER_HOME repro instruction; changed hashes must be reported before commit.
- Task 6 fix round 1: x86 fix 493d12f pushed (RED/GREEN). Metadata regen BLOCKED locally (Central 429 for sandbox IP; mirror init script refused by permission check — not overridden). Ruling: option (a) — manual workflow_dispatch job regenerates metadata on clean GitHub runner, uploads artifact; implementer verifies only additions before commit.
- Task 6 fix rounds 2-4: 7ec91f7 (manual regen workflow), 48348b2 (push trigger), 50ef66d (single SDK location), b680965 (metadata +11 entries from clean-runner artifact 15917108115; 0 changed/removed). All pushed; watching android CI on b680965.
- Task 6: android CI run 47498202363 on b680965 ALL GREEN (build, reproducible, emulators 26/37.0/37.2-16k). Review dispatched (opus).
- Task 6 review: spec ✅, Approved, 0C/0I/6 Minor, 2 ⚠️.
Task 6: minor (deferred, PRIORITY final wave — user requirement): M5 assert guest PAGE_SIZE==16384 in ps16k emulator leg (also resolves ⚠️); pin system image revisions or note them
Task 6: minor (deferred): M1 metadata-repro step only meaningful on Gradle cache miss — fix comment or force cold resolution
Task 6: minor (deferred): M2 verification-metadata.yml pins() ignores also-trust entries
Task 6: minor (deferred): M3 expected ABI list duplicated (single EXPECTED_ABIS env)
Task 6: minor (deferred): M4 wrapper validation only in build job (add to reproducible/emulator or needs: build)
Task 6: minor (deferred): M6 docs/android.md duplicated JUnit sentence, long line
Task 6: ⚠️ cross-machine reproducibility (local 3b19e67b vs CI f5286528, different commits) — not verified; F-Droid reproducibility check belongs to Plan 6
Task 6: complete (commits 9712d0b..b680965, review clean; 6 minors deferred)
- Task 7: BASE fe99f60
- Task 7: implementer dispatched (opus). Ruling: push trigger paths-filtered to release.yml forces dry-run (dispatch needs default branch); dry-run path never references APK_* secrets; fingerprint gate as testable script.
- Task 7: e30d9b0 pushed; release dry-run run 47499951964 green (build, sign-dry-run ok; sign/publish skipped; no release created). Review dispatched (opus).
- Task 7 review: spec ✅, not approved: Important 1 (sign job runs sdkmanager → unpinned "Android CLI" runtime download + telemetry + NDK). Fix round 1 dispatched: I1 (build-tools zip pinned sha256 only; verify-signed secret-less job), M1 (hard-coded fingerprint constant + README assert), M3 (tag→github.sha check), M4 (fingerprint from gate output).
Task 7: minor (deferred, NEEDS USER): M2 move APK_* secrets to GitHub Environment "release" restricted to v* tags (repo settings) then add environment: release to sign job
Task 7: minor (deferred): M5 android.yml duplicates 16KB/ABI checks; use scripts/check_apk_native.sh
Plan-wide (from Task 7 review, for Task 8/final wave): sdkmanager in scripts/android-sdk.sh now fetches an unpinned "Android CLI" at runtime with telemetry in ALL jobs — breaks pinned-toolchain assumption; evaluate pinning/opting out (--no-metrics) or direct pinned zips.
- Task 7 re-review 1: I1, M1, M3, M4 ADDRESSED; 0 new C/I. Waiting on release dry-run for f87bc0d.
- USER approved rulesets+environment; API 403 (proxy blocks settings writes). Manual steps given to user. Pending: add environment: release to sign job when user confirms.
Task 7: fix round 1/5 (4 addressed, 0 open; commits e30d9b0..f87bc0d); dry-run run 47501033777 green (sign/publish/verify-signed skipped, no sdkmanager in signing job, no release created)
Task 7: complete (commits fe99f60..f87bc0d, review clean; M2 needs user, M5 deferred)
- Task 8: BASE 9693f72. Step 1-2 audits dispatched in parallel (read-only): revisor-dependencias, revisor-cripto, Doctor Rust review of korin-jni.
- Task 8 crypto audit: 0C/2I/4M. CRY-001 lists.yml signs+publishes with LISTS_SIGNING_KEY from any ref on workflow_dispatch (fix: ref check main + env restricted to main + separate signing job). CRY-002 APK_* repo-level secrets (user pending). Minors CRY-003..006.
- Task 8 Rust audit: 0C/2I/9M, no UB. RUST-I1 nativeCheckListFile copies whole byte[] infallibly (OOM abort) → hash in chunks via get_region + MAX_LIST_BYTES. RUST-I2 panic=unwind guarded only by comment → cfg(panic=abort) compile_error + JVM test in --release. Fuzz plan: proptest (MIT/Apache, already in Cargo.lock).
- RESUMED 2026-12-06 in new session (session_01M7bg4fybdu8YaTdJjfdTEK). common-rules updated (Claude-Session, SDK path). USER: keep branch claude/android-antimalware-app-mzchz4; rulesets main-protected + tags-version-protected verified active via API; environment `release` created (APK_* moved), environment `lists` NOT yet. Plugin ingeniero-web-phd not present in this account (others are).
- Task 8: dependency audit was lost (not in handoff); re-dispatching revisor-dependencias.
- Task 8 deps audit: 0C/4I/6M (agent could not run gradle/cargo deny; no CVE verified). DEP-001 verify-signatures off (TOFU); DEP-002 unpinned actions lists.yml/core.yml; DEP-003 no Gradle vuln scan + cargo deny only advisories in CI; DEP-004 haze pulls jetbrains compose/lifecycle dupes.
- USER 2026-12-06: env `lists` still to be created by user (step-by-step given); add `environment: lists` to lists.yml signing job only when user confirms.
- Ruling: Task 8 fixes split in two sequential implementers: 8a Rust/JNI (RUST-I1, RUST-I2, proptest/fuzz) commit `fix(jni): plan 3 security review findings`; 8b CI (CRY-001, CRY-002 env release, DEP-002, DEP-003 cargo deny full, sdkmanager pin, DEP-004 check, minors to pendientes) commit `fix(ci): ...` — why: too large for one agent, different skills; cost if wrong: commit subject differs from brief.
- Ruling: DEP-001 (verify-signatures/trusted-keys) and OWASP Gradle scan deferred to Plan 4+, DEP-001 mandatory before first release — why: big change needing key curation and NVD key; Rust audit already showed no CVE path in APK; cost if wrong: TOFU sha256 stays for Plans 4-5 dev builds only.
- Ruling: CRY-002 resolved by user (release env); add environment: release in 8b now. environment: lists waits for user.
- Task 8a: BASE c3b4c76. Env: SDK+NDK+cargo-ndk 4.1.2 installed in scratchpad.
- USER 2026-12-06: env `lists` created (main only, LISTS_SIGNING_KEY moved). 8b brief updated: add environment: lists to signing job.
- USER 2026-12-06 (reconfirmed): no Co-Authored-By in any commit (also subagents); message ends only with Claude-Session line; never rewrite pushed commits (no --amend/force push) — only Egt17baa may. Rules files updated.
- Controller commit b8c14e2 docs rules (pushed). Task 8a review BASE = b8c14e2 (8a agent started on c3b4c76; its commit will sit on top).
- Task 8a: c13ba7e pushed (implementer report task-8a-report.md). Review dispatched.
- Task 8a implementer DONE_WITH_CONCERNS: JVM release test can't detect panic=abort (compile_error! is the real guard, accepted); P11 not run on 32-bit; fixed M5, M2 doc, part of M8. Review dispatched (opus) on b8c14e2..c13ba7e.
- Task 8a review: spec ✅, approved, 0C/0I/6M (see task-8a-review.md; minors go to pendientes via 8b). Waiting CI on c13ba7e before closing.
- USER 2026-12-06: asked to activate Phishing.Database (MIT). Explained rejection (reasons: docs/legal/fuentes-de-datos.md, card phishing-database; reasons removed from this note on 2026-12-20); user chose re-verification with abogado-digital. Research agent dispatched (opus) → phishing-database-reverificacion.md. Activation, if apta, belongs to Plan 4 (list updater) unless trivial in fetch_sources.
Task 8a: complete (commits b8c14e2..c13ba7e, review clean; CI core+android green runs 47609700506/47609700491; 6 minors → pendientes via 8b)
- Task 8b: BASE c13ba7e
- Phishing.Database re-verification 2026-12-06: SIGUE RECHAZADA (reasons: docs/legal/fuentes-de-datos.md, card phishing-database; reasons removed from this note on 2026-12-20). Alternatives (scam, not strict phishing): ShadowWhisperer Scam (Unlicense, same approved repo), durablenapkin/scamblocklist (MIT, check NorwegianList). Pending: dated note in docs/legal/fuentes-de-datos.md after 8b; user decision on alternatives.
- USER 2026-12-06: «si no se puede no se puede»: Phishing.Database stays rejected. New order: fill as many MIT / Apache-2.0 data sources as verifiably possible. Research agent dispatched (opus, abogado-digital) → fuentes-mit-apache-2026-12-06.md. Integration = Plan 4 scope (list updater) unless user says otherwise.
- USER 2026-12-06 standing rule: «no quiero que me demanden por coger algo que no es posible cogerlo» → any reasonable legal doubt = reject; only sources proven apt with primary sources. Sent to research agent.
- Task 8b: 46c71fa pushed (DONE_WITH_CONCERNS: untested on GitHub; sign job builds korin from source before writing key; rust-toolchain SHA = stable head 2026-11-14; package.xml reconstructed). Review dispatched (opus).
- Sources research 2026-12-06 (fuentes-mit-apache-2026-12-06.md): apt w/ conditions: durablenapkin/scamblocklist (MIT, subtract NorwegianList), infinitytec scams-and-phishing (MIT, +Snota418 MIT notice), hoshsadiq nocoin (MIT), ShadowWhisperer Scam (Unlicense), Cisco Talos IOCs hashes (CC0), ShadowWhisperer Typo (opt). Need user decision: AdGuard cname-trackers, Volexity/WithSecure BSD-2, Echap CC-BY. Doubtful: polkadot, chainapsis, MetaMask, mvt, spmedia, CallShield. Awaiting user approval; integration = Plan 4.
- USER 2026-12-06 APPROVED sources for Plan 4: durablenapkin/scamblocklist (minus NorwegianList), infinitytec scams-and-phishing (+Snota418 notice), ShadowWhisperer Scam, Cisco Talos IOCs hashes, hoshsadiq nocoin. REJECTED: ShadowWhisperer Typo; AdGuard cname-trackers, Volexity, WithSecure, Echap stay out.
Task 8b: complete (commits c13ba7e..46c71fa, review clean; CI release/lists/core/android green; 5 minors → pendientes)
Task 8: complete (8a c13ba7e + 8b 46c71fa; audits cripto/rust/deps; all C/I fixed or user-resolved; DEP-001 deferred by ruling, mandatory before Plan 6)
- Final review: MERGE_BASE d9a3551, HEAD 6e7c83c; dispatched (opus).
- USER 2026-12-06: AdGuard cname-trackers APPROVED as named exception to «nada se copia de AdGuard» (only combined_disguised_trackers_justdomains.txt). Recorded in spec + pendientes. Residual doubt (LICENSE says «Software», data headers silent) told to user.
- Final review: 'con correcciones' 0C/1I/7M. I1 = ps16k emulator smoke doesn't assert PAGE_SIZE (= Task 6 M5). Fix wave dispatched (sonnet), FIX_BASE 56bd8d3. Note: AdGuard line above supersedes the earlier REJECTED line for cname-trackers.
- Final fix wave: ea6130c pushed (I1 fixed; M1 CoroutineExceptionHandler uncompiled locally; M2 comment). Re-review dispatched.
- Final re-review: 8/8 resolved, 0 new C/I, 3 new minors (getconf on API26 to verify in CI; M1 test no deadline; empty handler should Log.w) → Ruling: park to pendientes (Plan 4) — why: no wave 2 per process, all minor; cost if wrong: silent coroutine errors until Plan 4. Waiting CI ea6130c.
- Final fix 2: CI ea6130c emulator API 26 failed (getconf not found; ps16k=16384, 37.0=4096 OK). Implementer d3a9b57 (getconf → smaps KernelPageSize fallback, fail-closed). Pushed; review dispatched.
- Final fix 2 review: Approved, 0 C/I, 1 minor (dump raw gc/kb in error) → Ruling: park to pendientes Plan 4 — cost if wrong: harder CI diagnosis only. Waiting CI d3a9b57.
- CI d3a9b57 green (android run 47614067694): ps16k 16384 via getconf, 37.0 4096 via getconf, API 26 4096 via smaps; all 5 jobs success. Plan 3 complete; awaiting user decision on PR.
