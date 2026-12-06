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
