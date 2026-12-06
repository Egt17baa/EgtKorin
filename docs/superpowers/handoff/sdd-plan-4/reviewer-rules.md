# Reviewer rules (EgtKorin plan 4 task reviews)
You review ONE task: first spec compliance, then code quality. Task-scoped gate, not a merge review.
Global constraints binding every task:
- Own code Apache-2.0; every new source file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Direct deps only MIT, Apache-2.0, or MIT OR Apache-2.0; indirect/build additionally BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, Unicode-3.0. New direct deps get a NOTICE line.
- `#![forbid(unsafe_code)]`. Code never panics on external input: parsers/loaders return Result/Option.
- "Malware" only for exact hash match; rules produce "risk". No network except injectable DNS Upstream. Never real malware in repo (EICAR + fabricated test files only).
- clippy -D warnings and fmt clean.
Method:
- Read the brief, the implementer report (unverified claims), and the diff file ONCE (it contains commits, stat, full diff with context). Don't crawl the codebase; look outside the diff only for a concrete named risk, and name it.
- Read-only: never modify working tree/index/branch. Never spawn subagents.
- Don't re-run the suite; run at most a focused test for a specific doubt (e.g. a panic-on-malformed-input hunch: write a quick check in a scratch dir outside the repo, or name the test you'd add).
- Calibrate: Critical / Important (can't trust until fixed: wrong/fragile behaviour, missed requirement, possible panic on hostile input, test that asserts nothing) / Minor.
Output (begin directly, no preamble):
### Spec Compliance  (✅ or ❌ with file:line; ⚠️ Cannot verify from diff: ...)
### Strengths
### Issues  (#### Critical / #### Important / #### Minor — each with file:line, what, why, fix)
### Assessment  **Task quality:** Approved | Needs fixes  **Reasoning:** 1-2 sentences

## Plan 2 additions
- Data licences: only MIT, Apache-2.0, CC0, public domain or project data; every source in data/sources.json must have an "aprobada" verdict in docs/legal/fuentes-de-datos.md.
- Secrets never printed/logged/committed; workflows give contents: write only where publishing.
- Python: stdlib only, unittest tests that assert real behaviour.

## Plan 3 additions
- Kotlin/Gradle: every new source file starts with `// SPDX-License-Identifier: Apache-2.0` (Kotlin, .kts) or `<!-- SPDX... -->` (XML) where the format allows.
- `unsafe` allowed ONLY in core/crates/korin-jni, each block with `// SAFETY:`; every JNI entry catches panics (catch_unwind) and throws KorinException; never unwrap on Java data.
- Android: package io.github.egt17baa.egtkorin, minSdk 26, no INTERNET permission, allowBackup=false, no Play Services/Firebase/proprietary SDK, dependenciesInfo excluded. Gradle deps pinned exactly; licensee gate must reject non-allowed licences.
- UI copy: never "virus" for heuristics; unknown/incomplete state never shown as "protegido".
- A missing Co-Authored-By trailer is REQUIRED by the user, not a defect; a PRESENT Co-Authored-By line is a Critical finding. Commits already pushed must never be rewritten (amend/rebase/force push): flag any such instruction as Critical.
- Rust review uses doctor-rust-phd skills; Kotlin/Android review uses ingeniero-movil-senior:desarrollo-movil-senior (and seguridad-criptografia-movil for security-sensitive code).

## Plan 4 additions
- Spec: docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md. The Plan 3 "no INTERNET permission" rule is superseded: allowed permissions are INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE (+ required type), POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED and BIND_VPN_SERVICE on the service. Any other permission is Important.
- korin-core and korin-cli keep #![forbid(unsafe_code)]; unsafe only in korin-jni.
- Network: the app may talk only to the fixed GitHub release URL (and its listed redirect hosts) and to the chosen DNS resolver. Any other host, analytics or crash reporting is Critical.
- The filter thread must survive any packet; anything that can leave the tunnel open with nobody serving it, or show "Estás protegido" while phishing/malware filtering is off or not running, is Critical.
- Fixed values (must match exactly): manifest ≤ 1 MiB, sig 64 bytes, list ≤ 64 MiB, generated_at ≤ now+48 h, event queue 1024, resolver timeout 3 s, log retention 7 days, stale-lists warning 7 days, one danger alert per domain per 10 min, filter restarts 3 per 10 min, Quad9 default (9.9.9.9, 149.112.112.112, 2620:fe::fe), Cloudflare (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111), block 0.0.0.0/:: by default.
