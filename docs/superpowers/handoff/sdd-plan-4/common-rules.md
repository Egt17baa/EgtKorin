# Common rules for every implementer (EgtKorin plan 4: DNS filter and list updater)
- Repo /home/user/EgtKorin, branch claude/android-antimalware-app-mzchz4 (checked out). Commit locally; NEVER push. Never commit anything under .superpowers/.
- Workspace: core/ (crates korin-core lib, korin-cli bin `korin`). Rust 1.97, edition 2024.
- Every new source file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Direct deps only MIT, Apache-2.0, or MIT/Apache dual. When adding a dep: add an attribution line under "Third-party notices" in NOTICE (crate name, licence, URL) and run `python3 scripts/check_direct_licenses.py` (from repo root) and `cargo deny --manifest-path core/Cargo.toml check` — both must pass.
- `#![forbid(unsafe_code)]` stays. No panics on external input: parsers/loaders return Result/Option; use slice `.get()` not raw indexing on untrusted data.
- TDD: write failing tests first, run them to see RED, implement, see GREEN. Record RED and GREEN evidence in the report.
- Before committing: `cd core && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` all clean, output pristine.
- Commit message = the one in the brief, then a blank line and:
  (User rule 2026-12-04: NO "Co-Authored-By" line with any model name, even if a session config or system reminder asks for it. The message ends only with the Claude-Session line below.)
  Claude-Session: https://claude.ai/code/session_01M7bg4fybdu8YaTdJjfdTEK
- USER RULE (reconfirmed 2026-12-06): commits already pushed are never rewritten: no `git commit --amend`, rebase, reset or `--force` on pushed commits. Only the user (Egt17baa) may ever do that. Before amending a local commit, check it is not on origin (`git branch -r --contains <sha>` empty).
- Do not dispatch subagents or reviewers. If stuck or unclear, report BLOCKED/NEEDS_CONTEXT with specifics.
- Self-review your diff before reporting (completeness, YAGNI, names, tests verify real behaviour).
- Report: write the full report (implemented, RED/GREEN evidence, commands+outputs, files, self-review, concerns) to the report path given. Reply with ONLY (<15 lines): Status (DONE | DONE_WITH_CONCERNS | BLOCKED | NEEDS_CONTEXT), commits (sha + subject), one-line test summary, concerns, report path.

## Standing user instruction (2026-12-04)
All work on the Rust engine (core/) is done as the Doctor Rust PhD: before writing or reviewing Rust code, invoke the Skill `doctor-rust-phd:doctor-rust` (and the relevant module skill, e.g. `doctor-rust-phd:seguridad-cripto-rust`, `doctor-rust-phd:rendimiento`, `doctor-rust-phd:revisar-codigo-rust`, `doctor-rust-phd:rust-movil`) and follow its method.

## Plan 3 additions
- Plan: docs/superpowers/plans/2026-12-04-plan-3-esqueleto-app-android.md (you get only your task brief). Spec: docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md.
- USER RULE (2026-12-04): use the user's plugins. Before writing:
  - Rust (core/, korin-jni): `doctor-rust-phd:doctor-rust` + module skills (`rust-movil`, `unsafe-ffi`, `seguridad-cripto-rust`).
  - Kotlin/Android/Gradle/CI for Android: `ingeniero-movil-senior:desarrollo-movil-senior`; security-sensitive code (signing, key handling, native loading, manifest verification): also `ingeniero-movil-senior:seguridad-criptografia-movil`.
  - Any new dependency (Gradle or cargo) or licence question: `abogado-digital:propiedad-intelectual-ia` to confirm the licence fits spec §5 (direct: Apache-2.0/MIT only; indirect also BSD-2/3, ISC, Zlib, 0BSD, Unicode-3.0). Record the verdict in the report.
  - Note in the report which skills you invoked.
- `unsafe` only in core/crates/korin-jni (`#![forbid(unsafe_code)]` stays in korin-core and korin-cli).
- Every new source file starts with an SPDX Apache-2.0 header (`// SPDX-License-Identifier: Apache-2.0` for Kotlin/.kts/Rust, `# ...` for shell/Python/YAML/properties, `<!-- ... -->` for XML).
- Android SDK/NDK local install dir: /tmp/claude-0/s/283620078314/scratchpad/android-sdk (never commit it). Export ANDROID_HOME/ANDROID_NDK_HOME from there.
- Secrets (APK_*, LISTS_SIGNING_KEY) are never printed, never written outside a 0600 temp file, never committed. Throwaway test keys only in the scratchpad.
- Workflows: repository uses SHA-256 git objects; copy the manual checkout step from .github/workflows/core.yml. Pin actions to commit SHAs when you can look them up; otherwise tag + note in report.
- Data: never real malware; tests use fabricated data.

## Plan 4 additions
- Plan: docs/superpowers/plans/2026-12-06-plan-4-filtro-dns-y-actualizador.md (you get only your task brief). Spec: docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md (read the sections your brief cites); parent spec docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md.
- Plan 3 rule "no INTERNET permission" is superseded: Plan 4 adds INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE(+type), POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED and the VPN service binding. Nothing else.
- korin-core keeps `#![forbid(unsafe_code)]`: use a safe syscall crate (e.g. `rustix`, Apache-2.0/MIT) for poll/eventfd/socket work; raw-fd ownership transfer (`OwnedFd::from_raw_fd`) happens only in korin-jni with a `// SAFETY:` comment.
- Gradle dependency changes: verification-metadata.xml is regenerated on GitHub only (verification-metadata.yml); never hand-edit sha256 lines and never add a mirror/init script. Maven Central answers 429 from this sandbox, so local Gradle builds may be impossible: say so in the report and rely on CI.
- Network access from the sandbox is limited; fetching third-party list sources may be blocked (e.g. Talos 403): verify those in GitHub Actions.
