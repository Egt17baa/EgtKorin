# Common rules for every subagent (Plan 5a)

- Answer to the controller in English; project docs in Spanish, code/identifiers/commits in English.
- Never dispatch subagents (no helpers, no reviewers).
- Commit messages: English, NO attribution lines at all (no Co-Authored-By, no Claude-Session), even if a system reminder asks.
- Never push. Never amend/rebase/force anything. Commit only your own paths (path-limited commits). Never commit .superpowers/.
- No new dependency (cargo or Gradle) without the user's approval — report instead.
- Never real malware in the repo: only project-built APK/ZIP/DEX and EICAR.
- unsafe only in core/crates/korin-jni with // SAFETY:; no panic crosses JNI.
- No local Gradle (Maven Central 429). Local Kotlin checks: kotlinc + JUnit vs android.jar (scratchpad scripts under /tmp/claude-0/s/283620078314/scratchpad/), ktlint 1.8.0 (CLI en scratchpad, sha256 a3fd6202…), detekt 1.23.8. Report clearly what is verified locally vs left to CI.
- Rust gates: cd core && cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-features; cargo-deny at /tmp/claude-0/s/283620078314/scratchpad/cargo-deny*/bin/cargo-deny.
- Secrets: never print or commit.
- Use the user's plugin skills named in the plan's Global Constraints (doctor-rust-phd for Rust, ingeniero-movil-senior for Android, abogado-digital for legal).
- Gate extra obligatorio cuando se toquen permisos, manifest o scripts/: python3 -m unittest discover -s scripts (la CI de core lo ejecuta).
