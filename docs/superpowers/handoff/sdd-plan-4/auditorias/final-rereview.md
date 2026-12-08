# Plan 4 FINAL FIX WAVE: scoped re-review (3a0c1ea..45215a2)

Reviewed in three passes: filter, lists, and the CI and docs. The review was read-only and no suite was run. The only checks I ran:
- I computed the SPKI SHA-256 of the 4 public emSign roots (from the certifi bundle) and compared them with `DistrustedCas`.
- I counted the denylist entries and checked them for duplicates.
- I read the oss-security advisory of 2026-10-20.

## Finding Verdicts

### I1: last request wins (always-on "on" written when the start arrives; one serial queue)
**ADDRESSED.**
- `EgtKorinVpnService.kt:90` queues `enableBySystem()` on the `FilterController` queue when the start arrives.
- The RUN path joins it (`runFilter`, `enable?.join()`), and so does `FilterTeardown.destroyed` (`FilterRunner.kt:576-579`).
- `FilterController.launch` goes through `SerialCommands.submit` (`FilterController.kt`), so it is FIFO in submit order.
- `ServiceStarts.ENABLE` happens only when `fromSystem`, so `ENABLE -> Unit` (`:96`) loses nothing.
- Test: `RestartRaceTest.always_on_start_then_user_off_during_shutdown`.
- There is a Minor robustness gap in the queue; see N1.

### I2: a user start after Error, during shutdown, is not dropped
**ADDRESSED.**
- `startArrived` (`FilterRunner.kt:547`) sets `startAfterError` on a user start while the state is `Error`. It is called for NONE and STOP_AFTER_TEARDOWN, so the window before `host.shutdown()` sets `shuttingDown` is covered too.
- `canRelaunch(afterError)` (`FilterState.kt`) and `destroyed` (`:590`) then relaunch.
- Tests: `user_start_after_error_during_shutdown` and the guard `error_without_a_new_start`.

### I3a: one bad list degrades instead of failing the start
**ADDRESSED.**
- `startFilter` and `reload` call `excludeBadLists` → `nativeValidateListFile`, and only a `KorinException` counts as a bad list. They retry once without the bad lists.
- `EngineConfig.missing` then reports the category.
- The UI shows it:
  - `HomeState.activeShield` shows Partial for dangerous categories;
  - `modules` marks that module `NotReady` for any category.
- `unusable` is retained only while the same file is in the inputs, and `restartNow` clears it.
- The hashes list is not passed to the engine, so the categories cover every file the engine loads.

### I3b: restarts re-read the active lists
**ADDRESSED.**
- `restartNow` (`FilterRunner.kt:179-186`) uses `currentLists`.
- Gap (Minor N6): a null re-read keeps the old lists.

### I3c: restarts are spaced, with a bounded number
**ADDRESSED.**
- `RestartPolicy.DELAYS_MS` is 1 s, 10 s and 60 s, with at most 3 restarts in 10 min, then GIVE_UP.
- A restart that later degrades does not loop: the 4th failure gives up.
- A reload failure stays on the existing backoff, capped at 60 s, which is not a restart loop.
- There is no infinite restart loop.

### I3: notify after `ListsStore.reset()` when `active()` is null
**ADDRESSED.**
- `ListsUpdater.notifyIfChanged(before)` (`:213`) calls `onListsChanged(null)`.
- `watchLists` accepts null, and the `reported` flag stops a racing read from overwriting the value.

### I4: eMudhra/emSign distrust
**ADDRESSED.** Details under point 2 below.

### I5: Operator mode on Android 17 with ACCESS_LOCAL_NETWORK revoked
**ADDRESSED in the code. NOT YET PROVEN.**
- The E2E `operator_dns_works_without_local_network_permission` and the `android.yml` step are correct:
  - `pm revoke` runs between two runs;
  - the test fails if the permission is still granted;
  - it requires a site-local DNS address;
  - it rejects a skipped run by requiring the log line.
- The pass/fail evidence is the CI run at 45215a2. If that run is red, the brief's mitigation (fall back to Quad9 with the notice, or bind to the network) is still owed. Treat I5 as gated on CI.

### I7: recovery of an unreadable pointer
**ADDRESSED, with a Minor deviation (N2).**
- `recoverPointer` re-verifies each generation from scratch: the signature, then the signed name, size and SHA-256 of each list.
- `repoint` writes with fsync and an atomic rename, and replaces a directory found in the pointer's place.
- Reset happens only when no generation verified and none was unreadable.
- It runs once per process (`pointerRecovered`; retried while the result is Inconclusive), outside `stageDir`.
- `stageDir` keeps every generation while the pointer is unreadable.
- The floor is never raised wrongly. In one double-fault case it can be lowered by one generation: see N2.

### M1: KeySetCheck
**ADDRESSED.**
- `KeySetCheck.kt:59`: an `IOException` propagates and is reported as STORAGE, with nothing changed.
- Only a `KorinException`, or a manifest or signature that is missing or of an impossible size, is treated as revoked.
- Test: `a_read_error_while_revalidating_keeps_the_lists_and_is_a_storage_failure`.

### M2: `fuzz_seconds` limited to 1..3600
**ADDRESSED.**
- `core.yml`: digits only, at most 4 characters, base-10 normalised, range checked.

### M3: Active only once the VPN network is up, with a ~2 s cap
**ADDRESSED.**
- `VpnNetworkWatch` and `publishWhenRouted`/`publishWaiting` (`FilterRunner.kt:323`, `VPN_WAIT_MS` at `:496`).
- The cap is enforced from `tick()`, which runs every `TICK_MS` and survives any exception (`EgtKorinVpnService` loop, `survive("tick")`). Active is therefore always published within about 2-3 s.
- A failure or a restart clears `waiting` through `stopNative`, so no stale Active is published later.
- On Android ≥ 12 an app is shown its own VPN network even though it is excluded from it (`establishingVpnAppUid`), and `INVALID_UID` is accepted for the redacted `ownerUid`.
- See N4 for the behaviour when no callback ever arrives.

### M4: the fallback pass-through follows resolver changes
**ADDRESSED for the fallback.**
- `followResolvers` (`FilterRunner.kt:136`).
- It does not cover the restart bridge, although the report says it does (N3).

### M5: a transient settings read error does not stop the filter
**ADDRESSED.**
- `stored` is built with `retryQuietly` (`SettingsRepository.kt:67-71`), and the service reads `stored`.
- The DataStore has `ReplaceFileCorruptionHandler`, so corruption does not retry forever.
- See N7 for a persistent `IOException`.

### M6: start failures reported only when no instance owns the status
**ADDRESSED.**
- `reportStartFailure()` writes only when there is no owner.
- `FilterController.start` uses it.
- The relaunch lambda returns `Boolean` and `destroyed` reports a refusal.
- `clearError()` is used on stop.
- Test: `refused_relaunch`.

### Deferred items: I6, M7, M8, M9, M10, M11, ledger (7)
**RECORDED** in `docs/superpowers/plans/2026-12-08-pendientes-plan-4.md`, section «Revisión final del Plan 4». Each has an ID, a reason and a target:

| Item | Target |
|---|---|
| I6 | Plan 6, HARD GATE before the user installs any APK |
| M7, M8 | Plan 5 |
| M9 | Plan 6 |
| M10, M11 | Plan 5/6 |
| Ledger (7) | Plan 6, before the first `v*` |

## Explicit judgements

### 1. Does protection fail open while a restart waits, and is that acceptable?
**Yes, it fails open.**
- During each wait (1 s, 10 s, 60 s), `startBridge` runs `nativePassthroughStart`. All DNS is forwarded unfiltered, and the status shows `Starting`.
- The worst case is about 71 s unfiltered per incident, at most 3 incidents in 10 min. After that the runner gives up:
  - with lockdown, it falls back to Fallback, which is also unfiltered;
  - without lockdown, it closes the tunnel, so Android's own DNS takes over, also unfiltered.
- So the app's terminal behaviour was already fail-open by design. The bridge applies the same policy earlier.

The alternative, failing closed (tunnel open, nobody reading), means no DNS at all on the whole phone for up to 60 s per wait:
- It breaks «que no falle» outright.
- It looks like "the antimalware app broke my internet", which is the usual reason users uninstall or disable such apps. That ends with zero protection.
- It protects only during a window in which the engine is broken anyway.

**Recommendation: keep failing open**, with three small follow-ups (all Minor, they can go to Plan 5):
- **(a) Honest status.** A bridged wait longer than about 1 s should not look like an ordinary "Starting". Expose a flag, or reuse the Fallback wording ("sin filtrar, reintentando"), so the user knows they are unprotected.
- **(b) The bridge follows resolvers** (N3).
- **(c) Document the policy explicitly** in `docs/android.md`: availability over filtering during engine faults, bounded to about 71 s.

Failing closed should only be offered, if ever, as an explicit opt-in "strict mode" for users who already chose «bloquear conexiones sin VPN».

### 2. I4: eMudhra/emSign distrust
**Obtaining the validated chain: correct.**
- `X509TrustManagerExtensions(defaultTM).checkServerTrusted(serverCerts, "GENERIC", host)` (`ListsDownloader.kt:69`). On Android 7+ the default TM is the Network Security Config `RootTrustManager`, which honours the host-specific config.
- `"GENERIC"` is what Conscrypt itself passes for TLS 1.3.
- The check runs after `connect()`, which completes the handshake, and before `responseCode`, so no response byte is read first.
- Checking `validated + sent` is strictly more conservative than either chain alone, and covers alternative paths through cross-signs.

**SPKI denylist.** 113 unique 64-hex entries, no duplicates. Each has a comment with its name and a CCADB fingerprint prefix.

| Check | Result |
|---|---|
| The 4 widely deployed roots (G1, ECC G3, C1, ECC C3) | All 4 SPKI hashes match the values I computed independently, and the 16-hex fingerprint prefixes also match |
| The 8 compromised intermediates | All 8 names, certificate fingerprint prefixes (both the eMudhra originals and the Sectigo cross-signs) and SPKI hashes match the advisory |
| The other 12 roots (G2, C2, Root TLS/CS/Client/SMIME/TSA G1-G3) and the 89 other intermediates | Could not be checked independently here: crt.sh and CCADB were not consulted. They rest on the implementer's computation from the CCADB PEMs. The advisory corroborates emSign Root TLS CA - G3 |

- On the advisory: it prints two SPKI hashes with only 63 hex digits (EM EV TLS CA - G3B and EM OV TLS CA - G3B, a typo in the advisory). The code's 64-digit values extend them correctly, which is consistent with a computation from the real PEMs.
- The advisory's third root, AAA Certificate Services (Sectigo), is correctly **not** denylisted. The Sectigo cross-signed compromised intermediates are still caught by their SPKI, and by O=eMudhra.
- **Completeness: yes** for everything the brief names:
  - emSign Root CA G1, G2, G3 (as ECC G3), C1, C3 (as ECC C3);
  - ECC G3/C3;
  - every other eMudhra root in CCADB;
  - the 8 compromised intermediates.
- **Parsing.** The SPKI is taken from the raw TBSCertificate DER with a strict parser that falls back to `publicKey.encoded`. That is correct.

**Organization backstop: correct.**
- It parses RFC 2253 with escapes, splits on `,` and `+`, and accepts O or 2.5.4.10.
- It uses `lowercase(Locale.ROOT)`, so it is safe in Turkish locales.
- It matches "emudhra" or "emsign" in the subject or the issuer.
- One edge: a value printed in `#hex` form, or with `\XX` hex escapes, would not match. That is acceptable for a backstop.

**Redirects: no bypass.**
- `instanceFollowRedirects = false`.
- Every hop goes through `fetch`, which calls `connect()` and then `chainCheck.check(connection, url.host)` (`:158`).

**GitHub's real chain.**
- I could not observe it here.
- Its usual anchors (USERTrust and AAA via Sectigo, DigiCert) and its organizations (GitHub, Sectigo, DigiCert, USERTrust) neither match a hash nor contain the markers.
- This is documented in `docs/android.md` as the brief allows. A one-off on-device or CI download (Plan 6) would turn it into evidence.

**Limit, accepted and documented:** the denylist is static; only an app update can extend it.

### 3. I1 serial command queue
**Deadlocks: none found.**
- The service's `destroyed` and `runFilter` join jobs on the controller queue, and no queued command waits on the service. `startForegroundService` does not block.
- If the consumer were dead, `submit` returns an already-completed job, so a `join` never hangs.

**Ordering: FIFO by `trySend`.** The screens and `onStartCommand` both submit from the main thread.

**Exceptions:**
- An `Exception` in a command is contained.
- A non-`Exception` `Throwable`, or a `CancellationException` thrown by a command while the queue's own scope is still active, ends the consumer for good (N1). After that, every on/off is silently dropped until the process restarts.

### 4. I3 degrade on a bad list
- The UI shows the missing category: Partial for dangerous categories, NotReady on the module card.
- Restart spacing is bounded (1, 10, 60 s, then give up).
- There is no infinite restart loop.

### 5. I7 pointer recovery
- It never reinstates anything unsigned or revoked.
- It does not keep the old floor in one double-fault case (N2): an unreadable newest generation plus an older one that verifies lowers the floor to the older `generated_at`.
- `docs` says «sin bajar el suelo», which is not strictly true.

### 6. M3 2 s cap
- No path leaves Active unpublished while the engine runs: the tick loop always runs `publishWaiting` in its idle branch, and failures clear `waiting`.
- Two cases still show `Starting` for longer than intended:
  - if a device never reports the VPN network, every reload shows `Starting` again for about 2 s (N4);
  - if the settings cannot be read with a persistent `IOException`, the service sits in `Starting` indefinitely, with no tunnel opened (N7).

### 7. Likely CI failures
- **ktlint and detekt:** the implementer ran 1.5.0 and 1.23.8 with exit 0, and I saw no style issue in the diff.
- **Android lint:**
  - `caps.ownerUid` (API 29) is guarded by `SDK_INT < Q || …`, a pattern lint recognises.
  - `ACCESS_NETWORK_STATE` is already declared.
  - `X509TrustManagerExtensions` is API 17.
  - I expect no lint error.
- **Robolectric:** the `SettingsRepositoryTest.stored…` addition is low risk.
- **Emulator E2E:**
  - The I5 run is the real unknown. If local network protection refuses the engine's UDP to 10.0.2.3, the test fails by design.
  - M3 adds up to 2 s per start if no callback arrives, well within `START_TIMEOUT_MS` of 60 s.
  - Small flake risk: an assertion of `state is Active` right after a reload could see `Starting` on a device that does not report the VPN network (N4). The I5 test asserts Active after its resolves.
- **actionlint:** OK per the report.

## New Breakage in the Fix Diff

No Critical or Important problems. Minor ones:

- **N1 (Minor), `SerialCommands.kt:24-41, 52-60`: one bad command can stop the queue for good.**
  - Problem: `run` rethrows every `CancellationException` and lets `Error` through. Either ends the single consumer, and the `finally` then closes the queue. From then on every `submit` completes at once without running, so the filter's on/off/pause commands are silently ignored until the process dies. The old `scope.launch` per command did not have this single point of failure.
  - Fix: rethrow only when the queue's own scope is cancelled (`currentCoroutineContext().ensureActive()`). Otherwise catch `Throwable`, log it, and continue.
- **N2 (Minor), `PointerRecovery.kt:49-56`: the floor can go down by one generation.**
  - Problem: when some generation is unreadable (`IOException`) but an older one verifies, it re-points to the older one and lowers the anti-rollback floor below the newer generation's `generated_at`. Generations do coexist: `stageDir` prunes only at the next install, and keeps all of them while the pointer is unreadable. The same lines also make `docs/superpowers/plans/2026-12-08-pendientes-plan-4.md` («sin bajar el suelo») inaccurate.
  - Impact: low. It needs a double fault, and a downgrade window of one signed generation.
  - Fix: if `unreadable`, return `Inconclusive` even when `best != null`.
- **N3 (Minor), `FilterRunner.kt:136-137`: the restart bridge keeps the old resolvers.**
  - Problem: while `retryPending`, `apply` does nothing for the bridge. «Operador» on a network change keeps forwarding to the old network's DNS for up to 60 s. The report says `followResolvers` also restarts the bridge; it does not.
- **N4 (Minor), `FilterRunner.kt:323-340`: each reload can show `Starting` again.**
  - Problem: when `vpnNetworkReady()` is false, every `markApplied` restarts the 2 s wait and publishes `Starting`. That includes every reload: a category toggle, a network change, a list update.
  - Effect: on a device that never reports the VPN network, every reload flips Active → Starting → Active and re-posts the notification.
  - Fix: apply the wait only to the first publish after a start or restart.
- **N5 (Minor), `startBridge`: the status does not say DNS is unfiltered.**
  - Problem: during a bridged wait, which lasts up to 60 s, the status is plain `Starting`.
  - Fix: see recommendation 1(a).
- **N6 (Minor), `FilterRunner.kt:182`: a null re-read keeps old lists.**
  - Problem: when `currentLists()` returns null (the store was reset, or the pointer is unreadable), the restart keeps the previous, possibly revoked, lists. The listener's null usually arrives anyway.
- **N7 (Minor), `SettingsRepository.kt:67-71`: a persistent read error leaves `Starting` up indefinitely.**
  - Problem: `stored` retries a persistent `IOException` forever without emitting. A service started in that condition stays in `Starting` (claimed) indefinitely, never opens the tunnel and never reports an Error.
  - Fix: after N attempts, report `Error("settings unreadable")`.

## Out-of-Scope Observations

- `BootReceiver` ignores the `Boolean` from `EgtKorinVpnService.start(app)`. A refused start after boot is not reported with `reportStartFailure()` (M6 covers only `FilterController` and the teardown).

## Verdict

**Fix round:** all findings addressed. There is no new Critical or Important breakage. I5 is conditionally addressed: its proof is the CI emulator run at 45215a2, and if that run is red, the mitigation is still owed. N1-N7 are Minor and can be ledgered for Plan 5. N1 and N2 are one-line fixes worth taking before the plan closes.

**Important/Critical items:** none. I5 is pending CI.

**Recommendation on point 1:** keep failing open (the bridge). It matches the app's existing terminal behaviour, and failing closed would cut the phone's DNS for up to 60 s and push users to switch the app off. Do make the bridged wait visibly "sin filtrar" (N5), have the bridge follow resolver changes (N3), and document the policy.
