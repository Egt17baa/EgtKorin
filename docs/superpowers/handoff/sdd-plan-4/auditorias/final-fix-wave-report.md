# Plan 4 FINAL FIX WAVE: report

Branch `claude/android-antimalware-app-mzchz4`. There are seven local commits. None is pushed, and none carries attribution lines.

| Commit | Subject | Findings |
|---|---|---|
| 11f4283 | ci(core): accept fuzz_seconds only between 1 and 3600 | M2 |
| 101835e | fix(lists): rebuild an unreadable pointer, keep lists on read errors and report dropped lists | I7, M1, I3 (notify on reset) |
| 13f048e | fix(filter): last request wins, retry after an error, degrade on a bad list and space restarts | I1, I2, I3 a-c, M3, M4, M5, M6 |
| ef063ed | fix(lists): never trust eMudhra/emSign certificates for the lists download | I4 |
| 96c4c12 | docs(android): describe the command queue, spaced restarts, pointer recovery and the eMudhra distrust | docs |
| 002ec05 | test(e2e): check Operator DNS on Android 17 with ACCESS_LOCAL_NETWORK revoked | I5 |
| 45215a2 | docs(plans): record the final review items deferred to Plans 5 and 6 | deferred items |

Skills used: ingeniero-movil-senior (desarrollo-movil-senior and seguridad-criptografia-movil), superpowers systematic-debugging, and TDD. doctor-rust-phd was not needed because no Rust changed: degrading on a bad list is done in Kotlin with the existing `nativeValidateListFile`, so the JNI signatures are unchanged.

Gradle cannot run here, so the code was verified locally:
- **Unit tests:** kotlinc against `android.jar` with stubs, then the JVM tests under JUnit, run by `scratchpad/ffw/build.sh`.
- **Instrumented tests:** compiled only, with `compile-at.sh`.
- **Lint:** ktlint 1.5.0 and detekt 1.23.8 via `lint.sh`, using the repository's `detekt.yml`.

All RED/GREEN logs are in `/tmp/claude-0/s/283620078314/scratchpad/ffw/`.

## Per finding

### I1: last request wins
**Change**
- New `filter/SerialCommands.kt`: a Channel with one consumer. Each command runs to completion before the next starts, so they run in submit order.
- `FilterController.launch` goes through it.
- When a «VPN siempre activa» start arrives, `EgtKorinVpnService` queues the system enable right away (`enableBySystem()`).
- The RUN path and `FilterTeardown.destroyed()` join that job, so a later user "off" wins.

**Tests**
- `RestartRaceTest.always_on_start_then_user_off_during_shutdown`: RED, then GREEN.
- `SerialCommandsTest`: order, failure isolation, and the end of the scope.
- The `RestartRaceTest` model now uses the real `SerialCommands`, on a scope that is not a child of the test's scope.

### I2: user start after Error
**Change**
- `FilterTeardown.startArrived(fromSystem, enable)` records `startAfterError` when a user start arrives while the status is `Error`.
- `destroyed()` relaunches if `status.canRelaunch(startAfterError)`.

**Tests**
- `user_start_after_error_during_shutdown`: RED, then GREEN.
- `error_without_new_start` passed before the fix too and guards it.

### I3: one bad list, restarts and lists after a reset
**(a) One bad list no longer stops the filter**
- `FilterRunner` validates each list with `nativeValidateListFile` and leaves out the ones that fail.
- The filter starts or reloads with the rest, showing `Active(missing=[that category])`. A reload does the same.
- Tests (RED, then GREEN): `a_list_that_does_not_load_degrades_to_partial`, `a_reload_with_a_list_that_does_not_load_keeps_the_rest`.

**(b) Each restart re-reads the installed lists**
- Every restart re-reads the lists through `currentLists = { listsStore.active() }`.
- Test (RED, then GREEN): `restart_rereads_the_lists`.

**(c) Restarts are spaced**
- `RestartPolicy.DELAYS_MS` is 1 s, 10 s, 60 s, with at most 3 restarts in 10 min.
- While a restart waits, a pass-through "bridge" (`nativePassthroughStart`) keeps DNS working, unfiltered. It stops before the engine starts again.
- Test (RED, then GREEN): `restarts_are_spaced`.

**Notify after a reset**
- `ListsUpdater.notifyIfChanged` notifies even when the store is now empty: `OnListsChanged.onListsChanged(null)` empties the filter's lists.
- Test (RED, then GREEN): `a_reset_with_nothing_to_install_tells_the_filter_there_are_no_lists`.

### I4: eMudhra/emSign distrust
**Change**
- New `lists/DistrustedCas.kt` holds 113 SPKI SHA-256 values:
  - the 16 eMudhra/emSign roots;
  - the 8 keys compromised in October 2026;
  - 89 other eMudhra/emSign intermediates.

  Each entry has a comment naming the certificate and the prefix of its CCADB fingerprint. There is also an `O=` backstop: any certificate whose subject or issuer organization contains eMudhra is refused.
- The SPKI is taken from the raw DER of the TBSCertificate, with strict parsers.
- `ListsDownloader` gets `PlatformChainCheck`, which runs after the normal TLS validation:
  - It gets the validated chain from `X509TrustManagerExtensions.checkServerTrusted(chain, "GENERIC", host)`.
  - It checks that chain plus the chain the server sent.
  - If any certificate matches, it throws `UntrustedCertificateException`.
- That exception becomes the new `UpdateFailure.UNTRUSTED_CERTIFICATE`. It is not transient, so it is not retried.
- New text `update_failed_certificate` in values and values-es.

**Sources** (read 2026-12-08)
- CCADB `AllCertificateRecordsCSVFormatv4` and `AllCertificatePEMsCSVFormat` (ccadb.my.salesforce-sites.com). Every hash was computed locally from the PEMs.
- The 8 compromised keys match openwall.com/lists/oss-security/2026/10/20/1.
- crt.sh answered 502 and was not used.

**Collision check:** no CCADB certificate of another organization shares one of these keys. The only matches are Sectigo cross-signs of eMudhra certificates, which should be refused.

**Tests**
- `DistrustedCasTest` builds certificates in the test (DER), using real SPKIs for emSign Root G1 and EM DV TLS G3B. It covers:
  - the root key under any name;
  - a compromised intermediate key, including a cross-signed copy;
  - the organization name in the subject or the issuer, with an unknown key;
  - an unrelated chain, which passes.
- `ListsUpdaterTest.untrusted_certificate_keeps_previous_and_reads_nothing`.

**Evidence:** RED (`red-i4.txt`, 4 failures, run with the implementation stubbed out), then GREEN with 210 tests.

**GitHub's real chain:** the proxy intercepts TLS, so it could not be fetched here. Its roots (USERTrust, Sectigo, DigiCert) are not in the denylist and its O= values are not eMudhra, so it passes.

### I5: Operador on Android 17 without ACCESS_LOCAL_NETWORK
**Change**
- New E2E `FilterEndToEndTest.operator_dns_works_without_local_network_permission`. It is gated on `-e e2eLocalNetworkRevoked true` and API 37 or later; every other run skips it.
- The test:
  - fails if the permission is still granted;
  - fails if the default network has no private DNS address, because then it would prove nothing;
  - logs a direct probe from the app to that DNS (a measurement only);
  - sets `Upstream.OPERATOR` and starts the filter;
  - asserts that the Quad9 stand-in was not used;
  - asserts that an allowed name gets a real address, using a different name on each attempt;
  - restores the previous upstream at the end.
- `android.yml`:
  - The success check of `smoke.sh` is now a `check_run` function. On failure it also dumps the DNS lines of `dumpsys connectivity`.
  - On API 37 and later, after the main run, it runs `pm revoke` and then this one test alone. Revoking kills the app's process, so it cannot be done from inside a test.
  - It also requires the line the test logs when it passes, because a skipped test also reports `OK (1 test)`.

**Local checks:** actionlint OK, `bash -n` on the extracted script OK, androidTest compiles.

**Not verified here (needs an emulator):** CI decides. If it fails, the mitigation in the review is to treat "every operator resolver fails with a send error" as no usable DNS, which falls back to Quad9 with the existing notice. That is a Rust and Kotlin change. It was not made speculatively.

### I7: unreadable pointer (CRY-008)
**Change**
- New `lists/PointerRecovery.kt` with `ListsStore.recoverPointer`. Each `gen-*` directory is verified from scratch with the current keys:
  - the manifest and its signature;
  - each list's signed name, size and SHA-256.
- The pointer is rewritten atomically, with fsync, to the newest generation that verifies; its `generated_at` becomes the floor.
- If none verifies, the store is `reset()` and the bundled snapshot is installed.
- If a generation cannot be read, nothing is touched (`Inconclusive`).
- The recovery runs once per process, from `ListsUpdater` (`revalidated()`, and also from installBundled).
- `repoint` replaces a directory found where the pointer should be.

**Tests** (`ListsRecoveryTest`; all RED, then GREEN)
- a truncated pointer;
- a garbage pointer, after which the floor still refuses an older manifest;
- a tampered generation is skipped;
- no generation verifies, so the store is reset;
- the recovery runs once per process;
- installBundled recovers the pointer too;
- a directory in place of the pointer.

### M1: KeySetCheck
**Change:** only a `KorinException`, or a missing or odd-sized manifest or signature, counts as a revoked key. An `IOException` while reading propagates; the lists and the floor stay as they are, and the result is `STORAGE`.

**Test:** `a_read_error_while_revalidating_keeps_the_lists_and_is_a_storage_failure`, RED then GREEN.

### M2: fuzz_seconds
**Change:** `core.yml` accepts only digits, at most 4 characters, with a value from 1 to 3600, normalised with `10#`.

**Evidence:** `m2.sh` checks each input value:

| Input | Result |
|---|---|
| `""`, `0`, `00`, `3601`, `99999999999999999999`, `-5`, `abc` | rejected |
| `1`, `60`, `0600`, `3600` | accepted |

actionlint OK.

### M3: Active only once the VPN network is up
**Change**
- New `filter/VpnNetworkWatch.kt`: a NetworkCallback on `TRANSPORT_VPN`, with `NOT_VPN` and `INTERNET` removed from the request.
- On API 29 and later, the network's ownerUid must be this app's (or unknown).
- The runner shows `Starting` until the watch reports the VPN network, capped at `VPN_WAIT_MS = 2000`. If the cap is reached it logs "no VPN network reported within 2000 ms" and publishes anyway.

**Tests:** `active_waits_for_the_vpn_network`, `active_waits_at_most_2_s`, `a_reload_while_waiting`.
- The first RED was a compile error (`red-m3.txt`).
- The behavioural evidence is a mutation that publishes at once: 3 failures (`mut-m3.txt`).

### M4: the fallback follows resolver changes
**Change:** `followResolvers` restarts the reserve pass-through, and the bridge, when `EngineConfig.upstreamJson` changes.

**Test:** `fallback_follows_resolver_changes`, RED then GREEN.

### M5: a settings read error no longer stops the filter
**Change**
- `SettingsRepository.stored`: for DataStore it is `store.data.retryQuietly(::retryDelayMs)`, which retries an `IOException` without emitting the defaults.
- The service reads its inputs from `stored`. The UI keeps using `settings`, which does emit the defaults.

**Tests**
- `QuietRetryTest` (JVM), GREEN.
- `SettingsRepositoryTest.stored...` uses Robolectric, so it runs only in CI.

### M6: status writes outside the owner, and refused relaunches
**Change**
- `FilterStatus.reportStartFailure()` writes `Error("service not started")` only when there is no owner.
- `clearError()` is used on stop.
- Both FilterController and a refused relaunch in `FilterTeardown` (`restart: () -> Boolean`) use `reportStartFailure()`.

**Test:** `refused_relaunch`, RED then GREEN.

## Test summary

| Run | Result |
|---|---|
| Baseline | `OK (172 tests)` |
| After the lists fixes | 182 |
| After the runner fixes | 188 |
| After the service fixes | 201 |
| Final (`build.sh`) | `OK (210 tests)` |

RED evidence:

| Log | Failures |
|---|---|
| `red-lists.txt` | 9 |
| `red-runner.txt` | 5 |
| `red-race.txt` | 3 |
| `mut-m3.txt` | 3 |
| `red-i4.txt` | 4 |

Other gates:
- androidTest compiles.
- ktlint exit 0 and detekt exit 0.
- `actionlint .github/workflows/*.yml` OK.
- values and values-es have the same 120 keys.
- Every new file has an SPDX header.
- Rust and Python are unchanged, so their gates were not run.

## Deferred
All are recorded in `docs/superpowers/plans/2026-12-08-pendientes-plan-4.md`, section «Revisión final del Plan 4»:

| Item | Target |
|---|---|
| I6 | Plan 6, a HARD GATE before the user installs any APK |
| M7, M8 | Plan 5 |
| M9 | Plan 6 |
| M10, M11 | Plan 5/6 |
| Ledger (7), the release dry-run | Plan 6, before the first `v*` |

The old «CRY-008» limit in that file is marked as fixed by I7.

## Concerns
1. **I5 is verified only by CI.** If the Android 17 exemption does not cover the app's own UDP sockets, the test fails with diagnostics, and the Quad9 fallback mitigation still has to be built.
2. **M3 on the device is unknown.** It is not certain that `NetworkCallback` reports the VPN network to the app that owns it while that app is excluded from its own VPN. If it does not, every start waits the full 2 s and logs "no VPN network reported within 2000 ms" before going Active. That is safe but slower. CI logcat will show which happens.
3. **The bridge sends DNS unfiltered while a restart waits.** It shows as `Starting`, not Active. The alternative was no DNS for up to 60 s.
4. **The pointer is recovered once per process.** A transient read error during that one attempt waits for the next app start.
5. **The I4 denylist is a static snapshot of CCADB as of 2026-12-08.** New eMudhra intermediates are caught only by the `O=` backstop. A list update cannot extend the denylist; only an app update can.
6. **TDD order for I4.** The RED for I4 was produced by stubbing out the implementation (a mutation), not by writing the tests before any code. The same holds for the M3 behavioural RED.
7. **Some checks run only in CI.** The Robolectric test for `stored` and the E2E changes (I5, and the `vpnNetworkReady` wiring in `SoakTraffic`) were only compiled here.

## Follow-up round

Inputs: `final-rereview.md` (N1-N7 and the policy) and the two CI failures on 45215a2. Five local commits; none is pushed and none carries attribution lines.

| Commit | Subject | Findings |
|---|---|---|
| 44b2347 | fix(filter): keep the command queue alive whatever a command throws | N1 |
| 9b1d76f | fix(filter): complete queued commands even when the queue's scope ends before it ever ran | CI (a) |
| e198ff9 | fix(filter): keep the network's DNS for «Operador» when the default network callback omits it | CI (b), I5 |
| 75d384a | fix(lists): never lower the anti-rollback floor when rebuilding an unreadable pointer | N2 |
| 33650da | fix(filter): show the unfiltered restart wait, keep its bridge on the network's DNS and bound a start without inputs | N3, N5, N6, N7, policy, deferred N4 and strict mode |

### CI (a): SerialCommandsTest timeout (a product bug)
**Root cause.** The consumer was started with `scope.launch` and closed and drained the queue in its own `finally`. A coroutine cancelled before its first dispatch completes without running its body, so that `finally` never ran. Commands submitted before or after the cancellation then waited forever.
- The CI test hit this race on `Dispatchers.Default`, where `scope.cancel()` came before the consumer started.
- It overlaps with N1, because both leave callers waiting on jobs that never complete.

**Fix.** The queue is closed and drained in `consumer.invokeOnCompletion`, which always runs. Closing first makes every later `submit` fail at once, and the job it returns is already completed.

**Test.** New `a scope cancelled before the queue's consumer ever ran still completes every job`:
- It uses `StandardTestDispatcher` and runs the scheduler after `cancel()`, which reproduces the CI ordering deterministically.
- RED against the committed code (`red-ci-a.txt`), then GREEN three times in a row together with RestartRaceTest and ServiceLifecycleTest.

### CI (b): «Operador» replaced by Quad9 on API 37.0 and 37.2
**Evidence from the logs.**
- `operatorFallback` is true only when `DefaultNetwork.operatorDns` is empty.
- The app, in the same uid without the permission, read `[/10.0.2.3]` with `getLinkProperties(activeNetwork)` about 90 ms before the VPN came up.
- The app could query 10.0.2.3 directly and got a 61-byte answer, so local network protection does not block the network's DNS.
- No "default network monitor" warning appears in the logs.
- 10.0.2.3 passes `usable()`; the tunnel range is 10.111.222.0/24.

**Conclusion.** `PrivateDnsMonitor` starts with that same good read, so the published value must have come from an `onLinkPropertiesChanged` callback that carried no usable DNS. That points to one of two hypotheses:
- **H1:** on Android 17, callbacks to an app without `ACCESS_LOCAL_NETWORK` redact local DNS servers, while the getter does not;
- **H2:** the default callback reports the app's own VPN, and its tunnel DNS is filtered out.

The platform does not truly block this, so the stand-in with a notice was not the right answer.

**Fix, covering both hypotheses**
- New pure function `DefaultNetwork.next(previous, callback, getter, vpn)`:
  - a VPN network keeps the previous value;
  - a callback without usable DNS takes the getter's DNS for that network.
- The monitor logs when either case happens (tag `EgtKorin`). That line, together with the new E2E measurement «DNS in a default network callback», will show in the next CI run which hypothesis is right.
- The E2E now gives the reload up to 15 s and, on failure, prints the app's view of the network now.

**Tests.** `DefaultNetworkTest`, 5 tests, RED with a stub that kept the old behaviour (`red-ci-b.txt`), then GREEN.

**Concern.** The root cause is narrowed but not proven. If CI still shows the stand-in, the new log lines will say why.

### N1: the queue survives any Throwable
- `run` catches `Throwable`, then calls `currentCoroutineContext().ensureActive()`, so only the queue's own cancellation goes through. Anything else is logged and the queue continues.
- Tests for an `Error` and for a stray `CancellationException`: RED (`red-n1.txt`, 2 failures), then GREEN.

### N2: the floor is never lowered
**Change.** In `recoverPointer` the floor is now the newest `generated_at` of any generation whose signed manifest verifies, intact or not:

| Situation | Result |
|---|---|
| A generation cannot be read | `Inconclusive`, STORAGE, nothing touched |
| No manifest verifies | `Reset`, then the bundled snapshot (the CRY-007 case) |
| The newest intact generation reaches the floor | `Repointed` |
| Otherwise | `Blocked(floor)`; no older generation is ever chosen |

- A blocked store is replaced only by the bundled snapshot when it is at least the floor, via `BundledLists.installAtLeast`. That commits over the pointer without deleting anything first, so a failed install leaves the store as it was.
- Otherwise only a download at or above the floor replaces it (`update` receives the floor). Re-downloading the same generation heals the store.
- Anything else is STORAGE. Blocked and Inconclusive are retried on every run.
- `docs/android.md` states this case by case. `pendientes` was corrected.

**Tests**
- The old test `a_generation_whose_list_was_tampered_with_is_skipped` asserted the forbidden behaviour (the floor lowered to release1) and was replaced.
- New tests: broken newest generation, refused older download, healing by downloading the same generation, bundled snapshot ≥ floor, bundled snapshot < floor, unreadable generation.
- RED: 3 failures (`red-n2.txt`). The bundled ≥ floor test already passed and acts as a guard. GREEN: 72 tests across the lists suites.

### N3: the bridge follows resolver changes
**Change.** While a restart waits, `apply` calls `followBridge`, which restarts the bridge when `EngineConfig.upstreamJson` changes.

**Test.** `FilterRestartWaitTest`, RED then GREEN.

### N5: a distinct «Sin filtrar, reintentando…» state
**Change**
- New `FilterState.Retrying`, published while the bridge answers. If the bridge cannot start or stops, the state is `Starting`, because then nothing answers.
- New `Shield.Retrying`. The title is `filter_retrying` («Sin filtrar, reintentando…» / "Unfiltered, retrying…"), with the detail `shield_detail_retrying`, in values and values-es (122 keys, matching).
- The notification uses the same text. It is never «Estás protegido», and no module shows as active.

**Tests**
- Runner tests: RED, then GREEN.
- `HomeStateTest`, now added to the local build: GREEN, because the UI mapping was written with the new state.
- Two old tests that asserted `Starting` during a bridged wait now assert `Retrying`.

### N6: a re-read that finds no installed lists
**Choice (fail-safe):**
- Keep the lists the filter used only if they still verify (`ActiveLists.stillVerifies`: the signed manifest of their generation, the same date, the same files, each one intact). Otherwise drop them, so the shield shows «Parcial».
- In both cases ask for the bundled snapshot through `FilterHost.reinstallLists`. The service calls `AppGraph.reinstallBundledLists`, which then hands the filter whatever is installed.
- Lists signed with a revoked key are never kept.

**Tests**
- Runner tests for kept, dropped, and found lists: RED, then GREEN.
- `lists_still_verify_until_a_list_or_the_key_changes`.

### N7: a start whose inputs never arrive
**Change.** `tick()` with no inputs 30 s after `claim()` ends in `Error("settings unreadable")` (`INPUTS_UNAVAILABLE_REASON`): the tunnel closes, the error notice shows and the service stops. The tick loop already runs before the inputs arrive.

**Tests.** RED, then GREEN; inputs that arrive in time cancel the bound.

### Policy and deferred items
- `docs/android.md`, «Política ante fallos del motor» (the user's decision of 2026-12-08): DNS keeps working unfiltered during restart waits. The wait is bounded, about 71 s per incident and at most 3 incidents in 10 min, and visible as `Retrying`, with the reasons.
- `pendientes`, «Ronda de seguimiento»:
  - **N4 → Plan 5:** reloads show Starting again on devices that never report the VPN network.
  - **Optional strict mode → Plan 6:** fail closed during restart waits, for users with «Bloquear conexiones sin VPN».

### Gates (local)
- `build.sh`: OK, 240 tests (HomeStateTest now included).
- `compile-at.sh`: androidTest compiles.
- ktlint 1.5.0: exit 0. detekt 1.23.8: exit 0.
- actionlint: OK.
- Strings parity: OK, 122 keys.
- Every new file has an SPDX header.
- No Rust or Python changed.

### Concerns
1. **I5 still needs CI.** The fix is grounded in the evidence (the getter showed the DNS), but which hypothesis is true is not yet confirmed.
2. **Compose UI was only checked by grep.** `ShieldTexts`, `Notifications` and the service use Android or Compose APIs that are not compiled locally. Every `when` over Shield or FilterState was found by grep and updated.
3. **N2 trade-off.** While the store is blocked or inconclusive, the filter runs without installed lists and shows «Parcial»:
   - if the device is offline and the bundled snapshot is older than the floor, this lasts until a download at or above the floor succeeds;
   - that is the price of never lowering the floor.
4. **N6 cost.** `stillVerifies` reads every list (up to 64 MiB each) on the service's serial dispatcher. This happens only on a restart that finds no installed lists, and it sits alongside M7 (Plan 5).
5. **N7 reason text.** The error reason says "settings unreadable", but the bound also covers a Room source that never emits. The UI shows the generic retry text for that reason.

## Follow-up round 2 (CI on 33650da)

Two local commits; neither is pushed and neither carries attribution lines.

| Commit | Subject |
|---|---|
| 05dec4f | fix(filter): report strict private DNS from our own VPN and take the operator's DNS from the network under it |
| 02762e3 | fix(filter): read a VPN network's owner only from Android 11, where the API exists |

### strict_private_dns_is_reported_as_bypass regression (API 37.0 and 37.2)
**Root cause, confirmed from the logs.** On API 37 the app's default network callback reports the app's **own VPN**, even though the app is excluded from it.
- In the 37.0 log, 9 lines of `default network callback: vpn=true, callback DNS [], getter DNS []`.
- The VPN's link properties carry the global private DNS state: `UsePrivateDns: true PrivateDnsServerName: dns.google`.
- e198ff9 kept the whole previous value for a VPN network, so strict mode was never published.
- This also confirms the I5 root cause (H2): before e198ff9, that same VPN report emptied the operator DNS (tunnel addresses are filtered out), which caused the Quad9 stand-in.
- The VPN's capabilities show `Transports: WIFI|VPN ... UnderlyingNetworks: [100]`. `getUnderlyingNetworks` is a hidden API that the public SDK jar does not expose.

**Fix: two separate decisions in `DefaultNetwork.next`**
- **Strict private DNS** always comes from the reported network, VPN included.
- **Operator DNS:**

| Reported network | Operator DNS used |
|---|---|
| Our VPN | The DNS of the non-VPN Internet network that shares one of the VPN's transports, validated first (`underlyingOf`, over `allNetworks`); else the previous servers |
| Physical | Its own DNS; else the getter's; else empty, which triggers the stand-in |
| Capabilities null (unknown) | The DNS found; else the previous servers |

- `start()` puts the initial read through the same path.
- A log line records each decision.

**Tests.** `DefaultNetworkTest`, 10 tests, including the regression (`strict private DNS reported on our VPN is a bypass`). RED: 5 failures with the old behaviour behind the new signature (`red-pdns.txt`). GREEN afterwards.

### lint NewApi: getOwnerUid (API 30) gated on API 29
**What was wrong.** It was a real bug: on Android 10 the call would throw `NoSuchMethodError` inside the callback. `survive` would have logged it, so Active would only have been published after the 2 s cap.

**Fix.** Gated on `VERSION_CODES.R`.

**Below API 30.** Any VPN network counts as ours. With our tunnel open, Android runs one VPN per user, so it is ours, and the 2 s cap bounds the wait in any case.

**About minSdk.** The real minSdk is 26, and the API 26 emulator job covers it. Lint's "current min is 29" comes from the `SDK_INT < Q ||` short-circuit.

**Other `Q` gates (all correct):**
- `getConnectionOwnerUid` (API 29)
- `isLockdownEnabled` (API 29)
- `Builder.setMetered` (API 29)

No other API 30+ call is gated on Q.

**The 3 lint warnings.** `fu-build.log` only counts them; their text is in the lint HTML/SARIF report, which CI does not print. They are not available here.

### Gates (local)
- `build.sh`: OK, 245 tests.
- androidTest compiles.
- ktlint 1.5.0 and detekt 1.23.8: exit 0.
- Android lint (AGP) cannot run here; NewApi was checked by reviewing every SDK gate.

### Concerns
1. **The transport heuristic for "the network under our VPN".** With two networks of the same transport, it may pick the wrong one. Validated networks are preferred, and with no candidate the previous servers stay.
2. **I5 and the bypass test still need the next CI run.**
3. **The 3 lint warnings are unseen.** Printing the SARIF in CI, or uploading it, would show them.

## Follow-up round 3

Re-review of 33650da..02762e3, Important #1 (operator DNS stale after a switch under our VPN) and Minor #1.

- **44b2fcd** `fix(filter): follow the physical network under our VPN for «Operador»`
  - New `DefaultNetworkTracker.kt`. `underlyingAmong` is pure: it keeps non-VPN networks with Internet and DNS, puts those sharing the VPN's transport first and validated ones first within each group, so a network with no shared transport is still used (Minor 1). `DefaultNetworkTracker` is synchronized: `onDefault` goes through `DefaultNetwork.next`; `onPhysicalChange` recomputes only while the last reported default is our VPN, reusing that report, so strictness is unchanged.
  - `PrivateDnsMonitor` now also registers a NOT_VPN + INTERNET callback (onAvailable, onLinkPropertiesChanged, onCapabilitiesChanged, onLost), plus `onCapabilitiesChanged` on the default callback. Both are unregistered in `stop()`; the request is built inside `start()` under `contained`.
  - `docs/android.md`: the PrivateDnsMonitor paragraph now describes the ordering, the second callback and the unregistering exactly.
- TDD: `DefaultNetworkTrackerTest` (8 tests). RED: 4 failures against stubs (`ffw/red-track.txt`). GREEN: OK (8) (`ffw/green-track.txt`).
- Gates: JVM 253 OK, androidTest compile OK, ktlint and detekt clean, actionlint clean. No core changes, no new strings, permissions (ACCESS_NETWORK_STATE was already declared) or dependencies.
- Not verified locally: the callback wiring on a device or emulator. That needs CI on API 37.
