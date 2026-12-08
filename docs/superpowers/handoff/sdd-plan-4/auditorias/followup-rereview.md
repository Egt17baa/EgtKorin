# Plan 4 follow-up round re-review (45215a2..33650da)

Read-only review. I read the diff, the surrounding sources, and used grep. No suite was run.

## 1. Finding Verdicts

- **N1 (queue dies on Error/CancellationException): ADDRESSED.** `SerialCommands.kt` `run` now catches `Throwable`, then `currentCoroutineContext().ensureActive()` rethrows only when the queue's own scope is cancelled. Anything else is logged and the queue continues. Tests added (Error, stray CancellationException).
- **N2 (floor lowered by one generation): ADDRESSED.**
  - `PointerRecovery.kt` `recoverPointer`: floor = newest signed manifest, intact or not. Unreadable -> Inconclusive. No manifest -> Reset. Intact newest >= floor -> Repointed. Otherwise `Blocked(floor)`, and no older generation is ever chosen.
  - `ListsUpdater.kt` `readiness`/`recover`/`heal` and `BundledLists.installAtLeast`: a blocked store is replaced only by the bundled snapshot >= floor, or by a download at or above the floor (`attempt { floorUnix }`). Otherwise STORAGE, with nothing touched.
  - Blocked and Inconclusive do not set `pointerRecovered`, so they retry on every run, as documented. The docs and `pendientes` were corrected.
- **N3 (bridge keeps old resolvers): ADDRESSED.** `FilterRunner.kt` `apply` calls `followBridge` when `retryPending`. It compares `EngineConfig.upstreamJson` with `bridgeUpstream` and restarts the bridge on a change. `stopBridge` clears `bridgeUpstream`.
- **N4: deferred correctly.** It is recorded under Plan 5 in `docs/superpowers/plans/2026-12-08-pendientes-plan-4.md:108-111`.
- **Strict mode: deferred correctly.** It is recorded under Plan 6 at `pendientes:112-115`.
- **N5 (honest status): ADDRESSED.**
  - `FilterRunner.startBridge` publishes `Retrying` only while a bridge actually answers, and otherwise `Starting`.
  - `checkBridge` drops back to `Starting` if the bridge dies.
  - New `FilterState.Retrying` and `Shield.Retrying`. `HomeState.filterShield` maps it.
  - Every `when` over the types is exhaustive:
    - `HomeState.kt:126-133`;
    - `ShieldTexts.kt` `shieldTitle` (exhaustive; `Retrying` added) and `simpleDetail` (has `else`, `Retrying` added);
    - `Notifications.kt:213-221`.
  - `ShieldCard.PauseControls`, `Notifications.status` and `ShieldTexts:41` use `else` or `is` checks, so Retrying shows no pause controls and no "running" operator note, which is correct.
  - No other consumer matches on `FilterState` or `Shield`. `EgtKorinVpnService.showStatus` posts the status for Retrying.
  - Strings: `filter_retrying` and `shield_detail_retrying` exist in both `values/strings.xml:46,70` and `values-es/strings.xml:46,70`. The title is reused for both the notification and the shield.
- **N6 (null re-read keeps stale lists): ADDRESSED.**
  - `FilterRunner.listsForRestart` keeps the used lists only if `stillTrusted` passes, and always calls `host.reinstallLists()`.
  - `ActiveLists.stillVerifies` re-verifies the manifest signature, the `generated_at`, the file set, and each list.
  - `EgtKorinVpnService.reinstallLists` calls `AppGraph.reinstallBundledLists`, which installs the snapshot and then notifies the listener, also when nothing changed.
  - All `FilterHost` implementers have the new method (`FakeHost`, `SoakTraffic`, the service, and `RestartRaceTest` by delegation).
  - `stillVerifies` reads every list on the service dispatcher (Minor, noted as M7).
- **N7 (start whose inputs never arrive): ADDRESSED.**
  - `FilterRunner.tick`: `if (desired == null) return awaitInputs()`. After 30 s from `claim()` it calls `closeWithError("settings unreadable")`.
  - When the filter is off, `follow` never applies and ends, so the bound cannot cause a false error. Documented in `docs/android.md:352-355`.
  - The reason text is slightly inaccurate for a Room source that never emits (Minor, acknowledged by the implementer).
- **Policy (fail open, documented): ADDRESSED.** `docs/android.md:344-351` states the policy: bounded to about 71 s per incident and at most 3 per 10 min, visible as Retrying, with the reasons and the strict-mode deferral.
- **CI (a) SerialCommandsTest timeout: ADDRESSED.**
  - `SerialCommands.kt`: the closing and draining moved to `consumer.invokeOnCompletion`. That handler runs even when the coroutine is cancelled before its first dispatch, which was the cause.
  - Closing before the drain means a later `submit` fails at once, and its job is completed.
  - The ordering is sound: an item enqueued before the `close` is drained, and one enqueued after it is refused.
  - A deterministic test was added with `StandardTestDispatcher`.
- **CI (b) / I5 (operator DNS replaced by Quad9 on API 37): ADDRESSED in code. NOT PROVEN. Gated on the CI run at 33650da.**
  - Soundness of `DefaultNetwork.next` and `PrivateDnsMonitor.next` (`PrivateDnsMonitor.kt`):
    - A VPN network keeps `previous`.
    - Only a callback with no usable DNS consults `getLinkProperties(network)` for the same network, and it is used only if it has usable DNS.
    - If both are empty the empty value is published, so Quad9 is used only when the network truly has no DNS. A lost DNS is not hidden by a stale value, and `previous` is reused only for a VPN network.
    - So there is no stale-DNS leak and no lasting Quad9 fallback in the two hypotheses H1 and H2.
    - Filtering is unaffected: the value only chooses the upstream, and the engine still filters.
  - The diagnostics are good: an `Log.i` line for the vpn or getter-substitution cases, plus the E2E measurement.
  - It is not proven because the root cause is unconfirmed (see Minor 2 below). The next CI run decides.

## 2. New Breakage in the Fix Diff

None Critical or Important. Minor:

1. **Minor, `PrivateDnsMonitor.kt` `start()` (~line 93):** the initial read still uses `getLinkProperties(activeNetwork)` without the VPN check. If the service starts while `activeNetwork` is a VPN network (H2), the initial value is empty and stays so until a physical-network callback arrives. This is unlikely, because the app is excluded from its own VPN, and the next callback fixes it.
2. **Minor, `PrivateDnsMonitor.next`:** `getNetworkCapabilities(network)` may be null for a network that is just being set up. `vpn` is then false, and a callback carrying only tunnel DNS would publish an empty value. The window is small and self-corrects on the next callback.
3. **Minor, `FilterRunner.listsForRestart`:** `stillTrusted` does blocking reads of up to 64 MiB per list on the serial dispatcher (the implementer's concern 4, covered by M7).
4. **Minor, `INPUTS_UNAVAILABLE_REASON`:** the text "settings unreadable" also covers a Room source that never emits (the implementer's concern 5).

I found no compile problems by reading. The new signatures (`FilterRunner` constructor with `currentLists: (() -> ActiveLists?)?`, `stillTrusted`, `reinstallLists`, `stillVerifies`, `ListsKeys.PUBLIC_KEYS_HEX`, `listsListener`) are consistent with their callers. The Compose and notification code was only checked by reading, since it was not compiled.

## 3. Out-of-Scope Observations

None.

## 4. Verdict

**APPROVED, with CI gating.** N1, N2, N3, N5, N6 and N7, the policy documentation, CI (a), and the deferrals of N4 and strict mode are all verified in the code. The CI (b) / I5 fix is sound and loses no filtering, but it is unproven until CI on 33650da shows `operator_dns_works_without_local_network_permission` and the new log lines. If I5 is still red, the new `Log.i` lines say which hypothesis is true, and the remaining mitigations apply: bind to the network, or fall back to Quad9 with a notice.
