# Re-review of 44b2fcd (follow-up round 3, diff 02762e3..44b2fcd)

Read-only review (git diff/show, grep). Not run: tests, device or emulator. The callback wiring is verified by reading only.

## Finding Verdicts

**Important #1 (operator DNS stale after a switch under our VPN): ADDRESSED, wiring unverified on a device.**
- A second callback is registered for NOT_VPN + INTERNET networks, `PrivateDnsMonitor.kt` `start()` (`registerNetworkCallback(physical, physicalCallback)`). `physicalCallback` handles onAvailable, onLinkPropertiesChanged, onCapabilitiesChanged and onLost, and each calls `onPhysicalChange()`.
- The default callback also gets `onCapabilitiesChanged`. This covers the case where the VPN's transports change after the physical network event has already been seen.
- `onPhysicalChange()` re-picks the DNS through `underlyingOf` and `tracker.onPhysicalChange`. `DefaultNetworkTracker.kt` `onPhysicalChange` acts only when the last reported default was our VPN (`vpn == true`) and then goes through `DefaultNetwork.next`.
- Registration:
  - Both registrations are inside one `contained {}` in `start()`.
  - `stop()` unregisters each callback in its own `contained {}`, so a failure on one does not skip the other.
  - `EgtKorinVpnService.kt` calls `monitor.stop()` in onDestroy and in the `!scope.isActive` path after `monitor.start()`. A second `stop()` throws IllegalArgumentException, which is a RuntimeException, so it is contained and only logged.
  - `monitor` is created once per service instance (`EgtKorinVpnService.kt:75`) and `start()` is called once per `runFilter`. I see no double registration on restart.

**Minor #1 (VPN reported, no network sharing its transport, empty previous value, so DNS ended up empty): ADDRESSED.**
- `underlyingAmong` (`DefaultNetworkTracker.kt:19-30`) no longer requires a shared transport. It only sorts shared-transport networks first, then validated ones first. A non-VPN network with internet and DNS is therefore used even with no shared transport.
- The test `no shared transport - any non-VPN network...` covers this.

## Checks requested

- **Exception containment: OK.**
  - Every callback body, `start()` and `stop()` run inside `contained`, which catches RuntimeException.
  - SecurityException, IllegalArgumentException and TooManyRequestsException are all RuntimeExceptions.
  - Errors (not RuntimeExceptions) are not caught. That was already the case before this commit.
- **Strict private DNS: no regression.**
  - `onPhysicalChange` reuses the last `reported` default report (`DefaultNetworkTracker.kt:61`) and passes it to `DefaultNetwork.next`. That function sets `privateDnsStrict = reported.privateDnsStrict`.
  - Only the DNS list moves. The test `a physical switch under our VPN moves the operator's DNS and keeps the strict bypass` asserts this.
  - A change of the private DNS setting still arrives through the default callback's onLinkPropertiesChanged, as before.
- **Tunnel DNS never chosen: OK.**
  - Candidates with `vpn=true` are filtered out.
  - `DefaultNetwork.of` strips tunnel addresses (`usable`), so a candidate with only tunnel DNS has an empty list and is excluded.
- **Threading.**
  - The tracker methods are `@Synchronized` and `value` is `@Volatile`.
  - Both callbacks use the default connectivity handler, so they are serialized with each other.
  - Remaining issue: see New Breakage, Minor A.

## New Breakage

- **Minor A: `PrivateDnsMonitor.kt` `onDefault` and `onPhysicalChange`.**
  - `mutable.value = chosen` is assigned outside the tracker lock.
  - The initial read in `start()` runs on a coroutine thread, while callbacks run on the connectivity thread. Two updates can therefore be published in the opposite order from the one the tracker computed. This is a narrow window, and the next event corrects it.
  - `lastDefault` is a separate `@Volatile` field, written before the tracker update. Harmless in practice.
  - A fix would be to publish from inside the tracker lock, or to make the tracker the single owner of the value.
- **Minor B: `PrivateDnsMonitor.kt` `start()`.**
  - The physical registration is in the same `contained` block as the initial `activeNetwork` read. If `registerNetworkCallback` throws (for example, too many requests), the initial read is skipped.
  - The default callback fires on registration anyway, so the effect is small. Still, the failure mode is slightly wider than before.
- **Minor C: `onPhysicalChange` cost.**
  - Every physical event, including those while the default is a physical network, calls `underlyingOf` before the tracker discards the result. `underlyingOf` walks `allNetworks` and calls `getLinkProperties` for each.
  - It is cheap but wasteful. Checking the tracker state first would avoid it.
- **Minor D: test gaps.**
  - No test shows that a shared transport beats validation. Every candidate in the "transport wins" test is validated, so a reversed sort order would still pass.
  - Nothing exercises the registration and unregistration wiring. The report admits this.
  - There is no tracker-level test of Minor 1 with an empty previous value. `underlyingAmong` is covered in isolation only.
- **Minor E: docs (`docs/android.md` ~367-375).**
  - The new sentence is accurate for the second callback: available, properties or capabilities change, and loss. It also correctly says that both callbacks are unregistered in `stop()`.
  - It does not mention that the default callback's capabilities change also triggers the recompute.
  - The older sentence "actualizados en cada cambio de red" (line 363) stays true only through this new mechanism.
  - Wording is fine otherwise.

Nothing blocking.

## Out-of-Scope Observations

- `NetworkRequest.Builder()` defaults may exclude restricted or untrusted networks from the physical callback. That is acceptable for this purpose.
- The fallback with no shared transport can pick, for example, a cellular network while the VPN runs on Wi-Fi, but only when no shared-transport network has DNS.
- `allNetworks` is deprecated. This is suppressed and documented.

## Verdict

Both findings are fixed in code. The logic is correct and the containment is sound. The only issues are minor: a narrow publish-ordering race (A), a slightly widened `start()` failure mode (B), and test and doc gaps (D, E). The callback wiring has not been exercised on API 37 and needs the CI run the report mentions. APPROVE, with the optional minors A and D recommended.
