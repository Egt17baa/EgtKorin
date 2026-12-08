# Follow-up round 2 re-review (git diff 33650da..02762e3)

Paths are under android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/. Line numbers are those of 02762e3. Read-only static review. Nothing was built or run, and CI is the only judge of the API 37 behaviour.

## Finding Verdicts

1. **API 37 strict bypass regression: ADDRESSED (statically).**
   - `DefaultNetwork.next` (PrivateDnsMonitor.kt, around lines 41-52) now builds `privateDnsStrict = reported.privateDnsStrict` with no VPN condition. It is independent of the operator-DNS choice.
   - The VPN report that carries `dns.google` therefore publishes strict.
   - `next()` in the monitor (around lines 123-145) and `start()` (around 110-116) both pass the reported link properties' own strictness through.
   - The regression test `strict private DNS reported on our VPN is a bypass` and the "switched off clears the bypass" test (DefaultNetworkTest.kt) cover both directions.
   - Caveat: strictness is not sticky any more. If some Android version's VPN link properties omit the global private-DNS state, a VPN report would clear a strict flag set by the physical report. The implementer's CI log shows the VPN carries it on API 37, so this is acceptable.

2. **I5, «Operador» keeps the physical DNS: ADDRESSED for the cases handled, with one gap (see New Breakage, Important #1).**
   - Physical network (`vpn == false`): its own servers, else the getter's, else empty (Quad9 stand-in). This is correct and never uses tunnel DNS.
   - `usable()` and `VpnConfig.isTunnelAddress` still filter tunnel addresses in `of()`.
   - Our VPN reported (`vpn == true`): `underlyingOf` (about lines 148-168) picks a non-VPN network that has INTERNET and shares a transport with the VPN's capabilities. It takes validated ones first and the first with non-empty usable DNS. If none is found, the previous servers stay. The tunnel DNS is never used.
   - Null capabilities (`vpn == null`): any DNS found, else the previous ones. `wantGetter` is true for null, so the getter is consulted. This is handled.
   - `start()` is handled: `activeNetwork ?: return` and the same `next()` path, all inside `contained`.
   - Routing to the tunnel is not possible: `underlyingOf` excludes TRANSPORT_VPN networks and `read` drops tunnel addresses.

3. **Lint NewApi `getOwnerUid`: ADDRESSED.**
   - VpnNetworkWatch.kt:58 is now `SDK_INT < VERSION_CODES.R || ownedByUs(caps.ownerUid)`. `getOwnerUid` is API 30, so this is the correct gate.
   - It is the only use of `ownerUid` or `getOwnerUid` in the app (grep).
   - Below API 30 any VPN-transport network counts as ours. This is safe: Android allows one VPN per user, and the 2 s cap bounds the wait.
   - Other SDK gates in the diff: `isPrivateDnsActive` and `privateDnsServerName` are on P (PrivateDnsMonitor.kt `read`).
   - Other gates in the app (EgtKorinVpnService.kt:181, 270, 394) are on Q for `getConnectionOwnerUid`, `isLockdownEnabled` and `setMetered`, all API 29, which is correct.
   - I found no ungated API 30+ call. `allNetworks` is deprecated but exists since API 21, and it has `@Suppress("DEPRECATION")`.
   - Behaviour at minSdk 26 is safe.

## New Breakage

- **Important #1: the operator DNS is not refreshed when the network under our VPN changes (PrivateDnsMonitor.kt, callback around lines 98-106).**
  - Only `onLinkPropertiesChanged` is overridden, with no `onCapabilitiesChanged` and no `onLost`.
  - On API 37 the default network stays our VPN. A Wi-Fi to cellular switch, or a DHCP DNS change underneath, changes the VPN's capabilities and underlying network. I would not expect it to change the VPN's link properties, so I expect the callback not to fire. I did not verify this on a device.
  - «Operador» would then keep the old network's DNS: stale DNS and wrong resolvers. This is the same class as I5 but for network switches. It was already true after e198ff9, and the fix makes it the main path on API 37.
  - The docs claim DNS is "actualizados en cada cambio de red" (docs/android.md around line 360). I suggest also overriding `onCapabilitiesChanged` and recomputing through `next()`.

- **Minor #1: `vpn == true`, no underlying candidate and an empty `previous` gives empty DNS, so «Operador» falls back to Quad9 while a physical network has DNS (PrivateDnsMonitor.kt `operatorDns`, `true ->` branch).**
  - Two causes are plausible. The VPN capabilities may lack a physical transport, which gives an empty `transports` list. Or the physical network's DNS may be unreadable.
  - Examples are a service restart with the VPN already default and previous at its initial empty value, or ACCESS_LOCAL_NETWORK-related hiding of local DNS.
  - This is the exact I5 symptom in a narrower case. It is a best-effort limit, and it is logged.

- **Minor #2: transport matching can choose the wrong network (PrivateDnsMonitor.kt `underlyingOf`).**
  - With two Wi-Fi or two cellular networks, or a non-default cellular network with INTERNET, it can pick the wrong one. The implementer acknowledges this. Validated-first reduces it and it does not route traffic, so it only affects which resolver is used.

- **Minor #3: test coverage.**
  - The new tests cover only the pure `DefaultNetwork.next`. `underlyingOf`, the monitor's `next()` and `start()` have no tests (they need Robolectric or fakes).
  - The test titles are meaningful, and the regression test targets the actual failing case.
  - Nothing exercises the transport heuristic, or the VPN-report-after-physical-report sequence end to end.

- Critical: None.

## Out-of-Scope Observations

- `onLost` is intentionally absent (documented). With a stale-DNS risk after a long loss, this relies on the next network replacing the values.
- The report says 3 lint warnings are unseen. Printing the SARIF or lint text in CI would help confirm that NewApi is gone.
- The docs/android.md paragraph is now very long and one line was left unwrapped. It is cosmetic.

## Verdict

All three findings are addressed in the code as far as static review can tell. Strictness and operator DNS are separated correctly, null capabilities and `start()` are handled, and the API 30 call is gated on R with a safe fallback below. The design is sound. I recommend one more change before relying on I5 on API 37: also react to `onCapabilitiesChanged` (Important #1). The API 37 CI run must confirm the fix. Not blocking for the bypass test itself, but it is a real I5 follow-up.
