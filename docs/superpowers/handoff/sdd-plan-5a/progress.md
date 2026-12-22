# SDD ledger — plan: docs/superpowers/plans/2026-12-08-plan-5a-antivirus-de-apps.md

Spec: docs/superpowers/specs/2026-12-08-plan-5a-antivirus-de-apps-design.md (approved 2026-12-08), parent spec v1.
Plan base commit: de35d43. Branch claude/android-antimalware-app-mzchz4.
User decisions after plan: antivirus card = app scanner; new card «Webs de malware» (MALWARE category); shield Protected requires app scanner, Threat on known malware; F-Droid basic + privileged included (controller ruling, told user).

## Pre-flight
Scan table: preflight-scan.md (sonnet). 18 findings; rulings (all applied to the plan text before Task 1):
- Ruling 1: no work-testing dep — WorkManager.initialize under Robolectric with sync executor + mode logic in a plain class — spec/global no new deps — cost: weaker worker test; if impossible T11 reports and controller asks user.
- Ruling 2: constant-memory test moves to T2 (korin-jni, existing counting allocator) — unsafe only in korin-jni — cost: none.
- Ruling 3: order 1→2→3; 5,6,7 (serial dispatch); 8 after 7; 9 after 3,5,8; 10 after 5–9; T4 after 3 — dependencies — cost: none.
- Ruling 4: hash-only mode (trackers=false) in scan_app_files/nativeScanApp; T10 passes fullAnalysis; test DEX not read — spec §2.2/§4 battery — cost: small API param.
- Ruling 5: AppGraph collector turns PackageEvent into scanPackages; test package_event_triggers_scan — spec §2.4 — cost: none.
- Ruling 6: trusted = row!=null && current.signingDigest!=null && equal; test moved to AppScannerTest — spec §11bis — cost: none.
- Ruling 7: T12 emits intent+package extra only, T13 navigates; T10 no-op sink until T12; T11 then T12 serially — shared files — cost: none.
- Ruling 8: system apps' origin = KNOWN_STORE for scoring; calibration cases factory_admin_app_under_root_is_not_high, factory_accessibility_app_is_not_high — spec §4 no flood — cost if wrong: a tampered system app under root scores lower (still hash-checked, still shows reasons).
- Ruling 9a: PACKAGE_UNREADABLE set when facts() throws (not NameNotFound) or apkPaths empty; test — spec §11bis — cost: none.
- Ruling 9b: Samsung/Huawei/Xiaomi (both Xiaomi names) included from consistent secondary sources; T7 tries primary sources and records provenance — a wrong name is a harmless non-matching string, omitting one inflates risk for real store apps — cost if wrong: that store's apps scored unknown origin.
- Ruling 10: forbidden-words test matches whole words (virus, malicios[ao]s?, malicious, limpi[ao]s?, clean, segur[ao]s?, safe) — spec §4 wording; «Seguridad»/«Antivirus» allowed — cost: none.
- Ruling 11: T4 replaces bundled_db_has_eleven_sdks with 60–100 check keeping the 11 original ids — cost: none.
- Ruling 12: KNOWN_MALWARE with any missing hash/tracker issue → status PARTIAL; test — never claim complete — cost: none.
- Ruling 13: VM writes Settings.appScanEnabled only; AppGraph observer drives AppScanScheduler (UpdateScheduler pattern) — single writer — cost: none.
- Ruling 14: notify(tag=packageName, id=ID_BASE); intents distinct via data — no collisions — cost: none.
- Ruling 15: add invalid_dex_is_partial_keeps_hash to T1 — cost: none.
- Ruling 16a: skip unchanged only if stored fullAnalysis == required; test. 16b: rematch recomputes known per file; rows leaving KNOWN_MALWARE are rescanned from APKs — spec §2.4 — cost: an occasional full rescan of a de-listed app.
- Ruling 17: M7 test is a characterisation test; `_` accepted explicitly; M10 doc check — cost: none.
- Ruling 18: minor fix-ups (files lists, EventPump member, AppContent.kt, failureOf→ENGINE_ERROR, limits divergence documented in docs/formats.md, card decision added to spec §10).
- Task 1: BASE b0a3915
  Task 1 implementer: opus ac65f7f55e13f8faa
  Task 1 implementer DONE_WITH_CONCERNS 3d2e9ba; concerns: timing test not in CI (carry to T2), FIFO open race (reviewer weighs)
- Task 1 review (opus): spec ✅; Needs fixes — Important 1: ZIP64 misplaced-locator fallback in zip crate unbounded time+memory (measured 1.29 GB @32 MiB). Minors: 2 FIFO/second open, 3 timing test not in CI, 4 test gaps.
  Ruling: fix round 1 = I1 + Minors 2,3,4 (always-on security scanner, prevention first). Minor 2: open each path once, fstat is_file, reuse handle; O_NONBLOCK open via enabling rustix feature "fs" (same crate/licence, not a new dependency) with cfg fallback — cost if wrong: one more rustix feature compiled.
  Task 1: minor (deferred): walk_zip nested in-memory archives share the zip ZIP64 fallback behaviour → Plan 5b (files) / final review.
  ⚠️ path limits (≤64 abs paths ≤4096 B): owned by Task 2 (JNI boundary) — carry into T2 dispatch.
- Task 1: fix round 1/5 (4 addressed, 0 open; commits 3d2e9ba..e218c0f). Task 1: minor (deferred → carried to T2): FIFO test should be cfg(linux|android).
Task 1: complete (commits b0a3915..e218c0f, review clean)
- Task 2: BASE e218c0f
  Task 2 implementer: opus a36af6ef7ff7e5341
  Task 2 implementer DONE_WITH_CONCERNS f79baff,51fe529 (Kotlin FakeFilterNative not compiled locally → CI)
- Task 2 review (opus): spec ✅, Approved, 0 C/I. ⚠️ Kotlin FilterTestSupport + Gradle/Robolectric only verified by CI (check run on 51fe529).
  Task 2: minor (deferred): JNI path-check order differs from docs (length/type before absolute); match_hashes double copy (~12.8 MB peak, comment says 6.4); check_list_path stat→open FIFO window (app-private path); fuzz fixture tmp dir not removed; pre-existing tunnel_packet.rs not rustfmt-clean.
Task 2: complete (commits e218c0f..51fe529, review clean; CI pending)
- Task 3: BASE 51fe529
  Task 3 implementer (sonnet a9b8da6366c743194) DONE c27b44e
- Task 3 review (sonnet): spec ✅ Approved 0 C/I. Minors deferred: names() reparses each call; String(bytes,UTF_8) lenient; no AppGraphTest for trackerSignatures; long docs line.
Task 3: complete (commits 51fe529..c27b44e, review clean; CI pending)
- Task 4: BASE c27b44e
  Task 4 implementer: opus a4cb9afedd0c5f3bc
  Task 4 implementer DONE_WITH_CONCERNS 79046bf (opinion favourable, 10 conditions), 23b3515 (61 sigs)
- Task 4 review (opus): spec ❌ (opinion conditions 6/7) — Important: 1 facebook appevents in facebook-core (Login apps mislabelled ads); 2 admob prefix covers gms.ads.identifier (false positive with Adjust/AppsFlyer); 3 two signatures did not meet condition 7 → out. Minors: Vungle v7 prefix, AI-selection note in opinion, BOE recheck (→ T17), provenance of one signature, identifier regression test.
  Ruling: fix round 1 = I1–I3 + Minors 1,2,4,5; Minor 3 (BOE pinpoints) → Task 17 legal review. Count may drop to 60 — keep ≥60 by adding clear-category SDKs verified from vendor docs.
- Task 4: fix round 1/5 (7 addressed, 0 open; commits 23b3515..f914597). 63 sigs. Deferred: BOE pinpoints (art. 37 LM, 133 TRLPI) → T17; opinion condition 10 (neutral UI wording) → T13/T17; Airship root prefix inferred from subpackages (accepted).
Task 4: complete (commits c27b44e..f914597, review clean)
- Task 5: BASE f914597
  Task 5 implementer: sonnet a75a73aff0e48de36
  Task 5 implementer DONE_WITH_CONCERNS eed3202 (nothing compiled locally; no RED)
- Task 5 review (sonnet): spec ✅ Approved 0 C/I. DDL matches entities column-for-column.
  Ruling: no throwaway mutation commit on the shared branch (pushes only to this branch, would add noise commits) — accept the reviewer's argued RED for MigrationTest — cost if wrong: a migration test that can't fail; final review re-checks.
  Carry to T10: Minor 2 (one corrupt JSON cell breaks all()/observeAll() — decode per row, treat as unscanned) and Minor 3 (chunk IN(:names) ≤ 900 for API 26–29). Carry to T11: Minor 5 (ScanCursorStore.cursor IOException must be contained by collectors). Deferred: Minor 4 (ORDER BY label untested), Minor 6 (fake room_master_table row/comment).
Task 5: complete (commits f914597..eed3202, review clean; CI pending)
- Task 6: BASE eed3202
  Task 6 implementer (sonnet a74ce73a97fa6e8f4) DONE_WITH_CONCERNS de36170 (SuperSU name unverified; <queries> added)
- Task 6 review (sonnet): spec ✅ Approved 0 C/I. Ruling: accept SuperSU name unverified (documented; wrong name never matches). Ruling: fix round 1 for Minors 1–3 (Looper check inside try, restore interrupt, close streams) — cheap hardening, prevention first — cost: one small round. Minor 4 (deprecated getPackageInfo) → watch CI lint. Carry to T7: remove/mark redundant <queries> once QUERY_ALL_PACKAGES lands; call RootSignals.check() once off main thread.
- Task 6: fix round 1/5 (3 addressed; commits de36170..4a307e9); re-review flagged flaky interrupt test → 8a89a8b (sleep 30, 20/20 local). Ruling: no re-review for a one-line test change; CI proves it.
Task 6: complete (commits eed3202..8a89a8b, review clean; CI pending)
- Task 7: BASE 8a89a8b
  Task 7 implementer: opus a2f7ef953b576ac75
Task 7: implementer DONE_WITH_CONCERNS (commit 0218bb1). Concerns routed:
 - C1 getChangedPackages null también cuando no hay cambios → Ruling: llevar a Tarea 10/11 (distinguir con bootCount; nulo sin reinicio = sin cambios, no reconciliación completa) — coste si mal: reconciliación completa en cada pasada tranquila (batería).
 - C2 declares* no nulos: fallo de lectura principal = app ilegible → Ruling: aceptado (coherente con "unknown" global) — coste: app marcada sin escanear.
 - C3 fallo leyendo instalador = origen UNKNOWN igual que sideload → Ruling: llevar a Tarea 8 (no puntuar H/M por origen si la lectura falló; distinguir FAILED de UNKNOWN) — coste: falso aviso de origen.
Task 7 review: spec ✅, quality Approved, 0 Critical/Important, 6 Minor → aplazados:
 - m1 (=C1) → Tarea 10/11 (bootCount).
 - m2 (=C3) → Ruling: en Tarea 8 añadir distinción "origen ilegible" (p.ej. InstallOrigin.UNREADABLE o campo nullable) para que M-regla de origen no puntúe — coste si mal: aviso falso de "fuera de tienda".
 - m3 comentario applicationInfo nulo; m4 huecos de test (bootCount unknown, fallo accesibilidad/device-admin, fallback etiqueta); m5 test originOf sobre todo INSTALLERS; m6 safeLog con nombre de paquete → Tarea 15 (deuda Kotlin).
 - ⚠️ lint tools:ignore / merge / Robolectric Gradle / APK pinned → CI en curso.
Ruling (Tarea 8, C3/m2): añadir `InstallOrigin.UNREADABLE` (tercer valor) en AppFacts.kt; InstalledApps lo asigna cuando falla la lectura del instalador; RiskScorer: UNKNOWN_SOURCE solo con `origin == UNKNOWN` (UNREADABLE no puntúa). Prueba nueva `unreadable_origin_is_not_unknown_source` + test en InstalledAppsTest — por qué: no acusar de "fuera de tienda" sin saberlo (spec §4, no llenar de riesgo alto) — coste si mal: un troyano cuyo instalador no se lee baja de nivel (poco probable: la lectura falla solo por errores raros del sistema).
CI 0218bb1: android falló en "prueba APK signing (throwaway key)" por curl (92) HTTP/2 INTERNAL_ERROR al descargar JDK (infra) → rerun-failed-jobs run 48121785728.
Task 7: complete (commits 8a89a8b..0218bb1, review clean; CI verde tras rerun)
Task 8: BASE 0218bb1
Task 8: implementer dispatched (opus), agent a45fc8119cef7238d
Task 8: implementer DONE_WITH_CONCERNS (commit 7ee5e10).
 - C1 H1 sin exención de origen/sistema → Ruling: se mantiene — spec §10 (usuario): «si el móvil está rooteado, se analizan todas por igual»; las apps del sistema solo se puntúan con root o ajuste manual, y una app de /system con accesibilidad+superposición+SMS en un móvil rooteado es justo el caso a vigilar — coste si mal: aviso alto sobre un asistente de fábrica en móviles rooteados (el usuario puede "Confiar").
 - C2/C3 aceptados (conforme al brief). C4 textos en inglés y «Pide…» → Tarea 17 (revisión legal). C5 test depende de Robolectric → aceptado (falla de forma visible).
Task 8 review: spec ✅, quality Approved, 0 Critical/Important. Minor H1-fábrica ya cubierto por ruling C1 (se mantiene; documentar el caso en Tarea 15 con un perfil `factory_assistant_with_sms_under_root_is_high` que fije la decisión). Resto de menores → Tarea 15.
 - Carry Tarea 10/13: persistir y mostrar InstallOrigin.UNREADABLE como «origen desconocido», nunca «fuera de tienda».
Task 8: complete (commits 0218bb1..7ee5e10, review clean; CI verde)
Task 9: BASE 7ee5e10
Task 9: implementer dispatched (opus), agent a0f28958aa8ff9efb
Task 9: implementer DONE_WITH_CONCERNS (commit 3e69d9c).
 - C1 ScanEngineException(failure)+failureOf(Throwable) extra → Ruling: aceptado (necesario para distinguir ENGINE_UNAVAILABLE/NO_HASH_LIST). Carry Tarea 10: catch Exception, relanzar CancellationException, failureOf(e).
 - C2 elecciones conservadoras (paths vacío ⇒ PACKAGE_UNREADABLE; risk null ⇒ FAILED; JSON incoherente ⇒ ENGINE_ERROR; UnsatisfiedLinkError ⇒ UNAVAILABLE) → Ruling: aceptadas (nunca declaran completo sin serlo).
 - C3 import de filter.safeLog → Ruling: aceptado; mover safeLog a paquete común en Tarea 15 si molesta.
 - Nota: kt-test.sh del scratchpad ya no compila (fuentes ajenas); KorinNativeHostTest → CI.
Task 9 review: spec ✅, quality Approved, 0 Critical/Important.
 - Carry Tarea 10: (a) guardar motivo de fallo cuando decide da FAILED sin failure (risk null / files vacío); (b) `failure` solo de issue de archivo, nunca de trackerIssues; (c) hex sha256 → bytes antes de match; (d) apps con >64 rutas: trocear en lotes de ≤64 o marcar PACKAGE_UNREADABLE (nunca ENGINE_ERROR silencioso).
 - Menores (doble duplicado, 2 tests, carrera fichero hashes, Error≠ULE, safeLog en salida test) → Tarea 15.
CI 3e69d9c: verde. Usuario (2026-12-08): «Ahora quiero que sea /advisor fable 5.2 el director del proyecto» → desde aquí las rulings, cierres de tarea y revisión final los decide un agente Fable 5.2 (director); el controlador ejecuta.
Usuario (2026-12-08): «todo actualizado a la última versión o la más adecuada… sin fallos de seguridad por no estar actualizado» → auditorías de solo lectura lanzadas (Android/Gradle/CI y Rust); al volver, el director decide qué se actualiza y en qué tarea (antes de seguir con T10 si hay vulnerabilidades).
Director (Fable 5.2) decisiones-1 → director-decisions-1.md:
 - Rulings T7–T9 confirmadas salvo OVERRIDE: carry "persistir/mostrar UNREADABLE como origen desconocido" anulado (sin columna de origen; T13 muestra origen solo vía UNKNOWN_SOURCE).
 - C1 bootCount → solo Tarea 11 (cambia contrato changedSince: nulo mismo arranque = sin cambios; lectura fallida = reconciliar).
 - Tarea 10 añadidos: rescore() solo-hechos desde reconcile() y pasada de 15 min (T11); selfPackage; sello hora lista hashes antes de open(); lista nueva ⇒ re-match sin releer; fallos persistentes reintento diario; un fallo nunca borra un resultado válido; >64 rutas en lotes, tope 256; capturar LinkageError; minors T5 (fila JSON corrupta, IN ≤900).
 - Carry T12: resumen agrupado en primer análisis. Carry T17: suplantación de nombre de instalador.
Task 9: complete (commits 7ee5e10..3e69d9c, review clean; CI verde) — cerrada por el director.
Task 10: en espera de las auditorías de dependencias (si hay vulnerabilidades, van antes).
Auditoría Android: APK sin vulnerabilidades conocidas; 10 transitivos de build/test con avisos (bcprov 1.80.2 vía AGP 9.5.3 crítico, Guava, httpclient, jose4j, jdom2, logback vía ktlint, plexus-utils, commons-lang3). Actualizable ya: ktlint-gradle 14.2.0→15.0.0. AGP 9.5.3 = último estable (9.6.0 alfa). Rust 1.97 vs 1.100.1 (rust-toolchain.toml) → ver auditoría Rust. Pendiente decisión del director.
Auditoría Rust: 0 vulnerabilidades (105 crates). Recomienda: cargo update semver (7 indirectos + getrandom 0.4.4), sha2 0.10.9→0.11.3 (trae crates indirectos nuevos MIT/Apache, quita generic-array), serde_json mínimo 1.0.157 en 4 manifiestos (RUSTSEC-2026-0649/0650/0659), toolchain 1.97→1.100.1 (requiere arreglar 6 lints chunks_exact y fetch_update→try_update). Pasa a decisión del director.
Director decisiones-2 (dependencias) → director-decisions-2.md. Orden: D1 (Rust, 5 commits) → D2 (ktlint motor 1.8.0, plugin 14.2.0; 15.0.0 ≥2026-12-22) + D3a (regenerar verification-metadata) → Tarea 10 → D3b (restricciones AGP) → G1 (guardia semanal OSV). D3 y G1 antes de la revisión final del 5a. sha2 0.11: crates indirectos nuevos NO cuentan como dependencia nueva (se informa al usuario; revertir commit 2 si discrepa). CVE 2026 "reportados por OSV" hasta verificación.
D1: BASE 3e69d9c
Verificación CVE (OSV): los 9 IDs existen con alias esperados (uno es CVE-2025-67030). Versiones en uso dentro del rango afectado salvo KGP (falso positivo). GitHub/NVD 403 → solo OSV; 2ª confirmación en G1. Carry D3b: OSV da guava corregida como 33.7.2-android, comprobar que 33.7.2-jre también está corregida (mismo release) antes de fijarla. logback: arreglo solo en 1.5.x (1.3.16 afectada).
D1: implementer DONE_WITH_CONCERNS (8a19b63 1af8252 d3722bf 3102413 4623611). 520 tests; sha2 0.11 −2.2 % x86_64; fuzz 4×60 s OK.
 - C1 docs históricos con "Rust 1.97" → Ruling: no se tocan (registro histórico); global-constraints.md actualizado a 1.100.1.
 - C2 NOTICE actualizado → aceptado (lista real de crates). C3 → CI. C4 medida arm64 → carry Tarea 15 (autocomprobación al abrir motor) / E2E Tarea 16.
D1 review: spec ✅, quality Approved, 0 C/I (d3722bf equivalente en 40.000 entradas). Ruling: plan 5a línea 16 «Rust 1.97» se corrige dentro de D2 (es el plan activo, no histórico). Esperando CI 4623611.
D1 CI 4623611: android ROJO — korin-jni JVM tests: no libkorin_jni.so (cdylib_dir asume target/<profile>/deps; Cargo 1.100 cambia la ubicación del binario de test). Fix round 1 → implementer D1 reanudado.
D1 fix round 1: 121c3e0 (jvm.rs pide la ruta del .so a cargo build --message-format=json). Nota: los tests JVM se saltaban en local sin KORIN_REQUIRE_JVM=1 → exigirlo en los gates de futuras tareas Rust/JNI.
D1 re-review fix1: resuelto, 0 C/I. Esperando CI 121c3e0.
CI 121c3e0: JVM tests ✅ 18/18; android rojo por SerialCommandsTest «a queue whose scope ended completes every job - nobody waits forever» TimeoutCancellation (Kotlin no tocado por D1) → rerun + investigación de causa raíz (posible carrera real en SerialCommands).
SerialCommands: BUG REAL (a) — canal entrega el comando al consumidor y si el scope se cancela antes de despertar, el comando se pierde y join() espera para siempre; además un comando ya encolado podía arrancar tras cancelar. Fix 1800417 (onUndeliveredElement completa el job + ensureActive antes de cada comando). Antes: 35/500 pérdidas; después 0 en 60.000 iteraciones.
CI 121c3e0 rerun: verde completo (confirma que el fallo de SerialCommands era intermitente).
SerialCommands review: Approved, 0 C/I (verificado contra coroutines 1.11.0 real; 0/300 pérdidas vs 12/300). Menores M1 (complete() con handler que lanza), M2 (comando descartado parece completado; pending.finish dentro del comando), M4 (comentario) → Tarea 15. M3 (comando que nunca vuelve bloquea la cola; timeout por comando) → decisión del director.
D1: complete (commits 3e69d9c..121c3e0, review clean, 1 fix round). SerialCommands fix 1800417: complete (review Approved, CI verde).
D2: BASE 1800417
D2: implementer DONE_WITH_CONCERNS (778f8e7, ebce8d0). ktlint 1.8.0 CLI: 120 hallazgos en 23 ficheros → 0 (solo formato; 3 comentarios recolocados a mano; paréntesis FilterState.kt:112 = misma precedencia). CLI sin sha256 publicado y firma GPG no verificable (clave ausente) → solo herramienta local; CI usa el plugin vía Gradle con verification-metadata. Reglas comunes actualizadas a 1.8.0. NO se sube aún: va con D3a (los artefactos de ktlint 1.8.0 no están en verification-metadata).
D3a: BASE ebce8d0
D2 review: spec ✅, quality Approved, 0 C/I (solo formato verificado hunk a hunk). Pendiente CI con metadatos (tras D3a).
Director decisiones-3 (SerialCommands M3/M2): timeout 5000 ms por comando (desde que arranca, en corrutina propia; al límite se cancela, se registra y la cola sigue); sin guarda de reentrada; job completa normal si terminó y cancelado si descartado/abandonado; pending.finish() pasa a la finalización del job (una vez). Nueva tarea S1 tras D2/D3a y antes de Tarea 10 (brief en director-decisions-3.md; M1/M2/M4 salen de T15). Carry T10: transacciones Room cortas.
D3a: implementer DONE_WITH_CONCERNS (c3a0b4f). Ruling: aceptado --dependency-verification lenient SOLO en el paso de informe (no escribe metadatos; :app:dependencies resuelve configuraciones no usadas) — coste si mal: ninguno sobre la verificación real. Carry D3b: contrastar informe con entradas .jar de los metadatos regenerados.
ROJO A PROPÓSITO: 778f8e7, ebce8d0, c3a0b4f (ktlint 1.8.0 sin metadatos) — se suben juntos; el commit de metadatos regenerados los pondrá en verde. Tarea 10 no se sube encima de un rojo.
D3a review: spec ✅, quality Needs fixes — I1 subida de metadatos con always() antes del check; I2 entradas quitadas y re-añadidas pierden el pin → fix round 1 (subida solo si success; baseline congelado ebce8d0). El artefacto de la ejecución en curso NO se usa.
D3a fix round 1: c461d60 (subida solo si success; baseline ebce8d0; 4 menores). ROJO A PROPÓSITO también (ktlint sin metadatos).
D3a re-review fix1: 6/6 resueltos, 0 C/I. Carries: (a) mover VERIFICATION_BASELINE_REF al commit de metadatos verde tras D2/D3a (y tras D3b); (b) ::add-mask:: de la cabecera de auth → Tarea 15/G1; (c) si la rama se aplasta y borra, ebce8d0 puede dejar de existir → revisar baseline al integrar.
Regeneración c461d60: FALLÓ en :app:detekt (MaxLineLength DistrustedCas.kt:274 tras reformateo ktlint) + 3 avisos kotlinc «Expression is unused» por '-> { Unit }'. Sin metadatos publicados (el gating funcionó). D2 fix round 1 → implementer D2.
D2 fix1 ddcff46 re-review: resuelto, 0 C/I. Regeneración manual run 48155015143 en curso.
Metadatos regenerados 2aa7253 (+58 ktlint 1.8.0, −136 obsoletas, 0 sha256 cambiados). Esperando CI completa: cierra D2/D3a si verde.
S1: BASE 2aa7253
CI 2aa7253: verde (core, android). D2: complete (1800417..2aa7253 incl. ddcff46, review clean, 1 fix round). D3a: complete (c3a0b4f, c461d60; review fixed round 1).
Ruling: NO mover VERIFICATION_BASELINE_REF a 2aa7253 — se perderían los pines de las 136 entradas podadas (solo en ebce8d0); las 58 nuevas ya están protegidas por la comparación con el fichero comprometido mientras sigan en él. Carry G1: admitir varias referencias base (lista) y añadir 2aa7253 a ebce8d0 — coste si mal: una entrada nueva podada y re-añadida se aceptaría en primer uso.
Siguiente: S1 (en curso) → Tarea 10 → D3b → G1.
S1: implementer NEEDS_CONTEXT (91f6abe, no subido): 26/26 + 104.000 ejecuciones de estrés sin fallo; DataStore 1.3.0 verificado (FIFO). Rompe RestartRaceTest on_off_on/off_during_start (20/20) porque follow corre entre dos comandos encolados. Consulta al director: opción A (Unconfined en el arnés) vs B (UNDISPATCHED, descartada por reintroducir cuelgue).
Director S1 ruling: intercalado legítimo (follow entre comandos). Ni A global ni B: Android(scope, atOnce=false); on_off_on/off_during_start con atOnce=true sin tocar; + on_off_on_seen/off_during_start_seen en arnés por defecto; commit test aparte sobre 91f6abe. Implementer S1 reanudado.
S1: DONE (91f6abe, f25db96). RestartRaceTest 2×200 ejecuciones de clase sin fallo; modo opuesto falla 20/20.
S1 review: spec ✅, quality Approved, 0 C/I. 7 menores (KDoc multihilo, handler interno que lanza en cancel, inicio del límite, error de arranque tras apagar, comentario test 4, limitMs sin validar, !! en RestartRaceTest) → Tarea 15. Esperando CI f25db96.
S1: complete (2aa7253..f25db96, review clean; CI verde).
Task 10: BASE f25db96
Task 10: implementer dispatched (opus) agent abce4ab2dec68d2aa. D3b: lanzado en worktree aparte (base f25db96).
D3b: implementer DONE_WITH_CONCERNS (44252e2 en rama de worktree worktree-agent-ac34c668e108964a2, padre f25db96). Las 7 filas resueltas en versión vulnerable → restricciones en buildscript raíz + androidLintTool de :app. C3: Guava 33.2.1-jre (alta) sigue en ksp*KotlinProcessorClasspath vía room-compiler 2.8.5 → decisión del director (excepción en G1 o permitir restringir ksp*). Ruling: D3b se integra con cherry-pick DESPUÉS de que la Tarea 10 entregue (no mover HEAD bajo el implementador; no se suben ramas extra).
D3b review: spec ✅, quality Approved, 0 C/I. Menores: nombres KSP reales = _agp_internal_*_kspClasspath y kspDebug/kspPrueba/kspRelease (para la decisión Guava/G1); duplicación aceptable; jose4j 'menor corregida' impreciso → T15. Antes del cherry-pick: confirmar que T10 no toca android/app/build.gradle.kts.
Task 10: implementer DONE_WITH_CONCERNS (6fe266d). 77 JUnit + 2 Robolectric; 24 mutaciones detectadas.
 - C1 sumidero de avisos recibe cada upsert → carry T12: AlertPolicy avisa solo en cambio de veredicto.
 - C2 lastFullReconcileMs lo escribe reconcile() → carry T11: solo leer.
 - C3 obsoleto = hora de lista distinta (también retroceso) → aceptado.
 - C4 fila válida conservada si facts() falla en evento de paquete → aceptado (reconcile lo corrige).
 - C5 límites del motor por lote (hasta 4×90 s / 4×512 MiB por app) → aceptado provisionalmente; al director con T11.
 - C6 AppScanner.kt ~780 líneas con supresiones detekt → T15 (dividir si el director lo decide).
Task 10 review: spec ✅, quality Needs fixes — I1 lote fallido pierde coincidencia de malware de lotes previos; I2 rescore baja veredicto por hechos desconocidos (null=off) → fix round 1 (implementer reanudado). 11 menores en el review.
Task 10 fix round 1: 895ca5b (I1, I2 + menores 1,2,5,6,8). Menores 3,9,10 → T15; 4 (margen 24 h) → director/T11.
Task 10 re-review fix1: 7/7 resueltos, 0 C/I. Carry T11/T13: un escaneo forzado o actualización de app reescribe sin la retención de bajada (hecho desconocido cuenta como ausente) → al añadir "forzar" en T11/T13, aplicar la misma retención o marcar el motivo como desconocido. Menores nuevos (motivo apoyado en hecho desconocido se pierde en reescritura mismo nivel; retención global si un *_ACTIVE falla siempre; docs sin reajustar) → T15.
Task 10: complete (f25db96..895ca5b, 1 fix round, review clean; CI verde).
D3b cherry-pick sobre 895ca5b. ROJO A PROPÓSITO hasta regenerar metadatos.
Director decisiones-4 → director-decisions-4.md: T11 con añadidos pegables (7 desajustes con T10 corregidos; primer commit aparte: retención de bajada en record); sin margen extra 24 h (peor caso <48 h documentado); límites por lote se mantienen (+ comprobación de cancelación entre llamadas en T11); Guava → nueva tarea D3c (restringir solo ksp; verificar línea reproducible: <sha256> igual al padre; si falla, revertir + excepción hasta 2027-03-08); G1: lista de baselines append-only + ::add-mask:: en 20 checkouts; AppScanner (851 líneas) se divide en T15 (+ N1/N2). Carry T13: colectores de cursor contienen IOException; reintento por app = scanPackages forzado. Comprobar hash APK reproducible de D3b vs 895ca5b.
Orden: metadatos D3b → T11 → D3c → G1 → T12...
Metadatos D3b: 07b89af (+18 corregidas, −29 vulnerables, 0 sha256 cambiados). Nota: checker-qual baja 3.43.0→2.5.8 (anotaciones, vía Guava 33.7.2) — que lo mire G1/revisión final.
CI 07b89af verde. Huella APK reproducible idéntica a 895ca5b (e9cf887b…259afd) → el APK no cambia. D3b: complete (1fc1d67, 07b89af; review clean).
Task 11: implementer DONE_WITH_CONCERNS (9250f68, d96f964). JVM 117/117, Robolectric 141/141 (WorkManager 2.12.0 real).
 - C1 enable() también lanza reconcile si el primer análisis ya está hecho → Ruling: aceptado (evita perder apps instaladas con el módulo apagado hasta 24 h; coste: un reconcile barato deduplicado por arranque).
 - C2 executor de 2 hilos en el test del worker → aceptado (WorkManager rechaza el hilo principal).
 - C3 FULL no guarda secuencia → aceptado (un reconcile extra barato); anclar en FULL → T15 opcional.
 - C4 AppScanner ~878 líneas → división en T15. C5 nombre de test engañoso → T15. C6 abrir la app encola reconcile con módulo apagado (no hace nada) → T15.
Task 11 review: spec ✅, quality Needs fixes — I1 (del plan): «Pausar» no pausa y FULL no posee la primera pasada (CHANGES/RECONCILE la hacen en segundo plano sin notificación). 7 menores. → director.
Ruling (director, Task 11 fix round 1): solo FULL reconcilia mientras initialScanDoneMs==null; RECONCILE≡CHANGES; «Pausar» persiste firstScanPausedMs sin caducidad; eventos de paquete se siguen analizando en pausa; arreglar M1,M2,M5,M7; M3 KDoc ahora + Task 15; M4 rechazado; M6→Task 13; acción en notificación→Task 13 — ver director-decisions-4.md — coste si erróneo: rehacer el ciclo de vida del primer análisis.
Task 11 CI (d96f964): core ✅ android ✅. Fix round 1 → implementador (BASE d96f964).
Task 11 fix round 1: 29f4be7 (DONE_WITH_CONCERNS menores) pushed → re-review.
Task 11 re-review (29f4be7): APPROVED WITH MINORS — I1,M1,M2,M3(KDoc),M5,M7 addressed; nuevos menores N1 (Reanudar tras Pausar puede dejar FULL sin dueño), N2 (actualización de notificación tardía), N3 (test de borrado de pausa) → director.
Ruling (director, Task 11 close): fix round 2 para N1–N3 (startFull siempre REPLACE; actualizaciones de notificación en NonCancellable + cancelAndJoin; test full_run_clears_a_pause_written_during_the_pass). Cierre automático si la re-revisión no tiene Critical/Important y CI verde; menores nuevos → Task 15. BASE 29f4be7.
Task 11 CI (29f4be7): [exited with code 0]
CI 29f4be7: core FAILED solo por cargo-deny yanked serde/serde_core/serde_derive 1.0.229 (retirada aguas arriba; existe 1.0.230). Android ✅. Pendiente: commit de lockfile serde→1.0.230 tras el round 2 de la Tarea 11 (no implementadores en paralelo).
Task 11 fix round 2: 247cb61 pushed → re-review.
Task 11 re-review 2 (247cb61): APPROVED, N1–N3 addressed; menor solo-emulador (update que no retorna) ya en lista del emulador. Cierre pendiente de CI verde (requiere el bump de serde).
serde 1.0.230: 7b4ec2d pushed (core + fuzz lockfiles; fmt/clippy/test ok; deny → CI).
CI 7b4ec2d: lists ✅ core ✅ android ✅.
Task 11: complete (commits 6fe266d..247cb61 [9250f68,d96f964,29f4be7,247cb61], review clean tras 2 rondas; menores → Task 15/emulador; Task 13 lleva «solo Pausar en RUNNING, botones deshabilitados en vuelo»).
D3c: implementador lanzado (BASE 7b4ec2d).
Huella APK reproducible en 7b4ec2d (base D3c): ccc497d29324346d2daddb6e2b1b72c2f2c346d97615f20bcadd4ed6c0efcb32
D3c commit 1: 9504f1a pushed; regeneración de metadatos lanzada.
D3c checks (9504f1a): 1) huella APK ccc497d2…cb32 = padre ✅; 2) las 6 rutas KSP resuelven Guava 33.7.2-jre, ninguna en runtime de release ✅; 3) android CI verde (tests DAO/Migration) ✅; 4) metadatos: solo 42 líneas eliminadas (guava 33.2.1, failureaccess 1.0.2, error_prone 2.26.1, checker-qual 3.42.0), nada añadido ✅. Metadatos e6c3f27 pushed → CI.
CI e6c3f27 verde → revisión D3c.
D3c: complete (9504f1a, e6c3f27; review clean; 2 menores de redacción → Task 15). Siguiente: G1.
G1: implementador lanzado (BASE e6c3f27; baselines ebce8d0, 2aa7253, 07b89af, e6c3f27; sin línea Guava en excepciones).
G1: 95a3af4, 3e01bed pushed (OSV local: 407 módulos, solo los 3 logback exceptuados). Carry (c): en la integración, cada baseline ref (ebce8d0, 2aa7253, 07b89af, e6c3f27) debe seguir existiendo; un squash merge que borre la rama los pierde → merge que conserve commits o sustituir la lista por commits alcanzables desde main; decide el director al terminar la rama.
G1 review: spec ✅ (desviación ítem 2 para Actions → ratificar), quality Approved; menores M1 (Actions falla abierto), M2, M3, M4 → director.
Ruling (director, G1 close): desviación ítem 2 ratificada (Actions: rangos X.Y.Z propios, lo no decidible = afectado); M1–M4 se arreglan ya (M3 ampliado: todas las acciones fijadas por SHA consultadas por paquete); ítem 11 = la ejecución de dependencies.yml del commit del arreglo; cierre automático si re-review sin C/I + CI verde + salida del ítem 11 en el registro. BASE 3e01bed.
G1 fix round 1: ed04648 pushed → re-review + CI (ítem 11).
G1 re-review (ed04648): APPROVED, M1–M4 addressed; menores O1 (rango ECOSYSTEM sin introduced falla abierto), O2 (surrogate → exit 1) → Task 15. Cierre pendiente de CI + ítem 11.
G1 ítem 11 (segunda confirmación CVE desde runner de GitHub, run 48200580078 sobre ed04648, dependencies ✅): 407 módulos Gradle (.jar/.aar, versión exacta) + 10 acciones; avisos encontrados: 3, todos exceptuados hasta 2027-03-08: logback-core 1.3.16 GHSA-jhq6-gfmj-v8fx (CVE-2026-10532, LOW), GHSA-p47f-322f-whfh (CVE-2026-9828, LOW), GHSA-qqpg-mvqg-649v (CVE-2026-1225, LOW). Notices: dtolnay/rust-toolchain sin versión (core.yml:43, :137); cargo update --dry-run: 0 pendientes en core y core/fuzz; Rust 1.100.1 = stable actual. Run de 3e01bed (48199443048) superado. release.yml en 3e01bed: solo dry-run (sin secretos, nada publicado), verde.
CI ed04648: lists/dependencies/core ✅; android ❌ en emulator (37.2, ps16k): la app se cerró con ForegroundServiceDidNotStartInTimeException en filter.EgtKorinVpnService (startForegroundService sin startForeground a tiempo). Mismo código de app pasó en 3e01bed → intermitente; G1 no toca la app. Log: scratchpad/emu-fail.log. → depuración sistemática (S2).
S2: causa raíz = stopSelf() simple tras Off deja caer un startForegroundService pendiente en off/on rápido (FilterEndToEndTest.quick_off_on_ends_active); arreglo dbd3ba0 stopSelf(startId) pushed → revisión + CI.
S2 review (dbd3ba0): causa raíz ✅, quality Approved. Ruling: menores M1 (comentar el orden escribir→comprobar / marcar→leer en ServiceStarts.kt:50-53,:63), M2 (KDoc follow FilterRunner.kt:575), M3 (comentario hook test), M4 (variantes error/revoke en RestartRaceTest) → Task 15 — son documentación/tests sin cambio de comportamiento — coste si erróneo: una regresión futura silenciosa hasta Task 15. Cierre S2 pendiente de CI.
CI dbd3ba0: core ✅ android ✅ (emuladores incl.). S2: complete (dbd3ba0; review clean; 4 menores → Task 15). G1: complete (95a3af4, 3e01bed, ed04648; review clean; O1, O2 → Task 15; ítem 11 en el registro).
Ruling (director, T12 → director-decisions-5.md): malware conocido nunca agrupado ni silenciado; riesgo alto en un grupo, solo el primero suena por ejecución, resumen silencioso desde 2 (AppAlerts.batch alrededor de graphRun); aviso solo en transición/hash nuevo/firmante cambiado; onRemoved desde AppScanner.delete; intents: T12 analiza y abre diálogo solo para fila KNOWN_MALWARE no admin, T13 navega; canal app_alerts lo crea T12; sin nombre de app en versión pública. Costes aceptados para el informe final al usuario: un sonido por ejecución para riesgo alto; sin aviso posterior si faltaba el permiso de notificaciones. Task 12: implementador (opus) lanzado, BASE dbd3ba0.
Task 12: implementador cortado por límite de API (5 h); reanudado 05:10 UTC con el trabajo sin confirmar en el árbol (BASE dbd3ba0).
Task 12: 7187044 pushed (DONE_WITH_CONCERNS) → revisión + CI.
Task 12 review (7187044): spec ✅, quality Approved; menores 1 (suppress nuevo en AppScanner.delete vs guarda de crecimiento), 2 (lote de todo el proceso / docs), 3 (carrera en batch, hoy imposible), 4 (resumen desfasado → emulador T16), 5 (quitar confianza no avisa → T13); ⚠️ CI/emulador. → director.
Ruling (director, Task 12 close): fix round 1 — helper contenido común write/delete (sin suppress nuevo en AppScanner.kt); bandera de lote como elemento de contexto de la corrutina del worker (elimina menores 2 y 3); fallback definido. Carries: menor 5 → T13 («Ya no confío» en HIGH ¿avisa?); menor 4 → emulador T16. Cierre automático si re-review sin C/I y CI verde. T13 se despacha tras este commit (ambos tocan docs/android.md). BASE 7187044.
CI 7187044: 48236248642 core completed failure; 48236248490 android completed success
CI 7187044: android ✅; core ❌ en «scripts unit tests»: fixtures de scripts/test_check_apk_manifest.py sin REQUEST_DELETE_PACKAGES (lista esperada actualizada por T12). → añadido al fix round 1 de T12.
Task 12 fix round 1: 7d4c5dc pushed (incluye fixture de test_check_apk_manifest) → re-review + CI. common-rules: añadido gate de scripts.
Director T13 additions (director-decisions-5.md A–I): opus/opus, 2 commits; 11 desvíos del brief; decisiones: «Ya no confío» no avisa; conceder notificaciones después no re-publica; sin acción Pausar en notificación; POST_NOTIFICATIONS al activar el escáner; reintento por app = scanPackages(force) solo en FAILED/PARTIAL. Rulings del controlador (confirmados): amenaza requiere módulo activo; AppsGap {OFF, FIRST_SCAN_PENDING, FIRST_SCAN_PAUSED}; apps del sistema con KNOWN_MALWARE/HIGH suben a la sección principal — coherentes con el spec (no alarmismo, sin ocultar amenazas) — coste si erróneo: retoque de UI. T13 se despacha tras la re-review de T12 (no mover HEAD bajo un implementador).
Task 12 re-review (7d4c5dc): APPROVED, menores 1–3 addressed, sin abiertos. Cierre pendiente de CI. Task 13: implementador (opus) lanzado, BASE 7d4c5dc.
CI 7d4c5dc: lists ✅ core ✅ android ✅.
Task 12: complete (commits 7187044, 7d4c5dc; review clean tras 1 ronda; menor 4 → emulador T16; menor 5 → T13 (resuelto: no avisa); costes C5/F4 → informe final al usuario).
Task 13: 7859320, c54a66c pushed (DONE; commit 1 no estrictamente test-first) → revisión + CI.
Task 13 review (c54a66c): spec ✅, quality Approved; 12 menores (1 refresco perdido, 5 show() borra banderas, 7 colectores terminan, 8/9 botones, 10 nombres de split → T17, 12 banner root) → director.
Ruling (director, Task 13 close): fix round 1 (menores 1,5,7,8,9,10 vía AlertPolicy.label,12 + re-log M6b/M10d); carries 2,6,11 → T15; 3,11 + comprobaciones → T16. Cierre automático si re-review sin C/I + CI verde. Informe final usuario: aviso root solo con módulo activo; petición de notificaciones puede perderse si la app se reinicia justo al activar; posible destello «parcial» al arrancar (si T16 lo confirma); nombres de archivo saneados; commit 1 no test-first. T14 puede prepararse en paralelo; despacho tras este commit. BASE c54a66c.
CI c54a66c: 48247469484 core completed success; 48247469465 android completed success
Director T14 additions (director-decisions-5.md A–J): stop sigue devolviendo (); nuevo FilterHandle::take_retired desde filter_poll_events; tope 16 slots retirados (fail_slot al más antiguo); M5 reintento sin OPT en el mismo socket; forwarder_ops sin feature gate en fuzz (test-tuning en la dep); sin dependencias nuevas, lockfiles idénticos; sin cambios Kotlin; huella APK cambiará (esperado); gates con y sin --all-features + KORIN_REQUIRE_JVM=1; opus/opus. Despacho tras el commit de T13 fix1.
Task 13 fix round 1: d472f7e pushed → re-review + CI. Task 14: BASE d472f7e (core/ sin cambios desde c54a66c).
Task 13 re-review (d472f7e): APPROVED, 8 menores addressed, sin abiertos. Cierre pendiente de CI.
CI d472f7e: core ✅ android ✅.
Task 13: complete (commits 7859320, c54a66c, d472f7e; review clean tras 1 ronda; menores 2,6,11 → T15; 3,11 + comprobaciones → T16; puntos para el informe final al usuario en Task 13 close).
Task 14: 81ab0cf pushed (desvíos E4/E5 en forwarder_ops; firma register con Attempt) → revisión + CI.
Task 14 review (81ab0cf): spec ✅, quality Approved; menores m1 (OPT del resolver puede llegar al cliente tras reintento — regresión RFC 6891 §7; G7 la afirma), m2 (docs FORMERR), m3 (comentario test-tuning), m4 (tope 16 sin invariantes en CI) → director.
Ruling (director, Task 14 close): fix round 1 para m1–m4 (D enmendada: opt_added/edns_retry; G7 espera OPT eliminado; 3 tests nuevos; docs; comentario Cargo.toml; assert_invariants en G1–G5; entrada fija forwarder_ops que alcanza el tope). Cierre automático: re-review sin C/I + CI verde + huella APK cambiada. BASE 81ab0cf.
CI 81ab0cf: core ✅ lists ✅ android ✅; reproducible: cb8450052f53234d5d44b31b3c5be8c61503ff4c489ca2e44b68d66e8a8d4983 (antes ccc497d2… en 7b4ec2d; cambio esperado por el motor).
Task 14 fix round 1: 0deca83 pushed → re-review + CI.
Task 14 re-review (0deca83): APPROVED, m1–m4 addressed, sin abiertos. Cierre pendiente de CI + huella APK distinta.
Director T15 additions (director-decisions-6.md): 15a (división AppScanner + traslados, opus/opus), 15b (comportamiento escáner: N1+N2 en una regla, opus/opus), 15c (brief original + menores S1/S2, opus/opus), 15d (script CI + docs, sonnet/opus), 15e (lo que muestre T16). Orden: cierre T14 → 15a → 15b → 15c → 15d → T16 → 15e → T17. Descartados con motivo: columnas enum de Room (→ brief Plan 5b), T13 menor 2, S1 menor 4, renombrar AlertPolicy.label. 15d-3 vacío (sin menores de la re-review de T14).
CI 0deca83: lists ✅ core ✅ android ✅; reproducible: 231058ae…9618 (≠ cb845005… de 81ab0cf ✅).
Task 14: complete (81ab0cf, 0deca83; review clean tras 1 ronda; fuzz nightly-2026-12-06 y fuzz largo forwarder_ops → T17). Siguiente: 15a, BASE 0deca83.
15a: 4803646, 88dccc3, 2a0b832 pushed (DONE_WITH_CONCERNS: TooManyFunctions se queda; AppScanner 613 líneas; M1/M6 sobreviven también en BASE) → revisión + CI → director.
15a review (2a0b832): spec ✅, quality Approved; C1/C2 aceptables según el revisor; C3 (M1/M6 huecos antiguos) → 15b-6; menores m1–m4 → director.
Ruling (director, 15a close): sin ronda; C1/C2/C4 aceptados; M6 → 15b-6, M1 → 15b-1 (+2 mutaciones rank); m1/m2 → nuevo commit 15b-0; m4 → 15d-2. Cierre: CI verde en 2a0b832 y huella APK ≠ 231058ae…9618. 15b con BASE 2a0b832 tras cerrar 15a.
CI 2a0b832: core ✅ android ✅; reproducible 4c824f43…46f6 (≠ 231058ae…) ✅.
15a: complete (4803646, 88dccc3, 2a0b832; review clean). Siguiente: 15b, BASE 2a0b832.
15b: 7 commits 2a0b832..6ee9926 pushed; review dispatched (opus).
15b review: spec ✅, quality Approved, 0C/0I/5 minor (dead imports, KnownStores pins, 0-of-0, failureOf, holdsDowngrade name) → director.

- Ruling (director, 15b close): no fix round; concerns 1–5 of the report accepted. Minors: 1 and 5 → new 15c-0
  (with detekt `UnusedImports` on: exactly four hits in the tree); 2 and 4 → new test-only 15c-5; 3 dropped
  (both consumers guard `total > 0`). Close: android CI green on 6ee9926 and APK hash ≠ 4c824f43…46f6; a red
  behaviour test ⇒ director. 15c: six commits, BASE 6ee9926, after 15b closes.
- Task 16 checks, added: one `MainActivity` after each of the three taps (status, app summary, filter danger
  alert); the self-check passes on the three images.
- Final report to the user, added: a low-risk app's reasons are also kept on a rescan while a fact cannot be
  read; the filter's danger-alert tap now reuses the open activity too; detekt now rejects unused imports.

15b CI: core+android green on 6ee9926 (3 emulators); APK hash dbf67156…ef7c ≠ 4c824f43…46f6 (per-commit: not measured).
15b: complete (commits 2a0b832..6ee9926, review clean, 5 minors routed: 1,5→15c-0; 2,4→15c-5; 3 dropped). Next: 15c, BASE 6ee9926, opus/opus.
15c dispatched (opus implementer), BASE 6ee9926.
15c: implementer NEEDS_CONTEXT at 15c-5 (exact-set test already exists since 0218bb1); 15c-0..4 = a34c120..a6a43f0 local. → director.
### Ledger line for the controller

- Ruling (director, 15c-5): dropped; 15b-review minor 2 was a false gap (`installers_are_exactly_the_pinned_table`
  exists since 0218bb1), minor 4 dropped. 15c = 15c-0…15c-4, Task 15 = 17 commits before T16. Push a6a43f0 →
15c review dispatched (opus) on 6ee9926..a6a43f0.
15c review: spec ✅, Needs fixes — I1 (brief-mandated: 'read error' → BAD_FILE not STORAGE; retry/UI/recovery differ) + M1..M5 → director.

- Ruling (director, 15c review): fix round 1 = one commit 15c-6 (I1 `read error` → `IOException`, M1, M2), opus/
  opus, BASE a6a43f0, test-first, 3 mutations. M3 dropped; M4 accepted → final review list; M5 → Task 16
  (network changes with the filter on, three images). 15d-3 now holds one Rust test-only commit (opus) pinning
  the `read error` text. Close: re-review without C/I + CI green on 15c-6 + hash ≠ 6ee9926's. I1 was the
  brief's fault.
- Final report to the user, added: nothing for I1 if 15c-6 closes (it never shipped). If the user asks: between
  a6a43f0 and 15c-6 a failed read of a list could blame the download.

15c fix round 1: b444890 (15c-6) pushed; re-review dispatched (opus).
15c re-review (b444890): Approved, I1/M1/M2 fixed. Out-of-scope: nativeValidateListFile wrapper maps any error → BAD_FILE (pre-existing) → director.

- Ruling (director, 15c close): 15c-6 b444890 re-review Approved; closes on CI green at b444890 + hash ≠
  6ee9926's; no further commit. Next: 15d, BASE b444890 (15d-3 = Rust test pinning the `read error` text, opus).
- Final review list, added: (1) the updater's load step maps an unreadable list to `BAD_FILE`
  (`ListsUpdater.kt:353`, `:425-430`), pre-dating Plan 5a, accepted; (2) no recovery fixture with right size
  and wrong hash; (3) 15c M4, `tracker_publishes_in_computed_order` cannot tell orders apart.
- Plan 5b brief, added (with the Room enum columns): the engine returns an error kind (I/O or content) across
  JNI for list checks and loads, and Kotlin stops matching the prefixes `cannot read list` and `read error`.
15c CI: green on b444890 (core+android, 3 emulators); APK hash 2f63c7a9…876f ≠ dbf67156…ef7c (6ee9926).
15c: complete (commits 6ee9926..b444890, 1 fix round, review clean; 15c-5 withdrawn). Next: 15d, BASE b444890.
15d-1/15d-2 dispatched (sonnet), BASE b444890. 15d-3 (opus, Rust test-only) after.
15d-1/2: fd06200, c749e31 pushed. 15d-3 dispatched (opus).
15d-3: 506bcef pushed. 15d review dispatched (opus) b444890..506bcef.
15d-1 dependencies.yml run on c749e31: green, exactly the 3 logback exceptions, nothing else (2 notices for unversioned dtolnay/rust-toolchain, pre-existing).
15d review: Approved, 0C/0I, 4 minor (1,3 → final review list; 2,4 no action proposed) → director.
15d CI: all green on c749e31 and 506bcef (core, lists, dependencies, android with 3 emulators); APK hash unchanged 2f63c7a9…876f on both.

- Ruling (director, 15d close): no fix round. Minors 1 and 3 → final review list; 2 and 4 accepted. Close: CI
  green on 506bcef + APK hash = 2f63c7a9…876f (≠ ⇒ director). Then Task 15: complete (15a–15d, 18 commits);
  15e stays open, conditional on Task 16.
- Task 16: dispatch per `director-decisions-7.md`, BASE 506bcef, after 15d closes.

- Director T16 (director-decisions-7.md): Task 16 = the plan's instrumented test on CI's three emulators, opus
  general-purpose implementer (not `tester-android`: no emulator, no KVM, no Gradle, maestro MCP down), opus
  reviewer who also reads the emulator logs. BASE 506bcef. One commit, no main-code change, hash = 15d's, at
  most three CI rounds. Added tests: self-check on the image, one `MainActivity` after the notification tap.
- Carried device checks: battery/CPU/timing (B) and the on-screen checks (C) are **not done in Plan 5a**; Task
  16 writes them into `docs/android.md` as «Comprobaciones manuales pendientes». 15e is empty unless one of
  the two added tests is red.
- Final report to the user, added: the on-device checks routed to "the emulator" since Task 11 were not made,
  because this environment has no device; the list is in `docs/android.md` and can be run with the
  `android-qa-libre` tester on the user's machine or on the arm64 phone still owed; the `maestro` server of
  that plugin failed to connect in this session ("Executable not found in $PATH").
15d: complete (commits b444890..506bcef, review clean, hash unchanged 2f63c7a9…876f). Task 15: complete (15a–15d, 18 commits). Next: Task 16, BASE 506bcef, opus/opus.
Task 16 dispatched (opus implementer), BASE 506bcef.
Task 16: 07b9451 pushed (CI round 1). Key: ephemeral random pass, keystore in temp — OK.
Task 16 CI round 1: all green (core, lists, android: build, reproducible, 3 emulators); 8/8 AppScanEndToEndTest lines on each image; APK hash unchanged 2f63c7a9…876f. Logs: scratchpad/t16ci/. Review dispatched (opus).
Task 16 review: Approved, 0C/0I, 4 minor (34–35 tapOptions branch unexercised; API 26 duplicate logcat lines; tap from app not SystemUI; 1 s sleep). Per-image OK (8 tests) + 14 main tests confirmed. Attribution: none (controller checked). → director.

- Task 16: complete (07b9451; review clean, no round; CI green round 1; hash = 2f63c7a9…876f). Minor 1 → final
  review list; 2 dropped; 3, 4 accepted.
- 15e: empty, closed (self-check and single-activity tests green on 26, 37.0, 37.2). Task 15 closed in full.
- Next: Task 17 per `director-decisions-8.md`, BASE 07b9451.
Task 16: complete (commit 07b9451, review clean). 15e: empty, closed. Task 15 closed in full. Next: Task 17 (17a audits + fuzz).
17a-5 fuzz: core.yml workflow_dispatch fuzz_seconds=600 on 07b9451, run 48347918025 (16 targets, no job timeout set → 6 h default; ~160 min of fuzz). Note: the cap-reaching forwarder_ops input is a unit test (tunnel_props.rs forwarder_ops_fixed_input_reaches_the_retired_cap), NOT a fuzz corpus seed — no corpus in git; can't seed without a code change → director at 17b.
17a audits dispatched in parallel (scope b0a3915..07b9451; plan base commit recorded as de35d43).
17a-4 legal: dictamen written (favorable con cambios; 0C/3I/9M): I1 «Coincidencia con malware conocido», I2 show package name, I3 rectification channel. Waiting for 17a-1..3 and fuzz.
17a-3 deps: report written (0C/1I/6M): DEP-5a-01 gradle-advisories skips 85 KMP root coordinates without .jar/.aar (Room, DataStore, okio, coroutines, Compose…) — manual query today finds nothing hidden.
17a-1 rust: report written (0C/1I/3M): I1 scan/app.rs:344-357 no byte cap on ZIP central directory → hostile APK can OOM the scan (376 MB APK → 205 MB peak), losing the hash result. Minors: 0x7075 Unicode Path renames classes.dex (trackers missed, result still 'complete'); cap input not a fuzz seed (matters); 2 infallible large allocations.
17a-2 android: report (0C/1I CRY-016 installer-name spoofing via EXTRA_INSTALLER_PACKAGE_NAME on AOSP 10–12; 4M CRY-017..020). Q2: xiaomi.mipicks no primary source.
17a: 4 reports + dictamen committed ab1ce0b 'docs: plan 5a security and legal audits' (docs only), pushed. Fuzz run 48347918025 still running.
User order (2026-12-09): before V1 everything must be done — all plans (5a, 5b, 6), steps and checks; the PR to main is the very last step. No PR before that.
17a-5 fuzz record: run 48347918025 on 07b9451, nightly-2026-12-06, completed success. 15 targets (all in core.yml list), each 601 s, empty starting corpus (corp 1/1b), no crash/timeout/OOM. target | execs | final cov | final corpus | rss:
  dns_parse | #153284292 | cov: 374 | corp: 127 | rss: 511Mb
  dns_engine | #26881205 | cov: 291 | corp: 25 | rss: 554Mb
  list_parse | #3529796 | cov: 468 | corp: 1055 | rss: 705Mb
  kfl_load | #190594826 | cov: 292 | corp: 59 | rss: 529Mb
  axml | #247066148 | cov: 105 | corp: 36 | rss: 544Mb
  dex | #165322805 | cov: 146 | corp: 102 | rss: 707Mb
  zip_walk | #5487764 | cov: 1524 | corp: 1050 | rss: 540Mb
  manifest_verify | #2206418 | cov: 1924 | corp: 1301 | rss: 481Mb
  hash_lines | #5035303 | cov: 483 | corp: 944 | rss: 658Mb
  jni_verify_manifest | #2127453 | cov: 2086 | corp: 1332 | rss: 488Mb
  jni_check_list_file | #28985233 | cov: 230 | corp: 57 | rss: 360Mb
  jni_filter_config | #31347597 | cov: 1625 | corp: 2210 | rss: 599Mb
  jni_scan_app | #2225604 | cov: 2061 | corp: 1021 | rss: 564Mb
  tunnel_packet | #36467962 | cov: 265 | corp: 45 | rss: 551Mb
  forwarder_ops | #1099497 | cov: 1575 | corp: 1869 | rss: 458Mb
  forwarder_ops cap input NOT seeded (unit test only; rust audit says this matters). Log: scratchpad/17a5/fuzz.log

- Ruling (director, 17b): fix round 17c = four sub-tasks in series. A engine (opus/opus): A1 central-directory
  cap 32 MiB (Rust I1), A2 fallible reservations (M3), A3 fuzz seed (M2), A4 arm64 CI job. B origin and taps
  (opus/opus): B1 installer rule (CRY-016; system app, or API 30+ initiator = installer and a pinned signer
  verified today on the store's site), B2 one tap intent (CRY-019). C texts (sonnet/opus): C1 rewording (legal
  I1, M1, M2, M4, M5, M6; M9 with the director's text), C2 package name (I2, CRY-018), C3 risk-level note
  (M3). D script and docs (sonnet/opus): D1 KMP roots (DEP-5a-01), D2 git ranges (DEP-5a-02), D3
  rectification channel and errata (I3, M7), D4 notes and the pendientes file. Then a legal addendum and a
  second 600 s fuzz run. 13 commits.
- Accepted with their cost: API 26–29 origin can still be forged through the system installer; false "unknown
  origin" for F-Droid on API 26–29 and for unpinned stores; Rust M1, CRY-017, CRY-020 → Plan 5b; DEP-5a-04,
  -06 → Plan 6. Open spec deviation: no primary source for the Huawei and Xiaomi installer names.
- Final report to the user, added: the three accepted costs above; "arm64 ran on Linux in CI, never on
  Android" (or "never", if A4 was dropped); the first fuzz run did not have the cap seed and the second did;
  all wording now says "coincide con", and a developer has a published way to ask for a correction.
17c-A dispatched (opus), BASE ab1ce0b.
17c-A: d341513, 215d4be, 5448687, 7ed55de pushed; review dispatched (opus). Concern 1 (A1 measures from real CD start, x4 for search ranges) → reviewer then director.
17c-A review: Needs fixes — I1 (pre-existing, improved): zip 9.9.0 EOCD candidate search quadratic in time; 8.4 MB file under cap → 374.7 s, ends not_zip, 90 s clock not checked inside ZipArchive::new. Minors M1 hash-list OOM reads as invalid list; M2 remaining infallible allocs; M3 worst heap ~80 MB; M4 '|| true' in arm64 machine step. → director at once.

- Ruling (director, 17c-A review): fix round 1 = A5 (cap on searched central-directory bytes summed over
  candidates, 256 KiB default, `zip_limit` with the hash; docs say ~80 MB worst heap) and A6 (no `|| true` in
  `core-arm64`), same opus implementer, re-review of the two commits. M1, M2 → pendientes Plan 5b. A4 accepted
  (arm64 job green on a real runner). Close: re-review clean + CI green on A6 + hash changed on A5 only.
- Final report to the user, added: an app scan refuses an archive whose directory must be searched for more
  than 256 KiB and reports it partial, with its hash still checked.
17c-A fix round 1 (A5, A6) dispatched to same implementer.
17c-A fix round 1: c21c7d8 (A5), 34edeb5 (A6) pushed; re-review dispatched (opus).
17c-A CI on 7ed55de: all green (core+core-arm64, lists, android).
17c-A re-review: Approved (I1, M3, M4 fixed; probe now zip_limit in 7 ms). New minor: 'worst input under default' wording wrong (non-overlapping ranges 152–197 ms) in test doc comment, docs/formats.md:483, report → pendientes (D4).
17c-A CI on 34edeb5: all green (core, core-arm64, scripts, lists, android 3 emulators); APK hash 8156863e…8e80 ≠ 991c9b58…b306 (7ed55de) — A5 changes it, A6 is CI-only.
17c-A: complete (commits ab1ce0b..34edeb5, 1 fix round, review clean). Next: 17c-B, BASE 34edeb5, opus/opus.
17c-B: 830de53 (B1), 3438397 (B2) pushed; F-Droid pin 43238d51…ccab re-confirmed by controller on f-droid.org today; review dispatched (opus).
17c-B review: Approved, 0C/0I, 6 minor (M1 docs claim stores publish no fingerprint — unchecked; M2 pre-Android-11 upgrade apps likely 'unknown'; M3 scan test breadth; M4 VPN configure intent → device checklist; M5 stale InstallOrigin KDoc; M6 long line).
17c-B CI on 3438397: android build RED — lintDebug NewApi (3 errors; first InstalledApps.kt:264 SigningInfo.hasMultipleSigners API 28, min 26). Emulators/reproducible green. Fix round 1 sent to the same implementer (one commit, no baseline/suppress).
17c-B fix round 1: 4161d4f pushed; re-review (sonnet) dispatched.
17c-B re-review (4161d4f): Approved, no new issues.
17c-B CI on 4161d4f: all green (core, android build+lint, 3 emulators); APK hash 9ad5d272…ded4 ≠ 8156863e…8e80 (34edeb5).
17c-B: complete (commits 34edeb5..4161d4f, 1 fix round (Lint NewApi), review clean). Next: 17c-C, BASE 4161d4f, sonnet/opus.

- 17c-A: complete (d341513, 215d4be, 5448687, 7ed55de, A5, A6 = 34edeb5; one fix round). 17c-B: complete
  (830de53, 3438397, 4161d4f; review clean, lint fix re-reviewed).
- Ruling (director, 17c-B close): M1, M2, M4, M6 → 17c-D D4 (docs and the manual list); M5 → new D0 (KDoc of
  `InstallOrigin`, hash accepted either way); M3 → final review list. 17c-D = D0–D4, BASE the last commit of C.
- Final report to the user, added: after an upgrade from Android 10 to 11 or later, apps installed before it
  may read as unknown origin until they are updated (not verified on a device).
17c-C: 56d879e, 4677e00, 9aae332 pushed; review dispatched (opus).
17c-C review: Approved, 0C/0I, 5 minor (device check of title/package line; tautological line in package-name test; docs/android.md:1161 «Malware conocido:» bullet; code comments 'known malware'; over-width lines) → director with CI.
17c-C CI on 9aae332: all green (core, android build+lint, 3 emulators); APK hash e30b64b7…6bf1 ≠ 9ad5d272…ded4 (4161d4f).
17c-C: complete (commits 4161d4f..9aae332, review clean). Minors → director before 17c-D.

- 17c-C: complete (56d879e, 4677e00, 9aae332; review clean; hash e30b64b7…).
- Ruling (director, 17c-C close): minor 1 → manual list (D4); 3 → D4 (docs wording, with a grep of `docs/` and
  `README.md`); 4 → D0 (three comments; D0's message is now `docs(app): comments follow the installer rule and
  the match wording`); 2 and the rest of 5 → final review list. 17c-D = D0–D4, sonnet/opus, BASE 9aae332.

17c-D dispatched (sonnet), BASE 9aae332, D0–D4.
17c-D: 7af4fa4, f718067, cb72dc5, 1b91f83, 57793cf pushed. NOTE: D1 added a 4th advisory exception (GHSA-r937-wjx7-w2jp kotlin-gradle-plugin 2.2.10, 'only .module pinned, lost resolution to 2.5.0') — not in the brief → reviewer + director. Review dispatched (opus).
17c-D review: Approved, 0C/0I, 7 minor; new exception justified (named in D1 brief; only .module pinned; strict metadata verification). Reviewer recommends fixing M1 (D2 malformed OSV ranges → can pass green) now, M2/M3 before close.
17c-D CI on 57793cf: android RED — gradle-deps cache key changed (libs.versions.toml comment) and fresh resolve failed: licensee plugin 1.14.1 not resolvable from plugin portal (still published on Maven Central/portal → transient). core, lists, dependencies green. Rerun failed jobs once.

- Ruling (director, 17c-D close): fix round 1 = D5 (malformed OSV entry ⇒ exit 2, never "not affected") and D6
  (ESET record wording, errata authorship, pendientes file bullets and sources), sonnet/opus. Minor 4 → final
  review list. Second fuzz run: dispatch now on 57793cf. Then the legal addendum on the D6 commit, committed
  by the controller, then CI. The android red on 57793cf is environment unless the log shows a verification
  failure.
- Task 17 closes on: re-review clean + addendum favorable + fuzz clean with the seed + CI green + hash = D0's.
17c second fuzz: core.yml dispatch fuzz_seconds=600 on 57793cf, run 48410184689 (stands for final if no core/ or core.yml diff).
17c-D CI rerun on 57793cf: android green (transient confirmed); APK hash 72577e57…61bf (D0 comment line shifts; D1–D4 touch no Kotlin). Base green → D5/D6 dispatched to same implementer.
17c-D fix round 1: 4ecd4ed (D5), 244f97b (D6) pushed; re-review (opus) dispatched.
17c-D re-review: Approved (M1,M2,M3,M5,M6 fixed). New minors: N1 falsy wrong-typed ranges ({} "" 0 false) still 'not affected' via 'or []' (fail-open class) → director; N2 filename broken across lines pendientes:43-44; N3 fuentes-de-datos.md:527-528 §6 intro still «malware» → legal addendum.

- Ruling (director, 17c-D re-review): N1 → D7 (type checks on every OSV field, no `or []`; sonnet, opus
  re-review; no further round for the script); N2, N3 → D8 (docs, after the addendum, N3 with its text),
  checked by the controller. Then the addendum commit and CI. Task 17 closes as ruled, hash = D0's.
Legal addendum: Favorable, 0C/0I (scratch 17a4/anexo-2026-12-09.md). A-M1 fuentes 527-528 text (=N3); A-M2 fuentes 592-593 mitigation (b) says user can allow a matched app — app does not allow it → use §4.7 rectification; A.5 user statement drafted for README/help page.
Director: D8 widened (A-M2 verbatim; A.5 into README.md «Límites conocidos del antivirus de apps»; msg 'docs: source records and README follow the final texts and the origin rule's limits'). 17b §1 corrected: API 26–29 = Android 8 to 10.
17c-D D7: aad8946 (DONE_WITH_CONCERNS: next_page_token loop closed as side effect). Re-review (opus) dispatched.
Controller: 5661795 docs: legal addendum appended to the dictamen (not pushed; push after D7 re-review).
17c-D7 re-review: spec ✅, quality not approved: I1 withdrawn "" fail-open (regression). Fix round 1 dispatched: empty/whitespace withdrawn -> exit 2. Minors M1 (unbounded pagination; job timeout 20 min catches it), M2, M3 -> final review list per director-decisions-8.
17c-D7 fix round 1: 0c6f3c0 (empty/whitespace withdrawn -> exit 2). Scoped re-review dispatched.
17c-D7: closed (aad8946..0c6f3c0, re-review clean; M1-M3 parked to final review). Pushed with 5661795.
17c-D8: ef44ccb, controller verbatim check vs addendum: all 6 texts match (whitespace-normalised). Pushed. D7 dependencies job (real OSV run) green on 0c6f3c0.
CI green on 0c6f3c0 and ef44ccb (all jobs). APK hash at ef44ccb 72577e57…61bf == D0 hash. core/ and core.yml unchanged since 57793cf → fuzz run 48410184689 stands for final commit.
User approved Plan 5c design (2026-12-09); committed 1f8cef3. Order: 5a → 5b → 5c → Plan 6 → PR. Sources research report: scratchpad/phishing-fuentes-2026-12-09.md (abogado to evaluate when 5c starts; PSL open).
Second fuzz (run 48410184689 on 57793cf, 15 targets x 601 s, completed: success, no crash/timeout/OOM/leak; forwarder_ops read seeds/forwarder_ops: 1 file). core/ and core.yml unchanged 57793cf..1f8cef3. Runs per target:
- dns_parse 156437759
- dns_engine 22540605
- list_parse 3710363
- kfl_load 157793302
- axml 182087479
- dex 178154671
- zip_walk 5478121
- manifest_verify 1786435
- hash_lines 4478458
- jni_verify_manifest 1753500
- jni_check_list_file 31728071
- jni_filter_config 27041221
- jni_scan_app 899310
- tunnel_packet 31042043
- forwarder_ops 830540
## 4. Ledger lines for the controller

- Ruling (director, Task 17 close): Task 17 complete at ef44ccb (hash 72577e57…61bf = D0's; fuzz run
  48410184689 stands; addendum favorable). 0c6f3c0 was rightly taken despite "no D9": an Important regression.
- Final review of Plan 5a: base b0a3915 (controller confirms), head ef44ccb, 1f8cef3 excluded. Five opus
  reviewers, read-only, in parallel, dispatched by the controller: R1 app scanner as a system, R2 engine and
  boundary, R3 filter, lists and the two services, R4 tests, gates and CI (with `gradle-advisories.py` against
  its rule and `MigrationTest`'s RED by a run), R5 documents against code and the ledgers against each other
  (carries, the final review list, the user's report). Reports `final-review-R1.md` … `R5.md` here → director
  rules one fix wave → one re-review → Plan 5a closed in the ledger.
- No branch menu, no pull request, `finishing-a-development-branch` not run: the user's decision. After the
  close: closing report in `docs/superpowers/handoff/sdd-plan-5a/`, then Plan 5b.
Final review: base b0a3915 confirmed (Task 1 BASE in ledger). Five opus reviewers R1-R5 dispatched per director-decisions-9 §2.
Final review R3: 0 C, 0 I, 2 M (permissions table stale; FULL foreground worker + receiver-with-VPN never run on emulator).
Final review R1: 0 C, 0 I, 5 M (cancellation can lose an alert; flapping root hint rescans; 4 dead @Suppress; class-level LongParameterList; suppressions without reason).
Final review R5: 0 C, 1 I (F1: five carries in no ledger), 6 M. Report holds carry table, 24-item final review list, Spanish draft (c).
Final review R2: 0 C, 0 I, 3 M. (Note: R2 briefly filled disk with a private cargo target; deleted.)
Final review R4: 0 C, 2 I (I1 flaky tunnel test second_update_returns_the_first_engine 4/40; I2 gradle-advisories versions-only Actions entry unparsable -> not affected), 4 M. MigrationTest RED established by run. 25/27 mutations caught. All five reports in; to director.
## 5. Ledger lines for the controller

- Ruling (director, final review): one fix wave, five sub-tasks in series, 15 commits. **W-A engine**
  (opus/opus): A1 flaky update test and its doc comment (R4 I1), A2 test for a file changed between hash and
  DEX, A3 fuzz format and its CI check, A4 the deadline sentence and path-error docs. **W-B app scanner**
  (opus/opus): B1 no alert lost on cancellation, B2 open failures are transient, B3 a root probe that does
  not answer keeps the last answer, B4 suppressions and dead code. **W-C** (opus/opus): C1 `FULL` as
  foreground work on the emulators with the filter on, ≤ 3 CI rounds. **W-D** (opus/opus): D1 advisory script
  with a table of every outside input (R4 I2), D2 triggers and zero-test steps. **W-E** (sonnet/opus): E1
  docs/android.md, E2 pendientes of plans 4 and 5a with a plan per carry (R5 F1), E3 reflow.
- Dispatch order: W-A → W-B → W-C → W-D → W-E, BASE 1f8cef3 then each sub-task's last commit. Each sub-task's
  review is the re-review. The Task 17 fuzz run stands if the core diff is tests, comments and format only.
- Final review list: settled line by line in §2; nothing stays only in `progress.md`.
- After W-E: Plan 5a closed; closing report in the handoff folder; one question to the user (dependency
  signature verification in Plan 6); then Plan 5b.
W-A dispatched (opus implementer), BASE 1f8cef3.
W-A: 13c71b2..cd11d43 (A1-A4). Concern: docs/formats.md:444 '90 s por app' left → W-E E1. Review dispatched.
W-A review: spec ❌ (sibling race api.rs:930-947 filter_update_drops_previous_outside_registry_lock, 1/100 pinned), quality not approved, fuzz stands yes. Fix round 1 dispatched (I1 + M1 + M3); M2 formats.md:444 → W-E. Ruling: fixed within A1's own scope ('any sibling'), director informed, not blocked on — costs a redo if director wanted otherwise.
Director: agrees with W-A fix round 1; --no-self-update at core.yml:54 accepted inside the fuzz condition (record it when recording the core diff). M2 joins E1.
W-A fix round 1: 60d8b4e, 7d8f02e. Scoped re-review dispatched.
W-A: review clean after fix round 1 (13c71b2..7d8f02e). Pushed. Core diff 57793cf..7d8f02e: tests, comments, fuzz format, fmt step incl. --no-self-update at core.yml:54 (director-accepted) → Task 17 fuzz stands. Waiting CI (core-arm64 + APK hash).
W-B dispatched (opus), BASE 7d8f02e, in parallel with W-A's CI. Ruling: W-B touches only Kotlin apps/; W-A CI covers core — if A's CI goes red, W-B is rebased on the fix. Cost if wrong: a rebase.
W-A CI on 7d8f02e: core + core-arm64 + lists green; android: emulator (37.0) red — AppScanEndToEndTest.new_hash_list_rematch_turns_known_and_alerts:149 saw a stale KNOWN_MALWARE alert for e2etarget from a previous test (tearDown cancels; likely a late post or async ordering). W-A changed only a Kotlin comment → not caused by W-A. Rerun-failed-jobs once (run 48443835015) to establish flakiness. APK hash 7d8f02e: c0c93384…f6d9 (changed: comment line in ChunkedScan.kt, accepted by A4).
W-A CI: rerun green on all 3 emulators → flaky e2e (stale alert between tests). W-A closed (13c71b2..7d8f02e, review clean, CI green after one rerun, core-arm64 green, hash c0c93384…f6d9). Flaky e2e sent to director (proposed into W-C).
Director: flake → W-C C0 before C1 (classify cause a/b/c by post time vs teardown; a or c → director before product fix; @Before asserts nothing active, no wait before :149; no main-code change). W-B reviewer gets extra question: after B1 can any AppAlerts call return before its notify/cancel is issued? Until C0: rerun a red of this test once and record the image; a second red in the same run → director.
W-B: 34e02f0..504239d (B1-B4), DONE_WITH_CONCERNS (B3 throwing su path keeps last answer for process life; names() doc stale → E1; LongParameterList kept on class with comment). Review dispatched with director's extra AppAlerts question.
W-B review: spec ✅, Approved, 1 Minor (android.md:930 long line → E1). AppAlerts question: no call returns before its notify/cancel (rules out cause (c) for C0). Out-of-scope note: AppDetailViewModel.kt:192-195 trust write then cancel alert in onCleared-cancelled scope → to director. Pushed 504239d.
W-C dispatched (opus), BASE 504239d, C0 then C1; controller pushes CI rounds (max 3).
W-B: complete (34e02f0..504239d, review clean first pass, CI green all 3 emulators, hash 894297cd…0fbd changed as expected).
Director: B5 added (closing the details screen never leaves a write half told), after W-C, before W-D. Order W-C → B5 → W-D → W-E. W-C implementer stopped by weekly limit mid-C1 (resets 11:00 UTC).
W-C: C0 1274700, C1 44825b5 (DONE_WITH_CONCERNS: C0 cause undetermined, leans (a); failure messages now carry postTime). CI round 1 pushed.
W-C CI round 1 (run 48533168171): API 26 and 37.0 green, C1 3/3 each (FULL 7.6 s / 28.3 s, filter Active, install row ~490 ms, same pid). 37.2: C0's @Before caught a stale alert: postTime 11:18:24.107 posted by uninstall_intent_resolves_to_system_dialog's own scan (KNOWN_MALWARE), its teardown cancelled at 24.142 and saw none at 24.143, yet the alert was active at 24.152 → cause (a), platform: a notify enqueued before a cancel surfaced after it. Sent to director (product question).
Director (C0 cause ruling): evidence shows alert active 10 ms after cancel, not that it survived. C0 round 2 measures: teardown polls until no alert for 500 ms continuous, bound 10 s, logs late-alert duration; past bound → 'an alert outlived its cancel' → director. All clear → docs note + manual line, no product change. Gap: process killed between row write and alert → Plan 5b (Room 'alerted' mark) via E2. W-C round 2 dispatched.
W-C round 2: 48efa72 pushed (CI round 2 of 3).
W-C CI round 2 (run 48535933146, 48efa72): ALL GREEN, 3 images. C1 3/3 on each (FULL fg: 6.1 s API26, 18.6 s 37.0, 31.5 s 37.2; with filter Active 5.4/10.1/15.0 s; install row 387/261/532 ms; same pid). Late-alert measurement (24 teardowns): seen after cancel on 6 — API26 1 ms; 37.0 1 ms; 37.2 36, 37, 2 ms. All cleared within bound (max 37 ms). → no product change per director; docs note must carry measured time. W-C review dispatched.
W-C review: spec ❌ (I1 docs: measured late-alert times + manual line missing; :815 stale round-1 number), Approved, 3 Minor. Fix round dispatched (I1 + M1, CI round 3 of 3). M2 (worker teardown cancel not awaited), M3 (2700 s bound vs 90-min job; emulator state left) → W-E E2 pendientes.
W-C fix round: 207350c (docs), 43090d5 (M1 test). CI round 3 of 3 pushed.
W-C CI round 3 (run 48538894307, 43090d5): all green, 3 images, C1 3/3 each, no NOT held/outlived/crash. Logs scratchpad/wc3-*.log. Scoped re-review dispatched.
W-C: complete (1274700..43090d5; 3 CI rounds; review clean after fix round; hash unchanged 894297cd…0fbd). N1 (docs: 97 ms seen in round-3 run 48538894307 on 37.2; drop ordering claim) and N2 (first worker test waits module FULL without checking its success) → W-E. B5 next.
B5: e37f3b5 (trust + also pause/resume pairs in AppScanScheduler). Review dispatched (W-B reviewer).
B5 review: spec ✅, Approved, 0 findings. Pushed e37f3b5; waiting CI. W-D dispatched in parallel (scripts/workflows only).
B5: complete (e37f3b5; review clean; CI green 3 emulators; hash 46eef81e…7372, changed as expected).
W-D: af11f3f (D1), 467dc53 (D2). DONE_WITH_CONCERNS (uses-word rule strict; future withdrawn/docker:// now exit 2; lists.yml zero-test relies on py3.12 exit 5 → pendientes). Review dispatched.
W-D review: spec ❌, not approved; I1 (#-line skipped before uses check: continuation inside {…}, U+00A0 before # → unpinned checkout green), M1-M4 untested guards. Fix round 1 dispatched (all five). lists.yml py3.12 exit-5 → E2 carry (Plan 5b).
Director: W-C, B5 closed. W-D I1 by accounting (raw-text occurrences of uses-key == pins checked; escapes \x\u\U → exit 2; dependencies.yml:10 reworded). Last pass on script in 5a; another green-on-unread → director (likely YAML parser, Plan 6 dependency decision with user).
W-D fix round 1: b4f18c8 (accounting; 55 found/55 read; M4 whitespace name → affected (exit 1) accepted as non-green per D1 'exit 2 or affected'; residual: backslash line-continuation of key inside flow mapping uncaught — parsers reject it; → director with re-review). Scoped re-review dispatched.
Director: W-D N1 reclassified Minor, accepted (option b). D3 docs/tests commit by W-D implementer, then push W-D. Carried to Plan 6 via E2 (user decision): real YAML parser; required review on .github/. Closing report: anchors line.
W-D D3: dfb19c7 (checked by controller: header/tests/docs only, 261 OK, 2 expected failures). Pushed af11f3f..dfb19c7; waiting CI.
W-D: complete (commits af11f3f..dfb19c7, N1 parked Minor by director ruling). CI dfb19c7 all green; dependencies 4 same exceptions; hash 46eef81e…7372 unchanged.
W-E: BASE dfb19c7; implementer (sonnet) a34258168d3878c20 dispatched; brief task-WE-brief.md (adds formats.md:444, android.md:930, W-C N1/N2/M2/M3, lists.yml py3.12, process-killed gap, W-D N1 carries).
W-E: 70e077b (E1), 04dd420 (E2), 5d3dc72 (E3). DONE_WITH_CONCERNS (E2 long line reflowed in E3; F7 was A4's). Review (opus) ad7cf36a405bce6c5 dispatched.
W-E review: spec ✅ pending I1, not approved; I1 (pendientes-5a:114 says one user question, are two), M1-M5 minors. Fix round 1 (I1+M1-M5) sent to implementer.
W-E fix round 1: 0ed65f7, a5e1906, 51feb11 (I1, M1-M5; two wrap follow-ups). Scoped re-review sent to ad7cf36a405bce6c5.
W-E re-review: I1, M1-M5 closed; spec ✅ Approved. N1 Minor (formats.md:444 'todo archivo sin hash' slightly broad: unreadable/too_large keep their issue) parked → next docs edit (Plan 5b). Pushed dfb19c7..51feb11; waiting CI.
W-E: complete (commits dfb19c7..51feb11, review clean; N1 parked → next docs edit, Plan 5b). CI 51feb11 core ✅ android ✅; hash 46eef81e…7372 unchanged.
PLAN 5a CLOSED (2026-12-10). Closing report: docs/superpowers/handoff/sdd-plan-5a/informe-de-cierre.md. No branch menu, no PR (user: PR to main last). Next: Plan 5b.
