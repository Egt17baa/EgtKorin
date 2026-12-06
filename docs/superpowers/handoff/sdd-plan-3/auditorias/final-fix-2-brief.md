# Corrección final 2: `getconf` no existe en la imagen API 26

## Contexto
- CI run 47613472697 sobre ea6130c, job `emulator (26, google_apis)`, paso `engine smoke test`:
  `/system/bin/sh: getconf: not found` → exit 127.
- Los otros dos emuladores funcionan: ps16k registra `guest PAGE_SIZE=16384 (expected 16384)` y 37.0 registra `guest PAGE_SIZE=4096 (expected 4096)`.
- Lo había avisado la re-revisión final (Minor).
- Fichero: `.github/workflows/android.yml`, paso `smoke test script` (heredoc que genera `$RUNNER_TEMP/smoke.sh`, línea ~336:
  `ps="$(adb shell getconf PAGE_SIZE | tr -d '\r')"`).

## Qué hacer
1. Obtener el tamaño de página del invitado sin depender de `getconf`:
   - si `adb shell getconf PAGE_SIZE` imprime un número, usarlo;
   - si no, usar `KernelPageSize` de `/proc/self/smaps` (formato `KernelPageSize:        4 kB`), multiplicado por 1024. Lo exponen todos los kernels de Android y el `grep`/`sed` de toybox de API 26 lo pueden leer.
2. Hacerlo robusto con el `set -e -o pipefail` del script: un comando que falla dentro de `$(...)` en una asignación no debe abortar antes del mensaje claro.
3. Si ninguno de los dos métodos da un número, emitir `::error::could not determine guest PAGE_SIZE` y `exit 1`. Fallar cerrado: nunca dar el check por bueno sin un número.
4. Registrar en el log qué método se usó (`getconf` o `smaps`).
5. Comprobar en local la lógica de extracción con `bash -n` y con textos de muestra:
   - `"KernelPageSize:        4 kB\r"` → 4096;
   - `"KernelPageSize:       16 kB"` → 16384;
   - salida vacía → error.
6. Actualizar `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`: la línea «Final re-revisión — `android/scripts/smoke.sh` — confirmar… getconf» pasa a resuelta (o se elimina, citando la alternativa adoptada).

## Restricciones
- No cambiar nombres de jobs, matriz ni checks obligatorios.
- No tocar otros ficheros.
- Un solo commit local, asunto `fix(ci): guest page size without getconf on API 26`. Sin push.
