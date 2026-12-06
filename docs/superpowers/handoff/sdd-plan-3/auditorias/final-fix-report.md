# Final-fix report (Plan 3 final review)
Skill invocada: ingeniero-movil-senior:desarrollo-movil-senior.

## Corregido
- I1: matriz con `page-size` (4096/4096/16384) exportado como EXPECTED_PAGE_SIZE; smoke.sh registra `ro.build.fingerprint`, lee `getconf PAGE_SIZE` y falla si no coincide. Se añade `name: emulator (${{ matrix.api-level }}, ${{ matrix.target }})` al job para que el nuevo campo de la matriz NO cambie los nombres de los checks obligatorios (sin él GitHub los autogenera con todos los valores de la matriz). Excepcion de imagen sin fijar documentada en docs/android.md; 8b-review Minor 5 actualizado.
- M2: comentario de data_extraction_rules.xml corregido (sin cambio de comportamiento).
- M1: CoroutineExceptionHandler vacio en el scope de HomeViewModel (el finally ya deja la pantalla en Unavailable).
## Anotado (pendientes-plan-3.md, Para el Plan 4+)
M3, M4, M5, M6 (antes de la primera v*), M7, y prueba pendiente de M1.
## Validacion
YAML cargado con PyYAML; smoke.sh extraido pasa `bash -n`. actionlint/shellcheck no instalados. Gradle/Kotlin no compilado ni probado aqui; no se lanzaron workflows.
## Concerns
Verificar en CI que los checks se llaman igual y que el log muestra guest PAGE_SIZE=16384 / 4096.
