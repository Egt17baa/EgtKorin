# Plan 5b, tarea 0: auditoría previa de dependencias

Fecha: 2026-12-10. Base: `1f7269a`.

## Candidatas «necesita aprobación del usuario»

**Ninguna.** Las demás tareas del 5b pueden empezar sin esperar al usuario por dependencias.

## 1. ktlint-gradle 15.0.0

**Estable**, según dos fuentes:

- Gradle Plugin Portal, `maven-metadata.xml` del marcador `org.jlleitschuh.gradle.ktlint.gradle.plugin` y del
  módulo `org.jlleitschuh.gradle:ktlint-gradle`: `<release>15.0.0</release>`, `lastUpdated` 20261207214413. El
  `.module` dice `"org.gradle.status": "release"`.
- Repositorio de GitHub `JLLeitschuh/ktlint-gradle`: etiqueta `v15.0.0` (commit
  `a26a1d18023e1967d92b0bb7ca3317fc9217fe5d`, «Release version 15.0.0», 2026-12-07) y `CHANGELOG.md` con
  «[15.0.0] - 2026-12-07». La API de releases de GitHub no se pudo leer desde este entorno (403 del proxy para ese
  repositorio); la etiqueta y el changelog se leyeron con `git` anónimo. Ya hay una etiqueta `v15.0.1` en GitHub que
  **no** está en el Portal: no se usa.

**Motor por defecto efectivo: 1.5.0**, no 1.8.0. `KtlintExtension.version` tiene `1.8.0` como valor, pero
`KtlintBasePlugin` lo sustituye siempre por la versión de `ktlint-plugins.properties` con `.orElse("1.5.0")`; sin
ese fichero (el proyecto no lo tiene) queda 1.5.0. Comprobado en el código de la etiqueta y en el JAR publicado
(`KtlintBasePlugin.class` contiene `1.5.0` y `ktlint-plugins.properties`; `KtlintExtension.class`, `1.8.0`).
Consecuencia: se sube `ktlintGradle` a `15.0.0` y **se mantiene** `ktlint = "1.8.0"` y su `version.set`.

**Artefactos de Maven que cambian** (sha256 calculados aquí; segunda fuente: `.sha1` del Portal y el `.module`):

| Artefacto | sha256 | Segunda fuente |
|---|---|---|
| `org.jlleitschuh.gradle:ktlint-gradle:15.0.0` `.jar` | `b9922d43876d98a29227a655db456801026c4f64541b229bcfc6834a67fc0945` | sha1 del Portal `7a1acb64…c3c7` coincide; el `.module` fija ese mismo sha256 |
| `ktlint-gradle-15.0.0.module` | `67840a4a5898318327f4a6f25824e8f9ecca9084ad4824668271fcb52c94f73b` | sha1 del Portal `f51e55e4…dba8` coincide |
| `org.jlleitschuh.gradle.ktlint.gradle.plugin-15.0.0.pom` | `6e025da16fe310443fbffe7bb44d34b5f916289da65d47e31b7212a07a4e7412` | sha1 del Portal `5cfa9321…b2` coincide |

Esas segundas fuentes salen del mismo origen (el Portal). La comprobación independiente de los tres sha256 es la
regeneración de `verification-metadata.xml` en la CI (`verification-metadata.yml`, en un runner limpio): el
controlador confirma que fija exactamente estos valores antes de confirmar el fichero.

(Comprobación del método: el JAR de 14.2.0 bajado del Portal da el sha256 ya fijado en el fichero,
`58cc481b…78dc`.) Las entradas de 14.2.0 desaparecerán al regenerar.

**Licencias.** ktlint-gradle: MIT (`LICENSE.txt` de la etiqueta). El `.module` no declara dependencias: el JAR va
«shadowed». Lo que lleva dentro y no llevaba 14.2.0: biblioteca estándar de Kotlin 2.1.10 (sin reubicar;
`kotlin/KotlinVersionCurrentValue` construye `KotlinVersion(2, 1, 10)`),
kotlinx-serialization-core y `org.jetbrains:annotations` 13.0 (su POM: Apache-2.0); las tres Apache-2.0 y solo de
compilación (no llegan a la APK). Lo que ya llevaba 14.2.0 sigue en las mismas versiones (JGit 5.13.3, commons-io 2.17.0,
JavaEWAH 1.1.13, slf4j-api 1.7.30 y semver). No son artefactos de Maven aparte, así que no tienen entrada propia en
`verification-metadata.xml`.

**Motor ktlint.** Con 1.8.0 (grupo `com.pinterest.ktlint`) el plugin pide `ktlint-cli` en la variante
`runtimeElements`, como antes. 14.2.0 añadía a mano `kotlin-logging` 5.1.0 y `sarif4k` 0.5.0; 15.0.0 ya no, así que
la regeneración puede **quitar** sus entradas 5.1.0/0.5.0 si nada más las pide. No se espera ninguna entrada nueva
fuera de las tres de la tabla; cualquier otra se contrasta con su repositorio antes de confirmar.

**Requisitos de 15.0.0:** Gradle ≥ 8.5 (el wrapper es 9.9.3) y Java ≥ 17 en el daemon (la CI usa Temurin 21).

**Riesgo a vigilar en la CI:** la biblioteca estándar de Kotlin 2.1.10 sin reubicar dentro del JAR comparte el
classpath de plugins con KGP 2.5.0. Esa copia es **más antigua** que la de KGP 2.5.0, así que una API que solo
existe desde Kotlin 2.2 puede resolverse contra una clase de 2.1.10: un `NoSuchMethodError` o `LinkageError` es más
probable que si fuera más nueva. Si `ktlintCheck` o la configuración fallan con `NoSuchMethodError` o
`LinkageError` en clases `kotlin.*`, se vuelve a 14.2.0 y se espera a una versión que la reubique.

**Repetición:** la comprobación (versión estable más reciente y su motor efectivo por defecto) se repite **el
2026-12-22 o después**, en la tarea 29.

## 2. AIDL sin artefactos

`buildFeatures { aidl = true }` no añade módulos de Maven:

- Documentación de AGP 9.5 (`com.android.build.api.dsl.BuildFeatures.aidl`): «Flag to enable AIDL compilation»,
  por defecto `false`. `com.android.build.api.variant.Aidl`: `executable` y `framework` son «Path to the AIDL
  executable file / framework file from the Android SDK», con la versión de las build-tools.
- JAR de AGP 9.5.3 (sha256 `1fe359f8…adcd`, el fijado en el fichero): `AidlCompile` toma el ejecutable de
  `BuildToolsExecutableInput.aidlExecutableProvider` y `framework.aidl` de la plataforma; lo que resuelve de las
  dependencias es solo el tipo de artefacto `AIDL` de los AAR, que el proyecto no usa.
- En el SDK fijado: `build-tools/37.0.0/aidl` existe («built for platform SDK version 37») y
  `platforms/android-37.2/framework.aidl` también.

Si la regeneración de una tarea que active AIDL añadiera alguna entrada, sería un hallazgo y se anota aquí.

## 3. Filas de 15e («Comprobaciones manuales pendientes»)

A 2026-12-10 ninguna fila tiene resultado: no hay móvil. Nada que añadir a ninguna tarea. Una fila que llegue con
un defecto antes de cerrar el plan se añade como paso, con su prueba, a la tarea dueña del código, y se anota aquí.

## 4. `lists.yml`: la prueba falla si no se ejecuta ninguna

El paso «check data files» guarda la salida de `python3 -m unittest scripts/test_data_files.py` con `2>&1`, la
muestra, falla con el código de `unittest` si no es 0 y exige `grep -Eq '^Ran [1-9][0-9]* tests?'`.

Comprobado en local extrayendo el `run:` del YAML y ejecutándolo con `bash -eo pipefail`, como la CI:

| Caso | Python 3.11 | Python 3.13 |
|---|---|---|
| Repositorio real (11 pruebas) | 0 | 0 |
| Módulo vacío | 1 («ran no test») | 5 |
| Módulo sin pruebas | 1 («ran no test») | 5 |
| Directorio vacío (`discover -s`) | 1 («ran no test») | 5 |
| Directorio vacío en lugar del módulo | 1 | 1 |
| Una prueba que falla | 1 | 1 |

El paso anterior, con Python 3.11 y un módulo vacío, salía con 0: es el caso que cierra el `grep`.

## 5. Lo que tiene que mostrar la CI

Ver el informe de la tarea 0 al controlador: regeneración de `verification-metadata.xml` con
`verification-metadata.yml` y, después, `android` en verde (`build`, «dependency verification metadata is
reproducible», `ktlintCheck`) y `lists` en verde.
