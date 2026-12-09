# Firmas propias de rastreadores: criterio para ampliar `data/trackers.json`

- **Emisor:** abogado digital del proyecto (borrador profesional; no sustituye la firma de un
  abogado colegiado).
- **Fecha de referencia del análisis:** 2026-12-08.
- **Destinatario:** Egt17baa, titular de EgtKorin (Apache-2.0; GitHub y F-Droid). `data/trackers.json`
  viaja dentro del APK como *asset* y en el repositorio.
- **Antecedentes:**
  - `docs/legal/fuentes-de-datos.md`, ficha `### exodus-privacy`: la base de εxodus Privacy está
    **rechazada** (ODbL-1.0 con compartir igual y derecho *sui generis* sobre bases de datos).
    `data/trackers.json` no puede copiar de ella ni firmas ni descripciones.
  - `docs/superpowers/specs/2026-12-08-plan-5a-antivirus-de-apps-design.md`, §2.6, §8 y §11 bis:
    lista propia de 60–100 firmas, redactada por el proyecto, con revisión previa del criterio por
    el abogado digital. Los rastreadores **solo se muestran** y no suben la puntuación de riesgo.
  - Orden del usuario (2026-12-06): «Tampoco quiero que me demanden…». Ante la duda razonable, no se
    incluye.
- **Pregunta:** ¿puede el proyecto redactar y distribuir bajo Apache-2.0 una lista de prefijos de
  paquete de SDK de publicidad, analítica, marketing y errores, tomados de la documentación pública
  de cada fabricante, y con qué condiciones?

## 1. Conclusión

**Favorable, con las condiciones del §5.** Un prefijo de paquete (`Lcom/appsflyer/`) es un dato
técnico público: un identificador funcional que el fabricante publica para que los desarrolladores
integren su SDK. No es obra protegida, y tomar uno por fabricante desde su propia documentación no es
extracción de una base de datos ajena. La lista resultante es una base de datos **propia** del
proyecto, que puede licenciar bajo Apache-2.0. El nombre comercial de cada SDK se puede usar para
identificarlo (uso referencial de marca), y la categoría se puede afirmar si es veraz y coincide con
cómo el propio fabricante describe su producto.

El riesgo residual es **bajo** y se concentra en dos puntos que las condiciones neutralizan: (a) una
contaminación accidental desde bases de terceros (εxodus u otras), y (b) una reclamación de un
fabricante por la forma de presentar su SDK (denigración o uso de marca), que se evita con datos
verificables, redacción neutra y un canal de rectificación.

**No hace falta modificar `NOTICE`:** no se incorporan datos ni textos de terceros. El aviso sobre
marcas va en `docs/legal/firmas-de-rastreadores.md`.

## 2. Hechos y premisas

1. Cada firma de `data/trackers.json` (formato 1, `docs/formats.md`) tiene `id`, `name`
   (nombre comercial para la interfaz), `category` (`ads`, `analytics`, `crash` o `marketing`) y
   `prefixes` (prefijos de descriptor de tipo DEX acabados en `/`).
2. El motor compara esos prefijos con los nombres de tipo de los DEX de las apps instaladas en el
   propio dispositivo del usuario. El resultado se muestra en la ficha de la app («rastreadores
   incluidos») y **no** cambia el veredicto de riesgo (§11 bis del diseño).
3. Los fabricantes de SDK publican sus nombres de paquete en guías de integración, referencias de
   API, ejemplos de `import` y reglas de ProGuard/R8, precisamente para que se usen.
4. La premisa de trabajo es que cada prefijo se **redacta** desde esas páginas del fabricante, sin
   consultar listas o bases de rastreadores de terceros, ni siquiera para contrastar.

## 3. Normativa aplicable

- **España y UE (ley del lugar de protección; el titular está en España):** RDL 1/1996, TRLPI
  (arts. 10, 12, 96 y 133 a 137); Directiva 96/9/CE (bases de datos), arts. 3 y 7; Directiva
  2009/24/CE (programas de ordenador), art. 1.2; Ley 17/2001, de Marcas, art. 37, y Reglamento (UE)
  2017/1001, art. 14 (límites: uso para designar o mencionar productos del titular, conforme a las
  prácticas leales); Ley 3/1991, de Competencia Desleal, arts. 5, 7 y 9 (actos de engaño, omisiones
  engañosas y denigración).
- **Distribución mundial (GitHub, F-Droid):** en EE. UU. los hechos no son protegibles (*Feist
  Publications v. Rural Telephone Service*, 499 U.S. 340 (1991)), no existe derecho *sui generis*
  sobre bases de datos, y el uso nominativo de marcas está admitido (*New Kids on the Block v. News
  America Publishing*, 971 F.2d 302 (9th Cir. 1992)). No cambia la conclusión.
- **Vigencia:** no se cita ninguna norma posterior a 2023. Las referencias son las del corpus
  consolidado; no se han releído hoy en BOE ni EUR-Lex (en esta tarea solo se consultan páginas de
  fabricantes). Pendiente de verificar vigencia a fecha de hoy si se usa este dictamen fuera del
  proyecto.

## 4. Análisis

### 4.1 Derecho de autor sobre el prefijo

1. Un nombre de paquete Java (`com.appsflyer`, `io.sentry`) sigue la convención del dominio
   invertido: lo dicta su función (evitar colisiones de nombres) y deja un margen creativo nulo. La
   originalidad exige elecciones libres y creativas del autor (TJUE C-5/08 *Infopaq*; C-604/10
   *Football Dataco*; C-683/17 *Cofemel*). Un identificador funcional de dos o tres palabras no la
   alcanza.
2. Tampoco protege el TRLPI, como programa, las ideas, los principios ni la funcionalidad, ni los
   elementos de interfaz (art. 96.4 TRLPI; art. 1.2 Directiva 2009/24/CE; TJUE C-406/10 *SAS
   Institute*). El nombre de paquete es, además, la interfaz pública del SDK.
3. Lo que sí podría estar protegido es el **texto** de la documentación (art. 10 TRLPI) y sus
   ejemplos de código (que algunos fabricantes licencian, p. ej., bajo CC-BY-4.0 o Apache-2.0).
   Por eso el proyecto **solo toma el identificador** y nunca copia frases, descripciones,
   fragmentos de código ni capturas.

**Conclusión 4.1:** el prefijo es un dato libre. El riesgo de derechos de autor es nulo si no se
copia texto.

### 4.2 Derecho *sui generis* del fabricante de bases de datos

1. El derecho del art. 7 Directiva 96/9/CE (arts. 133 a 137 TRLPI) protege la inversión sustancial
   en la **obtención, verificación o presentación** de los contenidos, no la inversión en
   **crearlos** (TJUE C-203/02 *British Horseracing Board*; C-338/02 *Fixtures Marketing*). Los
   nombres de paquete los **crea** cada fabricante al diseñar su SDK. Su documentación no es una
   base de datos de prefijos ajenos, y tomar de ella el nombre del propio SDK no es extraer una
   parte sustancial de nada.
2. Una lista de rastreadores **de terceros** (εxodus Privacy y similares) sí es una base de datos
   cuya obtención y verificación exige inversión. Extraer de ella partes sustanciales, o partes no
   sustanciales de forma repetida y sistemática (art. 7.5 Directiva 96/9/CE; art. 133.1 TRLPI),
   infringiría ese derecho. La ODbL de εxodus añade la obligación contractual de compartir igual,
   incompatible con Apache-2.0. Una selección de «los SDK más extendidos» que coincidiera, entrada
   a entrada, con la de una base ajena sería un indicio de extracción, aunque cada dato sea libre.
3. Por eso la condición clave es de **método**: no abrir ninguna base o lista de terceros durante
   la tarea; partir del conocimiento general del sector sobre qué fabricantes existen, y verificar
   cada prefijo en la página del propio fabricante, dejando la URL y la fecha.
4. **Selección hecha por un modelo de IA.** La lista de SDK candidatos la propuso un modelo de IA
   (el asistente que ejecutó la tarea). Su conocimiento general procede de su entrenamiento y puede
   reflejar, de forma indirecta, listas de terceros publicadas en internet. Eso no altera el
   análisis: (a) durante la tarea **no se consultó ni se extrajo** ninguna base o lista de
   rastreadores de terceros; (b) el resultado de la selección es solo una relación de nombres de
   fabricantes conocidos del sector, no el contenido de ninguna base; y (c) **cada** elemento (el
   nombre de paquete y la categoría) se obtuvo y se verificó de forma independiente en la
   documentación del propio fabricante, con la URL y la fecha registradas. Unas sesenta firmas de
   SDK muy extendidos tampoco son una parte sustancial, ni cuantitativa ni cualitativamente, de
   ninguna base ajena. Esto refuerza la defensa de creación independiente.

**Conclusión 4.2:** la lista resultante es una base propia del proyecto, licenciable bajo
Apache-2.0, siempre que se respete el método.

### 4.3 Marcas

1. `name` usa el nombre comercial del SDK («AppsFlyer», «Google AdMob»). El titular de una marca no
   puede impedir su uso para «designar o mencionar productos o servicios como correspondientes al
   titular», conforme a las prácticas leales (art. 37 LM; art. 14 Reglamento (UE) 2017/1001). Es
   exactamente el caso: la app dice qué SDK de qué fabricante lleva otra app.
2. Prácticas leales: usar solo el nombre en texto plano (sin logotipos, colores ni tipografías de
   marca); no sugerir afiliación, patrocinio ni respaldo; no usar el nombre en el título ni en la
   promoción de EgtKorin.

**Conclusión 4.3:** uso referencial permitido con esas cautelas.

### 4.4 Competencia desleal y veracidad

1. Decir que una app «incluye el SDK X, de publicidad» es una afirmación de hecho sobre la
   actividad de un tercero. Si fuera inexacta o se presentara de forma tendenciosa, el fabricante
   podría alegar denigración (art. 9 LCD: no lo es la manifestación «exacta, verdadera y
   pertinente») o engaño (art. 5 LCD).
2. Exactitud: (a) el prefijo debe identificar **el producto** de rastreo y no todo el espacio de
   nombres del fabricante cuando este tenga productos que no rastrean (p. ej., no `Lcom/facebook/`,
   que incluye el inicio de sesión; no `Lcom/google/android/gms/common/`, que usa cualquier app con
   servicios de Google); (b) la categoría debe coincidir con cómo el propio fabricante describe su
   producto en su web (publicidad, analítica, atribución o *engagement*, informes de errores).
3. Presentación: el término «rastreador» es el habitual del sector y del diseño, pero la interfaz
   debe ser neutra y descriptiva («incluye el SDK de *X* (publicidad)»), sin calificar al
   fabricante ni a la app de espía, maliciosa o ilegal, y sin efecto sobre el veredicto de riesgo.
   Los textos de interfaz los revisa el abogado digital antes de cerrar el plan (§8 del diseño).
4. Detectar el código del SDK no prueba que la app envíe datos ni qué datos envía: la ficha de la
   app no debe afirmarlo.

**Conclusión 4.4:** riesgo bajo con prefijos específicos, categorías verificadas y redacción neutra.

### 4.5 Otros aspectos

- **Protección de datos:** los prefijos no son datos personales. Las búsquedas web no incluyen
  datos del usuario.
- **Análisis de apps instaladas:** leer los nombres de tipo de un DEX en el dispositivo del usuario
  para identificar componentes no es descompilar para reutilizar código; encaja en la observación y
  el estudio del funcionamiento de un programa (art. 100.3 TRLPI; art. 5.3 Directiva 2009/24/CE) y ya
  forma parte del diseño aprobado. Este dictamen no lo reabre.
- **Términos de uso de las webs de documentación:** se leen como cualquier visitante, sin cuenta,
  sin aceptar condiciones de desarrollador y sin descargas automatizadas masivas. Si una página
  solo se ve con cuenta o tras aceptar condiciones, ese SDK **se omite**.

## 5. Condiciones (obligatorias)

1. **Fuente única: el fabricante.** Cada prefijo se toma de la documentación pública del propio
   fabricante del SDK (guía de integración, referencia de API, ejemplos de `import`, reglas de
   ProGuard/R8 o coordenadas publicadas por el fabricante en su propia documentación). Sin cuenta
   ni aceptación de condiciones.
2. **Prohibido** consultar, abrir, descargar o contrastar εxodus Privacy o cualquier otra base o
   lista de rastreadores de terceros (incluidas las de otras apps de privacidad, bloqueadores o
   artículos que las reproduzcan). Si un prefijo solo se conoce por esas vías, se omite.
3. **Solo el identificador.** No se copia texto, descripciones, código de ejemplo, logotipos ni
   capturas. `name` es el nombre comercial en texto plano.
4. **Procedencia documentada.** `docs/legal/firmas-de-rastreadores.md` recoge, para **cada** `id`
   (incluidos los 11 originales), la URL de la página del fabricante consultada y la fecha. Una
   prueba automática comprueba que ningún `id` quede sin procedencia.
5. **Si la página del fabricante no muestra el nombre de paquete, el SDK se omite** y se anota como
   omitido con el motivo.
6. **Exactitud del prefijo:** al menos dos segmentos; nunca un espacio de nombres de plataforma
   (`Landroid/`, `Landroidx/`, `Ljava/`, `Lkotlin/`, `Lcom/google/android/gms/common/`); ningún
   prefijo contiene a otro de otra firma; y, si el fabricante tiene productos que no rastrean bajo
   el mismo espacio de nombres, se usa el subpaquete del producto de rastreo.
7. **Categoría veraz:** la que el fabricante se atribuye a sí mismo para ese producto. Si el
   producto mezcla funciones y la categoría es dudosa, se omite.
8. **Uso referencial de marcas:** sin logotipos ni sugerencia de afiliación. Aviso en
   `docs/legal/firmas-de-rastreadores.md`.
9. **Rectificación:** un fabricante que considere errónea una firma abre un *issue* en el
   repositorio; si se confirma el error, la firma se corrige o se retira en la siguiente versión.
10. **Interfaz neutra** (§4.4.3 y §4.4.4): revisión de los textos por el abogado digital antes de
    cerrar el plan.

## 6. Riesgos residuales

| Riesgo | Probabilidad | Impacto | Mitigación |
|---|---|---|---|
| Coincidencia casual con la selección de una base ajena | baja | bajo | Método del §5.2 y procedencia por `id`: prueba de creación independiente |
| Reclamación de un fabricante por la categoría | baja | medio | §5.6, §5.7, §5.9 y §5.10 |
| Cambio de nombre de paquete en versiones nuevas del SDK | media | bajo (falso negativo, no afirmación errónea) | Revisión cuando se actualice la lista |
| Uso de marca | muy baja | bajo | §5.3 y §5.8 |

## Fe de erratas (2026-12-09)

Nota datada, escrita el 2026-12-09 a partir del hallazgo M7 del dictamen de esa fecha
(`2026-12-09-textos-del-antivirus-de-apps.md`, §3 y M7), que contrastó los artículos con el BOE. El análisis de este
dictamen no se reescribe y su conclusión no cambia. Las citas de aquí arriba se leen así:

- **«art. 37 LM»** (§3 y §4.3.1) es el **art. 37.1.c) y 37.2 de la Ley 17/2001, de Marcas**: el titular no puede
  prohibir el uso de su marca «a efectos de designar productos o servicios como correspondientes al titular de
  esa marca o de hacer referencia a los mismos», siempre que el uso sea «conforme a las prácticas leales en
  materia industrial o comercial». La paráfrasis «designar o mencionar productos o servicios» debe leerse
  como «designar… o hacer referencia a los mismos». Verificado en boe.es el 2026-12-09.
- **«art. 133.1 TRLPI»** (§4.2.2, extracción repetida y sistemática de partes no sustanciales) es el
  **art. 133.2 TRLPI**; el art. 133.1 es la prohibición de extraer o reutilizar la totalidad o una parte
  sustancial. Verificado en boe.es el 2026-12-09.
- **Citas de la UE** (art. 7.5 Directiva 96/9/CE; art. 14 Reglamento (UE) 2017/1001; Directiva 2009/24/CE):
  **no verificadas el 2026-12-09**, porque EUR-Lex no se pudo leer ese día; siguen como estaban, sin
  repetirlas de memoria. Releerlas en EUR-Lex antes de usar este dictamen fuera del proyecto.
