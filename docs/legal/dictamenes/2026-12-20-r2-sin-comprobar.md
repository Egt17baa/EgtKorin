<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# R2 · línea adicional «sin comprobar» (texto del abogado, 2026-12-20)

Marcador nuevo: `<sin-comprobar>` (número entero > 0 de avisos de la relación que este mes recibieron T9b o T5p y no
entran en `<n>`). La línea solo se añade cuando `<sin-comprobar>` > 0; va como tercera viñeta de R2, justo después de
la de «siguen listados» y antes de la de `<m>`.

**Español:**

> - Avisos que no se han podido comprobar con esta publicación y siguen en la relación: `<sin-comprobar>`.

**English:**

> - Reports that could not be checked with this publication and remain in this list: `<sin-comprobar>`.

## Caso «todos sin comprobar» (`<n>` = 0 y `<sin-comprobar>` > 0)

No basta con «0 (—)» más la línea: «Avisos que siguen listados: 0» se lee como que no sigue ninguno. En ese caso se
omite la viñeta de «siguen listados» y R2 queda con la línea `<sin-comprobar>` y la de `<m>` (el resto de R2, igual).
Nunca se usa R3 mientras `<sin-comprobar>` > 0: R3 solo cuando la relación está de verdad vacía.

## Justificación

Dice solo lo que el flujo sabe: que no hubo comprobación con la publicación del `<fecha>` y que el aviso no sale de la
relación; no da motivos (T9b frente a T5p), no juzga a ninguna fuente ni promete plazos. Separarlos de `<n>` evita
afirmar que siguen listados sin haberlo comprobado, y omitir el «0» en el caso extremo evita la lectura contraria.
