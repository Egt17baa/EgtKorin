<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE. -->
# `fp_report_where` para avisos de phishing y malware (no permitibles)

Abogado digital, 2026-12-20. Sustituye, solo para avisos de PHISHING y MALWARE, el texto del dictamen de la ronda 3
de C0.2, §5.1.

**ES:**

> ¿Crees que es un error? Si abres un aviso en github.com/Egt17baa/EgtKorin/issues, una respuesta automática te dirá
> lo que consta en las listas publicadas y, cuando sea posible, de qué fuentes viene y dónde pedir la corrección.

**EN:**

> Think this is a mistake? If you open a report at github.com/Egt17baa/EgtKorin/issues, an automatic reply will tell
> you what the published lists show and, when possible, which sources it comes from and where to ask for a
> correction.

Justificación: se quita «Puedes permitir este dominio» porque esos dominios no se pueden permitir en la app y
contradice la línea anterior. «Te dirá de qué fuente viene» no siempre es cierto: T6m/T8m nombran las fuentes de la
lista sin decir cuál lo incluye, T9/T9b no dan respuesta y T5p no da vía de corrección; de ahí «lo que consta» (cierto
en todos los casos, incluidos T9/T9b) y «cuando sea posible … de qué fuentes», que no promete una fuente única.

Condición: T6, T6m, T8 y T8m (y los cierres de T9/T9b) dicen «quien use EgtKorin puede pulsar "Permitir este
dominio"», también falso si la lista es de phishing o malware; deben condicionarse a listas permitibles o
sustituirse para esas listas (requiere texto del abogado).

---

# Frase «Permitir este dominio» en las respuestas del canal (`docs/legal/textos-avisos.md`)

Abogado digital, 2026-12-20. Encargo derivado de la condición anterior. En la app solo se pueden permitir dominios de
listas de anuncios y rastreadores; nunca de phishing o malware.

## Variante A: lista permitible (anuncios o rastreadores)

Sin cambios. Se usa en T6 y T6m (la línea «Mientras tanto, quien use EgtKorin puede pulsar…») y en T8 y T8m (la línea
«Quien use EgtKorin puede pulsar…») cuando `<lista>` es de anuncios o rastreadores.

## Variante B: lista de peligro (phishing o malware)

Sustituye esa línea en T6, T6m, T8 y T8m cuando `<lista>` es de phishing o malware:

- **ES:** `- Los dominios de una lista de phishing o malware no se pueden permitir en EgtKorin.`
- **EN:** `- Domains in a phishing or malware list cannot be allowed in EgtKorin.`

## Variante C: no se sabe la lista (cierres de T9 y T9b)

Sustituye la última frase («Quien use EgtKorin puede pulsar «Permitir este dominio».» / «Anyone using EgtKorin can
tap "Allow this domain".») de `lists_unreadable_closed` y `lists_inconclusive_closed`:

- **ES:** «En EgtKorin se pueden permitir los dominios de listas de anuncios o rastreadores, pero no los de listas de
  phishing o malware.»
- **EN:** «In EgtKorin, domains in ad or tracker lists can be allowed, but domains in phishing or malware lists
  cannot.»

Justificación: la frase de la variante C es cierta sea cual sea la lista y no afirma nada sobre el dominio. En T6,
T6m, T8 y T8m el flujo ya conoce `<lista>`, así que puede decir solo lo que es cierto para ese caso. En la variante B
se quita «Mientras tanto», que dejaba esperar una salida inmediata.

> **Nota de corrección (2026-12-20).** La premisa de este dictamen era inexacta: los dominios de listas de phishing o
> malware sí se pueden permitir en la app, pero solo desde su bloqueo en el Registro y con una confirmación que nombra
> el riesgo; desde la notificación, no. La frase «Puedes permitir este dominio» se quita de `fp_report_where` porque,
> junto a «No se puede permitir desde aquí», resultaba confusa, no porque esos dominios nunca se puedan permitir. El
> texto nuevo de `fp_report_where` se mantiene. Las variantes B y C propuestas después para las respuestas del canal
> quedan anuladas: T6, T6m, T8, T8m y los cierres de T9 y T9b conservan su frase actual. En T5p la frase sobre
> «Permitir este dominio» se sustituye por «Como no se bloquea, no hay nada que permitir.» / «Since it is not blocked,
> there is nothing to allow.».
