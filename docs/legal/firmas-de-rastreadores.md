# Procedencia de las firmas de rastreadores (`data/trackers.json`)

- **Qué es:** la lista de firmas de SDK de publicidad, analítica, marketing y errores que EgtKorin
  usa para decir qué componentes lleva cada app instalada. La escribe el proyecto y se distribuye
  bajo Apache-2.0, como el resto del repositorio. *[Nota 2026-12-11: el código pasa a GPL-3.0-only; esta lista,
  como los demás datos propios, sigue con Apache-2.0 (`LICENSES/Apache-2.0.txt`).]*
- **Dictamen que la ampara:** `docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md`
  (favorable con condiciones). Este documento cumple su condición 4: por **cada** `id`, la página
  pública del propio fabricante de la que se tomó el nombre de paquete, y la fecha de consulta.
- **Prueba automática:** `scripts/test_data_files.py`
  (`DomainFiles.test_every_id_has_provenance`) comprueba que la tabla del §3 y
  `data/trackers.json` tienen los mismos `id`, nombres, categorías y prefijos, y que cada fila cita
  al menos una página `https://`.

## 1. Método

1. **Selección.** SDK de publicidad, analítica, marketing (atribución y *engagement*) y errores
   conocidos por el conocimiento general del sector. **No se ha abierto ninguna base ni lista de
   rastreadores de terceros** (εxodus Privacy ni otras), ni para elegir ni para contrastar.
2. **Verificación.** Para cada SDK se leyó, sin cuenta y sin aceptar condiciones, la documentación
   del propio fabricante: guía de integración, referencia de API, ejemplo de código o reglas de
   ProGuard publicadas por él, o el README o la muestra del repositorio oficial del fabricante. Se
   anotó solo el **nombre de paquete de una clase** (`import`, nombre de clase completo, actividad del
   manifiesto o paquete de la referencia de API). Una coordenada de Gradle o una clave de
   `meta-data` **no** basta: no son nombres de paquete de clases y pueden no coincidir.
3. **Prefijo.** Se escribe el prefijo más estrecho que cubre el producto de rastreo (condición 6 del
   dictamen): al menos dos segmentos; nunca un espacio de nombres de plataforma; ninguno contiene a
   otro de otra firma; y, si el fabricante tiene otros productos que no rastrean bajo el mismo
   espacio de nombres, solo el subpaquete del producto (p. ej., `Lcom/facebook/ads/` y no
   `Lcom/facebook/`). Las pruebas de `core/crates/korin-core/tests/trackers.rs` lo comprueban.
4. **Categoría.** La que el fabricante se atribuye para ese producto: `ads` (publicidad y
   mediación), `analytics` (analítica de uso y de sesiones), `marketing` (atribución, mensajería y
   *engagement*) o `crash` (informes de errores y monitorización de fallos).
5. **Solo el identificador.** No se copia texto, código de ejemplo, logotipos ni capturas.
6. **Comprobación negativa (solo `admob`).** Para confirmar que ningún prefijo de `admob` cubre
   bibliotecas de Google que no son de anuncios, se listaron los nombres de paquete (sin
   descompilar) de los artefactos publicados por Google en su repositorio Maven
   (`dl.google.com/dl/android/maven2`): `play-services-ads-identifier` 18.3.0 solo contiene
   `com/google/android/gms/ads/identifier` y `com/google/android/gms/internal/ads_identifier`, y
   `play-services-basement`, `play-services-base`, `play-services-appset` y los
   `play-services-measurement*` de Firebase Analytics no contienen ninguna clase bajo
   `com/google/android/gms/ads/`. Esta comprobación no aporta prefijos: solo descarta falsos
   positivos.

## 2. Aviso sobre marcas

Los nombres comerciales de la columna «Nombre» son marcas de sus titulares. EgtKorin los usa solo
para identificar el SDK que lleva una app (uso referencial). EgtKorin no está afiliada a ninguno de
estos fabricantes ni cuenta con su respaldo. Que una app incluya un SDK no significa, por sí solo,
que la app envíe datos ni qué datos envía.

**Rectificación.** Un fabricante que considere errónea una firma (prefijo, nombre o categoría) puede
abrir un *issue* en el repositorio. Si se confirma el error, la firma se corrige o se retira en la
siguiente versión.

## 3. Firmas

Fecha de todas las consultas: 2026-12-08. Las 11 primeras son las firmas originales (Plan 1) y
conservan su `id`. Tras la revisión del 2026-12-08 cambian dos de ellas:

- `admob` ya no usa `Lcom/google/android/gms/ads/`, que también cubre
  `com.google.android.gms.ads.identifier` (`AdvertisingIdClient`, de la biblioteca
  `play-services-ads-identifier` que piden los SDK de atribución). Ahora lista los subpaquetes
  públicos del SDK de anuncios de Google que enumera su referencia de API (`package-summary` de
  `com.google.android.gms.ads`), entre los que no está `identifier`.
- `facebook` pasa a ser solo Meta Audience Network (`Lcom/facebook/ads/`). App Events
  (`Lcom/facebook/appevents/`) va en su propia firma, `facebook-app-events`, porque está en
  `facebook-core`, que también traen el inicio de sesión y «Compartir» de Facebook. Su categoría es
  `marketing`: Meta la describe para «targeting, measurement and optimization» de anuncios y la
  registra automáticamente («App installs, launches, and in-app purchases are automatically logged
  with the Facebook SDK»).

| Firma (`id`) | Nombre | Categoría | Prefijos | Página del fabricante | Fecha |
|---|---|---|---|---|---|
| `admob` | Google AdMob | ads | `Lcom/google/android/gms/ads/admanager/`, `Lcom/google/android/gms/ads/appopen/`, `Lcom/google/android/gms/ads/formats/`, `Lcom/google/android/gms/ads/h5/`, `Lcom/google/android/gms/ads/initialization/`, `Lcom/google/android/gms/ads/interstitial/`, `Lcom/google/android/gms/ads/mediation/`, `Lcom/google/android/gms/ads/nativead/`, `Lcom/google/android/gms/ads/preload/`, `Lcom/google/android/gms/ads/query/`, `Lcom/google/android/gms/ads/rewarded/`, `Lcom/google/android/gms/ads/rewardedinterstitial/` | <https://developers.google.com/android/reference/com/google/android/gms/ads/package-summary>, <https://developers.google.com/admob/android/quick-start> | 2026-12-08 |
| `firebase-analytics` | Firebase Analytics | analytics | `Lcom/google/firebase/analytics/` | <https://firebase.google.com/docs/reference/android/com/google/firebase/analytics/FirebaseAnalytics> | 2026-12-08 |
| `facebook` | Meta Audience Network | ads | `Lcom/facebook/ads/` | <https://developers.facebook.com/docs/audience-network/guides/ad-formats/banner/android> | 2026-12-08 |
| `appsflyer` | AppsFlyer | marketing | `Lcom/appsflyer/` | <https://dev.appsflyer.com/hc/docs/integrate-android-sdk> | 2026-12-08 |
| `adjust` | Adjust | marketing | `Lcom/adjust/sdk/` | <https://dev.adjust.com/en/sdk/android> | 2026-12-08 |
| `unity-ads` | Unity Ads | ads | `Lcom/unity3d/ads/` | <https://docs.unity.com/ads/en-us/manual/InitializingTheAndroidSDK> | 2026-12-08 |
| `applovin` | AppLovin | ads | `Lcom/applovin/` | <https://developers.applovin.com/en/max/android/ad-formats/banner-and-mrec-ads> | 2026-12-08 |
| `branch` | Branch | marketing | `Lio/branch/` | <https://help.branch.io/developers-hub/docs/android-basic-integration> | 2026-12-08 |
| `onesignal` | OneSignal | marketing | `Lcom/onesignal/` | <https://documentation.onesignal.com/docs/android-sdk-setup> | 2026-12-08 |
| `sentry` | Sentry | crash | `Lio/sentry/` | <https://docs.sentry.io/platforms/android/> | 2026-12-08 |
| `mixpanel` | Mixpanel | analytics | `Lcom/mixpanel/` | <https://docs.mixpanel.com/docs/tracking-methods/sdks/android> | 2026-12-08 |
| `facebook-app-events` | Facebook SDK (App Events) | marketing | `Lcom/facebook/appevents/` | <https://developers.facebook.com/docs/app-events/getting-started-app-events-android>, <https://developers.facebook.com/docs/reference/androidsdk/current/facebook/com/facebook/appevents/appeventslogger.html/> | 2026-12-08 |
| `unity-levelplay` | Unity LevelPlay (ironSource) | ads | `Lcom/ironsource/mediationsdk/`, `Lcom/ironsource/sdk/`, `Lcom/unity3d/mediation/`, `Lcom/unity3d/ironsourceads/` | <https://docs.unity.com/en-us/grow/levelplay/sdk/android/sdk-integration> | 2026-12-08 |
| `chartboost` | Chartboost | ads | `Lcom/chartboost/sdk/` | <https://docs.chartboost.com/en/monetization/integrate/android/get-started/> | 2026-12-08 |
| `inmobi` | InMobi | ads | `Lcom/inmobi/ads/` | <https://support.inmobi.com/monetize/tools/banner-ads-for-android> | 2026-12-08 |
| `pangle` | Pangle | ads | `Lcom/bytedance/sdk/openadsdk/` | <https://www.pangleglobal.com/integration/android-initialize-pangle-sdk> | 2026-12-08 |
| `google-ima` | Google Interactive Media Ads (IMA) | ads | `Lcom/google/ads/interactivemedia/` | <https://developers.google.com/interactive-media-ads/docs/sdks/android/client-side> | 2026-12-08 |
| `google-mobile-ads-next-gen` | Google Mobile Ads SDK (Next Gen) | ads | `Lcom/google/android/libraries/ads/mobile/sdk/` | <https://developers.google.com/admob/android/next-gen/quick-start> | 2026-12-08 |
| `digital-turbine` | Digital Turbine DT Exchange / FairBid | ads | `Lcom/fyber/` | <https://docs.digitalturbine.com/dt-exchange/sdk-configuration/integrating-the-android-sdk>, <https://docs.digitalturbine.com/dt-fairbid/fairbid-sdk/initializing-the-sdk> | 2026-12-08 |
| `criteo` | Criteo | ads | `Lcom/criteo/publisher/` | <https://publisherdocs.criteotilt.com/app/android/standalone/> | 2026-12-08 |
| `tapjoy` | Tapjoy Offerwall | ads | `Lcom/tapjoy/` | <https://docs.unity.com/en-us/grow/offerwall/android/introduction/manual-integration> | 2026-12-08 |
| `vungle` | Liftoff Monetize (Vungle) | ads | `Lcom/vungle/ads/`, `Lcom/vungle/warren/` | <https://github.com/Vungle/VungleAds-SDK/blob/master/Samples/android/Java/app-v7-java/src/main/java/com/vungle/samples/samplejava/ui/fragment/BannerFragment.java>, <https://raw.githubusercontent.com/Vungle/Android-SDK/master/app/src/main/java/com/publisher/sample/MainActivity.java> | 2026-12-08 |
| `appodeal` | Appodeal | ads | `Lcom/appodeal/ads/` | <https://docs.appodeal.com/android/ad-types/banner> | 2026-12-08 |
| `yandex-ads` | Yandex Mobile Ads | ads | `Lcom/yandex/mobile/ads/` | <https://ads.yandex.com/helpcenter/en/dev/android/adaptive-sticky-banner> | 2026-12-08 |
| `prebid-mobile` | Prebid Mobile | ads | `Lorg/prebid/mobile/` | <https://docs.prebid.org/prebid-mobile/pbm-api/android/code-integration-android.html> | 2026-12-08 |
| `hyprmx` | HyprMX | ads | `Lcom/hyprmx/android/sdk/` | <https://documentation.hyprmx.com/android-sdk> | 2026-12-08 |
| `amplitude` | Amplitude | analytics | `Lcom/amplitude/` | <https://amplitude.com/docs/sdks/analytics/android/android-kotlin-sdk> | 2026-12-08 |
| `segment` | Segment | analytics | `Lcom/segment/analytics/` | <https://www.twilio.com/docs/segment/connections/sources/catalog/libraries/mobile/kotlin-android> | 2026-12-08 |
| `contentsquare` | Contentsquare | analytics | `Lcom/contentsquare/android/` | <https://docs.contentsquare.com/en/android/> | 2026-12-08 |
| `heap` | Heap | analytics | `Lio/heap/` | <https://developers.heap.io/docs/android> | 2026-12-08 |
| `posthog` | PostHog | analytics | `Lcom/posthog/` | <https://posthog.com/docs/libraries/android> | 2026-12-08 |
| `uxcam` | UXCam | analytics | `Lcom/uxcam/` | <https://developer.uxcam.com/docs/android> | 2026-12-08 |
| `google-tag-manager` | Google Tag Manager | analytics | `Lcom/google/android/gms/tagmanager/` | <https://developers.google.com/tag-platform/tag-manager/android/v5> | 2026-12-08 |
| `appcenter-analytics` | Microsoft App Center Analytics | analytics | `Lcom/microsoft/appcenter/analytics/` | <https://learn.microsoft.com/en-us/appcenter/sdk/getting-started/android> | 2026-12-08 |
| `microsoft-clarity` | Microsoft Clarity | analytics | `Lcom/microsoft/clarity/` | <https://learn.microsoft.com/en-us/clarity/mobile-sdk/android-sdk> | 2026-12-08 |
| `matomo` | Matomo | analytics | `Lorg/matomo/sdk/` | <https://raw.githubusercontent.com/matomo-org/matomo-sdk-android/master/README.md> | 2026-12-08 |
| `mparticle` | mParticle | analytics | `Lcom/mparticle/` | <https://docs.mparticle.com/developers/client-sdks/android/initialization/> | 2026-12-08 |
| `rudderstack` | RudderStack | analytics | `Lcom/rudderstack/android/sdk/` | <https://www.rudderstack.com/docs/sources/event-streams/sdks/rudderstack-android-sdk/> | 2026-12-08 |
| `snowplow` | Snowplow | analytics | `Lcom/snowplowanalytics/snowplow/` | <https://docs.snowplow.io/docs/sources/mobile-trackers/installation-and-set-up/> | 2026-12-08 |
| `fullstory` | Fullstory | analytics | `Lcom/fullstory/` | <https://developer.fullstory.com/mobile/android/> | 2026-12-08 |
| `countly` | Countly | analytics | `Lly/count/android/sdk/` | <https://github.com/Countly/countly-sdk-android/blob/master/app/src/main/java/ly/count/android/demo/App.java> | 2026-12-08 |
| `firebase-crashlytics` | Firebase Crashlytics | crash | `Lcom/google/firebase/crashlytics/` | <https://firebase.google.com/docs/crashlytics/android/get-started>, <https://firebase.google.com/docs/reference/android/com/google/firebase/crashlytics/FirebaseCrashlytics> | 2026-12-08 |
| `bugsnag` | Bugsnag | crash | `Lcom/bugsnag/android/` | <https://docs.bugsnag.com/platforms/android/customizing-error-reports/> | 2026-12-08 |
| `rollbar` | Rollbar | crash | `Lcom/rollbar/` | <https://docs.rollbar.com/docs/android> | 2026-12-08 |
| `raygun` | Raygun | crash | `Lcom/raygun/raygun4android/` | <https://raygun.com/documentation/language-guides/android/crash-reporting/installation/> | 2026-12-08 |
| `appcenter-crashes` | Microsoft App Center Crashes | crash | `Lcom/microsoft/appcenter/crashes/` | <https://learn.microsoft.com/en-us/appcenter/sdk/getting-started/android> | 2026-12-08 |
| `bugsee` | Bugsee | crash | `Lcom/bugsee/library/` | <https://docs.bugsee.com/sdk/android/installation/> | 2026-12-08 |
| `adobe-experience-platform` | Adobe Experience Platform Mobile SDK | marketing | `Lcom/adobe/marketing/mobile/` | <https://developer.adobe.com/client-sdks/home/getting-started/get-the-sdk/> | 2026-12-08 |
| `braze` | Braze | marketing | `Lcom/braze/` | <https://www.braze.com/docs/developer_guide/sdk_integration/?sdktab=android> | 2026-12-08 |
| `clevertap` | CleverTap | marketing | `Lcom/clevertap/android/sdk/` | <https://developer.clevertap.com/docs/android-quickstart-guide> | 2026-12-08 |
| `customerio` | Customer.io | marketing | `Lio/customer/sdk/`, `Lio/customer/messaginginapp/`, `Lio/customer/messagingpush/` | <https://docs.customer.io/integrations/sdk/android/quick-start-guide/> | 2026-12-08 |
| `webengage` | WebEngage | marketing | `Lcom/webengage/sdk/android/` | <https://docs.webengage.com/docs/android-getting-started> | 2026-12-08 |
| `tenjin` | Tenjin | marketing | `Lcom/tenjin/android/` | <https://docs.tenjin.com/docs/android-sdk> | 2026-12-08 |
| `airbridge` | Airbridge | marketing | `Lco/ab180/airbridge/` | <https://help.airbridge.io/en/developers/android-sdk> | 2026-12-08 |
| `moengage` | MoEngage | marketing | `Lcom/moengage/` | <https://moengage.com/docs/developer-guide/android-sdk/sdk-integration/basic-integration/sdk-initialization> | 2026-12-08 |
| `kochava` | Kochava | marketing | `Lcom/kochava/tracker/`, `Lcom/kochava/measurement/` | <https://support.kochava.com/sdk-integration/android-sdk-integration/> | 2026-12-08 |
| `pushwoosh` | Pushwoosh | marketing | `Lcom/pushwoosh/` | <https://docs.pushwoosh.com/developer/pushwoosh-sdk/android-sdk/firebase-integration/integrate-pushwoosh-android-sdk/> | 2026-12-08 |
| `emarsys` | SAP Emarsys | marketing | `Lcom/emarsys/` | <https://raw.githubusercontent.com/emartech/android-emarsys-sdk/master/README.md> | 2026-12-08 |
| `klaviyo` | Klaviyo | marketing | `Lcom/klaviyo/` | <https://raw.githubusercontent.com/klaviyo/klaviyo-android-sdk/master/README.md> | 2026-12-08 |
| `salesforce-marketing-cloud` | Salesforce Marketing Cloud MobilePush | marketing | `Lcom/salesforce/marketingcloud/` | <https://salesforce-marketingcloud.github.io/MarketingCloudSDK-Android/javadocs/MarketingCloudSdk/7.4/com.salesforce.marketingcloud/index.html> | 2026-12-08 |
| `bloomreach` | Bloomreach Engagement (Exponea) | marketing | `Lcom/exponea/sdk/` | <https://documentation.bloomreach.com/engagement/docs/android-sdk-setup> | 2026-12-08 |
| `airship` | Airship | marketing | `Lcom/urbanairship/` | <https://docs.airship.com/developer/sdk-integration/android/in-app-experiences/embedded-content> | 2026-12-08 |
| `iterable` | Iterable | marketing | `Lcom/iterable/iterableapi/` | <https://github.com/Iterable/iterable-android-sdk/blob/master/app/src/main/java/com/iterable/androidsdk/MainActivity.java> | 2026-12-08 |

## 4. SDK estudiados y omitidos

Se omiten (condición 5 del dictamen) cuando la documentación del fabricante no mostró un nombre de
paquete de clase en una página pública legible sin cuenta, o cuando la categoría era dudosa
(condición 7). Pueden añadirse en otra revisión si el fabricante publica el dato.

| SDK | Motivo |
|---|---|
| Mintegral, BIGO Ads, Moloco, Smaato, Verve (PubNative), Ogury, Taboola, Teads/Outbrain, PubMatic, Equativ, myTarget, TikTok Business SDK | La página del fabricante no se pudo leer (403, 404, error de conexión o contenido solo con JavaScript) o no mostró ningún nombre de paquete de clase. |
| Start.io, Singular, Pendo | Centro de ayuda del fabricante inaccesible (HTTP 403). |
| Huawei Ads Kit y Huawei Analytics Kit | La documentación devolvió 503 o solo el índice de navegación. |
| Amazon Publisher Services | Programa con acceso por solicitud; el SDK antiguo de Amazon Mobile Ads se retiró en 2021. |
| AppMetrica, Smartlook, Embrace, Batch, Insider, Swrve, Luciq (Instabug) | La documentación solo muestra coordenadas de Gradle, claves de `meta-data` o código sin `import`; no el paquete de las clases. |
| Dynatrace, AppDynamics | Página no disponible (404 o error de conexión). |
| Datadog, New Relic | Suites de observabilidad mixtas (monitorización de usuarios, rendimiento, registros, trazas y errores): la categoría es dudosa y se omiten (condición 7; revisión del 2026-12-08). |
| Google Analytics para Android (v4, `com.google.android.gms.analytics`) | SDK retirado; la página ya no muestra el paquete. |
