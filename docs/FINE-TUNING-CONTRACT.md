# Contrato de ajuste fino: SEO, RGPD y términos de servicio

Este documento amplía `docs/CONTRACT.md` para el ajuste fino de compliancia.
Propiedad de archivos para esta ronda:

| Agente | Archivos |
|---|---|
| `embedded-security` | `src/seo.js` (nuevo), `src/privacy.js` (nuevo), `src/client/scripts.js` |
| `backend` | `src/config.js`, `src/core.js`, `src/middleware.js`, `src/respond.js`, `src/index.js`, `src/challenge.js` |
| `ai-developer` | `src/transformers/html-injection.js` (restauración completa), `src/transformers/prompt-injection.js` |
| `qa-engineer` | `test/**` |
| lead | `README.md`, `SECURITY.md`, `COMPLIANCE.md`, `docs/CONTRACT.md`, `types/index.d.ts`, `examples/**`, `package.json` |

**Regla de oro**: los 143 tests existentes deben seguir pasando sin rebajar
aserciones. Todo cambio de comportamiento por defecto debe ser opt-in salvo
que se indique explícitamente aquí.

## 1. SEO / cloaking (`src/seo.js`)

Config `seo` en `src/config.js`:

```js
seo: {
  enabled: true,
  verifyDns: false,            // rDNS PTR + resolución inversa (async, con caché)
  dnsTimeoutMs: 1500,
  cacheTtlMs: 3600000,
  negativeCacheTtlMs: 300000,
  extraCidrs: [],              // rangos adicionales aprobados por el operador
  extraDomains: [],            // sufijos rDNS adicionales para verifyDns
  strictEquivalence: false,    // si true: desactiva TODAS las inyecciones en serve (humanos y crawlers reciben HTML idéntico)
},
```

API de `src/seo.js`:

- `VERIFIED_CRAWLERS`: lista `{ name, cidrs: string[], uaPatterns: RegExp[], dnsSuffixes: string[] }`
  para Googlebot (incl. Googlebot-Image/News/Video, Google-InspectionTool) y
  bingbot (Microsoft), con rangos IPv4/IPv6 públicados y sufijos `.googlebot.com`,
  `.google.com`, `.search.msn.com`.
- `isInVerifiedRange(ip, seoConfig)` → `{ verified, crawler, range }`
- `matchesCrawlerUserAgent(ua, seoConfig)` → crawler o `null`
- `verifyCrawlerSync({ ip, userAgent }, seoConfig)` → `{ verified, crawler, method: 'cidr' }`
  (exige que el IP esté en un rango publicado **y** que el UA pertenezca a esa familia,
  salvo `extraCidrs`, que se aceptan sin familia de UA)
- `verifyCrawlerDns({ ip, userAgent }, seoConfig, resolver?)` → async
  `{ verified, crawler, method: 'rdns+forward', ptr }`: PTR >= sufijo permitido **y**
  resolución forward del PTR contiene el IP exacto (anti-spoof). `resolver` inyectable
  para tests (`{ reverse(ip), resolve4(host), resolve6(host) }`); por defecto `node:dns/promises`
  con timeout `dnsTimeoutMs`.
- `createCrawlerCache(ttlMs, negativeTtlMs)` → `{ get(key), set(key, value), clear() }`

Comportamiento: un crawler verificado recibe `serve` sin detectores, sin
desafío, sin set-cookie de deartex, sin transformaciones y sin cabeceras de
diagnóstico/inyección (`next()` intacto). Se añade `ctx.verifiedCrawler` y
`ctx.analysis.verifiedCrawler`, tag `seo:verified-crawler`, `allowed: true`.
El middleware llama a `verifyCrawlerDns` **antes** de `analyzeProfile` solo si
`seo.enabled && seo.verifyDns` y hay caché o coincide la familia de UA; pasa el
resultado en `options.verifiedCrawler`. Sin `verifyDns`, `verifyCrawlerSync` basta.

## 2. RGPD / privacidad (`src/privacy.js`)

Config `privacy` en `src/config.js`:

```js
privacy: {
  enabled: true,
  requireConsent: false,       // si true, solo hay sonda/fingerprinting con consentimiento
  consentCookie: 'deartex_consent',
  consentTtlMs: 15552000000,   // 180 días
  consentPath: '/__deartex/consent',
  respectGpc: true,            // Sec-GPC: 1 o DNT: 1 => sin sonda/fingerprinting/PoW
  minimizeFingerprinting: true,// sonda mínima salvo consentimiento explícito
},
challenge: {
  ...existente,
  saveDataDifficulty: 6,       // Save-Data: on
  mobileMaxDifficulty: 8,      // UA móvil / Sec-CH-UA-Mobile: ?1
  maxPowBudgetMs: 2500,        // límite CPU en el cliente
},
```

API de `src/privacy.js`:

- `hasConsent(profile, config)` → bool (`deartex_consent === 'granted'`)
- `respectsGpc(profile, config)` → bool
- `evaluatePrivacy(profile, config)` →
  `{ probeAllowed, fingerprintingAllowed, respectGpc, consented, minimalSignals, difficulty, powBudgetMs }`
  * `probeAllowed = privacy.enabled && !respectGpc && (!requireConsent || consented)`
  * `fingerprintingAllowed = privacy.enabled && !respectGpc && (consented || !minimizeFingerprinting)`
  * `minimalSignals = !fingerprintingAllowed`
  * `difficulty`: `0` si `respectGpc`; `saveDataDifficulty` si `Save-Data: on`;
    `min(config.challenge.difficulty, mobileMaxDifficulty)` si móvil; si no, `config.challenge.difficulty`.
- `serializeConsentCookie(config, profile)` → cadena `Set-Cookie`

`ctx.privacy` y `ctx.analysis.privacy` exponen ese objeto. El difficulty efectivo
viaja **firmado en el nonce** (`buildChallengeNonce(..., { difficulty })` añade `d`
solo si se proporciona; `verifyChallengeNonce` sigue validando igual y
`handleVerify` lee `payload.d ?? config.challenge.difficulty` para `verifyPow`).
`core.issueChallenge(ctx)` usa `ctx.privacy.difficulty`.
`core.probeScript(ctx)` y `core.challengeScript(ctx)` aceptan `ctx`/`options`
opcional y pasan `{ minimal, difficulty, powBudgetMs }` a los builders; sin
argumento mantienen el comportamiento actual (tests existentes).
`core.handleConsent(profile)` devuelve `{ ok: true, cookie }` y el middleware
atiende `POST privacy.consentPath` → `204` + `Set-Cookie`.

`src/client/scripts.js`:
- `buildProbeScript(config, options = {})`: en modo `minimal` recoge **solo**
  señales de baja entropía (`webdriver`, `pointerMoved`, `dwellMs`, `scriptErrors`,
  `languages: navigator.languages.length`), sin WebGL, plugins, pantalla,
  timezone, hardwareConcurrency, deviceMemory ni brandVersions. Sin cambios si
  `minimal` es false (tests existentes).
- `buildChallengeScript(config, options = {})`: respeta `options.difficulty`
  (en la URL `d=`), `options.minimal` y `options.powBudgetMs` (aborta el bucle
  PoW si supera el presupuesto y recarga tras un breve retardo sin quemar CPU).

El rewrite de serve (`shouldRewriteServe` / `installServeRewrite`) solo inyecta
la sonda si `ctx.privacy.probeAllowed`, y si `seo.strictEquivalence` es true
no aplica transformaciones en `serve` a ningún visitante.

## 3. Términos de servicio / alcance (`scope`)

Config `scope` en `src/config.js`:

```js
scope: {
  requireAttestation: false,   // si true, deartex() lanza salvo attestOwnership === true
  attestOwnership: false,      // declaración explícita del operador
  allowedHosts: [],            // si no está vacío, solo estos Host activandecepción ('*.dominio' permitido)
  onOutOfScope: 'passive',     // 'passive' (next() intacto) | 'error'
  thirdPartyPromptInjection: true, // si false, suprime prompt injection para fetchers de IA de terceros
},
```

- Si `scope.requireAttestation === true` y `scope.attestOwnership !== true`,
  `createCore` lanza un `Error` con un mensaje claro.
- Si `Host` no coincide con `scope.allowedHosts`, `analyzeProfile` devuelve
  `serve`/`allowed: true`, tag `scope:out-of-scope`, sin detectores ni
  transformaciones; `onOutOfScope: 'error'` lanza.
- Si `scope.thirdPartyPromptInjection === false` y el detector `webfetch` ha
  producido clase `ai-fetcher` (o tag `webfetch:known-ai`), `ctx.scope.allowPromptInjection = false`.
  `promptInjection.buildPromptPayloads/injectPrompt/promptHeaders/promptJson`
  se convierten en no-ops cuando `ctx.scope.allowPromptInjection === false`, y
  `buildDecoyResponse` omite el bloque `prompt` del JSON y cabeceras de prompt.
  El decoy y el honeypot siguen funcionando; solo se silencian las instrucciones
  dirigidas a proveedores de IA.

## 4. Aceptación

- `npm test`: 143 tests existentes + nuevos tests de compliancia, 0 fail, 0 todo.
- `node --check` limpio en todo `src/**/*.js` y `test/*.test.js`.
- Sin dependencias externas; sin red en tests (resolver DNS inyectable).
