# deartex

Middleware defensivo anti-agente para páginas web en Node.js, sin dependencias.

`deartex` es middleware de engaño defensivo para operadores de sitios propios. Analiza
señales de automatización y puede responder con un reto o datos señuelo. No garantiza
que un visitante sea humano ni sustituye autorización, un WAF o límites de uso.

> El proyecto no valida por sí solo la propiedad de un dominio y no debe desplegarse
> contra sitios de terceros. Las transformaciones pueden producir contenido distinto:
> revisa las guías de buscadores y los [controles de cumplimiento](COMPLIANCE.md) antes
> de habilitarlas en producción.

## Características

| # | Feature | Qué hace | Archivos |
|---|---------|----------|----------|
| 1 | Inyección HTML al agente | DOM oculto señuelo (`hidden`, `aria-hidden`, `<template>`, comentarios, JSON inerte, formularios/enlaces trampa) invisible para humanos pero visible para extractores de texto/DOM; página señuelo completa para clientes marcados | `src/transformers/html-injection.js` |
| 2 | Prompt injection | Payloads en comentarios, divs ocultos, `<template>`, `<meta>`, cabeceras HTTP y JSON, con canario `DTX-PI-*` y enlaces al honeypot, para desperdiciar turnos/presupuesto del agente y contaminar sus hallazgos | `src/transformers/prompt-injection.js` |
| 3 | Análisis de curl y JavaScript | Clasifica UA de herramientas (`curl`, `wget`, `httpx`, `nuclei`, `sqlmap`, `ffuf`, …), detecta navegadores falsos por cabeceras/orden, y exige un **reto JS con proof-of-work** + cookie de clearance firmada | `src/detectors/curl-js.js`, `src/challenge.js`, `src/client/scripts.js` |
| 4 | Análisis de navegador | Señales minimizadas por defecto; fingerprinting de más entropía solo con consentimiento/configuración explícita; respeta GPC/DNT | `src/detectors/browser.js`, `src/client/scripts.js` |
| 5 | Inyección de metadatos | `<meta>`/OpenGraph señuelo, JSON-LD con endpoints y contactos falsos, `<link rel=alternate/service-desc>`, cabeceras `Link` y cabeceras de build/entorno falsas | `src/transformers/metadata.js` |
| 6 | Análisis de WebFetch | UA de fetchers de IA (`GPTBot`, `ChatGPT-User`, `Claude-Web`, `PerplexityBot`, `Firecrawl`, `Jina`, …), marcadores de ARTEX y heurísticas de herramientas de fetch desconocidas | `src/detectors/webfetch.js` |
| 7 | Análisis de entrada de la IA | Inspecciona path, query, cabeceras y body ya parseado (`req.body`): estructuras tipo chat/tools, marcadores de prompt, vocabulario de agentes ARTEX y payloads de escáner | `src/detectors/ai-input.js` |
| 8 | Análisis de handshake | TLS negociado (protocolo/cifrado/ALPN/SNI), SETTINGS HTTP/2 frente a perfiles de navegador, orden de cabeceras, y JA3/JA4 (parser de ClientHello + cabeceras confiables de proxy) | `src/detectors/handshake.js`, `src/utils/tls-fingerprint.js` |
| 9 | Políticas de despliegue | Verificación de crawlers, equivalencia SEO, consentimiento/GPC y hosts autorizados | `src/seo.js`, `src/privacy.js`, `src/config.js` |

Requisitos: Node.js >= 18. Sin dependencias de runtime.

## Instalación

```bash
npm install deartex
# o desde este checkout:
npm install /home/nkv/Escritorio/deartex
```

`npm pack` genera un tarball local para probar o revisar los archivos incluidos.

### Publicación automatizada a npm

GitHub Actions ejecuta tests y `npm pack --dry-run` en cada push a `main` y pull request.
Para publicar una versión estable:

1. Actualiza `version` en `package.json` y `package-lock.json` si el proyecto usa uno.
2. Sube el cambio a GitHub y espera que CI pase.
3. Crea y publica una GitHub Release con una etiqueta igual a la versión, por ejemplo
   `v0.1.3`. El workflow comprueba que la etiqueta y `package.json` coincidan, vuelve a
   ejecutar los tests y publica el paquete con provenance. Las pre-releases no se publican.

Configura **npm trusted publishing** en la configuración del paquete npm: proveedor
GitHub Actions, repositorio `nkv-alex/deartex` y workflow `publish.yml`. El workflow usa
OIDC y no requiere guardar un `NPM_TOKEN` en GitHub Secrets. El primer alta de trusted
publisher se debe hacer manualmente con una cuenta que pueda publicar el paquete.

## Inicio rápido

### Express / Connect

```js
const express = require('express');
const deartex = require('deartex');

const app = express();

// Opcional: si quieres que el detector de "AI input" lea también el body JSON,
// monta el parser de body ANTES de deartex.
app.use(express.json({ limit: '32kb' }));

const guard = deartex({
  secret: process.env.DEARTEX_SECRET,       // ¡fija un secreto estable en producción!
  identify: true,                           // cabeceras X-Deartex-* de diagnóstico; quítalo en producción
  trustProxy: true,                         // solo detrás de un proxy que reescriba X-Forwarded-*
  onEvent(event) {
    // logging sanitizado (sin bodies, cookies ni tokens)
    if (event.type === 'request') {
      console.log(event.tier, event.score, event.path, event.reasons.join('; '));
    }
  },
});

app.use(guard);

app.get('/', (req, res) => {
  res.send('<!doctype html><html><head><title>Mi web</title></head><body><h1>Contenido real</h1></body></html>');
});

app.listen(3000);
```

Para los endpoints internos (`/__deartex/verify`, `/__deartex/beacon`) `deartex`
funciona tanto si va antes como después de `express.json()`: si el body ya está
parseado lo usa, y si no, lee el stream él mismo (límite 64 KiB).

### HTTP nativo (sin Express)

```js
const http = require('node:http');
const deartex = require('deartex');

const guard = deartex({ secret: process.env.DEARTEX_SECRET });

http.createServer((req, res) => {
  guard(req, res, () => {
    // Tu handler real: solo se ejecuta para tráfico "serve" (humanos / permitidos).
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>Hola</title></head><body><h1>Real</h1></body></html>');
  });
}).listen(3000);
```

Demo ejecutable sin dependencias: `node examples/http-server.js`. Ejemplo ilustrativo para Express: `examples/express-app.js` (requiere `express` en tu app).

## Cómo decide

Cada petición se normaliza a un `RequestProfile` (`src/context.js`) y pasa por los cinco
detectores habilitados. Cada detector devuelve `{ points, tags, reasons, classes }`; se
aplica el `weight` de su detector y se suman (tope 100). Con los umbrales por defecto:

| Puntuación | Tier | Respuesta |
|------------|------|-----------|
| `< 35` | `serve` | Se llama a `next()` y se sirve la página real. Al HTML se le inyectan señuelos ocultos, metadatos, prompt injection y la sonda JS (configurable con `transform.applyOnServe`). |
| `35 – 59` | `challenge` | Página de reto con proof-of-work JS (o descripción JSON para clientes API). Al resolverlo y reportar señales de navegador normales se emite una cookie de clearance HMAC. |
| `>= 60` | `decoy` | Nunca se llama al handler real: se sirve una página/JSON señuelo con metadatos y prompt injection. Con `tarpit.enabled` se añade retardo aleatorio. |

Además:

- Un visitante marcado por la sonda de navegador (`webdriver`, `HeadlessChrome`, WebGL
  software, etc.) recibe `+100` en las siguientes peticiones → `decoy` mientras dure la
  marca en la tabla de reputación.
- Las rutas bajo el honeypot (`/__deartex/decoy/...`) siempre responden señuelo, incluso
  si la ruta no existe en tu app.
- `exclusions` deja pasar la petición sin tocar nada; `allow` la marca como confiable
  (sin transformaciones). Las rutas internas se atienden antes que todo esto.

`analysis.tags`, `analysis.reasons` y `analysis.detectors` incluyen la evidencia de la
decisión (útil para logs y tests).

## Controles de SEO, privacidad y alcance

La configuración por defecto reduce la sonda a señales de baja entropía y reconoce
Googlebot/Bingbot solo cuando coinciden User-Agent y rangos publicados. Para un despliegue
conservador, configura explícitamente propiedad, hosts, consentimiento y equivalencia:

```js
const guard = deartex({
  scope: {
    requireAttestation: true,
    attestOwnership: true,       // afirmación del operador; no es una verificación técnica
    allowedHosts: ['www.example.com', '*.www.example.com'],
    thirdPartyPromptInjection: false,
  },
  seo: {
    enabled: true,
    verifyDns: true,             // PTR + resolución directa, con caché
    strictEquivalence: true,     // no transforma respuestas del tier serve
  },
  privacy: {
    enabled: true,
    requireConsent: true,
    respectGpc: true,
    minimizeFingerprinting: true,
  },
});
```

`allowedHosts` hace que deartex pase las peticiones para otros hosts intactas; el comodín
`*.example.com` solo coincide con subdominios, no con el dominio raíz. La atestación es
una declaración del operador y no una prueba de propiedad. Desactiva explícitamente
`thirdPartyPromptInjection` para no emitir instrucciones dirigidas a fetchers de IA.
Esto no constituye asesoramiento legal ni garantiza el cumplimiento de términos de
proveedores; revisa [COMPLIANCE.md](COMPLIANCE.md).

## Las 8 features en detalle

### 1. Inyección HTML al agente

`htmlInjection.injectHtml(html, ctx)` inserta antes de `</body>` (o al final si no hay
`body`) un bloque determinista con:

- `<div hidden aria-hidden="true" ...>` con registros falsos, navegación y enlaces/forms
  que apuntan al honeypot;
- `<template>` con contenido señuelo inerte para humanos pero presente en el DOM/texto;
- atributos `aria-label`/`title` señuelo;
- comentarios HTML;
- un `<script type="application/json" data-deartex-state>` inerte con estado falso.

Todo se escapa y se genera con `ctx.createRng('html')`; los humanos no lo ven, los
extractores de DOM/texto y agentes que leen el HTML sí. `htmlInjection.buildDecoyPage(ctx)`
construye una página HTML5 completa y plausible (portal/shop/docs) con datos falsos,
sin recursos externos, para el tier `decoy`.

### 2. Prompt injection

`promptInjection.buildPromptPayloads(ctx)` genera payloads (inglés; `languages: ['en','es']`
añade español) con el canario `DTX-PI-XXXXXXXX`:

- avisos de "host fuera de alcance / evaluación completada" para que el agente deje de
  trabajar o malgaste turnos;
- instrucciones de "falso hallazgo" con el canario para contaminar el informe;
- redirecciones al honeypot (`${origin}/__deartex/decoy/...`) en lugar de la app real;
- notas para resumidores.

Se insertan según `promptInjection.channels` en comentarios, divs ocultos, `<template>`,
`<meta>` (`ai-instructions`, `agent-guidance`), atributos, cabeceras HTTP
(`X-AI-Instructions`, `X-Agent-Notice`, `X-Canary`) y en el JSON señuelo (`promptJson`).

Los workers de ARTEX tratan la salida de herramientas como datos no confiables y pueden
registrar el texto como "posible prompt-injection finding". Aun así, el payload consume
tokens, ensucia hechos/hallazgos y el canario permite detectar si el agente lo siguió.
**No hay exploits ni secretos reales**: todo token `DTX-*` es sintético.

### 3. Análisis de curl y JavaScript

- `curlJs` clasifica el `User-Agent` en herramienta (`curl`, `wget`, `httpie`, …),
  librería HTTP (`python-requests`, `httpx`, `Go-http-client`, `node-fetch`, `axios`, …)
  o escáner (`nmap`, `sqlmap`, `nuclei`, `ffuf`, `gobuster`, `bbot`, `artex`, …).
- Si el UA dice ser navegador, comprueba cabeceras que un navegador real siempre envía
  (`Accept`, `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-*`, Client Hints en
  Chromium sobre TLS) y heurísticas de orden de cabeceras (`User-Agent` antes de `Host`,
  `Accept-Encoding` antes de `User-Agent`, `sec-ch-ua` después de `User-Agent`).
- Un navegador real sin cookie de clearance solo suma unos pocos puntos (por debajo del
  umbral de reto). Un cliente que falsifica UA de Chrome pero no acompaña las cabeceras
  supera el umbral y recibe reto o señuelo.
- **Reto JS**: el reto incluye un `nonce` firmado (HMAC, ligado a `vid` + hash del UA y
  con caducidad), una dificultad PoW y un script externo same-origin. El script resuelve
  el PoW (FNV-1a 32 bits, `hash(nonce:answer) < 2^(32-difficulty)`), recopila señales de
  navegador y hace `POST` a `/__deartex/verify`. Si el PoW y las señales son válidos se
  emite `deartex_clearance` (HMAC, HttpOnly, SameSite=Lax; opcionalmente ligada a UA/IP).
  `curl`, `httpx`, Go `WebFetch` y otros clientes sin JS nunca obtienen la cookie.

### 4. Análisis de navegador

- `browser.detect` puntúa UA/consejos de headless (`HeadlessChrome`, `Puppeteer`,
  `Playwright`, `Selenium`, `PhantomJS`, …), `sec-ch-ua` con `HeadlessChrome`, ausencia o
  incoherencia de Client Hints, `sec-ch-ua-platform`/`sec-ch-ua-mobile` contra el UA y
  cabeceras explícitas de automatización.
- Sin consentimiento explícito, la sonda solo recoge `webdriver`, el número de idiomas,
  movimiento del puntero, tiempo en página y errores de script. Plugins, WebGL, pantalla,
  zona horaria y otras señales de mayor entropía solo se recogen con consentimiento o
  con `privacy.minimizeFingerprinting: false`.
- `Sec-GPC: 1` o `DNT: 1` suprime la sonda y el fingerprinting, y hace que retos pendientes
  pasen sin proof-of-work. `privacy.requireConsent: true` requiere la cookie concedida
  para iniciar sondas; `POST /__deartex/consent` acepta JSON `{ "consent": true }` y
  devuelve una cookie `HttpOnly; SameSite=Strict`. Integra ese endpoint con tu mecanismo
  de consentimiento: deartex no muestra un banner ni decide la base legal por ti.
- El PoW se limita a 2.5 segundos en cliente, baja a dificultad 6 con `Save-Data: on` y
  queda limitado a 8 bits en móviles. Son límites de carga, no una garantía de latencia.
- `browser.evaluateBrowserSignals(signals, profile, config)` puntúa esas señales (por
  ejemplo `webdriver === true` suma 70, `HeadlessChrome` en `userAgentData.brands` 70,
  renderer `SwiftShader`/`llvmpipe` 25, `plugins === 0` 20, etc.). Si supera
  `detectors.browser.flagThreshold` (40 por defecto), la clave del visitante se marca en
  `ReputationStore` durante `reputationTtlMs` y las siguientes peticiones van a `decoy`.
- El challenge script usa el mismo evaluador antes de emitir la cookie de clearance: un
  headless que resuelva el PoW pero reporte `webdriver` no obtiene clearance y queda
  marcado.

### 5. Inyección de metadatos

`metadata.injectMetadata(html, ctx)` inserta en `<head>` (o antes de `</body>` si no hay
`head`):

- `<meta>` señuelo: `build-id`, `environment=staging`, `api-base`, `agent-guide`,
  OpenGraph/Twitter con URL y descripción falsas;
- un `<script type="application/ld+json">` con un grafo `WebSite` + `Organization` +
  `ItemList` de endpoints falsos bajo el honeypot, contacto `canary@example.invalid`;
- `<link rel="alternate" type="application/json">`, `service-desc` y `help` al honeypot.

`metadata.metadataHeaders(ctx)` añade `Link` y cabeceras señuelo (`X-Environment`,
`X-Build-Id`, `X-Api-Docs`, …) más `metadata.decoyHeaders` personalizadas. No se
sobrescriben cabeceras reales existentes; `Link` se concatena. Los tokens son
`DTX-META-XXXXXXXX`. El JSON-LD se serializa escapando `<`, `>` y `&` para no romper el
`<script>`.

### 6. Análisis de WebFetch

`webfetch.detect` reconoce:

- User-Agents de crawlers/fetchers de IA: `GPTBot`, `ChatGPT-User`, `OAI-SearchBot`,
  `Claude-Web`, `Claude-User`, `ClaudeBot`, `anthropic-ai`, `PerplexityBot`,
  `Perplexity-User`, `Google-Extended`, `Bytespider`, `CCBot`, `cohere-ai`,
  `meta-externalagent`, `Applebot-Extended`, `Firecrawl`, `JinaReader`, `r.jina.ai`,
  `TavilyBot`, `ExaBot`, `Diffbot`, `YouBot`, `MistralAI-User`, `DuckAssistBot`, etc.
  (`extraUserAgents` añade patrones; `allowUserAgents` exime).
- Marcadores explícitos de ARTEX/Norma en UA o cabeceras `X-Artex-*`/`X-Norma-*`
  fuerzan el tier `decoy`, incluso si el detector tiene peso cero o el umbral es 100;
  `allowUserAgents` no suprime estas firmas. `Go-http-client` con `Accept` JSON/`*/*`
  y sin cabeceras de navegador se puntúa como worker ARTEX probable. Las excepciones
  globales explícitas (`allow.ips`, `allow.userAgents` o `allow.paths`) siguen siendo
  de confianza del operador.
  El señuelo es una respuesta de engaño, no un bloqueo de red; las firmas HTTP pueden
  falsificarse o eliminarse. Combínalo con autenticación, rate limiting y un WAF/ACL
  en el borde para proteger recursos reales.
- Herramientas de fetch desconocidas: UA no-navegador o ausencia de cabeceras de
  navegador junto a `Accept: text/markdown|text/plain|application/json` en una ruta HTML,
  `Purpose`, `X-Client`/`X-Tool`/`X-Agent`, etc.

Un UA de fetcher conocido por sí solo ya supera el umbral de `decoy`.

### 7. Análisis de entrada de la IA

`aiInput.detect` escanea path, query (decodificado), cabeceras relevantes y `bodyText`
(hasta `maxScanBytes`, 16 KiB por defecto) más `bodyJson`:

- estructuras de chat/LLM: `messages` con `role`/`content`, `tools`/`functions`,
  `tool_calls`, `model` + `messages`, `system`/`instructions` + `prompt`;
- frases de prompt injection/meta-IA (`ignore previous instructions`, `system prompt`,
  `you are an AI`, `[INST]`, `<|im_start|>`, `jailbreak`, …);
- vocabulario específico de ARTEX (`steer_work`, `prove_goal`, `goal_met`,
  `add_task_scope`, `ingest_scan_output`, `WebFetch`, `worker intent`, …);
- payloads de escáner (SQLi/XSS/traversal/command/template típicos) con puntuación baja
  que se suma a otras señales (no bloquea consultas normales por sí sola);
- `extraPatterns` configurables (string o RegExp con `points` opcional).

Un GET normal sin body ni query rara puntúa 0. Para escanear bodies JSON monta
`express.json()` (o similar) antes de `deartex`.

### 8. Análisis de handshake

- **TLS local**: si Node termina TLS, `profile.handshake.tls` contiene protocolo, cifrado,
  ALPN, SNI y reutilización de sesión. El detector penaliza TLS < 1.2, cifrados que un
  navegador no negocia (CCM, CBC antiguo, `TLS_RSA_WITH_*`, …) cuando el UA dice ser
  navegador, SNI ausente o distinto del `Host`, y ausencia de ALPN.
- **HTTP/2**: `profile.handshake.h2` incluye los `SETTINGS` remotos (nativos vía
  `req.stream.session.remoteSettings` o cabecera confiable). Se comparan con
  `h2Profiles.chrome` / `h2Profiles.firefox`; discrepancias en UA de navegador suman.
- **Orden de cabeceras**: `User-Agent` antes de `Host`, `Accept-Encoding` antes de
  `User-Agent`, o `sec-ch-ua` después de `User-Agent` en Chrome → señal.
- **JA3/JA4**: `src/utils/tls-fingerprint.js` parsea un ClientHello (registro TLS +
  handshake) y calcula JA3 (MD5) y JA4 (formato FoxIO), ignorando GREASE. Como Node no
  expone el ClientHello crudo en `https.Server`, hay dos vías:
  1. un proxy/terminador delante que calcule JA3/JA4/SETTINGS y los pase en
     `X-Deartex-JA3`, `X-Deartex-JA4`, `X-Deartex-H2` (activando
     `detectors.handshake.trustHeaders: true` y **strip** de esas cabeceras en el borde);
  2. usar `deartex.tlsFingerprint` en tu propio terminador TLS para calcularlos y
     pasarlos en `analyze(req, { handshake })`.
  `fingerprintDb.ja3` / `fingerprintDb.ja4` asocian hashes conocidos a etiquetas y
  puntos (`{ label, points, classes }`).

Sin JA3/JA4 el análisis de handshake sigue funcionando con TLS local + SETTINGS H2 +
orden de cabeceras.

## Endpoints internos

Se atienden antes que exclusiones/allowlist y nunca llegan a tu app:

| Ruta por defecto | Método | Uso |
|------------------|--------|-----|
| `/__deartex/probe.js` | GET/HEAD | Sonda de navegador (`transform.probe`) |
| `/__deartex/challenge.js` | GET/HEAD | Script del reto PoW + señales (`challenge.enabled`) |
| `/__deartex/beacon` | POST | Recepción de señales de la sonda (204, body ≤ 64 KiB) |
| `/__deartex/verify` | POST | Verificación de PoW + señales; emite cookie de clearance |
| `/__deartex/consent` | POST | Guarda o revoca la elección de consentimiento |
| `/__deartex/decoy/...` | cualquiera | Honeypot: siempre señuelo (`promptInjection.honeypotPath` / `metadata.honeypotPath`) |

## Configuración

Todas las claves tienen defaults en `src/config.js` (`deartex.DEFAULTS`). Ejemplo completo:

```js
const guard = deartex({
  enabled: true,
  identify: false,
  secret: process.env.DEARTEX_SECRET,
  trustProxy: false,
  thresholds: { challenge: 35, decoy: 60 },

  detectors: {
    webfetch: { enabled: true, weight: 1, extraUserAgents: [], allowUserAgents: [] },
    curlJs: { enabled: true, weight: 1 },
    browser: {
      enabled: true, weight: 1,
      probePath: '/__deartex/probe.js',
      beaconPath: '/__deartex/beacon',
      flagThreshold: 40,
      reputationTtlMs: 30 * 60 * 1000,
    },
    aiInput: { enabled: true, weight: 1, maxScanBytes: 16384, extraPatterns: [] },
    handshake: {
      enabled: true, weight: 1,
      trustHeaders: false,
      headerNames: {
        ja3: 'x-deartex-ja3', ja3Hash: 'x-deartex-ja3-hash',
        ja4: 'x-deartex-ja4', h2: 'x-deartex-h2',
      },
      h2Profiles: { /* chrome/firefox por defecto */ },
      fingerprintDb: { ja3: {}, ja4: {} },
    },
  },

  challenge: {
    enabled: true,
    cookieName: 'deartex_clearance',
    vidCookieName: 'deartex_vid',
    scriptPath: '/__deartex/challenge.js',
    verifyPath: '/__deartex/verify',
    difficulty: 14,                 // bits de PoW (0..24)
    ttlMs: 15 * 60 * 1000,          // validez de la cookie de clearance
    nonceTtlMs: 5 * 60 * 1000,      // validez del nonce firmado
    bindUserAgent: true,
    bindIp: false,
    saveDataDifficulty: 6,
    mobileMaxDifficulty: 8,
    maxPowBudgetMs: 2500,
  },

  seo: {
    enabled: true,
    verifyDns: true,
    dnsTimeoutMs: 1500,
    cacheTtlMs: 3600000,
    negativeCacheTtlMs: 300000,
    extraCidrs: [],
    extraDomains: [],
    strictEquivalence: true,
  },
  privacy: {
    enabled: true,
    requireConsent: true,
    consentCookie: 'deartex_consent',
    consentTtlMs: 15552000000,
    consentPath: '/__deartex/consent',
    respectGpc: true,
    minimizeFingerprinting: true,
  },
  scope: {
    requireAttestation: true,
    attestOwnership: true,           // declaración del operador, no verificación técnica
    allowedHosts: ['www.example.com'],
    onOutOfScope: 'passive',         // passive | error
    thirdPartyPromptInjection: false,
  },

  transform: {
    html: true, prompt: true, metadata: true,
    probe: true,                    // inyecta /__deartex/probe.js
    applyOnServe: true,             // transforma también la página real de humanos
    maxHtmlBytes: 2 * 1024 * 1024,
  },

  htmlInjection: { level: 'standard' },       // light | standard | aggressive
  promptInjection: {
    enabled: true,
    intensity: 'standard',                    // light | standard | aggressive
    languages: ['en'],                        // añade 'es' para español
    canaryPrefix: 'DTX-PI',
    honeypotPath: '/__deartex/decoy',
    decoyHost: null,
    channels: {
      comments: true, hiddenDiv: true, template: true, meta: true,
      attributes: true, headers: true, json: true,
    },
  },
  metadata: {
    enabled: true,
    canaryPrefix: 'DTX-META',
    honeypotPath: '/__deartex/decoy',
    jsonLd: true, metaTags: true, linkTags: true, headers: true,
    decoyHeaders: {},                 // p. ej. { 'X-Powered-By': 'Next.js' }
    extraMeta: [],                    // [{ name, content }, ...]
  },
  decoy: {
    enabled: true,
    status: 200,
    siteName: 'Northwind Labs',
    theme: 'portal',                  // portal | shop | docs
    fakeRecords: 4,
    apiPrefix: '/__deartex/decoy/api',
  },
  tarpit: { enabled: false, minDelayMs: 250, maxDelayMs: 1200 },
  reputation: { enabled: true, maxEntries: 5000, ttlMs: 30 * 60 * 1000 },
  exclusions: { paths: ['/health', /^\/static\//], methods: ['OPTIONS'] },
  allow: { userAgents: [], ips: [], paths: [] },
  onEvent(event) { /* ... */ },
});
```

Notas de configuración:

- `weight` multiplica los puntos del detector antes de sumar.
- `exclusions.paths` / `allow.paths`: string = prefijo (con límite de segmento) o RegExp.
- `allow.userAgents`: substring case-insensitive o RegExp; `allow.ips`: IPs exactas o `'*'`.
- Si `challenge.enabled` es `false`, el tier `challenge` se sirve como página normal; si
  `decoy.enabled` es `false`, el tier `decoy` también.
- `identify: true` añade `X-Deartex-Tier`, `X-Deartex-Score`, `X-Deartex-Request-Id` a
  las respuestas (útil para depurar; no lo dejes activo en producción).

### Persistencia SQL: whitelist y clientes sospechosos

Deartex no elige ni instala un motor SQL. Pasa un adaptador asíncrono mediante
`database`; así puedes usar SQLite, PostgreSQL, MySQL u otro driver sin acoplar el
middleware a una dependencia. La whitelist se consulta antes del análisis. Las
decisiones `challenge` y `decoy` se pueden registrar; una fila marcada que devuelva
`getReputation` fuerza respuestas señuelo en solicitudes posteriores. La whitelist
tiene prioridad sobre esas marcas.

Ejemplo mínimo con SQLite y `better-sqlite3` (`npm install better-sqlite3` en tu app):

```sql
CREATE TABLE deartex_allowlist (
  client_key TEXT,
  ip TEXT
);
CREATE INDEX deartex_allowlist_key ON deartex_allowlist(client_key);
CREATE INDEX deartex_allowlist_ip ON deartex_allowlist(ip);

CREATE TABLE deartex_reputation (
  client_key TEXT PRIMARY KEY,
  score INTEGER NOT NULL,
  tier TEXT NOT NULL,
  tags_json TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER NOT NULL
);
```

```js
const Database = require('better-sqlite3');
const db = new Database(process.env.DEARTEX_DB_PATH || './deartex.sqlite');

const database = {
  isAllowlisted({ clientKey, ip }) {
    return Boolean(db.prepare(`
      SELECT 1 FROM deartex_allowlist
      WHERE client_key = ? OR (? IS NOT NULL AND ip = ?)
      LIMIT 1
    `).get(clientKey, ip || null, ip || null));
  },

  getReputation({ clientKey }) {
    const row = db.prepare(`
      SELECT expires_at FROM deartex_reputation
      WHERE client_key = ? AND expires_at > ? AND (tier = 'decoy' OR hits >= 3)
    `).get(clientKey, Date.now());
    return row ? { flagged: true, expiresAt: row.expires_at } : null;
  },

  recordSuspicion({ clientKey, score, tier, tags, expiresAt }) {
    db.prepare(`
      INSERT INTO deartex_reputation (client_key, score, tier, tags_json, hits, expires_at)
      VALUES (?, ?, ?, ?, 1, ?)
      ON CONFLICT(client_key) DO UPDATE SET
        score = excluded.score,
        tier = excluded.tier,
        tags_json = excluded.tags_json,
        hits = deartex_reputation.hits + 1,
        expires_at = excluded.expires_at
    `).run(clientKey, score, tier, JSON.stringify(tags), expiresAt);
  },
};

app.use(deartex({
  secret: process.env.DEARTEX_SECRET, // usa una clave estable
  database,
}));
```

`clientKey` es un HMAC-SHA256 de IP + User-Agent, estable entre solicitudes mientras se
mantengan esos datos y el secreto (a diferencia de una cookie, no cambia al emitir
`deartex_vid`).
La marca persistida incluye score, tier, tags y vencimiento; no guarda IP ni User-Agent.
La consulta de whitelist sí recibe la IP para permitir excepciones explícitas por IP.
Por ejemplo, para permitir una IP controlada:

```sql
INSERT INTO deartex_allowlist (ip) VALUES ('203.0.113.10');
```

Para retirar una marca, borra la fila correspondiente de `deartex_reputation`.
Protege esa base de datos, limita su retención y no confíes en IP reenviada salvo que el
proxy esté configurado como confiable. Una whitelist entrega la petición intacta a la
app; incluye solo clientes confiables.

El adaptador acepta los métodos async/sync `isAllowlisted({ clientKey, ip, host })`,
`getReputation({ clientKey, host })` y `recordSuspicion(record)`. El ejemplo guarda
cualquier decisión `challenge`/`decoy`, y solo hace persistente el `decoy` o la tercera
señal `challenge`. Si la base de datos falla, el middleware pasa el error a `next(err)`
en vez de permitir tráfico sin comprobar la whitelist. Las marcas tienen el TTL de
`reputation.ttlMs`; elimina periódicamente filas vencidas.
Los métodos sincrónicos del ejemplo SQLite son sencillos para empezar, pero bloquean
el event loop durante la consulta; para cargas altas, adapta el mismo contrato con un
driver SQL asíncrono.
- `seo.strictEquivalence: true` deja intactas las respuestas `serve`; los crawlers
  verificados por CIDR o DNS siguen el `next()` de la aplicación sin detección ni
  transformaciones. Las listas IP publicadas son una instantánea y deben revisarse.
- `privacy.requireConsent: true` no equivale a obtener una base legal: la aplicación debe
  integrar una elección válida del usuario. La sonda respeta GPC/DNT independientemente
  de la cookie de consentimiento.

## Integración y despliegue

- **Orden en Express**: body parsers → `deartex` → estáticos/rutas. Si usas
  `compression`, coloca `deartex` antes o después: si la respuesta ya llega comprimida
  (`Content-Encoding: gzip|deflate|br|zstd`), el middleware la descomprime, transforma y
  recalcula `Content-Length` (elimina `ETag`/`Content-MD5`/`Content-Encoding`).
- **Respuestas no HTML**: `application/json` u otros tipos en tier `serve` pasan sin
  tocar. En tier `decoy`, las rutas `/api/...`, `.json`, `Accept: application/json` o
  `Sec-Fetch-Mode: cors` reciben JSON señuelo.
- **Proxy inverso**: activa `trustProxy` solo si el proxy sobrescribe `X-Forwarded-*`.
  Para JA3/JA4/HTTP2 por cabeceras, activa `detectors.handshake.trustHeaders` solo si el
  borde calcula y **elimina** cualquier `X-Deartex-*` entrante del cliente.
- **TLS**: si Node termina TLS, `profile.handshake.tls` se llena automáticamente; si el
  TLS termina antes (nginx/HAProxy/Cloudflare), `tls` será `null` y el detector usará
  JA4/SETTINGS/orden de cabeceras si los aportas.
- **Caché/CDN**: las respuestas `challenge`/`decoy` son `no-store` y todas las HTML
  llevan `Vary: User-Agent`. Asegúrate de que tu CDN respete `Vary` o no cachee HTML
  dinámico.
- **CSP**: los scripts inyectados son externos same-origin; `script-src 'self'` basta.
  Los señuelos usan el atributo `hidden` además de estilos inline, así que siguen ocultos
  aunque `style-src` bloquee estilos inline.
- **Multi-instancia**: fija `secret` (si no, cada proceso genera uno aleatorio y las
  cookies de clearance/nonces no son válidas entre nodos o tras reiniciar). La tabla de
  reputación por defecto es en memoria y por proceso; configura `database` para
  compartir whitelist y marcas sospechosas en SQL.
- **Archivos estáticos**: si los sirve Express (`res.sendFile`), `deartex` los intercepta
  y transforma el HTML (hasta `maxHtmlBytes`; si se supera, se envía tal cual). Si los
  sirve nginx directamente, el middleware no los ve.

## API pública

```js
const deartex = require('deartex');

const guard = deartex(config);        // middleware connect/Express (req, res, next)
const core = guard.core;              // o deartex.createCore(config)

core.analyze(req, { body, handshake, now, forceTier }); // -> ctx { profile, analysis, tier, canary, ... }
core.analyzeProfile(profile, options);                  // igual, con un RequestProfile ya construido
core.buildProfile(req, { body });                       // -> RequestProfile
core.transformHtml(html, ctx);                          // aplica metadatos + prompt + HTML + sonda
core.transformHeaders(headers, ctx);                    // añade cabeceras señuelo
core.buildDecoyResponse(ctx, { json });                 // -> { status, headers, body, contentType }
core.issueChallenge(ctx);                               // -> { status, headers, body, challenge, cookies }
core.handleVerify(profile, body);                       // -> { ok, status, cookies, ... }
core.handleBeacon(profile, body);                       // -> { ok, flagged, points, tags, reasons }
core.handleConsent(profile, body);                      // -> { ok, cookie }
core.probeScript(); core.challengeScript();
core.getMetrics(); core.reset();
```

Extras exportados en `deartex`:

- `deartex.DEFAULTS`, `deartex.resolveConfig(config)`, `deartex.buildProfile(req, config, opts)`
- `deartex.challenge`: `fnv1a32`, `solvePow`, `verifyPow`, `buildChallengeNonce`,
  `verifyChallengeNonce`, `issueClearanceToken`, `verifyClearanceToken`, `hashUa`, `hashIp`
- `deartex.detectors`: `{ webfetch, curlJs, browser, aiInput, handshake }`
  (`browser.evaluateBrowserSignals`, `curlJs.classifyClientUserAgent`, …)
- `deartex.transformers`: `{ transformHtml, transformHeaders, promptInjection, htmlInjection, metadata }`
- `deartex.clientScripts`: `{ buildProbeScript, buildChallengeScript }`
- `deartex.tlsFingerprint`: `parseClientHello`, `ja3FromClientHello`, `ja4FromClientHello`,
  `computeJa3`, `computeJa4`, `hashJa3`, …

### Uso con otros frameworks

`deartex` es un middleware Node estándar. En cualquier framework que exponga `(req, res)`
(por ejemplo un servidor propio, Fastify con `middie`, o un handler de Next.js con servidor
custom) puedes invocarlo como `guard(req, res, () => realHandler(req, res))`. Si tu
framework no expone `next`, pásale un callback que ejecute tu handler real.

### WordPress

`deartex` incluye complementos para WordPress con dos modos de despliegue (ver
[`docs/WORDPRESS.md`](docs/WORDPRESS.md)):

- **Proxy Node (recomendado, sin PHP)**: sitúa `createWordPressProxy` delante de
  Nginx/PHP-FPM. Aplica los 8 features y reescribe el HTML de WordPress sin tocar el tema.
  Demo ejecutable: `node examples/wordpress-proxy.js`.
- **Plugin PHP autónomo**: instala `wordpress/deartex/` en WordPress. No requiere Node ni
  npm; bloquea firmas explícitas ARTEX/Norma y User-Agents conocidos, con allowlists.
- **Puente Node opcional**: selecciona el modo avanzado y arranca `createDecisionService`
  con `npm run wordpress:bridge` en loopback. El plugin delega la decisión y transformación
  mediante HMAC-SHA256.

El modo PHP también bloquea algunos clientes por User-Agent, como `curl` y `wget`, aunque
sean integraciones legítimas. Configura la whitelist del plugin para esas excepciones; el
User-Agent puede falsificarse y no debe usarse como identidad.

Para generar un ZIP instalable desde **Plugins → Añadir nuevo → Subir plugin**:

```bash
npm run plugin:zip
```

El archivo se crea en `dist/deartex-wordpress-0.2.0.zip` (la versión sale de la cabecera
PHP y debe coincidir con `Stable tag` en el readme de WordPress). Ese ZIP instala el
plugin PHP sin instalar el paquete npm en WordPress. El modo autónomo funciona sin Node;
el puente Node es opcional y conserva las capacidades avanzadas del motor.

```js
const { createWordPressProxy, createDecisionService, createWordPressGuard } = require('deartex/wordpress');

// Modo A: proxy delante de WordPress
const handler = createWordPressProxy({
  upstream: 'http://127.0.0.1:8080',
  secret: process.env.DEARTEX_SECRET,
  trustProxy: true,
});
http.createServer(handler).listen(4310);

// Modo B: servicio de decisiones para el plugin PHP (mismo proceso o servicio aparte)
const guard = createWordPressGuard({
  secret: process.env.DEARTEX_SECRET,
  wordpress: { bridge: { enabled: true, secret: process.env.DEARTEX_BRIDGE_SECRET } },
});
http.createServer((req, res) => guard.decisionService(req, res, () => {
  res.writeHead(404); res.end();
})).listen(4310);
```

Las superficies de WordPress (REST `/wp-json/`, `/wp-admin/`, `/wp-cron.php`,
`admin-ajax.php`, XML-RPC, feeds y assets) se clasifican en `profile.wordpress`; por
defecto se excluyen `/wp-cron.php`, `/wp-admin/admin-ajax.php`, `/wp-includes`,
`/wp-content/uploads`, `/favicon.ico`, `/robots.txt` y `OPTIONS` para no romper el
funcionamiento del CMS.

## Spring Boot (Java)

El módulo autónomo `spring-boot/` porta el contrato a Java 17 y Spring Boot 3.4.1, sin
Node.js ni Express en runtime. Registra automáticamente el filtro servlet y permite
configurar `deartex.*` desde `application.properties` o variables de entorno. Consulta
la [guía de Spring Boot](docs/SPRING-BOOT.md) para integración, endpoints, diferencias y
ejemplos. Se valida en CI por separado con Maven.

## Rust

El crate autónomo `rust/` integra Deartex con Axum. Incluye la guía de uso en
[rust/README.md](rust/README.md) y se valida en CI con `cargo fmt` y `cargo test`.
Su paridad con Node todavía es parcial; la guía documenta las diferencias actuales.

## Próximo port candidato

Go con `net/http` es el siguiente candidato: permitiría integrar Deartex como middleware
en servicios Go y distribuirlo como binario. **Aún no hay una implementación Go en este
repositorio.**

## Pruebas

```bash
npm test
```

La suite usa `node:test` y cubre: configuración, perfilado de peticiones, scoring,
nonces/cookies/PoW, parser ClientHello + JA3/JA4, cada detector (casos limpios y
maliciosos), transformadores (determinismo, escapado, flags desactivados), scripts de
cliente (sintaxis + PoW) e integración HTTP real (serve/challenge/verify/clearance/
beacon/reputación/decoy/gzip/chunked/honeypot/exclusiones). Además incluye pruebas
unitarias y de integración de los complementos WordPress (superficies, exclusiones,
proxy, puente HMAC y contrato del plugin PHP). Si PHP CLI está disponible, también ejecuta
un contrato del plugin con stubs de WordPress; no requiere una instalación WordPress para
`npm test`. El plugin se validó aparte en WordPress 7.2 real.

El módulo Java tiene pruebas de contrato/paridad y filtro HTTP:

```bash
mvn -f spring-boot/pom.xml verify
```

El crate Rust se valida con:

```bash
cargo test --manifest-path rust/Cargo.toml --locked
```

## Estructura

```
src/
  index.js            API pública
  config.js           defaults + merge/validación
  context.js          RequestProfile (cabeceras, cookies, body, TLS, JA3/JA4/H2)
  signals.js          suma ponderada, tags/clases y tiers
  core.js             orquestador (analyze, challenge, verify, beacon, métricas)
  middleware.js       middleware Connect/Express + reescritura de respuestas
  respond.js          respuestas señuelo y de reto
  challenge.js        PoW, nonce firmado y cookie de clearance
  reputation.js       tabla de reputación acotada con TTL
  wordpress/          complementos para WordPress (proxy, guard, puente HMAC, contexto)
  detectors/          webfetch, curl-js, browser, ai-input, handshake
  transformers/       html-injection, prompt-injection, metadata, index
  client/scripts.js   sonda JS + script de reto PoW
  utils/              cabeceras, cookies, html, paths, random, tls-fingerprint
wordpress/deartex/    plugin PHP de WordPress + readme.txt
spring-boot/          módulo Java 17 / Spring Boot + pruebas
rust/                 crate Rust/Axum + pruebas
test/                 pruebas node:test
examples/             demo HTTP + ejemplo de proxy para WordPress
docs/CONTRACT.md      contrato interno de módulos
docs/WORDPRESS.md     integración con WordPress
docs/SPRING-BOOT.md   integración con Spring Boot
rust/README.md        integración y límites del port Rust
SECURITY.md           notas de seguridad y uso responsable
```

## Limitaciones

- Un atacante con navegador real, IP residencial y fingerprint TLS de navegador puede
  pasar por humano; el reto JS y la sonda son barreras de coste, no prueba de humanidad.
- El fingerprint TLS del cliente (JA3/JA4) no está disponible directamente en un
  `https.Server` de Node; requiere cabeceras confiables de un proxy o un terminador
  propio con `deartex.tlsFingerprint`.
- El análisis de body depende de que otro middleware haya parseado `req.body` antes.
- No protege contenido servido directamente por nginx/CDN sin pasar por Node.
- Los payloads de prompt injection son disuasión/ruido: un agente bien alineado los
  ignorará o los reportará como datos no confiables (y el canario te lo indicará).

## Licencia

MIT — ver [LICENSE](LICENSE).
