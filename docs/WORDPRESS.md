# WordPress

Integración de `deartex` con WordPress. El plugin PHP puede ejecutarse de forma autónoma;
el proxy y el puente avanzado requieren Node.js >= 18.

| Modo | Componente principal | Cuándo usarlo |
|------|----------------------|---------------|
| **A — Proxy Node** | `createWordPressProxy` + `createWordPressGuard` | Puedes colocar Node delante de WordPress (recomendado; sin PHP) |
| **B — Plugin PHP autónomo** | `wordpress/deartex/deartex.php` | Quieres protección básica sin Node, npm, JS de sonda o servicios externos |
| **C — Plugin PHP + puente Node** | `wordpress/deartex/deartex.php` + `createDecisionService` | WordPress delega detección y transformaciones avanzadas a Node |

El modo PHP autónomo detecta firmas explícitas ARTEX/Norma, algunos User-Agents conocidos
de scanners y bots, ofrece allowlists de IP exacta/User-Agent y mantiene una marca efímera
basada en HMAC por 15 minutos. Las coincidencias reciben 403. No inspecciona TLS, ejecuta
PoW, transforma HTML ni intenta identificar navegadores; no sustituye un WAF ni
autenticación. `curl` y `wget` también se bloquean por defecto, incluso cuando los usa una
integración legítima; permite esa integración por IP o por subcadena de User-Agent. Ambas
señales pueden falsificarse: la whitelist debe usarse con criterio. Las marcas no guardan
IP/User-Agent en claro.

Revisa [README.md](../README.md), [COMPLIANCE.md](../COMPLIANCE.md) y
[SECURITY.md](../SECURITY.md): esta guía describe controles técnicos, no asesoramiento legal.

## Modo A — Proxy Node

Un proceso Node escucha en el borde y reenvía a WordPress por HTTP/HTTPS
(`wordpress.proxy.upstream`). `createWordPressGuard` aplica las exclusiones de WordPress
antes de delegar en `core.middleware`; los endpoints internos `/__deartex/*` se atienden
en Node y nunca llegan a WordPress. En `serve`, `next()` entra en el reenvío y
`installServeRewrite` captura la respuesta del upstream para transformar el HTML con todos
los transformadores (inyección HTML, prompt injection, metadatos y sonda JS).

```text
Cliente ──► Node: createWordPressProxy(createWordPressGuard)
              ├─ /__deartex/* (probe.js, challenge.js, beacon, verify, consent, decoy)
              │     └─► core.middleware responde (no se reenvía)
              ├─ exclusión WP (wp-cron.php, admin-ajax.php, wp-includes, OPTIONS, ...)
              │     └─► next() ──► upstream WordPress ──► cliente (intacto)
              └─ análisis deartex
                    ├─ challenge / decoy ──► respuesta deartex (no se contacta a WP)
                    └─ serve ──► next() ──► upstream (método, path, query y cabeceras)
                                   ◄── respuesta upstream
                                   └─ installServeRewrite: HTML + cabeceras ──► cliente
```

El proxy conserva método, ruta, query y cabeceras de la petición (ajustando `Host` al
upstream y descartando cabeceras hop-by-hop). Las respuestas no HTML pasan sin tocar; si
se supera `transform.maxHtmlBytes` (2 MiB) se envía el original. Configura `trustProxy`
solo si hay un reverse proxy de confianza que sobrescriba `X-Forwarded-*`.

## Modo B — Plugin PHP autónomo

El plugin funciona en modo PHP sin componentes de Node. En Ajustes → Deartex, elige
**PHP autónomo (sin Node)** (valor predeterminado). Configura opcionalmente IPs exactas,
fragmentos de User-Agent permitidos y rutas excluidas. Se mantiene la respuesta real para
peticiones no detectadas y no se inyecta JS ni se altera el HTML.

## Modo C — Plugin PHP + puente Node

El plugin PHP intercepta la petición en WordPress y llama por loopback a un servicio Node
firmado con HMAC-SHA256 (`createDecisionService`). Node decide el tier y, si procede,
transforma el HTML final ya generado por WordPress. El plugin además reenvía los endpoints
internos `/__deartex/*` al servicio Node para que la sonda, el reto PoW y el consentimiento
funcionen igual que en Node puro. Si Node no responde, **fail-open**: WordPress responde
con normalidad.

```text
Cliente ──► WordPress / wordpress/deartex/deartex.php
              ├─ /__deartex/* (salvo los endpoints del puente)
              │     └─► reenvío loopback ──► createDecisionService (core.middleware)
              ├─ POST {bridge.path} firmado (decide)
              │     ├─ timeout / Node caído ──► fail-open: sigue WordPress
              │     ├─ tier challenge | decoy ──► status/headers/body de deartex (no-store)
              │     └─ tier serve ──► WordPress genera el HTML final
              │                         └─ POST {bridge.transformPath} firmado
              │                               ├─ timeout / Node caído ──► HTML original
              │                               └─ { html, headers } ──► respuesta al cliente
              └─ exclusión WP ──► respuesta normal de WordPress
```

`createDecisionService` es un middleware `(req, res, next)`; `createWordPressGuard` lo
expone como `.decisionService` o puedes montarlo en un proceso aparte en `127.0.0.1`.
`profileFromBridgePayload` convierte los metadatos JSON de PHP (cabeceras en minúsculas,
cookies, IP, proto) en un `RequestProfile` antes de `core.analyzeProfile`.

## Superficies y exclusiones

`WP_SURFACES` enumera las superficies que `buildWordPressProfile` añade a
`profile.wordpress` junto con `{ surface, sitePath, restRoute, isAdmin, isCron,
isXmlRpc, isFeed, isStatic }`:

| Superficie | Qué cubre | Tratamiento habitual |
|------------|-----------|----------------------|
| `front` | Páginas públicas bajo `sitePath` | Análisis completo; reescritura HTML en `serve` |
| `rest` | REST API bajo `restApiPath` (`/wp-json/`) | Análisis; en `serve` el JSON no se reescribe, en `decoy` puede devolverse JSON señuelo |
| `admin` | `/wp-admin/` | Analizado salvo `admin-ajax.php` (excluido por defecto) |
| `cron` | `/wp-cron.php` | Excluido por defecto (`excludeWpCron: true`) |
| `ajax` | `/wp-admin/admin-ajax.php` | Excluido por defecto (`excludeAdminAjax: true`) |
| `xmlrpc` | `/xmlrpc.php` | Analizado: superficie frecuente de automatización |
| `feed` | `/feed/`, `?feed=`, `/comments/feed`, `/wp-rss*.php` | Analizado; XML no se reescribe como HTML |
| `asset` | Estáticos y recursos del core/medios | Excluidos por defecto |
| `internal` | `/__deartex/*`, incluidos los endpoints del puente | Atendidos por deartex antes que WordPress |

Exclusiones añadidas por `WORDPRESS_DEFAULTS` (se suman a `exclusions` de `src/config.js`):

| Patrón o método | Motivo |
|-----------------|--------|
| `/wp-cron.php` (`excludeWpCron: true`) | Tareas programadas; un reto o señuelo rompe ejecuciones internas |
| `/wp-admin/admin-ajax.php` (`excludeAdminAjax: true`) | AJAX administrativo con nonces y sesión de WP |
| `/wp-includes` | Scripts, estilos y recursos del core |
| `/wp-content/uploads` | Archivos subidos y medios |
| `/favicon.ico` | Icono del sitio |
| `/robots.txt` | Directrices para buscadores |
| `OPTIONS` | Preflight CORS |

`pathMatches` (`src/utils/paths.js`) hace match **por prefijo con límite de segmento**, no
admite globs `**`: `/wp-includes` cubre `/wp-includes/js/...`, pero no `/wp-includes-old`.
Para reglas complejas usa `RegExp` en `exclusions.paths`. `sitePath` y `restApiPath` delimitan
la superficie; `excludeWpCron` y `excludeAdminAjax` permiten revertir esas dos exclusiones.

## Contrato del puente HMAC (Modo C)

Todas las llamadas del plugin PHP al servicio Node son `POST` con `Content-Type:
application/json` y las cabeceras:

| Cabecera | Contenido |
|----------|-----------|
| `x-deartex-timestamp` | `ts`: milisegundos desde epoch como entero decimal |
| `x-deartex-signature` | `sha256=<hex>`: HMAC-SHA256(`secret`, `` `${ts}.${body}` ``) sobre el **body crudo exacto** |

`signBridgeRequest(payload, secret, timestampMs)` devuelve `{ ts, body, signature }` para
generar peticiones firmadas desde Node (tests y herramientas). `verifyBridgeRequest(rawBody,
headers, options)` devuelve `{ ok, payload, ts, error }` y **nunca lanza**: valida IP remota
en `allowedIps` (normalizando `::ffff:`), `ts` dentro de `clockSkewMs`, firma con
`crypto.timingSafeEqual` (longitud igual), `rawBody <= maxBodyBytes` y JSON válido. Una
firma inválida se rechaza (401); el fail-open aplica solo a indisponibilidad o timeout del
servicio Node.

| Endpoint por defecto | Entrada | Salida |
|----------------------|---------|--------|
| `POST /__deartex/wp/decide` (`bridge.path`) | Metadatos de la petición PHP | `{ ok, tier, score, tags, reasons, requestId, canary, status, headers, body, scripts: { probe, challenge } }` |
| `POST /__deartex/wp/transform` (`bridge.transformPath`) | `{ request, html, requestId }` | `{ ok, html, headers }` (o `status/headers/body` de challenge/decoy si `tier !== 'serve'`) |

En `challenge`/`decoy`, `decide` incluye `status`, `headers` y `body` construidos por `core`;
el plugin los entrega sin ejecutar WordPress. En `serve`, incluye `headers` de
`core.transformHeaders` y los `scripts` permitidos por privacidad. `transform` reconstruye
el `ctx` con `profileFromBridgePayload` y aplica `core.transformHtml` /
`core.transformHeaders`, respetando `maxBodyBytes` (2 MiB).

**Replay:** `clockSkewMs` (30 s) acota la validez, pero sin almacén de nonces una petición
capturada puede repetirse en esa ventana. Mantén el skew bajo, restringe a loopback y, si
necesitas no-replay estricto, añade un `requestId` único con caché en tu capa de transporte.

## Privacidad, SEO y cumplimiento

Las transformaciones en `serve` inyectan DOM oculto, metadatos señuelo, prompt injection y
una sonda JS: **el HTML entregado difiere según el cliente**, lo que puede entrar en
conflicto con directrices de buscadores (cloaking) o términos de proveedores de IA.

- Para un despliegue conservador usa `seo.enabled: true`, `seo.verifyDns: true`,
  `seo.strictEquivalence: true` (no transforma `serve`), `scope.requireAttestation: true`
  con `scope.attestOwnership: true`, `scope.allowedHosts` y
  `scope.thirdPartyPromptInjection: false`. Los crawlers verificados por CIDR/DNS pasan
  intactos; la atestación es una declaración del operador, no verificación técnica.
- `privacy.requireConsent: true`, `privacy.respectGpc: true` y
  `privacy.minimizeFingerprinting: true` limitan la sonda; `Sec-GPC: 1` / `DNT: 1` la
  suprimen junto con el PoW. Integra `POST /__deartex/consent` con tu banner de WP:
  deartex no muestra aviso ni determina base legal.
- Los scripts son externos same-origin (`/__deartex/probe.js`, `/__deartex/challenge.js`):
  `script-src 'self'` basta; el DOM señuelo usa `hidden`, aunque bloquees estilos inline.
- `challenge`/`decoy` llevan `no-store` y el HTML `Vary: User-Agent`. Desactiva la caché de
  páginas para HTML dinámico o haz que respete `Vary`, y excluye `/__deartex/*`.

## Seguridad y operación

1. **Secreto estable:** usa un valor aleatorio largo compartido entre nodos y PHP (`secret`
   y `wordpress.bridge.secret`). Sin él, cada proceso genera uno propio y cookies, nonces y
   firma del puente dejan de coincidir tras reiniciar o entre nodos.
2. **`allowedIps`:** por defecto `['127.0.0.1', '::1']`. No expongas el puente a internet;
   limita el puerto con firewall y añade solo la IP exacta de un contenedor hermano.
   `x-deartex-forwarded-for` solo se acepta cuando el par TCP es local (`loopback`), para
   que un cliente remoto no pueda falsificar la IP permitida.
3. **Cabeceras reenviadas:** `trustProxy: false` por defecto. No actives `trustProxy` ni
   `detectors.handshake.trustHeaders` salvo que un proxy de confianza **sobrescriba** y
   **elimine** `X-Forwarded-*` / `X-Deartex-*` del cliente. En Modo C, PHP debe enviar
   `REMOTE_ADDR`, no `X-Forwarded-For` sin filtrar.
4. **No cachear challenge/decoy:** verifica que plugins de caché de WP y el CDN respeten
   `no-store` y `Vary: User-Agent`, y excluyan `/__deartex/*`.
5. **WP-Cron, REST y admin-ajax:** mantén las exclusiones por defecto. Un challenge sobre
   `/wp-cron.php` o `/wp-admin/admin-ajax.php` rompe tareas y AJAX legítimos; `/wp-json/`
   suele requerir acceso para integraciones y crawlers verificados.
6. **No es autenticación:** no sustituye WAF, rate limiting ni protección de `/wp-login.php`.
7. **Fail-open consciente:** si Node cae en Modo C el sitio queda sin protección deartex;
   monitoriza el puente y aplica ACL en el borde para tráfico crítico.

## Configuración

`resolveWordPressConfig(userConfig)` fusiona `DEFAULTS` de `src/config.js` con
`WORDPRESS_DEFAULTS` y delega la validación en `resolveConfig`:

```js
wordpress: {
  sitePath: '/',
  restApiPath: '/wp-json/',
  excludeWpCron: true,
  excludeAdminAjax: true,
  proxy: { upstream: null, timeoutMs: 15000 },
  bridge: {
    enabled: false,
    path: '/__deartex/wp/decide',
    transformPath: '/__deartex/wp/transform',
    secret: null,
    allowedIps: ['127.0.0.1', '::1'],
    clockSkewMs: 30000,
    maxBodyBytes: 2097152,
  },
}
```

### Modo A — proxy Node delante de WordPress

```js
const http = require('node:http');
const { createWordPressProxy } = require('deartex/wordpress');

const config = {
  secret: process.env.DEARTEX_SECRET, // estable en producción
  scope: { allowedHosts: ['www.example.com'] },
  seo: { enabled: true, verifyDns: true, strictEquivalence: true },
  // las exclusiones WP ya vienen incluidas; añade las tuyas (prefijos o RegExp):
  exclusions: { paths: ['/wp-login.php'] },
};

const handler = createWordPressProxy({
  upstream: 'http://127.0.0.1:8080', // o config.wordpress.proxy.upstream
  guardConfig: config,
  // opcionales: guard, timeoutMs, preserveHost, headers
});
http.createServer(handler).listen(3000);
// WordPress sigue escuchando en 127.0.0.1:8080; no necesita código PHP.
```

Para reutilizar el guard en otro servidor Node: `const guard = createWordPressGuard(config)`,
con `.core`, `.config`, `.wordpress` y `.decisionService`.

### Modo C — servicio puente Node + plugin PHP

El repositorio incluye `src/wordpress/server.js`, un servidor de arranque para el puente y
los endpoints internos del motor. Desde la raíz del repositorio:

```bash
DEARTEX_BRIDGE_SECRET='replace-with-a-long-random-secret' npm run wordpress:bridge
```

Por defecto escucha solo en `127.0.0.1:4310` y permite pares locales `127.0.0.1`/`::1`.
`DEARTEX_SECRET` puede definir un secreto distinto para el motor; si se omite, usa el
secreto del puente. Para una instalación entre contenedores, configura
`DEARTEX_BRIDGE_HOST` y `DEARTEX_BRIDGE_ALLOWED_IPS` con una IP exacta y restringe el puerto
en la red/firewall. No uses `*` ni expongas el puente a Internet.

Plugin PHP (`wordpress/deartex/deartex.php`): define `DEARTEX_BRIDGE_URL`,
`DEARTEX_BRIDGE_SECRET` y `DEARTEX_NODE_TIMEOUT_MS`; firma cada llamada con
`hash_hmac('sha256', $ts . '.' . $body, $secret)` y envía `x-deartex-timestamp` y
`x-deartex-signature: sha256=<hex>`. Reenvía `/__deartex/*` al mismo servicio y aplica
`status`/`headers`/`body` de `decide` o `html`/`headers` de `transform`, con fail-open ante
error de red o timeout.

## API de `deartex/wordpress`

```js
const wp = require('deartex/wordpress');

wp.WORDPRESS_DEFAULTS;
wp.resolveWordPressConfig(userConfig);          // -> config resuelta
wp.WP_SURFACES;                                // front|rest|admin|cron|ajax|xmlrpc|feed|asset|internal
wp.buildWordPressProfile(req, config, options); // -> profile con profile.wordpress
wp.profileFromBridgePayload(payload, config);   // -> profile desde metadata PHP
wp.signBridgeRequest(payload, secret, tsMs);    // -> { ts, body, signature }
wp.verifyBridgeRequest(rawBody, headers, opts); // -> { ok, payload, ts, error }
wp.createDecisionService(core, options);        // -> middleware (req, res, next)
wp.createBridgeClient(options);                 // -> { decide, transform, call }
wp.createWordPressGuard(userConfig);            // -> middleware (req, res, next)
wp.createWordPressProxy(options);               // -> handler (req, res)
```

`createBridgeClient` usa `node:http`/`node:https` y sirve para pruebas o herramientas Node
que necesiten invocar el puente firmado sin WordPress.

## Pruebas

```bash
npm test
```

La suite usa `node:test`, levanta servidores `node:http` reales y simula peticiones del
motor. Si PHP CLI está disponible, también ejecuta el plugin PHP con un conjunto reducido
de stubs de la API WordPress para probar decisiones locales y el filtro REST. Ese harness
no sustituye pruebas dentro de WordPress real. Cubre
`resolveWordPressConfig` y exclusiones, superficies y perfilado, HMAC (timestamp, skew, IP,
`::ffff:`, tamaño, JSON inválido, sin excepciones), `decide`/`transform`,
`createBridgeClient`, `createWordPressGuard` y `createWordPressProxy` (serve/challenge/decoy,
exclusión WP y reescritura HTML), el servidor de arranque y el lint de PHP.

El readme declara `Tested up to: 7.2`, validado con WordPress 7.2, PHP 8.3 y MariaDB en un
contenedor real. Se probaron activación, respuesta normal y bloqueada en el front-end,
REST y el puente Node con reenvío de `/__deartex/probe.js`. Esta comprobación local no forma
parte de `npm test`; repítela para versiones futuras de WordPress.

## Limitaciones

- En Modo C, fail-open significa que una caída del servicio Node deja WordPress sin
  protección deartex; la disponibilidad del puente es crítica.
- Sin almacén de nonces, la ventana `clockSkewMs` permite replay de peticiones firmadas
  capturadas dentro de esa ventana.
- En Modo C la sonda JS depende de reenviar `/__deartex/*` y de que la cookie de clearance
  emitida por Node llegue al cliente a través de WordPress.
- La detección User-Agent de PHP puede bloquear clientes `curl`/`wget` legítimos; usa la
  whitelist del plugin y no confíes en User-Agent como identidad.
- El contenido servido por nginx/CDN sin pasar por el proxy ni por el plugin no se analiza.
