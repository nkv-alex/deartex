'use strict';

/**
 * Demo ejecutable sin dependencias del proxy Node de deartex delante de WordPress:
 *
 *   node examples/wordpress-proxy.js
 *
 * Levanta dos servidores HTTP locales (node:http):
 *   1. Un "WordPress ficticio" en http://127.0.0.1:18080 (configurable con WP_PORT).
 *   2. El proxy de deartex en http://127.0.0.1:13000 (configurable con PORT).
 *
 * Prueba con curl:
 *   curl -i http://127.0.0.1:13000/                         -> X-Deartex-Tier: decoy (HTML señuelo, NO el de WordPress)
 *   curl -i -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" \
 *        http://127.0.0.1:13000/                            -> X-Deartex-Tier: challenge (reto PoW en Node)
 *   curl -i http://127.0.0.1:13000/wp-cron.php               -> exclusion WP: llega al upstream ("CRON_OK")
 *   curl -i http://127.0.0.1:13000/__deartex/probe.js        -> script servido por Node (no toca WordPress)
 *
 * Un navegador real (con orden de cabeceras Chromium/Firefox y ejecución del PoW de
 * /__deartex/challenge.js) recibe tier `serve` y el HTML de WordPress transformado por
 * las defensas de deartex. Puedes comprobar ese flujo completo en
 * test/wordpress-integration.test.js ("serves real HTML to browsers...").
 *
 * Variables de entorno:
 *   DEARTEX_SECRET        Secreto HMAC de deartex (por defecto un valor de ejemplo solo para demo).
 *   DEARTEX_BRIDGE_SECRET Secreto del puente con el plugin PHP (por defecto DEARTEX_SECRET).
 *   DEARTEX_BRIDGE_ENABLED=1 Activa bridge.enabled (modo híbrido, ver más abajo).
 *   WP_PORT / PORT        Puertos de escucha (si están ocupados, se usa un puerto libre efímero).
 *
 * ---------------------------------------------------------------------------
 * CÓMO SUSTITUIR EL UPSTREAM POR NGINX / PHP-FPM REAL
 * ---------------------------------------------------------------------------
 * PHP-FPM no sirve HTTP por sí solo: WordPress real corre detrás de Nginx (o Apache)
 * que ejecuta PHP mediante PHP-FPM. Para producción cambia `upstream` por la URL HTTP(S)
 * de ese servidor web interno, por ejemplo `http://127.0.0.1:8080` (o
 * `https://wordpress.interno` si el upstream termina TLS):
 *
 *   1. En Nginx interno (solo loopback, no expuesto directamente a internet):
 *
 *        server {
 *            listen 127.0.0.1:8080;
 *            server_name _;
 *            root /var/www/html;
 *            index index.php;
 *
 *            location / {
 *                try_files $uri $uri/ /index.php?$args;
 *            }
 *            location ~ \.php$ {
 *                include fastcgi_params;
 *                fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
 *                fastcgi_pass unix:/run/php/php8.3-fpm.sock;
 *            }
 *        }
 *
 *   2. Arranca el proxy cambiando UPSTREAM_URL (o pasando
 *      `guardConfig.wordpress.proxy.upstream`):
 *
 *        upstream: process.env.WP_UPSTREAM_URL || 'http://127.0.0.1:8080'
 *
 *      Este archivo usa `WP_UPSTREAM_URL` si está definida para apuntar al upstream real
 *      sin tocar código (si no está definida, usa el WordPress ficticio de este demo).
 *
 *   3. Si quieres que Nginx actúe como borde TLS delante del proxy Node (recomendado en
 *      producción: internet -> Nginx:443 -> proxy Node -> Nginx/PHP-FPM interno:8080):
 *        - En el Nginx público haz `proxy_pass http://127.0.0.1:13000;`,
 *          `proxy_set_header Host $host;`, `proxy_set_header X-Forwarded-Proto $scheme;`,
 *          `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` y
 *          `proxy_set_header Connection "";`.
 *        - Activa `trustProxy: true` en `guardConfig` SOLO en ese caso (cuando Nginx
 *          sobrescribe X-Forwarded-*), y excluye también `/__deartex/` de cachés CDN.
 *        - `preserveHost: true` envía el Host público del visitante como Host al upstream
 *          (útil si WordPress usa WP_HOME/WP_SITEURL con el dominio público); con
 *          `preserveHost: false` (por defecto) el proxy ajusta `Host` al upstream y envía
 *          el dominio original en `X-Forwarded-Host`. En WordPress asegúrate de que
 *          WP_HOME/WP_SITEURL tengan el dominio canónico público.
 *        - Deja que Nginx sirva estáticos pesados directamente si no los quieres analizar
 *          (ya están excluidos por defecto en WORDPRESS_DEFAULTS), o déjalos pasar por el
 *          proxy: llegan al upstream sin transformación porque solo se reescribe text/html.
 *
 * ---------------------------------------------------------------------------
 * CÓMO ACTIVAR EL PLUGIN PHP EN MODO HÍBRIDO (WordPress delega la decisión en Node)
 * ---------------------------------------------------------------------------
 * En Modo A puro no hace falta plugin: este proxy ya protege todo el tráfico. El modo
 * híbrido añade el plugin PHP `wordpress/deartex/` dentro de WordPress para decidir en
 * PHP (template_redirect / wp_head / rest_pre_dispatch) y transformar el HTML ya
 * generado por WordPress, llamando por loopback al servicio Node firmado con HMAC-SHA256.
 *
 * Este proxy es compatible con el modo híbrido SIN levantar un segundo proceso:
 * `createWordPressProxy` instala `guard.decisionService` antes del guard y del proxy,
 * por lo que los endpoints firmados `POST /__deartex/wp/decide` y
 * `POST /__deartex/wp/transform` se responden en Node dentro del mismo proceso y no se
 * reenvían a WordPress. Para activarlo:
 *
 *   1. En Node: pon `wordpress.bridge.enabled: true` (en este demo basta con
 *      `DEARTEX_BRIDGE_ENABLED=1`) y un secreto compartido en `wordpress.bridge.secret`
 *      (aquí se usa `DEARTEX_BRIDGE_SECRET` o `DEARTEX_SECRET` del entorno).
 *      Mantén `allowedIps: ['127.0.0.1', '::1']` y el proceso escuchando en loopback.
 *
 *   2. En WordPress:
 *        - Copia `wordpress/deartex` a `wp-content/plugins/deartex` y actívalo en
 *          «Plugins → Plugins instalados» (WordPress >= 6.0, PHP >= 7.4).
 *        - En `wp-config.php` (tiene prioridad sobre los ajustes del panel):
 *
 *            define('DEARTEX_BRIDGE_SECRET', 'el-mismo-secreto-compartido-que-en-node');
 *            define('DEARTEX_BRIDGE_URL', 'http://127.0.0.1:13000'); // URL de este proxy Node
 *            define('DEARTEX_NODE_TIMEOUT_MS', 1500); // timeout del puente en ms (opcional)
 *
 *          Equivalentes en el panel «Ajustes → Deartex»: opción «URL del servicio Node»
 *          (`deartex_node_url`, por defecto `http://127.0.0.1:4310` -> cambiar a la URL del
 *          proxy Node), «Secreto compartido del puente» y rutas de decisión/transformación
 *          (`/__deartex/wp/decide` y `/__deartex/wp/transform`, los mismos que `bridge.path`
 *          y `bridge.transformPath`).
 *
 *   3. El plugin reenvía además `/__deartex/*` (`probe.js`, `challenge.js`, `verify`,
 *      `beacon`, `consent`) a `DEARTEX_BRIDGE_URL` / `deartex_node_url`: como `guard`
 *      atiende esos endpoints internos antes de llegar al proxy, también funcionan
 *      contra este mismo puerto de Node sin reenviar nada a WordPress.
 *
 *   4. Fail-open: si Node cae o no responde a tiempo, el plugin deja pasar la petición y
 *      WordPress sirve el HTML original sin bloquear la web. Nunca actives
 *      `trustProxy` en el plugin salvo que un proxy frontal de confianza sobrescriba
 *      X-Forwarded-For y X-Forwarded-Proto.
 *
 * Revisa docs/WORDPRESS.md para los detalles de privacidad, SEO y cumplimiento.
 */

const http = require('node:http');
const { createWordPressProxy } = require('../src/wordpress/proxy');

const SECRET = process.env.DEARTEX_SECRET || 'demo-wordpress-secret-cambiar-en-produccion-0123456789';
const BRIDGE_SECRET = process.env.DEARTEX_BRIDGE_SECRET || SECRET;
const BRIDGE_ENABLED = process.env.DEARTEX_BRIDGE_ENABLED === '1';

const WP_PORT = Number(process.env.WP_PORT) || 18080;
const PROXY_PORT = Number(process.env.PORT) || 13000;
const HOST = '127.0.0.1';

/* -------------------------------------------------------------------------- */
/* WordPress ficticio                                                         */
/* -------------------------------------------------------------------------- */

const WP_PAGE = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Demo WordPress — Upstream real</title>
  <meta name="description" content="Página servida por el WordPress ficticio detrás del proxy deartex.">
  <link rel="canonical" href="/">
</head>
<body>
  <main id="content">
    <h1>Bienvenido a WordPress</h1>
    <p>Este HTML proviene del upstream (solo lo reciben visitantes en tier <code>serve</code>).</p>
    <article><h2>Primer artículo</h2><p>Contenido original de WordPress.</p></article>
  </main>
</body>
</html>`;

const fakeWordPress = http.createServer((req, res) => {
  const rawUrl = String(req.url || '/');
  const route = rawUrl.split('?')[0];
  console.log(`[fake-wp]  ${req.method} ${rawUrl}  (petición llegada al upstream)`);

  if (route === '/wp-json/wp/v2/posts') {
    const body = JSON.stringify({ ok: true, posts: [{ id: 1, title: 'Hola mundo' }] });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(body)),
    });
    res.end(body);
    return;
  }

  if (route === '/wp-cron.php') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('CRON_OK');
    return;
  }

  if (route === '/feed/' || route === '/feed') {
    const rss = '<?xml version="1.0"?><rss version="2.0"><channel><title>Demo</title></channel></rss>';
    res.writeHead(200, { 'Content-Type': 'application/rss+xml; charset=utf-8' });
    res.end(rss);
    return;
  }

  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(WP_PAGE)),
  });
  if (req.method === 'HEAD') res.end();
  else res.end(WP_PAGE);
});

/* -------------------------------------------------------------------------- */
/* Arranque con tolerancia a puertos ocupados y apagado limpio                 */
/* -------------------------------------------------------------------------- */

function listenWithFallback(server, port, host) {
  return new Promise((resolve, reject) => {
    const tryListen = (targetPort) => {
      const onError = (err) => {
        if (err && err.code === 'EADDRINUSE' && targetPort !== 0) {
          console.warn(`[deartex-wp] Puerto ${targetPort} ocupado; usando un puerto libre.`);
          tryListen(0);
          return;
        }
        reject(err);
      };
      server.once('error', onError);
      server.listen(targetPort, host, () => {
        server.removeListener('error', onError);
        server.on('error', (err) => {
          console.error(`[deartex-wp] Error de servidor: ${err && err.message ? err.message : err}`);
        });
        resolve(server.address().port);
      });
    };
    tryListen(port);
  });
}

async function main() {
  const fakePort = await listenWithFallback(fakeWordPress, WP_PORT, HOST);
  // Para usar WordPress/Nginx real: exporta WP_UPSTREAM_URL=http://127.0.0.1:8080
  // o cambia `upstream` aquí abajo directamente.
  const upstreamUrl = process.env.WP_UPSTREAM_URL || `http://${HOST}:${fakePort}`;

  const proxyHandler = createWordPressProxy({
    upstream: upstreamUrl,
    timeoutMs: 15000,
    // preserveHost: false por defecto ajusta Host al upstream y envía X-Forwarded-Host.
    guardConfig: {
      secret: SECRET,
      identify: true, // cabeceras X-Deartex-* para depurar esta demo (off en producción)
      trustProxy: false,
      challenge: { difficulty: 12 },
      scope: {
        // Permite probar con 127.0.0.1 o localhost en local; restringe en producción.
        allowedHosts: [],
      },
      wordpress: {
        sitePath: '/',
        proxy: { upstream: upstreamUrl, timeoutMs: 15000 },
        bridge: {
          enabled: BRIDGE_ENABLED,
          secret: BRIDGE_SECRET,
          path: '/__deartex/wp/decide',
          transformPath: '/__deartex/wp/transform',
          allowedIps: ['127.0.0.1', '::1'],
          clockSkewMs: 30000,
          maxBodyBytes: 2097152,
        },
      },
      onEvent(event) {
        if (event.type === 'request') {
          console.log(
            `[deartex]   tier=${event.tier} score=${event.score} path=${event.path} ua=${String(event.ua || '').slice(0, 60)}`
          );
        }
      },
    },
  });

  const proxyServer = http.createServer((req, res) => {
    proxyHandler(req, res);
  });

  const proxyPort = await listenWithFallback(proxyServer, PROXY_PORT, HOST);

  console.log('');
  console.log(`WordPress ficticio escuchando en http://${HOST}:${fakePort}`);
  console.log(`Proxy deartex       escuchando en http://${HOST}:${proxyPort} (upstream: ${upstreamUrl})`);
  console.log(`Bridge (plugin PHP) ${BRIDGE_ENABLED ? `ACTIVADO en http://${HOST}:${proxyPort}/__deartex/wp/decide y /__deartex/wp/transform` : 'desactivado (DEARTEX_BRIDGE_ENABLED=1 para activarlo)'}`);
  console.log(`Secreto puente demo: ${BRIDGE_SECRET === SECRET ? 'mismo que DEARTEX_SECRET (define DEARTEX_BRIDGE_SECRET en wp-config.php)' : '(personalizado via DEARTEX_BRIDGE_SECRET)'}`);
  console.log('Pulsa Ctrl+C para detener.');

  let closing = false;
  const shutdown = () => {
    if (closing) return;
    closing = true;
    for (const srv of [proxyServer, fakeWordPress]) {
      try {
        if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
        srv.close();
      } catch {
        // ignore
      }
    }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[deartex-wp] No se pudo iniciar el ejemplo:', err && err.message ? err.message : err);
  process.exit(1);
});
