=== Deartex ===
Contributors: deartex
Tags: security, anti-bot, anti-scraping, firewall, challenge
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 0.1.0
License: MIT
License URI: https://opensource.org/licenses/MIT

Protección de puerta para WordPress frente a escáneres, rastreadores de IA y agentes automatizados, mediante el servicio Node local de deartex.

== Descripción ==

Deartex conecta WordPress con el servicio Node de deartex (sin dependencias externas) a través de un puente HTTP por loopback firmado con HMAC-SHA256.

* Clasifica cada petición del front-end (`serve`, `challenge` o `decoy`) antes de cargar la plantilla.
* En `challenge` / `decoy` responde directamente con el estado, cabeceras (incluidas `Set-Cookie`) y cuerpo devueltos por Node, sin ejecutar `wp_head` ni mostrar el contenido real.
* En `serve` inyecta la sonda de navegador (`/__deartex/probe.js`) y, si procede, el script de reto, y transforma el HTML con las 8 defensas de deartex (inyección HTML, inyección de prompts, detección curl+JS, análisis de navegador, metadatos, WebFetch, entradas de IA y handshake TLS) para agentes automatizados.
* Reenvía los endpoints internos `/__deartex/*` (`probe.js`, `challenge.js`, `verify`, `beacon`, `consent`) al servicio Node, conservando estado, cookies y cuerpo.
* Protege también la API REST mediante `rest_pre_dispatch`, reutilizando la misma decisión cacheada por petición.
* Fail-open: si el servicio Node no responde o no se configura un secreto compartido, WordPress sigue funcionando con normalidad.

La transformación se limita a respuestas HTML del front-end de hasta 2 MiB; se excluyen administración, AJAX, cron, REST, feeds, binarios y las rutas configuradas en «Rutas excluidas».

== Instalación ==

1. Copia la carpeta `wordpress/deartex` a `wp-content/plugins/deartex` (o instala el plugin desde el panel de WordPress).
2. Activa «Deartex» en Plugins → Plugins instalados.
3. Arranca el servicio Node incluido en el repositorio (`deartex/src/wordpress`) en el mismo servidor, por ejemplo:

   `DEARTEX_SECRET=<secreto> DEARTEX_BRIDGE_SECRET=<secreto> node src/wordpress`

   Ambos procesos deben compartir exactamente el mismo valor de `DEARTEX_BRIDGE_SECRET` (en Node se lee como `DEARTEX_BRIDGE_SECRET`; `DEARTEX_SECRET` es el secreto interno de la biblioteca deartex). El plugin acepta las constantes `DEARTEX_BRIDGE_SECRET`, `DEARTEX_BRIDGE_URL` y `DEARTEX_NODE_TIMEOUT_MS` en `wp-config.php`; cuando están definidas tienen prioridad sobre los ajustes de la interfaz.
4. En Ajustes → Deartex, configura:
   * **URL del servicio Node**: por defecto `http://127.0.0.1:4310`.
   * **Secreto compartido del puente**: el mismo valor usado al arrancar Node (nunca se muestra una vez guardado).
   * **Rutas de decisión y transformación**: por defecto `/__deartex/wp/decide` y `/__deartex/wp/transform`.
   * **Transformar HTML**, **Activar Deartex**, **Confiar en cabeceras de proxy** y **Rutas excluidas** según tu entorno.
5. Comprueba que desaparece el aviso «El puente está desactivado…» y carga la portada para verificar que la sonda y las transformaciones se aplican.

Se recomienda mantener el servicio Node escuchando solo en `127.0.0.1` y gestionarlo con systemd o un supervisor equivalente.

== Preguntas frecuentes ==

= ¿Qué ocurre si el servicio Node está caído? =

El plugin falla abierto (fail-open): no bloquea la web, no muestra errores y sirve el HTML original intacto.

= ¿Dónde se guarda el secreto? =

En la opción `deartex_bridge_secret` de la base de datos, o mejor aún en la constante `DEARTEX_BRIDGE_SECRET` de `wp-config.php`. El campo de la interfaz es de tipo `password`, no imprime el valor almacenado y el plugin nunca lo escribe en logs.

= ¿Debo activar «Confiar en cabeceras de proxy»? =

Solo si detrás de un reverse proxy de confianza que sobrescribe `X-Forwarded-For` y `X-Forwarded-Proto`. Si no, se usan `REMOTE_ADDR` y `HTTPS`/`SERVER_PORT`, evitando suplantación de IP por parte del visitante.

= ¿Por qué no se transforman ciertas rutas? =

Para no interferir con wp-cron, admin-ajax, archivos de WordPress, subidas, feeds, REST ni binarios. Puedes ampliar la lista en «Rutas excluidas» (una ruta por línea, coincidencia por prefijo).

= ¿La API REST queda protegida? =

Sí. Si la decisión cacheada no es `serve`, `rest_pre_dispatch` devuelve un `WP_Error` con el estado y el cuerpo de la decisión sin realizar una segunda llamada HTTP.

== Seguridad ==

* Todas las llamadas al puente `/__deartex/wp/*` van firmadas con `X-Deartex-Timestamp` (milisegundos desde epoch) y `X-Deartex-Signature: sha256=hmac_sha256(secret, "<ts>.<body>")` sobre el cuerpo JSON exacto; Node verifica ambas antes de responder.
* El host del cliente nunca se reenvía como `Host` al servicio Node: el destino lo fija `deartex_node_url`.
* Los ajustes requieren la capacidad `manage_options`, incluyen nonce (`deartex_settings`) y validan URL, rutas y listas de exclusión.
* Las cabeceras de respuesta se aplican sin CRLF y sin sobrescribir cabeceras ya enviadas; los `src` de scripts inyectados se restringen al mismo origen.
* No se registran secretos ni datos de peticiones en logs de WordPress.

== Changelog ==

= 0.1.0 =
* Primera versión: puente HMAC con `/__deartex/wp/decide` y `/__deartex/wp/transform`, reenvío de `/__deartex/*`, buffer de transformación HTML, protección REST y página de ajustes.
