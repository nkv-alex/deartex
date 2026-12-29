=== Deartex ===
Contributors: deartex
Tags: security, anti-bot, anti-scraping, firewall, challenge
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.2.0
License: MIT
License URI: https://opensource.org/licenses/MIT

Protección PHP autónoma para WordPress frente a firmas ARTEX/Norma y clientes conocidos de automatización. El puente Node avanzado es opcional.

== Descripción ==

El plugin funciona en modo PHP autónomo sin Node.js, npm, servicios externos ni sondas JavaScript:

* Detecta firmas explícitas ARTEX/Norma en User-Agent y cabeceras `X-Artex-*` / `X-Norma-*`.
* Bloquea User-Agents conocidos de scanners y herramientas de automatización con HTTP 403 antes de cargar la plantilla.
* Aplica el mismo bloqueo a REST; las demás peticiones continúan normalmente.
* Mantiene por 15 minutos una marca efímera basada en HMAC del IP y User-Agent; no guarda los valores originales ni los escribe en logs.
* Permite excluir IP exacta, subcadenas de User-Agent y rutas.
* No usa fingerprinting, PoW, cookies de tracking ni llamadas externas.

El modo autónomo es deliberadamente más limitado que el motor Node: no inspecciona TLS, no hace browser fingerprinting, no ejecuta retos PoW y no transforma el HTML servido normalmente.
El modo «Puente Node (avanzado)» conserva la clasificación y transformación del servicio Node con HMAC.

Se excluyen administración, AJAX, cron, feeds y rutas configuradas. REST se clasifica localmente para poder rechazar automatización detectada.

== Instalación ==

1. Genera `dist/deartex-wordpress-0.2.0.zip` con `npm run plugin:zip` (o descarga el ZIP de la publicación).
2. En WordPress abre Plugins → Añadir nuevo → Subir plugin, selecciona el ZIP y pulsa Instalar.
   También puedes extraer el ZIP y copiar la carpeta `deartex` a `wp-content/plugins/`.
3. Activa «Deartex» en Plugins → Plugins instalados.
4. En Ajustes → Deartex, deja «Modo» en **PHP autónomo (sin Node)** y activa Deartex. No se requiere configuración adicional.

5. Si el sitio está detrás de un proxy confiable, activa «Confiar en cabeceras de proxy» para que Deartex use la IP real al aplicar la whitelist.

Para usar el modo puente, selecciona «Puente Node» y configura URL y secreto HMAC.
Desde la raíz del repositorio puedes arrancar el servicio con:

`DEARTEX_BRIDGE_SECRET='replace-with-a-long-random-secret' npm run wordpress:bridge`

Por defecto escucha en `127.0.0.1:4310` y permite pares locales `127.0.0.1`/`::1`.
El secreto nunca se muestra una vez guardado.

== Preguntas frecuentes ==

= ¿Qué puede detectar el modo PHP autónomo? =

Firmas ARTEX/Norma, herramientas de escaneo y algunos User-Agents de bots conocidos,
incluidos `curl` y `wget`. Esto puede bloquear scripts, monitores o integraciones legítimos:
añade su IP exacta o una subcadena de User-Agent a la whitelist. Un cliente puede falsificar
o cambiar el User-Agent, así que no lo uses como identidad ni como única capa de seguridad.

= ¿El modo PHP genera retos o modifica la página? =

No. Bloquea coincidencias claras con una respuesta 403, sin ejecutar JavaScript ni alterar las páginas que permite. PoW, fingerprinting y transformaciones solo pertenecen al motor Node.

= ¿Dónde se guarda el secreto? =

Solo se necesita en modo puente: en la opción `deartex_bridge_secret` o en la constante `DEARTEX_BRIDGE_SECRET` de `wp-config.php`. El campo es de tipo `password`; el valor almacenado no se imprime.

= ¿Debo activar «Confiar en cabeceras de proxy»? =

Solo si detrás de un reverse proxy de confianza que sobrescribe `X-Forwarded-For` y `X-Forwarded-Proto`. Si no, se usan `REMOTE_ADDR` y `HTTPS`/`SERVER_PORT`, evitando suplantación de IP por parte del visitante.

= ¿Por qué no se transforman ciertas rutas? =

Para no interferir con wp-cron, admin-ajax, archivos de WordPress, subidas, feeds, REST ni binarios. Puedes ampliar la lista en «Rutas excluidas» (una ruta por línea, coincidencia por prefijo).

= ¿La API REST queda protegida? =

Sí. Las firmas y clientes detectados reciben JSON con estado 403; el resto de solicitudes pasa a WordPress.

== Seguridad ==

* Todas las llamadas al puente `/__deartex/wp/*` van firmadas con `X-Deartex-Timestamp` (milisegundos desde epoch) y `X-Deartex-Signature: sha256=hmac_sha256(secret, "<ts>.<body>")` sobre el cuerpo JSON exacto; Node verifica ambas antes de responder.
* El host del cliente nunca se reenvía como `Host` al servicio Node: el destino lo fija `deartex_node_url`.
* Los ajustes requieren la capacidad `manage_options`, incluyen nonce (`deartex_settings`) y validan URL, rutas y listas de exclusión.
* Las cabeceras de respuesta se aplican sin CRLF y sin sobrescribir cabeceras ya enviadas; los `src` de scripts inyectados se restringen al mismo origen.
* La whitelist de IP es exacta (no CIDR). El modo PHP no almacena IP ni User-Agent en claro para su marca efímera.
* No se registran secretos ni datos de peticiones en logs de WordPress.

== Changelog ==

= 0.2.0 =
* Añade modo PHP autónomo sin Node, con bloqueo de firmas explícitas y User-Agents conocidos.
* Añade allowlists locales de IP exacta y subcadenas de User-Agent.
* Mantiene el puente Node como modo opcional.

= 0.1.0 =
* Primera versión: puente HMAC con `/__deartex/wp/decide` y `/__deartex/wp/transform`, reenvío de `/__deartex/*`, buffer de transformación HTML, protección REST y página de ajustes.
