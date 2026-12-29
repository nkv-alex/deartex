<?php
/**
 * Plugin Name:       Deartex
 * Plugin URI:        https://github.com/deartex/deartex
 * Description:       Protección PHP para WordPress frente a herramientas automatizadas, con modo opcional de puente Node.
 * Version:           0.2.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Deartex
 * License:           MIT
 * License URI:       https://opensource.org/licenses/MIT
 * Text Domain:       deartex
 *
 * @package Deartex
 */

defined( 'ABSPATH' ) || exit;

if ( ! defined( 'DEARTEX_OPTION_GROUP' ) ) {
	define( 'DEARTEX_OPTION_GROUP', 'deartex_settings_group' );
}
if ( ! defined( 'DEARTEX_SETTINGS_PAGE' ) ) {
	define( 'DEARTEX_SETTINGS_PAGE', 'deartex' );
}
if ( ! defined( 'DEARTEX_MAX_HTML_BYTES' ) ) {
	define( 'DEARTEX_MAX_HTML_BYTES', 2097152 ); // 2 MiB.
}
if ( ! defined( 'DEARTEX_DEFAULT_NODE_URL' ) ) {
	define( 'DEARTEX_DEFAULT_NODE_URL', 'http://127.0.0.1:4310' );
}
if ( ! defined( 'DEARTEX_DEFAULT_DECIDE_PATH' ) ) {
	define( 'DEARTEX_DEFAULT_DECIDE_PATH', '/__deartex/wp/decide' );
}
if ( ! defined( 'DEARTEX_DEFAULT_TRANSFORM_PATH' ) ) {
	define( 'DEARTEX_DEFAULT_TRANSFORM_PATH', '/__deartex/wp/transform' );
}
if ( ! defined( 'DEARTEX_DEFAULT_BYPASS_PATHS' ) ) {
	define(
		'DEARTEX_DEFAULT_BYPASS_PATHS',
		"/wp-cron.php\n/wp-admin/admin-ajax.php\n/wp-includes/\n/wp-content/uploads/\n/robots.txt\n/favicon.ico"
	);
}

/* -------------------------------------------------------------------------- */
/* Opciones y estado por petición                                              */
/* -------------------------------------------------------------------------- */

/**
 * Valores por defecto de todas las opciones del plugin.
 *
 * @return array
 */
function deartex_default_options() {
	return array(
		'deartex_enabled'        => 1,
		'deartex_mode'           => 'standalone',
		'deartex_node_url'       => DEARTEX_DEFAULT_NODE_URL,
		'deartex_bridge_secret'  => '',
		'deartex_decide_path'    => DEARTEX_DEFAULT_DECIDE_PATH,
		'deartex_transform_path' => DEARTEX_DEFAULT_TRANSFORM_PATH,
		'deartex_transform_html' => 1,
		'deartex_trust_proxy'    => 0,
		'deartex_bypass_paths'   => DEARTEX_DEFAULT_BYPASS_PATHS,
		'deartex_allow_ips'      => '',
		'deartex_allow_user_agents' => '',
	);
}

/**
 * Lectura de una opción con su valor por defecto.
 *
 * @param string $name    Nombre de la opción.
 * @param mixed  $default Valor por defecto opcional.
 * @return mixed
 */
function deartex_get_option( $name, $default = null ) {
	$defaults = deartex_default_options();
	if ( null === $default && array_key_exists( $name, $defaults ) ) {
		$default = $defaults[ $name ];
	}
	$value = get_option( $name, $default );
	if ( false === $value || null === $value ) {
		return $default;
	}
	return $value;
}

/**
 * Secreto compartido: la constante tiene prioridad sobre la opción guardada.
 * Nunca se registra en logs ni se imprime en la interfaz.
 *
 * @return string
 */
function deartex_get_secret() {
	if ( defined( 'DEARTEX_BRIDGE_SECRET' ) && is_string( DEARTEX_BRIDGE_SECRET ) && '' !== trim( DEARTEX_BRIDGE_SECRET ) ) {
		return trim( DEARTEX_BRIDGE_SECRET );
	}
	$stored = deartex_get_option( 'deartex_bridge_secret', '' );
	return is_string( $stored ) ? trim( $stored ) : '';
}

/**
 * URL base del servicio Node: la constante DEARTEX_BRIDGE_URL (si existe)
 * tiene prioridad sobre la opción de ajustes.
 *
 * @return string
 */
function deartex_node_url() {
	if ( defined( 'DEARTEX_BRIDGE_URL' ) && is_string( DEARTEX_BRIDGE_URL ) && '' !== trim( DEARTEX_BRIDGE_URL ) ) {
		return rtrim( trim( DEARTEX_BRIDGE_URL ), '/' );
	}
	return rtrim( (string) deartex_get_option( 'deartex_node_url', DEARTEX_DEFAULT_NODE_URL ), '/' );
}

/**
 * Timeout del puente en segundos; DEARTEX_NODE_TIMEOUT_MS (milisegundos)
 * permite ajustarlo desde wp-config.php.
 *
 * @param float $default_seconds Timeout por defecto.
 * @return float
 */
function deartex_bridge_timeout( $default_seconds ) {
	if ( defined( 'DEARTEX_NODE_TIMEOUT_MS' ) && is_numeric( DEARTEX_NODE_TIMEOUT_MS ) ) {
		$seconds = (float) DEARTEX_NODE_TIMEOUT_MS / 1000.0;
		if ( $seconds >= 0.1 && $seconds <= 10.0 ) {
			return $seconds;
		}
	}
	return (float) $default_seconds;
}

/**
 * Modo de operación. PHP es el modo predeterminado y no requiere Node.
 *
 * @return string
 */
function deartex_mode() {
	$mode = deartex_get_option( 'deartex_mode', 'standalone' );
	return 'bridge' === $mode ? 'bridge' : 'standalone';
}

/**
 * El modo PHP no requiere secretos. El puente Node solo se activa con secreto.
 *
 * @return bool
 */
function deartex_is_active() {
	if ( ! deartex_get_option( 'deartex_enabled', 1 ) ) {
		return false;
	}
	return 'standalone' === deartex_mode() || '' !== deartex_get_secret();
}

/**
 * Estado interno de la petición (scripts, canary, marcas de salida).
 *
 * @param string|null $key   Clave.
 * @param mixed|null  $value Valor a guardar (null = solo lectura).
 * @return mixed
 */
function deartex_state( $key = null, $value = null ) {
	static $state = array();
	if ( null !== $value ) {
		$state[ $key ] = $value;
		return $value;
	}
	if ( null !== $key ) {
		return isset( $state[ $key ] ) ? $state[ $key ] : null;
	}
	return $state;
}

/**
 * Flag estático para impedir buffers de salida anidados.
 *
 * @param bool|null $set Null para leer, bool para escribir.
 * @return bool
 */
function deartex_buffer_active( $set = null ) {
	static $active = false;
	if ( null !== $set ) {
		$active = (bool) $set;
	}
	return $active;
}

/**
 * Identificador estable por petición PHP, reutilizado en decide y transform.
 *
 * @return string
 */
function deartex_request_id() {
	static $id = null;
	if ( null === $id ) {
		try {
			$id = bin2hex( random_bytes( 8 ) );
		} catch ( Exception $e ) {
			$id = substr( md5( (string) microtime( true ) . (string) getmypid() ), 0, 16 );
		}
	}
	return $id;
}

/* -------------------------------------------------------------------------- */
/* Recolección de la petición (paridad con RequestProfile de Node)             */
/* -------------------------------------------------------------------------- */

/**
 * Ruta sin query a partir de un URI, garantizando barra inicial.
 *
 * @param string $uri URI de la petición.
 * @return string
 */
function deartex_url_path( $uri ) {
	$uri = (string) $uri;
	$path = wp_parse_url( $uri, PHP_URL_PATH );
	if ( ! is_string( $path ) || '' === $path ) {
		$parts = explode( '?', $uri, 2 );
		$path  = isset( $parts[0] ) ? $parts[0] : '/';
	}
	if ( '' === $path || '/' !== $path[0] ) {
		$path = '/' . $path;
	}
	return $path;
}

/**
 * Query string de un URI, sin '?' inicial y sin CRLF.
 *
 * @param string $uri URI de la petición.
 * @return string
 */
function deartex_url_query( $uri ) {
	$pos = strpos( (string) $uri, '?' );
	if ( false === $pos ) {
		return '';
	}
	return str_replace( array( "\r", "\n" ), '', substr( (string) $uri, $pos + 1 ) );
}

/**
 * Cabeceras HTTP normalizadas (minúsculas + guiones) en orden de alambre.
 * Las variables pseudo-cabecera de $_SERVER (REQUEST_METHOD, REQUEST_URI, HTTPS,
 * REMOTE_ADDR, SERVER_PORT) se leen aparte para construir los campos de la
 * petición; no se añaden a rawHeaders, igual que en Node req.rawHeaders.
 *
 * @return array { headers: array, rawHeaders: string[] }
 */
function deartex_collect_headers() {
	$headers = array();
	$raw     = array();

	foreach ( $_SERVER as $key => $value ) {
		if ( ! is_string( $key ) || ! is_scalar( $value ) ) {
			continue;
		}
		$name = null;
		if ( 0 === strpos( $key, 'HTTP_' ) ) {
			$name = strtolower( str_replace( '_', '-', substr( $key, 5 ) ) );
		} elseif ( 'CONTENT_TYPE' === $key ) {
			$name = 'content-type';
		} elseif ( 'CONTENT_LENGTH' === $key ) {
			$name = 'content-length';
		}
		if ( null === $name || '' === $name ) {
			continue;
		}
		$val = str_replace( array( "\r", "\n" ), '', (string) $value );
		$headers[ $name ] = $val;
		$raw[]            = $name;
		$raw[]            = $val;
	}

	// Si SAPI no pobló HTTP_COOKIE, reconstruimos la cabecera desde $_COOKIE.
	if ( ! isset( $headers['cookie'] ) && ! empty( $_COOKIE ) && is_array( $_COOKIE ) ) {
		$pairs = array();
		foreach ( $_COOKIE as $cookie_name => $cookie_value ) {
			if ( is_scalar( $cookie_value ) ) {
				$pairs[] = (string) $cookie_name . '=' . (string) $cookie_value;
			}
		}
		if ( ! empty( $pairs ) ) {
			$cookie           = str_replace( array( "\r", "\n" ), '', implode( '; ', $pairs ) );
			$headers['cookie'] = $cookie;
			$raw[]            = 'cookie';
			$raw[]            = $cookie;
		}
	}

	return array(
		'headers'    => $headers,
		'rawHeaders' => $raw,
	);
}

/**
 * IP del cliente: X-Forwarded-For solo si deartex_trust_proxy está activo.
 *
 * @return string
 */
function deartex_request_ip() {
	$trust_proxy = (bool) deartex_get_option( 'deartex_trust_proxy', 0 );
	if ( $trust_proxy && ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && is_string( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
		$parts     = explode( ',', $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$candidate = trim( $parts[0] );
		if ( '' !== $candidate && filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
			return $candidate;
		}
	}
	return isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? trim( $_SERVER['REMOTE_ADDR'] ) : '';
}

/**
 * Protocolo: https si HTTPS=on, X-Forwarded-Proto=https (con trust_proxy) o puerto 443.
 *
 * @return string 'http' o 'https'.
 */
function deartex_request_proto() {
	$trust_proxy = (bool) deartex_get_option( 'deartex_trust_proxy', 0 );
	$https       = isset( $_SERVER['HTTPS'] ) && is_string( $_SERVER['HTTPS'] ) ? strtolower( trim( $_SERVER['HTTPS'] ) ) : '';
	$port        = isset( $_SERVER['SERVER_PORT'] ) ? (int) $_SERVER['SERVER_PORT'] : 0;
	$xfp         = '';
	if ( $trust_proxy && ! empty( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && is_string( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) {
		$parts = explode( ',', $_SERVER['HTTP_X_FORWARDED_PROTO'] );
		$xfp   = strtolower( trim( $parts[0] ) );
	}
	if ( 'on' === $https || '1' === $https || 'https' === $xfp || 443 === $port ) {
		return 'https';
	}
	return 'http';
}

/**
 * Construye el objeto "request" enviado a /__deartex/wp/decide y /__deartex/wp/transform.
 *
 * @return array
 */
function deartex_collect_request() {
	static $request = null;
	if ( null !== $request ) {
		return $request;
	}

	$uri     = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '/';
	$method  = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( $_SERVER['REQUEST_METHOD'] ) : 'GET';
	$headers = deartex_collect_headers();

	$cookies = array();
	if ( ! empty( $_COOKIE ) && is_array( $_COOKIE ) ) {
		foreach ( $_COOKIE as $name => $value ) {
			if ( is_scalar( $value ) ) {
				$cookies[ (string) $name ] = str_replace( array( "\r", "\n" ), '', (string) $value );
			}
		}
	}

	$body = '';
	if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
		$raw_body = file_get_contents( 'php://input' );
		if ( is_string( $raw_body ) ) {
			$body = strlen( $raw_body ) > 65536 ? substr( $raw_body, 0, 65536 ) : $raw_body;
		}
	}

	$request = array(
		'method'     => $method,
		'url'        => '' !== $uri ? $uri : '/',
		'path'       => deartex_url_path( $uri ),
		'headers'    => $headers['headers'],
		'rawHeaders' => $headers['rawHeaders'],
		'ip'         => deartex_request_ip(),
		'proto'      => deartex_request_proto(),
		'cookies'    => $cookies,
		'body'       => $body,
	);
	return $request;
}

/* -------------------------------------------------------------------------- */
/* Puente firmado con el servicio Node                                         */
/* -------------------------------------------------------------------------- */

/**
 * Llama por loopback a un endpoint JSON del puente con firma HMAC-SHA256.
 * Cabeceras: Content-Type, X-Deartex-Timestamp, X-Deartex-Signature.
 * Ante cualquier error devuelve null (fail-open) y no escribe logs.
 *
 * @param string $path    Ruta del endpoint (p. ej. /__deartex/wp/decide).
 * @param array  $payload Cuerpo JSON.
 * @param float  $timeout Segundos de espera.
 * @return array|null
 */
function deartex_bridge_request( $path, $payload, $timeout = 2.0 ) {
	$secret = deartex_get_secret();
	if ( '' === $secret ) {
		return null; // Fail-open: nunca llamar al puente sin secreto.
	}
	$body = wp_json_encode( $payload );
	if ( ! is_string( $body ) || '' === $body ) {
		return null;
	}

	$url = deartex_node_url() . '/' . ltrim( (string) $path, '/' );
	// Entero de milisegundos desde epoch (compatible con el contrato segundos o ms).
	$ts  = (string) (int) round( microtime( true ) * 1000 );
	$sig = 'sha256=' . hash_hmac( 'sha256', $ts . '.' . $body, $secret );

	$response = wp_remote_post(
		$url,
		array(
			'method'      => 'POST',
			'timeout'     => deartex_bridge_timeout( $timeout ),
			'redirection' => 0,
			'httpversion' => '1.1',
			'headers'     => array(
				'Content-Type'        => 'application/json',
				'X-Deartex-Timestamp' => $ts,
				'X-Deartex-Signature' => $sig,
			),
			'body'        => $body,
			'cookies'     => array(),
		)
	);

	if ( is_wp_error( $response ) ) {
		return null;
	}
	$status = (int) wp_remote_retrieve_response_code( $response );
	if ( $status < 200 || $status >= 300 ) {
		return null;
	}
	$raw = wp_remote_retrieve_body( $response );
	if ( ! is_string( $raw ) || '' === $raw ) {
		return null;
	}
	$decoded = json_decode( $raw, true );
	return is_array( $decoded ) ? $decoded : null;
}

/**
 * Decisión cacheada por petición PHP: como máximo una llamada HTTP a decide.
 * Se reutiliza desde template_redirect, wp_head, wp_footer y rest_pre_dispatch.
 *
 * @return array|null
 */
function deartex_get_decision() {
	static $decision   = null;
	static $computed   = false;
	if ( $computed ) {
		return $decision;
	}
	$computed = true;

	if ( ! deartex_is_active() || deartex_should_bypass_request( false ) ) {
		return null;
	}

	if ( 'standalone' === deartex_mode() ) {
		$decision = deartex_local_decision();
		return $decision;
	}

	$path    = deartex_get_option( 'deartex_decide_path', DEARTEX_DEFAULT_DECIDE_PATH );
	$payload = array(
		'requestId' => deartex_request_id(),
		'request'   => deartex_collect_request(),
	);
	$decision = deartex_bridge_request( $path, $payload, 1.5 );
	return $decision;
}

/** @return array */
function deartex_local_decision() {
	$header_data = deartex_collect_headers();
	$headers     = isset( $header_data['headers'] ) && is_array( $header_data['headers'] ) ? $header_data['headers'] : array();
	$user_agent  = isset( $headers['user-agent'] ) ? (string) $headers['user-agent'] : '';
	$ip          = deartex_request_ip();

	if ( deartex_local_is_allowlisted( $ip, $user_agent ) ) {
		return array( 'tier' => 'serve', 'scripts' => array(), 'canary' => '' );
	}

	$reason = '';
	foreach ( array_keys( $headers ) as $name ) {
		if ( 0 === strpos( $name, 'x-artex-' ) || 0 === strpos( $name, 'x-norma-' ) ) {
			$reason = 'explicit_header';
			break;
		}
	}
	if ( '' === $reason && preg_match( '/(?:^|[^a-z0-9])(?:artex|norma)(?:[^a-z0-9]|$)/i', $user_agent ) ) {
		$reason = 'explicit_user_agent';
	}
	$automated_clients = array(
		'curl',
		'wget',
		'python-requests',
		'python-urllib',
		'go-http-client',
		'scrapy',
		'nmap',
		'sqlmap',
		'nuclei',
		'ffuf',
		'gobuster',
		'masscan',
		'zgrab',
		'nikto',
		'dirb',
		'feroxbuster',
		'gptbot',
		'claudebot',
		'bytespider',
		'ccbot',
		'amazonbot',
	);
	$client_pattern = '/\b(?:' . implode( '|', $automated_clients ) . ')\b/i';
	if ( '' === $reason && preg_match( $client_pattern, $user_agent ) ) {
		$reason = 'automated_client';
	}

	$identity = deartex_local_identity( $ip, $user_agent );
	if ( '' === $reason && '' !== $identity && get_transient( 'deartex_suspicion_' . $identity ) ) {
		$reason = 'repeated_client';
	}
	if ( '' === $reason ) {
		return array( 'tier' => 'serve', 'scripts' => array(), 'canary' => '' );
	}

	if ( '' !== $identity ) {
		set_transient( 'deartex_suspicion_' . $identity, 1, 15 * MINUTE_IN_SECONDS );
	}

	return array(
		'tier'    => 'decoy',
		'status'  => 403,
		'headers' => array(
			'Cache-Control' => 'no-store, private',
			'Content-Type'  => 'text/html; charset=UTF-8',
		),
		'body'    => deartex_local_decoy_body(),
		'reason'  => $reason,
	);
}

/**
 * @param string $ip         IP del cliente.
 * @param string $user_agent User-Agent.
 * @return bool
 */
function deartex_local_is_allowlisted( $ip, $user_agent ) {
	$ips = explode( "\n", (string) deartex_get_option( 'deartex_allow_ips', '' ) );
	foreach ( $ips as $allowed_ip ) {
		$allowed_ip = trim( $allowed_ip );
		if ( '' !== $allowed_ip && $allowed_ip === $ip ) {
			return true;
		}
	}

	$agents = explode( "\n", (string) deartex_get_option( 'deartex_allow_user_agents', '' ) );
	foreach ( $agents as $allowed_agent ) {
		$allowed_agent = trim( $allowed_agent );
		if ( '' !== $allowed_agent && false !== stripos( $user_agent, $allowed_agent ) ) {
			return true;
		}
	}
	return false;
}

/**
 * @param string $ip         IP del cliente.
 * @param string $user_agent User-Agent.
 * @return string
 */
function deartex_local_identity( $ip, $user_agent ) {
	if ( '' === $ip || ! function_exists( 'wp_salt' ) ) {
		return '';
	}
	return substr( hash_hmac( 'sha256', $ip . "\n" . $user_agent, wp_salt( 'auth' ) ), 0, 32 );
}

/** @return string */
function deartex_local_decoy_body() {
	$site_name = esc_html( get_bloginfo( 'name' ) );
	return '<!doctype html><html lang="en"><meta charset="utf-8">' .
		'<meta name="robots" content="noindex,nofollow"><title>Request blocked</title>' .
		'<body><main><h1>Request blocked</h1><p>Automated request denied by ' .
		$site_name . '.</p></main></body></html>';
}

/* -------------------------------------------------------------------------- */
/* Cabeceras y respuesta HTTP                                                  */
/* -------------------------------------------------------------------------- */

/**
 * Envía una cabecera solo si todavía no se enviaron cabeceras; sin CRLF.
 *
 * @param string $name    Nombre de cabecera.
 * @param string $value   Valor.
 * @param bool   $replace Si false, no sobrescribe cabeceras ya en cola.
 * @return void
 */
function deartex_send_header( $name, $value, $replace = false ) {
	if ( headers_sent() ) {
		return;
	}
	$name = (string) $name;
	if ( ! preg_match( '/^[A-Za-z0-9-]+$/', $name ) ) {
		return;
	}
	$value = str_replace( array( "\r", "\n" ), '', (string) $value );
	if ( '' === trim( $value ) ) {
		return;
	}
	header( $name . ': ' . $value, (bool) $replace );
}

/**
 * Aplica un mapa de cabeceras de la respuesta de Node.
 * Set-Cookie admite string o array (múltiples cookies).
 *
 * @param mixed $headers Mapa nombre => valor.
 * @return void
 */
function deartex_apply_response_headers( $headers ) {
	if ( ! is_array( $headers ) || headers_sent() ) {
		return;
	}
	foreach ( $headers as $name => $value ) {
		if ( ! is_string( $name ) ) {
			continue;
		}
		$name = trim( $name );
		if ( ! preg_match( '/^[A-Za-z0-9-]+$/', $name ) ) {
			continue;
		}
		if ( 'set-cookie' === strtolower( $name ) ) {
			$cookies = is_array( $value ) ? $value : preg_split( '/\r?\n/', (string) $value );
			foreach ( (array) $cookies as $cookie ) {
				deartex_send_header( 'Set-Cookie', (string) $cookie, false );
			}
			continue;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $item ) {
				deartex_send_header( $name, (string) $item, false );
			}
			continue;
		}
		deartex_send_header( $name, (string) $value, false );
	}
}

/**
 * Establece el código de estado HTTP si aún es posible.
 *
 * @param int $status Código HTTP.
 * @return void
 */
function deartex_send_status( $status ) {
	$code = (int) $status;
	if ( $code < 100 || $code > 599 || headers_sent() ) {
		return;
	}
	http_response_code( $code );
}

/**
 * Lista de rutas excluidas (una por línea).
 *
 * @return string[]
 */
function deartex_get_bypass_paths() {
	$raw    = (string) deartex_get_option( 'deartex_bypass_paths', DEARTEX_DEFAULT_BYPASS_PATHS );
	$paths  = array();
	foreach ( explode( "\n", $raw ) as $line ) {
		$line = trim( $line );
		if ( '' !== $line ) {
			$paths[] = $line;
		}
	}
	return $paths;
}

/**
 * Determina si la petición debe quedar fuera de la interceptación.
 *
 * @param bool $skip_rest Si true, REST se gestiona en rest_pre_dispatch y no aquí.
 * @return bool
 */
function deartex_should_bypass_request( $skip_rest = true ) {
	if ( is_admin() || wp_doing_ajax() || wp_doing_cron() ) {
		return true;
	}
	if ( $skip_rest && defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return true;
	}

	$uri  = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '/';
	$path = deartex_url_path( $uri );

	// Los endpoints internos /__deartex/* se reenvían en init (prioridad 1).
	if ( 0 === strpos( $path, '/__deartex/' ) ) {
		return true;
	}
	// Feeds y binarios habituales.
	if ( preg_match( '#/(feed|rdf|rss|rss2|atom)/?$#i', $path ) || isset( $_GET['feed'] ) ) {
		return true;
	}
	foreach ( deartex_get_bypass_paths() as $prefix ) {
		if ( $path === $prefix || 0 === strpos( $path, $prefix ) || 0 === strpos( $uri, $prefix ) ) {
			return true;
		}
	}
	return false;
}

/* -------------------------------------------------------------------------- */
/* Decisión en template_redirect y transformación de HTML                      */
/* -------------------------------------------------------------------------- */

/**
 * Aplica la decisión antes de que WordPress cargue la plantilla.
 * decoy: envía status, headers y body y termina (sin wp_head ni contenido real).
 * serve: aplica headers y guarda scripts/canary para wp_head y wp_footer.
 *
 * @return void
 */
function deartex_template_redirect_decide() {
	if ( ! deartex_is_active() || deartex_should_bypass_request( true ) ) {
		return;
	}
	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return; // Fail-open.
	}

	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	deartex_state( 'scripts', isset( $decision['scripts'] ) && is_array( $decision['scripts'] ) ? $decision['scripts'] : array() );
	deartex_state( 'canary', isset( $decision['canary'] ) && is_string( $decision['canary'] ) ? $decision['canary'] : '' );
	deartex_state( 'requestId', isset( $decision['requestId'] ) ? (string) $decision['requestId'] : deartex_request_id() );

	deartex_apply_response_headers( isset( $decision['headers'] ) ? $decision['headers'] : array() );

	if ( 'serve' === $tier ) {
		return;
	}

	if ( isset( $decision['status'] ) ) {
		deartex_send_status( $decision['status'] );
	}
	// El cuerpo local o del puente se emite antes de cargar la plantilla.
	$body = isset( $decision['body'] ) && is_string( $decision['body'] ) ? $decision['body'] : '';
	echo $body;
	exit;
}

/**
 * Inicia el buffer de salida para transformación HTML si corresponde.
 * Se engancha en template_redirect con prioridad 20 (tras la decisión).
 *
 * @return void
 */
function deartex_output_buffer_start() {
	if ( ! deartex_is_active() || 'bridge' !== deartex_mode() || ! deartex_get_option( 'deartex_transform_html', 1 ) ) {
		return;
	}
	if ( deartex_should_bypass_request( true ) || deartex_buffer_active() ) {
		return;
	}
	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return;
	}
	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	if ( 'serve' !== $tier ) {
		return;
	}
	deartex_buffer_active( true );
	ob_start( 'deartex_output_buffer' );
}

/**
 * ¿La respuesta en curso es HTML sin comprimir?
 *
 * @return bool
 */
function deartex_is_html_response() {
	if ( ! function_exists( 'headers_list' ) ) {
		return true;
	}
	$has_content_type = false;
	foreach ( headers_list() as $header ) {
		$lower = strtolower( $header );
		if ( 0 === strpos( $lower, 'content-encoding:' ) ) {
			return false;
		}
		if ( 0 === strpos( $lower, 'content-type:' ) ) {
			$has_content_type = true;
			$value            = strtolower( trim( substr( $header, strlen( 'Content-Type:' ) ) ) );
			if ( false === strpos( $value, 'text/html' ) && false === strpos( $value, 'application/xhtml+xml' ) ) {
				return false;
			}
		}
	}
	// Sin Content-Type explícito, el front-end de WordPress responde HTML.
	return ! $has_content_type;
}

/**
 * Callback de ob_start: transforma el HTML vía /__deartex/wp/transform.
 * Ante fallo de Node o tamaño > 2 MiB devuelve el HTML intacto (fail-open).
 *
 * @param string $html Buffer de salida.
 * @return string
 */
function deartex_output_buffer( $html ) {
	deartex_buffer_active( false );
	if ( ! is_string( $html ) || '' === $html ) {
		return $html;
	}
	if ( strlen( $html ) > DEARTEX_MAX_HTML_BYTES || false !== strpos( $html, "\0" ) ) {
		return $html;
	}
	if ( ! deartex_is_html_response() ) {
		return $html;
	}

	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return $html;
	}
	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	if ( 'serve' !== $tier ) {
		return $html;
	}

	$request_id = deartex_state( 'requestId' );
	if ( ! is_string( $request_id ) || '' === $request_id ) {
		$request_id = deartex_request_id();
	}
	$path    = deartex_get_option( 'deartex_transform_path', DEARTEX_DEFAULT_TRANSFORM_PATH );
	$payload = array(
		'request'   => deartex_collect_request(),
		'html'      => $html,
		'requestId' => $request_id,
	);
	$response = deartex_bridge_request( $path, $payload, 2.5 );
	if ( ! is_array( $response ) || empty( $response['ok'] ) ) {
		return $html; // Fail-open.
	}

	$resp_tier = isset( $response['tier'] ) ? (string) $response['tier'] : 'serve';
	$has_body  = isset( $response['body'] ) && is_string( $response['body'] );
	deartex_apply_response_headers( isset( $response['headers'] ) ? $response['headers'] : array() );

	// Si la transformación derivó en reto/señuelo, se entrega ese cuerpo.
	if ( 'serve' !== $resp_tier || ( $has_body && isset( $response['status'] ) ) ) {
		if ( isset( $response['status'] ) ) {
			deartex_send_status( $response['status'] );
		}
		return $has_body ? $response['body'] : $html;
	}

	return isset( $response['html'] ) && is_string( $response['html'] ) ? $response['html'] : $html;
}

/* -------------------------------------------------------------------------- */
/* Defensa adicional en REST (reutiliza la decisión cacheada, 0 llamadas extra) */
/* -------------------------------------------------------------------------- */

/**
 * Un único camino coherente: la decisión se calcula y cachea una sola vez por
 * petición en deartex_get_decision(). En REST, este filtro se ejecuta antes que
 * template_redirect y reutiliza esa misma decisión; template_redirect no vuelve
 * a llamar al puente porque el resultado ya está en caché.
 *
 * @param mixed           $result  Resultado previo de despacho.
 * @param WP_REST_Server  $server  Servidor REST.
 * @param WP_REST_Request $request Petición REST.
 * @return mixed|WP_Error
 */
function deartex_rest_pre_dispatch( $result, $server, $request ) {
	if ( null !== $result || ! deartex_is_active() ) {
		return $result;
	}
	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return $result; // Fail-open.
	}
	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	if ( 'serve' === $tier ) {
		return $result;
	}

	if ( 'standalone' === deartex_mode() ) {
		return new WP_REST_Response(
			array(
				'code'    => 'deartex_blocked',
				'message' => 'Request blocked',
				'data'    => array( 'status' => 403 ),
			),
			403,
			array( 'Cache-Control' => 'no-store, private' )
		);
	}

	deartex_apply_response_headers( isset( $decision['headers'] ) ? $decision['headers'] : array() );
	$status = isset( $decision['status'] ) ? (int) $decision['status'] : ( 'challenge' === $tier ? 403 : 200 );
	$body   = isset( $decision['body'] ) && is_string( $decision['body'] ) ? $decision['body'] : '';

	return new WP_Error(
		'deartex_' . $tier,
		'' !== $body ? $body : 'Deartex: ' . $tier,
		array(
			'status' => $status,
			'body'   => $body,
		)
	);
}

/* -------------------------------------------------------------------------- */
/* Inyección de scripts en wp_head / wp_footer                                 */
/* -------------------------------------------------------------------------- */

/**
 * Valida que un src de script sea same-origin y seguro para HTML.
 *
 * @param string $value Ruta o URL del script.
 * @return string Cadena vacía si no es válida.
 */
function deartex_safe_script_src( $value ) {
	$src = trim( (string) $value );
	if ( '' === $src || strlen( $src ) > 512 ) {
		return '';
	}
	if ( preg_match( '/[\s"\'<>\\\\]/', $src ) || 0 === strpos( $src, '//' ) ) {
		return '';
	}
	$parsed = wp_parse_url( $src );
	if ( ! is_array( $parsed ) ) {
		return '';
	}
	if ( empty( $parsed['scheme'] ) ) {
		if ( 0 !== strpos( $src, '/' ) || ! preg_match( '#^/[A-Za-z0-9._~/%?=&+\-:]*$#', $src ) ) {
			return '';
		}
		return $src;
	}
	// URL absoluta: solo se permite el mismo origen que la petición actual.
	$host = isset( $parsed['host'] ) ? strtolower( $parsed['host'] ) : '';
	$req  = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( trim( preg_replace( '/:\d+$/', '', (string) $_SERVER['HTTP_HOST'] ) ) ) : '';
	if ( '' === $host || '' === $req || $host !== $req || strtolower( $parsed['scheme'] ) !== deartex_request_proto() ) {
		return '';
	}
	return $src;
}

/**
 * Resuelve el src same-origin de la sonda a partir de scripts.probe de la decisión.
 * Acepta tanto una ruta/URL de script como el código JS generado por Node (en cuyo
 * caso se carga la ruta same-origin /__deartex/probe.js servida por el propio Node).
 * Si scripts.probe está vacío o es false, la política de privacidad la desactiva.
 *
 * @param array $scripts Bloque scripts de la decisión.
 * @return string
 */
function deartex_probe_src_from_scripts( $scripts ) {
	$src = '/__deartex/probe.js';
	if ( is_array( $scripts ) && array_key_exists( 'probe', $scripts ) ) {
		if ( empty( $scripts['probe'] ) ) {
			return '';
		}
		$src = (string) $scripts['probe'];
	}
	$safe = deartex_safe_script_src( $src );
	return '' !== $safe ? $safe : '/__deartex/probe.js';
}

/**
 * Resuelve el src del script de reto si la decisión entrega una ruta/URL.
 * Si Node entrega código JS en lugar de ruta, el reto ya viaja dentro del
 * `body` de la respuesta challenge/decoy (nunca se inyecta en páginas serve,
 * donde no hay nonce y provocaría peticiones de verificación inválidas).
 *
 * @param array $scripts Bloque scripts de la decisión.
 * @return string
 */
function deartex_challenge_src_from_scripts( $scripts ) {
	if ( ! is_array( $scripts ) || empty( $scripts['challenge'] ) || ! is_string( $scripts['challenge'] ) ) {
		return '';
	}
	return deartex_safe_script_src( $scripts['challenge'] );
}

/**
 * Inyecta la sonda y, si procede, el script de reto en wp_head.
 *
 * @return void
 */
function deartex_wp_head() {
	if ( ! deartex_is_active() || 'bridge' !== deartex_mode() || deartex_should_bypass_request( true ) ) {
		return;
	}
	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return;
	}
	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	if ( 'serve' !== $tier ) {
		return;
	}

	$scripts = isset( $decision['scripts'] ) && is_array( $decision['scripts'] ) ? $decision['scripts'] : array();
	deartex_state( 'scripts', $scripts );
	deartex_state( 'canary', isset( $decision['canary'] ) && is_string( $decision['canary'] ) ? $decision['canary'] : '' );

	$probe_src = deartex_probe_src_from_scripts( $scripts );
	if ( '' !== $probe_src ) {
		echo '<script src="' . esc_url( $probe_src ) . '" defer data-deartex-probe="1"></script>' . "\n";
		deartex_state( 'probe_printed', true );
	}
	$challenge_src = deartex_challenge_src_from_scripts( $scripts );
	if ( '' !== $challenge_src ) {
		echo '<script src="' . esc_url( $challenge_src ) . '" defer data-deartex-challenge="1"></script>' . "\n";
	}
	deartex_state( 'head_printed', true );
}

/**
 * En wp_footer solo emite la sonda si el tema no llamó a wp_head, y un comentario
 * con el canary; nunca duplica la sonda ya impresa en wp_head.
 *
 * @return void
 */
function deartex_wp_footer() {
	if ( ! deartex_is_active() || 'bridge' !== deartex_mode() || deartex_should_bypass_request( true ) ) {
		return;
	}
	$decision = deartex_get_decision();
	if ( ! is_array( $decision ) ) {
		return;
	}
	$tier = isset( $decision['tier'] ) ? (string) $decision['tier'] : 'serve';
	if ( 'serve' !== $tier ) {
		return;
	}
	if ( ! deartex_state( 'probe_printed' ) ) {
		$scripts   = isset( $decision['scripts'] ) && is_array( $decision['scripts'] ) ? $decision['scripts'] : array();
		$probe_src = deartex_probe_src_from_scripts( $scripts );
		if ( '' !== $probe_src ) {
			echo '<script src="' . esc_url( $probe_src ) . '" defer data-deartex-probe="1"></script>' . "\n";
			deartex_state( 'probe_printed', true );
		}
	}
	$canary = deartex_state( 'canary' );
	if ( is_string( $canary ) && '' !== $canary ) {
		echo '<!-- deartex:' . esc_html( $canary ) . " -->\n";
	}
}

/* -------------------------------------------------------------------------- */
/* Reenvío de endpoints internos /__deartex/* al servicio Node                 */
/* -------------------------------------------------------------------------- */

/**
 * Cabeceras del cliente que se reenvían al servicio Node.
 *
 * @param array $headers Cabeceras normalizadas de la petición.
 * @return array
 */
function deartex_proxy_forward_headers( $headers ) {
	$allow = array(
		'cookie'           => true,
		'user-agent'       => true,
		'origin'           => true,
		'referer'          => true,
		'accept'           => true,
		'accept-language'  => true,
		'accept-encoding'  => true,
		'content-type'     => true,
		'x-requested-with' => true,
	);
	$out = array();
	foreach ( $headers as $name => $value ) {
		if ( isset( $allow[ $name ] ) || 0 === strpos( $name, 'sec-fetch-' ) || 0 === strpos( $name, 'x-forwarded-' ) || 0 === strpos( $name, 'sec-ch-ua' ) ) {
			// Nunca reenviamos Host (lo fija deartex_node_url) ni la firma del puente.
			$out[ $name ] = $value;
		}
	}
	return $out;
}

/**
 * Reenvía /__deartex/probe.js, /__deartex/challenge.js, /__deartex/verify,
 * /__deartex/beacon, /__deartex/consent y cualquier /__deartex/* al servicio Node,
 * fijando el Host desde deartex_node_url. Si Node no responde: 503 + no-store.
 *
 * @return void
 */
function deartex_proxy_internal_endpoints() {
	if ( ! deartex_is_active() || 'bridge' !== deartex_mode() ) {
		return; // Fail-open: sin secreto no se llama al puente.
	}
	$uri  = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '/';
	$path = deartex_url_path( $uri );
	if ( 0 !== strpos( $path, '/__deartex/' ) ) {
		return;
	}

	$target = deartex_node_url() . $path;
	$query  = deartex_url_query( $uri );
	if ( '' !== $query ) {
		$target .= '?' . $query;
	}

	$method  = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( $_SERVER['REQUEST_METHOD'] ) : 'GET';
	$headers = deartex_collect_headers();
	$args    = array(
		'method'      => $method,
		'timeout'     => deartex_bridge_timeout( 3.0 ),
		'redirection' => 0,
		'httpversion' => '1.1',
		'headers'     => deartex_proxy_forward_headers( $headers['headers'] ),
		'body'        => '',
		'cookies'     => array(),
	);

	if ( 'GET' === $method ) {
		$response = wp_remote_get( $target, $args );
	} elseif ( 'POST' === $method ) {
		$raw_body = file_get_contents( 'php://input' );
		$args['body'] = is_string( $raw_body ) ? $raw_body : '';
		$response = wp_remote_post( $target, $args );
	} else {
		$response = wp_remote_request( $target, $args );
	}

	if ( is_wp_error( $response ) ) {
		deartex_send_status( 503 );
		deartex_send_header( 'Cache-Control', 'no-store', false );
		exit;
	}

	deartex_send_status( (int) wp_remote_retrieve_response_code( $response ) );
	$resp_headers = wp_remote_retrieve_headers( $response );
	if ( is_array( $resp_headers ) || $resp_headers instanceof Traversable ) {
		foreach ( $resp_headers as $name => $value ) {
			$lower = strtolower( (string) $name );
			if ( in_array( $lower, array( 'content-length', 'content-encoding', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'server', 'x-powered-by' ), true ) ) {
				continue;
			}
			if ( 'set-cookie' === $lower ) {
				$cookies = is_array( $value ) ? $value : preg_split( '/\r?\n/', (string) $value );
				foreach ( (array) $cookies as $cookie ) {
					deartex_send_header( 'Set-Cookie', (string) $cookie, false );
				}
				continue;
			}
			if ( is_array( $value ) ) {
				foreach ( $value as $item ) {
					deartex_send_header( (string) $name, (string) $item, false );
				}
				continue;
			}
			deartex_send_header( (string) $name, (string) $value, false );
		}
	}
	echo wp_remote_retrieve_body( $response );
	exit;
}

/* -------------------------------------------------------------------------- */
/* Página de ajustes (Ajustes → Deartex)                                       */
/* -------------------------------------------------------------------------- */

/**
 * Sanitiza un checkbox (1 o 0).
 *
 * @param mixed $value Valor recibido.
 * @return int
 */
function deartex_sanitize_checkbox( $value ) {
	return ! empty( $value ) && '0' !== (string) $value && 'false' !== (string) $value ? 1 : 0;
}

/** @return string */
function deartex_sanitize_mode( $value ) {
	return 'bridge' === $value ? 'bridge' : 'standalone';
}

/**
 * @param mixed $value Valor recibido.
 * @param int   $max   Número máximo de líneas.
 * @return string
 */
function deartex_sanitize_allowlist_lines( $value, $max ) {
	$raw   = is_string( $value ) ? wp_unslash( $value ) : '';
	$lines = array();
	foreach ( explode( "\n", str_replace( "\r", '', $raw ) ) as $line ) {
		$line = trim( sanitize_text_field( $line ) );
		if ( '' === $line || strlen( $line ) > 200 ) {
			continue;
		}
		$lines[] = $line;
		if ( count( $lines ) >= $max ) {
			break;
		}
	}
	return implode( "\n", $lines );
}

function deartex_sanitize_allow_ips( $value ) {
	$lines = explode( "\n", deartex_sanitize_allowlist_lines( $value, 200 ) );
	$valid = array();
	foreach ( $lines as $line ) {
		if ( filter_var( $line, FILTER_VALIDATE_IP ) ) {
			$valid[] = $line;
		}
	}
	return implode( "\n", $valid );
}

function deartex_sanitize_allow_user_agents( $value ) {
	return deartex_sanitize_allowlist_lines( $value, 100 );
}

/**
 * Valida la URL base del servicio Node (http/https, sin credenciales ni query).
 *
 * @param string $value Valor recibido.
 * @return string
 */
function deartex_sanitize_node_url( $value ) {
	$url = trim( is_string( $value ) ? wp_unslash( $value ) : '' );
	if ( '' === $url ) {
		return DEARTEX_DEFAULT_NODE_URL;
	}
	$parts = wp_parse_url( $url );
	if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
		return DEARTEX_DEFAULT_NODE_URL;
	}
	$scheme = strtolower( $parts['scheme'] );
	if ( 'http' !== $scheme && 'https' !== $scheme ) {
		return DEARTEX_DEFAULT_NODE_URL;
	}
	if ( ! empty( $parts['user'] ) || ! empty( $parts['pass'] ) || ! empty( $parts['query'] ) || ! empty( $parts['fragment'] ) ) {
		return DEARTEX_DEFAULT_NODE_URL;
	}
	$out = $scheme . '://' . $parts['host'];
	if ( ! empty( $parts['port'] ) ) {
		$out .= ':' . (int) $parts['port'];
	}
	if ( ! empty( $parts['path'] ) && '/' !== $parts['path'] ) {
		$out .= rtrim( $parts['path'], '/' );
	}
	return $out;
}

/**
 * Valida una ruta de endpoint: debe empezar por '/' y no contener espacios ni CRLF.
 *
 * @param string $value   Valor recibido.
 * @param string $default Valor por defecto si no es válido.
 * @return string
 */
function deartex_sanitize_path( $value, $default ) {
	$path = trim( is_string( $value ) ? wp_unslash( $value ) : '' );
	if ( '' === $path ) {
		return $default;
	}
	if ( 0 !== strpos( $path, '/' ) || 0 === strpos( $path, '//' ) || ! preg_match( '#^/[A-Za-z0-9._~/%?=&+\-:]*$#', $path ) ) {
		return $default;
	}
	return $path;
}

/**
 * Sanitiza la ruta de decide.
 *
 * @param string $value Valor recibido.
 * @return string
 */
function deartex_sanitize_decide_path( $value ) {
	return deartex_sanitize_path( $value, DEARTEX_DEFAULT_DECIDE_PATH );
}

/**
 * Sanitiza la ruta de transform.
 *
 * @param string $value Valor recibido.
 * @return string
 */
function deartex_sanitize_transform_path( $value ) {
	return deartex_sanitize_path( $value, DEARTEX_DEFAULT_TRANSFORM_PATH );
}

/**
 * Sanitiza el secreto sin registrarlo en logs. Si el campo queda vacío se conserva
 * el secreto existente (o la constante), para no desactivar el puente por accidente.
 *
 * @param string $value Valor recibido.
 * @return string
 */
function deartex_sanitize_secret( $value ) {
	$raw = is_string( $value ) ? trim( wp_unslash( $value ) ) : '';
	if ( '' === $raw ) {
		return defined( 'DEARTEX_BRIDGE_SECRET' ) ? '' : (string) deartex_get_option( 'deartex_bridge_secret', '' );
	}
	return substr( $raw, 0, 512 );
}

/**
 * Sanitiza la lista de rutas excluidas (una por línea).
 *
 * @param string $value Valor recibido.
 * @return string
 */
function deartex_sanitize_bypass_paths( $value ) {
	$raw   = is_string( $value ) ? wp_unslash( $value ) : '';
	$lines = array();
	foreach ( explode( "\n", str_replace( "\r", '', $raw ) ) as $line ) {
		$line = trim( $line );
		if ( '' === $line ) {
			continue;
		}
		if ( 0 !== strpos( $line, '/' ) || ! preg_match( '#^/[A-Za-z0-9._~/%?=&+\-:]*$#', $line ) ) {
			continue;
		}
		$lines[] = $line;
		if ( count( $lines ) >= 200 ) {
			break;
		}
	}
	return implode( "\n", $lines );
}

/**
 * Registra opciones, sección y campos; verifica el nonce propio antes de guardar.
 *
 * @return void
 */
function deartex_admin_init() {
	if ( isset( $_POST['option_page'] ) && DEARTEX_OPTION_GROUP === sanitize_text_field( wp_unslash( $_POST['option_page'] ) ) ) {
		check_admin_referer( 'deartex_settings', 'deartex_settings_nonce' );
	}

	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_enabled',
		array(
			'type'              => 'boolean',
			'default'           => 1,
			'sanitize_callback' => 'deartex_sanitize_checkbox',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_mode',
		array(
			'type'              => 'string',
			'default'           => 'standalone',
			'sanitize_callback' => 'deartex_sanitize_mode',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_node_url',
		array(
			'type'              => 'string',
			'default'           => DEARTEX_DEFAULT_NODE_URL,
			'sanitize_callback' => 'deartex_sanitize_node_url',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_bridge_secret',
		array(
			'type'              => 'string',
			'default'           => '',
			'sanitize_callback' => 'deartex_sanitize_secret',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_decide_path',
		array(
			'type'              => 'string',
			'default'           => DEARTEX_DEFAULT_DECIDE_PATH,
			'sanitize_callback' => 'deartex_sanitize_decide_path',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_transform_path',
		array(
			'type'              => 'string',
			'default'           => DEARTEX_DEFAULT_TRANSFORM_PATH,
			'sanitize_callback' => 'deartex_sanitize_transform_path',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_transform_html',
		array(
			'type'              => 'boolean',
			'default'           => 1,
			'sanitize_callback' => 'deartex_sanitize_checkbox',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_trust_proxy',
		array(
			'type'              => 'boolean',
			'default'           => 0,
			'sanitize_callback' => 'deartex_sanitize_checkbox',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_bypass_paths',
		array(
			'type'              => 'string',
			'default'           => DEARTEX_DEFAULT_BYPASS_PATHS,
			'sanitize_callback' => 'deartex_sanitize_bypass_paths',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_allow_ips',
		array(
			'type'              => 'string',
			'default'           => '',
			'sanitize_callback' => 'deartex_sanitize_allow_ips',
		)
	);
	register_setting(
		DEARTEX_OPTION_GROUP,
		'deartex_allow_user_agents',
		array(
			'type'              => 'string',
			'default'           => '',
			'sanitize_callback' => 'deartex_sanitize_allow_user_agents',
		)
	);

	add_settings_section(
		'deartex_main',
		'Protección de Deartex',
		'deartex_render_section_intro',
		DEARTEX_SETTINGS_PAGE
	);

	add_settings_field(
		'deartex_mode',
		'Modo',
		'deartex_render_mode_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array( 'label_for' => 'deartex_mode' )
	);
	add_settings_field(
		'deartex_enabled',
		'Activar Deartex',
		'deartex_render_checkbox_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_enabled',
			'option'    => 'deartex_enabled',
			'help'      => 'Activar la clasificación antes de servir el front-end. El modo PHP no necesita secreto.',
		)
	);
	add_settings_field(
		'deartex_node_url',
		'URL del servicio Node',
		'deartex_render_text_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_node_url',
			'option'    => 'deartex_node_url',
			'help'      => 'Dirección loopback del servicio deartex/src/wordpress (http o https).',
		)
	);
	add_settings_field(
		'deartex_bridge_secret',
		'Secreto compartido del puente',
		'deartex_render_secret_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array( 'label_for' => 'deartex_bridge_secret' )
	);
	add_settings_field(
		'deartex_decide_path',
		'Ruta de decisión',
		'deartex_render_text_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_decide_path',
			'option'    => 'deartex_decide_path',
			'help'      => 'Endpoint JSON de decisión en el servicio Node.',
		)
	);
	add_settings_field(
		'deartex_transform_path',
		'Ruta de transformación',
		'deartex_render_text_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_transform_path',
			'option'    => 'deartex_transform_path',
			'help'      => 'Endpoint JSON de transformación HTML en el servicio Node.',
		)
	);
	add_settings_field(
		'deartex_transform_html',
		'Transformar HTML',
		'deartex_render_checkbox_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_transform_html',
			'option'    => 'deartex_transform_html',
			'help'      => 'Aplica las 8 defensas de transformación al HTML del front-end (≤ 2 MiB).',
		)
	);
	add_settings_field(
		'deartex_trust_proxy',
		'Confiar en cabeceras de proxy',
		'deartex_render_checkbox_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_trust_proxy',
			'option'    => 'deartex_trust_proxy',
			'help'      => 'Actívalo solo si un proxy de confianza establece X-Forwarded-For y X-Forwarded-Proto.',
		)
	);
	add_settings_field(
		'deartex_allow_ips',
		'IPs permitidas',
		'deartex_render_textarea_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_allow_ips',
			'option'    => 'deartex_allow_ips',
			'help'      => 'Una IP exacta por línea. No se admiten rangos CIDR.',
		)
	);
	add_settings_field(
		'deartex_allow_user_agents',
		'User-Agents permitidos',
		'deartex_render_textarea_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_allow_user_agents',
			'option'    => 'deartex_allow_user_agents',
			'help'      => 'Una subcadena por línea; se compara sin distinguir mayúsculas.',
		)
	);
	add_settings_field(
		'deartex_bypass_paths',
		'Rutas excluidas',
		'deartex_render_textarea_field',
		DEARTEX_SETTINGS_PAGE,
		'deartex_main',
		array(
			'label_for' => 'deartex_bypass_paths',
			'option'    => 'deartex_bypass_paths',
			'help'      => 'Una ruta por línea; se excluyen por prefijo.',
		)
	);
}

/**
 * Introducción de la sección de ajustes.
 *
 * @return void
 */
function deartex_render_section_intro() {
	echo '<p>El modo PHP autónomo es el predeterminado y no requiere Node. El modo puente conserva la clasificación y transformación avanzadas mediante un servicio Node local firmado con HMAC.</p>';
}

function deartex_render_mode_field( $args ) {
	$id   = isset( $args['label_for'] ) ? (string) $args['label_for'] : 'deartex_mode';
	$mode = deartex_mode();
	echo '<select id="' . esc_attr( $id ) . '" name="deartex_mode">';
	echo '<option value="standalone" ' . selected( 'standalone', $mode, false ) . '>PHP autónomo (sin Node)</option>';
	echo '<option value="bridge" ' . selected( 'bridge', $mode, false ) . '>Puente Node (avanzado)</option>';
	echo '</select>';
	echo '<p class="description">PHP autónomo detecta firmas ARTEX/Norma y User-Agents conocidos de automatización; no ejecuta PoW ni fingerprinting.</p>';
}

/**
 * Campo checkbox con input oculto para garantizar el valor 0 al desmarcar.
 *
 * @param array $args Argumentos del campo.
 * @return void
 */
function deartex_render_checkbox_field( $args ) {
	$option = isset( $args['option'] ) ? (string) $args['option'] : '';
	$id     = isset( $args['label_for'] ) ? (string) $args['label_for'] : $option;
	$value  = deartex_get_option( $option, 0 );
	echo '<input type="hidden" name="' . esc_attr( $option ) . '" value="0" />';
	echo '<input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $option ) . '" value="1" ' . checked( 1, (int) $value, false ) . ' />';
	if ( ! empty( $args['help'] ) ) {
		echo '<p class="description">' . esc_html( $args['help'] ) . '</p>';
	}
}

/**
 * Campo de texto para URL o rutas.
 *
 * @param array $args Argumentos del campo.
 * @return void
 */
function deartex_render_text_field( $args ) {
	$option = isset( $args['option'] ) ? (string) $args['option'] : '';
	$id     = isset( $args['label_for'] ) ? (string) $args['label_for'] : $option;
	$value  = (string) deartex_get_option( $option, '' );
	echo '<input type="text" class="regular-text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $option ) . '" value="' . esc_attr( $value ) . '" />';
	if ( ! empty( $args['help'] ) ) {
		echo '<p class="description">' . esc_html( $args['help'] ) . '</p>';
	}
}

/**
 * Campo de contraseña: jamás se imprime el secreto almacenado.
 *
 * @param array $args Argumentos del campo.
 * @return void
 */
function deartex_render_secret_field( $args ) {
	$id         = isset( $args['label_for'] ) ? (string) $args['label_for'] : 'deartex_bridge_secret';
	$configured = '' !== deartex_get_secret();
	$constant   = defined( 'DEARTEX_BRIDGE_SECRET' );
	$placeholder = $configured
		? 'Secreto configurado (deja vacío para conservarlo)'
		: 'Introduce el secreto compartido';
	echo '<input type="password" class="regular-text" id="' . esc_attr( $id ) . '" name="deartex_bridge_secret" value="" autocomplete="new-password" placeholder="' . esc_attr( $placeholder ) . '" />';
	echo '<p class="description">El valor nunca se muestra ni se registra en logs.';
	if ( $constant ) {
		echo ' Está definido por la constante <code>DEARTEX_BRIDGE_SECRET</code>, que tiene prioridad.';
	}
	echo '</p>';
}

/**
 * Campo textarea de rutas excluidas.
 *
 * @param array $args Argumentos del campo.
 * @return void
 */
function deartex_render_textarea_field( $args ) {
	$option = isset( $args['option'] ) ? (string) $args['option'] : '';
	$id     = isset( $args['label_for'] ) ? (string) $args['label_for'] : $option;
	$value  = (string) deartex_get_option( $option );
	echo '<textarea class="large-text code" rows="7" id="' . esc_attr( $id ) . '" name="' . esc_attr( $option ) . '">' . esc_textarea( $value ) . '</textarea>';
	if ( ! empty( $args['help'] ) ) {
		echo '<p class="description">' . esc_html( $args['help'] ) . '</p>';
	}
}

/**
 * Registra la página Ajustes → Deartex (requiere manage_options).
 *
 * @return void
 */
function deartex_admin_menu() {
	add_options_page(
		'Deartex',
		'Deartex',
		'manage_options',
		DEARTEX_SETTINGS_PAGE,
		'deartex_render_settings_page'
	);
}

/**
 * Renderiza la página de ajustes y el aviso cuando no hay secreto configurado.
 *
 * @return void
 */
function deartex_render_settings_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	echo '<div class="wrap">';
	echo '<h1>Deartex</h1>';
	if ( 'bridge' === deartex_mode() && '' === deartex_get_secret() ) {
		echo '<div class="notice notice-warning"><p>' . esc_html( 'El puente está desactivado: deartex no interceptará peticiones hasta configurar un secreto compartido' ) . '</p></div>';
	}
	echo '<form method="post" action="options.php">';
	settings_fields( DEARTEX_OPTION_GROUP );
	wp_nonce_field( 'deartex_settings', 'deartex_settings_nonce' );
	do_settings_sections( DEARTEX_SETTINGS_PAGE );
	submit_button();
	echo '</form>';
	echo '</div>';
}

/* -------------------------------------------------------------------------- */
/* Registro de hooks                                                           */
/* -------------------------------------------------------------------------- */

add_action( 'plugins_loaded', 'deartex_plugins_loaded' );
/**
 * Carga de traducciones del plugin.
 *
 * @return void
 */
function deartex_plugins_loaded() {
	load_plugin_textdomain( 'deartex', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' );
}

// Los endpoints internos se resuelven antes de que WordPress procese la petición.
add_action( 'init', 'deartex_proxy_internal_endpoints', 1 );

// Decisión, inyección de scripts y transformación del front-end.
add_action( 'template_redirect', 'deartex_template_redirect_decide', 10 );
add_action( 'template_redirect', 'deartex_output_buffer_start', 20 );
add_action( 'wp_head', 'deartex_wp_head' );
add_action( 'wp_footer', 'deartex_wp_footer' );

// Defensa adicional en REST reutilizando la decisión cacheada (sin llamada extra).
add_filter( 'rest_pre_dispatch', 'deartex_rest_pre_dispatch', 10, 3 );

// Ajustes.
add_action( 'admin_menu', 'deartex_admin_menu' );
add_action( 'admin_init', 'deartex_admin_init' );
