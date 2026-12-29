<?php
define( 'ABSPATH', __DIR__ . '/' );
define( 'MINUTE_IN_SECONDS', 60 );

$GLOBALS['deartex_test_options'] = array();
$GLOBALS['deartex_test_transients'] = array();
$GLOBALS['deartex_test_hooks'] = array();

function add_action( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['deartex_test_hooks']['action'][ $hook ][] = $callback;
}

function add_filter( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['deartex_test_hooks']['filter'][ $hook ][] = $callback;
}

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['deartex_test_options'] )
		? $GLOBALS['deartex_test_options'][ $name ]
		: $default;
}

function is_admin() {
	return false;
}

function wp_doing_ajax() {
	return false;
}

function wp_doing_cron() {
	return false;
}

function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}

function wp_salt( $scheme = 'auth' ) {
	return 'wordpress-runtime-test-salt';
}

function get_transient( $key ) {
	return $GLOBALS['deartex_test_transients'][ $key ] ?? false;
}

function set_transient( $key, $value, $expiration = 0 ) {
	$GLOBALS['deartex_test_transients'][ $key ] = $value;
	return true;
}

function get_bloginfo( $show = '' ) {
	return 'Test <Site>';
}

function esc_html( $value ) {
	return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' );
}

class WP_REST_Response {
	public $data;
	public $status;
	public $headers;

	public function __construct( $data = null, $status = 200, $headers = array() ) {
		$this->data    = $data;
		$this->status  = $status;
		$this->headers = $headers;
	}
}

class WP_REST_Server {}
class WP_REST_Request {}

require dirname( __DIR__ ) . '/wordpress/deartex/deartex.php';

$scenario = isset( $argv[1] ) ? $argv[1] : '';
$user_agent = 'Mozilla/5.0';
if ( 'blocked' === $scenario || 'rest' === $scenario || 'allowlisted' === $scenario ) {
	$user_agent = 'curl/8.4.0';
}

$_SERVER = array(
	'REQUEST_URI'    => 'rest' === $scenario ? '/wp-json/wp/v2/posts' : '/',
	'REQUEST_METHOD' => 'GET',
	'REMOTE_ADDR'    => '192.0.2.44',
	'HTTP_USER_AGENT' => $user_agent,
);
$_GET = array();

if ( 'allowlisted' === $scenario ) {
	$GLOBALS['deartex_test_options']['deartex_allow_user_agents'] = 'curl/';
}

if ( 'rest' === $scenario ) {
	$response = deartex_rest_pre_dispatch( null, new WP_REST_Server(), new WP_REST_Request() );
	if ( ! $response instanceof WP_REST_Response || 403 !== $response->status ) {
		exit( 1 );
	}
	if ( ! isset( $GLOBALS['deartex_test_hooks']['filter']['rest_pre_dispatch'] ) ) {
		exit( 2 );
	}
	exit( 0 );
}

$decision = deartex_get_decision();
if ( ! is_array( $decision ) ) {
	exit( 3 );
}
if ( 'blocked' === $scenario ) {
	if ( 'decoy' !== $decision['tier'] || 403 !== $decision['status'] ) {
		exit( 4 );
	}
	if ( false === strpos( $decision['body'], 'Test &lt;Site&gt;' ) ) {
		exit( 5 );
	}
} elseif ( 'serve' === $scenario || 'allowlisted' === $scenario ) {
	if ( 'serve' !== $decision['tier'] ) {
		exit( 6 );
	}
} else {
	exit( 7 );
}
exit( 0 );
