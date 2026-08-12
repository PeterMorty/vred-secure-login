<?php
/**
 * Build the private update manifest.
 *
 * @package VRED_Secure_Login
 */

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

$root        = dirname( __DIR__ );
$plugin_file = $root . '/vred-secure-login.php';

if ( ! is_file( $plugin_file ) ) {
	fwrite( STDERR, "Plugin file not found.\n" );
	exit( 1 );
}

$plugin_source = file_get_contents( $plugin_file );

if ( ! is_string( $plugin_source ) || '' === $plugin_source ) {
	fwrite( STDERR, "Unable to read plugin file.\n" );
	exit( 1 );
}

if ( ! preg_match( '/^ \* Version:\s*(.+)$/m', $plugin_source, $header_match ) ) {
	fwrite( STDERR, "Plugin header version not found.\n" );
	exit( 1 );
}

if ( ! preg_match( "/define\( 'VRED_SECURE_LOGIN_VERSION', '([^']+)' \);/", $plugin_source, $constant_match ) ) {
	fwrite( STDERR, "VRED_SECURE_LOGIN_VERSION constant not found.\n" );
	exit( 1 );
}

$header_version   = trim( $header_match[1] );
$constant_version = trim( $constant_match[1] );

if ( $header_version !== $constant_version ) {
	fwrite( STDERR, "Plugin header version and constant version do not match.\n" );
	exit( 1 );
}

$output_path    = getenv( 'VRED_SECURE_LOGIN_MANIFEST_OUTPUT' );
$base_url       = rtrim( (string) getenv( 'VRED_SECURE_LOGIN_UPDATES_BASE_URL' ), '/' );
$icons_base_url = rtrim( (string) getenv( 'VRED_SECURE_LOGIN_ICONS_BASE_URL' ), '/' );
$homepage       = (string) getenv( 'VRED_SECURE_LOGIN_PLUGIN_HOMEPAGE' );
$requires       = (string) getenv( 'VRED_SECURE_LOGIN_REQUIRES_WP' );
$tested         = (string) getenv( 'VRED_SECURE_LOGIN_TESTED_WP' );
$requires_php   = (string) getenv( 'VRED_SECURE_LOGIN_REQUIRES_PHP' );
$changelog      = trim( (string) getenv( 'VRED_SECURE_LOGIN_CHANGELOG' ) );

if ( '' === $output_path ) {
	fwrite( STDERR, "VRED_SECURE_LOGIN_MANIFEST_OUTPUT is required.\n" );
	exit( 1 );
}

if ( '' === $base_url ) {
	fwrite( STDERR, "VRED_SECURE_LOGIN_UPDATES_BASE_URL is required.\n" );
	exit( 1 );
}

if ( '' === $icons_base_url ) {
	$icons_base_url = 'https://dev.viviendoenred.com/wordpress/plugins/updates/icons';
}

if ( '' === $homepage ) {
	$homepage = 'https://viviendoenred.com';
}

if ( '' === $requires ) {
	$requires = '6.6';
}

if ( '' === $tested ) {
	$tested = '7.0.3';
}

if ( '' === $requires_php ) {
	$requires_php = '8.1';
}

$manifest = array(
	'name'         => 'VRED Secure Login',
	'version'      => $header_version,
	'download_url' => $base_url . '/vred-secure-login-v' . rawurlencode( $header_version ) . '.zip',
	'homepage'     => $homepage,
	'requires'     => $requires,
	'tested'       => $tested,
	'requires_php' => $requires_php,
	'last_updated' => gmdate( 'Y-m-d H:i:s' ),
	'icons'        => array(
		'1x' => $icons_base_url . '/icon-128x128.png',
		'2x' => $icons_base_url . '/icon-256x256.png',
	),
	'sections'     => array(
		'description'  => 'Lightweight custom login URL and login attempt limiting for WordPress.',
		'installation' => 'Upload the plugin ZIP, activate VRED Secure Login, then configure login protection under Settings > General.',
		'changelog'    => $changelog,
	),
);

$json = json_encode( $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );

if ( ! is_string( $json ) ) {
	fwrite( STDERR, "Unable to encode manifest JSON.\n" );
	exit( 1 );
}

$json      .= "\n";
$output_dir = dirname( $output_path );

if ( ! is_dir( $output_dir ) && ! mkdir( $output_dir, 0777, true ) && ! is_dir( $output_dir ) ) {
	fwrite( STDERR, "Unable to create output directory.\n" );
	exit( 1 );
}

if ( false === file_put_contents( $output_path, $json ) ) {
	fwrite( STDERR, "Unable to write manifest file.\n" );
	exit( 1 );
}

fwrite( STDOUT, 'Generated manifest for version ' . $header_version . "\n" );
