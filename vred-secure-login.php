<?php
/**
 * Plugin Name: VRED Secure Login
 * Plugin URI: https://viviendoenred.com
 * Description: Lightweight custom login URL and access attempt limiting for WordPress.
 * Version: 1.1.0
 * Requires at least: 6.6
 * Requires PHP: 8.1
 * Author: VRED
 * Author URI: https://viviendoenred.com
 * Text Domain: vred-secure-login
 * Domain Path: /languages
 * Update URI: https://dev.viviendoenred.com/wordpress/plugins/vred-secure-login/updates/
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'VRED_SECURE_LOGIN_VERSION', '1.1.0' );
define( 'VRED_SECURE_LOGIN_FILE', __FILE__ );
define( 'VRED_SECURE_LOGIN_BASENAME', plugin_basename( __FILE__ ) );
define( 'VRED_SECURE_LOGIN_PATH', plugin_dir_path( __FILE__ ) );
define( 'VRED_SECURE_LOGIN_SLUG', 'vred-secure-login' );
define( 'VRED_SECURE_LOGIN_UPDATE_URL', 'https://dev.viviendoenred.com/wordpress/plugins/vred-secure-login/updates/vred-secure-login.json' );
define( 'VRED_SECURE_LOGIN_PRIVATE_UPDATER', true );

require_once VRED_SECURE_LOGIN_PATH . 'includes/class-settings.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-client-ip.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-attempt-repository.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-rate-limiter.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-login-router.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-updater.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-plugin.php';

register_activation_hook( VRED_SECURE_LOGIN_FILE, array( 'VRED\\SecureLogin\\Plugin', 'activate' ) );

if ( VRED_SECURE_LOGIN_PRIVATE_UPDATER ) {
	VRED\SecureLogin\Updater::boot();
}

VRED\SecureLogin\Plugin::bootstrap();
