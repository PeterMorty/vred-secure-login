<?php
/**
 * Plugin Name: VRED Secure Login
 * Description: Lightweight custom login URL and login attempt limiting for WordPress.
 * Version: 1.0.0
 * Requires at least: 6.6
 * Requires PHP: 8.1
 * Author: VRED
 * Author URI: https://viviendoenred.com
 * Text Domain: vred-secure-login
 * Domain Path: /languages
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'VRED_SECURE_LOGIN_FILE', __FILE__ );
define( 'VRED_SECURE_LOGIN_PATH', plugin_dir_path( __FILE__ ) );

require_once VRED_SECURE_LOGIN_PATH . 'includes/class-settings.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-client-ip.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-attempt-repository.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-rate-limiter.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-login-router.php';
require_once VRED_SECURE_LOGIN_PATH . 'includes/class-plugin.php';

register_activation_hook( VRED_SECURE_LOGIN_FILE, array( 'VRED\\SecureLogin\\Plugin', 'activate' ) );
register_deactivation_hook( VRED_SECURE_LOGIN_FILE, array( 'VRED\\SecureLogin\\Plugin', 'deactivate' ) );

add_action( 'plugins_loaded', array( 'VRED\\SecureLogin\\Plugin', 'bootstrap' ) );
