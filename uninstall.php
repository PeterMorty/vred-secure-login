<?php
/**
 * VRED Secure Login uninstall cleanup.
 *
 * @package VRED_Secure_Login
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

$table = $wpdb->prefix . 'vred_secure_login_attempts';

$wpdb->query( "DROP TABLE IF EXISTS {$table}" );

delete_option( 'vred_secure_login_settings' );

// Remove state left by pre-release builds if present.
delete_option( 'vred_secure_login_flush_rewrite' );
delete_option( 'vred_secure_login_last_cleanup' );
