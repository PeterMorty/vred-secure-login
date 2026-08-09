<?php
/**
 * Plugin bootstrap and lifecycle.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Plugin {
	/** Install defaults and storage. */
	public static function activate(): void {
		if ( is_multisite() ) {
			wp_die( esc_html__( 'VRED Secure Login does not support WordPress Multisite.', 'vred-secure-login' ) );
		}

		if ( false === get_option( Settings::OPTION, false ) ) {
			add_option( Settings::OPTION, Settings::defaults(), '', true );
		}

		self::create_table();

		$settings = Settings::get();

		if ( ! self::custom_url_disabled() && ! empty( $settings['custom_url_enabled'] ) && '' !== (string) get_option( 'permalink_structure' ) ) {
			$router = new Login_Router( $settings );
			$router->register_rewrite_rule();
			flush_rewrite_rules( false );
		}
	}

	/** Restore native routing after deactivation while retaining plugin data. */
	public static function deactivate(): void {
		$settings = Settings::get();

		if ( empty( $settings['custom_url_enabled'] ) ) {
			return;
		}

		$router = new Login_Router( $settings );
		$router->unregister_rewrite_rule();
		flush_rewrite_rules( false );
	}

	/** Bootstrap plugin hooks. */
	public static function bootstrap(): void {
		if ( is_multisite() ) {
			return;
		}

		$settings = new Settings();
		$settings->register_hooks();

		add_action( 'init', array( self::class, 'load_textdomain' ), 0 );

		$config = Settings::get();

		if ( ! self::custom_url_disabled() && ! empty( $config['custom_url_enabled'] ) && '' !== (string) get_option( 'permalink_structure' ) ) {
			$router = new Login_Router( $config );
			$router->register_hooks();
		}

		if ( ! self::rate_limit_disabled() && ! empty( $config['rate_limit_enabled'] ) ) {
			$repository = new Attempt_Repository();
			$client_ip  = new Client_IP();
			$limiter    = new Rate_Limiter( $repository, $client_ip );
			$limiter->register_hooks();
		}
	}

	/** Load plugin translations. */
	public static function load_textdomain(): void {
		load_plugin_textdomain(
			'vred-secure-login',
			false,
			dirname( plugin_basename( VRED_SECURE_LOGIN_FILE ) ) . '/languages'
		);
	}

	/** Create the attempt table. */
	private static function create_table(): void {
		global $wpdb;

		$table   = Attempt_Repository::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			bucket_key char(64) NOT NULL,
			attempts smallint unsigned NOT NULL DEFAULT 0,
			window_expires bigint unsigned NOT NULL DEFAULT 0,
			blocked_until bigint unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (bucket_key),
			KEY window_expires (window_expires)
		) {$charset};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
	}

	/** Check emergency custom URL override. */
	private static function custom_url_disabled(): bool {
		return defined( 'VRED_SECURE_LOGIN_DISABLE_CUSTOM_URL' ) && VRED_SECURE_LOGIN_DISABLE_CUSTOM_URL;
	}

	/** Check emergency rate limit override. */
	private static function rate_limit_disabled(): bool {
		return defined( 'VRED_SECURE_LOGIN_DISABLE_RATE_LIMIT' ) && VRED_SECURE_LOGIN_DISABLE_RATE_LIMIT;
	}
}
