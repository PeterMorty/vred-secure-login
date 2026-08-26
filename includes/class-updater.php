<?php
/**
 * Private plugin updater.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Updater {
	private const CACHE_KEY = 'vred_secure_login_remote_plugin_info';
	private const FAILURE_CACHE_KEY = 'vred_secure_login_remote_plugin_info_failure';
	private const FAILURE_CACHE_SECONDS = 300;

	/** Register update hooks. */
	public static function boot(): void {
		add_filter( 'update_plugins_dev.viviendoenred.com', array( self::class, 'filter_plugin_update' ), 10, 4 );
		add_filter( 'pre_set_site_transient_update_plugins', array( self::class, 'filter_update_transient' ) );
		add_filter( 'site_transient_update_plugins', array( self::class, 'filter_update_transient' ) );
		add_filter( 'plugins_api', array( self::class, 'filter_plugin_info' ), 20, 3 );
		add_action( 'upgrader_process_complete', array( self::class, 'after_plugin_update' ), 10, 2 );
	}

	/** Provide updates through the Update URI hostname filter. */
	public static function filter_plugin_update( mixed $update, array $plugin_data, string $plugin_file, array $locales ): mixed {
		unset( $locales );

		if ( VRED_SECURE_LOGIN_BASENAME !== $plugin_file ) {
			return $update;
		}

		return self::get_update_payload( $plugin_data );
	}

	/** Populate the standard WordPress update transient. */
	public static function filter_update_transient( mixed $transient ): mixed {
		if ( ! is_object( $transient ) || empty( $transient->checked ) || ! is_array( $transient->checked ) ) {
			return $transient;
		}

		if ( ! isset( $transient->checked[ VRED_SECURE_LOGIN_BASENAME ] ) ) {
			return $transient;
		}

		$plugin_data = get_plugin_data( VRED_SECURE_LOGIN_FILE, false, false );
		$payload     = self::get_update_payload( $plugin_data );

		if ( ! empty( $payload ) ) {
			if ( ! isset( $transient->response ) || ! is_array( $transient->response ) ) {
				$transient->response = array();
			}

			$transient->response[ VRED_SECURE_LOGIN_BASENAME ] = (object) $payload;
		} else {
			if ( isset( $transient->response[ VRED_SECURE_LOGIN_BASENAME ] ) ) {
				unset( $transient->response[ VRED_SECURE_LOGIN_BASENAME ] );
			}

			if ( ! isset( $transient->no_update ) || ! is_array( $transient->no_update ) ) {
				$transient->no_update = array();
			}

			$transient->no_update[ VRED_SECURE_LOGIN_BASENAME ] = (object) array(
				'id'            => VRED_SECURE_LOGIN_UPDATE_URL,
				'slug'          => VRED_SECURE_LOGIN_SLUG,
				'plugin'        => VRED_SECURE_LOGIN_BASENAME,
				'new_version'   => VRED_SECURE_LOGIN_VERSION,
				'url'           => 'https://viviendoenred.com',
				'package'       => '',
				'icons'         => self::get_plugin_icons(),
				'banners'       => array(),
				'banners_rtl'   => array(),
				'tested'        => '',
				'requires_php'  => '',
				'compatibility' => new \stdClass(),
			);
		}

		return $transient;
	}

	/** Provide the plugin information modal. */
	public static function filter_plugin_info( mixed $result, string $action, mixed $args ): mixed {
		if ( 'plugin_information' !== $action || empty( $args->slug ) || VRED_SECURE_LOGIN_SLUG !== $args->slug ) {
			return $result;
		}

		$plugin_info = self::get_remote_plugin_info();

		if ( empty( $plugin_info['version'] ) ) {
			return $result;
		}

		$sections = ! empty( $plugin_info['sections'] ) && is_array( $plugin_info['sections'] ) ? $plugin_info['sections'] : array();

		return (object) array(
			'name'          => ! empty( $plugin_info['name'] ) ? $plugin_info['name'] : 'VRED Secure Login',
			'slug'          => VRED_SECURE_LOGIN_SLUG,
			'version'       => $plugin_info['version'],
			'author'        => '<a href="https://viviendoenred.com">VRED</a>',
			'homepage'      => ! empty( $plugin_info['homepage'] ) ? $plugin_info['homepage'] : 'https://viviendoenred.com',
			'requires'      => ! empty( $plugin_info['requires'] ) ? $plugin_info['requires'] : '',
			'tested'        => ! empty( $plugin_info['tested'] ) ? $plugin_info['tested'] : '',
			'requires_php'  => ! empty( $plugin_info['requires_php'] ) ? $plugin_info['requires_php'] : '',
			'last_updated'  => ! empty( $plugin_info['last_updated'] ) ? $plugin_info['last_updated'] : '',
			'download_link' => ! empty( $plugin_info['download_url'] ) ? $plugin_info['download_url'] : '',
			'sections'      => array(
				'description'  => ! empty( $sections['description'] ) ? $sections['description'] : '',
				'installation' => ! empty( $sections['installation'] ) ? $sections['installation'] : '',
				'changelog'    => ! empty( $sections['changelog'] ) ? $sections['changelog'] : '',
			),
			'banners'       => ! empty( $plugin_info['banners'] ) && is_array( $plugin_info['banners'] ) ? $plugin_info['banners'] : array(),
			'icons'         => self::get_plugin_icons( $plugin_info ),
		);
	}

	/** Clear updater caches after a plugin update. */
	public static function after_plugin_update( mixed $upgrader_object, array $options ): void {
		unset( $upgrader_object );

		if ( empty( $options['action'] ) || 'update' !== $options['action'] || empty( $options['type'] ) || 'plugin' !== $options['type'] ) {
			return;
		}

		$updated_plugins = array();

		if ( ! empty( $options['plugin'] ) && is_string( $options['plugin'] ) ) {
			$updated_plugins[] = $options['plugin'];
		}

		if ( ! empty( $options['plugins'] ) && is_array( $options['plugins'] ) ) {
			$updated_plugins = array_merge( $updated_plugins, $options['plugins'] );
		}

		if ( ! in_array( VRED_SECURE_LOGIN_BASENAME, $updated_plugins, true ) ) {
			return;
		}

		delete_site_transient( self::CACHE_KEY );
		delete_site_transient( self::FAILURE_CACHE_KEY );
		delete_site_transient( 'update_plugins' );
	}

	/** Build the WordPress update payload when a newer version exists. */
	private static function get_update_payload( array $plugin_data ): array {
		$plugin_info       = self::get_remote_plugin_info();
		$installed_version = ! empty( $plugin_data['Version'] ) ? (string) $plugin_data['Version'] : VRED_SECURE_LOGIN_VERSION;

		if ( empty( $plugin_info['version'] ) || version_compare( $installed_version, $plugin_info['version'], '>=' ) ) {
			return array();
		}

		$package_url = ! empty( $plugin_info['download_url'] ) ? (string) $plugin_info['download_url'] : '';

		if ( '' === $package_url ) {
			return array();
		}

		return array(
			'id'            => ! empty( $plugin_data['UpdateURI'] ) ? $plugin_data['UpdateURI'] : VRED_SECURE_LOGIN_UPDATE_URL,
			'slug'          => VRED_SECURE_LOGIN_SLUG,
			'plugin'        => VRED_SECURE_LOGIN_BASENAME,
			'new_version'   => $plugin_info['version'],
			'url'           => ! empty( $plugin_info['homepage'] ) ? $plugin_info['homepage'] : 'https://viviendoenred.com',
			'package'       => $package_url,
			'tested'        => ! empty( $plugin_info['tested'] ) ? $plugin_info['tested'] : '',
			'requires'      => ! empty( $plugin_info['requires'] ) ? $plugin_info['requires'] : '',
			'requires_php'  => ! empty( $plugin_info['requires_php'] ) ? $plugin_info['requires_php'] : '',
			'autoupdate'    => false,
			'icons'         => self::get_plugin_icons( $plugin_info ),
			'banners'       => ! empty( $plugin_info['banners'] ) && is_array( $plugin_info['banners'] ) ? $plugin_info['banners'] : array(),
			'banners_rtl'   => ! empty( $plugin_info['banners_rtl'] ) && is_array( $plugin_info['banners_rtl'] ) ? $plugin_info['banners_rtl'] : array(),
			'translations'  => array(),
			'compatibility' => new \stdClass(),
		);
	}

	/** Get and cache the remote update manifest. */
	private static function get_remote_plugin_info(): array {
		static $plugin_info = null;

		if ( null !== $plugin_info ) {
			return $plugin_info;
		}

		$cached = get_site_transient( self::CACHE_KEY );

		if ( is_array( $cached ) ) {
			$cached = self::sanitize_remote_plugin_info( $cached );
		}

		if ( ! empty( $cached['version'] ) && ! empty( $cached['download_url'] ) ) {
			$plugin_info = $cached;

			return $plugin_info;
		}

		if ( false !== get_site_transient( self::FAILURE_CACHE_KEY ) ) {
			$plugin_info = array();

			return $plugin_info;
		}

		$update_url = self::validate_remote_url( VRED_SECURE_LOGIN_UPDATE_URL );

		if ( '' === $update_url ) {
			$plugin_info = self::cache_remote_failure();

			return $plugin_info;
		}

		$response = wp_remote_get(
			$update_url,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'headers'     => array(
					'Accept'        => 'application/json',
					'Cache-Control' => 'no-cache',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			$plugin_info = self::cache_remote_failure();

			return $plugin_info;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = wp_remote_retrieve_body( $response );
		$data = json_decode( $body, true );

		if ( 200 !== $code || ! is_array( $data ) ) {
			$plugin_info = self::cache_remote_failure();

			return $plugin_info;
		}

		$plugin_info = self::sanitize_remote_plugin_info( $data );

		if ( empty( $plugin_info['version'] ) || empty( $plugin_info['download_url'] ) ) {
			$plugin_info = self::cache_remote_failure();

			return $plugin_info;
		}

		delete_site_transient( self::FAILURE_CACHE_KEY );
		set_site_transient( self::CACHE_KEY, $plugin_info, HOUR_IN_SECONDS );

		return $plugin_info;
	}

	/** Cache a short-lived updater failure to avoid repeated blocking requests. */
	private static function cache_remote_failure(): array {
		set_site_transient( self::FAILURE_CACHE_KEY, 1, self::FAILURE_CACHE_SECONDS );

		return array();
	}

	/** Sanitize the remote manifest before using it. */
	private static function sanitize_remote_plugin_info( array $data ): array {
		$version = ! empty( $data['version'] ) ? sanitize_text_field( (string) $data['version'] ) : '';

		if ( '' === $version || strlen( $version ) > 64 || ! preg_match( '/^[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.-]+)?$/', $version ) ) {
			return array();
		}

		$sections    = ! empty( $data['sections'] ) && is_array( $data['sections'] ) ? $data['sections'] : array();
		$package_url = ! empty( $data['download_url'] ) ? (string) $data['download_url'] : ( ! empty( $data['package'] ) ? (string) $data['package'] : '' );

		return array(
			'name'          => ! empty( $data['name'] ) ? sanitize_text_field( (string) $data['name'] ) : '',
			'version'       => $version,
			'homepage'      => ! empty( $data['homepage'] ) ? self::validate_remote_url( (string) $data['homepage'] ) : '',
			'requires'      => ! empty( $data['requires'] ) ? sanitize_text_field( (string) $data['requires'] ) : '',
			'tested'        => ! empty( $data['tested'] ) ? sanitize_text_field( (string) $data['tested'] ) : '',
			'requires_php'  => ! empty( $data['requires_php'] ) ? sanitize_text_field( (string) $data['requires_php'] ) : '',
			'last_updated'  => ! empty( $data['last_updated'] ) ? sanitize_text_field( (string) $data['last_updated'] ) : '',
			'sections'      => array(
				'description'  => ! empty( $sections['description'] ) ? wp_kses_post( (string) $sections['description'] ) : '',
				'installation' => ! empty( $sections['installation'] ) ? wp_kses_post( (string) $sections['installation'] ) : '',
				'changelog'    => ! empty( $sections['changelog'] ) ? wp_kses_post( (string) $sections['changelog'] ) : '',
			),
			'icons'         => self::sanitize_remote_assets( $data['icons'] ?? array(), array( '1x', '2x', 'svg', 'default' ) ),
			'banners'       => self::sanitize_remote_assets( $data['banners'] ?? array(), array( 'low', 'high' ) ),
			'banners_rtl'   => self::sanitize_remote_assets( $data['banners_rtl'] ?? array(), array( 'low', 'high' ) ),
			'download_url'  => self::validate_remote_url( $package_url ),
		);
	}

	/** Sanitize remote icon and banner URLs. */
	private static function sanitize_remote_assets( mixed $assets, array $allowed_keys ): array {
		if ( ! is_array( $assets ) ) {
			return array();
		}

		$sanitized = array();

		foreach ( $allowed_keys as $key ) {
			if ( empty( $assets[ $key ] ) ) {
				continue;
			}

			$url = self::validate_remote_url( (string) $assets[ $key ] );

			if ( '' !== $url ) {
				$sanitized[ $key ] = $url;
			}
		}

		return $sanitized;
	}

	/** Return remote plugin icons when present. */
	private static function get_plugin_icons( array $plugin_info = array() ): array {
		return ! empty( $plugin_info['icons'] ) && is_array( $plugin_info['icons'] ) ? $plugin_info['icons'] : array();
	}

	/** Allow only trusted HTTPS update hosts. */
	private static function validate_remote_url( string $url ): string {
		$url = trim( $url );

		if ( '' === $url || ! wp_http_validate_url( $url ) ) {
			return '';
		}

		$parts = wp_parse_url( $url );

		if (
			! is_array( $parts )
			|| empty( $parts['scheme'] )
			|| 'https' !== strtolower( (string) $parts['scheme'] )
			|| empty( $parts['host'] )
			|| isset( $parts['user'] )
			|| isset( $parts['pass'] )
			|| ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] )
		) {
			return '';
		}

		$host          = strtolower( rtrim( (string) $parts['host'], '.' ) );
		$allowed_hosts = apply_filters(
			'vred_secure_login_allowed_remote_hosts',
			array(
				'dev.viviendoenred.com',
				'viviendoenred.com',
				'www.viviendoenred.com',
			)
		);

		if ( ! is_array( $allowed_hosts ) ) {
			return '';
		}

		$allowed_hosts = array_values(
			array_unique(
				array_filter(
					array_map(
						static function ( mixed $allowed_host ): string {
							$allowed_host = strtolower( rtrim( trim( (string) $allowed_host ), '.' ) );

							return preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/', $allowed_host ) ? $allowed_host : '';
						},
						$allowed_hosts
					)
				)
			)
		);

		return in_array( $host, $allowed_hosts, true ) ? esc_url_raw( $url, array( 'https' ) ) : '';
	}
}
