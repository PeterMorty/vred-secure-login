<?php
/**
 * Custom login URL routing.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

use WP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Login_Router {
	private array $settings;
	private bool $serving_custom_login = false;

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	/** Register routing and URL hooks. */
	public function register_hooks(): void {
		$this->prepare_login_context();

		add_action( 'init', array( $this, 'block_direct_access' ), 2 );
		add_action( 'parse_request', array( $this, 'handle_custom_login_request' ), 0 );
		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 2 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ) );
		add_filter( 'recovery_mode_begin_url', array( $this, 'filter_recovery_mode_begin_url' ) );
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	/** Serve the native login controller on the custom route. */
	public function handle_custom_login_request( WP $wp ): void {
		if ( trim( $wp->request, '/' ) !== $this->settings['login_slug'] && ! $this->is_custom_login_request() ) {
			return;
		}

		$this->serving_custom_login = true;

		global $pagenow;
		$pagenow = 'wp-login.php';

		require ABSPATH . 'wp-login.php';
		exit;
	}

	/** Block physical login, disclosure aliases and unauthenticated admin navigation. */
	public function block_direct_access(): void {
		if ( $this->skip_access_blocking() ) {
			return;
		}

		if ( $this->is_disclosure_alias_request() ) {
			$this->send_404();
		}

		if ( $this->is_physical_login_request() ) {
			$query_action   = isset( $_GET['action'] ) && is_string( $_GET['action'] ) ? wp_unslash( $_GET['action'] ) : '';
			$request_action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? wp_unslash( $_REQUEST['action'] ) : '';

			if ( 'postpass' === $query_action && 'postpass' === $request_action ) {
				return;
			}

			if ( 'entered_recovery_mode' === $query_action && 'entered_recovery_mode' === $request_action && wp_is_recovery_mode() ) {
				return;
			}

			$this->send_404();
		}

		if ( is_admin() && ! is_user_logged_in() && ! $this->is_public_admin_endpoint() ) {
			$this->send_404();
		}
	}

	/** Replace direct login URLs generated through site_url(). */
	public function filter_site_url( string $url, string $path ): string {
		if ( ! $this->is_login_path( $path ) || $this->is_postpass_path( $path ) ) {
			return $url;
		}

		return $this->customize_login_url( $url );
	}

	/** Replace raw login redirect targets used by the native login controller. */
	public function filter_redirect( string $location ): string {
		if ( ! $this->serving_custom_login || $this->is_postpass_path( $location ) ) {
			return $location;
		}

		if ( $this->is_relative_login_url( $location ) || $this->is_absolute_login_url( $location ) ) {
			return $this->customize_login_url( $location );
		}

		return $location;
	}

	/** Keep the initial Recovery Mode link on the physical login controller. */
	public function filter_recovery_mode_begin_url( string $url ): string {
		return $this->physicalize_login_url( $url );
	}

	/** Build the public custom login URL. */
	private function login_url(): string {
		return home_url( '/' . $this->settings['login_slug'] . '/' );
	}

	/** Set the native login context before locale, themes and init run. */
	private function prepare_login_context(): void {
		if ( ! $this->is_custom_login_request() ) {
			return;
		}

		global $pagenow;
		$pagenow = 'wp-login.php';

		$script_name = wp_parse_url( $this->login_url(), PHP_URL_PATH );

		if ( is_string( $script_name ) && '' !== $script_name ) {
			$_SERVER['SCRIPT_NAME'] = $script_name;
		}
	}

	/** Convert a physical login URL while preserving query and fragment. */
	private function customize_login_url( string $url ): string {
		$parts    = $this->parse_login_url( $url );
		$query    = is_array( $parts ) && isset( $parts['query'] ) ? '?' . $parts['query'] : '';
		$fragment = is_array( $parts ) && isset( $parts['fragment'] ) ? '#' . $parts['fragment'] : '';
		$custom   = $this->login_url();
		$scheme   = is_array( $parts ) ? ( $parts['scheme'] ?? '' ) : '';

		if ( 'http' === $scheme || 'https' === $scheme ) {
			$custom = set_url_scheme( $custom, $scheme );
		}

		return $custom . $query . $fragment;
	}

	/** Restore a physical login URL while preserving query and fragment. */
	private function physicalize_login_url( string $url ): string {
		$parts    = wp_parse_url( $url );
		$query    = is_array( $parts ) && isset( $parts['query'] ) ? '?' . $parts['query'] : '';
		$fragment = is_array( $parts ) && isset( $parts['fragment'] ) ? '#' . $parts['fragment'] : '';
		$scheme   = is_array( $parts ) ? ( $parts['scheme'] ?? '' ) : '';
		$site_url = (string) get_option( 'siteurl' );

		if ( 'http' === $scheme || 'https' === $scheme ) {
			$site_url = set_url_scheme( $site_url, $scheme );
		}

		return trailingslashit( $site_url ) . 'wp-login.php' . $query . $fragment;
	}

	/** Parse absolute or relative login URLs. */
	private function parse_login_url( string $url ): array|false {
		if ( str_starts_with( $url, 'wp-login.php' ) || str_starts_with( $url, '/wp-login.php' ) ) {
			return wp_parse_url( ltrim( $url, '/' ) );
		}

		return wp_parse_url( $url );
	}

	/** Check direct site_url() login paths. */
	private function is_login_path( string $path ): bool {
		$path = ltrim( $path, '/' );

		return 'wp-login.php' === $path || str_starts_with( $path, 'wp-login.php?' );
	}

	/** Keep the protected-post endpoint on the physical login script. */
	private function is_postpass_path( string $value ): bool {
		$query = wp_parse_url( $value, PHP_URL_QUERY );

		if ( ! is_string( $query ) || '' === $query ) {
			return false;
		}

		parse_str( $query, $args );

		return isset( $args['action'] ) && 'postpass' === $args['action'];
	}

	/** Detect raw relative login redirects. */
	private function is_relative_login_url( string $location ): bool {
		$relative = ltrim( $location, '/' );

		return 'wp-login.php' === $relative || str_starts_with( $relative, 'wp-login.php?' );
	}

	/** Detect absolute physical login redirects for the current site. */
	private function is_absolute_login_url( string $location ): bool {
		$parts = wp_parse_url( $location );

		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['path'] ) ) {
			return false;
		}

		$site_parts = wp_parse_url( (string) get_option( 'siteurl' ) );

		if ( ! is_array( $site_parts ) || empty( $site_parts['host'] ) || 0 !== strcasecmp( $parts['host'], $site_parts['host'] ) ) {
			return false;
		}

		$site_path  = isset( $site_parts['path'] ) ? untrailingslashit( $site_parts['path'] ) : '';
		$login_path = $site_path . '/wp-login.php';

		return untrailingslashit( $parts['path'] ) === $login_path;
	}

	/** Check the exact public custom login request. */
	private function is_custom_login_request(): bool {
		return $this->current_request_path() === $this->settings['login_slug'];
	}

	/** Get the request path relative to the site's public home URL. */
	private function current_request_path(): string {
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '';
		$path        = wp_parse_url( $request_uri, PHP_URL_PATH );

		if ( ! is_string( $path ) ) {
			return '';
		}

		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? '/' . trim( $home_path, '/' ) : '';

		if ( '/' !== $home_path && '' !== $home_path ) {
			if ( $path === $home_path ) {
				return '';
			}

			if ( ! str_starts_with( $path, $home_path . '/' ) ) {
				return trim( $path, '/' );
			}

			$path = substr( $path, strlen( $home_path ) );
		}

		return trim( $path, '/' );
	}

	/** Check whether WordPress is handling the physical login script. */
	private function is_physical_login_request(): bool {
		global $pagenow;

		return 'wp-login.php' === $pagenow && ! $this->is_custom_login_request();
	}

	/** Block public core aliases that disclose the custom login URL. */
	private function is_disclosure_alias_request(): bool {
		global $pagenow;

		if ( 'wp-signup.php' === $pagenow ) {
			return true;
		}

		return 'wp-register.php' === $this->current_request_path();
	}

	/** Keep public WordPress admin endpoints available. */
	private function is_public_admin_endpoint(): bool {
		if ( wp_doing_ajax() ) {
			return true;
		}

		global $pagenow;

		return 'admin-post.php' === $pagenow;
	}

	/** Skip blocking during installation, CLI and cron contexts. */
	private function skip_access_blocking(): bool {
		return wp_installing()
			|| ( defined( 'WP_CLI' ) && WP_CLI )
			|| wp_doing_cron();
	}

	/** Send an empty 404 response. */
	private function send_404(): void {
		status_header( 404 );
		nocache_headers();
		exit;
	}
}
