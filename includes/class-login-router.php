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
	private string $rewrite_rule;
	private bool $serving_custom_login = false;

	public function __construct( array $settings ) {
		$this->settings     = $settings;
		$this->rewrite_rule = '^' . preg_quote( $settings['login_slug'], '#' ) . '/?$';
	}

	/** Register routing and URL hooks. */
	public function register_hooks(): void {
		add_action( 'init', array( $this, 'register_rewrite_rule' ), 1 );
		add_action( 'init', array( $this, 'block_direct_access' ), 2 );
		add_action( 'parse_request', array( $this, 'handle_custom_login_request' ), 0 );
		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 2 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ) );
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	/** Register the private top-level route. */
	public function register_rewrite_rule(): void {
		add_rewrite_rule( $this->rewrite_rule, 'index.php', 'top' );
	}

	/** Remove the private route from the current rewrite registry. */
	public function unregister_rewrite_rule(): void {
		global $wp_rewrite;

		if ( isset( $wp_rewrite->extra_rules_top ) ) {
			unset( $wp_rewrite->extra_rules_top[ $this->rewrite_rule ] );
		}
	}

	/** Serve the native login controller on the custom route. */
	public function handle_custom_login_request( WP $wp ): void {
		if ( $wp->matched_rule !== $this->rewrite_rule && trim( $wp->request, '/' ) !== $this->settings['login_slug'] ) {
			return;
		}

		$this->serving_custom_login = true;

		global $pagenow;
		$pagenow = 'wp-login.php';

		require ABSPATH . 'wp-login.php';
		exit;
	}

	/** Block the physical login and unauthenticated admin navigation. */
	public function block_direct_access(): void {
		if ( $this->skip_access_blocking() ) {
			return;
		}

		if ( $this->is_physical_login_request() ) {
			$query_action   = isset( $_GET['action'] ) && is_string( $_GET['action'] ) ? wp_unslash( $_GET['action'] ) : '';
			$request_action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? wp_unslash( $_REQUEST['action'] ) : '';

			if ( 'postpass' !== $query_action || 'postpass' !== $request_action ) {
				$this->send_404();
			}

			return;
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

	/** Build the public custom login URL. */
	private function login_url(): string {
		return home_url( '/' . $this->settings['login_slug'] . '/' );
	}

	/** Convert a physical login URL while preserving query and fragment. */
	private function customize_login_url( string $url ): string {
		$query    = '';
		$fragment = '';

		if ( str_starts_with( $url, 'wp-login.php' ) || str_starts_with( $url, '/wp-login.php' ) ) {
			$parts = wp_parse_url( ltrim( $url, '/' ) );
		} else {
			$parts = wp_parse_url( $url );
		}

		if ( is_array( $parts ) ) {
			$query    = isset( $parts['query'] ) ? '?' . $parts['query'] : '';
			$fragment = isset( $parts['fragment'] ) ? '#' . $parts['fragment'] : '';
		}

		$custom = $this->login_url();
		$scheme = is_array( $parts ) ? ( $parts['scheme'] ?? '' ) : '';

		if ( 'http' === $scheme || 'https' === $scheme ) {
			$custom = set_url_scheme( $custom, $scheme );
		}

		return $custom . $query . $fragment;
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

	/** Check whether WordPress is handling the physical login script. */
	private function is_physical_login_request(): bool {
		global $pagenow;

		return 'wp-login.php' === $pagenow;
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
