<?php
/**
 * Login attempt limiter.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

use WP_Error;
use WP_User;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Rate_Limiter {
	private const ALLOWED_ATTEMPTS = 5;
	private const GLOBAL_IP_ATTEMPTS = 25;
	private const WINDOW_MINUTES = 15;
	private const LOCKOUT_MINUTES = 30;

	private Attempt_Repository $repository;
	private Client_IP $client_ip;
	private string $ip = '';
	private string $identifier = '';
	private bool $blocked = false;

	public function __construct( Attempt_Repository $repository, Client_IP $client_ip ) {
		$this->repository = $repository;
		$this->client_ip  = $client_ip;
	}

	/** Register authentication hooks. */
	public function register_hooks(): void {
		add_filter( 'authenticate', array( $this, 'capture_credentials' ), 1, 3 );
		add_filter( 'wp_authenticate_user', array( $this, 'block_known_user' ), 5, 2 );
		add_filter( 'authenticate', array( $this, 'handle_authentication_result' ), 100, 3 );
	}

	/** Capture the normalized request identity. */
	public function capture_credentials( mixed $user, string $username, string $password ): mixed {
		$this->ip         = $this->client_ip->get();
		$this->identifier = $this->normalize_identifier( $username );
		$this->blocked    = '' !== $this->ip && $this->is_request_blocked();

		return $user;
	}

	/** Block known users before WordPress performs the password hash check. */
	public function block_known_user( mixed $user, string $password ): mixed {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}

		return $this->blocked ? $this->lock_error() : $user;
	}

	/** Record final authentication failures and enforce active blocks. */
	public function handle_authentication_result( mixed $user, string $username, string $password ): mixed {
		if ( '' === $this->ip ) {
			$this->ip = $this->client_ip->get();
		}

		if ( '' === $this->identifier ) {
			$this->identifier = $this->normalize_identifier( $username );
		}

		if ( '' === $this->ip ) {
			return $user;
		}

		if ( $this->blocked ) {
			return $this->lock_error();
		}

		if ( $user instanceof WP_User ) {
			$this->clear_account_buckets( $user );

			return $user;
		}

		if ( ! $user instanceof WP_Error ) {
			return $user;
		}

		$failure_codes = array(
			'invalid_username',
			'invalid_email',
			'incorrect_password',
			'authentication_failed',
		);

		if ( ! array_intersect( $user->get_error_codes(), $failure_codes ) ) {
			return $user;
		}

		$now     = time();
		$window  = self::WINDOW_MINUTES * MINUTE_IN_SECONDS;
		$lockout = self::LOCKOUT_MINUTES * MINUTE_IN_SECONDS;
		$buckets = array( $this->ip_bucket() );

		if ( '' !== $this->identifier ) {
			$buckets[] = $this->combined_bucket();
			$this->repository->register_failure( $this->combined_bucket(), self::ALLOWED_ATTEMPTS, $window, $lockout, $now );
		}

		$this->repository->register_failure( $this->ip_bucket(), self::GLOBAL_IP_ATTEMPTS, $window, $lockout, $now );
		$this->repository->maybe_cleanup( $now );

		return $this->repository->any_blocked( $buckets, $now ) ? $this->lock_error() : $user;
	}

	/** Clear account-specific counters after successful authentication. */
	private function clear_account_buckets( WP_User $user ): void {
		$identifiers = array_unique(
			array_filter(
				array(
					$this->identifier,
					$this->normalize_identifier( $user->user_login ),
					$this->normalize_identifier( $user->user_email ),
				)
			)
		);

		$buckets = array();

		foreach ( $identifiers as $identifier ) {
			$buckets[] = $this->bucket_key( 'account', $this->ip . "\n" . $identifier );
		}

		$this->repository->delete_many( $buckets );
	}

	/** Check both active counters. */
	private function is_request_blocked(): bool {
		$buckets = array( $this->ip_bucket() );

		if ( '' !== $this->identifier ) {
			$buckets[] = $this->combined_bucket();
		}

		return $this->repository->any_blocked( $buckets, time() );
	}

	/** Build the global IP bucket. */
	private function ip_bucket(): string {
		return $this->bucket_key( 'ip', $this->ip );
	}

	/** Build the IP plus identifier bucket. */
	private function combined_bucket(): string {
		return $this->bucket_key( 'account', $this->ip . "\n" . $this->identifier );
	}

	/** Create a site-specific HMAC key without storing raw identities. */
	private function bucket_key( string $type, string $value ): string {
		$data = get_current_blog_id() . "\n" . $type . "\n" . $value;

		return hash_hmac( 'sha256', $data, wp_salt( 'auth' ) );
	}

	/** Normalize the submitted username or email. */
	private function normalize_identifier( string $identifier ): string {
		return strtolower( trim( $identifier ) );
	}

	/** Return a generic non-enumerating lockout error. */
	private function lock_error(): WP_Error {
		return new WP_Error(
			'vred_secure_login_locked',
			__( '<strong>Error:</strong> Too many login attempts. Please try again later.', 'vred-secure-login' )
		);
	}
}
