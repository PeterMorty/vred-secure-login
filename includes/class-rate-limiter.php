<?php
/**
 * Access attempt limiter.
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
	private const RESET_ALLOWED_REQUESTS = 3;
	private const RESET_GLOBAL_IP_REQUESTS = 10;
	private const WINDOW_MINUTES = 15;
	private const LOCKOUT_MINUTES = 30;

	private Attempt_Repository $repository;
	private Client_IP $client_ip;
	private string $ip = '';
	private string $identifier = '';
	private bool $global_blocked = false;
	private array $resolved_account_buckets = array();

	public function __construct( Attempt_Repository $repository, Client_IP $client_ip ) {
		$this->repository = $repository;
		$this->client_ip  = $client_ip;
	}

	/** Register authentication and password recovery hooks. */
	public function register_hooks(): void {
		add_filter( 'authenticate', array( $this, 'capture_credentials' ), 1, 3 );
		add_filter( 'wp_authenticate_user', array( $this, 'block_known_user' ), 5, 2 );
		add_filter( 'authenticate', array( $this, 'handle_authentication_result' ), 100, 3 );
		add_filter( 'lostpassword_errors', array( $this, 'limit_password_reset_requests' ), 100, 2 );
	}

	/** Capture the request identity and current global IP state. */
	public function capture_credentials( mixed $user, string $username, string $password ): mixed {
		$this->ip                       = $this->client_ip->get();
		$this->identifier               = $this->normalize_identifier( $username );
		$this->resolved_account_buckets = array();
		$this->global_blocked           = '' !== $this->ip && $this->repository->any_blocked( array( $this->ip_bucket() ), time() );

		return $user;
	}

	/** Block known users before WordPress performs the password hash check. */
	public function block_known_user( mixed $user, string $password ): mixed {
		if ( ! $user instanceof WP_User || '' === $this->ip ) {
			return $user;
		}

		$bucket = $this->account_bucket( $user->ID );

		if ( ! in_array( $bucket, $this->resolved_account_buckets, true ) ) {
			$this->resolved_account_buckets[] = $bucket;
		}

		if ( $this->global_blocked || $this->repository->any_blocked( array( $bucket ), time() ) ) {
			return $this->lock_error();
		}

		return $user;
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

		$now = time();

		if ( $user instanceof WP_User ) {
			return $this->handle_success( $user, $now );
		}

		if ( $this->global_blocked ) {
			return $this->lock_error();
		}

		if ( ! $user instanceof WP_Error || ! $this->is_counted_failure( $user ) ) {
			return $user;
		}

		$window  = self::WINDOW_MINUTES * MINUTE_IN_SECONDS;
		$lockout = self::LOCKOUT_MINUTES * MINUTE_IN_SECONDS;
		$buckets = array_values( array_unique( $this->resolved_account_buckets ) );

		if ( empty( $buckets ) && '' !== $this->identifier ) {
			$buckets[] = $this->unknown_account_bucket();
		}

		if ( ! empty( $buckets ) && $this->repository->any_blocked( $buckets, $now ) ) {
			return $this->lock_error();
		}

		foreach ( $buckets as $bucket ) {
			$this->repository->register_failure( $bucket, self::ALLOWED_ATTEMPTS, $window, $lockout, $now );
		}

		$ip_bucket = $this->ip_bucket();
		$this->repository->register_failure( $ip_bucket, self::GLOBAL_IP_ATTEMPTS, $window, $lockout, $now );
		$this->repository->maybe_cleanup( $now );

		$buckets[] = $ip_bucket;

		return $this->repository->any_blocked( $buckets, $now ) ? $this->lock_error() : $user;
	}

	/** Limit valid password reset requests before WordPress creates a reset key or sends email. */
	public function limit_password_reset_requests( WP_Error $errors, mixed $user_data ): WP_Error {
		if ( $errors->has_errors() || ! $user_data instanceof WP_User ) {
			return $errors;
		}

		$ip = $this->client_ip->get();

		if ( '' === $ip ) {
			return $errors;
		}

		$now            = time();
		$account_bucket = $this->password_reset_account_bucket( $user_data->ID );
		$ip_bucket      = $this->password_reset_ip_bucket( $ip );
		$buckets        = array( $account_bucket, $ip_bucket );

		if ( $this->repository->any_blocked( $buckets, $now ) ) {
			$errors->add( 'vred_secure_login_reset_locked', __( '<strong>Error:</strong> Too many password reset requests. Please try again later.', 'vred-secure-login' ) );

			return $errors;
		}

		$window  = self::WINDOW_MINUTES * MINUTE_IN_SECONDS;
		$lockout = self::LOCKOUT_MINUTES * MINUTE_IN_SECONDS;

		$this->repository->register_failure( $account_bucket, self::RESET_ALLOWED_REQUESTS + 1, $window, $lockout, $now );
		$this->repository->register_failure( $ip_bucket, self::RESET_GLOBAL_IP_REQUESTS + 1, $window, $lockout, $now );
		$this->repository->maybe_cleanup( $now );

		if ( $this->repository->any_blocked( $buckets, $now ) ) {
			$errors->add( 'vred_secure_login_reset_locked', __( '<strong>Error:</strong> Too many password reset requests. Please try again later.', 'vred-secure-login' ) );
		}

		return $errors;
	}

	/** Clear a successful account counter without racing a newly created block. */
	private function handle_success( WP_User $user, int $now ): WP_User|WP_Error {
		$account_bucket = $this->account_bucket( $user->ID );
		$buckets        = array( $this->ip_bucket(), $account_bucket );

		if ( $this->repository->any_blocked( $buckets, $now ) ) {
			return $this->lock_error();
		}

		$this->repository->clear_if_not_blocked( $account_bucket, $now );

		return $this->repository->any_blocked( $buckets, $now ) ? $this->lock_error() : $user;
	}

	/** Check whether the final authentication error represents failed credentials. */
	private function is_counted_failure( WP_Error $error ): bool {
		$failure_codes = array(
			'invalid_username',
			'invalid_email',
			'incorrect_password',
			'authentication_failed',
		);

		return (bool) array_intersect( $error->get_error_codes(), $failure_codes );
	}

	/** Build the global login IP bucket. */
	private function ip_bucket(): string {
		return $this->bucket_key( 'ip', $this->ip );
	}

	/** Build a stable IP plus WordPress user login bucket. */
	private function account_bucket( int $user_id ): string {
		return $this->bucket_key( 'account', $this->ip . "\n" . $user_id );
	}

	/** Build the IP plus submitted identifier bucket for unknown login users. */
	private function unknown_account_bucket(): string {
		return $this->bucket_key( 'unknown', $this->ip . "\n" . $this->identifier );
	}

	/** Build the global password reset IP bucket. */
	private function password_reset_ip_bucket( string $ip ): string {
		return $this->bucket_key( 'reset-ip', $ip );
	}

	/** Build the site-wide password reset bucket for one WordPress account. */
	private function password_reset_account_bucket( int $user_id ): string {
		return $this->bucket_key( 'reset-account', (string) $user_id );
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

	/** Return a generic non-enumerating login lockout error. */
	private function lock_error(): WP_Error {
		return new WP_Error(
			'vred_secure_login_locked',
			__( '<strong>Error:</strong> Too many login attempts. Please try again later.', 'vred-secure-login' )
		);
	}
}
