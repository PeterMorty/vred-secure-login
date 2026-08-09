<?php
/**
 * Login attempt storage.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Attempt_Repository {
	/** Check whether any supplied counter bucket is actively blocked. */
	public function any_blocked( array $bucket_keys, int $now ): bool {
		global $wpdb;

		$bucket_keys = array_values( array_unique( array_filter( $bucket_keys ) ) );

		if ( empty( $bucket_keys ) ) {
			return false;
		}

		$table        = self::table_name();
		$placeholders = implode( ', ', array_fill( 0, count( $bucket_keys ), '%s' ) );
		$args         = array_merge( $bucket_keys, array( $now ) );
		$sql          = $wpdb->prepare(
			"SELECT 1 FROM {$table} WHERE bucket_key IN ({$placeholders}) AND blocked_until > %d LIMIT 1",
			...$args
		);

		return null !== $wpdb->get_var( $sql );
	}

	/** Atomically register one failed attempt. */
	public function register_failure( string $bucket_key, int $threshold, int $window_seconds, int $lockout_seconds, int $now ): void {
		global $wpdb;

		$table          = self::table_name();
		$window_expires = $now + $window_seconds;

		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (bucket_key, attempts, window_expires, blocked_until)
				VALUES (%s, 1, %d, 0)
				ON DUPLICATE KEY UPDATE
				attempts = IF(blocked_until > %d, attempts, IF(blocked_until > 0 OR window_expires <= %d, 1, LEAST(attempts + 1, 65535))),
				window_expires = IF(blocked_until > %d, window_expires, IF(blocked_until > 0 OR window_expires <= %d, %d, window_expires)),
				blocked_until = IF(blocked_until > %d, blocked_until, 0)",
				$bucket_key,
				$window_expires,
				$now,
				$now,
				$now,
				$now,
				$window_expires,
				$now
			)
		);

		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table}
				SET blocked_until = IF(attempts >= %d, %d, 0)
				WHERE bucket_key = %s AND blocked_until <= %d",
				$threshold,
				$now + $lockout_seconds,
				$bucket_key,
				$now
			)
		);
	}

	/** Delete multiple counter buckets in one query. */
	public function delete_many( array $bucket_keys ): void {
		global $wpdb;

		$bucket_keys = array_values( array_unique( array_filter( $bucket_keys ) ) );

		if ( empty( $bucket_keys ) ) {
			return;
		}

		$table        = self::table_name();
		$placeholders = implode( ', ', array_fill( 0, count( $bucket_keys ), '%s' ) );
		$sql          = $wpdb->prepare(
			"DELETE FROM {$table} WHERE bucket_key IN ({$placeholders})",
			...$bucket_keys
		);

		$wpdb->query( $sql );
	}

	/** Occasionally remove stale counters while failures are already being processed. */
	public function maybe_cleanup( int $now ): void {
		if ( 1 !== wp_rand( 1, 100 ) ) {
			return;
		}

		global $wpdb;

		$table = self::table_name();

		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$table}
				WHERE window_expires <= %d AND blocked_until <= %d
				ORDER BY window_expires ASC
				LIMIT 500",
				$now,
				$now
			)
		);
	}

	/** Get the site-specific table name. */
	public static function table_name(): string {
		global $wpdb;

		return $wpdb->prefix . 'vred_secure_login_attempts';
	}
}
