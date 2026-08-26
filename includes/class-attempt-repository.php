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

	/** Register one failed attempt with a single atomic counter transition. */
	public function register_failure( string $bucket_key, int $threshold, int $window_seconds, int $lockout_seconds, int $now ): void {
		global $wpdb;

		$table                 = self::table_name();
		$window_expires        = $now + $window_seconds;
		$blocked_until         = $now + $lockout_seconds;
		$initial_blocked_until = $threshold <= 1 ? $blocked_until : 0;

		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (bucket_key, attempts, window_expires, blocked_until)
				VALUES (%s, 1, %d, %d)
				ON DUPLICATE KEY UPDATE
					blocked_until = CASE
						WHEN blocked_until > %d THEN blocked_until
						WHEN window_expires <= %d THEN IF(%d <= 1, %d, 0)
						WHEN attempts + 1 >= %d THEN %d
						ELSE 0
					END,
					attempts = CASE
						WHEN window_expires <= %d THEN 1
						ELSE LEAST(attempts + 1, 65535)
					END,
					window_expires = CASE
						WHEN window_expires <= %d THEN %d
						ELSE window_expires
					END",
				$bucket_key,
				$window_expires,
				$initial_blocked_until,
				$now,
				$now,
				$threshold,
				$blocked_until,
				$threshold,
				$blocked_until,
				$now,
				$now,
				$window_expires
			)
		);
	}

	/** Clear a successful account bucket only when it is not blocked. */
	public function clear_if_not_blocked( string $bucket_key, int $now ): void {
		global $wpdb;

		$table = self::table_name();

		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET attempts = 0, window_expires = 0 WHERE bucket_key = %s AND blocked_until <= %d",
				$bucket_key,
				$now
			)
		);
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
