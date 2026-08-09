<?php
/**
 * Client IP resolver.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Client_IP {
	/** Cloudflare proxy ranges verified on 2026-08-09. */
	private const CLOUDFLARE_RANGES = array(
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'108.162.192.0/18',
		'131.0.72.0/22',
		'141.101.64.0/18',
		'162.158.0.0/15',
		'172.64.0.0/13',
		'173.245.48.0/20',
		'188.114.96.0/20',
		'190.93.240.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/** Resolve the visitor identity without trusting arbitrary forwarding headers. */
	public function get(): string {
		$remote = $this->normalize_ip( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) );

		if ( '' === $remote ) {
			return '';
		}

		if ( ! $this->is_cloudflare_ip( $remote ) ) {
			return $this->rate_limit_identity( $remote );
		}

		$connecting_ipv6 = $this->normalize_ip( (string) ( $_SERVER['HTTP_CF_CONNECTING_IPV6'] ?? '' ) );
		$connecting_ip   = $this->normalize_ip( (string) ( $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '' ) );

		if ( '' !== $connecting_ipv6 && $this->is_pseudo_ipv4( $connecting_ip ) ) {
			return $this->rate_limit_identity( $connecting_ipv6 );
		}

		return '' !== $connecting_ip ? $this->rate_limit_identity( $connecting_ip ) : '';
	}

	/** Normalize a valid IPv4 or IPv6 address. */
	private function normalize_ip( string $ip ): string {
		$ip = trim( $ip );

		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}

		$packed = inet_pton( $ip );

		if ( false === $packed ) {
			return '';
		}

		if ( 16 === strlen( $packed ) && ( str_repeat( "\0", 10 ) . "\xff\xff" ) === substr( $packed, 0, 12 ) ) {
			$packed = substr( $packed, 12 );
		}

		return (string) inet_ntop( $packed );
	}

	/** Aggregate IPv6 clients to a stable /64 rate-limit identity. */
	private function rate_limit_identity( string $ip ): string {
		$packed = inet_pton( $ip );

		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return $ip;
		}

		$network = substr( $packed, 0, 8 ) . str_repeat( "\0", 8 );

		return (string) inet_ntop( $network ) . '/64';
	}

	/** Check whether Cloudflare supplied a Class E pseudo IPv4 address. */
	private function is_pseudo_ipv4( string $ip ): bool {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return false;
		}

		$packed = inet_pton( $ip );

		return false !== $packed && ord( $packed[0] ) >= 240;
	}

	/** Check whether the connecting server is an official Cloudflare proxy. */
	private function is_cloudflare_ip( string $ip ): bool {
		foreach ( self::CLOUDFLARE_RANGES as $range ) {
			if ( $this->ip_in_cidr( $ip, $range ) ) {
				return true;
			}
		}

		return false;
	}

	/** Match an IPv4 or IPv6 address against a CIDR range. */
	private function ip_in_cidr( string $ip, string $cidr ): bool {
		list( $network, $prefix ) = explode( '/', $cidr, 2 );
		$ip_bin                   = inet_pton( $ip );
		$network_bin              = inet_pton( $network );
		$prefix                   = (int) $prefix;

		if ( false === $ip_bin || false === $network_bin || strlen( $ip_bin ) !== strlen( $network_bin ) ) {
			return false;
		}

		$max_bits = strlen( $ip_bin ) * 8;

		if ( $prefix < 0 || $prefix > $max_bits ) {
			return false;
		}

		$full_bytes = intdiv( $prefix, 8 );
		$extra_bits = $prefix % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $network_bin, 0, $full_bytes ) ) {
			return false;
		}

		if ( 0 === $extra_bits ) {
			return true;
		}

		$mask = ( 0xff << ( 8 - $extra_bits ) ) & 0xff;

		return ( ord( $ip_bin[ $full_bytes ] ) & $mask ) === ( ord( $network_bin[ $full_bytes ] ) & $mask );
	}
}
