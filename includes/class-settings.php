<?php
/**
 * Plugin settings.
 *
 * @package VRED_Secure_Login
 */

namespace VRED\SecureLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Settings {
	public const OPTION = 'vred_secure_login_settings';

	/** Register settings hooks. */
	public function register_hooks(): void {
		add_action( 'update_option_permalink_structure', array( $this, 'handle_permalink_change' ), 10, 2 );

		if ( is_admin() ) {
			add_action( 'admin_init', array( $this, 'register_settings' ), 99 );
		}
	}

	/** Get settings with defaults. */
	public static function get(): array {
		$saved = get_option( self::OPTION, array() );

		return wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
	}

	/** Get default settings. */
	public static function defaults(): array {
		return array(
			'custom_url_enabled' => 0,
			'login_slug'         => 'panel',
			'rate_limit_enabled' => 1,
		);
	}

	/** Check whether the current permalink structure can expose a clean private route. */
	public static function custom_url_supported( ?string $structure = null ): bool {
		$structure = null === $structure ? (string) get_option( 'permalink_structure' ) : $structure;
		$structure = ltrim( $structure, '/' );

		return '' !== $structure && ! str_starts_with( $structure, 'index.php/' );
	}

	/** Check whether a stored slug can safely be enabled now. */
	public static function login_slug_available( string $slug ): bool {
		return self::valid_login_slug( $slug )
			&& ! self::reserved_login_slug( $slug )
			&& ! self::login_slug_conflicts( $slug );
	}

	/** Register settings in the WordPress General Settings screen. */
	public function register_settings(): void {
		register_setting(
			'general',
			self::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize_settings' ),
				'default'           => self::defaults(),
			)
		);

		add_settings_section(
			'vred_secure_login',
			__( 'VRED Secure Login', 'vred-secure-login' ),
			'__return_false',
			'general'
		);

		add_settings_field(
			'rate_limit_enabled',
			__( 'Limit access attempts', 'vred-secure-login' ),
			array( $this, 'render_rate_limit_enabled' ),
			'general',
			'vred_secure_login',
			array( 'label_for' => 'vred_secure_login_rate_limit_enabled' )
		);

		add_settings_field(
			'custom_url_enabled',
			__( 'Custom login URL', 'vred-secure-login' ),
			array( $this, 'render_custom_url_enabled' ),
			'general',
			'vred_secure_login',
			array( 'label_for' => 'vred_secure_login_custom_url_enabled' )
		);

		add_settings_field(
			'login_slug',
			__( 'Login path', 'vred-secure-login' ),
			array( $this, 'render_login_slug' ),
			'general',
			'vred_secure_login',
			array( 'label_for' => 'vred_secure_login_login_slug' )
		);
	}

	/** Sanitize the complete settings payload. */
	public function sanitize_settings( mixed $input ): array {
		$old   = self::get();
		$input = is_array( $input ) ? $input : array();
		$new   = self::defaults();
		$error = false;

		$new['custom_url_enabled'] = empty( $input['custom_url_enabled'] ) ? 0 : 1;
		$new['rate_limit_enabled'] = empty( $input['rate_limit_enabled'] ) ? 0 : 1;
		$login_slug                = $input['login_slug'] ?? '';
		$new['login_slug']         = is_string( $login_slug ) ? strtolower( trim( $login_slug ) ) : '';

		if ( ! self::valid_login_slug( $new['login_slug'] ) ) {
			add_settings_error(
				self::OPTION,
				'invalid_login_slug',
				__( 'The login path must contain 3–64 lowercase letters, numbers or hyphens, without leading or trailing hyphens.', 'vred-secure-login' )
			);
			$error = true;
		} elseif ( self::reserved_login_slug( $new['login_slug'] ) ) {
			add_settings_error(
				self::OPTION,
				'reserved_login_slug',
				__( 'That login path is reserved by WordPress or VRED Secure Login.', 'vred-secure-login' )
			);
			$error = true;
		} elseif ( $new['custom_url_enabled'] && self::login_slug_conflicts( $new['login_slug'] ) ) {
			add_settings_error(
				self::OPTION,
				'login_slug_conflict',
				__( 'That login path is already in use on this site.', 'vred-secure-login' )
			);
			$error = true;
		}

		if ( $new['custom_url_enabled'] && ! self::custom_url_supported() ) {
			add_settings_error(
				self::OPTION,
				'unsupported_permalinks',
				__( 'The custom login URL requires pretty permalinks without index.php.', 'vred-secure-login' )
			);
			$error = true;
		}

		return $error ? $old : $new;
	}

	/** Disable the private route when permalinks no longer support it. */
	public function handle_permalink_change( mixed $old_value, mixed $new_value ): void {
		if ( self::custom_url_supported( is_string( $new_value ) ? $new_value : '' ) ) {
			return;
		}

		$settings = self::get();

		if ( empty( $settings['custom_url_enabled'] ) ) {
			return;
		}

		$settings['custom_url_enabled'] = 0;
		update_option( self::OPTION, $settings );
	}

	/** Render rate limiter toggle. */
	public function render_rate_limit_enabled(): void {
		$settings = self::get();
		?>
		<input id="vred_secure_login_rate_limit_enabled" type="checkbox" name="<?php echo esc_attr( self::OPTION ); ?>[rate_limit_enabled]" value="1" <?php checked( $settings['rate_limit_enabled'], 1 ); ?> />
		<?php
	}

	/** Render custom URL toggle. */
	public function render_custom_url_enabled(): void {
		$settings = self::get();
		?>
		<input id="vred_secure_login_custom_url_enabled" type="checkbox" name="<?php echo esc_attr( self::OPTION ); ?>[custom_url_enabled]" value="1" <?php checked( $settings['custom_url_enabled'], 1 ); ?> />
		<?php
	}

	/** Render login slug field. */
	public function render_login_slug(): void {
		$settings = self::get();
		?>
		<input id="vred_secure_login_login_slug" class="regular-text code" type="text" name="<?php echo esc_attr( self::OPTION ); ?>[login_slug]" value="<?php echo esc_attr( $settings['login_slug'] ); ?>" minlength="3" maxlength="64" />
		<?php
	}

	/** Validate strict login path format. */
	private static function valid_login_slug( string $slug ): bool {
		$length = strlen( $slug );

		return $length >= 3 && $length <= 64 && 1 === preg_match( '/^[a-z0-9]+(?:-[a-z0-9]+)*$/', $slug );
	}

	/** Check reserved paths. */
	private static function reserved_login_slug( string $slug ): bool {
		$reserved = array(
			'admin',
			'atom',
			'dashboard',
			'embed',
			'feed',
			'index',
			'login',
			'rdf',
			'rss',
			'rss2',
			'wp-activate',
			'wp-admin',
			'wp-content',
			'wp-includes',
			'wp-json',
			'wp-login',
			'wp-register',
			'wp-signup',
			'xmlrpc',
		);

		return 1 === preg_match( '/^[0-9]+$/', $slug ) || in_array( $slug, $reserved, true );
	}

	/** Check direct conflicts with public content, files or exact rewrite rules. */
	private static function login_slug_conflicts( string $slug ): bool {
		if ( 0 !== url_to_postid( home_url( '/' . $slug . '/' ) ) ) {
			return true;
		}

		if ( function_exists( 'get_home_path' ) && file_exists( get_home_path() . $slug ) ) {
			return true;
		}

		$rules      = get_option( 'rewrite_rules', array() );
		$quoted     = preg_quote( $slug, '#' );
		$candidates = array_unique(
			array(
				$slug . '/?$',
				'^' . $slug . '/?$',
				$slug . '$',
				'^' . $slug . '$',
				$quoted . '/?$',
				'^' . $quoted . '/?$',
				$quoted . '$',
				'^' . $quoted . '$',
			)
		);

		if ( ! is_array( $rules ) ) {
			return false;
		}

		foreach ( $candidates as $rule ) {
			if ( isset( $rules[ $rule ] ) && 'index.php' !== $rules[ $rule ] ) {
				return true;
			}
		}

		return false;
	}
}
