=== VRED Secure Login ===
Contributors: vred
Tags: login, security, brute force, login url
Requires at least: 6.6
Tested up to: 7.0.3
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later

Lightweight custom login URL and login attempt limiting for WordPress.

== Description ==

VRED Secure Login provides two focused security features:

* A custom WordPress login URL without modifying core files.
* Login attempt limiting with privacy-friendly hashed counters.

Cloudflare visitor IPs are detected automatically only when the direct connection comes from an official Cloudflare proxy range.

No telemetry, advertising, external services, activity logs or unrelated security features are included.

== Installation ==

1. Upload the plugin to `/wp-content/plugins/vred-secure-login/`.
2. Activate VRED Secure Login.
3. Configure it in the VRED Secure Login section under Settings > General.

The login attempt limiter is enabled by default with a fixed 5-attempt / 15-minute window and a 30-minute lockout. The custom login URL is disabled by default and requires pretty permalinks without `index.php`.

== Frequently Asked Questions ==

= Does the plugin delete its data when uninstalled? =

Yes. Uninstalling removes the plugin settings and login-attempt table.

= Does it work behind Cloudflare? =

Yes. Cloudflare is detected automatically without trusting arbitrary forwarded IP headers.

= Does it modify wp-login.php or wp-admin? =

No. WordPress core files are never modified.

= Does it support WordPress Multisite? =

No. Version 1.0.0 is intentionally limited to standard single-site installations.

== Changelog ==

= 1.0.0 =
* Initial release.
