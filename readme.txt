=== VRED Secure Login ===
Contributors: vred
Tags: login, security, brute force, login url, password reset
Requires at least: 6.6
Tested up to: 7.0.4
Requires PHP: 8.1
Stable tag: 1.1.0
License: GPLv2 or later

Lightweight custom login URL and access attempt limiting for WordPress.

== Description ==

VRED Secure Login provides two focused security features:

* A custom WordPress login URL without modifying core files.
* Login and password reset request limiting with privacy-friendly hashed counters.

Cloudflare visitor IPs are detected automatically only when the direct connection comes from an official Cloudflare proxy range.

No telemetry, advertising, external services, activity logs or unrelated security features are included.

== Installation ==

1. Upload the plugin to `/wp-content/plugins/vred-secure-login/`.
2. Activate VRED Secure Login.
3. Configure it in the VRED Secure Login section under Settings > General.

The access limiter is enabled by default. Login failures use a fixed 5-attempt / 15-minute window with a 30-minute lockout. Password reset requests allow 3 requests per account and 10 per IP in 15 minutes, followed by a 30-minute lockout. The custom login URL is disabled by default and requires pretty permalinks without `index.php`.

== Frequently Asked Questions ==

= Does the plugin delete its data when uninstalled? =

Yes. Uninstalling removes the plugin settings and login-attempt table.

= Does it work behind Cloudflare? =

Yes. Cloudflare is detected automatically without trusting arbitrary forwarded IP headers.

= Does it modify wp-login.php or wp-admin? =

No. WordPress core files are never modified.

= Does it support WordPress Multisite? =

No. Version 1.1.0 is intentionally limited to standard single-site installations.

== Changelog ==

= 1.1.0 =
* Added rate limiting for password reset requests through the native WordPress recovery flow.
* Hardened reset request accounting, atomic counters and updater failure caching.

= 1.0.0 =
* Initial release.
