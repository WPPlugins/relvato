<?php
/**
 * Plugin Name:       Relvato — Continuous Monitoring
 * Plugin URI:        https://www.relvato.com/platforms/wordpress
 * Description:       After every WordPress, plugin, theme or WooCommerce update, Relvato automatically re-tests key pages, checkout, forms, security and speed.
 * Version:           1.80.6
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * WC requires at least: 8.0
 * WC tested up to:   11.4
 * Author:            Relvato
 * Author URI:        https://www.relvato.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       relvato
 *
 * Changelog and version history: see readme.txt.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // No direct access.
}
if ( defined( 'RELVATO_VERSION' ) ) {
	return; // 1.68.0: another copy of Relvato is already active (two copies in two plugin folders).
}

define( 'RELVATO_VERSION', '1.80.6' );
define( 'RELVATO_DEBOUNCE_SECONDS', 60 ); // Batch update storms into one dispatch.
// Relvato app origin — used before the plugin is connected (the Connect link).
// Once connected, the endpoint from the connect token is preferred. Overridable via a define.
if ( ! defined( 'RELVATO_APP_URL' ) ) {
	define( 'RELVATO_APP_URL', 'https://app.relvato.com' );
}
// Where "Connect with Relvato" sends the user (before the plugin knows the endpoint). Filterable.
if ( ! defined( 'RELVATO_CONNECT_URL' ) ) {
	define( 'RELVATO_CONNECT_URL', RELVATO_APP_URL . '/connect' );
}

// Declare WooCommerce feature compatibility. WooCommerce counts a plugin that declares nothing as
// incompatible, and with High-Performance Order Storage on it lists it under "Not compatible with
// WooCommerce features". Both claims hold: orders are only touched through the WC_Order CRUD API (order
// stats ask OrderUtil which table is authoritative), and test orders are tagged on the classic AND the
// Store API (block) checkout hooks. Must run on before_woocommerce_init, from the main plugin file.
add_action(
	'before_woocommerce_init',
	static function () {
		if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', __FILE__, true );
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'cart_checkout_blocks', __FILE__, true );
		}
	}
);

// 1.76.0: declared conditionally. PHP binds a plain top-level class or function while compiling the file — before the
// return above runs — so a second active copy died with "Cannot declare class" instead of standing down.
if ( ! class_exists( 'Relvato_Plugin', false ) ) :
final class Relvato_Plugin {

	/** @var Relvato_Plugin|null */
	private static $instance = null;

	/** Each plugin's version just before WordPress started installing over it, this request (upgrader_pre_install). */
	private $pre_install_versions = array();

	/** 1.80.3: true while Relvato's own rollback reinstalls a plugin — that reinstall isn't an update to take a layout for. */
	private $rolling_back = false;

	/** 1.80.3: the database's layout, read once per request (schema_snapshot). */
	private $schema_now = null;

	/** 1.80.3: which kept layout this request's plugin updates share (a bulk update takes one, before the first). */
	private $schema_taken = null;

	/** The Relvato admin pages' hook suffixes (register_settings_page), where enqueue_admin_assets loads its files. */
	private $admin_pages = array();

	/** The form-test marker of this request (RLV-xxxxxx), when it's a contact-form monitor's submission. */
	private $form_marker = '';

	/** @var bool|null Whether this request carries Relvato's signed browser token (is_verification_request). */
	private $verification_request = null;

	/** @var string Why verification_user_id() found no test customer this request (shown to Relvato), or ''. */
	private $verify_user_problem = '';

	/**
	 * The "already tracked" order meta of tracking plugins that check it before sending a purchase: set on a test
	 * order before its first save, each plugin treats the purchase as sent. Google for WooCommerce (`_gla_tracked`),
	 * Google Analytics for WooCommerce and GTM4WP (`_ga_tracked`), Site Kit, Facebook for WooCommerce (pixel and
	 * Conversions API). Strings: two of them compare with === '1'.
	 */
	const TRACKED_META = array( '_gla_tracked', '_ga_tracked', '_googlesitekit_ga_purchase_event_tracked', '_meta_purchase_tracked_browser', '_meta_purchase_tracked_server' );

	public static function instance(): Relvato_Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		// --- 1.45.0: the opt-in features stay on for a site that was connected before they became opt-in ---
		$this->maybe_migrate_opt_ins();
		// --- Security hardening Relvato switched on (Fix / Undo next to each finding in the app) ---
		$this->enforce_hardening();
		$this->enforce_lcp_preloads();
		// --- Plugin versions Relvato rolled back from, held so nothing reinstalls them automatically ---
		$this->enforce_update_holds();
		// --- Quarantine mode (1.21.0): report changes as they happen; pause auto-updates if asked ---
		$this->enforce_quarantine();

		// --- Change detectors ---------------------------------------------------------------
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrade' ), 10, 2 ); // core/plugin/theme updates
		// Which plugins arrived through WordPress (1.15.0): a plugin on disk that none of these explains was
		// copied in some other way — FTP, a file manager, a deploy, or malware.
		add_action( 'upgrader_process_complete', array( $this, 'note_plugin_arrival' ), 5, 2 );
		add_action( 'deleted_plugin', array( $this, 'forget_plugin_arrival' ), 10, 2 );
		add_action( 'admin_init', array( $this, 'plugin_arrivals' ) ); // primes the record once
		// A plugin wordpress.org can't give back (a paid/vendor plugin) is zipped before any update replaces
		// it — whoever runs the update — so Relvato can restore it if the update breaks a check.
		add_filter( 'upgrader_pre_install', array( $this, 'backup_before_plugin_update' ), 5, 2 );
		// 1.80.3: a newly activated plugin's tables are its own, never an earlier update's (note_schema_boundary).
		add_action( 'activate_plugin', array( $this, 'note_schema_boundary' ), 5, 1 );
		add_action( 'pre_uninstall_plugin', array( $this, 'note_schema_cut' ), 5, 0 ); // before uninstall.php drops its tables
		add_action( 'wp_initialize_site', array( $this, 'note_schema_cut' ), 1, 0 ); // before a new network site gets its tables
		add_action( 'relvato_report_schema', array( $this, 'report_schema_change' ), 10, 1 );
		// Background auto-updates that fail before installing (a refused download) never reach
		// upgrader_process_complete; their results arrive here.
		add_action( 'automatic_updates_complete', array( $this, 'on_auto_updates_complete' ), 10, 1 );
		add_action( 'activated_plugin', array( $this, 'on_plugin_toggle' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'on_plugin_toggle' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'on_theme_switch' ), 10, 0 );
		add_action( 'init', array( $this, 'detect_woocommerce_version_change' ) );
		// Admin-roster changes: a customer/subscriber elevated to admin, or a new admin — the rogue-admin
		// persistence trick. Only emit when the affected user is an administrator (keeps it low-noise).
		add_action( 'set_user_role', array( $this, 'on_user_role_change' ), 10, 1 );
		add_action( 'add_user_role', array( $this, 'on_user_role_change' ), 10, 1 );
		add_action( 'user_register', array( $this, 'on_user_role_change' ), 10, 1 );
		// An application password added to an admin: a sign-in that skips the login form (1.14.0).
		add_action( 'wp_create_application_password', array( $this, 'on_user_role_change' ), 10, 1 );
		// Prime the installed-version snapshot once (so the FIRST update after install can still report
		// from→to). Cheap no-op after the option exists.
		add_action( 'admin_init', array( $this, 'maybe_prime_version_snapshot' ) );
		// Detect a WordPress core version change reliably (see maybe_detect_core_change). Runs after the
		// primer so a fresh install snapshots the current version instead of firing a phantom change.
		add_action( 'admin_init', array( $this, 'maybe_detect_core_change' ) );
		// Announce "I'm connected" to Relvato outbound (throttled) — the reliable way to confirm the
		// plugin when the site's inbound REST API isn't reachable from Relvato. See maybe_send_hello.
		add_action( 'admin_init', array( $this, 'maybe_send_hello' ) );

		// --- Debounced dispatch via wp-cron -------------------------------------------------
		add_action( 'relvato_dispatch_event', array( $this, 'dispatch_pending_event' ) );
		add_action( 'relvato_rest_self_check', array( $this, 'run_rest_self_check' ) ); // 1.35.0, see rest_self_check
		add_action( 'relvato_flush_failed_logins', array( $this, 'flush_failed_logins' ) );
		// 1.56.0: when administrators last signed in — kept while the activity log is on (for the Admin roster's
		// dormant administrators), dropped when it's switched off.
		$this->track_signins( $this->activity_log_enabled() );
		// "Activity log and error capture" (opt-in since 1.45.0, Relvato → Settings):
		if ( $this->activity_log_enabled() ) {
			// 1.37.0: PHP fatals and failed emails, wherever they happen (see capture_wp_fatal).
			add_filter( 'wp_php_error_message', array( $this, 'capture_wp_fatal' ), 1, 2 );
			register_shutdown_function( array( $this, 'capture_shutdown_fatal' ) );
			add_action( 'wp_mail_failed', array( $this, 'capture_mail_failed' ) );
			// 1.41.0: the activity log — sign-ins, failed sign-ins, key settings, file edits, application passwords.
			add_action( 'wp_login', array( $this, 'on_login_activity' ), 10, 2 );
			add_action( 'wp_login_failed', array( $this, 'on_login_failed_activity' ), 10, 1 );
			add_action( 'updated_option', array( $this, 'on_setting_activity' ), 10, 3 );
			add_action( 'wp_ajax_edit-theme-plugin-file', array( $this, 'on_file_edit_activity' ), 1 );
			add_action( 'wp_create_application_password', array( $this, 'on_app_password_created' ), 10, 2 );
			add_action( 'wp_delete_application_password', array( $this, 'on_app_password_deleted' ), 10, 2 );
			add_action( 'delete_user', array( $this, 'on_user_delete_activity' ), 10, 1 );
		}

		// --- Trusted-runner gate (verification mode) ----------------------------------------
		// Lets Relvato's runner be recognized so plugin-level bot checks can stand down.
		// (CDN/WAF allowlisting is handled at the edge during onboarding — documented, not here.)
		add_action( 'init', array( $this, 'maybe_flag_verification_request' ), 1 );
		// The verification coupon is only valid inside a verified request (see restrict_verification_coupon).
		add_filter( 'woocommerce_coupon_is_valid', array( $this, 'restrict_verification_coupon' ), 10, 2 );
		add_action( 'woocommerce_init', array( $this, 'maybe_drop_stored_coupon' ) ); // 1.68.0: the coupon is virtual now

		// --- Test-order hygiene (only affects Relvato's test orders) -------------------------
		// 1.57.0: every order saved during a verified request is tagged `_relvato_test` before its first save —
		// whatever the cleanup setting — so the hooks below and other plugins' "order created" hooks see it.
		add_action( 'woocommerce_before_order_object_save', array( $this, 'tag_verification_order' ), 1, 1 );
		$this->test_order_tracking_hooks(); // 1.57.0: test orders stay out of analytics and ad platforms
		add_filter( 'woocommerce_can_reduce_order_stock', array( $this, 'maybe_block_stock_reduction' ), 10, 2 );
		// Classic (shortcode) checkout passes an order id; block checkout (Store API) passes the order
		// object via a different hook — handle both so block-based stores are cleaned up too.
		add_action( 'woocommerce_checkout_order_processed', array( $this, 'tag_test_order' ), 10, 1 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( $this, 'tag_test_order' ), 10, 1 );
		add_action( 'relvato_cleanup_test_order', array( $this, 'cleanup_test_order' ), 10, 1 );
		// Don't notify the store owner about verification (test) orders. Customer confirmation
		// emails are left ALONE — Relvato verifies their delivery to the verification inbox.
		foreach ( array( 'new_order', 'cancelled_order', 'failed_order' ) as $email_id ) {
			add_filter( "woocommerce_email_recipient_{$email_id}", array( $this, 'suppress_admin_email_for_test_order' ), 10, 2 );
		}

		// --- Structured cart/store state for the runner (robust totals/coupon/shipping, no scraping) ---
		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );
		// Dispatch signal: note when WooCommerce generates the CUSTOMER confirmation email for a
		// verification order. Fires at WooCommerce's email layer regardless of the actual mailer
		// (MailPoet / SMTP / native), so Relvato can verify "the store sends confirmations" even when the
		// mail never reaches the robot verification inbox (e.g. MailPoet won't email a non-subscriber).
		foreach ( array( 'customer_processing_order', 'customer_completed_order', 'customer_on_hold_order' ) as $cust_email_id ) {
			add_filter( "woocommerce_email_recipient_{$cust_email_id}", array( $this, 'record_email_dispatch' ), 10, 2 );
		}

		// --- Real-user Core Web Vitals beacon (off by default, front-end only) ---------------
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_vitals_beacon' ) );
		// 1.50.0: which outside services each plugin and theme contacts (opt-in — see record_outbound()).
		add_action( 'http_api_debug', array( $this, 'record_outbound' ), 10, 5 );
		// Which Relvato site this plugin answers for, on the homepage (1.18.0) — Relvato's inbound proof of the
		// connection when a firewall blocks the REST API from outside (see print_site_marker).
		add_action( 'wp_head', array( $this, 'print_site_marker' ), 1 );

		// --- Admin settings -----------------------------------------------------------------
		add_action( 'admin_menu', array( $this, 'register_settings_page' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_assets' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_connect_script' ) ); // 1.58.0: Connect opens a new tab
		add_action( 'update_option_relvato_settings', array( $this, 'on_settings_updated' ), 10, 2 );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_init', array( $this, 'add_privacy_policy_content' ) ); // 1.76.0: Settings → Privacy → Policy Guide
		add_action( 'admin_notices', array( $this, 'connect_notice' ) );
		add_action( 'admin_post_relvato_dismiss_connect_notice', array( $this, 'dismiss_connect_notice' ) );
		add_action( 'admin_post_relvato_connect_start', array( $this, 'connect_start' ) );
		add_action( 'admin_post_relvato_connect_finish', array( $this, 'connect_finish' ) );
		add_action( 'wp_ajax_relvato_connect_status', array( $this, 'ajax_connect_status' ) );
		// Journeys tab (1.27.0): run and manage checks from WordPress — each action is Relvato's to make (signed request).
		add_action( 'admin_post_relvato_check', array( $this, 'handle_check_action' ) );
		// 1.77.0: Relvato's suggestions are applied here, by an administrator — never by a request from Relvato.
		add_action( 'admin_post_relvato_apply', array( $this, 'admin_apply_suggestion' ) );
		add_action( 'admin_post_relvato_local_undo', array( $this, 'admin_local_undo' ) );
		add_action( 'admin_post_relvato_quarantine_pause', array( $this, 'admin_quarantine_pause' ) );
		add_action( 'wp_ajax_relvato_checks_status', array( $this, 'ajax_checks_status' ) );
		add_action( 'wp_ajax_relvato_onboarding_status', array( $this, 'ajax_onboarding_status' ) ); // 1.59.0: setup in WordPress
		add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( $this, 'settings_link' ) );

		// --- AI abilities (1.42.0): Relvato's abilities for AI assistants, on WordPress 6.9+ (the hooks never fire before) ---
		add_action( 'wp_abilities_api_categories_init', array( $this, 'register_ability_category' ) );
		add_action( 'wp_abilities_api_init', array( $this, 'register_abilities' ) );

	}

	/** Add a "Settings" link on the Plugins screen row for quick access. */
	public function settings_link( array $links ): array {
		$url = admin_url( 'admin.php?page=relvato-settings' );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'relvato' ) . '</a>' );
		return $links;
	}


	/* ============================ Change detectors ============================ */

	/**
	 * 1.56.0: what an install put on the site — the theme's stylesheet slug, or the plugin's main file. Empty when the
	 * upgrader can't say (a failed install).
	 */
	public function install_targets( string $type, $upgrader ): array {
		if ( 'theme' === $type && is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) ) {
			$theme = $upgrader->theme_info();
			if ( $theme && is_object( $theme ) && method_exists( $theme, 'get_stylesheet' ) ) {
				return array( (string) $theme->get_stylesheet() );
			}
		}
		if ( 'plugin' === $type && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
			$file = $upgrader->plugin_info();
			if ( is_string( $file ) && '' !== $file ) {
				return array( $file );
			}
		}
		$dest = is_object( $upgrader ) && isset( $upgrader->result['destination_name'] ) ? sanitize_file_name( (string) $upgrader->result['destination_name'] ) : '';
		return '' !== $dest ? array( $dest ) : array();
	}

	/**
	 * 1.56.0: sign-in tracking follows the activity log. On: note since when sign-ins are known (once). Off: forget it
	 * and every administrator's last sign-in, so nothing is kept that the owner didn't opt into.
	 */
	public function track_signins( bool $on ): void {
		if ( $on ) {
			if ( ! get_option( 'relvato_login_tracking_since' ) ) {
				update_option( 'relvato_login_tracking_since', time(), true );
			}
			// 1.79.0: editors' and authors' sign-ins are kept from this release on, so their dormancy counts from here,
			// not from when the activity log was first switched on.
			if ( ! get_option( 'relvato_editor_tracking_since' ) ) {
				update_option( 'relvato_editor_tracking_since', time(), true );
			}
			return;
		}
		if ( get_option( 'relvato_login_tracking_since' ) || get_option( 'relvato_editor_tracking_since' ) ) {
			delete_option( 'relvato_login_tracking_since' );
			delete_option( 'relvato_editor_tracking_since' );
			delete_metadata( 'user', 0, 'relvato_last_login', '', true );
		}
	}

	/**
	 * 1.79.0: the editors and authors nobody has signed in as for DORMANT_DAYS, while the activity log is on. Only
	 * those are sent, never the whole list: id, login, display name, roles and last sign-in (null = none since
	 * tracking began). Administrators are left out (the roster lists them), and so is an account created inside the
	 * window. 'checked' is how many editor and author accounts were looked at.
	 */
	private function dormant_editors( array $admin_ids ): array {
		$since = (int) get_option( 'relvato_editor_tracking_since', 0 );
		if ( ! $since ) {
			return array( 'checked' => 0, 'dormant' => array() );
		}
		$cutoff  = time() - self::DORMANT_DAYS * DAY_IN_SECONDS;
		$checked = 0;
		$dormant = array();
		foreach ( $this->privileged_accounts_now( self::AUTHOR_LEVEL_CAPS ) as $e ) {
			if ( in_array( (int) $e['id'], $admin_ids, true ) ) {
				continue;
			}
			$checked++;
			$t    = (int) get_user_meta( (int) $e['id'], 'relvato_last_login', true );
			$last = $t > 0 ? $t : null;
			$reg  = (int) strtotime( (string) $e['registered'] . ' UTC' );
			if ( max( (int) $last, $since, $reg ) < $cutoff && count( $dormant ) < 50 ) {
				$dormant[] = array(
					'id'           => (int) $e['id'],
					'login'        => (string) $e['login'],
					'display_name' => (string) $e['display_name'],
					'roles'        => $e['roles'],
					'last_login'   => $last,
				);
			}
		}
		return array( 'checked' => $checked, 'dormant' => $dormant );
	}

	/** 1.56.0: each administrator with their last sign-in (unix time, null = none seen), while the activity log is on. */
	public function with_signins( array $admins ): array {
		if ( ! $this->activity_log_enabled() ) {
			return $admins;
		}
		foreach ( $admins as $i => $a ) {
			$t                        = isset( $a['id'] ) ? (int) get_user_meta( (int) $a['id'], 'relvato_last_login', true ) : 0;
			$admins[ $i ]['last_login'] = $t > 0 ? $t : null;
		}
		return $admins;
	}

	public function on_upgrade( $upgrader, $hook_extra ): void {
		if ( empty( $hook_extra['type'] ) ) {
			return;
		}
		$type    = (string) $hook_extra['type']; // plugin | theme | core
		// CORE is handled by maybe_detect_core_change() on the next normal request, NOT here: at
		// upgrade time get_bloginfo('version') reads the in-memory $wp_version (loaded once per request,
		// before the core files were swapped), so it reports a stale/wrong "to" version (e.g. 7.0.4
		// instead of 7.1). On a later request the version is authoritative. (plugin/theme read the file
		// fresh via get_plugin_data / wp_get_theme, so those stay accurate here.)
		if ( 'core' === $type ) {
			return;
		}
		$targets = (array) ( $hook_extra['plugins'] ?? ( $hook_extra['themes'] ?? array() ) );
		if ( ! $targets && 'install' === ( $hook_extra['action'] ?? null ) ) {
			// 1.56.0: an install names nothing in $hook_extra — ask the upgrader what it put on the site, so "a theme was
			// installed" says which (an inactive theme from the directory was how Click2Shell got its code onto a site).
			$targets = $this->install_targets( $type, $upgrader );
		}
		if ( 'plugin' === $type ) {
			// Don't report changes to OURSELVES — activating/updating Relvato shouldn't trigger a run.
			$targets = array_values( array_filter( $targets, function ( $t ) { return ! $this->is_self_plugin( (string) $t ); } ) );
			if ( empty( $targets ) ) {
				return;
			}
		}
		$changes = $this->describe_upgrade( $type, $targets );
		if ( 'plugin' === $type && 'update' === ( $hook_extra['action'] ?? null ) ) {
			// An update that left the same version installed didn't happen — WordPress still calls it done.
			// Remember it, so the scan can say the update keeps failing (and why) instead of staying silent.
			foreach ( $changes as $c ) {
				$file = (string) $c['slug'];
				if ( null !== $c['from'] && (string) $c['from'] === (string) $c['to'] ) {
					// An install that ran and left the same version = the package held the old files; no install at
					// all (the download failed) = a plain failure, with the upgrader's error.
					$this->note_failed_update( $file, $this->upgrader_error( $upgrader ), isset( $this->pre_install_versions[ $file ] ) );
				} elseif ( null !== $c['to'] ) {
					$this->clear_failed_update( $file );
				}
			}
		}
		$this->queue_event( array(
			'reason'  => 'upgrade',
			'type'    => $type,
			'action'  => $hook_extra['action'] ?? null,  // install | update
			'targets' => $targets,
			// Per-target detail (name + from→to version) so the dashboard can say exactly what changed.
			'changes' => $changes,
		) );
	}

	/** True for our own plugin file — used to avoid self-triggering verification runs. */
	private function is_self_plugin( string $plugin_file ): bool {
		return plugin_basename( __FILE__ ) === $plugin_file;
	}

	public function on_plugin_toggle( $plugin, $network_wide = false ): void {
		if ( $this->is_self_plugin( (string) $plugin ) ) {
			return; // our own activation/deactivation isn't a store change
		}
		$meta = $this->plugin_meta( (string) $plugin );
		$this->queue_event( array(
			'reason'  => 'plugin_toggle',
			'action'  => current_action(), // activated_plugin | deactivated_plugin
			'targets' => array( $plugin ),
			'changes' => array( array(
				'slug' => $plugin,
				'name' => $meta['name'],
				'to'   => $meta['version'], // current version (no "from" for a toggle)
			) ),
		) );
	}

	public function on_theme_switch(): void {
		$slug  = get_stylesheet();
		$theme = wp_get_theme( $slug );
		$this->queue_event( array(
			'reason'  => 'theme_switch',
			'targets' => array( $slug ),
			'changes' => array( array(
				'slug' => $slug,
				'name' => $theme->exists() ? $theme->get( 'Name' ) : $this->slug_to_name( $slug ),
				'to'   => $theme->exists() ? $theme->get( 'Version' ) : null,
			) ),
		) );
	}

	/** A user role changed (or a user registered). Only report when the user is an administrator — that
	 *  covers both a customer/subscriber elevated to admin and a newly-created admin, without firing on
	 *  ordinary subscriber sign-ups. Relvato re-runs the admin-roster audit on this event. */
	public function on_user_role_change( $user_id ): void {
		$user_id = (int) $user_id;
		if ( ! $user_id ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( ! $user || ! in_array( 'administrator', (array) $user->roles, true ) ) {
			return;
		}
		$this->queue_event( array(
			'reason'  => 'user_role',
			'action'  => current_action(), // set_user_role | add_user_role | user_register | wp_create_application_password
			'targets' => array( (string) $user_id ),
			'changes' => array( array(
				'slug' => (string) $user_id,
				'name' => $user->user_login,
				'to'   => 'wp_create_application_password' === current_action() ? 'new application password' : implode( ',', (array) $user->roles ),
			) ),
		) );
	}

	/* ------------- Quarantine mode (1.21.0): a just-cleaned site, watched closely for 48 hours ------------- */

	/** Options whose change during quarantine is reported (values only where they carry no secret). */
	const QUARANTINE_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'template', 'stylesheet' );
	/** File types a web server may run — in uploads, any of these is reported. */
	const QUARANTINE_EXEC_EXT = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phps', 'inc' );

	private function quarantine_state(): array {
		$s = get_option( 'relvato_quarantine', array() );
		return is_array( $s ) ? $s : array();
	}

	private function quarantine_active(): bool {
		$s = $this->quarantine_state();
		return ! empty( $s['until'] ) && (int) $s['until'] > time();
	}

	/**
	 * Updating to 1.77.0 mid-quarantine: a pause the owner asked for before (sent by Relvato, kept as `pause_until` in the
	 * quarantine state) carries over once as the tick box, so auto-updates don't resume behind their back. Then it's gone.
	 */
	private function carry_over_quarantine_pause(): void {
		$s = $this->quarantine_state();
		if ( ! array_key_exists( 'pause_until', $s ) ) {
			return;
		}
		if ( (int) $s['pause_until'] > time() && $this->quarantine_active() ) {
			update_option( 'relvato_quarantine_pause', true, false );
		}
		unset( $s['pause_until'] );
		update_option( 'relvato_quarantine', $s, true );
	}

	/** 1.77.0: auto-updates are paused only while quarantine runs AND an administrator ticked the box in wp-admin. */
	private function updates_paused(): bool {
		return $this->quarantine_active() && (bool) get_option( 'relvato_quarantine_pause', false );
	}

	/**
	 * While Relvato has the site in quarantine: report the changes WordPress can see as they happen, and — if
	 * the owner asked — keep plugin and theme auto-updates from running, so every change in the log is one
	 * they made. Core auto-updates (WordPress's security releases) are never touched. Both switch off on
	 * their own when the quarantine or the pause ends; nothing needs undoing.
	 */
	public function enforce_quarantine(): void {
		$this->carry_over_quarantine_pause();
		if ( $this->updates_paused() ) {
			add_filter( 'auto_update_plugin', '__return_false', 99 );
			add_filter( 'auto_update_theme', '__return_false', 99 );
		}
		if ( ! $this->quarantine_active() ) {
			return;
		}
		add_action( 'user_register', array( $this, 'quarantine_user_created' ), 20, 1 );
		add_action( 'set_user_role', array( $this, 'quarantine_role_changed' ), 20, 3 );
		add_action( 'delete_user', array( $this, 'quarantine_user_deleted' ), 10, 1 );
		add_action( 'profile_update', array( $this, 'quarantine_profile_updated' ), 10, 2 );
		add_action( 'updated_option', array( $this, 'quarantine_option_updated' ), 10, 3 );
		add_action( 'wp_ajax_edit-theme-plugin-file', array( $this, 'quarantine_editor_save' ), 0 );
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'quarantine_upload' ), 99 );
	}

	/** One change for Relvato's quarantine log, through the same signed, debounced queue as every event. */
	private function quarantine_report( array $item ): void {
		$item['at'] = gmdate( 'c' );
		$this->queue_event( array( 'reason' => 'quarantine', 'items' => array( $item ) ) );
	}

	private function quarantine_login( $user_id ): string {
		$u = get_userdata( (int) $user_id );
		return $u ? (string) $u->user_login : '#' . (int) $user_id;
	}

	public function quarantine_user_created( $user_id ): void {
		$u = get_userdata( (int) $user_id );
		$this->quarantine_report( array( 'kind' => 'user_created', 'login' => $u ? (string) $u->user_login : '#' . (int) $user_id, 'roles' => $u ? implode( ',', (array) $u->roles ) : '' ) );
	}

	public function quarantine_role_changed( $user_id, $role = '', $old_roles = array() ): void {
		$this->quarantine_report( array( 'kind' => 'role_changed', 'login' => $this->quarantine_login( $user_id ), 'to' => (string) $role, 'from' => implode( ',', (array) $old_roles ) ) );
	}

	public function quarantine_user_deleted( $user_id ): void {
		$this->quarantine_report( array( 'kind' => 'user_deleted', 'login' => $this->quarantine_login( $user_id ) ) );
	}

	/** An administrator's email or password changed — how an account is taken over. Never the values. */
	public function quarantine_profile_updated( $user_id, $old = null ): void {
		$u = get_userdata( (int) $user_id );
		if ( ! $u || ! in_array( 'administrator', (array) $u->roles, true ) || ! is_object( $old ) ) {
			return;
		}
		if ( isset( $old->user_email ) && (string) $old->user_email !== (string) $u->user_email ) {
			$domain = strpos( (string) $u->user_email, '@' ) !== false ? substr( strrchr( (string) $u->user_email, '@' ), 1 ) : '';
			$this->quarantine_report( array( 'kind' => 'admin_email_changed', 'login' => (string) $u->user_login, 'to' => $domain ) );
		}
		if ( isset( $old->user_pass ) && (string) $old->user_pass !== (string) $u->user_pass ) {
			$this->quarantine_report( array( 'kind' => 'admin_password_changed', 'login' => (string) $u->user_login ) );
		}
	}

	/** A value safe to report for a watched option: an email becomes its domain, the rest is short text. */
	private function quarantine_option_value( string $name, $value ): string {
		$v = is_scalar( $value ) ? (string) $value : '';
		if ( 'admin_email' === $name ) {
			return strpos( $v, '@' ) !== false ? substr( strrchr( $v, '@' ), 1 ) : '';
		}
		return substr( $v, 0, 200 );
	}

	/** The hook names in WordPress's cron array. */
	private function cron_hooks( $cron ): array {
		$hooks = array();
		foreach ( (array) $cron as $events ) {
			if ( is_array( $events ) ) {
				foreach ( array_keys( $events ) as $hook ) {
					$hooks[ (string) $hook ] = true;
				}
			}
		}
		return array_keys( $hooks );
	}

	/**
	 * Watched options, and new scheduled tasks — a scheduled task is how deleted malware reinstalls itself.
	 * A task is reported the first time its hook is seen during this quarantine (plugins reschedule the same
	 * one-off tasks all the time), never Relvato's own.
	 */
	public function quarantine_option_updated( $option, $old, $value ): void {
		$option = (string) $option;
		if ( 'cron' === $option ) {
			$state = $this->quarantine_state();
			$seen  = isset( $state['cron_seen'] ) && is_array( $state['cron_seen'] ) ? $state['cron_seen'] : $this->cron_hooks( $old );
			$fresh = array_values( array_diff( $this->cron_hooks( $value ), $seen ) );
			if ( ! $fresh ) {
				return;
			}
			$state['cron_seen'] = array_slice( array_values( array_unique( array_merge( $seen, $fresh ) ) ), -500 );
			update_option( 'relvato_quarantine', $state, true );
			foreach ( array_slice( $fresh, 0, 10 ) as $hook ) {
				if ( 0 !== strpos( $hook, 'relvato_' ) ) {
					$this->quarantine_report( array( 'kind' => 'cron_added', 'hook' => substr( $hook, 0, 120 ) ) );
				}
			}
			return;
		}
		if ( ! in_array( $option, self::QUARANTINE_OPTIONS, true ) || $old === $value ) {
			return;
		}
		$this->quarantine_report( array( 'kind' => 'option_changed', 'name' => $option, 'from' => $this->quarantine_option_value( $option, $old ), 'to' => $this->quarantine_option_value( $option, $value ) ) );
	}

	/** Someone saved a file in WordPress's theme / plugin editor (the request, before WordPress handles it). */
	public function quarantine_editor_save(): void {
		$save = $this->editor_save_request(); // capability + WordPress's own nonce for this save (1.77.0)
		if ( $save ) {
			$this->quarantine_report( array( 'kind' => 'editor_save', 'file' => substr( $save['file'], 0, 200 ), 'target' => substr( $save['target'], 0, 120 ), 'login' => $this->quarantine_login( get_current_user_id() ) ) );
		}
	}

	/** A file a server can run, uploaded through WordPress. Reported, not blocked — WordPress decides. */
	public function quarantine_upload( $file ) {
		$name = is_array( $file ) && isset( $file['name'] ) ? (string) $file['name'] : '';
		$ext  = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( '' !== $name && in_array( $ext, self::QUARANTINE_EXEC_EXT, true ) ) {
			$this->quarantine_report( array( 'kind' => 'php_upload', 'file' => substr( sanitize_file_name( $name ), 0, 200 ), 'login' => $this->quarantine_login( get_current_user_id() ) ) );
		}
		return $file;
	}

	/**
	 * Relvato sets (or ends) the quarantine watch and — every ~10 minutes — asks for the fingerprint: what changed in the
	 * risky places since the last call. Token-gated like every endpoint. Monitoring only (1.77.0): it changes how closely
	 * the plugin reports, never the site — the auto-update pause is the administrator's tick box (admin_quarantine_pause).
	 * A new session starts a fresh baseline; an ended one clears everything.
	 */
	public function rest_quarantine_watch( $request ) {
		// 1.69.0: a quarantine lasts at most a week — Relvato's own limit, plus a day of slack.
		$until   = min( (int) $request->get_param( 'until' ), time() + 8 * DAY_IN_SECONDS );
		$session = substr( sanitize_text_field( (string) $request->get_param( 'session' ) ), 0, 64 );
		if ( $until <= time() ) {
			delete_option( 'relvato_quarantine' );
			delete_option( 'relvato_fp_baseline' );
			delete_option( 'relvato_quarantine_pause' ); // the pause belongs to this quarantine
			return new WP_REST_Response( array( 'ok' => true, 'active' => false ), 200 );
		}
		$state = $this->quarantine_state();
		$fresh = empty( $state['session'] ) || $state['session'] !== $session;
		if ( $fresh ) {
			delete_option( 'relvato_fp_baseline' ); // a new session compares against the site as it is now
			delete_option( 'relvato_quarantine_pause' ); // and starts with auto-updates running until an administrator pauses them
		}
		$state = array(
			'until'       => $until,
			'session'     => $session,
			'cron_seen'   => $fresh || empty( $state['cron_seen'] ) ? $this->cron_hooks( $this->cron_all() ) : $state['cron_seen'],
		);
		update_option( 'relvato_quarantine', $state, true );
		$out = array( 'ok' => true, 'active' => true, 'until' => $until, 'paused' => $this->updates_paused() );
		if ( $request->get_param( 'fingerprint' ) ) {
			$out['fingerprint'] = $this->quarantine_fingerprint( $fresh );
		}
		return new WP_REST_Response( $out, 200 );
	}

	/** Where reinfection lands, cheapest and likeliest first: [name, directory, recursive, which files]. */
	private function fingerprint_scopes(): array {
		$root    = trailingslashit( ABSPATH );
		$content = defined( 'WP_CONTENT_DIR' ) ? trailingslashit( WP_CONTENT_DIR ) : $root . 'wp-content/';
		$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir( null, false ) : array();
		return array(
			array( 'root', $root, false, 'all' ),
			array( 'wp-content', $content, false, 'all' ),
			array( 'mu-plugins', defined( 'WPMU_PLUGIN_DIR' ) ? trailingslashit( WPMU_PLUGIN_DIR ) : $content . 'mu-plugins/', true, 'all' ),
			array( 'uploads', ! empty( $uploads['basedir'] ) ? trailingslashit( $uploads['basedir'] ) : $content . 'uploads/', true, 'exec' ),
			array( 'themes', function_exists( 'get_theme_root' ) ? trailingslashit( get_theme_root() ) : $content . 'themes/', true, 'code' ),
			array( 'plugins', defined( 'WP_PLUGIN_DIR' ) ? trailingslashit( WP_PLUGIN_DIR ) : $content . 'plugins/', true, 'php' ),
			array( 'core', $root . 'wp-includes/', true, 'php' ),
			array( 'core-admin', $root . 'wp-admin/', true, 'php' ),
		);
	}

	private function fingerprint_wants( string $filter, string $name ): bool {
		if ( '.htaccess' === $name || '.user.ini' === $name || 'all' === $filter ) {
			return true;
		}
		$ext = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( 'exec' === $filter ) {
			return in_array( $ext, self::QUARANTINE_EXEC_EXT, true );
		}
		if ( 'code' === $filter ) {
			return 'php' === $ext || 'js' === $ext;
		}
		return 'php' === $ext;
	}

	/**
	 * Size and modified time of every file of interest under $dir — never contents. Keys and values are short
	 * hashes, so the stored baseline stays small; $paths maps this scan's keys back to their paths. False when
	 * the time budget ran out (the scope is left for next time rather than half-compared).
	 */
	private function fingerprint_scan( string $dir, bool $recursive, string $filter, array &$sigs, array &$paths, float $deadline ): bool {
		if ( ! is_dir( $dir ) ) {
			return true;
		}
		$root = trailingslashit( ABSPATH );
		try {
			if ( $recursive ) {
				$inner = new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS );
				$skip  = new RecursiveCallbackFilterIterator( $inner, static function ( $f ) {
					return ! ( $f->isDir() && in_array( $f->getFilename(), array( 'node_modules', '.git', 'cache', 'relvato-backups' ), true ) );
				} );
				// 1.69.0: CATCH_GET_CHILD — an unreadable sub-folder is skipped and the walk goes on. Before, it ended the walk
				// and the scope still counted as complete, so whatever came after it was never compared.
				$it = new RecursiveIteratorIterator( $skip, RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
			} else {
				$it = new FilesystemIterator( $dir, FilesystemIterator::SKIP_DOTS );
			}
			$n = 0;
			foreach ( $it as $f ) {
				if ( ( ++$n % 500 ) === 0 && microtime( true ) > $deadline ) {
					return false;
				}
				if ( ! $f->isFile() || ! $this->fingerprint_wants( $filter, $f->getFilename() ) ) {
					continue;
				}
				$path  = str_replace( '\\', '/', (string) $f->getPathname() );
				$rel   = 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
				$key   = substr( md5( $rel ), 0, 12 );
				$sigs[ $key ]  = substr( md5( $f->getMTime() . ':' . $f->getSize() ), 0, 8 );
				$paths[ $key ] = $rel;
			}
		} catch ( \Exception $e ) {
			return true; // unreadable directory: nothing to compare
		}
		return true;
	}

	private function fingerprint_state(): array {
		// From the database (1.24.0), so an admin hidden from the Users screen still counts as a roster change.
		$admins = array();
		foreach ( $this->privileged_accounts_now() as $p ) {
			if ( in_array( 'administrator', $p['via'], true ) ) {
				$admins[ (string) $p['login'] ] = implode( ',', $p['roles'] );
			}
		}
		$options = array();
		foreach ( self::QUARANTINE_OPTIONS as $name ) {
			$options[ $name ] = $this->quarantine_option_value( $name, get_option( $name ) );
		}
		return array( 'admins' => $admins, 'options' => $options, 'cron' => $this->cron_hooks( $this->cron_all() ) );
	}

	private function fingerprint_load(): array {
		$raw = get_option( 'relvato_fp_baseline', '' );
		if ( ! is_string( $raw ) || '' === $raw ) {
			return array();
		}
		// 1.70.0: plain JSON. A baseline an earlier version stored compressed ("gz:…") is dropped: the next fingerprint
		// becomes the new baseline (a quarantine running across the update compares from then on).
		$data = 0 === strpos( $raw, 'gz:' ) ? null : json_decode( $raw, true );
		return is_array( $data ) ? $data : array();
	}

	private function fingerprint_save( array $data ): void {
		update_option( 'relvato_fp_baseline', (string) wp_json_encode( $data ), false ); // not autoloaded: read only by quarantine requests
	}

	/**
	 * What changed since the last fingerprint: files added or changed in each scope (paths, capped), how many
	 * went away, administrators added / removed / re-roled, watched options, new scheduled tasks. The first
	 * call of a session only records the baseline.
	 */
	public function quarantine_fingerprint( bool $reset = false ): array {
		$deadline = microtime( true ) + 8.0;
		$base     = $reset ? array() : $this->fingerprint_load();
		$files    = isset( $base['files'] ) && is_array( $base['files'] ) ? $base['files'] : array();
		$changes  = array();
		$skipped  = array();
		$scanned  = 0;
		foreach ( $this->fingerprint_scopes() as list( $scope, $dir, $recursive, $filter ) ) {
			$sigs  = array();
			$paths = array();
			if ( microtime( true ) > $deadline || ! $this->fingerprint_scan( $dir, $recursive, $filter, $sigs, $paths, $deadline ) ) {
				$skipped[] = $scope; // keeps its old baseline; compared on a later call
				continue;
			}
			$scanned += count( $sigs );
			if ( isset( $files[ $scope ] ) && is_array( $files[ $scope ] ) ) {
				$old = $files[ $scope ];
				foreach ( $sigs as $k => $sig ) {
					if ( count( $changes ) >= 300 ) {
						break;
					}
					if ( ! isset( $old[ $k ] ) ) {
						$changes[] = array( 'kind' => 'file_added', 'scope' => $scope, 'path' => $paths[ $k ] );
					} elseif ( $old[ $k ] !== $sig ) {
						$changes[] = array( 'kind' => 'file_changed', 'scope' => $scope, 'path' => $paths[ $k ] );
					}
				}
				$gone = count( array_diff_key( $old, $sigs ) );
				if ( $gone ) {
					$changes[] = array( 'kind' => 'files_removed', 'scope' => $scope, 'count' => $gone );
				}
			}
			$files[ $scope ] = $sigs;
		}
		$now = $this->fingerprint_state();
		if ( isset( $base['state'] ) && is_array( $base['state'] ) ) {
			$was = $base['state'];
			foreach ( $now['admins'] as $login => $roles ) {
				if ( ! isset( $was['admins'][ $login ] ) ) {
					$changes[] = array( 'kind' => 'admin_added', 'login' => (string) $login );
				}
			}
			foreach ( (array) ( $was['admins'] ?? array() ) as $login => $roles ) {
				if ( ! isset( $now['admins'][ $login ] ) ) {
					$changes[] = array( 'kind' => 'admin_removed', 'login' => (string) $login );
				}
			}
			foreach ( $now['options'] as $name => $value ) {
				if ( isset( $was['options'][ $name ] ) && $was['options'][ $name ] !== $value ) {
					$changes[] = array( 'kind' => 'option_changed', 'name' => (string) $name, 'from' => (string) $was['options'][ $name ], 'to' => (string) $value );
				}
			}
			foreach ( array_diff( $now['cron'], (array) ( $was['cron'] ?? array() ) ) as $hook ) {
				if ( 0 !== strpos( (string) $hook, 'relvato_' ) ) {
					$changes[] = array( 'kind' => 'cron_added', 'hook' => substr( (string) $hook, 0, 120 ) );
				}
			}
		}
		$this->fingerprint_save( array( 'files' => $files, 'state' => $now ) );
		// Updates that changed files moments ago but whose event is still waiting to be sent (debounced):
		// Relvato needs them to tell an update's files from an intruder's.
		$pending_updates = array();
		$pending         = get_transient( 'relvato_pending_events' );
		foreach ( is_array( $pending ) ? $pending : array() as $e ) {
			if ( is_array( $e ) && 'upgrade' === ( $e['reason'] ?? '' ) ) {
				foreach ( (array) ( $e['targets'] ?? array() ) as $slug ) {
					$pending_updates[] = array( 'type' => (string) ( $e['type'] ?? '' ), 'slug' => (string) $slug );
				}
			}
		}
		return array( 'baseline' => ! isset( $base['state'] ), 'files' => $scanned, 'skipped' => $skipped, 'changes' => $changes, 'pending_updates' => $pending_updates );
	}

	/* ------------- Plugin arrivals (which plugins came in through WordPress) ------------- */

	/**
	 * The plugins WordPress knows it installed: file => 'baseline' (already there when Relvato started
	 * watching) or 'wordpress' (installed through WordPress since — the Plugins screen, an upload, WP-CLI, an
	 * update service). Primed once from what is installed; a plugin that turns up later without an install
	 * is what the file-integrity check reports.
	 */
	public function plugin_arrivals() {
		$rec = get_option( 'relvato_plugin_arrivals', false );
		if ( is_array( $rec ) && isset( $rec['known'] ) && is_array( $rec['known'] ) ) {
			return $rec;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$rec = array( 'since' => gmdate( 'Y-m-d\TH:i:s\Z' ), 'known' => array_fill_keys( array_keys( get_plugins() ), 'baseline' ) );
		update_option( 'relvato_plugin_arrivals', $rec, false );
		return $rec;
	}

	/** After a plugin install or update through WordPress: record what it brought in. */
	public function note_plugin_arrival( $upgrader, $hook_extra ): void {
		if ( 'plugin' !== ( $hook_extra['type'] ?? null ) ) {
			return;
		}
		$rec   = $this->plugin_arrivals();
		$files = (array) ( $hook_extra['plugins'] ?? array() );
		if ( ! empty( $hook_extra['plugin'] ) ) {
			$files[] = (string) $hook_extra['plugin'];
		}
		// An install carries no file list; the upgrader knows which plugin it just unpacked.
		if ( is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
			$info = $upgrader->plugin_info();
			if ( $info ) {
				$files[] = (string) $info;
			}
		}
		foreach ( $files as $f ) {
			if ( '' !== $f ) {
				$rec['known'][ $f ] = 'wordpress';
			}
		}
		update_option( 'relvato_plugin_arrivals', $rec, false );
	}

	public function forget_plugin_arrival( $plugin_file, $deleted = true ): void {
		if ( ! $deleted ) {
			return;
		}
		$rec = $this->plugin_arrivals();
		unset( $rec['known'][ (string) $plugin_file ] );
		update_option( 'relvato_plugin_arrivals', $rec, false );
	}

	/**
	 * Security, login-protection and two-factor plugins by folder: for spotting one renamed to switch it off, and
	 * (1.69.0) the plugins a remote fix never deactivates — core safe-change.ts SECURITY_PLUGINS is the same list.
	 */
	const SECURITY_PLUGINS = array(
		'wordfence'                         => 'Wordfence',
		'sucuri-scanner'                    => 'Sucuri Security',
		'better-wp-security'                => 'Solid Security',
		'ithemes-security-pro'              => 'Solid Security Pro',
		'all-in-one-wp-security-and-firewall' => 'All-In-One Security',
		'wp-cerber'                         => 'WP Cerber',
		'ninjafirewall'                     => 'NinjaFirewall',
		'malcare-security'                  => 'MalCare',
		'defender-security'                 => 'Defender',
		'wp-defender'                       => 'Defender Pro',
		'wp-simple-firewall'                => 'Shield Security',
		'bulletproof-security'              => 'BulletProof Security',
		'security-malware-firewall'         => 'CleanTalk Security',
		'secupress'                         => 'SecuPress',
		'gotmls'                            => 'Anti-Malware Security',
		'jetpack-protect'                   => 'Jetpack Protect',
		'patchstack'                        => 'Patchstack',
		'wordfence-login-security'          => 'Wordfence Login Security',
		'limit-login-attempts-reloaded'     => 'Limit Login Attempts Reloaded',
		'wp-2fa'                            => 'WP 2FA',
		'two-factor'                        => 'Two Factor',
		'block-bad-queries'                 => 'BBQ Firewall',
		'security-ninja'                    => 'Security Ninja',
		'really-simple-ssl'                 => 'Really Simple Security',
		'loginizer'                         => 'Loginizer',
		'wps-hide-login'                    => 'WPS Hide Login',
		'two-factor-authentication'         => 'Two Factor Authentication',
		'google-authenticator'              => 'Google Authenticator',
		'miniorange-2-factor-authentication' => 'miniOrange 2-Factor',
	);

	/**
	 * What a plugin inventory says about how each plugin got there (1.15.0):
	 *  - unexplained: on disk, but not installed through WordPress since Relvato started watching;
	 *  - hidden: installed, but filtered out of the Plugins screen (all_plugins) — malware hides itself so;
	 *  - security_disabled: a security plugin's folder renamed ("wordfence.disabled_1"), which makes WordPress
	 *    switch it off without the deactivation anyone would notice.
	 * $all is get_plugins(); $shown what the Plugins screen lists; $entries the names in the plugins folder.
	 */
	public function plugin_arrival_report( $all, $shown, $known, $entries ) {
		$self        = plugin_basename( __FILE__ );
		$unexplained = array();
		$hidden      = array();
		foreach ( $all as $file => $m ) {
			if ( $file === $self ) {
				continue;
			}
			$row = array( 'file' => (string) $file, 'name' => ! empty( $m['Name'] ) ? (string) $m['Name'] : (string) $file, 'version' => isset( $m['Version'] ) ? (string) $m['Version'] : '' );
			if ( ! isset( $known[ $file ] ) ) {
				$unexplained[] = $row;
			}
			if ( ! isset( $shown[ $file ] ) ) {
				$hidden[] = $row;
			}
		}
		$disabled = array();
		foreach ( $entries as $entry ) {
			$entry = (string) $entry;
			if ( isset( self::SECURITY_PLUGINS[ $entry ] ) ) {
				continue; // the plugin itself, or another one on the list
			}
			foreach ( self::SECURITY_PLUGINS as $slug => $name ) {
				// A dot never appears in a wordpress.org folder name; a separator plus a switched-off word or a
				// number is the other way it's done ("wordfence-old", "wordfence_2").
				if ( 0 === stripos( $entry, $slug . '.' ) || preg_match( '/^' . preg_quote( $slug, '/' ) . '[-_~ ]+(disabled?|deactivated?|old|bak|backup|off|orig|tmp|temp|copy|\d)/i', $entry ) ) {
					$disabled[] = array( 'dir' => $entry, 'slug' => $slug, 'name' => $name );
					break;
				}
			}
		}
		return array( 'unexplained' => array_slice( $unexplained, 0, 50 ), 'hidden' => array_slice( $hidden, 0, 50 ), 'security_disabled' => array_slice( $disabled, 0, 20 ) );
	}

	/**
	 * 1.78.0: PHP in wp-content/plugins that isn't a plugin WordPress can list — a folder (or a loose file) with no plugin
	 * header. WordPress never shows it in the Plugins screen, so code planted there stays out of sight; a hacked site in
	 * the wild had its loader in "background-image-cropper". A leftover of a half-deleted plugin looks the same, which
	 * is why it's reported for the owner to check, by folder name, PHP file count and the newest file's date.
	 * $all = get_plugins(). Bounded: 20 folders, 2,000 entries walked per folder.
	 */
	public function headerless_plugin_dirs( $all, $dir ) {
		$dir    = rtrim( str_replace( '\\', '/', (string) $dir ), '/' );
		$listed = array();
		foreach ( array_keys( (array) $all ) as $file ) {
			$listed[ false === strpos( $file, '/' ) ? $file : strtok( $file, '/' ) ] = true;
		}
		$out   = array();
		$names = is_dir( $dir ) ? scandir( $dir ) : false;
		foreach ( is_array( $names ) ? $names : array() as $name ) {
			if ( count( $out ) >= 20 ) { break; }
			if ( '.' === $name || '..' === $name || 'index.php' === strtolower( $name ) || isset( $listed[ $name ] ) ) { continue; }
			$path = $dir . '/' . $name;
			if ( is_file( $path ) ) {
				if ( preg_match( '/\.(php\d?|phtml|phar|pht|inc)$/i', $name ) ) {
					$out[] = array( 'dir' => $name, 'php_files' => 1, 'modified' => gmdate( 'c', (int) filemtime( $path ) ) );
				}
				continue;
			}
			if ( ! is_dir( $path ) ) { continue; }
			$count  = 0;
			$newest = 0;
			$seen   = 0;
			try {
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $path, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
				foreach ( $it as $f ) {
					if ( ++$seen > 2000 ) { break; }
					if ( $this->is_runnable_file( $f->getPathname(), $f->getFilename() ) ) {
						$count++;
						$newest = max( $newest, (int) $f->getMTime() );
					}
				}
			} catch ( \Exception $e ) {
				continue;
			}
			if ( $count > 0 ) {
				$out[] = array( 'dir' => $name, 'php_files' => $count, 'modified' => gmdate( 'c', $newest ) );
			}
		}
		return $out;
	}

	/* --------------------- Version snapshot (for from→to reporting) --------------------- */

	/**
	 * Human name + current version for a plugin file. Reads the header from disk via get_plugin_data
	 * (not the request-cached get_plugins), so the version is accurate right after an update completes.
	 */
	private function plugin_meta( string $file ): array {
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$path = WP_PLUGIN_DIR . '/' . $file;
		$m    = is_file( $path ) ? get_plugin_data( $path, false, false ) : array();
		return array(
			'name'    => ! empty( $m['Name'] ) ? $m['Name'] : $this->slug_to_name( $file ),
			'version' => ! empty( $m['Version'] ) ? $m['Version'] : null,
		);
	}

	/** Prettify a plugin path / theme slug: "woocommerce/woocommerce.php" → "Woocommerce". */
	private function slug_to_name( string $slug ): string {
		$base = preg_replace( '/\.php$/', '', explode( '/', $slug )[0] );
		$base = trim( str_replace( array( '-', '_' ), ' ', (string) $base ) );
		return '' !== $base ? ucwords( $base ) : $slug;
	}

	/**
	 * Build per-target change detail for an upgrade, diffing the NEW (on-disk) version against the
	 * stored snapshot to get from→to, then refreshing the snapshot for those targets.
	 */
	private function describe_upgrade( string $type, array $targets ): array {
		$snap    = get_option( 'relvato_version_snapshot', array() );
		$snap    = is_array( $snap ) ? $snap : array();
		$changes = array();
		// 1.68.0: a snapshot written here before the admin primer ran (an update by WP-CLI first) had no core version, and
		// the next admin request reported WordPress "updated" from nothing to the version it already ran.
		if ( 'core' !== $type && ! isset( $snap['core'] ) ) {
			$snap['core'] = (string) get_bloginfo( 'version' );
		}

		if ( 'core' === $type ) {
			$to        = get_bloginfo( 'version' );
			$changes[] = array( 'slug' => 'wordpress', 'name' => 'WordPress', 'from' => $snap['core'] ?? null, 'to' => $to );
			$snap['core'] = $to;
		} elseif ( 'plugin' === $type ) {
			foreach ( $targets as $file ) {
				$meta      = $this->plugin_meta( (string) $file );
				$from      = $this->pre_install_versions[ $file ] ?? ( $snap['plugins'][ $file ] ?? null );
				$changes[] = array( 'slug' => $file, 'name' => $meta['name'], 'from' => $from, 'to' => $meta['version'] );
				if ( null !== $meta['version'] ) {
					$snap['plugins'][ $file ] = $meta['version'];
				}
			}
		} elseif ( 'theme' === $type ) {
			foreach ( $targets as $slug ) {
				$theme     = wp_get_theme( (string) $slug );
				$to        = $theme->exists() ? $theme->get( 'Version' ) : null;
				$name      = $theme->exists() ? $theme->get( 'Name' ) : $this->slug_to_name( (string) $slug );
				$changes[] = array( 'slug' => $slug, 'name' => $name, 'from' => $snap['themes'][ $slug ] ?? null, 'to' => $to );
				if ( null !== $to ) {
					$snap['themes'][ $slug ] = $to;
				}
			}
		}

		update_option( 'relvato_version_snapshot', $snap, false );
		return $changes;
	}

	/**
	 * Detect a WordPress CORE version change by comparing the live version to the stored snapshot on a
	 * normal admin request. Unlike the upgrader hook, get_bloginfo('version') here is authoritative (the
	 * new wp-includes/version.php is loaded for this request), so the reported "to" is the REAL new
	 * version. Fires one change event and advances the snapshot. Also catches background/minor
	 * auto-updates and any out-of-band version change.
	 */
	public function maybe_detect_core_change(): void {
		$snap = get_option( 'relvato_version_snapshot', false );
		if ( false === $snap || ! is_array( $snap ) ) {
			return; // not primed yet — the primer (same hook, registered first) sets the baseline
		}
		$current = (string) get_bloginfo( 'version' );
		$prev    = isset( $snap['core'] ) ? (string) $snap['core'] : '';
		if ( '' === $current || $current === $prev ) {
			return;
		}
		// Advance the snapshot BEFORE queueing, so a failed enqueue can't re-fire this on every request.
		$snap['core'] = $current;
		update_option( 'relvato_version_snapshot', $snap, false );
		$this->queue_event( array(
			'reason'  => 'upgrade',
			'type'    => 'core',
			'action'  => 'update',
			'targets' => array( 'wordpress' ),
			'changes' => array( array( 'slug' => 'wordpress', 'name' => 'WordPress', 'from' => ( '' !== $prev ? $prev : null ), 'to' => $current ) ),
		) );
	}

	/** Record every installed plugin/theme/core version once, so the first later update can diff against it. */
	public function maybe_prime_version_snapshot(): void {
		if ( false !== get_option( 'relvato_version_snapshot', false ) ) {
			return; // already primed
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = array();
		foreach ( get_plugins() as $file => $m ) {
			if ( ! empty( $m['Version'] ) ) {
				$plugins[ $file ] = $m['Version'];
			}
		}
		$themes = array();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$themes[ $slug ] = $theme->get( 'Version' );
		}
		update_option( 'relvato_version_snapshot', array(
			'plugins' => $plugins,
			'themes'  => $themes,
			'core'    => get_bloginfo( 'version' ),
		), false );
	}

	/** WooCommerce updates itself silently sometimes; catch version drift. */
	public function detect_woocommerce_version_change(): void {
		if ( ! defined( 'WC_VERSION' ) ) {
			return;
		}
		$seen = get_option( 'relvato_last_wc_version' );
		if ( $seen !== WC_VERSION ) {
			update_option( 'relvato_last_wc_version', WC_VERSION, true ); // read on every request (1.68.0: autoloaded)
			if ( false !== $seen ) { // don't fire on first install
				$this->queue_event( array(
					'reason'  => 'woocommerce_version',
					'targets' => array( 'woocommerce' ),
					'from'    => $seen,
					'to'      => WC_VERSION,
				) );
			}
		}
	}

	/* ============================ Debounce + dispatch ============================ */

	/**
	 * Run $fn while holding a MySQL advisory lock, so concurrent requests can't clobber the shared
	 * read-modify-write of the pending-events transient (two updates in flight at once → one appends
	 * over the other and an event is lost). Best-effort: if the lock can't be acquired it still runs
	 * $fn (losing a debounced event is better than blocking an admin request). Returns $fn's value.
	 */
	private function with_lock( string $name, callable $fn ) {
		global $wpdb;
		$key = substr( 'relvato_' . $name, 0, 64 ); // MySQL lock names cap at 64 chars.
		$got = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $key, 5 ) );
		try {
			return $fn();
		} finally {
			if ( 1 === $got ) {
				$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $key ) );
			}
		}
	}

	/** Accumulate events into a transient, then schedule a single dispatch. */
	private function queue_event( array $event ): void {
		if ( ! $this->is_configured() || empty( $this->get_option( 'enabled' ) ) ) {
			return;
		}
		// 1.41.0: when it happened and who did it, for the activity log (blank = WordPress itself, e.g. an auto-update).
		$event += array( 'at' => time(), 'actor' => function_exists( 'wp_get_current_user' ) ? (string) wp_get_current_user()->user_login : '' );
		// Serialize the read-modify-write so simultaneous updates don't drop each other's events.
		$this->with_lock( 'pending_events', function () use ( $event ) {
			$pending   = get_transient( 'relvato_pending_events' );
			$pending   = is_array( $pending ) ? $pending : array();
			$pending[] = $event;
			$pending   = array_slice( $pending, -200 ); // a burst never grows the queue (or the request) without bound
			// 1.68.0: kept a day, not 5 minutes. The dispatch runs on WordPress cron, which on many hosts runs every 10-15
			// minutes (DISABLE_WP_CRON + a system cron) or only on the next visit — the queue expired before it, unsent.
			set_transient( 'relvato_pending_events', $pending, DAY_IN_SECONDS );
		} );

		if ( ! wp_next_scheduled( 'relvato_dispatch_event' ) ) {
			wp_schedule_single_event( time() + RELVATO_DEBOUNCE_SECONDS, 'relvato_dispatch_event' );
		}
	}

	public function dispatch_pending_event(): void {
		// Read+clear under the same lock so an append can't slip in between the read and the delete
		// (it would otherwise be deleted unsent). An append arriving after this either made it into
		// $pending, or lands in a fresh transient and schedules its own dispatch.
		$pending = $this->with_lock( 'pending_events', function () {
			$p = get_transient( 'relvato_pending_events' );
			delete_transient( 'relvato_pending_events' );
			return $p;
		} );
		if ( empty( $pending ) || ! $this->is_configured() ) {
			return;
		}

		$body = wp_json_encode( array(
			'site_url'    => home_url(),
			'site_id'     => $this->get_option( 'site_id' ),
			'plugin_ver'  => RELVATO_VERSION,
			'wp_version'  => get_bloginfo( 'version' ),
			'dispatched'  => gmdate( 'c' ),
			'events'      => array_values( $pending ),
		) );

		$signature = hash_hmac( 'sha256', $body, $this->get_option( 'signing_secret' ) );

		wp_remote_post( trailingslashit( $this->get_option( 'endpoint' ) ) . 'api/ingest/event', array(
			'timeout'  => 15,
			'blocking' => false, // fire-and-forget; don't slow the admin request
			'headers'  => array(
				'Content-Type'      => 'application/json',
				'X-Relvato-Signature' => 'sha256=' . $signature,
				'X-Relvato-Site'    => (string) $this->get_option( 'site_id' ),
			),
			'body'     => $body,
		) );
	}

	/* ============================ Trusted-runner gate ============================ */

	/**
	 * If the incoming request carries a valid, unexpired verification token from Relvato,
	 * flag it so themes/plugins can stand down bot challenges for this request.
	 * TODO(spike): confirm this + edge allowlist is enough to clear Cloudflare/WAF.
	 */
	/**
	 * Validate a short-lived signed verify token (base64(payload).hmac, payload = { exp, s? }).
	 *
	 * 1.17.0: tokens carry a scope. The token Relvato's browser sends with page loads is "browse": it may put
	 * the request in verification mode and use the trusted login, nothing else. Every Relvato REST endpoint
	 * needs "api", which only Relvato's own servers send. So a script running in a checked page — one of the
	 * site's own, or one injected into it — can't reach the login credential or the other endpoints
	 * through the browser's token. A token without a scope (from a Relvato release before the split, no longer
	 * minted) is refused by every REST endpoint.
	 */
	public function valid_verify_token( string $header, string $need = 'api' ): bool {
		if ( '' === $header || ! $this->is_configured() ) {
			return false;
		}
		list( $payload_b64, $sig ) = array_pad( explode( '.', $header, 2 ), 2, '' );
		$expected = hash_hmac( 'sha256', $payload_b64, $this->get_option( 'signing_secret' ) );
		if ( ! hash_equals( $expected, $sig ) ) {
			return false;
		}
		$decoded = base64_decode( $payload_b64, true );
		$payload = false === $decoded ? null : json_decode( $decoded, true );
		// Relvato's tokens live 2-5 minutes: one that claims longer is refused (15 minutes allows for clock drift).
		if ( ! is_array( $payload ) || empty( $payload['exp'] ) || (int) $payload['exp'] < time() || (int) $payload['exp'] > time() + 900 ) {
			return false;
		}
		// "api" = Relvato's server-side calls; "browse" = the token its browser carries (it can't open REST routes).
		$scope = isset( $payload['s'] ) ? (string) $payload['s'] : '';
		return 'api' === $need ? 'api' === $scope : in_array( $scope, array( 'api', 'browse' ), true );
	}

	/**
	 * Does this request carry Relvato's signed browser token? Decided once per request, from the header alone, so
	 * it's known before `init` too — some tracking plugins read their on/off filters at plugins_loaded
	 * (test_order_tracking_hooks). maybe_flag_verification_request turns it into RELVATO_VERIFICATION_MODE at init.
	 */
	public function is_verification_request(): bool {
		if ( null === $this->verification_request ) {
			$header                     = isset( $_SERVER['HTTP_X_RELVATO_VERIFY'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_RELVATO_VERIFY'] ) ) : '';
			$this->verification_request = '' !== $header && $this->valid_verify_token( $header, 'browse' );
		}
		return $this->verification_request;
	}

	public function maybe_flag_verification_request(): void {
		if ( ! $this->is_verification_request() ) {
			return;
		}
		if ( ! defined( 'RELVATO_VERIFICATION_MODE' ) ) {
			define( 'RELVATO_VERIFICATION_MODE', true );
		}
		do_action( 'relvato_verification_mode' ); // hooks can toggle Woo test gateways, etc.
		if ( $this->form_tests_enabled() ) {
			$this->form_test_hooks(); // 1.39.0: a contact-form monitor's submission (only when it carries the marker)
		}

		// The 100%-off verification coupon, so card-only stores (no COD) can still place a real, zero-total test order.
		// 1.68.0: it exists only inside a verified request — WooCommerce reads it from this filter, nothing is stored.
		// A stored coupon outlived the plugin whenever deactivation didn't run (its folder deleted by FTP, WooCommerce
		// off at the time), and then only its email restriction — built from the public site id — guarded it.
		add_filter( 'woocommerce_get_shop_coupon_data', array( $this, 'virtual_verification_coupon' ), 10, 2 );

		// Stand down WooCommerce's "Coming soon" / store gate for the trusted runner so it can reach
		// the storefront on staging/pre-launch sites.
		add_filter( 'option_woocommerce_coming_soon', array( $this, 'disable_coming_soon' ), 99 );

		// Token-gated trusted login: establish a session as the dedicated verification user, so the
		// runner can verify authenticated journeys WITHOUT us ever storing the customer's password.
		// Only reachable with a valid signed token; only ever logs in a non-admin customer account.
		if ( isset( $_GET['relvato_login'] ) && ! $this->test_login_enabled() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the request carries Relvato's signed token (checked above)
			header( 'X-Relvato-Off: test_login' ); // Relvato shows the monitor as "Needs setup" instead of failing it
		}
		if ( isset( $_GET['relvato_login'] ) && $this->test_login_enabled() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the request carries Relvato's signed token (checked above)
			$user_id = $this->verification_user_id();
			if ( $user_id <= 0 ) {
				// 1.61.0: no session can start — say so (Relvato shows the reason) rather than serve the page logged out.
				header( 'X-Relvato-Off: verify_user' );
				header( 'X-Relvato-Reason: ' . rawurlencode( substr( $this->verify_user_problem, 0, 300 ) ) );
			}
			if ( $user_id > 0 ) {
				nocache_headers(); // this response sets a session cookie: no page cache or CDN may keep it
				wp_set_current_user( $user_id );
				wp_set_auth_cookie( $user_id, false ); // session cookie, not "remember me"
				$redirect = isset( $_GET['redirect_to'] ) ? esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ) : home_url( '/' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- signed token checked above; wp_safe_redirect keeps it on this site
				wp_safe_redirect( $redirect ); // same-site only
				exit;
			}
		}
	}

	/**
	 * Resolve (or auto-provision) the dedicated verification user. Customer role only, never admin.
	 * Auto-creation is safe: this is only reached after a valid signed token has been verified.
	 */
	public function disable_coming_soon(): string {
		return 'no';
	}

	/* ============================ Test-order hygiene ============================ */

	private function cleanup_enabled(): bool {
		// Default ON (safety) until explicitly turned off in settings.
		return '' !== (string) $this->get_option( 'cleanup_orders', '1' );
	}

	/** Never decrement real inventory for a test order (with "Protect stock & auto-remove" on). */
	public function maybe_block_stock_reduction( $reduce, $order ) {
		if ( $this->cleanup_enabled() && ( defined( 'RELVATO_VERIFICATION_MODE' ) || $this->is_test_order( $order ) ) ) {
			return false;
		}
		return $reduce;
	}

	/**
	 * Is this one of Relvato's test orders? Tagged `_relvato_test` (every order saved during a verified request), or —
	 * for an order placed when the token couldn't be checked — billed to the site's verification inbox
	 * (…@verify.relvato.com) or placed by the verification user. Store owners and other plugins can ask the same
	 * question with relvato_is_test_order( $order ), and widen it with the `relvato_is_test_order` filter.
	 */
	public function is_test_order( $order ): bool {
		if ( is_numeric( $order ) && function_exists( 'wc_get_order' ) ) {
			$order = wc_get_order( $order );
		}
		if ( ! $order instanceof WC_Order ) {
			return false;
		}
		$is_test = '1' === (string) $order->get_meta( '_relvato_test' );
		if ( ! $is_test ) {
			// 1.68.0: this site's exact inbox address — any address at the domain let a shopper's real order be treated
			// as a test (no stock change, no new-order email, moved to Trash).
			$inbox   = strtolower( $this->verification_inbox_address() );
			$email   = strtolower( (string) $order->get_billing_email() );
			$user_id = (int) $order->get_customer_id();
			$is_test = ( '' !== $inbox && $email === $inbox )
				|| ( $user_id > 0 && (bool) get_user_meta( $user_id, 'relvato_verification_user', true ) );
		}
		return (bool) apply_filters( 'relvato_is_test_order', $is_test, $order );
	}

	/** Whether test orders are kept out of tracking plugins (default yes; `relvato_suppress_test_order_tracking`). */
	private function suppress_test_order_tracking(): bool {
		return (bool) apply_filters( 'relvato_suppress_test_order_tracking', true );
	}

	/**
	 * Tag a test order while it's being saved (woocommerce_before_order_object_save — before its first save, so
	 * hooks on woocommerce_new_order already see the tag). An order created during a verified request is a test order;
	 * so is one identified another way (is_test_order). The tracking plugins' "already tracked" meta goes on with it.
	 * Meta only: the save that's under way stores it.
	 */
	public function tag_verification_order( $order ): void {
		if ( ! $order instanceof WC_Order || '1' === (string) $order->get_meta( '_relvato_test' ) ) {
			return;
		}
		// Created during a verified request (an order already in the database, saved in passing — a background job,
		// say — is the store's own), or identified another way.
		if ( ! ( $this->is_verification_request() && ! $order->get_id() ) && ! $this->is_test_order( $order ) ) {
			return;
		}
		$order->update_meta_data( '_relvato_test', '1' );
		if ( $this->suppress_test_order_tracking() ) {
			foreach ( self::TRACKED_META as $key ) {
				if ( ! $order->meta_exists( $key ) ) {
					$order->update_meta_data( $key, '1' );
				}
			}
		}
	}

	/**
	 * After checkout: note on the test order what Relvato did, and — with "Protect stock & auto-remove" on — schedule
	 * its removal AFTER the thank-you page has been served. Accepts an order id (classic checkout) OR a WC_Order
	 * object (block / Store API checkout).
	 */
	public function tag_test_order( $order_or_id ): void {
		$order = is_object( $order_or_id )
			? $order_or_id
			: ( function_exists( 'wc_get_order' ) ? wc_get_order( $order_or_id ) : null );
		if ( ! $order instanceof WC_Order || ! ( defined( 'RELVATO_VERIFICATION_MODE' ) || $this->is_test_order( $order ) ) ) {
			return;
		}
		$order_id = $order->get_id();
		$order->update_meta_data( '_relvato_test', '1' );
		$cleanup = $this->cleanup_enabled();
		$order->add_order_note(
			$cleanup
				? 'Relvato test order — kept out of analytics and ad tracking, stock untouched, will be moved to Trash in a few minutes.'
				: 'Relvato test order — kept out of analytics and ad tracking. Not removed automatically ("Protect stock & auto-remove" is off in Relvato\'s settings).'
		);
		$order->save();
		if ( $cleanup && ! wp_next_scheduled( 'relvato_cleanup_test_order', array( $order_id ) ) ) {
			wp_schedule_single_event( time() + 120, 'relvato_cleanup_test_order', array( $order_id ) );
		}
	}

	/**
	 * Keep test orders out of analytics and ad platforms (1.57.0). A test order is a real WooCommerce order, so every
	 * tracking plugin on the store would report it as a purchase — to GA4, Google Ads (Smart Bidding learns from it),
	 * Meta and the rest, from the thank-you page and from the server. Trashing it later can't take that back.
	 *
	 * Per order (works for every request, cron and admin included): WooCommerce Analytics (10.7+) never records it; Pixel
	 * Manager's browser, conversion-recovery and server-to-server purchase stop; GTM4WP treats it as untrackable; the
	 * "already tracked" meta (TRACKED_META) covers the plugins that check it. Per verified request (the plugins with
	 * no per-order switch): Facebook for WooCommerce, Google Analytics for WooCommerce, Google for WooCommerce,
	 * PixelYourSite and Pinterest stand down, and TikTok's purchase hook is removed. Relvato's browser also blocks the
	 * ad and analytics collection endpoints during an order run, so a plugin not listed here can't send from the page.
	 */
	private function test_order_tracking_hooks(): void {
		add_filter( 'woocommerce_analytics_is_test_order', array( $this, 'filter_analytics_test_order' ), 10, 2 );
		add_filter( 'pmw_conversion_prevention', array( $this, 'filter_pmw_conversion_prevention' ), 10, 2 );
		add_filter( 'pmw_skip_s2s_purchase_event', array( $this, 'filter_pmw_skip_s2s' ), 10, 2 );
		add_filter( 'gtm4wp_purchase_trackable_statuses', array( $this, 'filter_gtm4wp_statuses' ), 10, 2 );
		if ( ! $this->is_verification_request() ) {
			return;
		}
		$off = array( $this, 'filter_tracking_off' );
		$on  = array( $this, 'filter_tracking_on' );
		add_filter( 'facebook_for_woocommerce_integration_pixel_enabled', $off, 99 );
		add_filter( 'woocommerce_ga_disable_tracking', $on, 99 );
		add_filter( 'woocommerce_gla_disable_gtag_tracking', $on, 99 );
		add_filter( 'woocommerce_pinterest_disable_tracking', $on, 99 );
		add_filter( 'pys_disable_by_gdpr', $on, 99 );
		add_filter( 'pys_check_consent_by_gdpr', $off, 99 );
		add_action( 'wp_loaded', array( $this, 'unhook_tiktok_purchase' ) );
	}

	/** WooCommerce Analytics: a test order is never written to its reports (WooCommerce 10.7+ asks this filter). */
	public function filter_analytics_test_order( $is_test, $order = null ) {
		return $is_test || $this->is_test_order( $order );
	}

	/** Pixel Manager: no browser purchase and no conversion recovery for a test order. */
	public function filter_pmw_conversion_prevention( $prevent, $order = null ) {
		if ( $prevent || ! $this->suppress_test_order_tracking() ) {
			return $prevent;
		}
		return null !== $order ? $this->is_test_order( $order ) : $this->is_verification_request();
	}

	/** Pixel Manager Pro: no server-to-server purchase (GA4, Meta, TikTok…) or Google Ads adjustment for a test order. */
	public function filter_pmw_skip_s2s( $skip, $order = null ) {
		return $skip || ( $this->suppress_test_order_tracking() && $this->is_test_order( $order ) );
	}

	/** GTM4WP: a test order's status is never one it tracks (an empty list would mean "the defaults"). */
	public function filter_gtm4wp_statuses( $statuses, $order = null ) {
		return $this->suppress_test_order_tracking() && $this->is_test_order( $order ) ? array( 'relvato-test-order' ) : $statuses;
	}

	/** For "is tracking enabled?" filters during a verified request. */
	public function filter_tracking_off( $value ) {
		return $this->suppress_test_order_tracking() ? false : $value;
	}

	/** For "disable tracking?" filters during a verified request. */
	public function filter_tracking_on( $value ) {
		return $this->suppress_test_order_tracking() ? true : $value;
	}

	/** TikTok for Business has no switch: remove its purchase hooks for a verified request. */
	public function unhook_tiktok_purchase(): void {
		global $wp_filter;
		if ( ! $this->suppress_test_order_tracking() ) {
			return;
		}
		foreach ( array( 'woocommerce_payment_complete', 'woocommerce_thankyou' ) as $hook ) {
			if ( empty( $wp_filter[ $hook ] ) || ! is_object( $wp_filter[ $hook ] ) ) {
				continue;
			}
			foreach ( $wp_filter[ $hook ]->callbacks as $priority => $callbacks ) {
				foreach ( $callbacks as $cb ) {
					$fn = $cb['function'];
					if ( is_array( $fn ) && isset( $fn[1] ) && 'inject_purchase_event' === $fn[1]
						&& ( is_object( $fn[0] ) ? get_class( $fn[0] ) : (string) $fn[0] ) === 'Tt4b_Pixel_Class' ) {
						remove_action( $hook, $fn, $priority );
					}
				}
			}
		}
	}

	/** Trash the tagged test order (recoverable). Runs via wp-cron a couple of minutes later. */
	public function cleanup_test_order( $order_id ): void {
		$order = function_exists( 'wc_get_order' ) ? wc_get_order( $order_id ) : null;
		if ( ! $order || '1' !== (string) $order->get_meta( '_relvato_test' ) ) {
			return;
		}
		$order->delete( false ); // move to Trash
	}

	/**
	 * The verification inbox this site's order-confirmation emails should be sent to
	 * (e.g. `<site_id>@verify.relvato.com`). Relvato monitors it to verify email delivery.
	 * Empty if the site isn't configured yet.
	 */
	private function verification_inbox_address(): string {
		$site_id = trim( (string) $this->get_option( 'site_id' ) );
		$domain  = apply_filters( 'relvato_inbox_domain', 'verify.relvato.com' );
		return '' !== $site_id ? $site_id . '@' . $domain : '';
	}

	/**
	 * The Relvato verification coupon, as a virtual coupon (1.68.0): 100% off and free shipping for Relvato's own inbox
	 * address. WooCommerce asks this filter before it looks a code up, and the filter is only added inside a verified
	 * request (maybe_flag_verification_request) — so for anyone else the code doesn't exist, plugin active or not.
	 */
	public function virtual_verification_coupon( $data, $code ) {
		if ( false !== $data || self::VERIFICATION_COUPON !== strtolower( (string) $code ) || ! defined( 'RELVATO_VERIFICATION_MODE' ) ) {
			return $data;
		}
		$email = strtolower( $this->verification_inbox_address() );
		return array(
			'discount_type'      => 'percent',
			'amount'             => 100,
			'individual_use'     => true,
			'free_shipping'      => true,
			'email_restrictions' => '' !== $email ? array( $email ) : array(),
		);
	}

	/** Remove the coupon earlier versions stored (once per site, from 1.68.0 on) — the virtual one replaces it. */
	public function maybe_drop_stored_coupon(): void {
		if ( '1' === get_option( 'relvato_coupon_virtual' ) || ! function_exists( 'wc_get_coupon_id_by_code' ) ) {
			return;
		}
		self::delete_verification_coupons();
		update_option( 'relvato_coupon_virtual', '1', true );
	}

	/**
	 * The verification coupon applies only inside a verified Relvato request (1.17.0). Its email restriction
	 * alone didn't lock it: WooCommerce checks that against the billing email a shopper TYPES, and the address
	 * is built from the site id the Web Vitals beacon prints on every page — so anyone could place a free order.
	 * WooCommerce validates coupons again when the order is placed, which is also a verified request for
	 * Relvato's runner, and never is for a shopper.
	 */
	public function restrict_verification_coupon( $valid, $coupon ) {
		if ( ! $valid || ! is_object( $coupon ) || ! method_exists( $coupon, 'get_code' ) ) {
			return $valid;
		}
		if ( self::VERIFICATION_COUPON !== strtolower( (string) $coupon->get_code() ) ) {
			return $valid;
		}
		return defined( 'RELVATO_VERIFICATION_MODE' );
	}

	const VERIFICATION_COUPON = 'relvato-verify';

	/** Delete every copy of the verification coupon (deactivation, uninstall). */
	public static function delete_verification_coupons(): void {
		if ( ! function_exists( 'wc_get_coupon_id_by_code' ) ) {
			return;
		}
		for ( $i = 0; $i < 10; $i++ ) {
			$id = (int) wc_get_coupon_id_by_code( self::VERIFICATION_COUPON );
			if ( $id <= 0 ) {
				break;
			}
			// 1.68.0: through WooCommerce's coupon store, which also clears its code → id cache. wp_delete_post() left the
			// cached id behind: the loop kept getting the deleted coupon back, and with a persistent object cache it stuck.
			try {
				( new WC_Coupon( $id ) )->delete( true );
			} catch ( \Throwable $e ) {
				break;
			}
		}
	}

	private function verification_user_id(): int {
		$this->verify_user_problem = '';
		$chosen = $this->get_option( 'verify_user' ); // a username the site owner set in Settings
		$login  = '' !== $chosen ? $chosen : 'relvato-verify';
		$id     = $this->verification_user_for( $login );
		if ( $id > 0 || '' !== $chosen ) {
			return $id; // the owner's own choice is never swapped for another account
		}
		// 1.61.0: "relvato-verify" belongs to someone else (anyone can register a username on a site with open
		// registration) — Relvato uses a test customer of its own under its own name instead of failing every
		// sign-in monitor. The name is made once and kept.
		$fallback = (string) get_option( 'relvato_verify_login', '' );
		if ( '' === $fallback ) {
			$fallback = 'relvato-verify-' . strtolower( wp_generate_password( 6, false, false ) );
			update_option( 'relvato_verify_login', $fallback, false );
		}
		$taken = $this->verify_user_problem;
		$id    = $this->verification_user_for( $fallback );
		if ( $id <= 0 && '' !== $taken ) {
			$this->verify_user_problem = $taken . '; ' . $this->verify_user_problem;
		}
		return $id;
	}

	/** The test customer with this username: found (only when it's Relvato's), or created. 0 = none; see verify_user_problem. */
	private function verification_user_for( string $login ): int {
		// Confirmation emails go to the account email — point it at the Relvato verification inbox
		// so delivery can be verified. Falls back to a dead address if the site isn't configured.
		$email = $this->verification_inbox_address();
		if ( '' === $email ) {
			$email = $login . '@relvato-verify.invalid';
		}

		$user = get_user_by( 'login', $login );
		if ( $user ) {
			// Only an account Relvato created (1.49.0: marked when created). Anyone can register the default username on
			// a site with open registration, and this re-points the account's email at Relvato's inbox and signs it in:
			// an account someone else made, a real customer's included, is never used.
			if ( $this->can_do_more_than_shop( $user ) ) {
				$this->verify_user_problem = sprintf( 'the username "%s" belongs to an account with more than a shopper\'s rights', $login );
				return 0;
			}
			$ours = (bool) get_user_meta( (int) $user->ID, 'relvato_verification_user', true );
			if ( ! $ours && $this->is_legacy_verification_user( $user ) ) {
				update_user_meta( (int) $user->ID, 'relvato_verification_user', 1 );
				$ours = true;
			}
			if ( ! $ours ) {
				$this->verify_user_problem = sprintf( 'the username "%s" belongs to an account Relvato didn\'t create', $login );
				return 0;
			}
			if ( $email !== $user->user_email ) {
				wp_update_user( array( 'ID' => $user->ID, 'user_email' => $email ) );
			}
			$this->sync_verification_billing( (int) $user->ID, $email );
			$this->maybe_confirm_mailpoet_subscriber( $email );
			return (int) $user->ID;
		}

		$user_id = wp_insert_user( array(
			'user_login'   => $login,
			'user_pass'    => wp_generate_password( 24, true ),
			'user_email'   => $email,
			'display_name' => 'Relvato Verify',
			'role'         => get_role( 'customer' ) ? 'customer' : 'subscriber', // WooCommerce's shopper role, else subscriber
		) );
		if ( ! is_wp_error( $user_id ) ) {
			update_user_meta( (int) $user_id, 'relvato_verification_user', 1 );
			$this->sync_verification_billing( (int) $user_id, $email );
		} else {
			$this->verify_user_problem = sprintf( 'WordPress didn\'t create the test customer "%s": %s', $login, wp_strip_all_tags( $user_id->get_error_message() ) );
		}
		$this->maybe_confirm_mailpoet_subscriber( $email );
		return is_wp_error( $user_id ) ? 0 : (int) $user_id;
	}

	/**
	 * Keep the verification user's WooCommerce BILLING email in sync with the inbox. A logged-in checkout
	 * hides/pre-fills the email field, so the order takes its address from the saved billing profile — not
	 * the account email. Without this, a logged-in order's confirmation goes to whatever stale billing
	 * email was saved (often the old `.invalid` placeholder) and never reaches the verification inbox,
	 * showing a false "not delivered". Only sync a real address (never write back `.invalid`).
	 */
	private function sync_verification_billing( int $id, string $email ): void {
		if ( $id <= 0 || '' === $email || false !== strpos( $email, '.invalid' ) ) {
			return;
		}
		update_user_meta( $id, 'billing_email', $email );
		if ( '' === (string) get_user_meta( $id, 'billing_first_name', true ) ) {
			update_user_meta( $id, 'billing_first_name', 'Relvato' );
			update_user_meta( $id, 'billing_last_name', 'Verify' );
		}
	}

	/**
	 * Best-effort: mark the verification address as a confirmed MailPoet subscriber. MailPoet uses double
	 * opt-in and only tolerates unconfirmed addresses for a short grace window before it stops sending —
	 * but the robot inbox can never click a confirmation link, so it would otherwise silently lapse. The
	 * dispatch signal already covers verification if this fails, so any error is swallowed.
	 */
	private function maybe_confirm_mailpoet_subscriber( string $email ): void {
		if ( '' === $email || false !== strpos( $email, '.invalid' ) || ! class_exists( '\\MailPoet\\API\\API' ) ) {
			return;
		}
		// Create the subscriber (as already-subscribed) if it doesn't exist yet, via the public API.
		try {
			$mp    = \MailPoet\API\API::MP( 'v1' );
			$found = null;
			try {
				$found = $mp->getSubscriber( $email );
			} catch ( \Throwable $e ) {
				$found = null;
			}
			if ( null === $found ) {
				$mp->addSubscriber(
					array( 'email' => $email, 'status' => 'subscribed' ),
					array(),
					array( 'send_confirmation_email' => false, 'schedule_welcome_email' => false, 'skip_subscriber_notification' => true )
				);
				return; // created as subscribed — nothing more to do
			}
			if ( isset( $found['status'] ) && 'subscribed' === $found['status'] ) {
				return; // already confirmed
			}
		} catch ( \Throwable $e ) {
			/* fall through to the direct confirm below */
		}
		// Confirm an existing subscriber. MailPoet's public API can't flip unconfirmed→subscribed, and it
		// stops delivering (even transactional) to an unconfirmed address after a short grace window — but
		// the robot inbox can never click a confirmation link. So set the status on MailPoet's own table
		// (stable schema), guarded so it no-ops if the table is absent.
		global $wpdb;
		$table = $wpdb->prefix . 'mailpoet_subscribers';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- targeted status flip on MailPoet's own table.
		if ( $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->update( $table, array( 'status' => 'subscribed' ), array( 'email' => $email ) );
		}
	}

	/** Store-owner notification filter: blank the recipient for verification (test) orders only. */
	public function suppress_admin_email_for_test_order( $recipient, $order ) {
		if ( ! $this->cleanup_enabled() ) {
			return $recipient;
		}
		$is_test = defined( 'RELVATO_VERIFICATION_MODE' ) && RELVATO_VERIFICATION_MODE;
		if ( ! $is_test && is_object( $order ) && method_exists( $order, 'get_meta' ) ) {
			$is_test = '1' === (string) $order->get_meta( '_relvato_test' );
		}
		return $is_test ? '' : $recipient;
	}

	/* ============================ Settings ============================ */

	/* ============================ REST: structured state for the runner ============================ */

	public function register_rest_routes(): void {
		$perm = array( $this, 'rest_verify_permission' );
		register_rest_route( 'relvato/v1', '/cart-state', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_cart_state' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/store-info', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_store_info' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/apply-coupon', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_apply_coupon' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/order-status', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_order_status' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/login-credential', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_login_credential' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/trigger-password-reset', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_trigger_password_reset' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/cleanup-entries', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_cleanup_entries' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/async-health', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_async_health' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/mail-health', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_mail_health' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/file-integrity', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_file_integrity' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/plugin-inventory', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_plugin_inventory' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/outbound', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_outbound' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/order-stats', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_order_stats' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/user-audit', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_user_audit' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/hardening', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_hardening' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/search-verification', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_search_verification' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/exposed-files', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_exposed_files' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/theme-integrity', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_theme_integrity' ), 'permission_callback' => $perm ) );
		// 1.77.0: the quarantine window + fingerprint only (monitoring). Nothing Relvato sends changes the site: fixes, plugin
		// changes and the update pause are applied by an administrator in wp-admin (admin_apply_suggestion).
		register_rest_route( 'relvato/v1', '/quarantine-watch', array( 'methods' => 'POST', 'callback' => array( $this, 'rest_quarantine_watch' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/wp-health', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_wp_health' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/failures', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_failures' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/backups', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_backups' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/forms', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_forms' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/form-test', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_form_test' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/woo-health', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_woo_health' ), 'permission_callback' => $perm ) );
		register_rest_route( 'relvato/v1', '/abilities', array( 'methods' => 'GET', 'callback' => array( $this, 'rest_abilities' ), 'permission_callback' => $perm ) );
	}

	/** Capabilities that make an account administrator-level whatever its role is called: malware creates a custom
	 *  role, or grants these to one account directly, so "role = administrator" alone misses it. */
	const ADMIN_LEVEL_CAPS = array( 'manage_options', 'promote_users', 'create_users', 'delete_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'update_core' );

	/** 1.26.0: editor-level — can publish or edit everyone's content, or post unfiltered HTML (scripts). */
	const EDITOR_LEVEL_CAPS = array( 'edit_others_posts', 'edit_others_pages', 'publish_pages', 'unfiltered_html' );

	/** 1.79.0: editor- or author-level — can publish. Whose last sign-in is kept for dormant editors and authors. */
	const AUTHOR_LEVEL_CAPS = array( 'publish_posts', 'edit_others_posts', 'edit_others_pages', 'publish_pages', 'unfiltered_html' );

	/** 1.79.0: an editor or author unseen this long counts as dormant — the same 90 days as core admin-exposure.ts. */
	const DORMANT_DAYS = 90;

	/**
	 * Which accounts hold administrator-level abilities, from their RAW capabilities (as stored in usermeta):
	 * the administrator role, another role granting an admin-level capability, or such a capability granted to
	 * the account itself. Pure — $rows are [ id, login, display_name, email, registered, caps => [name => bool] ],
	 * $role_caps is role => [cap => bool]. 'via' says how (administrator / role:<name> / cap:<name>). $level: the
	 * capabilities that count (default admin-level; 1.26.0 also asks for editor-level).
	 */
	public function privileged_accounts( $rows, $role_caps, $level = null ) {
		$level = null === $level ? self::ADMIN_LEVEL_CAPS : (array) $level;
		$out   = array();
		foreach ( (array) $rows as $r ) {
			$caps  = isset( $r['caps'] ) && is_array( $r['caps'] ) ? $r['caps'] : array();
			$roles = array();
			$via   = array();
			foreach ( $caps as $name => $granted ) {
				if ( ! $granted ) {
					continue;
				}
				$name = (string) $name;
				if ( isset( $role_caps[ $name ] ) ) {
					$roles[] = $name;
					if ( 'administrator' === $name ) {
						$via[] = 'administrator';
						continue;
					}
					foreach ( $level as $c ) {
						if ( ! empty( $role_caps[ $name ][ $c ] ) ) {
							$via[] = 'role:' . $name;
							break;
						}
					}
				} elseif ( in_array( $name, $level, true ) ) {
					$via[] = 'cap:' . $name;
				}
			}
			if ( ! $via ) {
				continue;
			}
			$email  = isset( $r['email'] ) ? (string) $r['email'] : '';
			$out[] = array(
				'id'           => (int) $r['id'],
				'login'        => (string) $r['login'],
				'display_name' => (string) $r['display_name'],
				'roles'        => $roles,
				'via'          => array_values( array_unique( $via ) ),
				'registered'   => (string) $r['registered'],
				'email_domain' => false !== strpos( $email, '@' ) ? substr( strrchr( $email, '@' ), 1 ) : '',
			);
		}
		return $out;
	}

	/**
	 * Every account with administrator-level abilities, read straight from the database. Not through
	 * get_users()/WP_User_Query: malware hides its backdoor admin from the Users screen by filtering exactly that
	 * query (pre_user_query, users_list_table_query_args), and the roster used to come through it — hidden from
	 * Relvato too. Serialized capabilities are read without allowing objects.
	 */
	private function privileged_accounts_now( $level = null ) {
		global $wpdb;
		$level     = null === $level ? self::ADMIN_LEVEL_CAPS : (array) $level;
		$role_caps = array();
		foreach ( (array) wp_roles()->roles as $name => $def ) {
			$role_caps[ $name ] = isset( $def['capabilities'] ) ? (array) $def['capabilities'] : array();
		}
		// Narrow in SQL to rows naming a privileged role or an admin-level capability (a store can have 100k customers).
		$needles = $level;
		foreach ( $role_caps as $name => $caps ) {
			if ( 'administrator' === $name || array_intersect( $level, array_keys( array_filter( $caps ) ) ) ) {
				$needles[] = $name;
			}
		}
		$needles = array_values( array_unique( $needles ) );
		$like    = implode( ' OR ', array_fill( 0, count( $needles ), 'm.meta_value LIKE %s' ) );
		$args    = array( $wpdb->get_blog_prefix() . 'capabilities' );
		foreach ( $needles as $n ) {
			$args[] = '%' . $wpdb->esc_like( '"' . $n . '"' ) . '%';
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $like is only placeholders.
		$raw  = $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login, u.display_name, u.user_email, u.user_registered, m.meta_value FROM {$wpdb->users} u JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND m.meta_key = %s WHERE ($like) LIMIT 500", $args ), ARRAY_A );
		$rows = array();
		foreach ( (array) $raw as $r ) {
			$v    = (string) $r['meta_value'];
			$caps = is_serialized( $v ) ? @unserialize( $v, array( 'allowed_classes' => false ) ) : null; // phpcs:ignore
			$rows[] = array( 'id' => $r['ID'], 'login' => $r['user_login'], 'display_name' => $r['display_name'], 'email' => $r['user_email'], 'registered' => $r['user_registered'], 'caps' => is_array( $caps ) ? $caps : array() );
		}
		return $this->privileged_accounts( $rows, $role_caps, $level );
	}

	/**
	 * Which of these accounts WordPress's own user query — as the Users screen runs it — leaves out. An account
	 * with admin abilities that exists in the database but not on the Users screen is being hidden: the classic
	 * post-breach backdoor. (A plugin that hides admins from each other on purpose would show here too; rare.)
	 */
	private function hidden_account_ids( $ids ) {
		if ( ! $ids ) {
			return array();
		}
		$args           = apply_filters( 'users_list_table_query_args', array( 'include' => $ids, 'number' => 500, 'count_total' => false ) );
		$args           = is_array( $args ) ? $args : array();
		$args['fields'] = 'ID';
		$visible        = array_map( 'intval', (array) get_users( $args ) );
		return array_values( array_diff( array_map( 'intval', $ids ), $visible ) );
	}

	/** Administrator roster for Relvato's admin-roster audit. Privacy-safe: login/display name/roles/
	 *  registration date + email DOMAIN only — never full email addresses or any other PII. Token-gated;
	 *  the user opts in by adding the Admin-roster journey.
	 *  1.24.0: read from the database (hidden accounts included), plus accounts with admin-level abilities
	 *  under another role, and which of them the Users screen hides. */
	public function rest_user_audit( $request ) {
		$privileged = $this->privileged_accounts_now();
		$hidden     = $this->hidden_account_ids( wp_list_pluck( $privileged, 'id' ) );
		$admins     = array();
		$other      = array();
		foreach ( $privileged as $p ) {
			// 1.14.0: application passwords sign in to the REST API as this account without the login form, so
			// 2FA and login limits never see them — a way back in that survives a password change.
			$p['app_passwords'] = $this->app_passwords_of( (int) $p['id'] );
			$p['hidden']        = in_array( (int) $p['id'], $hidden, true );
			if ( in_array( 'administrator', $p['via'], true ) ) {
				$admins[] = $p;
			} else {
				$other[] = $p;
			}
		}
		// 1.26.0: application passwords on editor-level accounts too — they publish, and with unfiltered_html can put
		// scripts on pages. Only the accounts that have one are sent, and they never count as admins or as hidden.
		$admin_ids = array_map( 'intval', wp_list_pluck( $privileged, 'id' ) );
		$editors   = array();
		foreach ( $this->privileged_accounts_now( self::EDITOR_LEVEL_CAPS ) as $e ) {
			if ( in_array( (int) $e['id'], $admin_ids, true ) ) {
				continue;
			}
			$e['app_passwords'] = $this->app_passwords_of( (int) $e['id'] );
			if ( $e['app_passwords'] ) {
				$editors[] = $e;
				if ( count( $editors ) >= 200 ) {
					break;
				}
			}
		}
		// 1.79.0: whether each administrator has two-factor set up (twofa_status), and the dormant editors and authors.
		$admins = array_slice( $admins, 0, 200 );
		$twofa  = $this->twofa_status( wp_list_pluck( $admins, 'id' ) );
		foreach ( $admins as $i => $a ) {
			$admins[ $i ]['twofa'] = isset( $twofa['by_user'][ (int) $a['id'] ] ) ? $twofa['by_user'][ (int) $a['id'] ] : null;
		}
		$log_on  = $this->activity_log_enabled();
		$dormant = $log_on ? $this->dormant_editors( $admin_ids ) : null;
		return new WP_REST_Response(
			array(
				'admins'      => $this->with_signins( $admins ),
				'admin_count' => count( $privileged ) - count( $other ),
				'twofa_plugins'    => $twofa['readers'],
				'twofa_unreadable' => $twofa['unreadable'],
				// 1.79.0, with the activity log on: since when editors' and authors' sign-ins are known, how many were
				// looked at, and the dormant ones (only those).
				'editor_tracking_since' => $log_on ? ( (int) get_option( 'relvato_editor_tracking_since', 0 ) ?: null ) : null,
				'editors_checked'       => $dormant ? $dormant['checked'] : null,
				'dormant_editors'       => $dormant ? $dormant['dormant'] : null,
				// 1.56.0, with the activity log on: since when sign-ins are known (null = not tracked).
				'login_tracking_since' => $log_on ? ( (int) get_option( 'relvato_login_tracking_since', 0 ) ?: null ) : null,
				'privileged'  => array_slice( $other, 0, 200 ),
				'hidden'      => $hidden,
				'editors'     => $editors,
				'credentials' => $this->login_free_credentials(),
				'source'      => 'db',
			),
			200
		);
	}

	/**
	 * 1.36.0: the site's own health, watched over time — what WordPress's Site Health screen says (its direct tests,
	 * run here on Relvato's schedule instead of only when someone opens the screen) plus the numbers that decide
	 * whether the next update, backup or busy day goes wrong: PHP version, autoloaded options, database size, expired
	 * transients, free disk, a persistent object cache. Read-only. Tests that call out over the network (loopback,
	 * wordpress.org, REST availability) are skipped; each test is isolated, and the whole set stops after a budget.
	 */
	public function rest_wp_health( $request ) {
		global $wpdb;
		$out = array(
			'php'          => PHP_VERSION,
			'mysql'        => method_exists( $wpdb, 'db_server_info' ) ? substr( (string) $wpdb->db_server_info(), 0, 80 ) : '',
			'wp'           => get_bloginfo( 'version' ),
			'object_cache' => function_exists( 'wp_using_ext_object_cache' ) ? (bool) wp_using_ext_object_cache() : false,
			'memory_limit' => (string) ini_get( 'memory_limit' ),
			'autoload'     => $this->site_health_autoload(),
			'db'           => $this->site_health_db(),
			'disk'         => $this->site_health_disk(),
			'tests'        => $this->site_health_tests(),
		);
		return new WP_REST_Response( $out, 200 );
	}

	/** Autoloaded options: total bytes and the five biggest (names only — values can hold anything). */
	private function site_health_autoload() {
		global $wpdb;
		$values = function_exists( 'wp_autoload_values_to_autoload' ) ? (array) wp_autoload_values_to_autoload() : array( 'yes' );
		$in     = implode( ',', array_fill( 0, count( $values ), '%s' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $in is only placeholders.
		$bytes = (int) $wpdb->get_var( $wpdb->prepare( "SELECT SUM(LENGTH(option_value)) FROM {$wpdb->options} WHERE autoload IN ($in)", $values ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$top = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_name AS name, LENGTH(option_value) AS bytes FROM {$wpdb->options} WHERE autoload IN ($in) ORDER BY bytes DESC LIMIT 5", $values ), ARRAY_A );
		$expired = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND option_value < %d", $wpdb->esc_like( '_transient_timeout_' ) . '%', time() ) );
		return array(
			'bytes'              => $bytes,
			'top'                => array_map( function ( $r ) { return array( 'name' => substr( (string) $r['name'], 0, 120 ), 'bytes' => (int) $r['bytes'] ); }, $top ),
			'expired_transients' => $expired,
		);
	}

	/** This site's tables: total size and the five biggest. Null when the host hides information_schema. */
	private function site_health_db() {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT table_name AS name, (data_length + index_length) AS bytes FROM information_schema.TABLES WHERE table_schema = %s AND table_name LIKE %s ORDER BY bytes DESC', DB_NAME, $wpdb->esc_like( $wpdb->prefix ) . '%' ), ARRAY_A );
		if ( ! is_array( $rows ) || ! $rows ) {
			return null;
		}
		$total = 0;
		foreach ( $rows as $r ) {
			$total += (int) $r['bytes'];
		}
		return array(
			'bytes'  => $total,
			'tables' => count( $rows ),
			'top'    => array_map( function ( $r ) { return array( 'name' => substr( (string) $r['name'], 0, 120 ), 'bytes' => (int) $r['bytes'] ); }, array_slice( $rows, 0, 5 ) ),
		);
	}

	/** Free and total space where wp-content lives. Null when the host disables the functions. */
	private function site_health_disk() {
		$off = array_map( 'trim', explode( ',', (string) ini_get( 'disable_functions' ) ) );
		if ( ! function_exists( 'disk_free_space' ) || in_array( 'disk_free_space', $off, true ) || in_array( 'disk_total_space', $off, true ) ) {
			return null;
		}
		$free  = @disk_free_space( WP_CONTENT_DIR ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- open_basedir can refuse
		$total = @disk_total_space( WP_CONTENT_DIR ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		return ( false === $free || false === $total || $total <= 0 ) ? null : array( 'free' => (float) $free, 'total' => (float) $total );
	}

	/**
	 * WordPress's Site Health direct tests (and those plugins add), as the Site Health screen runs them. Skipped: tests
	 * that make network requests, and the version tests Relvato already reports in its own monitors.
	 */
	private function site_health_tests() {
		if ( ! class_exists( 'WP_Site_Health' ) ) {
			require_once ABSPATH . 'wp-admin/includes/admin.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-site-health.php';
		}
		if ( ! class_exists( 'WP_Site_Health' ) || ! method_exists( 'WP_Site_Health', 'get_tests' ) ) {
			return null;
		}
		$skip   = array( 'rest_availability', 'wordpress_version', 'plugin_version', 'theme_version', 'php_version', 'dotorg_communication', 'loopback_requests', 'https_status', 'background_updates', 'authorization_header', 'page_cache' );
		$health = WP_Site_Health::get_instance();
		$tests  = WP_Site_Health::get_tests();
		$out    = array();
		$until  = microtime( true ) + 15;
		foreach ( isset( $tests['direct'] ) ? (array) $tests['direct'] : array() as $id => $test ) {
			if ( in_array( (string) $id, $skip, true ) || microtime( true ) > $until ) {
				continue;
			}
			$fn = isset( $test['test'] ) ? $test['test'] : null;
			if ( is_string( $fn ) && method_exists( $health, 'get_test_' . $fn ) ) {
				$fn = array( $health, 'get_test_' . $fn );
			}
			if ( ! is_callable( $fn ) ) {
				continue;
			}
			try {
				$r = call_user_func( $fn );
			} catch ( Throwable $e ) {
				continue;
			}
			if ( ! is_array( $r ) || empty( $r['status'] ) ) {
				continue;
			}
			$out[] = array(
				'test'        => substr( (string) ( isset( $r['test'] ) ? $r['test'] : $id ), 0, 80 ),
				'status'      => in_array( $r['status'], array( 'good', 'recommended', 'critical' ), true ) ? $r['status'] : 'recommended',
				'label'       => substr( trim( wp_strip_all_tags( (string) ( isset( $r['label'] ) ? $r['label'] : '' ) ) ), 0, 160 ),
				'description' => substr( trim( preg_replace( '/\s+/', ' ', wp_strip_all_tags( (string) ( isset( $r['description'] ) ? $r['description'] : '' ) ) ) ), 0, 400 ),
				'group'       => isset( $r['badge']['label'] ) ? substr( wp_strip_all_tags( (string) $r['badge']['label'] ), 0, 40 ) : '',
			);
		}
		return $out;
	}

	/* ============================ Silent failures (1.37.0) ============================ */

	/**
	 * PHP fatal errors and emails WordPress failed to send, as they happen, anywhere on the site: wp-admin, AJAX, cron
	 * and REST requests Relvato's browser never makes. Without this they're only in a server log nobody reads (or in
	 * a recovery-mode email to an address nobody watches).
	 *
	 * Fatals are caught from WordPress's own fatal-error handler (the wp_php_error_message filter runs just before it
	 * calls wp_die(), and a shutdown function registered after it would never run), with our own shutdown function as
	 * the fallback when that handler doesn't show its page (output already sent, or the handler disabled).
	 *
	 * Kept as a small ring buffer of signatures (a fatal on every page is one entry with a count, not thousands), read
	 * by the silent-failures monitor; a NEW signature also queues an event so the monitor runs at once.
	 * Never sent: email subjects or bodies, recipient addresses (only their domains), query strings.
	 */
	public function capture_wp_fatal( $message, $error = null ) {
		if ( is_array( $error ) ) {
			$this->record_fatal( $error );
		}
		return $message;
	}

	public function capture_shutdown_fatal(): void {
		$e = error_get_last();
		if ( is_array( $e ) && in_array( (int) $e['type'], array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR ), true ) ) {
			$this->record_fatal( $e );
		}
	}

	private function record_fatal( array $e ): void {
		static $done = false;
		// Once per request; never for WordPress's own sandboxed "will this plugin activate?" check, or mid-update.
		if ( $done || ( defined( 'WP_SANDBOX_SCRAPING' ) && WP_SANDBOX_SCRAPING ) || ( function_exists( 'wp_is_maintenance_mode' ) && wp_is_maintenance_mode() ) ) {
			return;
		}
		$done    = true;
		$file    = isset( $e['file'] ) ? (string) $e['file'] : '';
		$message = isset( $e['message'] ) ? (string) $e['message'] : '';
		$source  = $this->path_source( $file );
		// A crash inside WordPress's own code is usually a plugin's doing: the first plugin or theme in the trace.
		if ( ( 'unknown' === $source || 'core' === $source ) && preg_match( '#/(plugins|themes|mu-plugins)/([^/\s]+)#', wp_normalize_path( $message ), $m ) ) {
			$source = ( 'plugins' === $m[1] ? 'plugin:' : ( 'themes' === $m[1] ? 'theme:' : 'mu-plugin:' ) ) . $m[2];
		}
		$first_line = strtok( $message, "\n" );
		$this->record_failure( array(
			'kind'    => 'php_fatal',
			'source'  => $source,
			'file'    => $this->failure_relpath( $file ) . ( isset( $e['line'] ) ? ':' . (int) $e['line'] : '' ),
			'message' => $this->failure_redact( false === $first_line ? $message : $first_line ),
		) );
	}

	public function capture_mail_failed( $error ): void {
		if ( ! is_wp_error( $error ) ) {
			return;
		}
		$data    = (array) $error->get_error_data();
		$domains = array();
		foreach ( (array) ( isset( $data['to'] ) ? $data['to'] : array() ) as $to ) {
			if ( preg_match( '/@([A-Za-z0-9.-]+)/', (string) $to, $m ) ) {
				$domains[ strtolower( $m[1] ) ] = true;
			}
		}
		// Who sent it: the file that called wp_mail(), and the hook it ran in (e.g. a WooCommerce order email's).
		$source = 'unknown';
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 20 ) as $f ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions
			if ( isset( $f['function'], $f['file'] ) && 'wp_mail' === $f['function'] ) {
				$source = $this->path_source( $f['file'] );
				break;
			}
		}
		$hook = '';
		foreach ( array_reverse( isset( $GLOBALS['wp_current_filter'] ) ? (array) $GLOBALS['wp_current_filter'] : array() ) as $h ) {
			if ( ! in_array( $h, array( 'wp_mail_failed', 'wp_mail', 'phpmailer_init', 'wp_mail_from', 'wp_mail_from_name', 'wp_mail_content_type', 'wp_mail_charset' ), true ) ) {
				$hook = (string) $h;
				break;
			}
		}
		$this->record_failure( array(
			'kind'    => 'mail_failed',
			'source'  => $source,
			'hook'    => substr( $hook, 0, 120 ),
			'to'      => array_slice( array_keys( $domains ), 0, 5 ),
			'message' => $this->failure_redact( $error->get_error_message() ),
		) );
	}

	/** Add one failure to the ring buffer: same signature → count + last seen; new → queue an event for Relvato. */
	private function record_failure( array $f ): void {
		if ( ! $this->is_configured() ) {
			return;
		}
		$f['context'] = $this->failure_context();
		$f['path']    = isset( $_SERVER['REQUEST_URI'] ) ? substr( (string) strtok( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), '?' ), 0, 200 ) : '';
		$f['hook']    = isset( $f['hook'] ) ? $f['hook'] : ( function_exists( 'current_filter' ) ? substr( (string) current_filter(), 0, 120 ) : '' );
		// The same failure is one signature, whatever request hit it (the numbers in a message vary: ids, sizes).
		$sig  = substr( md5( $f['kind'] . '|' . $f['source'] . '|' . ( isset( $f['file'] ) ? $f['file'] : $f['hook'] ) . '|' . preg_replace( '/\d+/', '#', $f['message'] ) ), 0, 16 );
		$now  = time();
		$list = get_option( 'relvato_failures', array() );
		$list = is_array( $list ) ? $list : array();
		$new  = ! isset( $list[ $sig ] );
		if ( $new ) {
			$list[ $sig ] = $f + array( 'sig' => $sig, 'first' => $now, 'last' => $now, 'count' => 1, 'notified' => 0 );
		} else {
			$list[ $sig ]['last'] = $now;
			$list[ $sig ]['count'] = (int) $list[ $sig ]['count'] + 1;
		}
		// Tell Relvato about a new failure, and again about one still happening an hour later — never per request.
		$notify = $now - (int) $list[ $sig ]['notified'] > HOUR_IN_SECONDS;
		if ( $notify ) {
			$list[ $sig ]['notified'] = $now;
		}
		// Keep the 100 most recent signatures, none older than 30 days.
		$list = array_filter( $list, function ( $x ) use ( $now ) { return $now - (int) $x['last'] < 30 * DAY_IN_SECONDS; } );
		uasort( $list, function ( $a, $b ) { return (int) $b['last'] - (int) $a['last']; } );
		update_option( 'relvato_failures', array_slice( $list, 0, 100, true ), false );
		if ( $notify ) {
			$this->queue_event( array( 'reason' => 'failure', 'kind' => $f['kind'], 'source' => $f['source'], 'new' => $new ) );
		}
	}

	private function failure_context(): string {
		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return 'cron';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return 'ajax';
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		return is_admin() ? 'admin' : 'front';
	}

	/** A path relative to the WordPress root, so the server's layout never leaves the site. */
	private function failure_relpath( $file ) {
		$file = wp_normalize_path( (string) $file );
		$root = wp_normalize_path( ABSPATH );
		return 0 === strpos( $file, $root ) ? substr( $file, strlen( $root ) ) : basename( $file );
	}

	/** Server paths shortened, email addresses removed, length capped. */
	private function failure_redact( $text ) {
		$text = str_replace( array( wp_normalize_path( ABSPATH ), ABSPATH ), '', (string) $text );
		$text = preg_replace( '/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/', '[email]', $text );
		// 1.69.0: a database error names the database user ("Access denied for user 'shop_wp'@'localhost'").
		$text = preg_replace( "/\\buser '[^']*'(@'[^']*')?/i", "user '[user]'", $text );
		return substr( trim( $text ), 0, 300 );
	}

	/** The failures recorded since `since` (unix time), and the plugins and themes WordPress has paused after a fatal. */
	public function rest_failures( $request ) {
		$since = (int) $request->get_param( 'since' );
		$list  = get_option( 'relvato_failures', array() );
		$out   = array();
		foreach ( is_array( $list ) ? $list : array() as $f ) {
			if ( (int) $f['last'] > $since ) {
				unset( $f['notified'] );
				$out[] = $f;
			}
		}
		$paused = array();
		foreach ( array( 'plugin' => 'wp_paused_plugins', 'theme' => 'wp_paused_themes' ) as $kind => $fn ) {
			if ( function_exists( $fn ) ) {
				foreach ( array_keys( (array) call_user_func( $fn )->get_all() ) as $slug ) {
					$paused[] = $kind . ':' . $slug;
				}
			}
		}
		return new WP_REST_Response( array( 'failures' => $out, 'paused' => $paused, 'now' => time() ), 200 );
	}

	/* ============================ Backup freshness (1.38.0) ============================ */

	/**
	 * When each active backup plugin last backed the site up, and whether its last attempt failed — read from what the
	 * plugin itself records, never by starting a backup. Storage verified against each plugin's source (UpdraftPlus
	 * 1.26.8, BackWPup 5.7.6, Duplicator 5.0.5, All-in-One WP Migration 7.111, WPvivid 0.9.136, Backup Migration 2.1.7,
	 * Total Upkeep 1.17.4). BlogVault and Jetpack Backup keep their records on their own servers: listed as off-site,
	 * never guessed. Only the fields named here are read — these plugins keep storage credentials in the same options.
	 * Times are unix (GMT).
	 */
	public function rest_backups( $request ) {
		$active = array();
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		foreach ( array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		$readers = array(
			'updraftplus'            => 'backup_updraftplus',
			'backwpup'               => 'backup_backwpup',
			'duplicator'             => 'backup_duplicator',
			'all-in-one-wp-migration' => 'backup_ai1wm',
			'wpvivid-backuprestore'  => 'backup_wpvivid',
			'backup-backup'          => 'backup_bmi',
			'boldgrid-backup'        => 'backup_total_upkeep',
		);
		$out = array();
		foreach ( $readers as $folder => $method ) {
			if ( isset( $active[ $folder ] ) ) {
				try {
					$out[] = array( 'plugin' => $folder ) + $this->$method();
				} catch ( Throwable $e ) {
					$out[] = array( 'plugin' => $folder, 'unreadable' => true );
				}
			}
		}
		$offsite = array_values( array_intersect( array( 'blogvault-real-time-backup', 'jetpack-backup' ), array_keys( $active ) ) );
		return new WP_REST_Response( array( 'plugins' => $out, 'offsite' => $offsite, 'now' => time() ), 200 );
	}

	/** One plugin's answer, normalized. Null = not known (not "no"). */
	private function backup_row( $success, $attempt, $failed, $scheduled, $storage ) {
		$storage = array_values( array_unique( array_filter( array_map( 'strval', (array) $storage ) ) ) );
		return array(
			'last_success' => $success ? (int) $success : null,
			'last_attempt' => $attempt ? (int) $attempt : null,
			'last_failed'  => $failed ? (int) $failed : null,
			'scheduled'    => null === $scheduled ? null : (bool) $scheduled,
			'storage'      => array_slice( $storage, 0, 10 ),
		);
	}

	private function backup_updraftplus() {
		$last    = get_option( 'updraft_last_backup' );
		$history = get_option( 'updraft_backup_history' );
		$done    = is_array( $last ) && ! empty( $last['backup_time'] ) ? (int) $last['backup_time'] : 0;
		$ok      = is_array( $last ) && ! empty( $last['success'] );
		$sets    = is_array( $history ) ? array_map( 'intval', array_keys( $history ) ) : array();
		$success = max( array_merge( array( $ok ? $done : 0 ), $sets ) );
		// A scheduled run stamps its start; one that died never writes updraft_last_backup.
		$started = max( (int) get_option( 'updraft_last_scheduled_f' ), (int) get_option( 'updraft_last_scheduled_d' ), (int) get_option( 'updraft_last_scheduled_fd' ), $done );
		$service = get_option( 'updraft_service' );
		$service = array_diff( is_array( $service ) ? $service : array( (string) $service ), array( '', 'none' ) );
		$sched   = 'manual' !== (string) get_option( 'updraft_interval', 'manual' ) || 'manual' !== (string) get_option( 'updraft_interval_database', 'manual' );
		return $this->backup_row( $success, $started, ( $done && ! $ok ) ? $done : 0, $sched, $service ? $service : array( 'local' ) );
	}

	private function backup_backwpup() {
		$jobs    = get_site_option( 'backwpup_jobs', array() );
		$offset  = (float) get_option( 'gmt_offset', 0 ) * HOUR_IN_SECONDS;
		$success = 0;
		$attempt = 0;
		$failed  = 0;
		$sched   = false;
		$storage = array();
		foreach ( is_array( $jobs ) ? $jobs : array() as $job ) {
			if ( ! is_array( $job ) ) {
				continue;
			}
			$sched   = $sched || in_array( isset( $job['activetype'] ) ? $job['activetype'] : '', array( 'wpcron', 'link' ), true );
			$storage = array_merge( $storage, array_map( 'strtolower', (array) ( isset( $job['destinations'] ) ? $job['destinations'] : array() ) ) );
			// lastrun is time() + gmt_offset (BackWPup's local pseudo-timestamp), stamped when the job starts.
			$start   = ! empty( $job['lastrun'] ) ? (int) round( $job['lastrun'] - $offset ) : 0;
			$attempt = max( $attempt, $start );
			$meta    = $this->backwpup_log_meta( isset( $job['logfile'] ) ? (string) $job['logfile'] : '' );
			if ( $meta && $meta['runtime'] > 0 && 0 === $meta['errors'] ) {
				$success = max( $success, $meta['at'] ? $meta['at'] : $start );
			} elseif ( $meta && $meta['errors'] > 0 ) {
				$failed = max( $failed, $meta['at'] ? $meta['at'] : $start );
			}
		}
		foreach ( (array) get_site_option( 'backwpup_recent_error_signals', array() ) as $sig ) {
			if ( is_array( $sig ) && isset( $sig['level'], $sig['timestamp'] ) && 'error' === $sig['level'] ) {
				$failed = max( $failed, (int) $sig['timestamp'] );
			}
		}
		$storage = array_map( function ( $d ) { return 'folder' === $d ? 'local' : $d; }, $storage );
		return $this->backup_row( $success, $attempt, $failed, $sched, $storage );
	}

	/** The <meta> header of a BackWPup run log: errors, runtime and when it ran. Null when unreadable. */
	private function backwpup_log_meta( $file ) {
		if ( '' === $file || ! @is_readable( $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- open_basedir
			return null;
		}
		$head = '';
		if ( '.gz' === substr( $file, -3 ) && function_exists( 'gzopen' ) ) {
			$h = @gzopen( $file, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( $h ) {
				$head = (string) gzread( $h, 8192 );
				gzclose( $h );
			}
		} else {
			$head = (string) @file_get_contents( $file, false, null, 0, 8192 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
		}
		$meta = function ( $name ) use ( $head ) {
			return preg_match( '/<meta name="' . $name . '" content="([^"]*)"/', $head, $m ) ? $m[1] : null;
		};
		if ( null === $meta( 'backwpup_errors' ) ) {
			return null;
		}
		$date = $meta( 'date' );
		return array( 'errors' => (int) $meta( 'backwpup_errors' ), 'runtime' => (int) $meta( 'backwpup_jobruntime' ), 'at' => $date ? (int) strtotime( $date ) : 0 );
	}

	private function backup_duplicator() {
		global $wpdb;
		$table = $wpdb->base_prefix . 'duplicator_backups';
		if ( $table !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			return $this->backup_row( 0, 0, 0, null, array() );
		}
		$rows    = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT status, created, flags FROM %i ORDER BY created DESC LIMIT 50', $table ), ARRAY_A );
		$success = 0;
		$attempt = 0;
		$failed  = 0;
		$storage = array();
		foreach ( $rows as $r ) {
			$flags = (string) $r['flags'];
			if ( false !== strpos( $flags, 'TEMPORARY' ) || false !== strpos( $flags, 'TEMPLATE' ) ) {
				continue;
			}
			$at      = (int) strtotime( $r['created'] . ' UTC' );
			$attempt = max( $attempt, $at );
			if ( 100 === (int) $r['status'] ) {
				$success   = max( $success, $at );
				$storage[] = false !== strpos( $flags, 'HAVE_REMOTE' ) ? 'remote' : 'local';
			} elseif ( (int) $r['status'] < 0 ) {
				$failed = max( $failed, $at );
			}
		}
		return $this->backup_row( $success, $attempt, $failed, false, $storage ); // Duplicator Lite has no scheduler
	}

	private function backup_ai1wm() {
		$dir   = (string) get_option( 'ai1wm_backups_path', '' );
		$dir   = '' !== $dir ? $dir : WP_CONTENT_DIR . '/ai1wm-backups';
		$files = @glob( trailingslashit( $dir ) . '*.wpress' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$last  = 0;
		foreach ( is_array( $files ) ? $files : array() as $f ) {
			$last = max( $last, (int) @filemtime( $f ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		// An archive is only moved into this folder once the export completed. Schedules are a paid extension.
		return $this->backup_row( $last, $last, 0, null, $last ? array( 'local' ) : array() );
	}

	private function backup_wpvivid() {
		global $wpdb;
		$table = $wpdb->base_prefix . 'wpvivid_options';
		$raw   = null;
		// Read the row directly: WPvivid's own getter creates its table as a side effect.
		if ( $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			$raw = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $table, 'wpvivid_last_msg' ) );
		}
		$msg     = null !== $raw ? maybe_unserialize( $raw ) : get_option( 'wpvivid_last_msg' );
		$status  = is_array( $msg ) && isset( $msg['status'] ) && is_array( $msg['status'] ) ? $msg['status'] : array();
		$state   = isset( $status['str'] ) ? (string) $status['str'] : '';
		$start   = isset( $status['start_time'] ) ? (int) $status['start_time'] : 0;
		$success = 'completed' === $state ? $start + ( isset( $status['run_time'] ) ? (int) $status['run_time'] : 0 ) : 0;
		foreach ( (array) get_option( 'wpvivid_backup_list', array() ) as $b ) {
			if ( is_array( $b ) && isset( $b['create_time'] ) && 'Upload' !== ( isset( $b['type'] ) ? $b['type'] : '' ) ) {
				$success = max( $success, (int) $b['create_time'] );
			}
		}
		$sched = get_option( 'wpvivid_schedule_setting' );
		$sched = is_array( $sched ) ? $sched : array();
		$remote = ! empty( $sched['backup']['remote'] );
		return $this->backup_row( $success, $start, in_array( $state, array( 'error', 'cancel', 'no_reponse' ), true ) ? $start : 0, ! empty( $sched['enable'] ), $remote ? array( 'local', 'remote' ) : array( 'local' ) );
	}

	private function backup_bmi() {
		$cfg = get_option( 'bmi_settings', array() );
		$cfg = is_string( $cfg ) ? json_decode( $cfg, true ) : $cfg;
		$cfg = is_array( $cfg ) ? $cfg : array();
		$path = isset( $cfg['STORAGE::LOCAL::PATH'] ) ? (string) $cfg['STORAGE::LOCAL::PATH'] : 'default';
		if ( 'default' === $path || '' === $path ) {
			$found = @glob( WP_CONTENT_DIR . '/backup-migration-*', GLOB_ONLYDIR ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$path  = is_array( $found ) && $found ? $found[0] : '';
		}
		$dir     = trailingslashit( $path ) . 'backups/';
		$success = 0;
		foreach ( (array) @glob( $dir . '*.zip' ) as $zip ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$success = max( $success, (int) @filemtime( $zip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		// The last run's log ends with its outcome: #001 success, #002 failure, #003/#004 aborted.
		$attempt = 0;
		$failed  = 0;
		foreach ( (array) @glob( $dir . 'latest*.log' ) as $log ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$at      = (int) @filemtime( $log ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$tail    = (string) @file_get_contents( $log, false, null, max( 0, (int) @filesize( $log ) - 400 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
			$attempt = max( $attempt, $at );
			if ( preg_match( '/#00[234]\s*$/', $tail ) ) {
				$failed = max( $failed, $at );
			}
		}
		$storage = array( 'local' );
		foreach ( array( 'GDRIVE', 'ONEDRIVE', 'FTP' ) as $ext ) {
			if ( ! empty( $cfg[ 'STORAGE::EXTERNAL::' . $ext ] ) && 'false' !== $cfg[ 'STORAGE::EXTERNAL::' . $ext ] ) {
				$storage[] = strtolower( $ext );
			}
		}
		$cron = isset( $cfg['CRON:ENABLED'] ) ? $cfg['CRON:ENABLED'] : false;
		return $this->backup_row( $success, $attempt, $failed, true === $cron || 'true' === $cron, $storage );
	}

	private function backup_total_upkeep() {
		$last    = (int) get_site_option( 'boldgrid_backup_last_backup', 0 );
		$last    = $last ? $last : (int) get_option( 'boldgrid_backup_last_backup', 0 );
		$run     = get_option( 'boldgrid_backup_in_progress_data' );
		$start   = is_array( $run ) && isset( $run['start_time'] ) ? (int) $run['start_time'] : 0;
		$failed  = is_array( $run ) && $start && ( ! empty( $run['process_error'] ) || ! empty( $run['shutdown_fatal_error'] ) || ( isset( $run['success'] ) && false === $run['success'] && $start < time() - DAY_IN_SECONDS ) ) ? $start : 0;
		$set     = get_option( 'boldgrid_backup_settings' );
		$set     = is_array( $set ) ? $set : array();
		$sched   = false;
		foreach ( isset( $set['schedule'] ) && is_array( $set['schedule'] ) ? $set['schedule'] : array() as $k => $v ) {
			$sched = $sched || ( 0 === strpos( (string) $k, 'dow_' ) && 1 === (int) $v );
		}
		$storage = isset( $set['remote'] ) && is_array( $set['remote'] ) ? array_keys( array_filter( $set['remote'], function ( $r ) { return is_array( $r ) ? ! empty( $r['enabled'] ) : ! empty( $r ); } ) ) : array();
		return $this->backup_row( $last, max( $last, $start ), $failed, $sched, $storage ? $storage : array( 'local' ) );
	}

	/* ============================ Outside services (1.50.0) ============================ */

	/** The most (plugin or theme, host) pairs kept — a site's plugins rarely talk to more than a few dozen services. */
	const OUTBOUND_MAX = 200;

	/** Pairs already handled in this request, so a plugin calling the same service in a loop costs one lookup. */
	private $outbound_seen = array();

	/**
	 * http_api_debug fires after every server-side HTTP request WordPress makes. While the outside-services map is on,
	 * record which plugin or theme made the request and to which host: the host name only — never the path, the query,
	 * what was sent or what came back — with the day it was first and last seen. A pair is written when it's new, and
	 * its "last seen" at most once a day. Requests WordPress makes itself (updates, oEmbed) and Relvato's own aren't
	 * recorded; neither are calls to the site itself.
	 */
	public function record_outbound( $response, $context, $transport, $args, $url ): void {
		if ( 'response' !== $context || ! $this->outbound_map_enabled() ) {
			return;
		}
		$host = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_HOST ) );
		if ( '' === $host || strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) === $host ) {
			return;
		}
		$source = $this->outbound_source();
		if ( '' === $source ) {
			return;
		}
		$key = $source . '|' . $host;
		if ( isset( $this->outbound_seen[ $key ] ) ) {
			return;
		}
		$this->outbound_seen[ $key ] = true;
		$map   = get_option( 'relvato_outbound', array() );
		$map   = is_array( $map ) ? $map : array();
		$pairs = isset( $map['pairs'] ) && is_array( $map['pairs'] ) ? $map['pairs'] : array();
		$today = gmdate( 'Y-m-d' );
		if ( isset( $pairs[ $key ] ) ) {
			if ( ( $pairs[ $key ]['last'] ?? '' ) === $today ) {
				return;
			}
			$pairs[ $key ]['last'] = $today;
		} else {
			if ( count( $pairs ) >= self::OUTBOUND_MAX ) {
				return;
			}
			$pairs[ $key ] = array( 'first' => $today, 'last' => $today );
		}
		$map['pairs'] = $pairs;
		if ( empty( $map['since'] ) ) {
			$map['since'] = $today;
		}
		update_option( 'relvato_outbound', $map, false );
	}

	/**
	 * The plugin, mu-plugin or theme a request came from: the first caller in the stack that's one of them. '' for
	 * WordPress itself, and for Relvato's own requests (they're what the plugin exists to send).
	 */
	public function outbound_source(): string {
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 30 ) as $i => $f ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions -- attribution only: which plugin made the request
			if ( 0 === $i || empty( $f['file'] ) ) {
				continue; // frame 0 is this call, inside Relvato
			}
			$place = $this->code_place( $f['file'] );
			if ( 0 === strpos( $place, 'plugin:' ) || 0 === strpos( $place, 'mu-plugin:' ) || 0 === strpos( $place, 'theme:' ) ) {
				return ( 'plugin:' . dirname( plugin_basename( __FILE__ ) ) ) === $place ? '' : $place;
			}
		}
		return '';
	}

	/** The outside-services map for Relvato's Exposure scan: { since, pairs: [ { source, host, first, last } ] }. */
	public function rest_outbound( $request ) {
		if ( ! $this->outbound_map_enabled() ) {
			return new WP_REST_Response( array( 'error' => 'the outside-services map is turned off in the Relvato plugin settings', 'off' => 'outbound_map' ), 409 );
		}
		$map   = get_option( 'relvato_outbound', array() );
		$map   = is_array( $map ) ? $map : array();
		$pairs = array();
		foreach ( (array) ( $map['pairs'] ?? array() ) as $key => $p ) {
			$cut = strrpos( (string) $key, '|' );
			if ( false === $cut ) {
				continue;
			}
			$pairs[] = array(
				'source' => substr( (string) $key, 0, $cut ),
				'host'   => substr( (string) $key, $cut + 1 ),
				'first'  => (string) ( $p['first'] ?? '' ),
				'last'   => (string) ( $p['last'] ?? '' ),
			);
		}
		return new WP_REST_Response( array( 'since' => (string) ( $map['since'] ?? '' ), 'max' => self::OUTBOUND_MAX, 'pairs' => $pairs ), 200 );
	}

	/* ============================ Contact forms (1.39.0) ============================ */

	/**
	 * The contact forms on the site and the page each is on, for the contact-form monitor: Contact Form 7, WPForms,
	 * Formidable, Fluent Forms, Ninja Forms and Gravity Forms. A form counts as "on a page" when a published page or
	 * post embeds it by shortcode or block (page builders that store their own data aren't scanned; the owner can give
	 * the page instead). Hooks and storage verified against each plugin's source (Gravity Forms from its docs).
	 */
	public function rest_forms( $request ) {
		global $wpdb;
		// Without form tests a submission would reach the owner's team: say so, and Relvato submits nothing.
		if ( ! $this->form_tests_enabled() ) {
			return new WP_REST_Response( array( 'forms' => array(), 'error' => 'form tests are turned off in the Relvato plugin settings', 'off' => 'form_tests' ), 409 );
		}
		$active = array();
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		$forms = array();
		$add   = function ( $plugin, $id, $title, $key = '' ) use ( &$forms ) {
			$forms[ $plugin . ':' . $id ] = array( 'plugin' => $plugin, 'id' => (string) $id, 'key' => (string) $key, 'title' => substr( wp_strip_all_tags( (string) $title ), 0, 120 ), 'url' => null );
		};
		if ( isset( $active['contact-form-7'] ) ) {
			foreach ( get_posts( array( 'post_type' => 'wpcf7_contact_form', 'numberposts' => 50, 'post_status' => 'publish' ) ) as $p ) {
				$add( 'cf7', $p->ID, $p->post_title, (string) get_post_meta( $p->ID, '_hash', true ) );
			}
		}
		if ( isset( $active['wpforms-lite'] ) || isset( $active['wpforms'] ) ) {
			foreach ( get_posts( array( 'post_type' => 'wpforms', 'numberposts' => 50, 'post_status' => 'publish' ) ) as $p ) {
				$add( 'wpforms', $p->ID, $p->post_title );
			}
		}
		$tables = array(
			'formidable'   => array( 'frm_forms', "SELECT id, form_key AS k, name AS t FROM {$wpdb->prefix}frm_forms WHERE status = 'published' AND is_template = 0 AND parent_form_id = 0 LIMIT 50" ),
			'fluentform'   => array( 'fluentform_forms', "SELECT id, '' AS k, title AS t FROM {$wpdb->prefix}fluentform_forms WHERE status = 'published' LIMIT 50" ),
			'ninja-forms'  => array( 'nf3_forms', "SELECT id, '' AS k, title AS t FROM {$wpdb->prefix}nf3_forms LIMIT 50" ),
		);
		foreach ( $tables as $folder => $q ) {
			if ( isset( $active[ $folder ] ) && $wpdb->prefix . $q[0] === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->prefix . $q[0] ) ) ) {
				foreach ( (array) $wpdb->get_results( $q[1], ARRAY_A ) as $r ) { // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- no input
					$add( 'formidable' === $folder ? 'formidable' : ( 'fluentform' === $folder ? 'fluent' : 'ninja' ), $r['id'], $r['t'], $r['k'] );
				}
			}
		}
		if ( isset( $active['gravityforms'] ) && class_exists( 'GFAPI' ) ) {
			foreach ( (array) GFAPI::get_forms() as $f ) {
				$add( 'gravity', $f['id'], isset( $f['title'] ) ? $f['title'] : '' );
			}
		}
		if ( $forms ) {
			$this->forms_locate( $forms );
		}
		return new WP_REST_Response( array( 'forms' => array_slice( array_values( $forms ), 0, 30 ) ), 200 );
	}

	/**
	 * Whether a shortcode's or block's reference names this form. By its id; or by another handle: Contact Form 7's hash
	 * (its shortcode carries the first 7 characters — never a number, so a numeric reference is only ever an id) and
	 * Formidable's form key (exactly). 1.50.1: a numeric id was taken for the start of another form's hash, so a site
	 * whose page said id="12" had a second form "found" there whenever that form's random hash began with 12 — the
	 * contact-form monitor then reported it missing from the page.
	 */
	public function form_ref_matches( array $f, string $ref ): bool {
		if ( $f['id'] === $ref ) {
			return true;
		}
		if ( '' === $f['key'] || '' === $ref || 1 === preg_match( '/^\d+$/', $ref ) ) {
			return false;
		}
		if ( 'cf7' === $f['plugin'] ) {
			return strlen( $ref ) >= 7 && 0 === strpos( $f['key'], $ref );
		}
		return $f['key'] === $ref;
	}

	/** Find, for each form, the first published page (pages before posts) that embeds it by shortcode or block. */
	private function forms_locate( array &$forms ) {
		global $wpdb;
		$needles = array( '[contact-form-7', '[contact-form ', '[wpforms', 'wp:wpforms/', '[formidable', 'wp:formidable/', '[fluentform', 'wp:fluentfom/', '[ninja_form', 'wp:ninja-forms/', '[gravityform', 'wp:gravityforms/' );
		$like    = implode( ' OR ', array_fill( 0, count( $needles ), 'post_content LIKE %s' ) );
		$args    = array_map( function ( $n ) use ( $wpdb ) { return '%' . $wpdb->esc_like( $n ) . '%'; }, $needles );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $like is only placeholders.
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_content FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_type IN ('page','post') AND ($like) ORDER BY (post_type = 'page') DESC, ID ASC LIMIT 300", $args ), ARRAY_A );
		$patterns = array(
			'cf7'        => array( '/\[contact-form(?:-7)?\s[^\]]*\bid=["\']?([A-Za-z0-9]+)/' ),
			'wpforms'    => array( '/\[wpforms\s[^\]]*\bid=["\']?(\d+)/', '/wp:wpforms\/form-selector\s+\{[^}]*"formId":"?(\d+)/' ),
			'formidable' => array( '/\[formidable\s[^\]]*\bid=["\']?([A-Za-z0-9_-]+)/', '/wp:formidable\/simple-form\s+\{[^}]*"formId":"?(\d+)/' ),
			'fluent'     => array( '/\[fluentform\s[^\]]*\bid=["\']?(\d+)/', '/wp:fluentfom\/guten-block\s+\{[^}]*"formId":"?(\d+)/' ),
			'ninja'      => array( '/\[ninja_forms?(?:_display_form)?\s[^\]]*\bid=["\']?(\d+)/', '/wp:ninja-forms\/form\s+\{[^}]*"formID":"?(\d+)/' ),
			'gravity'    => array( '/\[gravityforms?\s[^\]]*\bid=["\']?(\d+)/', '/wp:gravityforms\/form\s+\{[^}]*"formId":"?(\d+)/' ),
		);
		foreach ( $rows as $row ) {
			foreach ( $patterns as $plugin => $res ) {
				foreach ( $res as $re ) {
					if ( ! preg_match_all( $re, (string) $row['post_content'], $m ) ) {
						continue;
					}
					foreach ( $m[1] as $ref ) {
						foreach ( $forms as $k => $f ) {
							if ( $f['plugin'] === $plugin && null === $f['url'] && $this->form_ref_matches( $f, (string) $ref ) ) {
								$forms[ $k ]['url'] = get_permalink( (int) $row['ID'] );
							}
						}
					}
				}
			}
		}
	}

	/**
	 * Inside one form test (a verified request whose form data carries Relvato's marker, RLV-xxxxxx): every email the
	 * submission sends goes to this site's Relvato inbox instead, tagged with the marker, so the owner never gets test
	 * mail and Relvato can confirm the notification was delivered; the anti-spam checks that can't tell a monitor from
	 * a bot are skipped (CAPTCHA verification, Akismet), each through the form plugin's own filter; and the entry it
	 * creates is recorded so it can be deleted afterwards. Only for a request carrying the marker.
	 */
	private function form_test_hooks(): void {
		// A form plugin can name its fields anything, so the marker is looked for in every submitted value: a sanitized
		// copy, only searched for RLV-xxxxxx, never stored or used otherwise. Only in a request carrying Relvato's token.
		$marker = $this->form_test_marker( map_deep( wp_unslash( $_POST ), 'sanitize_textarea_field' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- signed Relvato request, read-only scan
		if ( '' === $marker ) {
			return;
		}
		$this->form_marker = $marker;
		add_filter( 'wp_mail', array( $this, 'form_test_mail' ), 999 );
		add_filter( 'wpforms_emails_send_email_data', array( $this, 'form_test_wpforms_mail' ), 999 );
		add_filter( 'wpforms_tasks_entry_emails_trigger_send_same_process', '__return_true' ); // send now, inside this request
		add_filter( 'wpcf7_skip_spam_check', '__return_true' );
		add_filter( 'wpforms_process_bypass_captcha', '__return_true' );
		add_filter( 'fluentform/disable_captcha', '__return_true' );
		add_filter( 'fluentform/akismet_check_spam', '__return_false' );
		add_filter( 'ninja_forms_run_action_type_recaptcha', '__return_false' );
		add_filter( 'ninja_forms_run_action_type_akismet', '__return_false' );
		add_filter( 'gform_entry_is_spam', '__return_false', 999 );
		add_filter( 'frm_validate_entry', array( $this, 'form_test_frm_errors' ), 999 );
		add_action( 'wpcf7_after_flamingo', function ( $result ) { $this->form_test_entry( 'cf7', isset( $result['flamingo_inbound_id'] ) ? $result['flamingo_inbound_id'] : 0 ); } );
		add_action( 'wpforms_process_complete', function ( $fields, $entry, $form, $entry_id = 0 ) { $this->form_test_entry( 'wpforms', $entry_id ); }, 10, 4 );
		add_action( 'frm_after_create_entry', function ( $entry_id ) { $this->form_test_entry( 'formidable', $entry_id ); }, 10, 1 );
		add_action( 'fluentform/submission_inserted', function ( $insert_id ) { $this->form_test_entry( 'fluent', $insert_id ); }, 10, 1 );
		add_action( 'ninja_forms_after_submission', function ( $data ) { $this->form_test_entry( 'ninja', isset( $data['actions']['save']['sub_id'] ) ? $data['actions']['save']['sub_id'] : 0 ); } );
		add_action( 'gform_entry_created', function ( $entry ) { $this->form_test_entry( 'gravity', isset( $entry['id'] ) ? $entry['id'] : 0 ); } );
		add_action( 'wp_mail_succeeded', function () { $this->form_test_note( 'mails' ); } );
	}

	/** Relvato's form-test marker anywhere in the submitted data (CF7 posts fields; Fluent and Ninja post a string). */
	private function form_test_marker( $data, $depth = 0 ) {
		if ( $depth > 4 ) {
			return '';
		}
		foreach ( (array) $data as $v ) {
			if ( is_array( $v ) ) {
				$m = $this->form_test_marker( $v, $depth + 1 );
				if ( '' !== $m ) {
					return $m;
				}
			} elseif ( is_string( $v ) && preg_match( '/\bRLV-[A-Z0-9]{6}\b/', substr( $v, 0, 20000 ), $m ) ) {
				return $m[0];
			}
		}
		return '';
	}

	public function form_test_mail( $atts ) {
		$atts['to']      = $this->verification_inbox_address();
		$atts['subject'] = '[' . $this->form_marker . '] ' . ( isset( $atts['subject'] ) ? $atts['subject'] : '' );
		$headers         = isset( $atts['headers'] ) ? $atts['headers'] : array();
		$headers         = is_array( $headers ) ? $headers : explode( "\n", str_replace( "\r\n", "\n", (string) $headers ) );
		$atts['headers'] = array_values( array_filter( $headers, function ( $h ) { return ! preg_match( '/^\s*(cc|bcc)\s*:/i', (string) $h ); } ) );
		return $atts;
	}

	public function form_test_wpforms_mail( $data ) {
		if ( is_array( $data ) ) {
			$data['to'] = $this->verification_inbox_address();
		}
		return $data;
	}

	/** Formidable: drop only the spam verdict (honeypot, token, Akismet) — a real validation error still stands. */
	public function form_test_frm_errors( $errors ) {
		if ( is_array( $errors ) ) {
			unset( $errors['spam'] );
		}
		return $errors;
	}

	private function form_test_entry( $plugin, $id ) {
		if ( (int) $id > 0 ) {
			$this->form_test_note( 'entries', array( 'plugin' => $plugin, 'id' => (int) $id ) );
		}
	}

	/** Remember what this marker's submission did (entries, emails sent), for an hour. */
	private function form_test_note( $what, $item = null ) {
		$all = get_option( 'relvato_form_tests', array() );
		$all = is_array( $all ) ? $all : array();
		$now = time();
		$all = array_filter( $all, function ( $t ) use ( $now ) { return $now - (int) $t['at'] < HOUR_IN_SECONDS; } );
		$t   = isset( $all[ $this->form_marker ] ) ? $all[ $this->form_marker ] : array( 'at' => $now, 'entries' => array(), 'mails' => 0 );
		if ( 'mails' === $what ) {
			$t['mails'] = (int) $t['mails'] + 1;
		} else {
			$t['entries'][] = $item;
		}
		$all[ $this->form_marker ] = $t;
		update_option( 'relvato_form_tests', array_slice( $all, -20, null, true ), false );
	}

	/** What a form test did: the entries it stored and how many emails it sent. */
	public function rest_form_test( $request ) {
		$marker = (string) $request->get_param( 'marker' );
		$all    = get_option( 'relvato_form_tests', array() );
		$t      = is_array( $all ) && preg_match( '/^RLV-[A-Z0-9]{6}$/', $marker ) && isset( $all[ $marker ] ) ? $all[ $marker ] : null;
		return new WP_REST_Response( array( 'found' => null !== $t, 'entries' => $t ? $t['entries'] : array(), 'mails' => $t ? (int) $t['mails'] : 0 ), 200 );
	}

	/** Delete the entries a form test stored, through each form plugin's own API. */
	private function form_test_cleanup( $marker ) {
		$all = get_option( 'relvato_form_tests', array() );
		if ( ! is_array( $all ) || ! isset( $all[ $marker ] ) ) {
			return 0;
		}
		$done = 0;
		foreach ( (array) $all[ $marker ]['entries'] as $e ) {
			$id = (int) $e['id'];
			$ok = false;
			if ( 'fluent' === $e['plugin'] && class_exists( '\FluentForm\App\Services\Submission\SubmissionService' ) ) {
				$form_id = 0;
				global $wpdb;
				$form_id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT form_id FROM {$wpdb->prefix}fluentform_submissions WHERE id = %d", $id ) );
				( new \FluentForm\App\Services\Submission\SubmissionService() )->deleteEntries( array( $id ), $form_id );
				$ok = true;
			} elseif ( 'ninja' === $e['plugin'] || 'cf7' === $e['plugin'] ) {
				$ok = (bool) wp_delete_post( $id, true ); // Ninja's nf_sub and Flamingo's inbound message are posts
			} elseif ( 'wpforms' === $e['plugin'] && function_exists( 'wpforms' ) && is_object( wpforms()->obj( 'entry' ) ) ) {
				$ok = (bool) wpforms()->obj( 'entry' )->delete( $id );
			} elseif ( 'formidable' === $e['plugin'] && class_exists( 'FrmEntry' ) ) {
				$ok = (bool) FrmEntry::destroy( $id );
			} elseif ( 'gravity' === $e['plugin'] && class_exists( 'GFAPI' ) ) {
				$ok = ! is_wp_error( GFAPI::delete_entry( $id ) );
			}
			$done += $ok ? 1 : 0;
		}
		unset( $all[ $marker ] );
		update_option( 'relvato_form_tests', $all, false );
		return $done;
	}

	/* ============================ WooCommerce health (1.40.0) ============================ */

	/**
	 * The store's money paths beyond the checkout page: webhooks WooCommerce switched off after failed deliveries (the
	 * shipping, ERP or accounting sync that silently stopped), payment failures per gateway over the last day against
	 * the week before, subscription renewals that failed, and plugins declared incompatible with the order tables
	 * (HPOS) while they're on. Cheap SQL, read-only; storage and semantics verified against WooCommerce 11.1.2 and
	 * Subscriptions core 8.2.0. Never reads a webhook's secret or a customer's details.
	 */
	public function rest_woo_health( $request ) {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return new WP_REST_Response( array( 'available' => false ), 200 );
		}
		global $wpdb;
		$out = array( 'available' => true, 'webhooks' => array(), 'gateways' => array(), 'renewals' => null, 'hpos' => null );

		// Webhooks: disabled after consecutive failed deliveries (failure_count stays > 0); or failing right now.
		$table = $wpdb->prefix . 'wc_webhooks';
		if ( $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table from prefix; never the secret column.
			foreach ( (array) $wpdb->get_results( "SELECT webhook_id, status, name, topic, delivery_url, failure_count, date_modified_gmt FROM {$table} WHERE failure_count > 0 AND status IN ('active','disabled') ORDER BY failure_count DESC LIMIT 25", ARRAY_A ) as $w ) {
				$out['webhooks'][] = array(
					'id'       => (int) $w['webhook_id'],
					'status'   => (string) $w['status'],
					'name'     => substr( (string) $w['name'], 0, 120 ),
					'topic'    => substr( (string) $w['topic'], 0, 60 ),
					'host'     => (string) wp_parse_url( (string) $w['delivery_url'], PHP_URL_HOST ),
					'failures' => (int) $w['failure_count'],
					'changed'  => $w['date_modified_gmt'] && '0000-00-00 00:00:00' !== $w['date_modified_gmt'] ? (int) strtotime( $w['date_modified_gmt'] . ' UTC' ) : null,
				);
			}
		}

		// Orders by gateway and status: the last 24 h, and the 7 days before for comparison.
		$hpos = 'yes' === get_option( 'woocommerce_custom_orders_table_enabled' );
		$now  = time();
		$cut  = array( 'day' => gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS ), 'week' => gmdate( 'Y-m-d H:i:s', $now - 8 * DAY_IN_SECONDS ) );
		if ( $hpos ) {
			$sql = "SELECT payment_method AS gw, status, (date_created_gmt >= %s) AS recent, COUNT(*) AS n FROM {$wpdb->prefix}wc_orders WHERE type = 'shop_order' AND date_created_gmt >= %s GROUP BY gw, status, recent";
		} else {
			// 1.68.0: only the statuses counted below, and a post_date bound a day wider than the GMT one — post_date_gmt
			// has no index, so big stores scanned every order; (post_type, post_status, post_date) is indexed.
			$sql = "SELECT pm.meta_value AS gw, p.post_status AS status, (p.post_date_gmt >= %s) AS recent, COUNT(*) AS n FROM {$wpdb->posts} p LEFT JOIN {$wpdb->postmeta} pm ON pm.post_id = p.ID AND pm.meta_key = '_payment_method' WHERE p.post_type = 'shop_order' AND p.post_status IN ('wc-processing','wc-completed','wc-on-hold','wc-failed','wc-pending') AND p.post_date >= %s AND p.post_date_gmt >= %s GROUP BY gw, status, recent";
		}
		$buckets = array( 'wc-processing' => 'ok', 'wc-completed' => 'ok', 'wc-on-hold' => 'ok', 'wc-failed' => 'failed', 'wc-pending' => 'pending' );
		$loose = gmdate( 'Y-m-d H:i:s', $now - 9 * DAY_IN_SECONDS ); // local post_date is within a day of GMT
		$args  = $hpos ? array( $cut['day'], $cut['week'] ) : array( $cut['day'], $loose, $cut['week'] );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) as $r ) { // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$gw = (string) $r['gw'];
			if ( '' === $gw || ! isset( $buckets[ $r['status'] ] ) ) {
				continue;
			}
			if ( ! isset( $out['gateways'][ $gw ] ) ) {
				$settings                = get_option( 'woocommerce_' . $gw . '_settings' );
				$out['gateways'][ $gw ] = array(
					'title' => is_array( $settings ) && ! empty( $settings['title'] ) ? substr( wp_strip_all_tags( (string) $settings['title'] ), 0, 80 ) : $gw,
					'day'   => array( 'ok' => 0, 'failed' => 0, 'pending' => 0 ),
					'week'  => array( 'ok' => 0, 'failed' => 0, 'pending' => 0 ),
				);
			}
			$out['gateways'][ $gw ][ $r['recent'] ? 'day' : 'week' ][ $buckets[ $r['status'] ] ] += (int) $r['n'];
		}

		// Subscription renewals that failed (orders linked by _subscription_renewal), same two windows.
		if ( function_exists( 'wcs_order_contains_renewal' ) || class_exists( 'WC_Subscriptions_Core_Plugin' ) ) {
			if ( $hpos ) {
				$sql = "SELECT (o.date_created_gmt >= %s) AS recent, COUNT(DISTINCT o.id) AS n FROM {$wpdb->prefix}wc_orders o JOIN {$wpdb->prefix}wc_orders_meta m ON m.order_id = o.id AND m.meta_key = '_subscription_renewal' WHERE o.type = 'shop_order' AND o.status = 'wc-failed' AND o.date_created_gmt >= %s GROUP BY recent";
			} else {
				$sql = "SELECT (p.post_date_gmt >= %s) AS recent, COUNT(DISTINCT p.ID) AS n FROM {$wpdb->posts} p JOIN {$wpdb->postmeta} m ON m.post_id = p.ID AND m.meta_key = '_subscription_renewal' WHERE p.post_type = 'shop_order' AND p.post_status = 'wc-failed' AND p.post_date >= %s AND p.post_date_gmt >= %s GROUP BY recent";
			}
			$out['renewals'] = array( 'failed_day' => 0, 'failed_week' => 0 );
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ) as $r ) { // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
				$out['renewals'][ $r['recent'] ? 'failed_day' : 'failed_week' ] = (int) $r['n'];
			}
		}

		// HPOS: on, kept in sync with the old tables, and active plugins that declare themselves incompatible.
		$out['hpos'] = array( 'enabled' => $hpos, 'sync' => 'yes' === get_option( 'woocommerce_custom_orders_table_data_sync_enabled' ), 'incompatible' => array(), 'uncertain' => array() );
		if ( $hpos && function_exists( 'wc_get_container' ) && class_exists( '\Automattic\WooCommerce\Internal\Features\FeaturesController' ) ) {
			try {
				if ( ! function_exists( 'get_plugins' ) ) {
					require_once ABSPATH . 'wp-admin/includes/plugin.php';
				}
				$compat = wc_get_container()->get( \Automattic\WooCommerce\Internal\Features\FeaturesController::class )->get_compatible_plugins_for_feature( 'custom_order_tables', true );
				foreach ( array( 'incompatible', 'uncertain' ) as $k ) {
					$out['hpos'][ $k ] = array_slice( array_map( function ( $f ) { return strtok( (string) $f, '/' ); }, isset( $compat[ $k ] ) ? (array) $compat[ $k ] : array() ), 0, 20 );
				}
			} catch ( Throwable $e ) {
				$out['hpos']['incompatible'] = null; // couldn't ask — never reported as "none"
			}
		}

		// 1.80.3: does WooCommerce agree with the payment provider, as far as an order itself can tell? Orders marked paid
		// with no transaction ID from a gateway that records one on its other orders, and orders still waiting for payment
		// that already carry one. The last 7 days of checkout orders, test orders aside. Order and gateway IDs only.
		$payments = get_transient( 'relvato_payments_check' );
		if ( ! is_array( $payments ) ) {
			$payments = self::payment_mismatches( $this->recent_payment_rows( $now ), $now );
			set_transient( 'relvato_payments_check', $payments, HOUR_IN_SECONDS ); // a 7-day read: an hour old is still current
		}
		$out['payments'] = $payments;
		return new WP_REST_Response( $out, 200 );
	}

	/** 1.80.3: the last 7 days' paid, pending and cancelled orders (at most 2000, newest first), with what reconciling them needs. */
	private function recent_payment_rows( int $now ): array {
		global $wpdb;
		$from = gmdate( 'Y-m-d H:i:s', $now - 7 * DAY_IN_SECONDS );
		if ( $this->orders_in_hpos() ) {
			$sql  = "SELECT o.id, o.status, o.date_created_gmt AS created, o.payment_method AS gw, o.transaction_id AS tx, o.total_amount AS total, od.created_via AS via, od.date_paid_gmt AS paid FROM {$wpdb->prefix}wc_orders o LEFT JOIN {$wpdb->prefix}wc_order_operational_data od ON od.order_id = o.id WHERE o.type = 'shop_order' AND o.status IN ('wc-processing','wc-completed','wc-pending','wc-cancelled') AND o.date_created_gmt >= %s AND NOT EXISTS (SELECT 1 FROM {$wpdb->prefix}wc_orders_meta m WHERE m.order_id = o.id AND m.meta_key = '_relvato_test') ORDER BY o.id DESC LIMIT 2000";
			$args = array( $from );
		} else {
			$sql  = "SELECT p.ID AS id, p.post_status AS status, p.post_date_gmt AS created, gw.meta_value AS gw, tx.meta_value AS tx, tot.meta_value AS total, via.meta_value AS via, paid.meta_value AS paid FROM {$wpdb->posts} p LEFT JOIN {$wpdb->postmeta} gw ON gw.post_id = p.ID AND gw.meta_key = '_payment_method' LEFT JOIN {$wpdb->postmeta} tx ON tx.post_id = p.ID AND tx.meta_key = '_transaction_id' LEFT JOIN {$wpdb->postmeta} tot ON tot.post_id = p.ID AND tot.meta_key = '_order_total' LEFT JOIN {$wpdb->postmeta} via ON via.post_id = p.ID AND via.meta_key = '_created_via' LEFT JOIN {$wpdb->postmeta} paid ON paid.post_id = p.ID AND paid.meta_key = '_date_paid' WHERE p.post_type = 'shop_order' AND p.post_status IN ('wc-processing','wc-completed','wc-pending','wc-cancelled') AND p.post_date >= %s AND p.post_date_gmt >= %s AND NOT EXISTS (SELECT 1 FROM {$wpdb->postmeta} m WHERE m.post_id = p.ID AND m.meta_key = '_relvato_test') ORDER BY p.ID DESC LIMIT 2000";
			$args = array( gmdate( 'Y-m-d H:i:s', $now - 8 * DAY_IN_SECONDS ), $from );
		}
		return (array) $wpdb->get_results( $wpdb->prepare( $sql, $args ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- prepared just here
	}

	/** Whether an order's paid date is set (HPOS: a GMT datetime; posts: a unix timestamp in _date_paid). Pure. */
	public static function was_paid( $paid ): bool {
		$p = trim( (string) $paid );
		return '' !== $p && '0' !== $p && '0000-00-00 00:00:00' !== $p;
	}

	/** Gateways that take no payment through a provider (nothing to reconcile). */
	const OFFLINE_GATEWAYS = array( 'cod', 'bacs', 'cheque', 'free_of_charge', 'other' );

	/**
	 * 1.80.3: where an order and its payment provider may disagree (pure). Checkout orders with a total, from a gateway
	 * that takes payment online: marked paid (processing/completed) with no transaction ID while the same gateway recorded
	 * one on at least 3 other orders — a gateway that never records IDs isn't a mismatch — and never marked paid (still
	 * pending after 30 minutes, or cancelled with no paid date) though they carry one, where at least 3 (and twice as
	 * many) of the gateway's other unpaid orders carry none. Up to 5 order IDs each.
	 */
	public static function payment_mismatches( array $rows, int $now ): array {
		$by = array();
		foreach ( $rows as $r ) {
			$gw  = (string) ( $r['gw'] ?? '' );
			$via = (string) ( $r['via'] ?? '' );
			if ( '' === $gw || in_array( $gw, self::OFFLINE_GATEWAYS, true ) || (float) ( $r['total'] ?? 0 ) <= 0 || ! in_array( $via, array( '', 'checkout', 'store-api' ), true ) ) {
				continue;
			}
			if ( ! isset( $by[ $gw ] ) ) {
				$by[ $gw ] = array( 'with' => 0, 'without' => array(), 'pending' => array(), 'plain' => 0 );
			}
			$tx     = '' !== trim( (string) ( $r['tx'] ?? '' ) );
			$status = (string) ( $r['status'] ?? '' );
			if ( 'wc-processing' === $status || 'wc-completed' === $status ) {
				if ( $tx ) {
					++$by[ $gw ]['with'];
				} else {
					$by[ $gw ]['without'][] = (int) $r['id'];
				}
			} elseif ( ( 'wc-pending' === $status && strtotime( (string) $r['created'] . ' UTC' ) < $now - 1800 ) || ( 'wc-cancelled' === $status && ! self::was_paid( $r['paid'] ?? null ) ) ) {
				// Never marked paid: still pending after 30 minutes, or cancelled unpaid (WooCommerce cancels an unpaid
				// checkout order after its hold-stock time — where the classic "charged, but WooCommerce never heard" ends).
				if ( $tx ) {
					$by[ $gw ]['pending'][] = (int) $r['id'];
				} else {
					++$by[ $gw ]['plain'];
				}
			}
		}
		$out = array( 'checked' => count( $rows ), 'paid_without_transaction' => array(), 'unpaid_with_transaction' => array() );
		foreach ( $by as $gw => $g ) {
			if ( $g['with'] >= 3 && $g['without'] ) {
				$out['paid_without_transaction'][] = array( 'gateway' => (string) $gw, 'with' => $g['with'], 'count' => count( $g['without'] ), 'orders' => array_slice( $g['without'], 0, 5 ) );
			}
			// Only where this gateway's other unpaid orders usually carry no ID: one that writes its ID when payment starts
			// would otherwise flag every customer who left at the payment step.
			if ( $g['pending'] && $g['plain'] >= 3 && $g['plain'] >= 2 * count( $g['pending'] ) ) {
				$out['unpaid_with_transaction'][] = array( 'gateway' => (string) $gw, 'count' => count( $g['pending'] ), 'orders' => array_slice( $g['pending'], 0, 5 ) );
			}
		}
		return $out;
	}

	/* ============================ Activity log (1.41.0) ============================ */

	/**
	 * Cloudflare's published ranges (cloudflare.com/ips). A forwarded client address is only believed when the request
	 * came through one of these or a local proxy — otherwise anyone could set the header and sign in "from" a network
	 * the owner trusts.
	 */
	private static $cf_ranges = array(
		'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
		'190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
		'104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32',
		'2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
	);

	/** Is $ip inside $cidr (IPv4 or IPv6)? */
	public static function ip_in_cidr( $ip, $cidr ) {
		list( $net, $bits ) = array_pad( explode( '/', $cidr, 2 ), 2, null );
		$a = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$b = @inet_pton( $net ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $a || false === $b || strlen( $a ) !== strlen( $b ) ) {
			return false;
		}
		$bits = null === $bits ? strlen( $a ) * 8 : (int) $bits;
		$bytes = intdiv( $bits, 8 );
		if ( substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( ! $rest ) {
			return true;
		}
		$mask = chr( ( 0xFF << ( 8 - $rest ) ) & 0xFF );
		return ( $a[ $bytes ] & $mask ) === ( $b[ $bytes ] & $mask );
	}

	/** The visitor's address: the connecting one, or a forwarded one when it came through Cloudflare or a local proxy. */
	/** The three request headers client_ip() reads, sanitized. */
	private static function ip_headers(): array {
		$out = array();
		foreach ( array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' ) as $key ) {
			if ( isset( $_SERVER[ $key ] ) ) {
				$out[ $key ] = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
			}
		}
		return $out;
	}

	public static function client_ip( array $server ) {
		$remote = isset( $server['REMOTE_ADDR'] ) ? trim( (string) $server['REMOTE_ADDR'] ) : '';
		$local  = '' !== $remote && false === filter_var( $remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		$cf     = false;
		foreach ( self::$cf_ranges as $range ) {
			if ( self::ip_in_cidr( $remote, $range ) ) {
				$cf = true;
				break;
			}
		}
		if ( $cf || $local ) {
			$forwarded = isset( $server['HTTP_CF_CONNECTING_IP'] ) ? (string) $server['HTTP_CF_CONNECTING_IP'] : ( isset( $server['HTTP_X_FORWARDED_FOR'] ) ? trim( explode( ',', (string) $server['HTTP_X_FORWARDED_FOR'] )[0] ) : '' );
			if ( filter_var( $forwarded, FILTER_VALIDATE_IP ) ) {
				return $forwarded;
			}
		}
		return filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '';
	}

	/** The network, never the address: IPv4 to /24, IPv6 to /48. */
	public static function ip_prefix( $ip ) {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$p = explode( '.', $ip );
			return $p[0] . '.' . $p[1] . '.' . $p[2] . '.0/24';
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$h = str_split( bin2hex( inet_pton( $ip ) ), 4 );
			return implode( ':', array_map( function ( $x ) { return ltrim( $x, '0' ) ?: '0'; }, array_slice( $h, 0, 3 ) ) ) . '::/48';
		}
		return '';
	}

	/** An administrator or editor signed in: who, which role, from which network. */
	public function on_login_activity( $user_login, $user = null ): void {
		if ( ! $user || ! is_object( $user ) ) {
			return;
		}
		// When each account that can publish last signed in, for dormant accounts: administrators since 1.56.0,
		// editors and authors since 1.79.0. Kept on the site; only dormant ones are ever sent (dormant_editors).
		if ( ! empty( $user->ID ) && user_can( $user, 'publish_posts' ) ) {
			update_user_meta( (int) $user->ID, 'relvato_last_login', time() );
		}
		if ( ! user_can( $user, 'edit_others_posts' ) ) {
			return; // customers, subscribers and authors sign in all day; only editors and administrators become events
		}
		$this->queue_event( array(
			'reason' => 'login',
			'actor'  => (string) $user_login,
			'role'   => user_can( $user, 'manage_options' ) ? 'administrator' : 'editor',
			'ip'     => self::ip_prefix( self::client_ip( self::ip_headers() ) ),
		) );
	}

	/**
	 * A failed sign-in. Counted per 10-minute window and sent as one event — never the usernames tried, only how many
	 * distinct ones, how many belong to real accounts (an attacker who knows your usernames), and from which networks.
	 */
	public function on_login_failed_activity( $username ): void {
		if ( ! $this->is_configured() ) {
			return;
		}
		$now = time();
		$agg = get_option( 'relvato_failed_logins' );
		$agg = is_array( $agg ) ? $agg : array( 'from' => $now, 'count' => 0, 'users' => array(), 'known' => 0, 'ips' => array() );
		$agg['count']++;
		$u = strtolower( trim( (string) $username ) );
		$h = substr( hash( 'sha256', $u ), 0, 12 );
		if ( ! isset( $agg['users'][ $h ] ) && count( $agg['users'] ) < 200 ) {
			$agg['users'][ $h ] = 1;
			if ( '' !== $u && ( username_exists( $u ) || ( is_email( $u ) && email_exists( $u ) ) ) ) {
				$agg['known']++;
			}
		}
		$ip = self::ip_prefix( self::client_ip( self::ip_headers() ) );
		if ( '' !== $ip && ( isset( $agg['ips'][ $ip ] ) || count( $agg['ips'] ) < 20 ) ) {
			$agg['ips'][ $ip ] = ( isset( $agg['ips'][ $ip ] ) ? $agg['ips'][ $ip ] : 0 ) + 1;
		}
		update_option( 'relvato_failed_logins', $agg, false );
		if ( ! wp_next_scheduled( 'relvato_flush_failed_logins' ) ) {
			wp_schedule_single_event( (int) $agg['from'] + 600, 'relvato_flush_failed_logins' );
		}
	}

	/** WP-Cron: send the failed sign-ins counted in the last window as one event. */
	public function flush_failed_logins(): void {
		$agg = get_option( 'relvato_failed_logins' );
		delete_option( 'relvato_failed_logins' );
		if ( ! is_array( $agg ) || empty( $agg['count'] ) || ! $this->activity_log_enabled() ) {
			return;
		}
		arsort( $agg['ips'] );
		$this->queue_event( array(
			'reason'         => 'login_failed',
			'count'          => (int) $agg['count'],
			'distinct_users' => count( $agg['users'] ),
			'known_users'    => (int) $agg['known'],
			'ips'            => array_slice( $agg['ips'], 0, 10, true ),
			'from'           => (int) $agg['from'],
			'to'             => time(),
		) );
	}

	/** The settings that change who can get in or where the site lives. */
	private static $watched_options = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'blog_public', 'permalink_structure' );

	public function on_setting_activity( $option, $old, $value ): void {
		if ( ! in_array( $option, self::$watched_options, true ) || $old === $value ) {
			return;
		}
		$show = function ( $v ) use ( $option ) {
			$v = is_scalar( $v ) ? (string) $v : wp_json_encode( $v );
			// The admin address is someone's email: its domain says enough.
			return 'admin_email' === $option ? ( false !== strpos( $v, '@' ) ? '…@' . substr( strrchr( $v, '@' ), 1 ) : '' ) : substr( (string) $v, 0, 200 );
		};
		$this->queue_event( array( 'reason' => 'setting', 'option' => $option, 'from' => $show( $old ), 'to' => $show( $value ) ) );
	}

	/** WordPress's plugin/theme file editor saved a file (the AJAX save runs this first). */
	public function on_file_edit_activity(): void {
		$save = $this->editor_save_request();
		if ( $save ) {
			$this->queue_event( array( 'reason' => 'file_edit', 'file' => substr( $save['file'], 0, 200 ), 'target' => substr( $save['kind'] . ' ' . $save['target'], 0, 120 ) ) );
		}
	}

	/**
	 * 1.77.0: the file-editor save this request carries — only when it's a real one: a user who may edit code, and the
	 * same nonce WordPress itself checks for that save (wp_edit_theme_plugin_file: "edit-plugin_<file>" /
	 * "edit-theme_<stylesheet>_<file>"). A forged or stale request is never recorded. Null otherwise.
	 *
	 * @return array{file: string, target: string, kind: string}|null
	 */
	private function editor_save_request(): ?array {
		if ( ! current_user_can( 'edit_plugins' ) && ! current_user_can( 'edit_themes' ) ) {
			return null; // anyone signed in can reach admin-ajax; only an editor of code can save a file
		}
		$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
		$file  = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
		if ( '' === $nonce || '' === $file ) {
			return null;
		}
		if ( ! empty( $_POST['plugin'] ) ) {
			$plugin = sanitize_text_field( wp_unslash( $_POST['plugin'] ) );
			return wp_verify_nonce( $nonce, 'edit-plugin_' . $file ) ? array( 'file' => $file, 'target' => $plugin, 'kind' => 'plugin' ) : null;
		}
		if ( ! empty( $_POST['theme'] ) ) {
			$theme = sanitize_text_field( wp_unslash( $_POST['theme'] ) );
			return wp_verify_nonce( $nonce, 'edit-theme_' . $theme . '_' . $file ) ? array( 'file' => $file, 'target' => $theme, 'kind' => 'theme' ) : null;
		}
		return null;
	}

	public function on_app_password_created( $user_id, $item = array() ): void {
		$u = get_userdata( (int) $user_id );
		$this->queue_event( array( 'reason' => 'app_password', 'action' => 'created', 'target' => $u ? (string) $u->user_login : '', 'name' => substr( (string) ( isset( $item['name'] ) ? $item['name'] : '' ), 0, 120 ) ) );
	}

	public function on_app_password_deleted( $user_id, $item = array() ): void {
		$u = get_userdata( (int) $user_id );
		$this->queue_event( array( 'reason' => 'app_password', 'action' => 'deleted', 'target' => $u ? (string) $u->user_login : '', 'name' => substr( (string) ( isset( $item['name'] ) ? $item['name'] : '' ), 0, 120 ) ) );
	}

	/** A privileged account is about to be deleted (after, it's gone and its role with it). */
	public function on_user_delete_activity( $user_id ): void {
		$u = get_userdata( (int) $user_id );
		if ( $u && user_can( $u, 'edit_others_posts' ) ) {
			$this->queue_event( array( 'reason' => 'user_deleted', 'target' => (string) $u->user_login, 'role' => user_can( $u, 'manage_options' ) ? 'administrator' : 'editor' ) );
		}
	}

	/**
	 * 1.78.0 "Sign everyone out" (offered by Relvato during quarantine and after a compromise finding; applied here by an
	 * administrator who can edit users). Ends every session of every account that can edit the site — administrators,
	 * editors, authors, contributors, shop managers — or of every account when $everyone, except the administrator's
	 * own session in this browser; then revokes the application passwords they ticked. Works with any session store
	 * (WP_Session_Tokens). Can't be undone: everyone simply signs in again. Returns the counts, or an error.
	 */
	public function sign_out_everyone( array $revoke, bool $everyone ): array {
		if ( ! class_exists( 'WP_Session_Tokens' ) || ! current_user_can( 'edit_users' ) ) {
			return array( 'error' => __( 'You are not allowed to sign other users out.', 'relvato' ) );
		}
		$me   = get_current_user_id();
		$keep = wp_get_session_token();
		$ids  = get_users( array( 'capability__in' => array( 'edit_posts' ), 'fields' => 'ID', 'number' => 2000 ) );
		if ( $everyone ) {
			// Accounts with a stored session (WordPress's own store) — customers and subscribers included.
			$ids = array_merge( $ids, get_users( array( 'meta_key' => 'session_tokens', 'meta_compare' => 'EXISTS', 'fields' => 'ID', 'number' => 20000 ) ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- one administrator click, after a hack
		}
		$sessions = 0;
		$users    = 0;
		foreach ( array_unique( array_map( 'intval', array_merge( $ids, array( $me ) ) ) ) as $uid ) {
			$manager = WP_Session_Tokens::get_instance( $uid );
			$before  = count( (array) $manager->get_all() );
			if ( $uid === $me ) {
				$manager->destroy_others( $keep );
				$ended = max( 0, $before - 1 );
			} else {
				$manager->destroy_all();
				$ended = $before;
			}
			$sessions += $ended;
			$users    += $ended > 0 ? 1 : 0;
		}
		$revoked = 0;
		if ( class_exists( 'WP_Application_Passwords' ) ) {
			foreach ( array_slice( $revoke, 0, 100 ) as $pair ) {
				$parts = explode( ':', (string) $pair, 2 );
				$uid   = (int) $parts[0];
				$uuid  = isset( $parts[1] ) ? (string) $parts[1] : '';
				if ( $uid <= 0 || ! preg_match( '/^[0-9a-f-]{36}$/i', $uuid ) || ! current_user_can( 'edit_user', $uid ) ) {
					continue;
				}
				if ( true === WP_Application_Passwords::delete_application_password( $uid, $uuid ) ) {
					++$revoked;
				}
			}
		}
		return array( 'sessions' => $sessions, 'users' => $users, 'appPasswords' => $revoked );
	}

	/** Every application password on the site (newest first, at most 30): whose, name, created, last used — never the hash. */
	public function signout_app_passwords(): array {
		if ( ! class_exists( 'WP_Application_Passwords' ) ) {
			return array();
		}
		$out   = array();
		$users = get_users( array( 'meta_key' => '_application_passwords', 'meta_compare' => 'EXISTS', 'fields' => array( 'ID', 'user_login' ), 'number' => 500 ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- shown only on the sign-out suggestion
		foreach ( $users as $u ) {
			foreach ( (array) WP_Application_Passwords::get_user_application_passwords( (int) $u->ID ) as $pw ) {
				if ( empty( $pw['uuid'] ) ) {
					continue;
				}
				$out[] = array(
					'user'      => (int) $u->ID,
					'login'     => (string) $u->user_login,
					'uuid'      => (string) $pw['uuid'],
					'name'      => isset( $pw['name'] ) ? (string) $pw['name'] : '',
					'created'   => (int) ( $pw['created'] ?? 0 ),
					'last_used' => (int) ( $pw['last_used'] ?? 0 ),
				);
			}
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return $b['created'] <=> $a['created'];
			}
		);
		return array_slice( $out, 0, 30 );
	}

	/** The sign-out suggestion's choices: the application passwords (recent ones ticked) and "customers too". */
	private function signout_choices(): string {
		$pws  = $this->signout_app_passwords();
		$html = '<span class="rv-small"><label><input type="checkbox" name="everyone" value="1"> ' . esc_html__( 'Also sign out customers and subscribers (by default only accounts that can edit the site are signed out)', 'relvato' ) . '</label></span>';
		if ( ! $pws ) {
			return $html . '<span class="rv-small rv-muted">' . esc_html__( 'No application passwords on this site.', 'relvato' ) . '</span>';
		}
		$recent = time() - 14 * DAY_IN_SECONDS;
		$items  = '';
		foreach ( $pws as $pw ) {
			$when   = $pw['created'] ? wp_date( get_option( 'date_format' ), $pw['created'] ) : __( 'unknown', 'relvato' );
			$used   = $pw['last_used'] ? wp_date( get_option( 'date_format' ), $pw['last_used'] ) : __( 'never', 'relvato' );
			/* translators: 1: user login, 2: application password name, 3: date created, 4: date last used or "never". */
			$label  = sprintf( __( '%1$s &middot; %2$s &middot; created %3$s &middot; last used %4$s', 'relvato' ), esc_html( $pw['login'] ), esc_html( $pw['name'] ), esc_html( $when ), esc_html( $used ) );
			$items .= '<li><label><input type="checkbox" name="revoke[]" value="' . esc_attr( $pw['user'] . ':' . $pw['uuid'] ) . '"' . ( $pw['created'] >= $recent ? ' checked' : '' ) . '> ' . $label . '</label></li>';
		}
		return $html . '<span class="rv-small">' . esc_html__( 'Revoke these application passwords too (ones created in the last 14 days are ticked):', 'relvato' ) . '</span><ul class="rv-sg-items">' . $items . '</ul>';
	}

	/** The open "Sign everyone out" suggestion's id in a checks payload, or ''. */
	private static function open_signout_id( $checks ): string {
		foreach ( (array) ( is_array( $checks ) ? ( $checks['suggestions'] ?? array() ) : array() ) as $s ) {
			if ( is_array( $s ) && 'signout' === ( $s['kind'] ?? '' ) ) {
				return (string) ( $s['id'] ?? '' );
			}
		}
		return '';
	}

	/** A user's application passwords: name, id and dates only — never the hash or the last IP. */
	public function app_passwords_of( $user_id ) {
		if ( ! class_exists( 'WP_Application_Passwords' ) ) {
			return array();
		}
		$out = array();
		foreach ( (array) WP_Application_Passwords::get_user_application_passwords( $user_id ) as $p ) {
			$out[] = array(
				'uuid'      => isset( $p['uuid'] ) ? (string) $p['uuid'] : '',
				'name'      => isset( $p['name'] ) ? (string) $p['name'] : '',
				'created'   => ! empty( $p['created'] ) ? gmdate( 'Y-m-d\TH:i:s\Z', (int) $p['created'] ) : null,
				'last_used' => ! empty( $p['last_used'] ) ? gmdate( 'Y-m-d\TH:i:s\Z', (int) $p['last_used'] ) : null,
			);
		}
		return $out;
	}

	/**
	 * 1.79.0: two-factor plugins whose enrolment Relvato can read, by folder → reader. Each reader says only whether
	 * an account has a method set up, never a secret or a code. Storage read from each plugin's own source (2026-11):
	 * Two Factor 0.17.0, Solid Security 10.0.6 (keeps Two Factor's user meta), WP 2FA 4.3.0, Wordfence Login Security
	 * (Wordfence 9.1.1 / standalone 1.1.18), miniOrange 6.6.0, Google Authenticator 0.56, All-In-One Security 5.5.1
	 * and Two Factor Authentication (the same Simba code).
	 */
	const TWOFA_READERS = array(
		'two-factor'                          => 'twofa_two_factor',
		'better-wp-security'                  => 'twofa_two_factor',
		'ithemes-security-pro'                => 'twofa_two_factor',
		'wp-2fa'                              => 'twofa_wp2fa',
		'wordfence'                           => 'twofa_wordfence',
		'wordfence-login-security'            => 'twofa_wordfence',
		'miniorange-2-factor-authentication'  => 'twofa_miniorange',
		'google-authenticator'                => 'twofa_google_authenticator',
		'all-in-one-wp-security-and-firewall' => 'twofa_simba',
		'two-factor-authentication'           => 'twofa_simba',
	);

	/** 1.79.0: two-factor plugins whose enrolment can't be read here: with one active, nobody is reported as missing it. */
	const TWOFA_UNREADABLE = array( 'wp-simple-firewall' );

	/**
	 * 1.79.0: per account, whether two-factor is set up: true (in a plugin read above), false (a readable plugin is
	 * active and the account has nothing in any of them), null (no readable plugin, or one Relvato can't read is
	 * active, such as Shield or Jetpack's WordPress.com sign-in). Plus which plugins were read and which couldn't be.
	 */
	private function twofa_status( array $ids ): array {
		$active = array();
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		foreach ( array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		$readers = array();
		foreach ( self::TWOFA_READERS as $slug => $reader ) {
			if ( isset( $active[ $slug ] ) ) {
				$readers[ $slug ] = $reader;
			}
		}
		$unreadable = array();
		foreach ( self::TWOFA_UNREADABLE as $slug ) {
			if ( isset( $active[ $slug ] ) ) {
				$unreadable[] = $slug;
			}
		}
		if ( isset( $active['jetpack'] ) && in_array( 'sso', (array) get_option( 'jetpack_active_modules', array() ), true ) ) {
			$unreadable[] = 'jetpack-sso'; // two-factor lives on WordPress.com, out of sight
		}
		$by_user = array();
		foreach ( $ids as $id ) {
			$id = (int) $id;
			$on = false;
			foreach ( array_unique( array_values( $readers ) ) as $reader ) {
				if ( $this->$reader( $id ) ) {
					$on = true;
					break;
				}
			}
			$by_user[ $id ] = $on ? true : ( ( $readers && ! $unreadable ) ? false : null );
		}
		return array( 'readers' => array_keys( $readers ), 'unreadable' => $unreadable, 'by_user' => $by_user );
	}

	/** Two Factor and Solid Security: an enabled provider that works (TOTP has its key, backup codes have codes left). */
	private function twofa_two_factor( int $id ): bool {
		$providers = get_user_meta( $id, '_two_factor_enabled_providers', true );
		foreach ( is_array( $providers ) ? $providers : array() as $provider ) {
			$provider = (string) $provider;
			if ( 'Two_Factor_Dummy' === $provider ) {
				continue; // a test provider
			}
			if ( 'Two_Factor_Totp' === $provider ) {
				if ( metadata_exists( 'user', $id, '_two_factor_totp_key' ) ) {
					return true; // only that a key exists — never the key
				}
				continue;
			}
			if ( 'Two_Factor_Backup_Codes' === $provider ) {
				$codes = get_user_meta( $id, '_two_factor_backup_codes', true ); // stored hashed
				if ( is_array( $codes ) && $codes ) {
					return true;
				}
				continue;
			}
			return true; // Email and the other providers need nothing more
		}
		return false;
	}

	/** WP 2FA: the method the account set up (totp, email, passkeys…). */
	private function twofa_wp2fa( int $id ): bool {
		return '' !== trim( (string) get_user_meta( $id, 'wp_2fa_enabled_methods', true ) );
	}

	/** Wordfence Login Security (bundled or standalone): a row in its two-factor table. Only the row's id is read. */
	private function twofa_wordfence( int $id ): bool {
		global $wpdb;
		static $table = null;
		if ( null === $table ) {
			$name  = $wpdb->base_prefix . 'wfls_2fa_secrets';
			$table = ( $name === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $name ) ) ) ? $name : ''; // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		if ( '' === $table ) {
			return false;
		}
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE user_id = %d LIMIT 1', $table, $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** miniOrange: set up through the plugin, with a method chosen. */
	private function twofa_miniorange( int $id ): bool {
		$d = get_user_meta( $id, 'mo2f_user_2fa_data', true );
		return is_array( $d ) && isset( $d['mo_2factor_user_registration_status'] ) && 'MO_2_FACTOR_PLUGIN_SETTINGS' === $d['mo_2factor_user_registration_status'] && ! empty( $d['mo2f_configured_2FA_method'] );
	}

	/** Google Authenticator: switched on in the account's profile. */
	private function twofa_google_authenticator( int $id ): bool {
		return 'enabled' === trim( (string) get_user_option( 'googleauthenticator_enabled', $id ) );
	}

	/** All-In-One Security and Two Factor Authentication (Simba): turned on by the account. */
	private function twofa_simba( int $id ): bool {
		return (bool) get_user_meta( $id, 'tfa_enable_tfa', true );
	}

	/**
	 * 1.35.0: other credentials that sign in without the login form, so 2FA and login limits never see them — what
	 * an intruder leaves behind to get back in after the password is changed. WooCommerce REST API keys, and the
	 * clients of the OAuth-server plugins (WP OAuth Server, miniOrange). Only for plugins that are active, capped,
	 * and never a secret: name, whose account, what it may do, where it redirects (the host), and dates when the
	 * plugin keeps them. Storage verified against WooCommerce 10, WP OAuth Server 4.5.2 and miniOrange 6.4.0.
	 */
	public function login_free_credentials() {
		global $wpdb;
		$active = array();
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			$active[ strtok( (string) $file, '/' ) ] = true;
		}
		$login = function ( $id ) {
			$u = $id ? get_userdata( (int) $id ) : false;
			return $u ? (string) $u->user_login : null;
		};
		$table_exists = function ( $table ) use ( $wpdb ) {
			return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) );
		};
		$out = array();
		if ( isset( $active['woocommerce'] ) && $table_exists( $wpdb->prefix . 'woocommerce_api_keys' ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix.
			$rows = (array) $wpdb->get_results( "SELECT key_id, user_id, description, permissions, truncated_key, last_access FROM {$wpdb->prefix}woocommerce_api_keys ORDER BY key_id DESC LIMIT 50", ARRAY_A );
			foreach ( $rows as $r ) {
				$out[] = array(
					'kind'      => 'woo_api_key',
					'id'        => 'woo:' . (int) $r['key_id'],
					'name'      => (string) $r['description'],
					'hint'      => '…' . (string) $r['truncated_key'],
					'user'      => $login( $r['user_id'] ),
					'access'    => (string) $r['permissions'],
					'created'   => null,
					'last_used' => $r['last_access'] ? get_gmt_from_date( $r['last_access'], 'Y-m-d\TH:i:s\Z' ) : null, // WooCommerce writes site-local time
				);
			}
		}
		if ( isset( $active['oauth2-provider'] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_title, post_date_gmt FROM {$wpdb->posts} WHERE post_type = %s AND post_status = 'publish' ORDER BY ID DESC LIMIT 50", 'wo_client' ), ARRAY_A );
			foreach ( $rows as $r ) {
				$grants = (array) get_post_meta( (int) $r['ID'], 'grant_types', true );
				$out[]  = array(
					'kind'      => 'oauth_client',
					'source'    => 'WP OAuth Server',
					'id'        => 'wo:' . (int) $r['ID'],
					'name'      => (string) $r['post_title'],
					// client_credentials tokens act as this account, with no one signing in.
					'user'      => $login( get_post_meta( (int) $r['ID'], 'user_id', true ) ),
					'access'    => implode( ',', array_map( 'strval', $grants ) ),
					'redirect'  => (string) wp_parse_url( (string) get_post_meta( (int) $r['ID'], 'redirect_uri', true ), PHP_URL_HOST ),
					'created'   => '0000-00-00 00:00:00' !== $r['post_date_gmt'] ? gmdate( 'Y-m-d\TH:i:s\Z', strtotime( $r['post_date_gmt'] . ' UTC' ) ) : null,
					'last_used' => null,
				);
			}
		}
		if ( isset( $active['miniorange-oauth-20-server'] ) && $table_exists( $wpdb->base_prefix . 'moos_oauth_clients' ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->base_prefix.
			$rows = (array) $wpdb->get_results( "SELECT client_name, client_id, redirect_uri FROM {$wpdb->base_prefix}moos_oauth_clients LIMIT 50", ARRAY_A );
			foreach ( $rows as $r ) {
				$out[] = array(
					'kind'      => 'oauth_client',
					'source'    => 'miniOrange OAuth Server',
					'id'        => 'mo:' . substr( hash( 'sha256', (string) $r['client_id'] ), 0, 16 ), // the client_id itself stays here
					'name'      => (string) $r['client_name'],
					'user'      => null,
					'access'    => '',
					'redirect'  => (string) wp_parse_url( (string) $r['redirect_uri'], PHP_URL_HOST ),
					'created'   => null,
					'last_used' => null,
				);
			}
		}
		return $out;
	}

	/** Theme-integrity + dropped-file tripwire for Relvato's theme-integrity journey. Returns a manifest
	 *  (wp-content-relative path => md5) of the active theme's PHP/JS files, plus any stray executable .php
	 *  dropped where code shouldn't live — mu-plugins, wp-content root, uploads. The worker diffs this against
	 *  a self-captured baseline to flag modified/added/removed files and dropped malware. Token-gated; bounded
	 *  in both files hashed and directory entries examined so it can't run away on a huge uploads folder. */
	/**
	 * Which of the paths Relvato asks about actually exist in the web root.
	 *
	 * The exposure scan's job is to find files that shouldn't be reachable — /.env, /.git/config,
	 * /wp-config.php.bak, /backup.sql. Asking for them over HTTP is also exactly what a server firewall
	 * (Imunify360, Wordfence, ModSecurity) is built to catch, so on a protected site the scan gets the
	 * whole IP banned mid-run and then can't see anything at all. Asking the site itself is both kinder
	 * and more accurate: no attack-shaped traffic, and a firewall's 403 can no longer be mistaken for
	 * "that file isn't there".
	 *
	 * Existence only — never contents, never a listing. These files hold credentials, so the answer is
	 * deliberately the smallest one that is useful: it exists, and how big it is.
	 */
	/**
	 * The exposure findings only the server itself can see.
	 *
	 * Probing from outside can only find a file whose name Relvato guessed. The dangerous one is never
	 * called backup.sql — it's "site-backup-2026-03-11.zip", or "db_dump (copy).sql", sitting in the web
	 * root because someone made it before an update and forgot. From in here we can just look, so the
	 * scan finds what it could never have guessed.
	 *
	 * Also reported: the wp-config decisions that quietly widen the blast radius of any other problem —
	 * the file editor left on (an admin session becomes code execution), debug output shown to visitors
	 * (paths and queries), sample security keys (login cookies can be forged), a writable wp-config, and
	 * PHP files that have appeared in the uploads folder, where PHP has no business being.
	 *
	 * Paths and sizes only, never contents. Bounded: this runs on live sites with big uploads trees, so
	 * it walks a limited number of entries and stops.
	 */
	/** 1.25.0: the search-engine verification files at the site root (Google, Yandex and Baidu HTML files), by
	 *  name only. An attacker who adds their own becomes an owner in Search Console; the files are public, but only
	 *  the server can list them. */
	public function rest_search_verification( $request ) {
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		return new WP_REST_Response( array( 'files' => $this->verification_files( get_home_path() ) ), 200 );
	}

	/** Names in $dir that look like verification files — files only, bounded (a root can hold thousands). */
	public function verification_files( $dir ) {
		$out = array();
		$dh  = @opendir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! $dh ) {
			return $out;
		}
		$dir  = rtrim( $dir, '/\\' );
		$seen = 0;
		while ( false !== ( $name = readdir( $dh ) ) && $seen++ < 20000 ) {
			if ( preg_match( '/^(google[0-9a-z]{8,40}|yandex_[0-9a-z]{8,40}|baidu_verify_[0-9a-z_-]{4,40})\.html$/i', $name ) && is_file( $dir . '/' . $name ) ) {
				$out[] = $name;
				if ( count( $out ) >= 50 ) {
					break;
				}
			}
		}
		closedir( $dh );
		sort( $out );
		return $out;
	}

	public function rest_hardening( $request ) {
		$root = $this->normalize_path( realpath( ABSPATH ) );

		// ── leftovers: archives, dumps and version-control directories under the web root ──────────────
		$MAX_SEEN  = 20000; // directory entries examined, so a huge uploads tree can't stall the request
		$MAX_FOUND = 25;
		$leftovers = array();
		$seen      = 0;
		// Where they actually turn up: the web root itself and one level down. A dump buried 6 levels
		// inside a plugin's cache is not what gets downloaded by a stranger.
		$risky_ext = array( 'sql', 'gz', 'tgz', 'zip', 'tar', 'bak', 'old', 'save', 'swp', 'swo', 'orig', 'rej' );
		$vcs_dirs  = array( '.git', '.svn', '.hg', '.bzr' );
		$walk = function ( $dir, $depth ) use ( &$walk, &$leftovers, &$seen, $root, $risky_ext, $vcs_dirs, $MAX_SEEN, $MAX_FOUND ) {
			if ( $depth > 1 || $seen >= $MAX_SEEN || count( $leftovers ) >= $MAX_FOUND ) {
				return;
			}
			$entries = @scandir( $dir );
			if ( ! is_array( $entries ) ) {
				return;
			}
			foreach ( $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry || $seen >= $MAX_SEEN || count( $leftovers ) >= $MAX_FOUND ) {
					continue;
				}
				$seen++;
				$abs = $this->normalize_path( $dir . '/' . $entry );
				$rel = substr( $abs, strlen( $root ) );
				if ( is_dir( $abs ) ) {
					if ( in_array( strtolower( $entry ), $vcs_dirs, true ) ) {
						$leftovers[] = array( 'path' => $rel, 'kind' => 'vcs' );
						continue;
					}
					$walk( $abs, $depth + 1 );
					continue;
				}
				$ext = strtolower( pathinfo( $abs, PATHINFO_EXTENSION ) );
				// Editors don't always leave a tidy extension: vim and many FTP clients just append "~",
				// which is how wp-config.php~ ends up readable in the web root.
				if ( '~' === substr( $entry, -1 ) ) {
					$leftovers[] = array( 'path' => $rel, 'kind' => 'editor-backup', 'bytes' => (int) @filesize( $abs ) );
					continue;
				}
				if ( in_array( $ext, $risky_ext, true ) ) {
					$leftovers[] = array( 'path' => $rel, 'kind' => in_array( $ext, array( 'sql', 'gz', 'tgz', 'zip', 'tar' ), true ) ? 'archive' : 'editor-backup', 'bytes' => (int) @filesize( $abs ) );
				}
			}
		};
		$walk( $root, 0 );

		// ── PHP where PHP shouldn't be: uploads is for media, and a .php file there is how a backdoor
		//    survives a plugin being removed ─────────────────────────────────────────────────────────
		$uploads_php       = 0;
		$uploads_php_paths = array(); // 1.79.2: which ones (inside uploads, at most 20), so the finding can name them
		$upload_dir        = wp_upload_dir();
		$upload_base = isset( $upload_dir['basedir'] ) ? $this->normalize_path( $upload_dir['basedir'] ) : '';
		if ( $upload_base && is_dir( $upload_base ) ) {
			try {
				$it  = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $upload_base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
				$cnt = 0;
				foreach ( $it as $file ) {
					if ( ++$cnt > $MAX_SEEN ) {
						break;
					}
					// index.php is the exception: security plugins and WordPress itself drop a blank one in
					// uploads precisely to stop directory listing, so counting it would flag good practice.
					// 1.78.0: every extension PHP runs (.phtml, .phar, .php7…), and an index.php only when it holds code —
					// a webshell named index.php was skipped by name.
					if ( $file->isFile() && $this->is_runnable_file( $file->getPathname(), $file->getFilename() ) ) {
						$uploads_php++;
						$uploads_php_paths[] = ltrim( substr( $this->normalize_path( $file->getPathname() ), strlen( $upload_base ) ), '/' );
						if ( $uploads_php >= 20 ) {
							break;
						}
					}
				}
			} catch ( \Exception $e ) { // phpcs:ignore
				$uploads_php       = 0; // unreadable tree — say nothing rather than something wrong
				$uploads_php_paths = array();
			}
		}

		// ── the security keys: only WHETHER each is defined. 1.77.0: their values are never read (WordPress.org review,
		//    2026-10): nothing derived from a key or salt may leave the site, and comparing them is already reading them.
		$missing_salts = 0;
		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as $name ) {
			if ( ! defined( $name ) ) {
				$missing_salts++;
			}
		}

		// File permissions: Unix modes only. Windows reports 0666/0777-style modes that mean nothing here (1.79.0: null).
		$unix_perms   = 'Windows' !== PHP_OS_FAMILY;
		$config_path  = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		$config_perms = ( $unix_perms && file_exists( $config_path ) ) ? ( (int) ( @fileperms( $config_path ) & 0777 ) ) : null;
		// Whether PHP runs as wp-config.php's owner (suPHP, per-user PHP-FPM): then 640 or 600 still works and a
		// world-readable file is worth tightening. When PHP runs as another user, "others can read" is often how the
		// web server reads it at all, so Relvato says nothing. Null when it can't tell.
		$config_owner_is_php = null;
		if ( null !== $config_perms && function_exists( 'posix_geteuid' ) ) {
			$owner = @fileowner( $config_path );
			if ( false !== $owner ) {
				$config_owner_is_php = ( posix_geteuid() === $owner );
			}
		}
		$root_files     = $this->root_files();
		$htaccess_perms = ( $unix_perms && isset( $root_files['.htaccess'] ) ) ? ( (int) ( @fileperms( $root_files['.htaccess'] ) & 0777 ) ) : null;

		return array(
			'leftovers'    => $leftovers,
			'uploads_php'  => $uploads_php,
			'uploads_php_paths' => $uploads_php_paths,
			// Where uploads are served from, so Relvato can ask the server (with a made-up name) whether it runs PHP there.
			'uploads_url'  => isset( $upload_dir['baseurl'] ) ? (string) $upload_dir['baseurl'] : '',
			'missing_salts' => $missing_salts,
			'config_perms' => $config_perms,
			'config_owner_is_php' => $config_owner_is_php,
			'htaccess_perms' => $htaccess_perms,
			'config'       => array(
				'file_editor'   => ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ),
				'file_mods'     => ! ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ),
				'debug'         => defined( 'WP_DEBUG' ) && WP_DEBUG,
				// What's in effect, not just what wp-config.php says: Relvato's "Hide PHP errors" turns display off.
				'debug_display' => defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) && (bool) ini_get( 'display_errors' ),
				'debug_log'     => defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG,
				'ssl_admin'     => defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN,
				'environment'   => function_exists( 'wp_get_environment_type' ) ? wp_get_environment_type() : '',
			),
			'relvato_hardening' => $this->hardening_active(),
			'php'          => array(
				'version'        => PHP_VERSION,
				'display_errors' => (bool) ini_get( 'display_errors' ),
				'expose_php'     => (bool) ini_get( 'expose_php' ),
			),
		);
	}

	public function rest_exposed_files( $request ) {
		$raw   = (string) $request->get_param( 'paths' );
		$paths = array_slice( array_filter( array_map( 'trim', explode( ',', $raw ) ) ), 0, 24 );
		$root  = $this->normalize_path( realpath( ABSPATH ) );
		$present = array();
		$checked = 0;
		foreach ( $paths as $path ) {
			// Web-root-relative, printable, and no traversal. Anything else is simply not answered —
			// this endpoint must never become a way to ask whether an arbitrary file on the server exists.
			if ( ! preg_match( '#^/[A-Za-z0-9._~/-]{1,200}$#', $path ) || false !== strpos( $path, '..' ) ) {
				continue;
			}
			$checked++;
			$real = realpath( ABSPATH . ltrim( $path, '/' ) );
			if ( false === $real ) {
				continue; // not there — the good case
			}
			$real = $this->normalize_path( $real );
			// A symlink can resolve outside the web root; that is not something we report on.
			if ( '' === $root || 0 !== strpos( $real, $root ) ) {
				continue;
			}
			if ( is_dir( $real ) ) {
				$present[] = array( 'path' => $path, 'type' => 'dir' );
			} elseif ( is_file( $real ) ) {
				$present[] = array( 'path' => $path, 'type' => 'file', 'bytes' => (int) @filesize( $real ) );
			}
		}
		return array( 'checked' => $checked, 'present' => $present );
	}

	/**
	 * 1.78.0: every .htaccess and .user.ini under wp-content — not only the root's. Malware writes them into nested
	 * folders (a hacked site in the wild had hundreds under wp-content/well-known/acme-challenge/), to run its PHP, lock
	 * everything else out, or redirect search visitors. Reported: how many, the ones matching a malware pattern (path
	 * and pattern names — never the contents), and the largest group of identical files (malware copies one file into
	 * every folder; a plugin's own "deny all" file is in a few). Bounded: 60,000 entries walked, 300 files read.
	 */
	public function htaccess_report( $content_dir ) {
		$content_dir = rtrim( str_replace( '\\', '/', (string) $content_dir ), '/' );
		$count       = 0;
		$seen        = 0;
		$partial     = false;
		$suspicious  = array();
		$groups      = array();
		if ( is_dir( $content_dir ) ) {
			try {
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $content_dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
				foreach ( $it as $file ) {
					if ( ++$seen > 60000 ) { $partial = true; break; }
					$name = strtolower( $file->getFilename() );
					if ( '.htaccess' !== $name && '.user.ini' !== $name ) { continue; }
					$count++;
					if ( $count > 300 || ! $file->isReadable() ) { continue; }
					$abs   = str_replace( '\\', '/', $file->getPathname() );
					$rel   = substr( $abs, strlen( $content_dir ) + 1 );
					$body  = (string) file_get_contents( $abs, false, null, 0, 262144 );
					$found = $this->suspicious_patterns( 'server', $body );
					if ( $found && count( $suspicious ) < 20 ) {
						$suspicious[] = array( 'path' => $rel, 'patterns' => $found );
					}
					$h = md5( $body );
					if ( ! isset( $groups[ $h ] ) ) { $groups[ $h ] = array( 'count' => 0, 'examples' => array() ); }
					$groups[ $h ]['count']++;
					if ( count( $groups[ $h ]['examples'] ) < 3 ) { $groups[ $h ]['examples'][] = $rel; }
				}
			} catch ( \Exception $e ) {
				$partial = true;
			}
		}
		$largest = array( 'count' => 0, 'examples' => array() );
		foreach ( $groups as $g ) {
			if ( $g['count'] > $largest['count'] ) { $largest = $g; }
		}
		return array( 'count' => $count, 'partial' => $partial, 'suspicious' => $suspicious, 'largest_group' => $largest );
	}

	/** Forward slashes, no trailing slash — so string comparisons of paths behave on Windows hosts too. */
	private function normalize_path( $path ) {
		if ( ! is_string( $path ) || '' === $path ) {
			return '';
		}
		return rtrim( str_replace( '\\', '/', $path ), '/' );
	}

	public function rest_theme_integrity( $request ) {
		$content_dir = rtrim( str_replace( '\\', '/', defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content' ), '/' );
		$MAX_FILES = 2000;   // cap the manifest size (config-stored)
		$MAX_SEEN  = 60000;  // cap directory entries examined, so a giant uploads tree can't stall the request
		$files = array();
		$seen = 0;

		$collect = function ( $dir, $exts ) use ( &$files, &$seen, $content_dir, $MAX_FILES, $MAX_SEEN ) {
			$dir = str_replace( '\\', '/', $dir );
			if ( ! is_dir( $dir ) ) { return; }
			// 1.68.0: the walk itself inside the try — a folder PHP can't open throws while iterating, not when the
			// iterator is made, and the whole scan failed with a 500. What was collected until then still counts.
			try {
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
				foreach ( $it as $file ) {
					if ( count( $files ) >= $MAX_FILES || $seen >= $MAX_SEEN ) { return; }
					$seen++;
					if ( ! $file->isFile() ) { continue; }
					$abs = str_replace( '\\', '/', $file->getPathname() );
					$ext = strtolower( pathinfo( $abs, PATHINFO_EXTENSION ) );
					if ( ! in_array( $ext, $exts, true ) ) { continue; }
					if ( strpos( $abs, $content_dir . '/' ) !== 0 ) { continue; }
					if ( @filesize( $abs ) > 3 * 1024 * 1024 ) { continue; } // skip large assets; code files are small
					$files[ substr( $abs, strlen( $content_dir ) + 1 ) ] = md5_file( $abs );
				}
			} catch ( \Exception $e ) {
				return;
			}
		};

		// 1.14.0: the files outside wp-content that malware edits so it comes back after a clean-up — the root .htaccess
		// and .user.ini. Their hashes join the manifest (keyed "@root/…"). 1.77.0: never wp-config.php — its hash is
		// derived from the keys and salts it holds (WordPress.org review). It is still scanned for malware patterns below
		// (1.77.1), here on the site, reporting only the pattern's name.
		foreach ( $this->root_files() as $name => $abs ) {
			if ( 'wp-config.php' === $name ) {
				continue;
			}
			$files[ '@root/' . $name ] = md5_file( $abs );
		}

		$theme = wp_get_theme();
		$theme_dirs = array_unique( array_filter( array( $theme->get_stylesheet_directory(), $theme->get_template_directory() ) ) );
		foreach ( $theme_dirs as $dir ) { $collect( $dir, array( 'php', 'js' ) ); }
		$collect( $content_dir . '/mu-plugins', array( 'php' ) );
		// 1.78.0: every extension PHP runs, not only .php — a dropped shell.phtml was invisible here.
		$collect( $content_dir . '/uploads', array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht' ) );
		foreach ( (array) glob( $content_dir . '/*.php' ) as $abs ) {
			if ( count( $files ) >= $MAX_FILES ) { break; }
			$abs = str_replace( '\\', '/', $abs );
			if ( is_file( $abs ) ) { $files[ substr( $abs, strlen( $content_dir ) + 1 ) ] = md5_file( $abs ); }
		}

		// 1.14.0: what in those files looks like malware — the NAMES of the patterns found, never the contents
		// (wp-config.php holds the database password). Read: the root files, mu-plugins, stray wp-content PHP.
		$suspicious = array();
		$roots      = $this->root_files();
		$scanned    = 0;
		$scan       = array_keys( $files );
		if ( isset( $roots['wp-config.php'] ) ) {
			array_unshift( $scan, '@root/wp-config.php' ); // not in the manifest (1.77.0), still checked for patterns (1.77.1)
		}
		foreach ( $scan as $rel ) {
			if ( $scanned >= 300 ) { break; }
			if ( 0 === strpos( $rel, '@root/' ) ) {
				$name = substr( $rel, 6 );
				$abs  = isset( $roots[ $name ] ) ? $roots[ $name ] : '';
				$kind = 'wp-config.php' === $name ? 'config' : 'server';
			} elseif ( 0 === strpos( $rel, 'mu-plugins/' ) || false === strpos( $rel, '/' ) ) {
				$abs  = $content_dir . '/' . $rel;
				$kind = 'php';
			} else {
				continue;
			}
			if ( ! $abs || ! is_readable( $abs ) ) { continue; }
			$scanned++;
			$found = $this->suspicious_patterns( $kind, (string) @file_get_contents( $abs, false, null, 0, 2 * 1024 * 1024 ) );
			if ( $found ) { $suspicious[ $rel ] = $found; }
		}

		// 1.19.0: the uploads PHP files with no code in them — the "Silence is golden" index.php placeholders
		// WordPress and plugins drop into upload folders to stop directory listings. They were reported as
		// dropped executables (production: every uploads/2017…2019/*/index.php on one store). Decided by PHP's
		// own tokenizer, not by name or hash: a file counts only if it holds nothing but tags, comments and
		// whitespace (optionally a lone exit). The paths are reported, never the contents.
		$inert   = array();
		$checked = 0;
		foreach ( array_keys( $files ) as $rel ) {
			if ( 0 !== strpos( $rel, 'uploads/' ) || $checked >= 500 ) { continue; }
			$abs = $content_dir . '/' . $rel;
			if ( ! is_readable( $abs ) || @filesize( $abs ) > 4096 ) { continue; } // a placeholder is a few bytes
			$checked++;
			if ( $this->is_inert_php( (string) @file_get_contents( $abs ) ) ) { $inert[] = $rel; }
		}

		// 1.26.0: service-worker registrations in these files (the theme, mu-plugins, stray wp-content PHP) — how an
		// injected worker gets installed in the browsers of visitors and of the admins themselves, where a check of
		// the public pages can't see it. The registered script URLs only, never anything else in the file.
		$service_workers = array();
		$read_bytes      = 0;
		foreach ( array_keys( $files ) as $rel ) {
			if ( 0 === strpos( $rel, '@root/' ) || $read_bytes > 40 * 1024 * 1024 ) {
				continue;
			}
			$abs = $content_dir . '/' . $rel;
			if ( ! is_readable( $abs ) ) {
				continue;
			}
			$body        = (string) @file_get_contents( $abs, false, null, 0, 3 * 1024 * 1024 );
			$read_bytes += strlen( $body );
			$urls        = $this->sw_registrations( $body );
			if ( $urls ) {
				$service_workers[ $rel ] = $urls;
				if ( count( $service_workers ) >= 50 ) {
					break;
				}
			}
		}

		return new WP_REST_Response( array(
			// 1.78.0: the server config files anywhere under wp-content — see htaccess_report().
			'htaccess'   => $this->htaccess_report( $content_dir ),
			'theme'      => (string) $theme->get_stylesheet(),
			'files'      => (object) $files,
			'suspicious' => (object) $suspicious,
			'service_workers' => (object) $service_workers,
			'inert'      => $inert,
			'truncated'  => ( count( $files ) >= $MAX_FILES || $seen >= $MAX_SEEN ),
		), 200 );
	}

	/**
	 * True when a PHP file runs nothing: only open/close tags, comments and whitespace, optionally a lone
	 * exit / die. Anything else — a function call, an echo, <?=, HTML — is code or content, and not inert.
	 * Without the tokenizer extension nothing is inert (the file stays flagged: the safe side).
	 */
	/**
	 * 1.78.0: would PHP run this file — any extension it executes (.php, .php3-8, .phtml, .phar, .pht) — and isn't it
	 * an empty "Silence is golden" index.php placeholder (decided by its contents, never its name alone)?
	 */
	public function is_runnable_file( $path, $name ) {
		if ( ! preg_match( '/\.(php\d?|phtml|phar|pht)$/i', (string) $name ) ) {
			return false;
		}
		if ( 'index.php' !== strtolower( (string) $name ) || (int) @filesize( $path ) > 4096 ) {
			return true;
		}
		return ! $this->is_inert_php( (string) @file_get_contents( $path ) );
	}

	/**
	 * Whether a placeholder index.php runs nothing: only comments ("Silence is golden"), a bare exit, and — 1.79.2 —
	 * a "not found" / "forbidden" status line (header( 'HTTP/1.0 404 Not Found' ), http_response_code( 403 ), each
	 * with literal arguments only). Security and cache plugins drop those to hide a folder; counting them as code
	 * flagged good practice (support, 2026-11-15). A redirect (Location:), output or any other call still counts.
	 */
	private function is_inert_php( string $code ): bool {
		if ( ! function_exists( 'token_get_all' ) ) {
			return false;
		}
		$status_fns = array( 'header', 'http_response_code' );
		$sig        = array();
		foreach ( @token_get_all( $code ) as $t ) {
			if ( is_array( $t ) ) {
				if ( in_array( $t[0], array( T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_NS_SEPARATOR ), true ) ) {
					continue;
				}
				if ( T_INLINE_HTML === $t[0] && '' === trim( $t[1] ) ) {
					continue;
				}
				if ( T_EXIT === $t[0] ) {
					$sig[] = 'exit';
				} elseif ( T_LNUMBER === $t[0] ) {
					$sig[] = in_array( (int) $t[1], array( 403, 404, 410 ), true ) ? 'c' : 'n';
				} elseif ( T_STRING === $t[0] || ( defined( 'T_NAME_FULLY_QUALIFIED' ) && T_NAME_FULLY_QUALIFIED === $t[0] ) ) {
					$name  = strtolower( ltrim( $t[1], '\\' ) );
					$sig[] = in_array( $name, $status_fns, true ) ? 'h' : ( in_array( $name, array( 'true', 'false' ), true ) ? 'b' : 'x' );
				} elseif ( T_CONSTANT_ENCAPSED_STRING === $t[0] ) {
					$sig[] = preg_match( '#^[\'"](?:HTTP/\d(?:\.\d)?\s+|Status:\s*)(?:403|404|410)\b#i', $t[1] ) ? 's' : 'x';
				} else {
					$sig[] = 'x';
				}
			} elseif ( '@' !== $t ) {
				$sig[] = $t;
			}
		}
		// Status calls, then optionally an exit; nothing else.
		return 1 === preg_match( '/^(?:(?:h \( s(?: , b(?: , c)?)? \) ;|h \( c \) ;) ?)*(?:exit(?: ;| \( \) ;| \( [nc] \) ;)?)?$/', implode( ' ', $sig ) );
	}

	/** wp-config.php, the root .htaccess and .user.ini — absolute paths of the ones that exist, by name.
	 *  wp-config.php may sit one level above WordPress (WordPress looks there too, unless that folder is
	 *  another WordPress install). The .htaccess that applies is the one at the site's home path. */
	private function root_files() {
		$abs  = rtrim( str_replace( '\\', '/', ABSPATH ), '/' );
		$up   = dirname( $abs );
		$cfg  = is_file( $abs . '/wp-config.php' ) ? $abs . '/wp-config.php'
			: ( ( is_file( $up . '/wp-config.php' ) && ! is_file( $up . '/wp-settings.php' ) ) ? $up . '/wp-config.php' : '' );
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$home = rtrim( str_replace( '\\', '/', get_home_path() ), '/' );
		$out  = array();
		foreach ( array( 'wp-config.php' => $cfg, '.htaccess' => $home . '/.htaccess', '.user.ini' => $home . '/.user.ini' ) as $name => $path ) {
			if ( $path && is_file( $path ) && is_readable( $path ) && @filesize( $path ) <= 2 * 1024 * 1024 ) {
				$out[ $name ] = $path;
			}
		}
		return $out;
	}

	/**
	 * The malware patterns in a file's contents, by name — the names are all that leaves the site.
	 *
	 * $kind: 'config' (wp-config.php: holds settings, never code that decodes, evaluates or writes files),
	 * 'php' (mu-plugins and PHP loose in wp-content: evaluating decoded or request-supplied code), or
	 * 'server' (.htaccess / .user.ini: running a file before every request, running images as PHP,
	 * sending search engines somewhere else). Security firewalls that legitimately prepend a file
	 * (Wordfence, NinjaFirewall) aren't flagged.
	 */
	public function suspicious_patterns( $kind, $content ) {
		$found = array();
		if ( 'server' === $kind ) {
			if ( preg_match_all( '/auto_(prepend|append)_file\s*=?\s*["\']?([^\s"\'\r\n]+)/i', $content, $m, PREG_SET_ORDER ) ) {
				foreach ( $m as $hit ) {
					$target = basename( str_replace( '\\', '/', $hit[2] ) );
					if ( '' === $target || 'none' === strtolower( $target ) || preg_match( '/^(wordfence-waf\.php|\.htninja)$/i', $target ) ) { continue; }
					$found[] = 'auto_' . strtolower( $hit[1] ) . '_file runs ' . $target . ' before every request';
				}
			}
			if ( preg_match( '/^\s*(AddHandler|AddType)\s[^\r\n]*(x-httpd-php|php\d*-script|application\/x-httpd)[^\r\n]*\.(jpe?g|png|gif|ico|txt|svg|css|js|html?)\b/im', $content )
				|| preg_match( '/<Files(Match)?[^>]*\b(jpe?g|png|gif|ico|txt|svg)\b[^>]*>(?:(?!<\/Files).)*SetHandler[^\r\n]*php/is', $content ) ) {
				$found[] = 'image or text files run as PHP';
			}
			if ( preg_match( '/^\s*RewriteRule\s[^\r\n]*uploads\/[^\s]*\.php/im', $content ) ) {
				$found[] = 'requests rewritten to a PHP file in uploads';
			}
			// 1.78.0: every PHP file blocked except a few named ones — the "lock" malware writes into every folder, so other
			// code (a clean-up script, a rival's shell) can't run while its own files still do. A hardening rule only denies.
			$deny_php  = preg_match( '/<FilesMatch\s+["\']?[^>]*php[^>]*>\s*(?:Order\s+[^\r\n]*\s+)?(?:Deny\s+from\s+all|Require\s+all\s+denied)/i', $content );
			$allow_php = preg_match( '/<FilesMatch\s+["\']?\^\(?[^>]*\.php[^>]*>\s*(?:Order\s+[^\r\n]*\s+)?(?:Allow\s+from\s+all|Require\s+all\s+granted)/i', $content );
			if ( $deny_php && $allow_php ) {
				$found[] = 'every PHP file blocked except a few named ones (a malware lock)';
			}
			if ( preg_match( '/^\s*RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}[^\r\n]*(google|bing|yahoo|yandex|baidu|facebook)/im', $content )
				&& preg_match( '/^\s*RewriteRule\s[^\r\n]*https?:\/\//im', $content ) ) {
				$found[] = 'visitors from search engines redirected to another site';
			}
			return array_values( array_unique( $found ) );
		}
		// PHP: strip comments first, so a commented-out example doesn't count.
		$code = preg_replace( '#/\*.*?\*/|(?<![:\'"])//[^\r\n]*|^\s*\#[^\r\n]*#ms', '', $content );
		$code = is_string( $code ) ? $code : $content;
		if ( preg_match( '/\beval\s*\(\s*(?:@?\s*)(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|urldecode)\s*\(/i', $code ) ) {
			$found[] = 'eval of decoded code';
		}
		if ( preg_match( '/\b(eval|assert|system|exec|passthru|shell_exec|popen|proc_open)\s*\(\s*(?:@?\s*)(?:stripslashes\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)\b/i', $code ) ) {
			$found[] = 'runs code sent in a request';
		}
		if ( preg_match( '/\bcreate_function\s*\(/i', $code ) ) {
			$found[] = 'create_function';
		}
		if ( preg_match( '/(?:\\\\x[0-9a-f]{2}){24,}/i', $code ) ) {
			$found[] = 'hex-encoded code';
		}
		if ( preg_match( '/[\'"][A-Za-z0-9+\/]{1000,}={0,2}[\'"]/', $code ) ) {
			$found[] = 'large encoded blob';
		}
		if ( 'config' === $kind ) {
			// Decoding only: Docker's official wp-config.php evaluates WORDPRESS_CONFIG_EXTRA, so a bare eval is
			// normal there. Evaluating DECODED or request-supplied code is caught by the rules above.
			if ( preg_match( '/\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(/i', $code ) ) {
				$found[] = 'decodes hidden code';
			}
			if ( preg_match( '/\$_(POST|GET|REQUEST|COOKIE)\b/', $code ) ) {
				$found[] = 'reads request input';
			}
			if ( preg_match( '/\b(file_put_contents|fwrite|fputs)\s*\(/i', $code ) ) {
				$found[] = 'writes files';
			}
			if ( preg_match( '/\b(include|require)(_once)?\b[^;]*(uploads\/|\.(ico|png|jpe?g|gif|txt|log|css|svg)[\'"])/i', $code ) ) {
				$found[] = 'loads code from an image, text or uploads file';
			}
		}
		return array_values( array_unique( $found ) );
	}

	/** Installed plugins (slug + version + name) for Relvato's vulnerability scan. Token-gated; the user
	 *  opts in by adding the Vulnerability-scan journey (which states it shares this). */
	public function rest_plugin_inventory( $request ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$active = (array) get_option( 'active_plugins', array() );
		$out    = array();
		foreach ( get_plugins() as $file => $meta ) {
			$slug = dirname( $file );
			if ( '.' === $slug || '' === $slug ) {
				$slug = basename( $file, '.php' );
			}
			$out[] = array(
				'slug'    => $slug,
				'version' => isset( $meta['Version'] ) ? $meta['Version'] : '',
				'name'    => isset( $meta['Name'] ) ? $meta['Name'] : $slug,
				'active'  => in_array( $file, $active, true ),
				// 1.11.0+: what WordPress offers for it ({ version, package: downloadable? }), whether
				// wordpress.org hosts it (null = WordPress has no data on it), update attempts that didn't
				// install, and the version Relvato could restore from a backup.
				'update'        => $this->update_offer( $file ),
				'wporg'         => $this->is_wporg_plugin( $file ),
				'failed_update' => $this->failed_update( $slug ),
				'backup'        => $this->latest_backup_version( $slug ),
			);
		}
		// Installed themes too — the stylesheet directory name IS the wp.org/vuln-feed theme slug. Mark the
		// active theme (and its parent, for a child theme) so consumers can weight active assets.
		$themes  = array();
		$current = get_stylesheet();
		$parent  = get_template();
		foreach ( wp_get_themes() as $theme_slug => $theme ) {
			$themes[] = array(
				'slug'    => $theme_slug,
				'version' => (string) $theme->get( 'Version' ),
				'name'    => $theme->get( 'Name' ) ? $theme->get( 'Name' ) : $theme_slug,
				'active'  => ( $theme_slug === $current || $theme_slug === $parent ),
			);
		}
		// 1.34.0+: WordPress itself — the version on disk and why it may not have updated itself (core security watch).
		$target = (string) $request->get_param( 'core_target' );
		return new WP_REST_Response( array( 'plugins' => $out, 'themes' => $themes, 'core' => $this->core_update_report( preg_match( '/^\d+(\.\d+){1,2}$/', $target ) ? $target : '' ) ), 200 );
	}

	/**
	 * WordPress core, for the vulnerability scan's core security watch (1.34.0): the version in wp-includes/version.php
	 * (read from the file — not the cached global, so a half-finished update can't hide), and every reason WordPress
	 * would not install $target on its own: updates switched off (constants or a filter, and which plugin added the
	 * filter), a version-control checkout, the core policy for that release (WP_AUTO_UPDATE_CORE / allow_* filters), no
	 * direct filesystem access, WP-Cron not running (so the twice-daily update check never runs), a failed attempt, a
	 * stuck update lock, and when it last checked. Read-only.
	 */
	public function core_update_report( $target = '' ) {
		$version = '';
		$file    = ABSPATH . WPINC . '/version.php';
		if ( is_readable( $file ) && preg_match( '/\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/', (string) file_get_contents( $file ), $m ) ) {
			$version = $m[1];
		}
		$running = isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';
		if ( ! $target ) {
			$offers = get_site_transient( 'update_core' );
			if ( is_object( $offers ) && ! empty( $offers->updates ) && is_object( $offers->updates[0] ) && ! empty( $offers->updates[0]->current ) ) {
				$target = (string) $offers->updates[0]->current;
			}
		}

		$disabled_by = array();
		if ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) {
			$disabled_by[] = 'AUTOMATIC_UPDATER_DISABLED';
		}
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			$disabled_by[] = 'DISALLOW_FILE_MODS';
		}
		if ( apply_filters( 'automatic_updater_disabled', defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) && ! in_array( 'AUTOMATIC_UPDATER_DISABLED', $disabled_by, true ) ) {
			$disabled_by[] = 'filter';
		}
		$vcs = false;
		foreach ( array( '.git', '.svn', '.hg', '.bzr' ) as $dir ) {
			if ( is_dir( ABSPATH . $dir ) ) {
				$vcs = true;
			}
		}
		$vcs = (bool) apply_filters( 'automatic_updates_is_vcs_checkout', $vcs, ABSPATH );

		$allowed = null;
		if ( $target ) {
			if ( ! class_exists( 'Core_Upgrader' ) && is_readable( ABSPATH . 'wp-admin/includes/class-wp-upgrader.php' ) ) {
				require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
			}
			if ( class_exists( 'Core_Upgrader' ) && method_exists( 'Core_Upgrader', 'should_update_to_version' ) ) {
				$allowed = (bool) Core_Upgrader::should_update_to_version( $target );
			}
		}
		$constant = null;
		if ( defined( 'WP_AUTO_UPDATE_CORE' ) ) {
			$constant = is_bool( WP_AUTO_UPDATE_CORE ) ? ( WP_AUTO_UPDATE_CORE ? 'true' : 'false' ) : (string) WP_AUTO_UPDATE_CORE;
		}
		if ( ! function_exists( 'get_filesystem_method' ) && is_readable( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$fs = function_exists( 'get_filesystem_method' ) ? (string) get_filesystem_method( array(), ABSPATH ) : null;

		// Scheduled tasks: the oldest overdue event (more than an hour late means WP-Cron isn't running).
		$overdue = null;
		$crons   = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		if ( is_array( $crons ) && $crons ) {
			$first = (int) min( array_keys( $crons ) );
			if ( $first && $first < time() - HOUR_IN_SECONDS ) {
				$overdue = $first;
			}
		}
		$checks = get_site_transient( 'update_core' );
		$failed = get_site_option( 'auto_core_update_failed' );
		$lock   = get_option( 'core_updater.lock' );
		return array(
			'version'        => $version ? $version : $running,
			'running'        => $running,
			'target'         => $target,
			'policy'         => array(
				'disabled_by'        => $disabled_by,
				'vcs'                => $vcs,
				'constant'           => $constant,
				'allowed_for_target' => $allowed,
				'filesystem'         => $fs,
				'filter_sources'     => $this->core_update_filter_sources(),
			),
			'cron'           => array(
				'disabled'      => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
				'overdue_since' => $overdue,
			),
			'last_checked'   => ( is_object( $checks ) && ! empty( $checks->last_checked ) ) ? (int) $checks->last_checked : null,
			'failed'         => is_array( $failed ) ? array(
				'attempted' => isset( $failed['attempted'] ) ? (string) $failed['attempted'] : '',
				'error'     => isset( $failed['error_code'] ) ? (string) $failed['error_code'] . ( isset( $failed['error_data'] ) && is_scalar( $failed['error_data'] ) ? ': ' . (string) $failed['error_data'] : '' ) : '',
				'at'        => isset( $failed['timestamp'] ) ? (int) $failed['timestamp'] : null,
			) : null,
			'lock'           => $lock ? (int) $lock : null,
		);
	}

	/**
	 * Who hooked the filters that switch core auto-updates off or narrow them: the plugin (folder), must-use plugin or
	 * theme whose file registered each callback. A callback WordPress itself defines (add_filter( …, '__return_false' ))
	 * can't be traced to who added it — reported as "unknown".
	 */
	private function core_update_filter_sources() {
		global $wp_filter;
		$out = array();
		foreach ( array( 'automatic_updater_disabled', 'auto_update_core', 'allow_major_auto_core_updates', 'allow_minor_auto_core_updates' ) as $hook ) {
			if ( empty( $wp_filter[ $hook ] ) || ! is_object( $wp_filter[ $hook ] ) || empty( $wp_filter[ $hook ]->callbacks ) ) {
				continue;
			}
			foreach ( $wp_filter[ $hook ]->callbacks as $callbacks ) {
				foreach ( (array) $callbacks as $cb ) {
					$out[] = array( 'hook' => $hook, 'source' => $this->callback_source( isset( $cb['function'] ) ? $cb['function'] : null ) );
				}
			}
		}
		return array_slice( $out, 0, 10 );
	}

	/** "plugin:<folder>", "mu-plugin:<file>", "theme:<folder>", "core" or "unknown" — where a callback was defined. */
	private function callback_source( $fn ) {
		try {
			if ( is_string( $fn ) && strpos( $fn, '::' ) !== false ) {
				$fn = explode( '::', $fn, 2 );
			}
			if ( is_array( $fn ) && count( $fn ) === 2 ) {
				$ref = new ReflectionMethod( $fn[0], $fn[1] );
			} elseif ( $fn instanceof Closure || ( is_string( $fn ) && function_exists( $fn ) ) ) {
				$ref = new ReflectionFunction( $fn );
			} elseif ( is_object( $fn ) && method_exists( $fn, '__invoke' ) ) {
				$ref = new ReflectionMethod( $fn, '__invoke' );
			} else {
				return 'unknown';
			}
			$path = (string) $ref->getFileName();
		} catch ( Exception $e ) {
			return 'unknown';
		}
		return $this->path_source( $path );
	}

	/** "plugin:<folder>", "mu-plugin:<file>", "theme:<folder>", "core" or "unknown" — where a PHP file lives. */
	private function path_source( $path ) {
		$path  = wp_normalize_path( (string) $path );
		$roots = array(
			'plugin:'    => wp_normalize_path( WP_PLUGIN_DIR ) . '/',
			'mu-plugin:' => wp_normalize_path( WPMU_PLUGIN_DIR ) . '/',
			'theme:'     => wp_normalize_path( get_theme_root() ) . '/',
		);
		foreach ( $roots as $kind => $root ) {
			if ( 0 === strpos( $path, $root ) ) {
				$rest = substr( $path, strlen( $root ) );
				$part = explode( '/', $rest );
				return $kind . ( 'mu-plugin:' === $kind ? basename( $rest ) : $part[0] );
			}
		}
		// A function WordPress defines (__return_false…) tells us nothing about who hooked it.
		return 0 === strpos( $path, wp_normalize_path( ABSPATH . WPINC ) ) ? 'unknown' : 'core';
	}

	/** Order volume: this hour's count + the expected rate for this hour-of-week (avg over recent weeks).
	 *  The plugin's own order table is the time-series, so Relvato needs to store nothing for the anomaly check. */
	public function rest_order_stats( $request ) {
		if ( ! function_exists( 'WC' ) ) {
			return new WP_REST_Response( array( 'available' => false ), 200 );
		}
		global $wpdb;
		// Count from whichever table WooCommerce treats as authoritative. The wc_orders table merely EXISTING
		// doesn't mean HPOS is on — it stays behind (and goes stale) when a store switches back to posts storage.
		$hpos     = class_exists( '\Automattic\WooCommerce\Utilities\OrderUtil' )
			&& \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled();
		// Orders that count: processing, completed, on hold, pending payment — not Relvato's own test orders (1.57.0).
		$count = function ( $from_ts, $to_ts ) use ( $wpdb, $hpos ) {
			$from = gmdate( 'Y-m-d H:i:s', $from_ts );
			$to   = gmdate( 'Y-m-d H:i:s', $to_ts );
			if ( $hpos ) {
				return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}wc_orders o WHERE o.type = 'shop_order' AND o.status IN ('wc-processing','wc-completed','wc-on-hold','wc-pending') AND o.date_created_gmt >= %s AND o.date_created_gmt < %s AND NOT EXISTS (SELECT 1 FROM {$wpdb->prefix}wc_orders_meta m WHERE m.order_id = o.id AND m.meta_key = '_relvato_test')", $from, $to ) );
			}
			// 1.68.0: + an indexed post_date range a day wider each side (post_date_gmt has no index).
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} p WHERE p.post_type = 'shop_order' AND p.post_status IN ('wc-processing','wc-completed','wc-on-hold','wc-pending') AND p.post_date >= %s AND p.post_date < %s AND p.post_date_gmt >= %s AND p.post_date_gmt < %s AND NOT EXISTS (SELECT 1 FROM {$wpdb->postmeta} m WHERE m.post_id = p.ID AND m.meta_key = '_relvato_test')", gmdate( 'Y-m-d H:i:s', $from_ts - DAY_IN_SECONDS ), gmdate( 'Y-m-d H:i:s', $to_ts + DAY_IN_SECONDS ), $from, $to ) );
		};
		$now     = time();
		$current = $count( $now - 3600, $now );
		$samples = array();
		for ( $w = 1; $w <= 6; $w++ ) {
			$t         = $now - ( $w * 7 * 86400 );
			$samples[] = $count( $t - 1800, $t + 1800 ); // ±30m around the same hour-of-week
		}
		$lambda = count( $samples ) ? array_sum( $samples ) / count( $samples ) : 0;
		return new WP_REST_Response( array( 'available' => true, 'current_1h' => $current, 'lambda' => round( $lambda, 3 ), 'samples' => $samples ), 200 );
	}

	/** Action Scheduler queue health — pending depth, oldest-pending age, and jobs stuck in-progress. */
	public function rest_async_health( $request ) {
		global $wpdb;
		$table  = $wpdb->prefix . 'actionscheduler_actions';
		$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) );
		if ( ! $exists ) {
			return new WP_REST_Response( array( 'available' => false ), 200 );
		}
		$now        = time();
		$pending    = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status = 'pending'", $table ) );
		$oldest     = $wpdb->get_var( $wpdb->prepare( "SELECT scheduled_date_gmt FROM %i WHERE status = 'pending' ORDER BY scheduled_date_gmt ASC LIMIT 1", $table ) );
		$oldest_age = $oldest ? max( 0, $now - strtotime( $oldest . ' UTC' ) ) : 0;
		$stuck      = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE status = 'in-progress' AND last_attempt_gmt < %s",
			$table,
			gmdate( 'Y-m-d H:i:s', $now - 600 )
		) );
		// How many pending actions are meaningfully past due (>1h): a systemic stall shows MANY, a lone
		// wedged/orphaned action (e.g. a hook left behind by a removed plugin) shows just one or two.
		$past_due = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE status = 'pending' AND scheduled_date_gmt < %s",
			$table,
			gmdate( 'Y-m-d H:i:s', $now - 3600 )
		) );
		// When did Action Scheduler last RUN anything? If it processed an action recently, the runner is
		// alive and an old pending action is orphaned — not a dead queue. Excludes the zero-date default.
		$last_activity     = $wpdb->get_var( $wpdb->prepare( "SELECT MAX(last_attempt_gmt) FROM %i WHERE last_attempt_gmt > '1971-01-01 00:00:00'", $table ) );
		$last_activity_age = $last_activity ? max( 0, $now - strtotime( $last_activity . ' UTC' ) ) : null;
		// 1.80.3: actions that failed in the last day — a job that keeps failing while the queue keeps moving — and the hooks
		// that fail most; and WooCommerce's webhook deliveries on their own (they go through this queue): waiting, past due,
		// failed. Counts and hook names only, never an action's arguments.
		$day    = gmdate( 'Y-m-d H:i:s', $now - DAY_IN_SECONDS );
		$hour   = gmdate( 'Y-m-d H:i:s', $now - 3600 );
		$failed = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status = 'failed' AND last_attempt_gmt > %s", $table, $day ) );
		$hooks  = array();
		if ( $failed > 0 ) {
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT hook, COUNT(*) AS n FROM %i WHERE status = 'failed' AND last_attempt_gmt > %s GROUP BY hook ORDER BY n DESC, hook ASC LIMIT 5", $table, $day ), ARRAY_A ) as $r ) {
				$hooks[] = array( 'hook' => substr( (string) $r['hook'], 0, 100 ), 'count' => (int) $r['n'] );
			}
		}
		$webhooks = null;
		if ( class_exists( 'WooCommerce' ) ) {
			$hook     = 'woocommerce_deliver_webhook_async';
			$webhooks = array(
				'pending'    => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE hook = %s AND status = 'pending'", $table, $hook ) ),
				'past_due'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE hook = %s AND status = 'pending' AND scheduled_date_gmt < %s", $table, $hook, $hour ) ),
				'failed_24h' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE hook = %s AND status = 'failed' AND last_attempt_gmt > %s", $table, $hook, $day ) ),
			);
		}
		return new WP_REST_Response( array(
			'available'              => true,
			'pending'                => $pending,
			'oldest_pending_age_sec' => (int) $oldest_age,
			'in_progress_stuck'      => $stuck,
			'past_due'               => $past_due,
			'last_activity_age_sec'  => is_null( $last_activity_age ) ? null : (int) $last_activity_age,
			'failed_24h'             => $failed,
			'failed_hooks'           => $hooks,
			'webhook_deliveries'     => $webhooks,
		), 200 );
	}

	/** Any right beyond shopping: such an account is never Relvato's test customer, whoever made it. */
	private function can_do_more_than_shop( $user ): bool {
		foreach ( array( 'edit_posts', 'manage_options', 'manage_woocommerce', 'edit_shop_orders', 'list_users', 'edit_users', 'create_users', 'promote_users', 'delete_users' ) as $cap ) {
			if ( user_can( $user, $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The test customer an earlier version created, before accounts were marked (1.49.0): on a site that was
	 * connected before this version, the account named in the settings that has Relvato's inbox address.
	 */
	private function is_legacy_verification_user( $user ): bool {
		$email = strtolower( (string) $user->user_email );
		$since = (string) get_option( 'relvato_opt_ins_migrated', '' ); // the version that first ran 1.45.0+'s migration
		$reg   = (string) ( $user->user_registered ?? '' );
		$made  = '' !== $reg ? strtotime( $reg . ' UTC' ) : false;
		$old   = false !== $made && $made < strtotime( '2026-10-03 00:00:00 UTC' ); // before 1.49.0 began marking accounts
		// 1.68.0: made before then too — with open registration, anyone could sign up with such an address and be adopted.
		if ( $old && '' !== $since && version_compare( $since, '1.49.0', '<' ) && preg_match( '/@(verify\.relvato\.com|relvato-verify\.invalid)$/', $email ) ) {
			return true;
		}
		// 1.61.0: a site that jumped from before 1.45.0 straight past 1.49.0 never recorded the migration, and lost the
		// test customer an earlier version had made. Told apart by the account itself: this site's Relvato inbox (or
		// the placeholder an unconfigured site used) AND made before 1.49.0 began marking accounts. The address alone
		// isn't enough — the site id is public (the relvato-site meta tag), so anyone could register with it; nobody
		// could have known to before Relvato stopped adopting such accounts.
		$inbox   = strtolower( $this->verification_inbox_address() );
		$address = ( '' !== $inbox && $email === $inbox ) || (bool) preg_match( '/@relvato-verify\.invalid$/', $email );
		return $address && $old;
	}

	/** Send a real wp_mail() test to the given address and report whether it dispatched (the reliable
	 *  in-run "email works" signal) + which mailer handled it + any PHPMailer error. */
	public function rest_mail_health( $request ) {
		// Never an arbitrary address: Relvato's inbox for this site, else the site's admin address.
		$to = sanitize_email( (string) $request->get_param( 'to' ) );
		if ( ! $to || strtolower( $to ) !== strtolower( $this->verification_inbox_address() ) ) {
			$to = (string) get_option( 'admin_email' );
		}
		$err     = '';
		$capture = function ( $wp_error ) use ( &$err ) {
			$err = is_wp_error( $wp_error ) ? $wp_error->get_error_message() : '';
		};
		add_action( 'wp_mail_failed', $capture );
		$mailer = has_filter( 'phpmailer_init' ) ? 'smtp/override' : 'default (PHP mail)';
		$ok     = wp_mail( $to, 'Relvato email health check', "Automated Relvato monitoring test — please ignore.\n" );
		remove_action( 'wp_mail_failed', $capture );
		return new WP_REST_Response( array( 'dispatched' => (bool) $ok, 'mailer' => $mailer, 'error' => $err ? $err : null ), 200 );
	}

	/** Verify WordPress core (and, best-effort/bounded, wp.org plugins) against official checksums. */
	public function rest_file_integrity( $request ) {
		// 1.80.0: first, so WordPress's list of scheduled tasks and the database are read as close together as possible.
		$cloaking = $this->cloaking_report( isset( $GLOBALS['wp_filter'] ) ? $GLOBALS['wp_filter'] : array() );
		require_once ABSPATH . 'wp-admin/includes/update.php';
		global $wp_version, $wp_local_package;
		$locale         = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums      = function_exists( 'get_core_checksums' ) ? get_core_checksums( $wp_version, $locale ) : false;
		$core_modified  = array();
		$core_missing   = array();
		if ( is_array( $checksums ) ) {
			foreach ( $checksums as $file => $md5 ) {
				if ( 0 === strpos( $file, 'wp-content/' ) ) {
					continue; // user files — not core, expected to differ
				}
				$path = ABSPATH . $file;
				if ( ! file_exists( $path ) ) {
					$core_missing[] = $file;
				} elseif ( md5_file( $path ) !== $md5 ) {
					$core_modified[] = $file;
				}
				if ( count( $core_modified ) + count( $core_missing ) >= 50 ) {
					break;
				}
			}
		}

		// 1.14.0: files in wp-admin and wp-includes that WordPress doesn't ship. Nothing but core belongs
		// there, so a PHP file the checksum list doesn't know is a planted backdoor (or a leftover to delete).
		$core_extra = is_array( $checksums ) ? $this->core_extra_files( $checksums ) : array();
		// 1.78.0: PHP in the WordPress root that WordPress doesn't ship (backdoors like accesson.php or auth.php sit there,
		// next to wp-login.php). Null when the checksum list couldn't be read: no telling what's core then.
		$root_extra = is_array( $checksums ) ? $this->root_extra_files( $checksums ) : null;

		// 1.15.0: how each plugin got there — see plugin_arrival_report().
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$arrivals = $this->plugin_arrivals();
		$all      = get_plugins();
		$shown    = (array) apply_filters( 'all_plugins', $all );
		$entries  = is_dir( WP_PLUGIN_DIR ) ? array_values( array_diff( (array) scandir( WP_PLUGIN_DIR ), array( '.', '..' ) ) ) : array();
		$report   = $this->plugin_arrival_report( $all, $shown, $arrivals['known'], $entries );
		// 1.78.0: folders (and loose files) in wp-content/plugins with PHP in them that WordPress can't list as a plugin.
		$headerless = $this->headerless_plugin_dirs( $all, WP_PLUGIN_DIR );

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins_checked  = 0;
		$plugins_modified = array();
		$i                = 0;
		$plugins_partial  = false;
		// 1.68.0: time-boxed too — each plugin is a wordpress.org request plus hashing its files, and a slow host or a
		// slow wordpress.org could run the whole scan into PHP's time limit (a 500 with no result at all).
		$deadline = microtime( true ) + 15;
		foreach ( get_plugins() as $file => $meta ) {
			if ( $i >= 12 ) {
				break; // bounded per run
			}
			if ( microtime( true ) > $deadline ) {
				$plugins_partial = true;
				break;
			}
			$slug    = dirname( $file );
			$version = isset( $meta['Version'] ) ? $meta['Version'] : '';
			if ( '.' === $slug || '' === $slug || ! $version ) {
				continue; // single-file plugins have no reliable wp.org slug
			}
			$i++;
			$bad = $this->verify_plugin_checksums( $slug, $version );
			if ( null === $bad ) {
				continue; // premium/custom → no source of truth, skip
			}
			$plugins_checked++;
			if ( ! empty( $bad ) ) {
				$plugins_modified[] = array( 'plugin' => $slug, 'files' => array_slice( $bad, 0, 10 ) );
			}
		}

		return new WP_REST_Response( array(
			'plugins_partial'  => $plugins_partial,
			'core_ok'          => empty( $core_modified ) && empty( $core_missing ),
			'core_modified'    => $core_modified,
			'core_missing'     => $core_missing,
			'core_extra'       => $core_extra,
			'root_extra'       => $root_extra,
			// 1.16.0: code that runs from where no plugin, theme or WordPress put it — see hidden_code_report().
			'hidden_code'      => $this->hidden_code_report(),
			// 1.78.0: scheduled tasks no code answers, and tasks carrying code in their arguments — see cron_report().
			// 1.80.0: tasks a filter hides from WordPress's own list are looked at too (cron_all()).
			'cron'             => $this->cron_report( $this->cron_all(), isset( $GLOBALS['wp_filter'] ) ? $GLOBALS['wp_filter'] : array() ),
			// 1.80.0: scheduled tasks and posts hidden from WordPress's own lists, and the code hooked into the filters that
			// decide what WordPress lists — see cloaking_report(). Read first, before the slow checksum requests.
			'cloaking'         => $cloaking,
			// 1.26.0: options whose stored text registers a service worker (a header/footer injection, widget HTML).
			'service_worker_options' => $this->service_worker_options( $this->service_worker_option_rows() ),
			'plugins_watched_since' => $arrivals['since'],
			'plugins_unexplained'   => $report['unexplained'],
			'plugins_hidden'        => $report['hidden'],
			'plugins_headerless'    => $headerless,
			'security_disabled'     => $report['security_disabled'],
			'plugins_checked'  => $plugins_checked,
			'plugins_modified' => $plugins_modified,
		), 200 );
	}

	/** Executable files under wp-admin/ and wp-includes/ that aren't in the core checksum list (paths
	 *  relative to ABSPATH). Bounded: stops after 30,000 entries or 50 hits. */
	/* ---------------- Hidden code (1.16.0): what runs, traced back to where it was defined ---------------- */

	/** Namespaces WordPress itself registers REST routes in. A plugin adding a route there is impersonating core. */
	const CORE_REST_NAMESPACES = array( 'wp/v2', 'wp-site-health/v1', 'wp-block-editor/v1', 'oembed/1.0', 'batch/v1', 'wp-abilities/v1' );

	/**
	 * Where a callback's code was defined: array( 'file' => path or '', 'eval' => bool, 'runtime' => bool ).
	 * Code defined inside evaluated code reports the evaluating file (PHP appends ": …'d code" to its path) — that host file
	 * is what matters: a plugin evaluating its own snippets is one thing, an mu-plugin evaluating a payload it
	 * read from the database is how self-healing malware runs.
	 */
	public function code_origin( $cb ) {
		try {
			if ( is_string( $cb ) && false !== strpos( $cb, '::' ) ) {
				$cb = explode( '::', $cb, 2 );
			}
			if ( is_array( $cb ) && 2 === count( $cb ) ) {
				$ref = new \ReflectionMethod( $cb[0], (string) $cb[1] );
			} elseif ( is_object( $cb ) && ! ( $cb instanceof \Closure ) ) {
				$ref = new \ReflectionMethod( $cb, '__invoke' );
			} else {
				$ref = new \ReflectionFunction( $cb );
			}
		} catch ( \Throwable $e ) {
			return array( 'file' => '', 'eval' => false, 'runtime' => false );
		}
		if ( $ref->isInternal() ) {
			return array( 'file' => '', 'eval' => false, 'runtime' => false );
		}
		$file = (string) $ref->getFileName();
		if ( '' === $file ) {
			return array( 'file' => '', 'eval' => false, 'runtime' => true );
		}
		if ( preg_match( '/^(.*?)\(\d+\) : (eval\(\)\'d|runtime-created function)/', $file, $m ) ) {
			return array( 'file' => $m[1], 'eval' => true, 'runtime' => false );
		}
		// 1.80.0: and the line it starts on, so a finding points at the exact place.
		return array( 'file' => $file, 'eval' => false, 'runtime' => false, 'line' => (int) $ref->getStartLine() );
	}

	/** A file's place in the install: core | plugin:<slug> | mu-plugin:<name> | theme:<slug> | uploads |
	 *  content-root:<name> | other:<path relative to ABSPATH> | outside:<file name> (outside the WordPress folder). */
	public function code_place( $file ) {
		$f    = str_replace( '\\', '/', (string) $file );
		$norm = function ( $d ) { return rtrim( str_replace( '\\', '/', (string) $d ), '/' ) . '/'; };
		$abs     = $norm( ABSPATH );
		// A file's path can come with symlinks followed while ABSPATH doesn't (or the other way round): the same place.
		$real = realpath( ABSPATH );
		if ( $real && $norm( $real ) !== $abs && 0 === strpos( $f, $norm( $real ) ) ) {
			$f = $abs . substr( $f, strlen( $norm( $real ) ) );
		}
		$plugins = $norm( defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : ABSPATH . 'wp-content/plugins' );
		$mu      = $norm( defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : ABSPATH . 'wp-content/mu-plugins' );
		$content = $norm( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content' );
		$themes  = $norm( function_exists( 'get_theme_root' ) ? get_theme_root() : $content . 'themes' );
		$uploads = $content . 'uploads/';
		if ( function_exists( 'wp_upload_dir' ) ) {
			$u = wp_upload_dir( null, false );
			if ( ! empty( $u['basedir'] ) ) {
				$uploads = $norm( $u['basedir'] );
			}
		}
		$after = function ( $base ) use ( $f ) { return strtok( substr( $f, strlen( $base ) ), '/' ); };
		if ( 0 === strpos( $f, $plugins ) ) { return 'plugin:' . $after( $plugins ); }
		if ( 0 === strpos( $f, $mu ) ) { return 'mu-plugin:' . substr( $f, strlen( $mu ) ); }
		if ( 0 === strpos( $f, $themes ) ) { return 'theme:' . $after( $themes ); }
		if ( 0 === strpos( $f, $uploads ) ) { return 'uploads'; }
		if ( 0 === strpos( $f, $content ) && false === strpos( substr( $f, strlen( $content ) ), '/' ) ) { return 'content-root:' . substr( $f, strlen( $content ) ); }
		if ( 0 === strpos( $f, $abs . 'wp-includes/' ) || 0 === strpos( $f, $abs . 'wp-admin/' ) ) { return 'core'; }
		// 1.80.1: a file outside the WordPress folder (a symlinked plugin, the host's or Composer's code) is never the root. It
		// was "other:<name>", which read as a loose root file: a host's loader.php was reported as a backdoor next to wp-login.php.
		if ( 0 !== strpos( $f, $abs ) ) { return 'outside:' . basename( $f ); }
		return 'other:' . substr( $f, strlen( $abs ) );
	}

	/** A root file that isn't WordPress's own: not in the core checksum list (cached per request), not wp-config.php,
	 *  not a known firewall/host file. Unknown when the checksums can't be read — then it isn't flagged. */
	private $root_core_names = null;
	private function is_root_extra( $name ) {
		if ( null === $this->root_core_names ) {
			global $wp_version, $wp_local_package;
			if ( ! function_exists( 'get_core_checksums' ) ) {
				require_once ABSPATH . 'wp-admin/includes/update.php';
			}
			$sums                  = function_exists( 'get_core_checksums' ) ? get_core_checksums( $wp_version, isset( $wp_local_package ) ? $wp_local_package : 'en_US' ) : false;
			$this->root_core_names = is_array( $sums ) ? $sums : false;
		}
		if ( false === $this->root_core_names ) { return false; }
		return ! isset( $this->root_core_names[ $name ] ) && 'wp-config.php' !== $name && ! in_array( strtolower( $name ), self::ROOT_KNOWN_FILES, true );
	}

	/** Is this folder (or loose file) in wp-content/plugins a plugin WordPress lists? True when that can't be told. */
	private $listed_plugin_folders = null;
	private function is_listed_plugin_folder( $folder ) {
		if ( null === $this->listed_plugin_folders ) {
			$this->listed_plugin_folders = false;
			if ( function_exists( 'get_plugins' ) ) {
				$this->listed_plugin_folders = array();
				foreach ( array_keys( (array) get_plugins() ) as $file ) {
					$this->listed_plugin_folders[ false === strpos( $file, '/' ) ? $file : strtok( $file, '/' ) ] = true;
				}
			}
		}
		return false === $this->listed_plugin_folders || isset( $this->listed_plugin_folders[ $folder ] );
	}

	/** Is code from this origin somewhere a legitimate install doesn't run code from? Returns why, or ''. */
	public function suspicious_origin( $origin ) {
		if ( $origin['runtime'] ) {
			return 'code created at runtime';
		}
		if ( '' === $origin['file'] ) {
			return ''; // PHP's own functions
		}
		$place = $this->code_place( $origin['file'] );
		// 1.78.0: code defined in a file loose in the WordPress root that isn't one of WordPress's own (a backdoor next to
		// wp-login.php hooking into every request). Files outside the WordPress folder (a Composer vendor/ in a
		// Bedrock-style install) are left alone: "other:" with a slash, or "outside:", isn't the root.
		if ( 0 === strpos( $place, 'other:' ) && false === strpos( substr( $place, 6 ), '/' ) && $this->is_root_extra( substr( $place, 6 ) ) ) {
			return 'code in a file in the WordPress root (' . substr( $place, 6 ) . ')';
		}
		// 1.78.0: code from a folder in wp-content/plugins that WordPress doesn't list as a plugin (no header) — it runs, yet
		// nobody sees it in the Plugins screen.
		if ( 0 === strpos( $place, 'plugin:' ) && ! $this->is_listed_plugin_folder( substr( $place, 7 ) ) ) {
			return 'code in a plugin folder WordPress doesn\'t list (' . substr( $place, 7 ) . ')';
		}
		if ( $origin['eval'] ) {
			// A plugin evaluating code (Code Snippets, WPCode) is doing its job; anything else evaluating code is not.
			return 0 === strpos( $place, 'plugin:' ) ? '' : 'code evaluated by ' . $place;
		}
		// WordPress's drop-ins (object-cache.php, advanced-cache.php, 7.2's secrets.php…) live loose in wp-content by design; a
		// changed one is theme-integrity's to flag (it fingerprints wp-content's root PHP).
		$dropins = array( 'advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'php-error.php', 'fatal-error-handler.php', 'secrets.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' );
		if ( 'uploads' === $place || ( 0 === strpos( $place, 'content-root:' ) && ! in_array( substr( $place, 13 ), $dropins, true ) ) ) {
			return 'code in ' . $place;
		}
		return '';
	}

	/**
	 * 1.78.0: scheduled tasks (WP-Cron) to look at — outside quarantine too.
	 *  - orphans: tasks no code registers a handler for on an ordinary load. Leftovers of removed plugins look like this
	 *    (Relvato's monitor only reports one that's NEW since its last run), and so does malware that hooks its handler
	 *    in only when the cron request runs, to stay out of sight.
	 *  - payload: tasks whose stored arguments hold PHP, an eval/decode call or a big encoded blob — the copy malware
	 *    reinstalls itself from after a clean-up. Hook names and the reason only, never the arguments.
	 * Pure on its inputs (_get_cron_array(), $wp_filter). Bounded: 50 orphans, 20 payloads.
	 */
	public function cron_report( $cron, $filters ) {
		$orphans = array();
		$payload = array();
		$total   = 0;
		foreach ( (array) $cron as $events ) {
			if ( ! is_array( $events ) ) { continue; }
			foreach ( $events as $hook => $instances ) {
				$hook = (string) $hook;
				$total++;
				$cbs = isset( $filters[ $hook ] ) ? $filters[ $hook ] : null;
				$has = is_object( $cbs ) && isset( $cbs->callbacks ) ? ! empty( $cbs->callbacks ) : ! empty( $cbs );
				if ( ! $has && count( $orphans ) < 50 && ! in_array( $hook, $orphans, true ) ) {
					$orphans[] = $hook;
				}
				foreach ( (array) $instances as $inst ) {
					if ( count( $payload ) >= 20 ) { break; }
					$args = isset( $inst['args'] ) ? serialize( $inst['args'] ) : '';
					$why  = '';
					if ( false !== stripos( $args, '<?php' ) ) {
						$why = 'PHP code';
					} elseif ( preg_match( '/\b(?:' . 'ev' . 'al|assert|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i', $args ) ) {
						$why = 'a call that decodes or runs code';
					} elseif ( preg_match( '/[A-Za-z0-9+\/]{4000,}={0,2}/', $args ) ) {
						$why = 'a large encoded blob';
					}
					if ( '' !== $why ) {
						$payload[] = array( 'hook' => $hook, 'why' => $why );
						break;
					}
				}
			}
		}
		return array( 'total' => $total, 'orphans' => $orphans, 'payload' => $payload );
	}

	/* ---------------- Cloaking (1.80.0): what WordPress lists, compared with what is there ---------------- */

	/**
	 * Filters that decide what WordPress lists: the Users screen (pre_user_query, users_list_table_query_args), the Plugins
	 * screen (all_plugins), WordPress's own list of scheduled tasks (pre_option_cron, option_cron, and pre_option and
	 * alloptions, which every option read goes through) and every database query (query). Few plugins need them; malware
	 * hooks them to stay out of sight.
	 */
	const CLOAK_FILTERS = array( 'pre_user_query', 'users_list_table_query_args', 'all_plugins', 'pre_option_cron', 'option_cron', 'pre_option', 'alloptions', 'query' );
	/** The filters that can change which scheduled tasks WordPress reads. */
	const CRON_LIST_FILTERS = array( 'pre_option_cron', 'option_cron', 'pre_option', 'alloptions', 'query' );
	/** The filters that can change what a posts query returns. Many plugins use them, so they're named only when posts are missing. */
	const POST_LIST_FILTERS = array( 'pre_get_posts', 'posts_where', 'posts_join', 'posts_clauses', 'posts_request', 'posts_pre_query', 'posts_results', 'the_posts', 'query' );

	/**
	 * 1.80.0: what WordPress lists, compared with what is there. Malware hides its administrator from the Users screen,
	 * itself from the Plugins screen, the scheduled task that reinstalls it from WordPress's list of tasks, and its spam
	 * pages from the Posts screen, by filtering what each list reads. Administrators and plugins are compared elsewhere
	 * (rest_user_audit, plugin_arrival_report); this compares the scheduled tasks and the posts, and names the code hooked
	 * into the filters that do the hiding, traced to its file and line. A filter added only inside wp-admin (behind
	 * is_admin()) isn't registered on this request, so it isn't seen.
	 */
	public function cloaking_report( $filters ) {
		$raw  = $this->raw_cron();
		$cron = null;
		if ( null !== $raw ) {
			$hidden = $this->cron_hidden_hooks( $raw, function_exists( '_get_cron_array' ) ? (array) _get_cron_array() : array() );
			$cron   = array( 'hidden' => $hidden, 'by' => $hidden ? $this->filter_callers( self::CRON_LIST_FILTERS, $filters ) : array() );
		}
		$posts = null;
		try {
			$posts = $this->posts_listing_report();
		} catch ( \Throwable $e ) {
			$posts = null; // a plugin's query filter throwing must not cost the rest of the scan
		}
		if ( $posts && $posts['listed'] < $posts['in_db'] ) {
			$posts['by'] = $this->filter_callers( self::POST_LIST_FILTERS, $filters );
		}
		return array( 'filters' => $this->filter_callers( self::CLOAK_FILTERS, $filters ), 'cron' => $cron, 'posts' => $posts );
	}

	/**
	 * Who is hooked into these filters: each callback traced to the file (relative to the WordPress folder) and line that
	 * defines it. WordPress's own code and Relvato's are left out. Pure on $filters ($wp_filter). Bounded: 40.
	 */
	public function filter_callers( $hooks, $filters ) {
		$self = $this->code_place( __FILE__ );
		$abs  = rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/';
		$out  = array();
		$seen = array();
		foreach ( (array) $hooks as $hook ) {
			if ( ! isset( $filters[ $hook ] ) ) {
				continue;
			}
			$wp_hook   = $filters[ $hook ];
			$callbacks = is_object( $wp_hook ) && isset( $wp_hook->callbacks ) ? $wp_hook->callbacks : ( is_array( $wp_hook ) ? $wp_hook : array() );
			foreach ( (array) $callbacks as $by_priority ) {
				foreach ( (array) $by_priority as $entry ) {
					if ( ! isset( $entry['function'] ) ) {
						continue;
					}
					$origin = $this->code_origin( $entry['function'] );
					if ( $origin['runtime'] ) {
						$place = 'runtime';
						$where = '';
					} elseif ( '' === $origin['file'] ) {
						continue; // PHP's own functions
					} else {
						$place = $this->code_place( $origin['file'] );
						$file  = str_replace( '\\', '/', $origin['file'] );
						$where = ( 0 === strpos( $file, $abs ) ? substr( $file, strlen( $abs ) ) : basename( $file ) )
							. ( ! empty( $origin['line'] ) ? ':' . $origin['line'] : '' )
							. ( $origin['eval'] ? ' (evaluated code)' : '' );
					}
					if ( 'core' === $place || $self === $place ) {
						continue;
					}
					$key = $hook . '|' . $place . '|' . $where;
					if ( isset( $seen[ $key ] ) ) {
						continue;
					}
					$seen[ $key ] = true;
					$out[]        = array( 'hook' => (string) $hook, 'place' => $place, 'where' => $where );
					if ( count( $out ) >= 40 ) {
						return $out;
					}
				}
			}
		}
		return $out;
	}

	/** Scheduled tasks in the stored value that WordPress's own (filtered) list leaves out. Pure. Bounded: 20. */
	public function cron_hidden_hooks( $raw, $listed ) {
		$shown  = array_flip( $this->cron_hooks( $listed ) );
		$hidden = array();
		foreach ( $this->cron_hooks( $raw ) as $hook ) {
			if ( ! isset( $shown[ $hook ] ) ) {
				$hidden[] = $hook;
				if ( count( $hidden ) >= 20 ) {
					break;
				}
			}
		}
		return $hidden;
	}

	/** WordPress's scheduled tasks as stored in the database, read past the filters on the option. Null when unreadable. */
	private function raw_cron() {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || ! function_exists( 'is_serialized' ) ) {
			return null;
		}
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", 'cron' ) );
		if ( ! is_string( $value ) || ! is_serialized( $value ) ) {
			return null;
		}
		$cron = @unserialize( $value, array( 'allowed_classes' => false ) ); // phpcs:ignore
		return is_array( $cron ) ? $cron : null;
	}

	/** Every scheduled task: WordPress's own list, plus any the stored value holds that a filter hides from it. */
	private function cron_all() {
		$all = function_exists( '_get_cron_array' ) ? (array) _get_cron_array() : (array) get_option( 'cron', array() );
		foreach ( (array) $this->raw_cron() as $ts => $events ) {
			if ( ! is_array( $events ) || ( isset( $all[ $ts ] ) && ! is_array( $all[ $ts ] ) ) ) {
				continue;
			}
			foreach ( $events as $hook => $instances ) {
				if ( ! isset( $all[ $ts ][ $hook ] ) ) {
					$all[ $ts ][ $hook ] = $instances;
				}
			}
		}
		return $all;
	}

	/**
	 * Posts and pages in the database that WordPress's own posts query leaves out. The Posts and Pages screens list through
	 * that query, and malware filters it to keep the spam pages it publishes out of sight. Counts first; IDs only when they
	 * differ, among the newest 1,000. IDs, types, statuses and dates only, never titles or content. Null when WordPress's
	 * query isn't available.
	 */
	private function posts_listing_report() {
		global $wpdb;
		if ( ! class_exists( 'WP_Query' ) || ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return null;
		}
		$types = array( 'post', 'page' );
		$stati = array( 'publish', 'future', 'draft', 'pending', 'private' );
		$in_db = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN (%s, %s) AND post_status IN (%s, %s, %s, %s, %s)", array_merge( $types, $stati ) ) );
		$args  = array(
			'post_type'              => $types,
			'post_status'            => $stati,
			'fields'                 => 'ids',
			'ignore_sticky_posts'    => true,
			'suppress_filters'       => false,
			'update_post_meta_cache' => false,
			'update_post_term_cache' => false,
			'orderby'                => 'ID',
			'order'                  => 'DESC',
		);
		$count  = new WP_Query( array_merge( $args, array( 'posts_per_page' => 1 ) ) );
		$listed = (int) $count->found_posts;
		$out    = array( 'in_db' => $in_db, 'listed' => $listed, 'hidden' => array() );
		if ( $listed >= $in_db ) {
			return $out;
		}
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_type, post_status, post_date FROM {$wpdb->posts} WHERE post_type IN (%s, %s) AND post_status IN (%s, %s, %s, %s, %s) ORDER BY ID DESC LIMIT 1000", array_merge( $types, $stati ) ), ARRAY_A );
		$ids  = array_map( 'intval', wp_list_pluck( $rows, 'ID' ) );
		$seen = array();
		if ( $ids ) {
			$some = new WP_Query( array_merge( $args, array( 'post__in' => $ids, 'posts_per_page' => count( $ids ), 'no_found_rows' => true ) ) );
			$seen = (array) $some->posts;
		}
		$out['hidden'] = $this->posts_hidden_rows( $rows, $seen );
		return $out;
	}

	/** The rows a posts query didn't return, as {id, type, status, date}. Pure. Bounded: 20. */
	public function posts_hidden_rows( $rows, $listed_ids ) {
		$shown = array_flip( array_map( 'intval', (array) $listed_ids ) );
		$out   = array();
		foreach ( (array) $rows as $r ) {
			$id = isset( $r['ID'] ) ? (int) $r['ID'] : 0;
			if ( $id && ! isset( $shown[ $id ] ) ) {
				$out[] = array( 'id' => $id, 'type' => (string) $r['post_type'], 'status' => (string) $r['post_status'], 'date' => substr( (string) $r['post_date'], 0, 10 ) );
				if ( count( $out ) >= 20 ) {
					break;
				}
			}
		}
		return $out;
	}

	/**
	 * What runs from where it shouldn't. Hooks (scheduled tasks included) and REST routes whose code is evaluated
	 * outside a plugin, created at runtime, or sits in uploads / loose in wp-content; REST routes in WordPress's own
	 * namespaces registered by anything but WordPress; and options holding PHP code or one big encoded blob — the
	 * payload a loader reads back to reinstall the files after a clean-up. Names and places only, never code.
	 */
	public function hidden_code_report() {
		global $wp_filter, $wpdb;
		$cron_hooks = array();
		if ( function_exists( '_get_cron_array' ) ) {
			foreach ( (array) _get_cron_array() as $events ) {
				foreach ( (array) $events as $hook => $unused ) {
					$cron_hooks[ $hook ] = true;
				}
			}
		}
		$hooks = array();
		$seen  = 0;
		foreach ( (array) $wp_filter as $hook => $wp_hook ) {
			$callbacks = is_object( $wp_hook ) && isset( $wp_hook->callbacks ) ? $wp_hook->callbacks : ( is_array( $wp_hook ) ? $wp_hook : array() );
			foreach ( (array) $callbacks as $by_priority ) {
				foreach ( (array) $by_priority as $entry ) {
					if ( ++$seen > 20000 || count( $hooks ) >= 50 ) { break 3; }
					$why = isset( $entry['function'] ) ? $this->suspicious_origin( $this->code_origin( $entry['function'] ) ) : '';
					if ( '' !== $why ) {
						$hooks[] = array( 'hook' => (string) $hook, 'origin' => $why, 'scheduled' => isset( $cron_hooks[ $hook ] ) );
					}
				}
			}
		}

		$routes = array();
		if ( function_exists( 'rest_get_server' ) ) {
			foreach ( (array) rest_get_server()->get_routes() as $route => $handlers ) {
				foreach ( (array) $handlers as $h ) {
					if ( count( $routes ) >= 50 ) { break 2; }
					if ( ! is_array( $h ) || empty( $h['callback'] ) ) { continue; }
					$origin = $this->code_origin( $h['callback'] );
					$place  = '' !== $origin['file'] ? $this->code_place( $origin['file'] ) : '';
					$why    = $this->suspicious_origin( $origin );
					$ns     = trim( (string) strtok( ltrim( (string) $route, '/' ), '/' ) . '/' . (string) strtok( '/' ), '/' );
					// The WordPress project's own feature plugins ship core's next routes early; nothing else should.
					if ( '' === $why && in_array( $ns, self::CORE_REST_NAMESPACES, true ) && '' !== $place && ! in_array( $place, array( 'core', 'plugin:gutenberg', 'plugin:health-check' ), true ) ) {
						$why = 'registered in WordPress\'s own namespace by ' . $place;
					}
					if ( '' !== $why ) {
						$methods  = array_keys( array_filter( (array) ( $h['methods'] ?? array() ) ) );
						$routes[] = array( 'route' => (string) $route, 'methods' => $methods, 'origin' => $why );
						break;
					}
				}
			}
		}

		$options = array();
		if ( isset( $wpdb ) && is_object( $wpdb ) ) {
			// Options holding PHP, a call to one of these decoders, or a very large value. The "(" of each call is added
			// here rather than written out: a file that spells the classic decode-and-run calls looks like a dropper to
			// hosts' upload scanners (Plugins → Add New → Upload was refused with a 403 on scanned hosts).
			$like = array( '%' . $wpdb->esc_like( '<?php' ) . '%' );
			foreach ( array( 'eval', 'base64_decode', 'gzinflate' ) as $fn ) {
				$like[] = '%' . $wpdb->esc_like( $fn . '(' ) . '%';
			}
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT option_name, option_value FROM {$wpdb->options}
					 WHERE option_name NOT LIKE %s AND option_name NOT LIKE %s
					   AND ( option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s
					         OR LENGTH( option_value ) > 20000 )
					 ORDER BY LENGTH( option_value ) DESC LIMIT 200",
					$wpdb->esc_like( '_transient_feed_' ) . '%',
					$wpdb->esc_like( '_site_transient_feed_' ) . '%',
					$like[0],
					$like[1],
					$like[2],
					$like[3]
				),
				ARRAY_A
			);
			$options = $this->option_findings( (array) $rows );
		}
		return array( 'hooks' => $hooks, 'routes' => $routes, 'options' => $options );
	}

	/**
	 * 1.26.0: the service-worker registrations in a piece of code or stored text — the script URLs registered (as
	 * written, unescaped), or "(dynamic)" for a call whose URL isn't a plain string. Unregistering and feature
	 * checks aren't registrations. At most 10.
	 */
	public function sw_registrations( $content ) {
		$content = (string) $content;
		if ( false === stripos( $content, 'serviceworker' ) ) {
			return array();
		}
		$calls = preg_match_all( '/serviceWorker\s*\.\s*register\s*\(/i', $content );
		if ( ! $calls ) {
			return array();
		}
		$out = array();
		if ( preg_match_all( '/serviceWorker\s*\.\s*register\s*\(\s*\\\\?(["\'`])(.{1,300}?)\\\\?\1/is', $content, $m, PREG_SET_ORDER ) ) {
			foreach ( $m as $x ) {
				$out[] = str_replace( array( '\\/', '\\\\' ), array( '/', '\\' ), $x[2] );
			}
		}
		if ( count( $out ) < $calls ) {
			$out[] = '(dynamic)';
		}
		return array_slice( array_values( array_unique( $out ) ), 0, 10 );
	}

	/** 1.26.0: the options that mention a service worker at all (transient caches aside). */
	private function service_worker_option_rows() {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return array();
		}
		return (array) $wpdb->get_results(
			"SELECT option_name, option_value FROM {$wpdb->options}
			 WHERE option_value LIKE '%serviceWorker%' AND option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%'
			 LIMIT 100",
			ARRAY_A
		);
	}

	/** Which of these option rows register a service worker: the option's name and the URLs — never the value. */
	public function service_worker_options( $rows ) {
		$out = array();
		foreach ( (array) $rows as $row ) {
			$name  = (string) ( $row['option_name'] ?? '' );
			$lower = strtolower( $name );
			foreach ( self::SIGNATURE_OPTION_PREFIXES as $pre ) {
				if ( 0 === strpos( $lower, $pre ) ) {
					continue 2;
				}
			}
			$urls = $this->sw_registrations( (string) ( $row['option_value'] ?? '' ) );
			if ( $urls ) {
				$out[] = array( 'name' => $name, 'urls' => $urls );
				if ( count( $out ) >= 30 ) {
					break;
				}
			}
		}
		return $out;
	}

	/** Security plugins keep malware signatures in options; their names start like this. */
	const SIGNATURE_OPTION_PREFIXES = array( 'gotmls', 'wordfence', 'wfls', 'itsec', 'sucuriscan', 'aiowps', 'cerber', 'nfw_', 'secupress', 'wd_', 'icwp_', 'mcs_', 'malcare', 'bvseckey' );

	/** Which of these option rows hold code or one big encoded blob: name, size and why — never the value. */
	public function option_findings( $rows ) {
		$out = array();
		foreach ( $rows as $row ) {
			$name  = (string) ( $row['option_name'] ?? '' );
			$value = (string) ( $row['option_value'] ?? '' );
			$lower = strtolower( $name );
			foreach ( self::SIGNATURE_OPTION_PREFIXES as $pre ) {
				if ( 0 === strpos( $lower, $pre ) ) { continue 2; }
			}
			$probe = strlen( $value ) > 2 * 1024 * 1024 ? substr( $value, 0, 2 * 1024 * 1024 ) : $value;
			$why   = '';
			if ( preg_match( '/<\?php|\beval\s*\(|\bbase64_decode\s*\(|\bgzinflate\s*\(/i', $probe ) ) {
				$why = 'PHP code';
			} elseif ( strlen( $value ) > 20000 ) {
				// One encoded blob: raw, or as a serialized string (s:N:"…";), allowing line breaks.
				$inner = preg_match( '/^s:\d+:"(.*)";$/s', $value, $m ) ? $m[1] : $value;
				if ( preg_match( '/^[A-Za-z0-9+\/=\r\n]+$/', $inner ) && preg_match( '/[0-9]/', $inner ) && preg_match( '/[+\/]/', $inner ) ) {
					$why = 'a large encoded blob';
				}
			}
			if ( '' !== $why ) {
				$out[] = array( 'name' => $name, 'bytes' => strlen( $value ), 'why' => $why );
				if ( count( $out ) >= 30 ) { break; }
			}
		}
		return $out;
	}

	/** Root files security plugins and hosts put there on purpose: Wordfence's, MalCare's and All In One Security's
	 *  firewall bootstraps (loaded before WordPress by auto_prepend_file), GoDaddy Managed WordPress's config. */
	const ROOT_KNOWN_FILES = array( 'wordfence-waf.php', 'malcare-waf.php', 'aios-bootstrap.php', 'gd-config.php' );

	/**
	 * 1.78.0: runnable files in the WordPress root (not its subfolders) that aren't in the core checksum list —
	 * wp-config.php and the known firewall/host files aside. Name, size, modified time and the malware patterns found
	 * in it (by name only — the code never leaves the site). Bounded: 50 files, the first 512 KB of each read.
	 */
	public function root_extra_files( $checksums ) {
		$root  = rtrim( str_replace( '\\', '/', ABSPATH ), '/' );
		$out   = array();
		$names = @scandir( $root );
		foreach ( is_array( $names ) ? $names : array() as $name ) {
			if ( count( $out ) >= 50 ) { break; }
			$path = $root . '/' . $name;
			if ( '.' === $name[0] && '.php' !== substr( strtolower( $name ), -4 ) ) { continue; }
			if ( ! is_file( $path ) || ! preg_match( '/\.(php\d?|phtml|phar|pht|inc)$/i', $name ) ) { continue; }
			if ( isset( $checksums[ $name ] ) || 'wp-config.php' === $name || in_array( strtolower( $name ), self::ROOT_KNOWN_FILES, true ) ) { continue; }
			$head = (string) @file_get_contents( $path, false, null, 0, 524288 );
			$out[] = array(
				'file'     => $name,
				'size'     => (int) @filesize( $path ),
				'modified' => gmdate( 'c', (int) @filemtime( $path ) ),
				'patterns' => $this->suspicious_patterns( 'php', $head ),
			);
		}
		return $out;
	}

	private function core_extra_files( $checksums ) {
		$root  = rtrim( str_replace( '\\', '/', ABSPATH ), '/' );
		$extra = array();
		$seen  = 0;
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			if ( ! is_dir( $root . '/' . $dir ) ) { continue; }
			try {
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root . '/' . $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
				foreach ( $it as $file ) {
					if ( ++$seen > 30000 || count( $extra ) >= 50 ) { break 2; }
					$abs = str_replace( '\\', '/', $file->getPathname() );
					if ( ! preg_match( '/\.(php\d?|phtml|phar|pht|inc)$/i', $abs ) ) { continue; }
					$rel = substr( $abs, strlen( $root ) + 1 );
					if ( ! isset( $checksums[ $rel ] ) ) { $extra[] = $rel; }
				}
			} catch ( \Exception $e ) {
				continue;
			}
		}
		return $extra;
	}

	/** Compare a wp.org plugin's files to its published checksums. Returns bad-file list, or null if the
	 *  plugin isn't on wp.org / has no checksums (premium/custom — expected, not a failure). */
	private function verify_plugin_checksums( $slug, $version ) {
		$url  = "https://downloads.wordpress.org/plugin-checksums/{$slug}/{$version}.json";
		$resp = wp_remote_get( $url, array( 'timeout' => 8 ) );
		if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
			return null;
		}
		$data = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( empty( $data['files'] ) || ! is_array( $data['files'] ) ) {
			return null;
		}
		$base = trailingslashit( WP_PLUGIN_DIR ) . $slug . '/';
		$bad  = array();
		foreach ( $data['files'] as $rel => $info ) {
			$path = $base . $rel;
			// 1.68.0: a string or a list — wordpress.org lists every hash a file had across builds of that version.
			$md5  = isset( $info['md5'] ) ? array_filter( (array) $info['md5'], 'is_string' ) : array();
			if ( ! file_exists( $path ) ) {
				$bad[] = $rel;
			} elseif ( $md5 && ! in_array( md5_file( $path ), $md5, true ) ) {
				$bad[] = $rel;
			}
			if ( count( $bad ) >= 20 ) {
				break;
			}
		}
		return $bad;
	}

	/**
	 * Delete the synthetic form entries Relvato's submit-flow monitor creates (token-gated). Bounded and
	 * targeted: only entries created in the last 30 minutes whose values CONTAIN the caller's `marker`
	 * (the monitor's distinctive test email), capped at 5 per call — so it can never touch real
	 * submissions. Supports Formidable, Gravity Forms, and Flamingo (Contact Form 7).
	 */
	public function rest_cleanup_entries( $request ) {
		$marker = trim( (string) $request->get_param( 'marker' ) );
		// 1.68.0: only Relvato's own markers (RLV- and 6 letters/digits, as the form test sends) — any 6 characters let a
		// signed request delete real submissions that merely contained them (a search for "@gmail.").
		if ( ! preg_match( '/^RLV-[A-Z0-9]{6}$/', $marker ) ) {
			return new WP_REST_Response( array( 'deleted' => 0, 'note' => 'not a Relvato marker — refused' ), 200 );
		}
		global $wpdb;
		$cap   = 5;
		$since = gmdate( 'Y-m-d H:i:s', time() - 1800 );
		$out   = array( 'deleted' => 0, 'formidable' => 0, 'gravity' => 0, 'flamingo' => 0 );

		// Formidable Forms
		if ( class_exists( 'FrmEntry' ) ) {
			$ids = $wpdb->get_col( $wpdb->prepare(
				"SELECT DISTINCT i.id FROM {$wpdb->prefix}frm_items i
				 JOIN {$wpdb->prefix}frm_item_metas m ON m.item_id = i.id
				 WHERE i.created_at > %s AND m.meta_value LIKE %s
				 ORDER BY i.id DESC LIMIT %d",
				$since, '%' . $wpdb->esc_like( $marker ) . '%', $cap
			) );
			foreach ( (array) $ids as $id ) {
				if ( FrmEntry::destroy( (int) $id ) ) {
					$out['formidable']++;
				}
			}
		}

		// Gravity Forms
		if ( class_exists( 'GFAPI' ) ) {
			$search  = array(
				'start_date'    => gmdate( 'Y-m-d H:i:s', time() - 1800 ),
				'field_filters' => array( 'mode' => 'any', array( 'key' => null, 'operator' => 'contains', 'value' => $marker ) ),
			);
			$entries = GFAPI::get_entries( 0, $search, null, array( 'offset' => 0, 'page_size' => $cap ) );
			if ( is_array( $entries ) ) {
				foreach ( $entries as $e ) {
					if ( ! is_wp_error( GFAPI::delete_entry( $e['id'] ) ) ) {
						$out['gravity']++;
					}
				}
			}
		}

		// Flamingo (Contact Form 7 storage)
		if ( post_type_exists( 'flamingo_inbound' ) ) {
			$posts = get_posts( array(
				'post_type'      => 'flamingo_inbound',
				'posts_per_page' => $cap,
				's'              => $marker,
				'date_query'     => array( array( 'after' => '30 minutes ago' ) ),
				'fields'         => 'ids',
			) );
			foreach ( (array) $posts as $pid ) {
				if ( wp_delete_post( (int) $pid, true ) ) {
					$out['flamingo']++;
				}
			}
		}

		// 1.39.0: the entries a form test recorded, by id, for the plugins a text search can't reach (Fluent, Ninja, WPForms).
		$out['recorded'] = $this->form_test_cleanup( $marker );
		$out['deleted']  = $out['formidable'] + $out['gravity'] + $out['flamingo'] + $out['recorded'];
		return new WP_REST_Response( $out, 200 );
	}

	/**
	 * Apply ONE structured, whitelisted fix — 1.77.0: only from wp-admin, on an administrator's click (admin_apply_suggestion,
	 * with its nonce and capability), never from a request Relvato sends (WordPress.org review: no remote administration).
	 * The action comes from Relvato's own suggestion, read fresh over the signed checks fetch — never from the form.
	 * Deliberately a CLOSED set of safe, reversible operations — never arbitrary code. Records the previous state + an
	 * audit entry so a change can be undone and reviewed. Unknown actions are refused.
	 *
	 * @param mixed $action The action ({ type, … }).
	 * @return array{0: int, 1: array} HTTP-like status (200 / 400) and the result.
	 */
	private function apply_local_fix( $action ): array {
		$type   = is_array( $action ) ? (string) ( $action['type'] ?? '' ) : '';
		$log    = get_option( 'relvato_fix_log', array() );
		if ( ! is_array( $log ) ) {
			$log = array();
		}
		$entry  = array( 'type' => $type, 'at' => gmdate( 'c' ), 'ok' => false );
		$result = array();

		switch ( $type ) {
			case 'flush_rewrite':
				flush_rewrite_rules( true );
				$entry['ok'] = true;
				$result      = array( 'applied' => 'flush_rewrite' );
				break;

			case 'enable_guest_checkout':
				if ( ! function_exists( 'WC' ) ) {
					return array( 200, array( 'error' => 'woocommerce not active' ) );
				}
				$prev             = get_option( 'woocommerce_enable_guest_checkout', 'no' );
				update_option( 'woocommerce_enable_guest_checkout', 'yes' );
				$entry['ok']       = true;
				$entry['previous'] = array( 'woocommerce_enable_guest_checkout' => $prev );
				$result            = array( 'applied' => 'enable_guest_checkout', 'previous' => $prev );
				break;

			case 'clear_cache':
				$entry['ok'] = true;
				$result      = array( 'applied' => 'clear_cache', 'cleared' => $this->flush_caches() );
				break;

			case 'harden':
				// Switch on hardening settings (a closed set — see HARDENING_ITEMS). One undo reverts them all:
				// the previous list is recorded, and the option's own hook adds/removes the uploads index files.
				$asked = isset( $action['items'] ) && is_array( $action['items'] ) ? array_values( array_unique( array_map( 'strval', $action['items'] ) ) ) : array();
				$items = array_values( array_intersect( array_keys( self::HARDENING_ITEMS ), $asked ) );
				if ( ! $items || count( $items ) !== count( $asked ) ) {
					return array( 400, array( 'error' => 'unknown or unsupported hardening item' ) );
				}
				$skipped = array();
				if ( in_array( 'disable_xmlrpc', $items, true ) && $this->jetpack_active() ) {
					$items                     = array_values( array_diff( $items, array( 'disable_xmlrpc' ) ) );
					$skipped['disable_xmlrpc'] = 'Jetpack is active and needs XML-RPC';
				}
				$before = $this->hardening_active();
				update_option( 'relvato_hardening', array_values( array_unique( array_merge( $before, $items ) ) ) );
				$entry['ok']       = true;
				$entry['previous'] = array( 'relvato_hardening' => $before );
				// Cached pages still carry the old tag and headers until they're rebuilt.
				$result = array( 'applied' => 'harden', 'items' => $items, 'skipped' => (object) $skipped, 'active' => $this->hardening_active(), 'cleared' => $this->flush_caches() );
				break;

			case 'unharden':
				// The per-finding Undo: turn exactly these settings back off, leaving every other one alone.
				$asked = isset( $action['items'] ) && is_array( $action['items'] ) ? array_values( array_unique( array_map( 'strval', $action['items'] ) ) ) : array();
				$items = array_values( array_intersect( array_keys( self::HARDENING_ITEMS ), $asked ) );
				if ( ! $items || count( $items ) !== count( $asked ) ) {
					return array( 400, array( 'error' => 'unknown or unsupported hardening item' ) );
				}
				$before = $this->hardening_active();
				update_option( 'relvato_hardening', array_values( array_diff( $before, $items ) ) );
				$entry['ok']       = true;
				$entry['previous'] = array( 'relvato_hardening' => $before );
				$result = array( 'applied' => 'unharden', 'items' => $items, 'active' => $this->hardening_active(), 'cleared' => $this->flush_caches() );
				break;

			case 'disable_coming_soon':
				if ( ! function_exists( 'WC' ) ) {
					return array( 200, array( 'error' => 'woocommerce not active' ) );
				}
				$prev              = get_option( 'woocommerce_coming_soon', 'no' );
				update_option( 'woocommerce_coming_soon', 'no' );
				$entry['ok']       = true;
				$entry['previous'] = array( 'woocommerce_coming_soon' => $prev );
				$result            = array( 'applied' => 'disable_coming_soon', 'previous' => $prev );
				break;

			case 'enable_indexing':
				// Re-enable search-engine indexing (Settings → Reading → uncheck "Discourage search
				// engines"). Records the previous value so undo_last can restore it.
				$prev              = get_option( 'blog_public', '1' );
				update_option( 'blog_public', '1' );
				$entry['ok']       = true;
				$entry['previous'] = array( 'blog_public' => $prev );
				$result            = array( 'applied' => 'enable_indexing', 'previous' => $prev );
				break;

			case 'clear_maintenance':
				// Delete a stuck .maintenance file left behind by an interrupted core/plugin update, which
				// walls the whole site behind "Briefly unavailable for scheduled maintenance". Safe debris
				// removal — no previous state to record (you never want to recreate the wall), so it's not
				// part of undo.
				$file    = trailingslashit( ABSPATH ) . '.maintenance';
				$removed = false;
				if ( file_exists( $file ) ) {
					$removed = self::delete_file( $file );
				}
				$entry['ok'] = true; // idempotent: no file present is still success
				$result      = array( 'applied' => 'clear_maintenance', 'removed' => (bool) $removed );
				break;

			case 'run_action_queue':
				// Run Action Scheduler's queue once — what WP-Cron should have done. Its runner also releases
				// jobs stuck mid-run and fails jobs whose hook has no callback any more (an orphaned job), by
				// Action Scheduler's own rules. Only jobs already due run, and only for a few seconds so the
				// request answers well inside Relvato's timeout. Nothing to undo: no previous state is recorded.
				if ( ! class_exists( 'ActionScheduler_QueueRunner' ) ) {
					return array( 200, array( 'error' => 'Action Scheduler is not active on this site' ) );
				}
				$before    = $this->action_queue_pending();
				$limit     = static function () { return 8; };
				add_filter( 'action_scheduler_queue_runner_time_limit', $limit, 999 );
				$processed = (int) ActionScheduler_QueueRunner::instance()->run( 'Relvato' );
				remove_filter( 'action_scheduler_queue_runner_time_limit', $limit, 999 );
				$entry['ok'] = true;
				$result      = array(
					'applied'          => 'run_action_queue',
					'processed'        => $processed,
					'pending_before'   => $before,
					'pending_after'    => $this->action_queue_pending(),
					// Why it stalled, when we can tell: WP-Cron switched off with no real cron job behind it.
					'wp_cron_disabled' => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
				);
				break;

			case 'disable_maintenance_plugin':
				// Switch off a maintenance plugin's page, exactly as its own toggle does. Only the plugins whose
				// setting we know, only when that setting is on, and the whole previous value is recorded so
				// undo_last restores it byte for byte.
				$prev = array();
				$off  = array();
				// WP Maintenance Mode (now LightStart): wpmm_settings['general']['status'] 1 = on.
				$wpmm = get_option( 'wpmm_settings' );
				if ( is_array( $wpmm ) && isset( $wpmm['general'] ) && is_array( $wpmm['general'] ) && 1 === (int) ( $wpmm['general']['status'] ?? 0 ) ) {
					$prev['wpmm_settings']        = $wpmm;
					$wpmm['general']['status']    = 0;
					update_option( 'wpmm_settings', $wpmm );
					$off[] = 'wp-maintenance-mode';
				}
				// SeedProd (Coming Soon Page & Maintenance Mode): seedprod_settings is a JSON string.
				$raw = get_option( 'seedprod_settings' );
				$sp  = is_string( $raw ) ? json_decode( $raw, true ) : null;
				if ( is_array( $sp ) && ( ! empty( $sp['enable_coming_soon_mode'] ) || ! empty( $sp['enable_maintenance_mode'] ) ) ) {
					$prev['seedprod_settings']      = $raw;
					$sp['enable_coming_soon_mode']  = false;
					$sp['enable_maintenance_mode']  = false;
					update_option( 'seedprod_settings', wp_json_encode( $sp ) );
					$off[] = 'seedprod';
				}
				if ( ! $off ) {
					return array( 200, array( 'error' => 'no maintenance plugin Relvato knows how to switch off has its page on' ) );
				}
				$entry['ok']       = true;
				$entry['previous'] = $prev;
				// The wall itself is what page caches hold — rebuild them from the live site.
				$result = array( 'applied' => 'disable_maintenance_plugin', 'switched_off' => $off, 'cleared' => $this->flush_caches() );
				break;

			case 'rollback_plugin':
				// Reinstall the previous wordpress.org version of a plugin whose update broke a check, then
				// hold the bad version back. See rollback_plugin() for every refusal.
				$rb = $this->rollback_plugin( $action );
				if ( isset( $rb['error'] ) ) {
					return array( 200, array( 'error' => $rb['error'] ) );
				}
				$entry['ok'] = true; // no `previous`: undo_last must never try to "undo" a reinstall
				$result      = array_merge( array( 'applied' => 'rollback_plugin' ), $rb );
				break;

			case 'update_plugin':
			case 'deactivate_plugin':
			case 'activate_plugin':
				// Plugin changes Relvato verifies (safe-change.ts); their undo is its own suggestion — no `previous`
				// recorded, so undo_last never tries to undo them.
				$map  = array( 'update_plugin' => 'update_plugin', 'deactivate_plugin' => 'deactivate_plugin', 'activate_plugin' => 'reactivate_plugin' );
				$done = $this->{$map[ $type ]}( $action );
				if ( isset( $done['error'] ) ) {
					return array( 200, array( 'error' => $done['error'] ) );
				}
				$entry['ok'] = true;
				$result      = array_merge( array( 'applied' => $type ), $done );
				break;

			case 'release_hold':
				$slug  = is_array( $action ) ? (string) ( $action['slug'] ?? '' ) : '';
				$holds = $this->update_holds();
				if ( ! isset( $holds[ $slug ] ) ) {
					return array( 200, array( 'error' => 'no hold on that plugin' ) );
				}
				$released = $holds[ $slug ]['version'];
				unset( $holds[ $slug ] );
				update_option( 'relvato_update_holds', $holds, true ); // small, read on every request (1.68.0: autoloaded)
				$entry['ok'] = true;
				$result      = array( 'applied' => 'release_hold', 'slug' => $slug, 'released' => $released );
				break;

			case 'preload_lcp_image':
				// 1.65.0: the page's largest element is a CSS background image, which the browser only finds after the
				// stylesheets load. Print <link rel="preload" as="image"> for it in that page's head (lcp_preload_resources).
				// One entry per page path; the images and media queries come from Relvato's run, re-checked here.
				$path   = is_array( $action ) ? self::lcp_preload_path( (string) ( $action['path'] ?? '' ) ) : null;
				$images = array();
				foreach ( is_array( $action ) ? (array) ( $action['images'] ?? array() ) : array() as $img ) {
					$href  = is_array( $img ) ? esc_url_raw( (string) ( $img['href'] ?? '' ), array( 'http', 'https' ) ) : '';
					$media = is_array( $img ) ? (string) ( $img['media'] ?? '' ) : '';
					if ( '' === $href || strlen( $href ) > 2048 || ( '' !== $media && ! in_array( $media, self::LCP_PRELOAD_MEDIA, true ) ) ) {
						return array( 400, array( 'error' => 'invalid preload image' ) );
					}
					$images[] = '' === $media ? array( 'href' => $href ) : array( 'href' => $href, 'media' => $media );
				}
				if ( null === $path || ! $images || count( $images ) > 2 ) {
					return array( 400, array( 'error' => 'invalid preload' ) );
				}
				// 1.69.0: only this site's own images (its host, or a subdomain of it) — a preload of any outside URL would
				// make every visitor's browser fetch it.
				foreach ( $images as $img ) {
					if ( ! self::same_site_url( $img['href'], home_url() ) ) {
						return array( 400, array( 'error' => 'the image isn\'t on this site' ) );
					}
				}
				$before         = get_option( 'relvato_lcp_preloads', array() );
				$all            = is_array( $before ) ? $before : array();
				$all[ $path ]   = $images;
				update_option( 'relvato_lcp_preloads', $all, true ); // read on every front-end page, so autoloaded
				$this->flush_caches(); // cached copies of the page don't have the preload yet
				$entry['ok']       = true;
				$entry['previous'] = array( 'relvato_lcp_preloads' => $before );
				$result            = array( 'applied' => 'preload_lcp_image', 'path' => $path, 'images' => $images );
				break;

			case 'undo_last':
				// Revert the most recent applied fix that recorded a previous state (option changes).
				$target = null;
				for ( $i = count( $log ) - 1; $i >= 0; $i-- ) {
					if ( ! empty( $log[ $i ]['ok'] ) && empty( $log[ $i ]['undone'] ) && ! empty( $log[ $i ]['previous'] ) && is_array( $log[ $i ]['previous'] ) ) {
						$target = $i;
						break;
					}
				}
				if ( null === $target ) {
					return array( 200, array( 'ok' => true, 'undone' => false, 'note' => 'nothing to undo' ) );
				}
				$reverted = array();
				foreach ( (array) $log[ $target ]['previous'] as $opt => $val ) {
					update_option( (string) $opt, $val );
					$reverted[] = (string) $opt;
				}
				if ( in_array( 'relvato_lcp_preloads', $reverted, true ) ) {
					$this->flush_caches(); // cached pages still carry the removed preload
				}
				$log[ $target ]['undone'] = gmdate( 'c' );
				update_option( 'relvato_fix_log', $log, false );
				return array( 200, array( 'ok' => true, 'undone' => true, 'reverted' => $reverted, 'type' => $log[ $target ]['type'] ?? '' ) );

			default:
				return array( 400, array( 'error' => 'unknown or unsupported fix' ) );
		}

		$log[] = $entry;
		if ( count( $log ) > 50 ) {
			$log = array_slice( $log, -50 );
		}
		update_option( 'relvato_fix_log', $log, false );
		return array( 200, array_merge( array( 'ok' => true ), $result ) );
	}

	/**
	 * Vend a one-time login credential for the dedicated verification user, so Relvato can exercise the
	 * REAL customer login form (not just the token cookie shortcut). Sets a fresh random password each
	 * call — the previous one is immediately invalidated — and returns it over the signed, token-gated
	 * channel. Only ever touches the non-admin verification user; refuses anything with admin caps.
	 */
	public function rest_login_credential( $request ) {
		if ( ! $this->test_login_enabled() ) {
			return $this->test_login_off();
		}
		$user_id = $this->verification_user_id();
		if ( $user_id <= 0 ) {
			// 1.61.0: a site condition, not a crash — 409 with the reason, so Relvato can say what to do.
			return new WP_REST_Response( array( 'error' => 'no verification user', 'reason' => $this->verify_user_problem ), 409 );
		}
		$user = get_user_by( 'id', $user_id );
		if ( ! $user || user_can( $user, 'manage_options' ) ) {
			return new WP_REST_Response( array( 'error' => 'verification user unavailable' ), 403 );
		}
		$password = wp_generate_password( 24, true );
		wp_set_password( $password, $user_id ); // rotates the password; clears the user's old sessions. No email.
		return new WP_REST_Response( array(
			'username' => $user->user_login,
			'password' => $password,
		), 200 );
	}

	/**
	 * Trigger WordPress's "lost password" email for the dedicated verification user, so Relvato can
	 * verify the store actually SENDS the reset email (and — by watching the verification inbox — that
	 * it's DELIVERED). Server-side via retrieve_password(), so no login form / CAPTCHA is involved.
	 * Only the non-admin verification user; the reset link goes to the verification inbox (never used),
	 * so the user's password is unaffected.
	 */
	public function rest_trigger_password_reset( $request ) {
		if ( ! $this->test_login_enabled() ) {
			return $this->test_login_off();
		}
		$user_id = $this->verification_user_id();
		if ( $user_id <= 0 ) {
			// 1.61.0: a site condition with its reason (409) — a 403 read as the site's firewall blocking Relvato.
			return new WP_REST_Response( array( 'error' => 'no verification user', 'reason' => $this->verify_user_problem ), 409 );
		}
		$user = get_user_by( 'id', $user_id );
		if ( ! $user || user_can( $user, 'manage_options' ) ) {
			return new WP_REST_Response( array( 'error' => 'verification user unavailable' ), 403 );
		}
		$result = retrieve_password( $user->user_login ); // true on success, WP_Error otherwise
		return new WP_REST_Response( array(
			'dispatched' => true === $result,
			'error'      => is_wp_error( $result ) ? $result->get_error_message() : null,
		), 200 );
	}

	/**
	 * Report whether WooCommerce generated the customer confirmation email for an order (the "dispatch"
	 * signal), plus the order status. Lets the runner verify the store sends confirmations independently
	 * of whether the mail reached the robot verification inbox.
	 */
	public function rest_order_status( $request ) {
		$order_id = (int) $request->get_param( 'order' );
		if ( ! $order_id || ! function_exists( 'wc_get_order' ) ) {
			return new WP_REST_Response( array( 'error' => 'bad order' ), 200 );
		}
		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return new WP_REST_Response( array( 'error' => 'not found' ), 200 );
		}
		$dispatched = (string) $order->get_meta( '_relvato_email_dispatched' );
		$out        = array(
			'order_id'      => $order_id,
			'order_status'  => $order->get_status(),
			'dispatched'    => '' !== $dispatched,
			'dispatched_at' => '' !== $dispatched ? $dispatched : null,
			'recipient'     => (string) $order->get_meta( '_relvato_email_recipient' ),
			'email_id'      => (string) $order->get_meta( '_relvato_email_id' ),
			// 1.80.3: the order a checkout monitor read off the thank-you page may not be its own (a sequential-numbers
			// plugin shows a number, not the ID): it judges nothing unless this says so.
			'test_order'    => $this->is_test_order( $order ),
		);
		// 1.80.3: what a checkout monitor asks after placing its test order (any `since`): how many test orders were created
		// from 20 seconds before this one — one checkout makes one order, sub-orders a marketplace splits off aside; a retry's
		// earlier order is older than that — and the background jobs that name this order. Timed by the order's own creation,
		// never the caller's clock.
		if ( (int) $request->get_param( 'since' ) > 0 && $out['test_order'] ) {
			$created                  = $order->get_date_created() ? $order->get_date_created()->getTimestamp() : time();
			$out['test_orders_since'] = $this->test_orders_since( $created - 20 );
			$out['jobs']              = $this->order_jobs( $order_id, $created );
		}
		return new WP_REST_Response( $out, 200 );
	}

	/** 1.80.3: the REGEXP (MySQL and MariaDB alike) for Action Scheduler arguments that name `order_id`. Pure. */
	public static function order_args_pattern( int $order_id ): string {
		return '^\[[[:space:]]*"?' . $order_id . '([^0-9]|$)|"(order_id|orderId|order|arg|id)"[[:space:]]*:[[:space:]]*"?' . $order_id . '([^0-9]|$)';
	}

	/** Whether WooCommerce's order tables (HPOS) are the authoritative store — never whether wc_orders merely exists. */
	private function orders_in_hpos(): bool {
		return class_exists( '\Automattic\WooCommerce\Utilities\OrderUtil' ) && \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled();
	}

	/** 1.80.3: Relvato test orders created since `since` (unix), top-level only: a marketplace's per-vendor sub-orders aside. */
	private function test_orders_since( int $since ): int {
		global $wpdb;
		$from = gmdate( 'Y-m-d H:i:s', $since );
		if ( $this->orders_in_hpos() ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}wc_orders o WHERE o.type = 'shop_order' AND o.parent_order_id = 0 AND o.date_created_gmt >= %s AND EXISTS (SELECT 1 FROM {$wpdb->prefix}wc_orders_meta m WHERE m.order_id = o.id AND m.meta_key = '_relvato_test' AND m.meta_value = '1')", $from ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a count by creation time and meta
		}
		// post_date_gmt has no index: a post_date bound a day wider keeps it on (post_type, post_status, post_date).
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} p WHERE p.post_type = 'shop_order' AND p.post_parent = 0 AND p.post_date >= %s AND p.post_date_gmt >= %s AND EXISTS (SELECT 1 FROM {$wpdb->postmeta} m WHERE m.post_id = p.ID AND m.meta_key = '_relvato_test' AND m.meta_value = '1')", gmdate( 'Y-m-d H:i:s', $since - DAY_IN_SECONDS ), $from ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a count by creation time and meta
	}

	/**
	 * 1.80.3: Action Scheduler jobs that name `order_id` in their arguments (an order email, a webhook delivery, a sync),
	 * scheduled since the order was placed: how many finished, are waiting, or failed, and the hooks that failed. Null
	 * without Action Scheduler. Counts and hook names only.
	 */
	private function order_jobs( int $order_id, int $since ): ?array {
		global $wpdb;
		$table = $wpdb->prefix . 'actionscheduler_actions';
		if ( ! $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			return null;
		}
		$out  = array( 'complete' => 0, 'pending' => 0, 'failed' => 0, 'failed_hooks' => array() );
		// Where the order ID is the first argument ([1042], ["1042", …]) or under a key that names an order ({"order_id":1042},
		// WooCommerce's webhook deliveries {"arg":1042}) — not any number that happens to match (a product, a quantity).
		$re   = self::order_args_pattern( $order_id );
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT status, hook, COUNT(*) AS n FROM %i WHERE scheduled_date_gmt >= %s AND args REGEXP %s GROUP BY status, hook ORDER BY hook", $table, gmdate( 'Y-m-d H:i:s', $since - 60 ), $re ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the queue's own table
		foreach ( (array) $rows as $r ) {
			$n = (int) $r['n'];
			if ( 'complete' === $r['status'] ) {
				$out['complete'] += $n;
			} elseif ( 'pending' === $r['status'] || 'in-progress' === $r['status'] ) {
				$out['pending'] += $n;
			} elseif ( 'failed' === $r['status'] ) {
				$out['failed']        += $n;
				$out['failed_hooks'][] = array( 'hook' => substr( (string) $r['hook'], 0, 100 ), 'count' => $n );
			}
		}
		return $out;
	}

	/**
	 * Record that WooCommerce generated the customer order-confirmation email for a verification order.
	 * Hooked on the customer-email recipient filters, which fire whenever WooCommerce sends that email —
	 * before the mailer, so it's independent of MailPoet/SMTP. Persists only meta; returns the recipient
	 * unchanged so delivery is untouched.
	 */
	public function record_email_dispatch( $recipient, $order ) {
		if ( defined( 'RELVATO_VERIFICATION_MODE' ) && is_object( $order ) && method_exists( $order, 'update_meta_data' ) ) {
			$order->update_meta_data( '_relvato_email_dispatched', gmdate( 'c' ) );
			$order->update_meta_data( '_relvato_email_recipient', (string) $recipient );
			$order->update_meta_data( '_relvato_email_id', str_replace( 'woocommerce_email_recipient_', '', (string) current_filter() ) );
			$order->save_meta_data();
		}
		return $recipient;
	}

	public function rest_verify_permission( $request ): bool {
		return $this->valid_verify_token( (string) $request->get_header( 'x-relvato-verify' ) );
	}

	/**
	 * Load the runner's cart for a REST call. WP REST refuses cookie auth without a nonce, so a
	 * logged-in runner (authenticated-journey) is otherwise seen as a guest and wc_load_cart() loads an
	 * empty cart — no items, no coupons, no shipping. This request already passed the verify-token gate,
	 * so we honor its WP auth cookie directly and load the real user's cart. Guest runs carry no auth
	 * cookie and fall through to the session-cookie cart, unchanged.
	 */
	private function rest_load_runner_cart(): void {
		if ( ! is_user_logged_in() ) {
			$uid = wp_validate_auth_cookie( '', 'logged_in' );
			if ( $uid ) {
				wp_set_current_user( (int) $uid );
			}
		}
		if ( function_exists( 'wc_load_cart' ) ) {
			wc_load_cart(); // restore the runner's cart from its session/user (REST has none by default)
		}
	}

	/** Structured cart totals/coupons/shipping for the current runner session — no DOM scraping. */
	public function rest_cart_state( $request ) {
		if ( ! function_exists( 'WC' ) ) {
			return new WP_REST_Response( array( 'error' => 'woocommerce not active' ), 200 );
		}
		$this->rest_load_runner_cart();
		$cart = WC()->cart;
		if ( ! $cart ) {
			return new WP_REST_Response( array( 'error' => 'no cart' ), 200 );
		}
		$cart->calculate_totals();
		$t     = $cart->get_totals();
		$rates = array();
		if ( WC()->shipping() ) {
			foreach ( WC()->shipping()->get_packages() as $pkg ) {
				if ( empty( $pkg['rates'] ) ) {
					continue;
				}
				foreach ( $pkg['rates'] as $rate ) {
					$rates[] = array( 'id' => $rate->get_id(), 'label' => $rate->get_label(), 'cost' => (float) $rate->get_cost() );
				}
			}
		}
		return new WP_REST_Response( array(
			'currency'        => get_woocommerce_currency(),
			'item_count'      => $cart->get_cart_contents_count(),
			'totals'          => array(
				'subtotal' => (float) $t['subtotal'],
				'shipping' => (float) $t['shipping_total'],
				'tax'      => (float) $t['total_tax'],
				'discount' => (float) $t['discount_total'],
				'total'    => (float) $t['total'],
			),
			'coupons'         => array_values( $cart->get_applied_coupons() ),
			'shipping_rates'  => $rates,
			'chosen_shipping' => WC()->session ? (array) WC()->session->get( 'chosen_shipping_methods' ) : array(),
		), 200 );
	}

	/**
	 * Apply (or remove) a coupon on the runner's session cart, server-side. Theme-independent — no
	 * coupon-field toggle to hunt for. `code` required; `remove=1` removes it instead (post-run cleanup
	 * so a verification coupon never lingers on the logged-in user's persistent cart).
	 */
	public function rest_apply_coupon( $request ) {
		if ( ! function_exists( 'WC' ) ) {
			return new WP_REST_Response( array( 'error' => 'woocommerce not active' ), 200 );
		}
		$code = sanitize_text_field( (string) $request->get_param( 'code' ) );
		if ( '' === $code ) {
			return new WP_REST_Response( array( 'error' => 'missing code' ), 200 );
		}
		$this->rest_load_runner_cart();
		$cart = WC()->cart;
		if ( ! $cart ) {
			return new WP_REST_Response( array( 'error' => 'no cart' ), 200 );
		}
		if ( function_exists( 'wc_clear_notices' ) ) {
			wc_clear_notices(); // read only the notices this apply/remove produces
		}
		$remove          = (bool) $request->get_param( 'remove' );
		$coupons_before  = array_values( $cart->get_applied_coupons() );
		if ( $remove ) {
			// remove_coupon( $code ) proved a no-op over REST (the cart's applied_coupons array isn't
			// hydrated, so the code isn't found; calculate_totals then re-reads coupons from the session
			// and the coupon reappears). remove_coupons() clears the session's coupon arrays directly, so
			// it survives the recalculation. For a verification cart, dropping all coupons is exactly the
			// clean slate we want.
			$cart->remove_coupons();
		} else {
			$cart->apply_coupon( $code );
		}
		$cart->calculate_totals();
		// Persist to the session AND force the DB write now (don't wait for the 'shutdown' hook), so the
		// runner's very next REST read — and the next run — sees the change.
		$cart->set_session();
		if ( WC()->session && method_exists( WC()->session, 'save_data' ) ) {
			WC()->session->save_data();
		}
		$notices = array();
		if ( function_exists( 'wc_get_notices' ) ) {
			foreach ( wc_get_notices() as $type => $list ) {
				foreach ( $list as $n ) {
					$text      = is_array( $n ) ? ( isset( $n['notice'] ) ? $n['notice'] : '' ) : $n;
					$notices[] = array( 'type' => $type, 'text' => wp_strip_all_tags( (string) $text ) );
				}
			}
			wc_clear_notices();
		}
		$applied = array_map( 'strtolower', array_values( $cart->get_applied_coupons() ) );
		return new WP_REST_Response( array(
			'applied'         => in_array( strtolower( $code ), $applied, true ),
			'coupons'         => array_values( $cart->get_applied_coupons() ),
			'discount'        => (float) $cart->get_totals()['discount_total'],
			'total'           => (float) $cart->get_totals()['total'],
			'notices'         => $notices,
			'remove'          => $remove,
			'coupons_before'  => $coupons_before,
		), 200 );
	}

	/** Store config the runner uses to calibrate (checkout type, gateways, tax, currency). */
	public function rest_store_info( $request ) {
		// "Available" gateways are filtered by each gateway's is_available() for the CURRENT cart and
		// customer — and a REST request has no cart. Cash on delivery (default "Accept for virtual orders"
		// off) is unavailable without a cart that needs shipping, so a store taking COD orders every day
		// reported no gateways at all. "Enabled" (WooCommerce → Settings → Payments) doesn't depend on a
		// cart: that's what a customer can be offered, and what Relvato compares over time.
		$gateways = array();
		$cod      = false;
		$enabled  = array();
		$titles   = array();
		$cod_on   = false;
		if ( function_exists( 'WC' ) && WC()->payment_gateways() ) {
			foreach ( WC()->payment_gateways()->get_available_payment_gateways() as $id => $gw ) {
				$gateways[] = $id;
				if ( 'cod' === $id ) {
					$cod = true;
				}
			}
			foreach ( WC()->payment_gateways()->payment_gateways() as $id => $gw ) {
				if ( ! is_object( $gw ) || 'yes' !== $gw->enabled ) {
					continue;
				}
				$enabled[]     = (string) $id;
				$titles[ $id ] = wp_strip_all_tags( (string) ( method_exists( $gw, 'get_title' ) ? $gw->get_title() : $id ) );
				if ( 'cod' === $id ) {
					$cod_on = true;
				}
			}
		}
		$checkout_type = 'classic';
		$checkout_id   = function_exists( 'wc_get_page_id' ) ? wc_get_page_id( 'checkout' ) : 0;
		if ( $checkout_id > 0 ) {
			$content = (string) get_post_field( 'post_content', $checkout_id );
			if ( ( function_exists( 'has_block' ) && has_block( 'woocommerce/checkout', $checkout_id ) ) || false !== strpos( $content, 'wp:woocommerce/checkout' ) ) {
				$checkout_type = 'block';
			}
		}
		// Checkout capabilities the runner uses to drive an arbitrary store's checkout deterministically:
		// whether guest checkout is on, and the store's own base location (a guaranteed-valid sample
		// address for that country, so we don't hardcode one region).
		$guest = function_exists( 'wc_string_to_bool' )
			? wc_string_to_bool( get_option( 'woocommerce_enable_guest_checkout', 'no' ) )
			: ( 'yes' === get_option( 'woocommerce_enable_guest_checkout', 'no' ) );
		$countries = function_exists( 'WC' ) && WC()->countries ? WC()->countries : null;
		return new WP_REST_Response( array(
			'plugin_version'     => RELVATO_VERSION,
			// Plugin versions held back after a Relvato rollback (1.9.0+): slug => held version.
			'update_holds'       => (object) array_map( static function ( $h ) { return (string) ( $h['version'] ?? '' ); }, $this->update_holds() ),
			'wc_version'         => defined( 'WC_VERSION' ) ? WC_VERSION : null,
			// Search engine visibility (Settings → Reading). 0 = "Discourage search engines" is ON —
			// Relvato uses this to offer the one-click "re-enable indexing" fix only when it will help.
			'blog_public'        => (int) get_option( 'blog_public', 1 ),
			'currency'           => function_exists( 'get_woocommerce_currency' ) ? get_woocommerce_currency() : null,
			'checkout_type'      => $checkout_type,
			// Available right now to a cart-less request (see above) — kept for older workers.
			'payment_gateways'   => $gateways,
			'cod_available'      => $cod,
			// Enabled in WooCommerce settings (1.6.1+) — what customers are offered at checkout.
			'payment_gateways_enabled' => $enabled,
			'payment_gateway_titles'   => (object) $titles,
			'cod_enabled'              => $cod_on,
			'prices_include_tax' => function_exists( 'wc_prices_include_tax' ) ? wc_prices_include_tax() : null,
			'guest_checkout'     => $guest,
			'base_country'       => $countries ? $countries->get_base_country() : null,
			'base_state'         => $countries ? $countries->get_base_state() : null,
			'store_city'         => get_option( 'woocommerce_store_city' ) ?: null,
			'store_postcode'     => get_option( 'woocommerce_store_postcode' ) ?: null,
			// Canonical page URLs (WooCommerce knows its own page IDs) + a sample product category, so
			// the visual-regression journey snapshots the right pages without guessing.
			'pages'              => $this->store_page_urls(),
			// Categorized environment (theme + plugin CAPABILITIES, not the raw list) so Relvato can
			// recommend the relevant journeys. The raw active-plugin list never leaves the site.
			'capabilities'       => $this->detect_capabilities(),
		), 200 );
	}

	/**
	 * Map the site's active plugins + theme to a small, stable set of capability FLAGS — never the raw
	 * plugin list (that's PII + a vulnerability-surface map). Drives smart journey recommendation.
	 */
	private function detect_capabilities(): array {
		// Build a lookup of active-plugin slugs: both the folder ("woocommerce/woocommerce.php" →
		// "woocommerce") and the file stem, so single-file plugins are matched too.
		$active = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		$slugs = array();
		foreach ( $active as $path ) {
			$path = strtolower( (string) $path );
			$dir  = dirname( $path );
			if ( '.' !== $dir && '' !== $dir ) {
				$slugs[ $dir ] = true;
			}
			$slugs[ preg_replace( '/\.php$/', '', basename( $path ) ) ] = true;
		}
		// $pick → first matching label (single-value capability); $collect → all matching labels.
		$pick = function ( array $map ) use ( $slugs ) {
			foreach ( $map as $slug => $label ) {
				if ( isset( $slugs[ $slug ] ) ) {
					return $label;
				}
			}
			return null;
		};
		$collect = function ( array $map ) use ( $slugs ) {
			$out = array();
			foreach ( $map as $slug => $label ) {
				if ( isset( $slugs[ $slug ] ) ) {
					$out[ $label ] = true;
				}
			}
			return array_keys( $out );
		};

		$theme        = wp_get_theme();
		$theme_slug   = $theme ? strtolower( (string) $theme->get_stylesheet() ) : '';
		$page_builder = $pick( array(
			'elementor'                   => 'elementor',
			'beaver-builder-lite-version' => 'beaver',
			'beaver-builder'              => 'beaver',
			'js_composer'                 => 'wpbakery',
			'oxygen'                      => 'oxygen',
			'brizy'                       => 'brizy',
		) );
		// Divi / Bricks / Avada ship as THEMES (with their builders) — detect via the active theme.
		if ( ! $page_builder ) {
			if ( false !== strpos( $theme_slug, 'divi' ) ) {
				$page_builder = 'divi';
			} elseif ( false !== strpos( $theme_slug, 'bricks' ) ) {
				$page_builder = 'bricks';
			} elseif ( false !== strpos( $theme_slug, 'avada' ) || false !== strpos( $theme_slug, 'fusion' ) ) {
				$page_builder = 'fusion';
			}
		}

		$caps = array(
			'woocommerce'       => class_exists( 'WooCommerce' ) || isset( $slugs['woocommerce'] ),
			'wooExtensions'     => $collect( array(
				'woocommerce-subscriptions'   => 'subscriptions',
				'woocommerce-bookings'        => 'bookings',
				'woocommerce-memberships'     => 'memberships',
				'woocommerce-product-bundles' => 'bundles',
			) ),
			'multicurrency'     => (bool) $pick( array(
				'woocommerce-multilingual'             => 1,
				'woo-multi-currency'                   => 1,
				'aelia-currencyswitcher'               => 1,
				'woocommerce-aelia-currencyswitcher'   => 1,
				'currency-switcher-woocommerce'        => 1,
			) ),
			'forms'             => $collect( array(
				'contact-form-7' => 'cf7',
				'wpforms-lite'   => 'wpforms',
				'wpforms'        => 'wpforms',
				'gravityforms'   => 'gravityforms',
				'fluentform'     => 'fluentform',
				'ninja-forms'    => 'ninjaforms',
				'formidable'     => 'formidable',
			) ),
			'pageBuilder'       => $page_builder,
			'i18n'              => $pick( array(
				'sitepress-multilingual-cms'  => 'wpml',
				'polylang'                    => 'polylang',
				'polylang-pro'                => 'polylang',
				'translatepress-multilingual' => 'translatepress',
			) ),
			'caching'           => $pick( array(
				'wp-rocket'          => 'wp-rocket',
				'w3-total-cache'     => 'w3tc',
				'litespeed-cache'    => 'litespeed',
				'wp-super-cache'     => 'wp-super-cache',
				'wp-fastest-cache'   => 'wp-fastest-cache',
				'sg-cachepress'      => 'siteground',
			) ),
			'security'          => $pick( array(
				'wordfence'                             => 'wordfence',
				'sucuri-scanner'                        => 'sucuri',
				'better-wp-security'                    => 'solid',
				'all-in-one-wp-security-and-firewall'   => 'aiowps',
			) ),
			'emailMarketing'    => $collect( array(
				'mailpoet'                   => 'mailpoet',
				'mailchimp-for-woocommerce'  => 'mailchimp',
				'klaviyo'                    => 'klaviyo',
				'woocommerce-klaviyo'        => 'klaviyo',
				'omnisend-connect'           => 'omnisend',
				'omnisend'                   => 'omnisend',
			) ),
			'membership'        => $collect( array(
				'sfwd-lms'                 => 'learndash',
				'lifterlms'                => 'lifterlms',
				'memberpress'              => 'memberpress',
				'paid-memberships-pro'     => 'pmpro',
				'tutor'                    => 'tutor',
				'restrict-content-pro'     => 'rcp',
			) ),
			'maintenancePlugin' => $pick( array(
				'seedprod'                              => 'seedprod',
				'coming-soon'                           => 'seedprod',
				'wp-maintenance-mode'                   => 'wp-maintenance-mode',
				'under-construction-page'               => 'under-construction',
				'minimal-coming-soon-maintenance-mode'  => 'coming-soon',
			) ),
			'seo'               => $pick( array(
				'wordpress-seo'        => 'yoast',
				'seo-by-rank-math'     => 'rankmath',
				'all-in-one-seo-pack'  => 'aioseo',
			) ),
			'theme'             => array(
				'slug' => $theme ? $theme->get_stylesheet() : null,
				'name' => $theme ? $theme->get( 'Name' ) : null,
			),
		);

		// Compact payload: drop empty arrays / nulls (keep the booleans — false is informative).
		foreach ( $caps as $k => $v ) {
			if ( null === $v || ( is_array( $v ) && empty( $v ) ) ) {
				unset( $caps[ $k ] );
			}
		}
		return $caps;
	}

	/** Resolve the store's shop/cart/checkout/account page URLs + one product-category archive URL. */
	private function store_page_urls(): array {
		$page = function ( string $slug ) {
			if ( ! function_exists( 'wc_get_page_id' ) ) {
				return null;
			}
			$id = wc_get_page_id( $slug );
			return $id > 0 ? get_permalink( $id ) : null;
		};
		$category = null;
		$terms = get_terms( array( 'taxonomy' => 'product_cat', 'hide_empty' => true, 'number' => 1, 'orderby' => 'count', 'order' => 'DESC' ) );
		if ( ! is_wp_error( $terms ) && ! empty( $terms ) ) {
			$link = get_term_link( $terms[0] );
			$category = is_wp_error( $link ) ? null : $link;
		}
		return array(
			'shop'     => $page( 'shop' ) ?: null,
			'cart'     => $page( 'cart' ) ?: null,
			'checkout' => $page( 'checkout' ) ?: null,
			'account'  => $page( 'myaccount' ) ?: null,
			'category' => $category,
		);
	}

	public function register_settings_page(): void {
		// Top-level "Relvato" menu (not buried under Settings) with two items: Dashboard + Settings.
		$this->admin_pages[] = add_menu_page( 'Relvato', 'Relvato', 'manage_options', 'relvato', array( $this, 'render_dashboard_page' ), 'dashicons-shield-alt', 58 );
		// The first submenu shares the parent slug — relabel it "Dashboard".
		$this->admin_pages[] = add_submenu_page( 'relvato', __( 'Relvato Dashboard', 'relvato' ), __( 'Dashboard', 'relvato' ), 'manage_options', 'relvato', array( $this, 'render_dashboard_page' ) );
		$this->admin_pages[] = add_submenu_page( 'relvato', __( 'Relvato Settings', 'relvato' ), __( 'Settings', 'relvato' ), 'manage_options', 'relvato-settings', array( $this, 'render_settings_page' ) );
		$this->admin_pages[] = add_submenu_page( 'relvato', __( 'Relvato MCP connector', 'relvato' ), __( 'MCP connector', 'relvato' ), 'manage_options', 'relvato-mcp', array( $this, 'render_mcp_page' ) );
		// 1.77.0: the CSS properties our own markup needs, for wp_kses() on these pages only (see allowed_html()).
		foreach ( array_unique( array_filter( $this->admin_pages ) ) as $hook ) {
			add_action( 'load-' . $hook, array( $this, 'scope_kses_styles' ) );
		}
	}

	/** On the Relvato pages only: let wp_kses() keep the inline style properties the plugin's own markup uses. */
	public function scope_kses_styles(): void {
		add_filter( 'safe_style_css', array( __CLASS__, 'kses_style_properties' ) );
	}

	/**
	 * WordPress 6.5's safe list lacks a few the dashboard prints (7.1 still lacks `inset`): charts colour their marks
	 * with fill / stroke / opacity, and toggled rows use display. Only added while a Relvato page renders.
	 *
	 * @param string[] $props Allowed CSS properties.
	 * @return string[]
	 */
	public static function kses_style_properties( $props ): array {
		return array_values( array_unique( array_merge( (array) $props, array( 'display', 'fill', 'stroke', 'opacity', 'inset' ) ) ) );
	}

	/**
	 * The Relvato pages' stylesheet and script (assets/admin.css, assets/admin.js), on those pages only. Before
	 * 1.47.0 both were printed inline on each page.
	 */
	public function enqueue_admin_assets( $hook_suffix ): void {
		if ( ! in_array( $hook_suffix, $this->admin_pages, true ) ) {
			return;
		}
		wp_enqueue_style( 'relvato-admin', plugins_url( 'assets/admin.css', __FILE__ ), array(), RELVATO_VERSION );
		wp_enqueue_script( 'relvato-admin', plugins_url( 'assets/admin.js', __FILE__ ), array(), RELVATO_VERSION, array( 'in_footer' => true ) );
		// The script's own words, translated here (admin.js falls back to the English).
		$text = array(
			'on'          => __( 'On', 'relvato' ),
			'off'         => __( 'Off', 'relvato' ),
			'unsavedOne'  => __( '1 unsaved change', 'relvato' ),
			/* translators: %d: number of unsaved changes (2 or more). */
			'unsavedMany' => __( '%d unsaved changes', 'relvato' ),
			'copied'      => __( 'Copied ✓', 'relvato' ),
			'copy'        => __( 'Copy', 'relvato' ),
		);
		wp_add_inline_script( 'relvato-admin', 'window.relvatoAdminText = ' . wp_json_encode( $text ) . ';', 'before' );
	}

	/**
	 * Tell Relvato this plugin is connected, OUTBOUND. Many hosts block Relvato's inbound REST probe
	 * (plain permalinks, a security plugin, a catch-all 404), so the plugin reaching US is the reliable
	 * proof it's live. Throttled by a transient; cleared on save so a fresh/re-connect confirms at once.
	 */
	public function maybe_send_hello(): void {
		// 1.68.0: not on admin-ajax.php (admin_init fires there too, for front-end calls) — this call waits for an answer.
		if ( ! $this->is_configured() || get_transient( 'relvato_hello_sent' ) || wp_doing_ajax() ) {
			return;
		}
		// Held 15 minutes while it's sent (no stampede, and a slow Relvato costs one request per 15 minutes, not per 5),
		// 6 hours once Relvato has it.
		set_transient( 'relvato_hello_sent', 1, 15 * MINUTE_IN_SECONDS );
		if ( $this->send_hello() ) {
			set_transient( 'relvato_hello_sent', 1, 6 * HOUR_IN_SECONDS );
		}
		if ( ! wp_next_scheduled( 'relvato_rest_self_check' ) ) {
			wp_schedule_single_event( time() + 10, 'relvato_rest_self_check' );
		}
	}

	private function send_hello(): bool {
		if ( ! $this->is_configured() ) {
			return false;
		}
		$body = wp_json_encode( array( 'plugin_ver' => RELVATO_VERSION, 'capabilities' => $this->detect_capabilities(), 'field_vitals' => $this->field_vitals_enabled() ? 1 : 0, 'blog_public' => (int) get_option( 'blog_public', 1 ), 'rest_gate' => get_option( 'relvato_rest_gate', null ), 'features' => $this->opt_in_features() ) );
		$sig  = 'sha256=' . hash_hmac( 'sha256', $body, (string) $this->get_option( 'signing_secret' ) );
		$res = wp_remote_post( trailingslashit( (string) $this->get_option( 'endpoint' ) ) . 'api/plugin/hello', array(
			'timeout' => 8,
			'headers' => array(
				'Content-Type'        => 'application/json',
				'X-Relvato-Signature' => $sig,
				'X-Relvato-Site'      => (string) $this->get_option( 'site_id' ),
			),
			'body'    => $body,
		) );
		$code = is_wp_error( $res ) ? 0 : (int) wp_remote_retrieve_response_code( $res );
		return $code >= 200 && $code < 300;
	}

	/**
	 * 1.35.0: can Relvato's route be reached from inside the server? When Relvato's requests get no answer from the
	 * plugin, "Plugin not responding" alone sends the owner hunting. Asked from here, the answer splits it:
	 *  - the route answers → WordPress is fine, something in front of the site (a firewall, a CDN) blocks Relvato;
	 *  - WordPress refuses it → a plugin limits the REST API to signed-in visitors (debloat and security plugins
	 *    do — SlimPress, Disable REST API, Perfmatters…), and we name it, so the owner knows where to allow relvato/v1.
	 * Run by WP-Cron, never on a page load; the result rides along with the next hello (or goes at once, when it
	 * changed). Read-only: one request to our own route with a token that expires in a minute.
	 */
	public function rest_self_check() {
		$payload = base64_encode( (string) wp_json_encode( array( 'exp' => time() + 60, 's' => 'api' ) ) );
		$token   = $payload . '.' . hash_hmac( 'sha256', $payload, (string) $this->get_option( 'signing_secret' ) );
		$res     = wp_remote_get(
			add_query_arg( '_cb', time(), rest_url( 'relvato/v1/store-info' ) ),
			array(
				'timeout'   => 8,
				'headers'   => array( 'X-Relvato-Verify' => $token ),
				'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
			)
		);
		$out = array( 'at' => time(), 'status' => 0, 'ok' => false, 'code' => '', 'message' => '', 'blocked_by' => array() );
		if ( is_wp_error( $res ) ) {
			$out['code'] = 'loopback_failed'; // the server can't reach itself (common on some hosts): no verdict
			return $out;
		}
		$out['status'] = (int) wp_remote_retrieve_response_code( $res );
		$body          = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		$out['ok']     = is_array( $body ) && ! empty( $body['plugin_version'] );
		if ( $out['ok'] ) {
			return $out;
		}
		if ( is_array( $body ) && isset( $body['code'] ) ) {
			$out['code']    = substr( (string) $body['code'], 0, 80 );
			$out['message'] = substr( wp_strip_all_tags( isset( $body['message'] ) ? (string) $body['message'] : '' ), 0, 200 );
		} else {
			$out['code'] = 'not_json'; // an HTML page: a firewall or cache answered, not WordPress
		}
		$out['blocked_by'] = $this->rest_blockers();
		return $out;
	}

	/**
	 * Which plugin or theme refuses Relvato's route to a signed-out request: each callback on the hooks that can
	 * refuse a REST request is asked, as WordPress would ask it, about /relvato/v1/store-info with nobody signed
	 * in. Hooking a filter isn't blame (WooCommerce hooks rest_authentication_errors for its own API keys); only a
	 * callback that actually answers with an error is named. WordPress's own callbacks and ours are skipped.
	 */
	private function rest_blockers() {
		global $wp_filter;
		$route   = '/relvato/v1/store-info';
		$mine    = 'plugin:' . dirname( plugin_basename( __FILE__ ) );
		$found   = array();
		$user    = get_current_user_id();
		$uri     = isset( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- kept only to put it back unchanged after the check below
		$request = class_exists( 'WP_REST_Request' ) ? new WP_REST_Request( 'GET', $route ) : null;
		$server  = null;
		wp_set_current_user( 0 );
		// An allowlisting plugin reads the route from the URL; let it see ours, not wp-cron.php.
		$_SERVER['REQUEST_URI'] = (string) wp_parse_url( rest_url( ltrim( $route, '/' ) ), PHP_URL_PATH );
		foreach ( array( 'rest_authentication_errors', 'rest_pre_dispatch', 'rest_endpoints' ) as $hook ) {
			if ( empty( $wp_filter[ $hook ] ) || ! is_object( $wp_filter[ $hook ] ) || empty( $wp_filter[ $hook ]->callbacks ) ) {
				continue;
			}
			foreach ( $wp_filter[ $hook ]->callbacks as $callbacks ) {
				foreach ( (array) $callbacks as $cb ) {
					$fn     = isset( $cb['function'] ) ? $cb['function'] : null;
					$source = $this->callback_source( $fn );
					if ( 'unknown' === $source || 'core' === $source || $mine === $source || ! is_callable( $fn ) ) {
						continue;
					}
					try {
						if ( 'rest_endpoints' === $hook ) {
							$r      = call_user_func( $fn, array( $route => array() ) );
							$blocks = is_array( $r ) && ! isset( $r[ $route ] );
						} elseif ( 'rest_pre_dispatch' === $hook ) {
							if ( null === $server && function_exists( 'rest_get_server' ) ) {
								$server = rest_get_server();
							}
							$args   = array_slice( array( null, $server, $request ), 0, max( 1, isset( $cb['accepted_args'] ) ? (int) $cb['accepted_args'] : 1 ) );
							$r      = call_user_func_array( $fn, $args );
							$blocks = is_wp_error( $r );
						} else {
							$r      = call_user_func( $fn, null );
							$blocks = is_wp_error( $r );
						}
					} catch ( Throwable $e ) {
						$blocks = false;
					}
					if ( $blocks ) {
						$found[] = array( 'hook' => $hook, 'source' => $source, 'name' => $this->source_name( $source ), 'code' => is_wp_error( $r ) ? substr( (string) $r->get_error_code(), 0, 80 ) : '' );
					}
				}
			}
		}
		wp_set_current_user( $user );
		if ( null === $uri ) {
			unset( $_SERVER['REQUEST_URI'] );
		} else {
			$_SERVER['REQUEST_URI'] = $uri;
		}
		return array_slice( $found, 0, 5 );
	}

	/** The name a plugin or theme shows in wp-admin, for "plugin:<folder>" / "theme:<folder>"; '' when unknown. */
	private function source_name( $source ) {
		list( $kind, $folder ) = array_pad( explode( ':', (string) $source, 2 ), 2, '' );
		if ( 'plugin' === $kind ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( (array) get_plugins() as $file => $data ) {
				if ( strtok( (string) $file, '/' ) === $folder ) {
					return substr( (string) $data['Name'], 0, 80 );
				}
			}
		}
		if ( 'theme' === $kind && function_exists( 'wp_get_theme' ) ) {
			$theme = wp_get_theme( $folder );
			return $theme->exists() ? substr( (string) $theme->get( 'Name' ), 0, 80 ) : '';
		}
		return '';
	}

	/** WP-Cron: refresh the self-check; tell Relvato at once when the answer changed. */
	public function run_rest_self_check(): void {
		if ( ! $this->is_configured() ) {
			return;
		}
		$now  = $this->rest_self_check();
		$prev = get_option( 'relvato_rest_gate' );
		update_option( 'relvato_rest_gate', $now, false );
		$same = is_array( $prev ) && ( $prev['ok'] ?? null ) === $now['ok'] && ( $prev['code'] ?? null ) === $now['code'] && ( $prev['blocked_by'] ?? null ) == $now['blocked_by']; // phpcs:ignore Universal.Operators.StrictComparisons
		if ( ! $same ) {
			$this->send_hello();
		}
	}

	/** The site's overview from Relvato (same health the app shows), HMAC-signed + cached ~5 min. */
	private function fetch_overview() {
		if ( ! $this->is_configured() ) {
			return null;
		}
		$cached = get_transient( 'relvato_overview' );
		if ( false !== $cached ) {
			return is_array( $cached ) ? $cached : null; // 'err' string = cached negative result
		}
		$body = wp_json_encode( array( 'ts' => time() ) );
		$sig  = 'sha256=' . hash_hmac( 'sha256', $body, (string) $this->get_option( 'signing_secret' ) );
		$res  = wp_remote_post( trailingslashit( (string) $this->get_option( 'endpoint' ) ) . 'api/plugin/overview', array(
			'timeout' => 12,
			'headers' => array(
				'Content-Type'        => 'application/json',
				'X-Relvato-Signature' => $sig,
				'X-Relvato-Site'      => (string) $this->get_option( 'site_id' ),
			),
			'body'    => $body,
		) );
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			set_transient( 'relvato_overview', 'err', 2 * MINUTE_IN_SECONDS );
			return null;
		}
		$data = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $data ) || empty( $data['ok'] ) ) {
			set_transient( 'relvato_overview', 'err', 2 * MINUTE_IN_SECONDS );
			return null;
		}
		// 1.73.0: while runs are queued or running the overview changes by the minute — keep it 20 seconds, not 5 minutes,
		// so the dashboard doesn't lag behind the app (the status poll also drops it as runs land).
		set_transient( 'relvato_overview', $data, self::queue_count( $data['queue'] ?? null ) > 0 ? 20 : 5 * MINUTE_IN_SECONDS );
		return $data;
	}

	/** Queued + running runs in a payload's `queue` (app 1.73.0+), 0 when absent. */
	private static function queue_count( $queue ): int {
		return is_array( $queue ) ? max( 0, (int) ( $queue['queued'] ?? 0 ) ) + max( 0, (int) ( $queue['running'] ?? 0 ) ) : 0;
	}

	/**
	 * The header's queue line (1.73.0): "· 27 in the queue · about 18 min left", or hidden when nothing is waiting. The
	 * status poll (admin.js) rewrites it from the same template while runs go.
	 */
	private static function queue_line( $queue ): string {
		$n = self::queue_count( $queue );
		$m = is_array( $queue ) ? max( 1, (int) ( $queue['minutes'] ?? 1 ) ) : 1;
		/* translators: %1$s: runs waiting or in progress, %2$s: minutes until they're all done. */
		$tpl = __( '%1$s in the queue · about %2$s min left', 'relvato' );
		return '<span class="rv-queue" role="status" data-rv-queue data-tpl="' . esc_attr( $tpl ) . '"' . ( $n ? '' : ' hidden' ) . '> · '
			. '<span data-rv-queue-text>' . ( $n ? esc_html( sprintf( $tpl, number_format_i18n( $n ), number_format_i18n( $m ) ) ) : '' ) . '</span></span>';
	}

	/** The site's checks for the Journeys tab (schedule, latest run, what can be added) — signed, cached a minute. */
	private function fetch_checks( bool $fresh = false ) {
		if ( ! $this->is_configured() ) {
			return null;
		}
		if ( ! $fresh ) {
			$cached = get_transient( 'relvato_checks' );
			if ( false !== $cached ) {
				return is_array( $cached ) ? $cached : null; // 'err' string = cached negative result
			}
		}
		$data = $this->signed_post( 'api/plugin/checks', array( 'ts' => time() ), 12 );
		if ( ! is_array( $data ) || 200 !== (int) ( $data['status'] ?? 0 ) || ! isset( $data['checks'] ) || ! is_array( $data['checks'] ) ) {
			set_transient( 'relvato_checks', 'err', MINUTE_IN_SECONDS );
			return null;
		}
		set_transient( 'relvato_checks', $data, MINUTE_IN_SECONDS );
		return $data;
	}

	/**
	 * POST a JSON body to Relvato, signed with this site's secret (the scheme hello / overview use). The decoded reply
	 * with its HTTP code as 'status', or null when Relvato couldn't be reached.
	 */
	private function signed_post( string $path, array $body, int $timeout = 12 ) {
		$json = (string) wp_json_encode( $body );
		$sig  = 'sha256=' . hash_hmac( 'sha256', $json, (string) $this->get_option( 'signing_secret' ) );
		$res  = wp_remote_post( trailingslashit( (string) $this->get_option( 'endpoint' ) ) . $path, array(
			'timeout' => $timeout,
			'headers' => array(
				'Content-Type'        => 'application/json',
				'X-Relvato-Signature' => $sig,
				'X-Relvato-Site'      => (string) $this->get_option( 'site_id' ),
			),
			'body'    => $json,
		) );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$data           = json_decode( wp_remote_retrieve_body( $res ), true );
		$data           = is_array( $data ) ? $data : array();
		$data['status'] = (int) wp_remote_retrieve_response_code( $res );
		return $data;
	}

	/* ============================ AI abilities (WordPress Abilities API) ============================ */

	/**
	 * GET relvato/v1/abilities (1.43.0): every ability registered on this site (WordPress 6.9+ Abilities API), for the
	 * exposure scan (core site-abilities.ts): which plugin registered it, what it says it does (read-only, destructive),
	 * whether core's REST API and the MCP Adapter expose it, and whether a visitor who isn't signed in may run it. That
	 * last one is asked the way core asks it for an anonymous REST call: the ability's own permission callback, as a
	 * logged-out user. Nothing is executed.
	 */
	public function rest_abilities( $request ) {
		if ( ! function_exists( 'wp_get_abilities' ) ) {
			return new WP_REST_Response( array( 'available' => false ), 200 );
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		// A plugin's name by its main file, and by its folder (most register abilities from a file inside it).
		$plugin_names = array();
		foreach ( get_plugins() as $file => $p ) {
			$plugin_names[ $file ] = (string) ( $p['Name'] ?? '' );
			$folder = false === strpos( $file, '/' ) ? preg_replace( '/\.php$/', '', $file ) : dirname( $file );
			if ( ! isset( $plugin_names[ $folder ] ) ) {
				$plugin_names[ $folder ] = (string) ( $p['Name'] ?? '' );
			}
		}
		$dirs = array(
			'plugin'    => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : '',
			'mu-plugin' => defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '',
			'theme'     => function_exists( 'get_theme_root' ) ? get_theme_root() : '',
			'core'      => ABSPATH . WPINC,
		);
		$all = (array) wp_get_abilities();
		// The MCP Adapter offers abilities to AI assistants only while its default server runs, and that server registers
		// mcp-adapter/discover-abilities. Its classes alone prove nothing: WooCommerce bundles them and starts the adapter
		// only when its own MCP feature is switched on.
		$mcp = null;
		foreach ( $all as $a ) {
			if ( is_object( $a ) && method_exists( $a, 'get_name' ) && 'mcp-adapter/discover-abilities' === $a->get_name() ) {
				$mcp = defined( 'WP_MCP_VERSION' ) ? (string) WP_MCP_VERSION : 'bundled';
				break;
			}
		}
		$was = get_current_user_id();
		$out  = array();
		wp_set_current_user( 0 ); // the question is what a visitor who isn't signed in may run
		foreach ( array_slice( $all, 0, 400 ) as $a ) {
			if ( ! is_object( $a ) || ! method_exists( $a, 'get_name' ) ) {
				continue;
			}
			$meta   = (array) $a->get_meta();
			$ann    = (array) ( $meta['annotations'] ?? array() );
			$public = ! empty( $meta['public'] );
			$anyone = false;
			try {
				// Another plugin's permission check, asked with no input: some (WooCommerce 11.4's product-term abilities)
				// read their input without checking it and raise a warning, which a site showing errors prints into this
				// answer. The warning is theirs; the answer must stay JSON.
				$anyone = true === @$a->check_permissions( $a->normalize_input( null ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			} catch ( \Throwable $e ) {
				$anyone = false;
			}
			$source = self::ability_source_of_file( self::ability_code_file( $a ), $dirs );
			if ( 'plugin' === $source['type'] ) {
				$source['name'] = $plugin_names[ (string) $source['file'] ] ?? $plugin_names[ (string) $source['slug'] ] ?? null;
			} elseif ( 'theme' === $source['type'] && function_exists( 'wp_get_theme' ) ) {
				$source['name'] = (string) wp_get_theme( $source['slug'] )->get( 'Name' );
			}
			$out[] = array(
				'name'        => (string) $a->get_name(),
				'label'       => (string) $a->get_label(),
				'category'    => (string) $a->get_category(),
				'readonly'    => isset( $ann['readonly'] ) ? (bool) $ann['readonly'] : null,
				'destructive' => isset( $ann['destructive'] ) ? (bool) $ann['destructive'] : null,
				'rest'        => (bool) $a->get_meta_item( 'show_in_rest', false ),
				// The MCP Adapter (0.6+) lists meta.public abilities unless meta.mcp.public says otherwise.
				'mcp'         => null !== $mcp && ( isset( $meta['mcp']['public'] ) ? (bool) $meta['mcp']['public'] : $public ),
				'anyone'      => $anyone,
				'source'      => array( 'type' => $source['type'], 'slug' => $source['slug'], 'name' => $source['name'] ),
			);
		}
		wp_set_current_user( $was );
		return new WP_REST_Response( array( 'available' => true, 'mcp_adapter' => $mcp, 'total' => count( $all ), 'abilities' => $out ), 200 );
	}

	/** The file holding an ability's code: its execute callback's, else its own class's when it subclasses WP_Ability. */
	private static function ability_code_file( $ability ): string {
		try {
			$cb = null;
			if ( property_exists( $ability, 'execute_callback' ) ) {
				$prop = new ReflectionProperty( $ability, 'execute_callback' );
				if ( PHP_VERSION_ID < 80100 ) {
					$prop->setAccessible( true ); // a no-op (and deprecated) from PHP 8.1
				}
				$cb = $prop->getValue( $ability );
			}
			if ( $cb instanceof Closure || ( is_string( $cb ) && false === strpos( $cb, '::' ) && function_exists( $cb ) ) ) {
				return (string) ( new ReflectionFunction( $cb ) )->getFileName();
			}
			if ( is_array( $cb ) && 2 === count( $cb ) ) {
				return (string) ( new ReflectionMethod( $cb[0], $cb[1] ) )->getFileName();
			}
			if ( is_string( $cb ) && false !== strpos( $cb, '::' ) ) {
				return (string) ( new ReflectionMethod( $cb ) )->getFileName();
			}
			if ( is_object( $cb ) && method_exists( $cb, '__invoke' ) ) {
				return (string) ( new ReflectionMethod( $cb, '__invoke' ) )->getFileName();
			}
			if ( 'WP_Ability' !== get_class( $ability ) ) {
				return (string) ( new ReflectionClass( $ability ) )->getFileName();
			}
		} catch ( \Throwable $e ) {
			return '';
		}
		return '';
	}

	/**
	 * Which plugin, must-use plugin, theme or core a code file belongs to, from the folders it sits in: the plugin's
	 * folder (or a single-file plugin's name), the theme's folder; `file` is the path inside that folder. Pure.
	 */
	public static function ability_source_of_file( string $file, array $dirs ): array {
		$norm = static function ( $p ) {
			return rtrim( str_replace( '\\', '/', (string) $p ), '/' );
		};
		$file = $norm( $file );
		if ( '' !== $file ) {
			foreach ( array( 'mu-plugin', 'plugin', 'theme', 'core' ) as $type ) {
				$dir = $norm( $dirs[ $type ] ?? '' );
				if ( '' === $dir || 0 !== strpos( $file, $dir . '/' ) ) {
					continue;
				}
				if ( 'core' === $type ) {
					return array( 'type' => 'core', 'slug' => null, 'name' => 'WordPress', 'file' => null );
				}
				$rel   = substr( $file, strlen( $dir ) + 1 );
				$first = explode( '/', $rel )[0];
				return array( 'type' => $type, 'slug' => preg_replace( '/\.php$/', '', $first ), 'name' => null, 'file' => $rel );
			}
		}
		return array( 'type' => 'unknown', 'slug' => null, 'name' => null, 'file' => null );
	}

	/**
	 * Whether this site's AI assistants may use Relvato (Settings → "Let AI assistants on this site use Relvato").
	 * Default ON (unlike the four opt-ins, see OPT_INS): only an explicit save with the box unchecked (stored '') turns it off.
	 */
	private function ai_abilities_enabled(): bool {
		return '' !== (string) $this->get_option( 'ai_abilities', '1' );
	}

	/** The abilities are registered only on WordPress 6.9+, while the site is connected and the setting is on. */
	private function abilities_available(): bool {
		return function_exists( 'wp_register_ability' ) && function_exists( 'wp_register_ability_category' ) && $this->is_configured() && $this->ai_abilities_enabled();
	}

	/** wp_abilities_api_categories_init: the "Relvato" category the abilities below belong to (it must exist first). */
	public function register_ability_category(): void {
		if ( ! $this->abilities_available() ) {
			return;
		}
		wp_register_ability_category( 'relvato', array(
			'label'       => 'Relvato',
			'description' => __( 'Website monitoring by Relvato: the site\'s health, its monitors, fix briefs and on-demand runs.', 'relvato' ),
		) );
	}

	/** wp_abilities_api_init: Relvato's abilities, so AI assistants (through the MCP Adapter, or REST) can use them. */
	public function register_abilities(): void {
		if ( ! $this->abilities_available() ) {
			return;
		}
		foreach ( self::ability_definitions() as $name => $def ) {
			$def['execute_callback']    = array( $this, 'execute_ability_' . str_replace( '-', '_', substr( $name, strlen( 'relvato/' ) ) ) );
			$def['permission_callback'] = array( $this, 'can_use_abilities' );
			wp_register_ability( $name, $def );
		}
	}

	/** Administrators only: the same people who see Relvato's dashboard in WordPress. */
	public function can_use_abilities(): bool {
		return current_user_can( 'manage_options' );
	}

	/**
	 * What Relvato offers an AI assistant on this site. All of them read from or ask Relvato over the plugin's signed
	 * connection; none changes the site or a monitor's settings. relvato/run-monitors starts runs, so it isn't read-only,
	 * but it destroys nothing: Relvato applies its own plan, quota and rate limits, and logs who asked. Pure.
	 */
	public static function ability_definitions(): array {
		$monitor_id = array(
			'type'        => 'string',
			'description' => 'A monitor\'s id, from relvato/list-monitors.',
			'pattern'     => '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
		);
		$read_only  = array( 'readonly' => true, 'destructive' => false, 'idempotent' => true );
		// Every ability takes an optional object: core rejects any input (even {}) for an ability without an input
		// schema, and fills in `default` when there's none.
		$no_input   = array( 'type' => 'object', 'properties' => array(), 'additionalProperties' => false, 'default' => array() );
		$meta       = static function ( array $annotations ) {
			// public: the MCP Adapter's default server lists it (and REST from WordPress 7.1); show_in_rest for 6.9 and 7.0.
			return array( 'public' => true, 'show_in_rest' => true, 'annotations' => $annotations );
		};
		return array(
			'relvato/get-site-status'  => array(
				'label'         => __( 'Get the site\'s Relvato status', 'relvato' ),
				'description'   => __( 'This site\'s health as Relvato sees it: how many monitors are passing and failing, the overall pass rate, each monitor\'s latest result, and the most recent runs. Read-only.', 'relvato' ),
				'category'      => 'relvato',
				'input_schema'  => $no_input,
				'output_schema' => array(
					'type'       => 'object',
					'properties' => array(
						'site'       => array( 'type' => 'object' ),
						'summary'    => array( 'type' => 'object' ),
						'monitors'   => array( 'type' => 'array' ),
						'recentRuns' => array( 'type' => 'array' ),
						'dashboard'  => array( 'type' => 'string' ),
					),
				),
				'meta'          => $meta( $read_only ),
			),
			'relvato/list-monitors'    => array(
				'label'         => __( 'List Relvato monitors', 'relvato' ),
				'description'   => __( 'The monitors Relvato runs on this site: id, name, group, whether it is on, its schedule, and its latest run with a link. Optionally only the ones with an issue, or one group. Read-only.', 'relvato' ),
				'category'      => 'relvato',
				'input_schema'  => array(
					'type'                 => 'object',
					'properties'           => array(
						'only_failing' => array( 'type' => 'boolean', 'description' => 'Only monitors whose latest run found an issue.' ),
						'group'        => array( 'type' => 'string', 'description' => 'Only one group, by its id (as returned in groups).' ),
					),
					'additionalProperties' => false,
					'default'              => array(),
				),
				'output_schema' => array(
					'type'       => 'object',
					'properties' => array(
						'plan'       => array( 'type' => 'object' ),
						'runBlocked' => array( 'type' => array( 'string', 'null' ) ),
						'groups'     => array( 'type' => 'array' ),
						'monitors'   => array( 'type' => 'array' ),
					),
				),
				'meta'          => $meta( $read_only ),
			),
			'relvato/get-fix-brief'    => array(
				'label'         => __( 'Get a fix brief from Relvato', 'relvato' ),
				'description'   => __( 'A ready-to-use brief for fixing what a monitor found: the failing steps, the errors, what changed and where. Give a run id or a monitor id; with neither, the latest run with an open issue. Read-only.', 'relvato' ),
				'category'      => 'relvato',
				'input_schema'  => array(
					'type'                 => 'object',
					'properties'           => array(
						'run_id'     => array_merge( $monitor_id, array( 'description' => 'A run\'s id (latestRun.runId in relvato/list-monitors).' ) ),
						'monitor_id' => $monitor_id,
					),
					'additionalProperties' => false,
					'default'              => array(),
				),
				'output_schema' => array(
					'type'       => 'object',
					'properties' => array(
						'hasIssue' => array( 'type' => 'boolean' ),
						'runId'    => array( 'type' => 'string' ),
						'runUrl'   => array( 'type' => 'string' ),
						'monitor'  => array( 'type' => array( 'string', 'null' ) ),
						'prompt'   => array( 'type' => 'string' ),
						'note'     => array( 'type' => 'string' ),
					),
				),
				'meta'          => $meta( $read_only ),
			),
			'relvato/run-monitors'     => array(
				'label'         => __( 'Run Relvato monitors now', 'relvato' ),
				'description'   => __( 'Start this site\'s monitors now, or one monitor by id, to confirm a fix or a change. Runs count toward the plan\'s monthly runs; results arrive in a minute or two (relvato/list-monitors). Changes no setting.', 'relvato' ),
				'category'      => 'relvato',
				'input_schema'  => array(
					'type'                 => 'object',
					'properties'           => array(
						'monitor_id' => array_merge( $monitor_id, array( 'description' => 'Run only this monitor (its id from relvato/list-monitors). Leave out to run all of the site\'s monitors.' ) ),
					),
					'additionalProperties' => false,
					'default'              => array(),
				),
				'output_schema' => array(
					'type'       => 'object',
					'properties' => array(
						'started' => array( 'type' => 'boolean' ),
						'message' => array( 'type' => 'string' ),
					),
				),
				'meta'          => $meta( array( 'readonly' => false, 'destructive' => false, 'idempotent' => false ) ),
			),
		);
	}

	/** relvato/get-site-status — the overview the plugin's Dashboard shows, in the app's words. */
	public function execute_ability_get_site_status( $input = null ) {
		$o = $this->fetch_overview();
		if ( ! is_array( $o ) ) {
			return new WP_Error( 'relvato_unreachable', 'Couldn\'t reach Relvato — try again in a moment.' );
		}
		$s = (array) ( $o['summary'] ?? array() );
		return array(
			'site'       => array(
				'name'   => (string) ( $o['site']['name'] ?? '' ),
				'url'    => (string) ( $o['site']['url'] ?? '' ),
				'paused' => ! empty( $o['site']['disabled'] ),
			),
			'summary'    => array(
				'monitors'      => (int) ( $s['journeys'] ?? 0 ),
				'passing'       => (int) ( $s['healthy'] ?? 0 ),
				'failing'       => (int) ( $s['failing'] ?? 0 ),
				'passRate'      => isset( $s['passRate'] ) ? (int) $s['passRate'] : null,
				'lastCheckedAt' => $s['lastCheckedAt'] ?? null,
			),
			'monitors'   => array_map( static function ( $j ) {
				return array(
					'name'      => (string) ( $j['name'] ?? '' ),
					'status'    => (string) ( $j['status'] ?? '' ),
					'lastRunAt' => $j['lastRunAt'] ?? null,
					'passRate'  => isset( $j['passRate'] ) ? (int) $j['passRate'] : null,
				);
			}, array_values( array_filter( (array) ( $o['journeys'] ?? array() ), 'is_array' ) ) ),
			'recentRuns' => array_map( static function ( $r ) {
				return array( 'monitor' => (string) ( $r['journey'] ?? '' ), 'status' => (string) ( $r['status'] ?? '' ), 'at' => $r['at'] ?? null );
			}, array_values( array_filter( (array) ( $o['recentRuns'] ?? array() ), 'is_array' ) ) ),
			'dashboard'  => admin_url( 'admin.php?page=relvato' ),
		);
	}

	/** relvato/list-monitors — the Journeys tab's list, filtered when asked. */
	public function execute_ability_list_monitors( $input = null ) {
		$input = is_array( $input ) ? $input : array();
		$data  = $this->fetch_checks();
		if ( ! is_array( $data ) ) {
			return new WP_Error( 'relvato_unreachable', 'Couldn\'t reach Relvato — try again in a moment.' );
		}
		// Over REST a read-only ability is a GET, and core passes query strings through unsanitized: "false" is a string.
		return self::monitors_view( $data, filter_var( $input['only_failing'] ?? false, FILTER_VALIDATE_BOOLEAN ), sanitize_key( (string) ( $input['group'] ?? '' ) ) );
	}

	/** The checks payload as relvato/list-monitors returns it. Pure. */
	public static function monitors_view( array $data, bool $only_failing, string $group ): array {
		$out = array();
		foreach ( (array) ( $data['checks'] ?? array() ) as $c ) {
			if ( ! is_array( $c ) || ( $only_failing && 'bad' !== ( $c['status']['tone'] ?? '' ) ) || ( '' !== $group && $group !== ( $c['group'] ?? '' ) ) ) {
				continue;
			}
			$latest = is_array( $c['latest'] ?? null ) ? $c['latest'] : null;
			$out[]  = array(
				'id'        => (string) ( $c['id'] ?? '' ),
				'name'      => (string) ( $c['name'] ?? '' ),
				'group'     => (string) ( $c['group'] ?? '' ),
				'enabled'   => ! empty( $c['enabled'] ),
				'schedule'  => (string) ( $c['schedule']['label'] ?? '' ),
				'status'    => (string) ( $c['status']['label'] ?? '' ),
				'hasIssue'  => 'bad' === ( $c['status']['tone'] ?? '' ),
				'running'   => ! empty( $c['busy'] ),
				'latestRun' => $latest ? array( 'runId' => (string) ( $latest['runId'] ?? '' ), 'at' => $latest['at'] ?? null, 'url' => (string) ( $latest['href'] ?? '' ) ) : null,
				'url'       => (string) ( $c['href'] ?? '' ),
			);
		}
		$plan = (array) ( $data['plan'] ?? array() );
		return array(
			'plan'       => array( 'name' => (string) ( $plan['name'] ?? '' ), 'runsUsed' => (int) ( $plan['runsUsed'] ?? 0 ), 'runsQuota' => isset( $plan['runsQuota'] ) ? (int) $plan['runsQuota'] : null ),
			'runBlocked' => isset( $data['runBlocked'] ) ? (string) $data['runBlocked'] : null,
			'groups'     => array_values( array_filter( (array) ( $data['groups'] ?? array() ), 'is_array' ) ),
			'monitors'   => $out,
		);
	}

	/** relvato/get-fix-brief — the fix prompt the app and the MCP give for a run. */
	public function execute_ability_get_fix_brief( $input = null ) {
		$input = is_array( $input ) ? $input : array();
		$body  = array( 'ts' => time() );
		if ( ! empty( $input['run_id'] ) ) {
			$body['runId'] = strtolower( (string) $input['run_id'] );
		} elseif ( ! empty( $input['monitor_id'] ) ) {
			$body['checkId'] = strtolower( (string) $input['monitor_id'] );
		}
		$res = $this->signed_post( 'api/plugin/fix-prompt', $body, 20 );
		if ( null === $res ) {
			return new WP_Error( 'relvato_unreachable', 'Couldn\'t reach Relvato — try again in a moment.' );
		}
		if ( 200 !== (int) $res['status'] || empty( $res['ok'] ) ) {
			return new WP_Error( 'relvato_refused', (string) ( $res['error'] ?? 'Relvato couldn\'t give a fix brief for that.' ) );
		}
		$out = array( 'hasIssue' => ! empty( $res['hasIssue'] ) );
		foreach ( array( 'runId', 'runUrl', 'monitor', 'prompt', 'note' ) as $k ) {
			if ( array_key_exists( $k, $res ) ) {
				$out[ $k ] = null === $res[ $k ] ? null : (string) $res[ $k ];
			}
		}
		return $out;
	}

	/** relvato/run-monitors — the Journeys tab's Run, as the signed action Relvato checks and logs (with this user). */
	public function execute_ability_run_monitors( $input = null ) {
		$input = is_array( $input ) ? $input : array();
		$id    = (string) ( $input['monitor_id'] ?? '' );
		$post  = '' !== $id ? array( 'op' => 'run_check', 'check_id' => $id ) : array( 'op' => 'run_site' );
		$body  = self::check_action_body( $post, (string) wp_get_current_user()->user_login, time(), bin2hex( random_bytes( 16 ) ) );
		if ( null === $body ) {
			return new WP_Error( 'relvato_bad_monitor', 'That isn\'t a monitor id — use relvato/list-monitors.' );
		}
		$res = $this->signed_post( 'api/plugin/action', $body, 20 );
		delete_transient( 'relvato_overview' );
		delete_transient( 'relvato_checks' );
		if ( null === $res ) {
			return new WP_Error( 'relvato_unreachable', 'Couldn\'t reach Relvato — try again in a moment.' );
		}
		if ( 200 !== (int) $res['status'] || empty( $res['ok'] ) ) {
			return new WP_Error( 'relvato_refused', (string) ( $res['error'] ?? 'Relvato refused that run.' ) );
		}
		return array( 'started' => true, 'message' => (string) ( $res['message'] ?? 'Started.' ) );
	}

	/**
	 * The request body for one Journeys-tab action, from the submitted form: Relvato checks the signature, that the
	 * timestamp is fresh and the nonce unused, then applies its own rules (plan, quota, and that a Security check isn't
	 * weakened from WordPress). Null when the form isn't a complete request. Pure.
	 */
	public static function check_action_body( array $post, string $wp_user, int $ts, string $nonce ): ?array {
		$op = isset( $post['op'] ) ? sanitize_key( (string) $post['op'] ) : '';
		if ( ! in_array( $op, array( 'run_site', 'run_group', 'run_check', 'set_enabled', 'set_schedule', 'save_checks', 'add_checks', 'pause_group', 'resume_group', 'start_goals', 'finish_setup' ), true ) ) {
			return null;
		}
		$body = array( 'ts' => $ts, 'nonce' => $nonce, 'wpUser' => $wp_user, 'action' => $op );
		if ( in_array( $op, array( 'run_check', 'set_enabled', 'set_schedule' ), true ) ) {
			$id = isset( $post['check_id'] ) ? (string) $post['check_id'] : '';
			if ( ! preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $id ) ) {
				return null;
			}
			$body['checkId'] = strtolower( $id );
		}
		if ( in_array( $op, array( 'run_group', 'pause_group', 'resume_group' ), true ) ) {
			$body['group'] = sanitize_key( (string) ( $post['group'] ?? '' ) );
		}
		if ( 'pause_group' === $op ) {
			// 1.51.0: how long — an hour, a day, or until resumed. Relvato decides; Security can't be paused from here.
			$duration = sanitize_key( (string) ( $post['duration'] ?? '' ) );
			if ( ! in_array( $duration, array( '1h', '24h', 'until' ), true ) ) {
				return null;
			}
			$body['duration'] = $duration;
		}
		if ( 'set_enabled' === $op ) {
			$body['enabled'] = '1' === (string) ( $post['enabled'] ?? '' );
		}
		if ( 'set_schedule' === $op ) {
			$body['schedule'] = sanitize_key( (string) ( $post['schedule'] ?? '' ) );
		}
		if ( 'save_checks' === $op ) {
			// The Journeys tab's one Save: only what differs from what the page showed. A Security check's switch
			// arrives locked (its state can't be changed here), so it's never sent.
			$changes = array();
			foreach ( (array) ( $post['ids'] ?? array() ) as $raw ) {
				$raw = (string) $raw;
				if ( ! preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $raw ) ) {
					continue;
				}
				$c     = array( 'checkId' => strtolower( $raw ) );
				$cur_s = sanitize_key( (string) ( $post['cur_schedule'][ $raw ] ?? '' ) );
				$new_s = isset( $post['schedule'][ $raw ] ) ? sanitize_key( (string) $post['schedule'][ $raw ] ) : $cur_s;
				if ( '' !== $new_s && $new_s !== $cur_s ) {
					$c['schedule'] = $new_s;
				}
				if ( empty( $post['locked'][ $raw ] ) ) {
					$cur_e = '1' === (string) ( $post['cur_enabled'][ $raw ] ?? '' );
					$new_e = ! empty( $post['enabled'][ $raw ] );
					if ( $new_e !== $cur_e ) {
						$c['enabled'] = $new_e;
					}
				}
				if ( count( $c ) > 1 ) {
					$changes[] = $c;
				}
			}
			$body['changes'] = array_slice( $changes, 0, 100 );
		}
		if ( 'start_goals' === $op ) {
			// 1.59.0, the onboarding's "Turn on N monitors and run them now": the goals and when they run. Relvato rebuilds the
			// plan from the goals and re-checks the schedule against the plan; the time zone is WordPress's (set by the caller).
			$goals = array_values( array_unique( array_filter( array_map( static function ( $g ) { return sanitize_key( (string) $g ); }, (array) ( $post['goals'] ?? array() ) ) ) ) );
			if ( ! $goals ) {
				return null;
			}
			$body['goals'] = array_slice( $goals, 0, 12 );
			$when          = array( 'schedule' => sanitize_key( (string) ( $post['schedule'] ?? 'off' ) ) );
			$at            = (string) ( $post['at'] ?? '' );
			if ( preg_match( '/^\d{1,2}:\d{2}$/', $at ) ) {
				$when['at'] = $at;
			}
			if ( isset( $post['dow'] ) && preg_match( '/^[0-6]$/', (string) $post['dow'] ) ) {
				$when['dow'] = (int) $post['dow'];
			}
			$tz = (string) ( $post['tz'] ?? '' );
			if ( '' !== $tz && preg_match( '#^[A-Za-z0-9_+\-/]{1,64}$#', $tz ) ) {
				$when['tz'] = $tz;
			}
			$when['events'] = array_values( array_intersect( array_map( static function ( $e ) { return sanitize_key( (string) $e ); }, (array) ( $post['events'] ?? array() ) ), array( 'core', 'theme', 'plugin', 'woocommerce' ) ) );
			$body['when']   = $when;
		}
		if ( 'add_checks' === $op ) {
			$keys = array_values( array_filter( array_map( static function ( $k ) { return sanitize_key( (string) $k ); }, (array) ( $post['keys'] ?? array() ) ) ) );
			if ( ! $keys ) {
				return null;
			}
			$body['keys'] = array_slice( $keys, 0, 30 );
		}
		return $body;
	}

	/**
	 * Relvato → Dashboard → Journeys: run a check, turn one on or off, change its schedule, add checks. Admins only,
	 * nonce-checked; the change itself is Relvato's to make (see check_action_body). The outcome is shown on the page
	 * the admin lands back on.
	 */
	public function handle_check_action(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to change Relvato monitors.', 'relvato' ), 403 );
		}
		check_admin_referer( 'relvato_check' );
		$post = array(); // the fields check_action_body reads, sanitized (it validates each against what it expects)
		foreach ( array( 'op', 'check_id', 'group', 'enabled', 'schedule', 'ids', 'cur_schedule', 'cur_enabled', 'locked', 'keys', 'duration', 'goals', 'at', 'dow', 'events', 'back' ) as $field ) {
			if ( isset( $_POST[ $field ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() above
				$post[ $field ] = map_deep( wp_unslash( $_POST[ $field ] ), 'sanitize_text_field' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() above
			}
		}
		// The onboarding's times are in WordPress's time zone (never taken from the form).
		$post['tz'] = self::iana_timezone( function_exists( 'wp_timezone_string' ) ? wp_timezone_string() : 'UTC' );
		// 1.74.0: the switches ticked on step 2 go on first, and Relvato hears about them before it queues the first runs
		// — otherwise those runs would still see them off and skip. Only the ones step 2 can offer.
		if ( 'start_goals' === ( $post['op'] ?? '' ) && isset( $_POST['optins'] ) && $this->is_configured() ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() above
			$ticked = array_intersect( array_map( 'sanitize_key', (array) wp_unslash( $_POST['optins'] ) ), array_keys( self::OPT_IN_MONITORS ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() above
			if ( $ticked ) {
				$opts = get_option( 'relvato_settings', array() );
				update_option( 'relvato_settings', self::with_setup_optins( is_array( $opts ) ? $opts : array(), $ticked ) );
				$this->send_hello();
			}
		}
		$done       = false;
		$body = $this->is_configured() ? self::check_action_body( $post, (string) wp_get_current_user()->user_login, time(), bin2hex( random_bytes( 16 ) ) ) : null;
		if ( ! $this->is_configured() ) {
			$this->flash( false, __( 'Connect this site to Relvato first — Relvato → Settings.', 'relvato' ) );
		} elseif ( null === $body ) {
			$this->flash( false, __( "That request wasn't complete — try again.", 'relvato' ) );
		} elseif ( 'save_checks' === $body['action'] && empty( $body['changes'] ) ) {
			$this->flash( true, __( 'Nothing to save — no changes.', 'relvato' ) );
		} else {
			$res = $this->signed_post( 'api/plugin/action', $body, 20 );
			if ( null === $res ) {
				$this->flash( false, __( "Couldn't reach Relvato — try again in a moment.", 'relvato' ) );
			} elseif ( 200 === (int) $res['status'] && ! empty( $res['ok'] ) ) {
				// Some of a batch may be refused (a plan limit); the message says which — shown as an error then.
				$this->flash( empty( $res['failed'] ), (string) ( $res['message'] ?? __( 'Done.', 'relvato' ) ) );
				$done = true;
			} else {
				$this->flash( false, (string) ( $res['error'] ?? __( 'Relvato refused that change.', 'relvato' ) ) );
			}
			delete_transient( 'relvato_overview' );
			delete_transient( 'relvato_checks' );
		}
		$anchor = ! empty( $body['checkId'] ) ? '#rv-j-' . $body['checkId'] : '';
		$op     = $body['action'] ?? sanitize_key( (string) ( $post['op'] ?? '' ) );
		if ( 'start_goals' === $op ) {
			// Monitors on → the dashboard, watching the first runs; refused → back to step 2 with the goals kept.
			$back = $done ? admin_url( 'admin.php?page=relvato' ) : add_query_arg( array( 'page' => 'relvato', 'rv_step' => 'when', 'rv_goals' => (array) ( $body['goals'] ?? array() ) ), admin_url( 'admin.php' ) );
			wp_safe_redirect( $back );
			exit;
		}
		// Back where the form was: a group's own page (its Run button) or the Monitors tab.
		$back = sanitize_key( (string) ( $post['back'] ?? '' ) );
		$tab  = '' !== $back && array_key_exists( $back, self::group_names() ) ? $back : 'journeys';
		wp_safe_redirect( admin_url( 'admin.php?page=relvato&rtab=' . $tab ) . ( 'journeys' === $tab ? $anchor : '' ) );
		exit;
	}

	/** While checks run, the Journeys tab asks every few seconds which are still busy (a fresh, signed read). */
	public function ajax_checks_status(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		check_ajax_referer( 'relvato_checks_status' );
		$data = $this->fetch_checks( true );
		if ( ! is_array( $data ) ) {
			wp_send_json_error( null, 502 );
		}
		$busy = array();
		foreach ( (array) $data['checks'] as $c ) {
			if ( is_array( $c ) && ! empty( $c['id'] ) ) {
				$busy[ (string) $c['id'] ] = ! empty( $c['busy'] );
			}
		}
		// 1.73.0: dropped on every poll, not only once all runs are done — the page reloads as each one lands, and it
		// used to show the overview cached before the batch for up to 5 minutes.
		delete_transient( 'relvato_overview' );
		$queue = is_array( $data['queue'] ?? null ) ? $data['queue'] : null;
		wp_send_json_success(
			array(
				'busy'  => $busy,
				'queue' => array(
					'count'   => self::queue_count( $queue ),
					'minutes' => is_array( $queue ) ? max( 0, (int) ( $queue['minutes'] ?? 0 ) ) : 0,
				),
			)
		);
	}

	/** One-shot message for the admin who made a change, shown on the next page load. */
	private function flash( bool $ok, string $msg ): void {
		set_transient( 'relvato_flash_' . get_current_user_id(), array( 'ok' => $ok, 'msg' => $msg ), 2 * MINUTE_IN_SECONDS );
	}

	private function take_flash(): ?array {
		$key = 'relvato_flash_' . get_current_user_id();
		$f   = get_transient( $key );
		if ( false === $f ) {
			return null;
		}
		delete_transient( $key );
		return is_array( $f ) ? $f : null;
	}

	/** The flash message, styled like the app's save feedback (Saved ✓ / the error). */
	private function render_flash(): void {
		$f = $this->take_flash();
		if ( ! $f ) {
			return;
		}
		$ok = ! empty( $f['ok'] );
		echo '<div class="rv-flash ' . ( $ok ? 'rv-flash-ok' : 'rv-flash-err' ) . '" role="' . ( $ok ? 'status' : 'alert' ) . '">' . ( $ok ? '&#10003; ' : '' ) . esc_html( (string) ( $f['msg'] ?? '' ) ) . '</div>';
	}

	/**
	 * 1.51.0: pause a monitoring group for an hour, a day or until resumed — Relvato switches off its monitors that are
	 * on and switches exactly those back on when it resumes — or resume it. Security can't be paused from WordPress
	 * (that would switch the hack-catching monitors off); it can be resumed. Escaped HTML.
	 */
	public function group_pause_controls( string $gid, string $gname, ?array $paused, int $on, string $blocked ): string {
		if ( null !== $paused ) {
			$until = (string) ( $paused['until'] ?? '' );
			$ts    = '' !== $until ? strtotime( $until ) : false;
			$label = false !== $ts && $ts
				/* translators: %s: date and time the group resumes, in the site's timezone. */
				? sprintf( __( 'Paused until %s', 'relvato' ), wp_date( 'j M, H:i', $ts ) )
				: __( 'Paused until you resume it', 'relvato' );
			/* translators: %s: monitoring group name, e.g. Security. */
			$resume = '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Resuming&hellip;', 'relvato' ) . '" aria-label="' . esc_attr( sprintf( __( 'Resume %s', 'relvato' ), $gname ) ) . '">' . esc_html__( 'Resume', 'relvato' ) . '</button>';
			return '<span class="rv-pill rv-warn">' . esc_html( $label ) . '</span>' . $this->action_form( 'resume_group', array( 'group' => $gid ), $resume );
		}
		/* translators: %s: monitoring group name, e.g. Security. */
		$aria = esc_attr( sprintf( __( 'Pause %s', 'relvato' ), $gname ) );
		$why  = 'security' === $gid
			? __( 'Security monitors can only be paused in the Relvato app.', 'relvato' )
			: ( '' !== $blocked ? $blocked : ( 0 === $on ? __( 'No monitor in this group is on, so there is nothing to pause.', 'relvato' ) : '' ) );
		if ( '' !== $why ) {
			return '<button type="button" class="rv-btn rv-btn-sm" disabled aria-label="' . $aria . '" title="' . esc_attr( $why ) . '">' . esc_html__( 'Pause', 'relvato' ) . '</button>';
		}
		$select = '<select name="duration" aria-label="' . esc_attr__( 'How long to pause', 'relvato' ) . '">'
			. '<option value="1h">' . esc_html__( '1 hour', 'relvato' ) . '</option>'
			. '<option value="24h">' . esc_html__( '24 hours', 'relvato' ) . '</option>'
			. '<option value="until">' . esc_html__( 'Until I resume', 'relvato' ) . '</option></select>';
		$button = '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Pausing&hellip;', 'relvato' ) . '" aria-label="' . $aria . '">' . esc_html__( 'Pause', 'relvato' ) . '</button>';
		return $this->action_form( 'pause_group', array( 'group' => $gid ), $select . $button );
	}

	/** A small form that posts one Journeys-tab action. `$button` is trusted markup built by the caller. */
	/**
	 * "Run <group>" on a group's own page (1.67.0) — the same run_group request as the Monitors tab's group bar, and it
	 * comes back to this group. Disabled (with why) when runs are blocked or none of the group's monitors is on; nothing
	 * when the checks list isn't loaded.
	 */
	private function group_run_button( string $gid, string $gname, $checks ): string {
		if ( ! is_array( $checks ) || ! is_array( $checks['checks'] ?? null ) ) {
			return '';
		}
		$on      = 0;
		foreach ( $checks['checks'] as $c ) {
			if ( is_array( $c ) && $gid === ( $c['group'] ?? '' ) && ! empty( $c['enabled'] ) ) {
				$on++;
			}
		}
		$blocked = is_string( $checks['runBlocked'] ?? null ) ? (string) $checks['runBlocked'] : '';
		/* translators: %s: monitoring group name, e.g. Security. */
		$label = sprintf( __( 'Run %s', 'relvato' ), $gname );
		if ( '' !== $blocked || 0 === $on ) {
			return '<button type="button" class="rv-btn rv-btn-sm" disabled title="' . esc_attr( '' !== $blocked ? $blocked : __( 'Turn a monitor in this group on first.', 'relvato' ) ) . '">&#9654; ' . esc_html( $label ) . '</button>';
		}
		return $this->action_form( 'run_group', array( 'group' => $gid, 'back' => $gid ), '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Queuing&hellip;', 'relvato' ) . '">&#9654; ' . esc_html( $label ) . '</button>' );
	}

	private function action_form( string $op, array $fields, string $button, string $class = '' ): string {
		$out = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( '' !== $class ? ' class="' . esc_attr( $class ) . '"' : '' ) . '>'
			. '<input type="hidden" name="action" value="relvato_check"><input type="hidden" name="op" value="' . esc_attr( $op ) . '">'
			. wp_nonce_field( 'relvato_check', '_wpnonce', true, false );
		foreach ( $fields as $k => $v ) {
			$out .= '<input type="hidden" name="' . esc_attr( (string) $k ) . '" value="' . esc_attr( (string) $v ) . '">';
		}
		return $out . $button . '</form>';
	}

	/* ============================ Relvato suggests: changes applied in WordPress (1.77.0) ============================ */

	/**
	 * The capability a suggestion needs (1.77.0). Fixes and settings: manage_options. Installing another version of a
	 * plugin (an update, a rollback): update_plugins. Switching a plugin off or on: activate_plugins.
	 */
	public static function suggestion_capability( string $kind, string $type ): string {
		if ( 'signout' === $kind || 'sign_out_everyone' === $type ) {
			return 'edit_users';
		}
		if ( 'update' === $kind || 'rollback_plugin' === $type ) {
			return 'update_plugins';
		}
		if ( 'deactivate' === $kind || 'activate_plugin' === $type || 'deactivate_plugin' === $type ) {
			return 'activate_plugins';
		}
		return 'manage_options';
	}

	/** The suggestion with this id in a checks payload, or null. */
	public static function find_suggestion( $checks, string $id ): ?array {
		foreach ( is_array( $checks ) ? (array) ( $checks['suggestions'] ?? array() ) : array() as $s ) {
			if ( is_array( $s ) && isset( $s['id'] ) && (string) $s['id'] === $id ) {
				return $s;
			}
		}
		return null;
	}

	/**
	 * The plugin action an update / deactivate / undo may make — only that kind, only on the suggestion's own plugin. The
	 * action itself comes from Relvato (safe_change_start, or the suggestion); this keeps it to what the administrator
	 * clicked. Null when it doesn't match.
	 */
	public static function matching_plugin_action( array $s, $action ): ?array {
		$kind = (string) ( $s['kind'] ?? '' );
		$slug = (string) ( $s['plugin']['slug'] ?? '' );
		$want = array(
			'update'     => array( 'update_plugin' ),
			'deactivate' => array( 'deactivate_plugin' ),
			'undo'       => array( 'rollback_plugin', 'activate_plugin' ),
		);
		if ( ! is_array( $action ) || ! isset( $want[ $kind ] ) || '' === $slug ) {
			return null;
		}
		$type = (string) ( $action['type'] ?? '' );
		return in_array( $type, $want[ $kind ], true ) && (string) ( $action['slug'] ?? '' ) === $slug ? $action : null;
	}

	/** Tell Relvato what an administrator just applied (signed, like every plugin action). The reply, or null. */
	private function report_applied( string $op, array $fields ) {
		if ( ! $this->is_configured() ) {
			return null;
		}
		$body = array_merge(
			array( 'ts' => time(), 'nonce' => bin2hex( random_bytes( 16 ) ), 'wpUser' => (string) wp_get_current_user()->user_login, 'action' => $op ),
			$fields
		);
		$res = $this->signed_post( 'api/plugin/action', $body, 20 );
		delete_transient( 'relvato_overview' );
		delete_transient( 'relvato_checks' );
		return $res;
	}

	/**
	 * "Apply" on a suggestion (1.77.0): the only way a Relvato fix reaches the site. An administrator clicks it here
	 * (nonce per suggestion, capability per kind); the action is read fresh from Relvato's signed suggestions, never from
	 * the form; the plugin makes the change itself and tells Relvato, which verifies it.
	 */
	public function admin_apply_suggestion(): void {
		$id = isset( $_POST['suggestion'] ) ? sanitize_text_field( wp_unslash( $_POST['suggestion'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified just below, per suggestion
		check_admin_referer( 'relvato_apply_' . $id );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to change this site.', 'relvato' ), 403 );
		}
		$back = admin_url( 'admin.php?page=relvato' ) . '#rv-suggests';
		$s    = $this->is_configured() ? self::find_suggestion( $this->fetch_checks( true ), $id ) : null;
		if ( ! $s ) {
			$this->flash( false, __( "That suggestion isn't open any more — the page shows what Relvato suggests now.", 'relvato' ) );
			wp_safe_redirect( $back );
			exit;
		}
		$kind = (string) ( $s['kind'] ?? '' );
		$type = is_array( $s['action'] ?? null ) ? (string) ( $s['action']['type'] ?? '' ) : '';
		if ( ! current_user_can( self::suggestion_capability( $kind, $type ) ) ) {
			wp_die( esc_html__( 'You are not allowed to make that change.', 'relvato' ), 403 );
		}
		// 1.78.0 "Sign everyone out": which application passwords to revoke, and whether customers sign out too. Checked
		// again against the site's own passwords in sign_out_everyone; never trusted further.
		$choices = array(
			'revoke'   => isset( $_POST['revoke'] ) && is_array( $_POST['revoke'] ) ? array_map( 'sanitize_text_field', wp_unslash( $_POST['revoke'] ) ) : array(),
			'everyone' => ! empty( $_POST['everyone'] ),
		);
		$this->flash_result( $this->apply_suggestion( $s, $choices ) );
		wp_safe_redirect( $back );
		exit;
	}

	/**
	 * Apply one suggestion and report it: [ ok, message ]. Fixes and settings go straight through apply_local_fix; a
	 * plugin update / deactivation is first started in Relvato (every gate it has: plan, one change at a time, holds),
	 * then made here, then reported so Relvato verifies it; an undo closes the change it belongs to.
	 */
	private function apply_suggestion( array $s, array $choices = array() ): array {
		$id   = (string) $s['id'];
		$kind = (string) ( $s['kind'] ?? '' );
		$fail = static function ( array $res ): string {
			return (string) ( $res['error'] ?? __( 'WordPress refused the change.', 'relvato' ) );
		};
		// 1.80.3: a rollback whose database changed since the page loaded (the update's migration ran in between): report
		// nothing — an undo reported as failed would become "revert failed" and hide the plan — and show the plan instead.
		$blocked = $this->schema_blocks_rollback( $s['action'] ?? null );
		if ( null !== $blocked ) {
			return array( false, $blocked );
		}
		if ( 'signout' === $kind ) {
			$res = $this->sign_out_everyone( (array) ( $choices['revoke'] ?? array() ), ! empty( $choices['everyone'] ) );
			$ok  = empty( $res['error'] );
			$rep = $this->report_applied( 'fix_applied', array( 'suggestion' => $id, 'ok' => $ok, 'error' => $ok ? '' : $fail( $res ), 'signout' => $ok ? $res : null ) );
			if ( ! $ok ) {
				return array( false, $fail( $res ) );
			}
			/* translators: 1: number of sessions ended, 2: number of application passwords revoked. */
			$done = sprintf( __( 'Signed out: %1$d sessions ended, %2$d application passwords revoked. Signing out doesn\'t change passwords: reset any that may be known to the attacker.', 'relvato' ), (int) $res['sessions'], (int) $res['appPasswords'] );
			return array( true, is_array( $rep ) && ! empty( $rep['message'] ) ? (string) $rep['message'] : $done );
		}
		if ( 'fix' === $kind || 'harden' === $kind ) {
			list( $code, $res ) = $this->apply_local_fix( $s['action'] ?? null );
			$ok  = 200 === $code && empty( $res['error'] );
			$rep = $this->report_applied( 'fix_applied', array( 'suggestion' => $id, 'ok' => $ok, 'error' => $ok ? '' : $fail( $res ), 'active' => $this->hardening_active() ) );
			return $ok
				? array( true, (string) ( $rep['message'] ?? __( 'Applied.', 'relvato' ) ) )
				: array( false, $fail( $res ) );
		}
		if ( 'update' === $kind || 'deactivate' === $kind ) {
			$start  = $this->report_applied( 'safe_change_start', array( 'suggestion' => $id ) );
			$change = is_array( $start ) ? (string) ( $start['changeId'] ?? '' ) : '';
			$action = is_array( $start ) ? self::matching_plugin_action( $s, $start['action'] ?? null ) : null;
			if ( ! is_array( $start ) || 200 !== (int) ( $start['status'] ?? 0 ) || '' === $change || ! $action ) {
				return array( false, is_array( $start ) && ! empty( $start['error'] ) ? (string) $start['error'] : __( "Couldn't reach Relvato, so nothing was changed — try again in a moment.", 'relvato' ) );
			}
			list( $code, $res ) = $this->apply_local_fix( $action );
			$ok  = 200 === $code && empty( $res['error'] );
			$rep = $this->report_applied( 'safe_change_applied', array( 'changeId' => $change, 'ok' => $ok, 'error' => $ok ? '' : $fail( $res ) ) );
			return $ok
				? array( true, (string) ( $rep['message'] ?? __( 'Done — Relvato is verifying the change.', 'relvato' ) ) )
				: array( false, $fail( $res ) );
		}
		if ( 'undo' === $kind ) {
			$action = self::matching_plugin_action( $s, $s['action'] ?? null );
			if ( ! $action || empty( $s['changeId'] ) ) {
				return array( false, __( "That undo doesn't match the change it's for.", 'relvato' ) );
			}
			list( $code, $res ) = $this->apply_local_fix( $action );
			$ok = 200 === $code && empty( $res['error'] );
			$this->report_applied( 'safe_change_undone', array( 'changeId' => (string) $s['changeId'], 'ok' => $ok, 'error' => $ok ? '' : $fail( $res ) ) );
			return $ok ? array( true, __( 'Undone.', 'relvato' ) ) : array( false, $fail( $res ) );
		}
		return array( false, __( 'Unknown suggestion.', 'relvato' ) );
	}

	private function flash_result( array $r ): void {
		$this->flash( (bool) $r[0], (string) $r[1] );
	}

	/**
	 * The changes only WordPress offers back (1.77.0): switch one Relvato hardening setting off, or undo the last fix that
	 * recorded what it changed. Same nonce + capability rules; Relvato is told so its view stays in step.
	 */
	public function admin_local_undo(): void {
		$what = isset( $_POST['undo'] ) ? sanitize_key( wp_unslash( $_POST['undo'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified just below
		check_admin_referer( 'relvato_local_undo_' . $what );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to change this site.', 'relvato' ), 403 );
		}
		if ( 'last_fix' === $what ) {
			list( , $res ) = $this->apply_local_fix( array( 'type' => 'undo_last' ) );
			$done          = ! empty( $res['undone'] );
			if ( $done ) {
				$this->report_applied( 'fix_applied', array( 'local' => array( 'type' => 'undo_last' ), 'ok' => true ) );
			}
			$this->flash( $done, $done ? __( 'Undone — the last fix Relvato suggested is reverted.', 'relvato' ) : __( 'Nothing to undo.', 'relvato' ) );
		} elseif ( array_key_exists( $what, self::HARDENING_ITEMS ) ) {
			list( $code, $res ) = $this->apply_local_fix( array( 'type' => 'unharden', 'items' => array( $what ) ) );
			$ok                 = 200 === $code && empty( $res['error'] );
			if ( $ok ) {
				$this->report_applied( 'fix_applied', array( 'local' => array( 'type' => 'unharden' ), 'ok' => true, 'active' => $this->hardening_active() ) );
			}
			/* translators: %s: a hardening setting, e.g. "Turn off XML-RPC". */
			$this->flash( $ok, $ok ? sprintf( __( 'Switched off: %s.', 'relvato' ), self::HARDENING_ITEMS[ $what ][0] ) : (string) ( $res['error'] ?? __( 'WordPress refused the change.', 'relvato' ) ) );
		} else {
			$this->flash( false, __( 'Unknown change.', 'relvato' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=relvato' ) . '#rv-suggests' );
		exit;
	}

	/** The quarantine's "Pause plugin and theme auto-updates" tick box (1.77.0) — set here, never by Relvato. */
	public function admin_quarantine_pause(): void {
		check_admin_referer( 'relvato_quarantine_pause' );
		if ( ! current_user_can( 'update_plugins' ) ) {
			wp_die( esc_html__( 'You are not allowed to change plugin updates.', 'relvato' ), 403 );
		}
		$paused = ! empty( $_POST['paused'] ) && $this->quarantine_active();
		update_option( 'relvato_quarantine_pause', $paused, false );
		$this->report_applied( 'quarantine_pause', array( 'paused' => $paused ) );
		$this->flash( true, $paused ? __( 'Plugin and theme auto-updates are paused until the quarantine ends.', 'relvato' ) : __( 'Plugin and theme auto-updates run normally again.', 'relvato' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=relvato&rtab=security' ) );
		exit;
	}

	/**
	 * "Relvato suggests" on the dashboard (1.77.0): every change Relvato would make, for an administrator to apply here —
	 * Relvato itself never changes the site. `rv_fix` (the app's "Apply in WordPress" link) only highlights one; opening
	 * the page applies nothing. Below: what Relvato's settings changed, each with its own Undo. Escaped HTML.
	 */
	private function render_suggestions( $checks ): string {
		$list   = is_array( $checks ) ? array_values( array_filter( (array) ( $checks['suggestions'] ?? array() ), 'is_array' ) ) : array();
		$focus  = isset( $_GET['rv_fix'] ) ? sanitize_text_field( wp_unslash( $_GET['rv_fix'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only: which suggestion to highlight
		$active = current_user_can( 'manage_options' ) ? $this->hardening_active() : array();
		$log    = get_option( 'relvato_fix_log', array() );
		// "Undo the last fix" reverts the newest entry that recorded what it changed (apply_local_fix undo_last) — offered
		// only when that entry is a fix, not a hardening setting (those have their own Switch off below).
		$undo = false;
		foreach ( array_reverse( is_array( $log ) ? $log : array() ) as $e ) {
			if ( is_array( $e ) && ! empty( $e['ok'] ) && empty( $e['undone'] ) && ! empty( $e['previous'] ) ) {
				$undo = ! in_array( (string) ( $e['type'] ?? '' ), array( 'harden', 'unharden' ), true );
				break;
			}
		}
		if ( ! $list && ! $active && ! $undo ) {
			return '';
		}
		$out = '<section class="rv-sugg" id="rv-suggests" aria-labelledby="rv-sugg-h"><div class="rv-bhead"><div>'
			. '<p class="rv-eyebrow">' . esc_html__( 'Relvato suggests', 'relvato' ) . '</p>'
			. '<h2 class="rv-headline" id="rv-sugg-h">' . esc_html__( 'Changes for you to apply', 'relvato' ) . '</h2></div></div>'
			. '<p class="rv-small">' . esc_html__( 'Relvato never applies these on its own: an administrator applies each one here, then Relvato re-runs its monitors to verify it.', 'relvato' ) . '</p>';
		foreach ( $list as $s ) {
			$id    = (string) ( $s['id'] ?? '' );
			$kind  = (string) ( $s['kind'] ?? '' );
			$type  = is_array( $s['action'] ?? null ) ? (string) ( $s['action']['type'] ?? '' ) : '';
			$can   = current_user_can( self::suggestion_capability( $kind, $type ) );
			$label = 'signout' === $kind ? __( 'Sign everyone out', 'relvato' ) : ( 'undo' === $kind ? __( 'Undo', 'relvato' ) : ( 'update' === $kind ? __( 'Update and verify', 'relvato' ) : ( 'deactivate' === $kind ? __( 'Deactivate and verify', 'relvato' ) : __( 'Apply', 'relvato' ) ) ) );
			$items = '';
			foreach ( (array) ( $s['items'] ?? array() ) as $it ) {
				$items .= is_array( $it ) ? '<li><b>' . esc_html( (string) ( $it['label'] ?? '' ) ) . '</b> &mdash; ' . esc_html( (string) ( $it['detail'] ?? '' ) ) . '</li>' : '';
			}
			$signout = 'signout' === $kind;
			$button  = $can
				? '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $signout ? ' class="rv-sg-signout"' : '' ) . '><input type="hidden" name="action" value="relvato_apply"><input type="hidden" name="suggestion" value="' . esc_attr( $id ) . '">'
					. wp_nonce_field( 'relvato_apply_' . $id, '_wpnonce', true, false )
					. ( $signout ? $this->signout_choices() : '' )
					. '<button type="submit" class="rv-btn rv-btn-sm rv-btn-primary" data-pending="' . esc_attr__( 'Applying&hellip;', 'relvato' ) . '">' . esc_html( $label ) . '</button></form>'
				: '<span class="rv-small">' . ( $signout ? esc_html__( 'An administrator who can edit users can apply this.', 'relvato' ) : esc_html__( 'An administrator who can manage plugins can apply this.', 'relvato' ) ) . '</span>';
			// 1.80.3: a rollback onto a database the update changed: the plan, never the button (rollback_refusal holds too).
			$plan = 'rollback_plugin' === $type ? $this->rollback_plan( (array) $s['action'] ) : null;
			if ( $plan ) {
				$s['title']      = $plan['title'];
				$s['reversible'] = '';
				$button          = '';
			}
			$out .= '<div class="rv-sg rv-sg-' . esc_attr( $kind ) . ( $id === $focus ? ' rv-sg-focus' : '' ) . '" id="' . esc_attr( 'rv-sg-' . substr( md5( $id ), 0, 10 ) ) . '">'
				. '<div class="rv-sg-tx"><b>' . esc_html( (string) ( $s['title'] ?? '' ) ) . '</b>'
				. ( ! empty( $s['monitor'] ) ? ' <span class="rv-small">&middot; ' . esc_html( (string) $s['monitor'] ) . '</span>' : '' )
				. '<span class="rv-small">' . esc_html( (string) ( $s['detail'] ?? '' ) ) . '</span>'
				. ( '' !== $items ? '<ul class="rv-sg-items">' . $items . '</ul>' : '' )
				. ( $plan ? $plan['html'] : '' )
				. '<span class="rv-small rv-muted">' . esc_html( (string) ( $s['reversible'] ?? '' ) ) . '</span>'
				. ( ! empty( $s['runUrl'] ) ? '<a class="rv-small" href="' . esc_url( (string) $s['runUrl'] ) . '" target="_blank" rel="noopener">' . esc_html__( 'View the run', 'relvato' ) . '&nbsp;&#8599;</a>' : '' )
				. '</div>' . $button . '</div>';
		}
		if ( $active || $undo ) {
			$out .= '<h3 class="rv-subhead">' . esc_html__( 'Applied from Relvato', 'relvato' ) . '</h3>';
			foreach ( $active as $item ) {
				if ( ! isset( self::HARDENING_ITEMS[ $item ] ) ) {
					continue;
				}
				$out .= '<div class="rv-sg rv-sg-on"><div class="rv-sg-tx"><b>' . esc_html( self::HARDENING_ITEMS[ $item ][0] ) . '</b><span class="rv-small">' . esc_html( self::HARDENING_ITEMS[ $item ][1] ) . '</span></div>'
					. $this->local_undo_form( $item, __( 'Switch off', 'relvato' ) ) . '</div>';
			}
			if ( $undo ) {
				$out .= '<div class="rv-sg rv-sg-on"><div class="rv-sg-tx"><b>' . esc_html__( 'The last fix', 'relvato' ) . '</b><span class="rv-small">' . esc_html__( 'Puts back the setting the last fix changed.', 'relvato' ) . '</span></div>'
					. $this->local_undo_form( 'last_fix', __( 'Undo', 'relvato' ) ) . '</div>';
			}
		}
		return $out . '</section>';
	}

	private function local_undo_form( string $what, string $label ): string {
		return '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="relvato_local_undo"><input type="hidden" name="undo" value="' . esc_attr( $what ) . '">'
			. wp_nonce_field( 'relvato_local_undo_' . $what, '_wpnonce', true, false )
			. '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Undoing&hellip;', 'relvato' ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * The Journeys tab (1.27.0): every check on the site, grouped like the app, each with its status, schedule and the
	 * controls to run it, turn it on or off and change how often it runs — plus the checks that can be added. The app
	 * stays the only place checks live: every button asks Relvato, which applies the same plan rules as the dashboard.
	 * A Security check can't be turned off or made to run less often from here (that's done in the app); its controls
	 * say so. Detailed setup (checkout depth, visual pages, custom checks) links to the check in the app.
	 */
	private function render_journeys_panel( $data, bool $selected ): void {
		$app = $this->app_site_url();
		echo '<section class="rv-panel" role="tabpanel" id="rv-panel-journeys" aria-labelledby="rv-tab-journeys" data-rv-status-nonce="' . esc_attr( wp_create_nonce( 'relvato_checks_status' ) ) . '"' . ( $selected ? '' : ' hidden' ) . '>';
		if ( ! is_array( $data ) ) {
			echo '<p class="rv-eyebrow">' . esc_html__( 'Monitors', 'relvato' ) . '</p><h2 class="rv-headline">' . esc_html__( 'Couldn&rsquo;t load your monitors', 'relvato' ) . '</h2>'
				. '<p class="rv-small">' . sprintf(
					/* translators: %1$s: opening link tag to the Relvato app, %2$s: closing link tag. */
					esc_html__( 'Relvato didn&rsquo;t answer just now &mdash; reload in a minute, or manage them in the %1$sRelvato app%2$s.', 'relvato' ),
					'<a href="' . esc_url( add_query_arg( 'tab', 'journeys', $app ) ) . '" target="_blank" rel="noopener">',
					'</a>'
				) . '</p></section>';
			return;
		}
		$checks  = array_values( array_filter( (array) ( $data['checks'] ?? array() ), 'is_array' ) );
		$groups  = array_values( array_filter( (array) ( $data['groups'] ?? array() ), 'is_array' ) );
		$addable = array_values( array_filter( (array) ( $data['addable'] ?? array() ), 'is_array' ) );
		$plans   = array_values( array_filter( (array) ( $data['plan']['schedules'] ?? array() ), 'is_array' ) );
		$blocked = is_string( $data['runBlocked'] ?? null ) ? (string) $data['runBlocked'] : '';
		$rank    = array( 'off' => 0, 'weekly' => 1, 'daily' => 2, '6h' => 3, 'hourly' => 4, 'fastest' => 5 );
		$lock    = __( 'Security monitors can only be turned off or run less often in the Relvato app.', 'relvato' );
		$pill    = array( 'good' => 'rv-ok', 'bad' => 'rv-bad', 'run' => 'rv-run', 'off' => 'rv-idle' );
		$n       = count( $checks );
		$run_all = $blocked
			? '<button type="button" class="rv-btn" disabled title="' . esc_attr( $blocked ) . '">&#9654; ' . esc_html__( 'Run all now', 'relvato' ) . '</button>'
			: '<button type="submit" class="rv-btn" data-pending="' . esc_attr__( 'Queuing&hellip;', 'relvato' ) . '">&#9654; ' . esc_html__( 'Run all now', 'relvato' ) . '</button>';
		?>
		<div class="rv-bhead">
			<div>
				<p class="rv-eyebrow"><?php esc_html_e( 'Monitors &middot; run and manage from WordPress', 'relvato' ); ?></p>
				<h2 class="rv-headline"><?php
				echo esc_html(
					0 === $n
						? __( 'No monitors on this site yet', 'relvato' )
						/* translators: %d: number of monitors on the site. */
						: sprintf( _n( '%d monitor on this site', '%d monitors on this site', $n, 'relvato' ), $n )
				);
				?></h2>
			</div>
			<div class="rv-jr-top">
				<?php if ( $n ) { echo wp_kses( $this->action_form( 'run_site', array(), $run_all ), self::allowed_html() ); } ?>
				<a class="rv-btn" href="<?php echo esc_url( add_query_arg( 'tab', 'journeys', $app ) ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
			</div>
		</div>
		<?php if ( $blocked ) : ?>
			<p class="rv-note rv-note-warn"><?php echo esc_html( $blocked ); ?></p>
		<?php endif; ?>

		<?php
		// "Add to <group>": the checks of that group not on the site yet — recommended first, then the ones the plan
		// includes; the rest are shown disabled with the plan they need.
		// "Create a custom check": always the first card in User flows' add list — a check for a page, form or flow of
		// the site's own, built in the Relvato app (it needs a recorder and a preview there). Once built, it shows up
		// in User flows to run and schedule like any other check.
		$custom      = is_array( $data['custom'] ?? null ) ? $data['custom'] : array();
		$custom_ok   = ! empty( $custom['allowed'] );
		$custom_card = '<a class="rv-add-it rv-add-custom" href="' . esc_url( (string) ( $custom['href'] ?? add_query_arg( 'tab', 'journeys', $app ) ) ) . '" target="_blank" rel="noopener">'
			. '<span class="rv-add-plus" aria-hidden="true">+</span>'
			. '<span><span class="rv-add-nm">' . esc_html__( 'Create a custom monitor', 'relvato' ) . '&nbsp;&#8599;</span>'
			. '<span class="rv-small">' . esc_html__( 'A page, form or flow of your own &mdash; a booking form, a members area. Built in the Relvato app.', 'relvato' ) . '</span>'
			/* translators: %s: the Relvato plan a feature needs, e.g. Pro. */
			. ( $custom_ok ? '' : '<span class="rv-small">' . esc_html( sprintf( __( 'On the %s plan and up', 'relvato' ), ucfirst( (string) ( $custom['minPlan'] ?? 'pro' ) ) ) ) . '</span>' )
			. '</span></a>';
		$add_form = function ( array $avail, string $gname, string $lead = '' ): string {
			usort( $avail, static function ( $a, $b ) {
				$o    = array( 'recommended' => 0, 'optional' => 1, 'needs-setup' => 2, 'not-monitorable' => 3 );
				$rank = static function ( $x ) use ( $o ) {
					$r = $x['recommendation'] ?? 'optional';
					return is_string( $r ) && isset( $o[ $r ] ) ? $o[ $r ] : 1;
				};
				return ( $rank( $a ) <=> $rank( $b ) ) ?: ( empty( $a['allowedOnPlan'] ) <=> empty( $b['allowedOnPlan'] ) );
			} );
			$items = '';
			foreach ( $avail as $a ) {
				$key    = (string) ( $a['key'] ?? '' );
				$ok     = ! empty( $a['allowedOnPlan'] );
				$reco   = 'recommended' === ( $a['recommendation'] ?? '' );
				$items .= '<label class="rv-add-it' . ( $ok ? '' : ' rv-dim' ) . '">'
					. '<input type="checkbox" name="keys[]" value="' . esc_attr( $key ) . '"' . disabled( ! $ok, true, false ) . '>'
					. '<span><span class="rv-add-nm">' . esc_html( (string) ( $a['label'] ?? $key ) ) . ( $reco ? ' <span class="rv-tag rv-tag-go">' . esc_html__( 'Recommended', 'relvato' ) . '</span>' : '' ) . '</span>'
					. '<span class="rv-small">' . esc_html( (string) ( $a['catches'] ?? '' ) ) . '</span>'
					/* translators: %s: the Relvato plan a monitor needs, e.g. Business. */
					. ( $ok ? '' : '<span class="rv-small">' . esc_html( sprintf( __( 'On the %s plan and up', 'relvato' ), ucfirst( (string) ( $a['minPlan'] ?? 'pro' ) ) ) ) . '</span>' )
					. ( ! empty( $a['note'] ) ? '<span class="rv-small">' . esc_html( (string) $a['note'] ) . '</span>' : '' )
					. '</span></label>';
			}
			$any_ok = (bool) array_filter( $avail, static function ( $a ) { return ! empty( $a['allowedOnPlan'] ); } );
			/* translators: %s: monitoring group name, e.g. Security. */
			return '<div class="rv-jr-add"><p class="rv-jr-addh">' . esc_html( sprintf( __( 'Add to %s', 'relvato' ), $gname ) ) . '</p>'
				. $this->action_form( 'add_checks', array(), '<div class="rv-add-list">' . $lead . $items . '</div>'
					. ( $any_ok ? '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Adding&hellip;', 'relvato' ) . '">+ ' . esc_html__( 'Add selected', 'relvato' ) . '</button>' : '' ), 'rv-add' )
				. '</div>';
		};
		?>
		<div class="rv-csg">
		<?php foreach ( $groups as $g ) :
			$gid   = (string) ( $g['id'] ?? '' );
			$gname = (string) ( $g['name'] ?? $gid );
			$mine  = array_values( array_filter( $checks, static function ( $c ) use ( $gid ) { return (string) ( $c['group'] ?? '' ) === $gid; } ) );
			$avail = array_values( array_filter( $addable, static function ( $a ) use ( $gid ) { return (string) ( $a['group'] ?? '' ) === $gid; } ) );
			$lead = 'flow' === $gid ? $custom_card : '';
			if ( ! $mine && ! $avail && '' === $lead ) {
				continue;
			}
			if ( ! $mine ) {
				// A group with nothing on the site yet: just what can be added to it.
				/* translators: %d: number of monitors that can be added to this group. */
				$this->cs_open( 'jr-' . $gid, $gname, __( 'Nothing watched here yet', 'relvato' ), 'off', $avail ? sprintf( __( '%d to add', 'relvato' ), count( $avail ) ) : '' );
				echo wp_kses( $add_form( $avail, $gname, $lead ), self::allowed_html() );
				$this->cs_close();
				continue;
			}
			$tones = array_map( static function ( $c ) { return (string) ( $c['status']['tone'] ?? 'off' ); }, $mine );
			$on    = count( array_filter( $mine, static function ( $c ) { return ! empty( $c['enabled'] ); } ) );
			// Worst first: an issue, then a run in progress; passing checks make the group good even if another hasn't run yet.
			$gtone = in_array( 'bad', $tones, true ) ? 'bad' : ( in_array( 'run', $tones, true ) ? 'run' : ( in_array( 'good', $tones, true ) ? 'good' : 'off' ) );
			$sum   = $on === count( $mine )
				? __( 'All on', 'relvato' )
				/* translators: %1$d: monitors switched on, %2$d: monitors switched off. */
				: sprintf( __( '%1$d on · %2$d off', 'relvato' ), $on, count( $mine ) - $on );
			if ( $avail ) {
				/* translators: %1$s: how many monitors are on and off (e.g. "All on"), %2$d: number of monitors that can be added. */
				$sum = sprintf( __( '%1$s · %2$d more to add', 'relvato' ), $sum, count( $avail ) );
			}
			/* translators: %d: number of monitors in this group. */
			$this->cs_open( 'jr-' . $gid, $gname, $sum, $gtone, sprintf( _n( '%d monitor', '%d monitors', count( $mine ), 'relvato' ), count( $mine ) ), true );
			/* translators: %s: monitoring group name, e.g. Security. */
			$run_label = sprintf( __( 'Run %s', 'relvato' ), (string) ( $g['name'] ?? '' ) );
			$run_group = $blocked || 0 === $on
				? '<button type="button" class="rv-btn rv-btn-sm" disabled title="' . esc_attr( $blocked ? $blocked : __( 'Turn a monitor in this group on first.', 'relvato' ) ) . '">&#9654; ' . esc_html( $run_label ) . '</button>'
				: '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Queuing&hellip;', 'relvato' ) . '">&#9654; ' . esc_html( $run_label ) . '</button>';
			?>
			<div class="rv-jr-bar"><?php echo wp_kses( $this->group_pause_controls( $gid, (string) ( $g['name'] ?? '' ), is_array( $g['paused'] ?? null ) ? $g['paused'] : null, $on, (string) $blocked ) . $this->action_form( 'run_group', array( 'group' => $gid ), $run_group ), self::allowed_html() ); ?></div>
			<?php if ( 'security' === $gid ) { echo wp_kses( $this->quarantine_card( $data['quarantine'] ?? null ), self::allowed_html() ); } ?>
			<div class="rv-jr">
			<?php foreach ( $mine as $c ) :
				$id    = (string) ( $c['id'] ?? '' );
				$name  = (string) ( $c['name'] ?? '' );
				$prot  = ! empty( $c['protected'] );
				$en    = ! empty( $c['enabled'] );
				$busy  = ! empty( $c['busy'] );
				$st    = is_array( $c['status'] ?? null ) ? $c['status'] : array();
				$tone  = $pill[ (string) ( $st['tone'] ?? 'off' ) ] ?? 'rv-idle';
				$sched = is_array( $c['schedule'] ?? null ) ? $c['schedule'] : array();
				$cur   = (string) ( $sched['schedule'] ?? 'off' );
				$last  = is_array( $c['latest'] ?? null ) ? $c['latest'] : null;
				$chg   = is_array( $c['lastChange'] ?? null ) ? $c['lastChange'] : null;
				// Schedule picker: the plan's frequencies; for a Security check, nothing less frequent than now.
				$opts = '';
				foreach ( $plans as $p ) {
					$v      = (string) ( $p['value'] ?? '' );
					$weaker = $prot && ( $rank[ $v ] ?? 0 ) < ( $rank[ $cur ] ?? 0 );
					$label  = (string) ( $p['label'] ?? $v );
					if ( empty( $p['allowed'] ) ) {
						/* translators: %s: a schedule the plan doesn't include, e.g. Hourly. */
						$label = sprintf( __( '%s — higher plan', 'relvato' ), $label );
					} elseif ( $weaker ) {
						/* translators: %s: a schedule that can only be chosen in the Relvato app, e.g. Weekly. */
						$label = sprintf( __( '%s — in the app', 'relvato' ), $label );
					}
					$opts  .= '<option value="' . esc_attr( $v ) . '"' . selected( $v, $cur, false ) . disabled( empty( $p['allowed'] ) || $weaker, true, false ) . '>' . esc_html( $label ) . '</option>';
				}
				// Schedule and on/off belong to the one form at the bottom (form="rv-jr-save"): change as many as you like,
				// then Save once. The current values travel along so only real changes are sent.
				$f          = ' form="rv-jr-save"';
				$sched_form = '<input type="hidden"' . $f . ' name="ids[]" value="' . esc_attr( $id ) . '">'
					. '<input type="hidden"' . $f . ' name="cur_schedule[' . esc_attr( $id ) . ']" value="' . esc_attr( $cur ) . '">'
					. '<input type="hidden"' . $f . ' name="cur_enabled[' . esc_attr( $id ) . ']" value="' . ( $en ? '1' : '0' ) . '">'
					/* translators: %s: monitor name. */
					. '<select' . $f . ' name="schedule[' . esc_attr( $id ) . ']" class="rv-sel" data-rv-cur="' . esc_attr( $cur ) . '" aria-label="' . esc_attr( sprintf( __( 'How often %s runs', 'relvato' ), $name ) ) . '">' . $opts . '</select>';
				$locked = $en && $prot;
				$toggle = '<label class="rv-switch"' . ( $locked ? ' title="' . esc_attr( $lock ) . '"' : '' ) . '>'
					/* translators: %s: monitor name (the label of its on/off switch). */
					. '<input type="checkbox"' . $f . ' name="enabled[' . esc_attr( $id ) . ']" value="1" data-rv-cur="' . ( $en ? '1' : '0' ) . '"' . checked( $en, true, false ) . disabled( $locked, true, false ) . ' aria-label="' . esc_attr( sprintf( __( '%s on', 'relvato' ), $name ) ) . '">'
					. '<span class="rv-switch-ui" aria-hidden="true"></span><span class="rv-switch-tx">' . ( $en ? esc_html__( 'On', 'relvato' ) : esc_html__( 'Off', 'relvato' ) ) . '</span></label>'
					. ( $locked ? '<input type="hidden"' . $f . ' name="locked[' . esc_attr( $id ) . ']" value="1">' : '' );
				$why_not = $busy ? __( 'Running — results in a few minutes.', 'relvato' ) : $blocked;
				/* translators: %s: monitor name. */
				$run_now = sprintf( __( 'Run %s now', 'relvato' ), $name );
				$run     = $why_not
					? '<button type="button" class="rv-iconbtn" disabled title="' . esc_attr( $why_not ) . '" aria-label="' . esc_attr( $run_now ) . '">' . ( $busy ? '<span class="rv-spin" aria-hidden="true"></span>' : '&#9654;' ) . '</button>'
					: $this->action_form( 'run_check', array( 'check_id' => $id ), '<button type="submit" class="rv-iconbtn" title="' . esc_attr__( 'Run now', 'relvato' ) . '" aria-label="' . esc_attr( $run_now ) . '" data-pending="&hellip;">&#9654;</button>', 'rv-jr-f' );
				?>
				<div class="rv-jr-row" id="rv-j-<?php echo esc_attr( $id ); ?>" data-rv-check="<?php echo esc_attr( $id ); ?>" data-busy="<?php echo $busy ? '1' : '0'; ?>">
					<div class="rv-jr-main">
						<div class="rv-jr-nm">
							<?php echo esc_html( $name ); ?>
							<?php if ( $prot ) : ?><span class="rv-tag" title="<?php echo esc_attr( $lock ); ?>">&#128274; <?php esc_html_e( 'Security', 'relvato' ); ?></span><?php endif; ?>
							<?php if ( ! $en ) : ?><span class="rv-tag"><?php esc_html_e( 'Off', 'relvato' ); ?></span><?php endif; ?>
							<?php if ( ! empty( $c['flaky'] ) ) : ?><span class="rv-tag" title="<?php esc_attr_e( "This monitor has been flapping, so its failures don't alert while it settles.", 'relvato' ); ?>"><?php esc_html_e( 'Flaky', 'relvato' ); ?></span><?php endif; ?>
						</div>
						<div class="rv-jr-meta">
							<span class="rv-pill <?php echo esc_attr( $tone ); ?>"><?php echo esc_html( (string) ( $st['label'] ?? '' ) ); ?></span>
							<span><?php echo esc_html( (string) ( $sched['label'] ?? '' ) ); ?></span>
							<?php if ( $last ) : ?>
								<span>&middot; <?php /* translators: %s: how long ago, e.g. "5 mins ago". */ echo esc_html( sprintf( __( 'last run %s', 'relvato' ), $this->human_time( isset( $last['at'] ) ? (string) $last['at'] : null ) ) ); ?></span>
								<?php if ( ! empty( $last['href'] ) ) : ?><a href="<?php echo esc_url( (string) $last['href'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'View run', 'relvato' ); ?>&nbsp;&#8599;</a><?php endif; ?>
							<?php endif; ?>
						</div>
						<?php
						if ( $chg ) :
							$chg_by    = ! empty( $chg['wpUser'] ) ? (string) $chg['wpUser'] : '';
							$chg_when  = $this->human_time( isset( $chg['at'] ) ? (string) $chg['at'] : null );
							$chg_added = 'add_checks' === ( $chg['action'] ?? '' );
							if ( '' !== $chg_by && $chg_added ) {
								/* translators: %1$s: WordPress username, %2$s: how long ago, e.g. "5 mins ago". */
								$chg_line = sprintf( __( 'Added from WordPress by %1$s · %2$s', 'relvato' ), $chg_by, $chg_when );
							} elseif ( '' !== $chg_by ) {
								/* translators: %1$s: WordPress username, %2$s: how long ago, e.g. "5 mins ago". */
								$chg_line = sprintf( __( 'Changed from WordPress by %1$s · %2$s', 'relvato' ), $chg_by, $chg_when );
							} elseif ( $chg_added ) {
								/* translators: %s: how long ago, e.g. "5 mins ago". */
								$chg_line = sprintf( __( 'Added from WordPress · %s', 'relvato' ), $chg_when );
							} else {
								/* translators: %s: how long ago, e.g. "5 mins ago". */
								$chg_line = sprintf( __( 'Changed from WordPress · %s', 'relvato' ), $chg_when );
							}
						?>
							<div class="rv-jr-meta rv-jr-chg"><?php echo esc_html( $chg_line ); ?></div>
						<?php endif; ?>
						<?php if ( $prot ) : ?>
							<div class="rv-jr-meta rv-jr-lock"><?php echo esc_html( $lock ); ?></div>
						<?php endif; ?>
					</div>
					<div class="rv-jr-ctl">
						<?php echo wp_kses( $sched_form . $toggle . $run, self::allowed_html() ); ?>
						<a class="rv-iconbtn" href="<?php echo esc_url( (string) ( $c['href'] ?? $app ) ); ?>" target="_blank" rel="noopener" title="<?php esc_attr_e( 'Set up in Relvato', 'relvato' ); ?>" aria-label="<?php /* translators: %s: monitor name. */ echo esc_attr( sprintf( __( 'Set up %s in Relvato', 'relvato' ), $name ) ); ?>">&#8599;</a>
					</div>
				</div>
			<?php endforeach; ?>
			</div>
			<?php if ( $avail || '' !== $lead ) { echo wp_kses( $add_form( $avail, $gname, $lead ), self::allowed_html() ); } ?>
			<?php $this->cs_close(); ?>
		<?php endforeach; ?>

		</div>
		<?php if ( $n ) : ?>
			<form id="rv-jr-save" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="rv-jr-savebar">
				<input type="hidden" name="action" value="relvato_check"><input type="hidden" name="op" value="save_checks">
				<?php wp_nonce_field( 'relvato_check' ); ?>
				<span class="rv-jr-dirty" aria-live="polite"><?php esc_html_e( 'Change schedules or switch monitors on and off above, then save them together.', 'relvato' ); ?></span>
				<button type="submit" class="rv-btn rv-btn-primary" data-pending="<?php esc_attr_e( 'Saving&hellip;', 'relvato' ); ?>" disabled><?php esc_html_e( 'Save changes', 'relvato' ); ?></button>
			</form>
		<?php endif; ?>
		<p class="rv-small rv-jr-foot"><?php
		printf(
			/* translators: %1$s: opening link tag to the Relvato app, %2$s: closing link tag. */
			esc_html__( 'Monitors live in your Relvato account: what you change here is saved there, noted on the monitor with your WordPress username, and follows your plan. Checkout depth, visual pages and custom monitors are set up in the %1$sRelvato app%2$s.', 'relvato' ),
			'<a href="' . esc_url( add_query_arg( 'tab', 'journeys', $app ) ) . '" target="_blank" rel="noopener">',
			'</a>'
		);
		?></p>
		</section>
		<?php
	}

	/** The app URL for this site's dashboard (where the user manages checks, reviews what the checks found, etc.). */
	private function app_site_url(): string {
		$base = (string) $this->get_option( 'endpoint' );
		if ( '' === $base ) {
			$base = defined( 'RELVATO_APP_URL' ) ? RELVATO_APP_URL : 'https://app.relvato.com';
		}
		$sid = (string) $this->get_option( 'site_id' );
		// from=wp: a visitor who has to sign up first is recorded as coming from the WordPress plugin (1.31.0).
		return trailingslashit( $base ) . ( '' !== $sid ? 'sites/' . rawurlencode( $sid ) . '?from=wp' : '?from=wp' );
	}

	private function stat_card( string $label, string $value ): void {
		echo '<div style="background:var(--rv-card);border:1px solid var(--rv-border);border-radius:8px;padding:14px 18px;min-width:110px;">';
		echo '<div style="font-size:11px;color:var(--rv-text-2);text-transform:uppercase;letter-spacing:.05em;">' . esc_html( $label ) . '</div>';
		echo '<div style="font-size:26px;font-weight:700;margin-top:2px;line-height:1.1;">' . esc_html( $value ) . '</div>';
		echo '</div>';
	}

	private function status_pill( string $status ): string {
		$map = array(
			'passed'  => array( __( 'Passed', 'relvato' ), 'var(--rv-good)', 'var(--rv-good-bg)' ),
			'failed'  => array( __( 'Issue found', 'relvato' ), 'var(--rv-bad)', 'var(--rv-bad-bg)' ),
			'skipped' => array( __( 'Skipped', 'relvato' ), 'var(--rv-text-2)', 'var(--rv-panel-2)' ),
			'running' => array( __( 'Running', 'relvato' ), 'var(--rv-warn)', 'var(--rv-warn-bg)' ),
			'none'    => array( __( 'No runs', 'relvato' ), 'var(--rv-text-2)', 'var(--rv-panel-2)' ),
		);
		$m = isset( $map[ $status ] ) ? $map[ $status ] : array( ucfirst( $status ), 'var(--rv-text-2)', 'var(--rv-panel-2)' );
		return '<span style="display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;color:' . esc_attr( $m[1] ) . ';background:' . esc_attr( $m[2] ) . ';">' . esc_html( $m[0] ) . '</span>';
	}

	private function human_time( ?string $iso ): string {
		if ( empty( $iso ) ) {
			return '—';
		}
		$ts = strtotime( $iso );
		/* translators: %s: a time span, e.g. "5 mins". */
		return $ts ? sprintf( __( '%s ago', 'relvato' ), human_time_diff( $ts ) ) : '—';
	}

	/**
	 * A run-history strip: one small bar per recent run, colored by outcome — the same analytics the app
	 * shows. `$statuses` is newest-first (as the API returns it); we render oldest→newest.
	 */
	private function history_strip( array $statuses, int $height = 22 ): string {
		if ( empty( $statuses ) ) {
			return '<span style="color:var(--rv-text-3);font-size:12px;">—</span>';
		}
		$colors = array( 'passed' => 'var(--rv-good)', 'failed' => 'var(--rv-bad)', 'running' => 'var(--rv-warn)', 'skipped' => 'var(--rv-text-3)' );
		$out    = '<span style="display:inline-flex;gap:2px;align-items:stretch;height:' . (int) $height . 'px;vertical-align:middle;">';
		foreach ( array_reverse( $statuses ) as $s ) {
			$s    = is_string( $s ) ? $s : ''; // an unexpected shape from the API draws a grey bar, never a PHP error
			$c    = isset( $colors[ $s ] ) ? $colors[ $s ] : 'var(--rv-text-3)';
			$op   = 'skipped' === $s ? '0.4' : '0.9';
			$out .= '<i style="display:block;width:6px;border-radius:2px;background:' . esc_attr( $c ) . ';opacity:' . esc_attr( $op ) . ';"></i>';
		}
		$out .= '</span>';
		return $out;
	}

	/** A pass-rate ring (inline SVG) sized to sit in a stat card. Green ≥90, amber ≥60, red below. */
	private function pass_ring( $pct, int $size = 52 ): string {
		if ( null === $pct ) {
			return '<span style="color:var(--rv-text-3);font-size:13px;">—</span>';
		}
		$pct   = max( 0, min( 100, (int) $pct ) );
		$color = $pct >= 90 ? 'var(--rv-good)' : ( $pct >= 60 ? 'var(--rv-warn)' : 'var(--rv-bad)' );
		$r     = 15.9155;
		$c     = 2 * M_PI * $r;
		$dash  = round( $c * $pct / 100, 2 );
		return '<span style="position:relative;display:inline-block;width:' . (int) $size . 'px;height:' . (int) $size . 'px;vertical-align:middle;">'
			. '<svg viewBox="0 0 36 36" width="' . (int) $size . '" height="' . (int) $size . '">'
			. '<circle cx="18" cy="18" r="' . $r . '" fill="none" style="stroke:var(--rv-border)" stroke-width="3.2"></circle>'
			. '<circle cx="18" cy="18" r="' . $r . '" fill="none" style="stroke:' . esc_attr( $color ) . '" stroke-width="3.2" stroke-linecap="round" stroke-dasharray="' . esc_attr( $dash . ' ' . round( $c, 2 ) ) . '" transform="rotate(-90 18 18)"></circle>'
			. '</svg>'
			. '<span style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;">' . esc_html( $pct . '%' ) . '</span>'
			. '</span>';
	}

	/** A section row's status icon — the app's CollapsibleSection icons (good / warn / bad / off / run / info). */
	private static function cs_icon( string $tone ): string {
		$paths = array(
			'good' => '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/>',
			'warn' => '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>',
			'bad'  => '<path d="M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9Z"/><path d="M12 8v4M12 16h.01"/>',
			'off'  => '<circle cx="12" cy="12" r="9" stroke-dasharray="3.5 3"/>',
			'run'  => '<path d="M21 12a9 9 0 1 1-6.2-8.6"/>',
			'info' => '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
		);
		return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' . ( $paths[ $tone ] ?? $paths['info'] ) . '</svg>';
	}

	/** The row chevron (turns down when the section is open). */
	private static function cs_chevron(): string {
		return '<svg class="rv-cs-ch" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>';
	}

	/** A check group's tone (ok / warn / bad / idle, from the app) as a section tone; a group with no checks is off. */
	private static function cs_group_tone( string $tone, int $checks ): string {
		if ( 0 === $checks ) {
			return 'off';
		}
		return array( 'ok' => 'good', 'warn' => 'warn', 'bad' => 'bad' )[ $tone ] ?? 'off';
	}

	/**
	 * Opens a collapsible section row — the same design as the site page in the app (1.22.0): a status icon, the
	 * title over a one-line summary, a badge and a chevron, the body below it once opened. A native <details>, so it
	 * works without JS; the dashboard script remembers which ones are open. Rows sit together in a .rv-csg panel.
	 * Close with cs_close().
	 */
	private function cs_open( string $id, string $title, string $summary, string $tone, string $badge = '', bool $open = false ): void {
		$tone = in_array( $tone, array( 'good', 'warn', 'bad', 'off', 'run', 'info' ), true ) ? $tone : 'info';
		echo wp_kses(
			'<details class="rv-cs rv-t-' . esc_attr( $tone ) . '" data-rv-cs="' . esc_attr( $id ) . '"' . ( $open ? ' open' : '' ) . '>'
			. '<summary class="rv-cs-head">'
			. '<span class="rv-cs-ic" aria-hidden="true">' . self::cs_icon( $tone ) . '</span>'
			. '<span class="rv-cs-tx"><span class="rv-cs-tt">' . esc_html( $title ) . '</span>' . ( '' !== $summary ? '<span class="rv-cs-sm">' . esc_html( $summary ) . '</span>' : '' ) . '</span>'
			. ( '' !== $badge ? '<span class="rv-cs-bd">' . esc_html( $badge ) . '</span>' : '' )
			. self::cs_chevron()
			. '</summary><div class="rv-cs-body">',
			self::allowed_html()
		);
	}

	private function cs_close(): void {
		echo '</div></details>';
	}

	/**
	 * 1.77.0: what the plugin's own admin markup may contain, for wp_kses() at every echo of a pre-built fragment
	 * (WordPress.org review: escape late). Exactly the tags and attributes the dashboard, settings and setup pages print —
	 * forms, tables, details/summary, the chart SVGs — plus data-* (the page script's hooks) and the aria-* it uses.
	 */
	private static function allowed_html(): array {
		static $html = null;
		if ( null !== $html ) {
			return $html;
		}
		$global = array_fill_keys(
			array( 'class', 'id', 'style', 'title', 'role', 'hidden', 'tabindex', 'lang', 'dir', 'aria-label', 'aria-hidden', 'aria-live', 'aria-controls', 'aria-selected', 'aria-current', 'aria-labelledby', 'aria-describedby', 'aria-expanded', 'aria-orientation', 'aria-pressed', 'aria-disabled', 'data-*' ),
			true
		);
		$tag = static function ( array $extra = array() ) use ( $global ): array {
			return array_merge( $global, array_fill_keys( $extra, true ) );
		};
		$svg_paint = array( 'fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-dasharray', 'stroke-linecap', 'stroke-linejoin', 'opacity', 'transform' );
		$html = array(
			'a'        => $tag( array( 'href', 'rel', 'target' ) ),
			'aside'    => $tag(),
			'b'        => $tag(),
			'br'       => $tag(),
			'button'   => $tag( array( 'type', 'name', 'value', 'disabled', 'form' ) ),
			'code'     => $tag(),
			'details'  => $tag( array( 'open' ) ),
			'div'      => $tag(),
			'em'       => $tag(),
			'footer'   => $tag(),
			'form'     => $tag( array( 'action', 'method' ) ),
			'h1'       => $tag(),
			'h2'       => $tag(),
			'h3'       => $tag(),
			'h4'       => $tag(),
			'i'        => $tag(),
			'input'    => $tag( array( 'type', 'name', 'value', 'checked', 'disabled', 'form', 'placeholder', 'readonly', 'required', 'min', 'max', 'step', 'maxlength', 'autocomplete' ) ),
			'label'    => $tag( array( 'for' ) ),
			'li'       => $tag(),
			'nav'      => $tag(),
			'ol'       => $tag( array( 'start' ) ),
			'option'   => $tag( array( 'value', 'selected', 'disabled' ) ),
			'p'        => $tag(),
			'section'  => $tag(),
			'select'   => $tag( array( 'name', 'form', 'disabled', 'required' ) ),
			'small'    => $tag(),
			'span'     => $tag(),
			'strong'   => $tag(),
			'summary'  => $tag(),
			'table'    => $tag(),
			'tbody'    => $tag(),
			'td'       => $tag( array( 'colspan', 'rowspan' ) ),
			'textarea' => $tag( array( 'name', 'rows', 'cols', 'placeholder', 'autocomplete', 'readonly', 'required' ) ),
			'th'       => $tag( array( 'scope', 'colspan', 'rowspan' ) ),
			'thead'    => $tag(),
			'tr'       => $tag(),
			'ul'       => $tag(),
			'svg'      => $tag( array_merge( $svg_paint, array( 'viewbox', 'width', 'height', 'xmlns', 'focusable', 'preserveaspectratio' ) ) ),
			'g'        => $tag( $svg_paint ),
			'title'    => $tag(),
			'path'     => $tag( array_merge( $svg_paint, array( 'd' ) ) ),
			'circle'   => $tag( array_merge( $svg_paint, array( 'cx', 'cy', 'r' ) ) ),
			'line'     => $tag( array_merge( $svg_paint, array( 'x1', 'x2', 'y1', 'y2' ) ) ),
			'polygon'  => $tag( array_merge( $svg_paint, array( 'points' ) ) ),
			'polyline' => $tag( array_merge( $svg_paint, array( 'points' ) ) ),
			'rect'     => $tag( array_merge( $svg_paint, array( 'x', 'y', 'width', 'height', 'rx', 'ry' ) ) ),
			'text'     => $tag( array_merge( $svg_paint, array( 'x', 'y', 'dx', 'dy', 'font-size', 'font-weight', 'text-anchor', 'dominant-baseline' ) ) ),
		);
		return $html;
	}

	/**
	 * Lab vs real users on one radar (1.63.0) — the app's Performance tab chart, drawn here from the app's numbers
	 * (core perf-radar.ts): per device, LCP/INP/CLS/FCP/TTFB scored 0–100 on Google's curve, real users filled,
	 * the lab dashed, axes where real visitors get a worse rating circled. The distance from the centre is core's
	 * radarRadius (linear within each band; 1.64.0 — the squared radius piled poor metrics onto the centre); a side's
	 * shape runs through the axes it measured only. Mobile/Desktop switch with
	 * radio buttons and CSS — no script.
	 */
	private function render_perf_radar( array $devices ): void {
		$names   = array( 'mobile' => __( 'Mobile', 'relvato' ), 'desktop' => __( 'Desktop', 'relvato' ) );
		$devices = array_values(
			array_filter(
				$devices,
				static function ( $d ) use ( $names ) {
					return is_array( $d ) && isset( $names[ $d['device'] ?? '' ] ) && is_array( $d['axes'] ?? null ) && count( array_filter( $d['axes'], 'is_array' ) ) >= 3;
				}
			)
		);
		if ( empty( $devices ) ) {
			return;
		}
		$summary = static function ( array $d ): array {
			$s = is_array( $d['summary'] ?? null ) ? $d['summary'] : array();
			return array( (string) ( $s['tone'] ?? 'info' ), (string) ( $s['text'] ?? '' ) );
		};
		list( $tone, $text ) = $summary( $devices[0] );
		$this->cs_open(
			'performance-radar',
			__( 'Lab vs real users', 'relvato' ),
			/* translators: %1$s: how real visitors compare with the lab test, %2$s: Mobile or Desktop. */
			'' === $text || 'off' === $tone ? $text : sprintf( __( '%1$s · %2$s', 'relvato' ), $text, $names[ $devices[0]['device'] ] ),
			$tone
		);

		$cx    = 180;
		$cy    = 158;
		$r_max = 112;
		$pt    = static function ( int $i, int $n, float $r ) use ( $cx, $cy ): array {
			$a = -M_PI / 2 + $i * 2 * M_PI / $n;
			return array( round( $cx + $r * cos( $a ), 1 ), round( $cy + $r * sin( $a ), 1 ) );
		};
		$rad   = static function ( float $s ) use ( $r_max ): float {
			// core perf-radar.ts radarRadius: poor 0–50 → 0.12–0.45, needs improvement 50–90 → 0.45–0.85, good 90–100 → 0.85–1.
			$s = max( 0, min( 100, $s ) );
			$f = $s <= 50 ? 0.12 + $s / 50 * 0.33 : ( $s <= 90 ? 0.45 + ( $s - 50 ) / 40 * 0.4 : 0.85 + ( $s - 90 ) / 10 * 0.15 );
			return $r_max * $f;
		};
		$shape = static function ( array $scores ) use ( $pt, $rad ): string {
			$out = array();
			foreach ( $scores as $i => $s ) {
				if ( is_numeric( $s ) ) {
					$out[] = implode( ',', $pt( $i, count( $scores ), $rad( (float) $s ) ) );
				}
			}
			return count( $out ) >= 3 ? implode( ' ', $out ) : '';
		};
		$fmt   = static function ( string $m, $v ): string {
			if ( ! is_numeric( $v ) ) {
				return '—';
			}
			if ( 'CLS' === $m ) {
				return number_format( (float) $v, 2 );
			}
			return 'LCP' === $m || 'FCP' === $m ? number_format( (float) $v / 1000, 1 ) . ' s' : (string) round( (float) $v ) . ' ms';
		};
		$lab_name = static function ( array $a ): string {
			$note = (string) ( $a['labNote'] ?? '' );
			return 'tbt' === $note ? __( 'lab (TBT)', 'relvato' ) : ( 'estimate' === $note ? __( 'lab (est.)', 'relvato' ) : __( 'lab', 'relvato' ) );
		};

		echo '<div class="rv-rdw">';
		if ( count( $devices ) > 1 ) {
			foreach ( $devices as $k => $d ) {
				echo '<input type="radio" class="rv-rd-in" name="rv-rd" id="rv-rd-' . esc_attr( $d['device'] ) . '"' . ( 0 === $k ? ' checked' : '' ) . '>';
			}
			echo '<div class="rv-rd-tabs">';
			foreach ( $devices as $d ) {
				echo '<label for="rv-rd-' . esc_attr( $d['device'] ) . '">' . esc_html( $names[ $d['device'] ] ) . '</label>';
			}
			echo '</div>';
		}
		foreach ( $devices as $d ) {
			$axes      = array_values( array_filter( $d['axes'], 'is_array' ) );
			$n         = count( $axes );
			$has_lab   = ! empty( $d['hasLab'] );
			$has_field = ! empty( $d['hasField'] );
			$lab_s     = array_map( static function ( $a ) { return $a['labScore'] ?? null; }, $axes );
			$field_s   = array_map( static function ( $a ) { return $a['fieldScore'] ?? null; }, $axes );
			$gaps      = array_values( array_filter( $axes, static function ( $a ) { return ! empty( $a['gap'] ); } ) );
			list( , $line ) = $summary( $d );
			$svg = '';
			foreach ( array( 0, 50, 100 ) as $f ) {
				$svg .= '<polygon class="rv-rd-ring" points="' . esc_attr( $shape( array_fill( 0, $n, $f ) ) ) . '"/>';
			}
			$svg .= '<polygon class="rv-rd-good" points="' . esc_attr( $shape( array_fill( 0, $n, 90 ) ) ) . '"/>';
			foreach ( $axes as $i => $a ) {
				list( $x, $y ) = $pt( $i, $n, $r_max );
				$svg          .= '<line class="rv-rd-ring" x1="' . esc_attr( (string) $cx ) . '" y1="' . esc_attr( (string) $cy ) . '" x2="' . esc_attr( (string) $x ) . '" y2="' . esc_attr( (string) $y ) . '"/>';
			}
			$f_pts = $shape( $field_s );
			$l_pts = $shape( $lab_s );
			if ( '' !== $f_pts ) {
				$svg .= '<polygon class="rv-rd-f" points="' . esc_attr( $f_pts ) . '"/>';
			}
			if ( '' !== $l_pts ) {
				$svg .= '<polygon class="rv-rd-l" points="' . esc_attr( $l_pts ) . '"/>';
			}
			foreach ( $axes as $i => $a ) {
				$m = (string) ( $a['metric'] ?? '' );
				if ( ! empty( $a['gap'] ) && is_numeric( $a['fieldScore'] ?? null ) ) {
					list( $x, $y ) = $pt( $i, $n, $rad( (float) $a['fieldScore'] ) );
					$svg          .= '<circle class="rv-rd-gap" cx="' . esc_attr( (string) $x ) . '" cy="' . esc_attr( (string) $y ) . '" r="10"/>';
				}
				foreach ( array( array( 'labScore', 'lab', 'rv-rd-ld', $lab_name( $a ) ), array( 'fieldScore', 'field', 'rv-rd-fd', __( 'real users (p75)', 'relvato' ) ) ) as $side ) {
					if ( is_numeric( $a[ $side[0] ] ?? null ) ) {
						list( $x, $y ) = $pt( $i, $n, $rad( (float) $a[ $side[0] ] ) );
						/* translators: %1$s: metric (e.g. LCP), %2$s: lab or real users, %3$s: the value (e.g. 2.1 s), %4$d: its 0–100 score. */
						$tip  = sprintf( __( '%1$s, %2$s: %3$s (score %4$d)', 'relvato' ), $m, $side[3], $fmt( $m, $a[ $side[1] ] ?? null ), (int) $a[ $side[0] ] );
						$svg .= '<circle class="' . esc_attr( $side[2] ) . '" cx="' . esc_attr( (string) $x ) . '" cy="' . esc_attr( (string) $y ) . '" r="3.6"><title>' . esc_html( $tip ) . '</title></circle>';
					}
				}
				list( $x, $y ) = $pt( $i, $n, $r_max + 22 );
				$anchor        = abs( $x - $cx ) < 8 ? 'middle' : ( $x > $cx ? 'start' : 'end' );
				$svg          .= '<text class="rv-rd-ax' . ( empty( $a['gap'] ) ? '' : ' rv-rd-axg' ) . '" x="' . esc_attr( (string) $x ) . '" y="' . esc_attr( (string) ( $y + 4 ) ) . '" text-anchor="' . esc_attr( $anchor ) . '">' . esc_html( $m ) . '</text>';
			}
			?>
			<div class="rv-rd rv-rd-<?php echo esc_attr( $d['device'] ); ?>">
				<svg viewBox="0 0 360 320" width="100%" role="img" aria-label="<?php /* translators: %s: Mobile or Desktop. */ echo esc_attr( sprintf( __( 'Lab and real-user scores on %s', 'relvato' ), $names[ $d['device'] ] ) ); ?>"><?php echo wp_kses( $svg, self::allowed_html() ); ?></svg>
				<div class="rv-rd-side">
					<div class="rv-rd-legend">
						<?php if ( $has_lab ) : ?><span><i class="rv-rd-kl" aria-hidden="true"></i><?php esc_html_e( 'Lab (Core Web Vitals monitor)', 'relvato' ); ?></span><?php endif; ?>
						<?php if ( $has_field ) : ?><span><i class="rv-rd-kf" aria-hidden="true"></i><?php esc_html_e( 'Real users, p75', 'relvato' ); ?></span><?php endif; ?>
						<span><i class="rv-rd-kg" aria-hidden="true"></i><?php esc_html_e( 'Google’s “good” limit', 'relvato' ); ?></span>
					</div>
					<?php if ( $gaps ) : ?>
						<div class="rv-rd-chips">
							<?php foreach ( $gaps as $a ) : $m = (string) ( $a['metric'] ?? '' ); ?>
								<span><b><?php echo esc_html( $m ); ?></b>: <?php /* translators: %1$s: real users' value (e.g. 3.1 s), %2$s: lab, lab (est.) or lab (TBT), %3$s: the lab's value. */ echo esc_html( sprintf( __( 'real users %1$s vs %2$s %3$s', 'relvato' ), $fmt( $m, $a['field'] ?? null ), $lab_name( $a ), $fmt( $m, $a['lab'] ?? null ) ) ); ?></span>
							<?php endforeach; ?>
						</div>
					<?php elseif ( $has_lab && $has_field && '' !== $line ) : ?>
						<p class="rv-rd-line"><?php echo esc_html( $line . '.' ); ?></p>
					<?php endif; ?>
					<table class="rv-rd-t">
						<thead><tr><th><?php esc_html_e( 'Metric', 'relvato' ); ?></th><th><?php esc_html_e( 'Lab', 'relvato' ); ?></th><th><?php esc_html_e( 'Real users', 'relvato' ); ?></th></tr></thead>
						<tbody>
							<?php foreach ( $axes as $a ) :
								$m    = (string) ( $a['metric'] ?? '' );
								$note = (string) ( $a['labNote'] ?? '' );
							?>
								<tr>
									<td><?php echo esc_html( $m ); ?><?php if ( 'tbt' === $note ) : ?><span> · <?php esc_html_e( 'lab: TBT', 'relvato' ); ?></span><?php elseif ( 'estimate' === $note ) : ?><span> · <?php esc_html_e( 'lab: est.', 'relvato' ); ?></span><?php endif; ?></td>
									<td class="rv-rd-lv"><?php echo esc_html( $fmt( $m, $a['lab'] ?? null ) ); ?></td>
									<td class="rv-rd-fv<?php echo empty( $a['gap'] ) ? '' : ' rv-rd-gv'; ?>"><?php echo esc_html( $fmt( $m, $a['field'] ?? null ) ); ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
					<p class="rv-rd-note">
						<?php
						$notes = array( __( 'Further out is faster: each value is scored 0–100 on Google’s curve (90 = the “good” limit, the dashed ring).', 'relvato' ) );
						if ( ! $has_lab ) {
							$notes[] = __( 'Lab: no Core Web Vitals run on this device yet.', 'relvato' );
						} elseif ( in_array( 'tbt', array_column( $axes, 'labNote' ), true ) ) {
							$notes[] = __( 'Lab: the latest Core Web Vitals run; on the INP axis it shows Total Blocking Time, the lab stand-in for INP (a scripted page load has no real interaction).', 'relvato' );
						} elseif ( in_array( 'estimate', array_column( $axes, 'labNote' ), true ) ) {
							$notes[] = __( 'Lab: the latest Core Web Vitals run; its INP is a one-click estimate (the run recorded no Total Blocking Time).', 'relvato' );
						} else {
							$notes[] = __( 'Lab: the latest Core Web Vitals run.', 'relvato' );
						}
						if ( $has_field ) {
							$views   = (int) ( $d['fieldSamples'] ?? 0 );
							/* translators: %s: number of page views. */
							$notes[] = sprintf( _n( 'Real users: p75 of the last 7 days across your page types with enough traffic (%s page view on the busiest metric).', 'Real users: p75 of the last 7 days across your page types with enough traffic (%s page views on the busiest metric).', $views, 'relvato' ), number_format( $views ) );
							if ( in_array( null, array_column( $axes, 'field' ), true ) ) {
								$notes[] = __( 'A dash on the real-user side: not enough page views with that metric yet — INP only counts visits with a click or tap.', 'relvato' );
							}
						} else {
							$notes[] = __( 'Real users: not enough page views on this device yet (30 per page type), or the Real-user Web Vitals (RUM) monitor is off.', 'relvato' );
						}
						echo esc_html( implode( ' ', $notes ) );
						?>
					</p>
				</div>
			</div>
			<?php
		}
		echo '</div>';
		$this->cs_close();
	}

	/**
	 * The site's Relvato plan beside its name (1.31.0), linking to billing in the app — where the plan is managed. On
	 * Free (1.71.0) a short "Upgrade to Pro" link beside it opens the pricing page. Empty when the checks payload didn't load.
	 */
	private static function plan_badge( $checks ): string {
		$plan = is_array( $checks ) && is_array( $checks['plan'] ?? null ) ? $checks['plan'] : array();
		if ( empty( $plan['name'] ) || empty( $plan['manageHref'] ) ) {
			return '';
		}
		return '<a class="rv-plan" href="' . esc_url( (string) $plan['manageHref'] ) . '" target="_blank" rel="noopener" title="' . esc_attr__( 'Manage your plan in Relvato', 'relvato' ) . '"'
			/* translators: %s: the site's Relvato plan, e.g. Pro. */
			. ' aria-label="' . esc_attr( sprintf( __( '%s plan — manage it in Relvato', 'relvato' ), (string) $plan['name'] ) ) . '">'
			/* translators: %s: the site's Relvato plan, e.g. Pro. */
			. '<span>' . esc_html( sprintf( __( '%s plan', 'relvato' ), (string) $plan['name'] ) ) . '</span>'
			. '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12.2 2h-.4a2 2 0 0 0-2 2v.2a2 2 0 0 1-1 1.7l-.4.3a2 2 0 0 1-2 0l-.2-.1a2 2 0 0 0-2.7.7l-.2.4a2 2 0 0 0 .7 2.7l.2.1a2 2 0 0 1 1 1.7v.5a2 2 0 0 1-1 1.8l-.2.1a2 2 0 0 0-.7 2.7l.2.4a2 2 0 0 0 2.7.7l.2-.1a2 2 0 0 1 2 0l.4.3a2 2 0 0 1 1 1.7v.2a2 2 0 0 0 2 2h.4a2 2 0 0 0 2-2v-.2a2 2 0 0 1 1-1.7l.4-.3a2 2 0 0 1 2 0l.2.1a2 2 0 0 0 2.7-.7l.2-.4a2 2 0 0 0-.7-2.7l-.2-.1a2 2 0 0 1-1-1.8v-.5a2 2 0 0 1 1-1.7l.2-.1a2 2 0 0 0 .7-2.7l-.2-.4a2 2 0 0 0-2.7-.7l-.2.1a2 2 0 0 1-2 0l-.4-.3a2 2 0 0 1-1-1.7V4a2 2 0 0 0-2-2Z"/><circle cx="12" cy="12" r="3"/></svg>'
			. '</a>'
			. ( 'free' === ( $plan['tier'] ?? '' )
				? '<a class="rv-upgrade" href="' . esc_url( 'https://www.relvato.com/pricing' ) . '" target="_blank" rel="noopener">' . esc_html__( 'Upgrade to Pro', 'relvato' ) . '&nbsp;&#8599;<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'relvato' ) . '</span></a>'
				: '' );
	}

	/**
	 * Quarantine mode, read-only (1.31.0): whether a 48-hour watch is running after a clean-up, and what it has
	 * seen. It's started, extended and stopped in the Relvato app — like turning off a Security check, it's not
	 * something a WordPress admin (or whoever took over the site) can switch off from here.
	 */
	private function quarantine_card( $q, string $signout = '' ): string {
		if ( ! is_array( $q ) || empty( $q['href'] ) ) {
			return '';
		}
		$href   = esc_url( (string) $q['href'] );
		$active = ! empty( $q['active'] );
		if ( $active ) {
			$unexpected = (int) ( $q['unexpected'] ?? 0 );
			$tone       = $unexpected > 0 ? 'bad' : 'warn';
			/* translators: %s: when quarantine mode ends, e.g. "in 2 days". */
			$line       = sprintf( esc_html__( 'On until %s', 'relvato' ), esc_html( $this->human_until( isset( $q['endsAt'] ) ? (string) $q['endsAt'] : null ) ) )
				/* translators: %d: number of unexpected changes seen during quarantine mode. */
				. ' &middot; ' . ( $unexpected > 0 ? '<b>' . esc_html( sprintf( _n( '%d unexpected change', '%d unexpected changes', $unexpected, 'relvato' ), $unexpected ) ) . '</b>' : esc_html__( 'no unexpected changes so far', 'relvato' ) )
				. ( $this->updates_paused() ? ' &middot; ' . esc_html__( 'plugin and theme auto-updates paused', 'relvato' ) : '' );
			$cta        = __( 'Manage in Relvato', 'relvato' );
		} else {
			$tone = 'off';
			$line = empty( $q['allowed'] )
				/* translators: %s: the Relvato plan quarantine mode needs, e.g. Pro. */
				? esc_html__( 'Off', 'relvato' ) . ' &middot; ' . esc_html( sprintf( __( 'on the %s plan and up', 'relvato' ), (string) ( $q['minPlan'] ?? 'Pro' ) ) )
				: esc_html__( 'Off', 'relvato' ) . ' &middot; ' . esc_html__( 'for a site that was just cleaned after a hack: a 48-hour watch of its files, admins and scripts, checked every hour', 'relvato' );
			$cta  = __( 'Set up in Relvato', 'relvato' );
		}
		// 1.77.0: pausing auto-updates is this tick box — Relvato never switches it.
		$pause = $active && current_user_can( 'update_plugins' )
			? '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="rv-qpause"><input type="hidden" name="action" value="relvato_quarantine_pause">'
				. wp_nonce_field( 'relvato_quarantine_pause', '_wpnonce', true, false )
				. '<label><input type="checkbox" name="paused" value="1"' . ( $this->updates_paused() ? ' checked' : '' ) . '> ' . esc_html__( 'Pause plugin and theme auto-updates until the quarantine ends', 'relvato' ) . '</label> '
				. '<button type="submit" class="rv-btn rv-btn-sm" data-pending="' . esc_attr__( 'Saving&hellip;', 'relvato' ) . '">' . esc_html__( 'Save', 'relvato' ) . '</button></form>'
			: '';
		return '<div class="rv-qcard rv-t-' . esc_attr( $tone ) . '">'
			. '<span class="rv-cs-ic" aria-hidden="true">' . self::cs_icon( $tone ) . '</span>'
			. '<div class="rv-qtx"><b>' . esc_html__( 'Quarantine mode', 'relvato' ) . '</b><span class="rv-small">' . $line . '</span>'
			. '<span class="rv-small rv-qnote">' . esc_html__( 'Started, extended and stopped in the Relvato app &mdash; not from WordPress.', 'relvato' ) . '</span>' . $pause
			. ( $active && '' !== $signout ? '<span class="rv-small"><b>' . esc_html__( 'First step after a clean-up:', 'relvato' ) . '</b> <a href="' . esc_url( admin_url( 'admin.php?page=relvato&rv_fix=' . rawurlencode( $signout ) ) . '#rv-suggests' ) . '">' . esc_html__( 'Sign everyone out', 'relvato' ) . '</a></span>' : '' )
			. '</div>'
			. '<a class="rv-btn rv-btn-sm" href="' . $href . '" target="_blank" rel="noopener">' . esc_html( $cta ) . '&nbsp;&#8599;</a>'
			. '</div>';
	}

	/** "in 2 days" for a future ISO time (human_time says "… ago" for the past). */
	private function human_until( ?string $iso ): string {
		$ts = $iso ? strtotime( $iso ) : false;
		/* translators: %s: a time span, e.g. "2 days". */
		return $ts ? ( $ts > time() ? sprintf( __( 'in %s', 'relvato' ), human_time_diff( time(), $ts ) ) : __( 'now', 'relvato' ) ) : '—';
	}

	/** Where to get help with Relvato (1.30.0): the docs and the contact page, on relvato.com. */
	private static function help_links(): array {
		return array(
			__( 'Documentation', 'relvato' )   => 'https://www.relvato.com/docs',
			__( 'Contact support', 'relvato' ) => 'https://www.relvato.com/contact',
		);
	}

	/** The foot of every Relvato admin page: the installed plugin version, and where to get help. */
	private static function render_page_footer(): void {
		$links = array();
		foreach ( self::help_links() as $label => $href ) {
			$links[] = '<a href="' . esc_url( $href ) . '" target="_blank" rel="noopener">' . esc_html( $label ) . '&nbsp;&#8599;</a>';
		}
		echo wp_kses( '<footer class="rv-foot"><span>' . esc_html__( 'Relvato plugin', 'relvato' ) . ' <b class="rv-ver">v' . esc_html( RELVATO_VERSION ) . '</b></span><span>' . esc_html__( 'Need help?', 'relvato' ) . ' ' . implode( ' &middot; ', $links ) . '</span></footer>', self::allowed_html() );
	}


	/**
	 * The grouped dashboard — the same menu as the site in the Relvato app (1.12.0): a side menu with Overview,
	 * the check groups (Uptime, User flows, Security, Design, Performance, SEO / AEO, Domain lifecycle, Legal & accessibility — each
	 * with its findings count or status dot) and links to Runs, Journeys and Settings in the app. Overview shows
	 * every group as a card; a group opens the briefing Relvato wrote — headline, key points, each finding with
	 * its cause, what to do and a deep link, what's fine, and what changed before its re-checks. The app builds
	 * all wording and the list of groups; this only renders them. Every panel is server-rendered, so it works
	 * without JS (?rtab=) and the small script just switches instantly.
	 */
	/**
	 * The Runs tab (1.67.0): the site's latest runs (core plugin-runs.ts, in the overview payload), worded as the app's
	 * Runs page words them — so checking what ran no longer means leaving WordPress. Each row links to its run in the
	 * app for the details; the full history stays there.
	 */
	private function render_runs_panel( array $runs, bool $selected ): void {
		$tones  = array( 'good' => 'ok', 'warn' => 'warn', 'bad' => 'bad', 'off' => 'idle', 'run' => 'run' );
		$names  = array();
		foreach ( self::group_names() as $gid => $gname ) {
			$names[ $gid ] = $gname;
		}
		$all = add_query_arg( 'tab', 'runs', $this->app_site_url() );
		echo '<section class="rv-panel" role="tabpanel" id="rv-panel-runs" aria-labelledby="rv-tab-runs"' . ( $selected ? '' : ' hidden' ) . '>';
		?>
			<div class="rv-bhead">
				<div>
					<p class="rv-eyebrow"><?php esc_html_e( 'Runs by Relvato', 'relvato' ); ?></p>
					<h2 class="rv-headline"><?php
					echo esc_html(
						$runs
							? ( 1 === count( $runs )
								? __( 'The latest run', 'relvato' )
								/* translators: %d: number of runs listed. */
								: sprintf( _n( 'The latest %d run', 'The latest %d runs', count( $runs ), 'relvato' ), count( $runs ) ) )
							: __( 'No runs yet', 'relvato' )
					);
					?></h2>
				</div>
				<a href="<?php echo esc_url( $all ); ?>" target="_blank" rel="noopener" class="rv-small"><?php esc_html_e( 'Full history in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
			</div>
			<?php if ( ! $runs ) : ?>
				<p class="rv-small"><?php esc_html_e( 'Runs appear here as your monitors run — on their schedule, after a site change, or when you start them from the Monitors tab.', 'relvato' ); ?></p>
			<?php else : ?>
				<div class="rv-runs-wrap">
				<table class="rv-rows rv-runs">
					<thead><tr>
						<th><?php esc_html_e( 'Monitor', 'relvato' ); ?></th>
						<th><?php esc_html_e( 'Result', 'relvato' ); ?></th>
						<th><?php esc_html_e( 'Started by', 'relvato' ); ?></th>
						<th class="rv-num"><?php esc_html_e( 'When', 'relvato' ); ?></th>
						<th><span class="screen-reader-text"><?php esc_html_e( 'Details', 'relvato' ); ?></span></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $runs as $r ) :
						$tone  = $tones[ (string) ( $r['tone'] ?? '' ) ] ?? 'idle';
						$group = $names[ (string) ( $r['group'] ?? '' ) ] ?? '';
						$note  = (string) ( $r['note'] ?? '' );
						$at    = isset( $r['at'] ) ? (string) $r['at'] : null;
					?>
						<tr>
							<td class="rv-nm"><?php echo esc_html( (string) ( $r['monitor'] ?? '' ) ); ?>
								<?php if ( '' !== $group ) : ?><span class="rv-runs-grp"><?php echo esc_html( $group ); ?></span><?php endif; ?>
								<?php if ( '' !== $note ) : ?><span class="rv-runs-note"><?php echo esc_html( $note ); ?></span><?php endif; ?>
							</td>
							<td><span class="rv-pill rv-<?php echo esc_attr( $tone ); ?>"><?php echo esc_html( (string) ( $r['label'] ?? '' ) ); ?></span></td>
							<td class="rv-runs-by"><?php echo esc_html( (string) ( $r['trigger'] ?? '' ) ); ?></td>
							<td class="rv-num" title="<?php echo esc_attr( null !== $at ? $at : '' ); ?>"><?php echo esc_html( $this->human_time( $at ) ); ?></td>
							<td class="rv-num"><?php if ( ! empty( $r['href'] ) ) : ?><a href="<?php echo esc_url( (string) $r['href'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Details', 'relvato' ); ?>&nbsp;&#8599;</a><?php endif; ?></td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
				</div>
			<?php endif; ?>
		</section>
		<?php
	}

	/** Group id => name, the dashboard's menu order (core CHECK_GROUPS; the overview payload carries the same). */
	private static function group_names(): array {
		return array(
			'flow'        => __( 'User flows', 'relvato' ),
			'security'    => __( 'Security', 'relvato' ),
			'design'      => __( 'Design', 'relvato' ),
			'performance' => __( 'Performance', 'relvato' ),
			'seo'         => __( 'SEO / AEO', 'relvato' ),
			'domain'      => __( 'Domain lifecycle', 'relvato' ),
			'compliance'  => __( 'Legal & accessibility', 'relvato' ),
			'uptime'      => __( 'Uptime', 'relvato' ),
		);
	}

	private function render_groups( array $groups, string $default_id, $charts = null, $checks = null, $runs = null ): void {
		$groups = array_values( array_filter( $groups, 'is_array' ) );
		if ( empty( $groups ) ) {
			return;
		}
		$ids    = array_map( static function ( $g ) { return (string) ( $g['id'] ?? '' ); }, $groups );
		$req    = isset( $_GET['rtab'] ) ? sanitize_key( wp_unslash( $_GET['rtab'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only tab choice
		// Overview first: it shows every group's status. (`$default_id` — the worst group — was the opening tab
		// before there was an Overview.)
		$runs   = is_array( $runs ) ? array_values( array_filter( $runs, 'is_array' ) ) : null; // null: an app from before 1.67.0's payload
		$active = in_array( $req, $ids, true ) || 'journeys' === $req || ( 'runs' === $req && null !== $runs ) ? $req : 'overview';
		$app    = $this->app_site_url();
		$marker = static function ( $g ) {
			$n    = count( (array) ( $g['attention'] ?? array() ) );
			$tone = (string) ( $g['tone'] ?? 'idle' );
			if ( 0 === (int) ( $g['checks'] ?? 0 ) ) {
				return '<span class="rv-mk-n rv-mk-idle">&mdash;</span>';
			}
			$cls = in_array( $tone, array( 'ok', 'warn', 'bad' ), true ) ? $tone : 'idle';
			return $n ? '<span class="rv-mk-n rv-mk-' . esc_attr( $cls ) . '">' . (int) $n . '</span>' : '<span class="rv-mk-d rv-mk-' . esc_attr( $cls ) . '"></span>';
		};
		$tones  = array( 'ok', 'warn', 'bad', 'idle' );
		$tone   = static function ( $t ) use ( $tones ) { return in_array( $t, $tones, true ) ? $t : 'idle'; };
		?>
		<div class="rv-shell">
		<nav class="rv-nav" role="tablist" aria-label="<?php esc_attr_e( 'Site sections', 'relvato' ); ?>" aria-orientation="vertical">
			<div class="rv-nh"><?php esc_html_e( 'Site', 'relvato' ); ?></div>
			<a class="rv-ni" role="tab" id="rv-tab-overview" aria-controls="rv-panel-overview" aria-selected="<?php echo 'overview' === $active ? 'true' : 'false'; ?>" tabindex="<?php echo 'overview' === $active ? '0' : '-1'; ?>" data-rv="overview" href="<?php echo esc_url( add_query_arg( array( 'page' => 'relvato', 'rtab' => 'overview' ), admin_url( 'admin.php' ) ) ); ?>"><span><?php esc_html_e( 'Overview', 'relvato' ); ?></span></a>
			<div class="rv-nh"><?php esc_html_e( 'Monitor', 'relvato' ); ?></div>
			<?php foreach ( $groups as $g ) :
				$id  = (string) ( $g['id'] ?? '' );
				$sel = $id === $active;
			?>
				<a class="rv-ni<?php echo 0 === (int) ( $g['checks'] ?? 0 ) ? ' rv-dim' : ''; ?>" role="tab" id="rv-tab-<?php echo esc_attr( $id ); ?>" aria-controls="rv-panel-<?php echo esc_attr( $id ); ?>" aria-selected="<?php echo $sel ? 'true' : 'false'; ?>" tabindex="<?php echo $sel ? '0' : '-1'; ?>" data-rv="<?php echo esc_attr( $id ); ?>" title="<?php echo esc_attr( (string) ( $g['label'] ?? '' ) ); ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'relvato', 'rtab' => $id ), admin_url( 'admin.php' ) ) ); ?>">
					<span><?php echo esc_html( (string) ( $g['name'] ?? $id ) ); ?></span>
					<?php echo wp_kses( $marker( $g ), self::allowed_html() ); ?>
				</a>
			<?php endforeach; ?>
			<div class="rv-nh"><?php esc_html_e( 'Manage', 'relvato' ); ?></div>
			<a class="rv-ni" role="tab" id="rv-tab-journeys" aria-controls="rv-panel-journeys" aria-selected="<?php echo 'journeys' === $active ? 'true' : 'false'; ?>" tabindex="<?php echo 'journeys' === $active ? '0' : '-1'; ?>" data-rv="journeys" href="<?php echo esc_url( add_query_arg( array( 'page' => 'relvato', 'rtab' => 'journeys' ), admin_url( 'admin.php' ) ) ); ?>"><span><?php esc_html_e( 'Monitors', 'relvato' ); ?></span></a>
			<?php if ( null !== $runs ) : ?>
				<a class="rv-ni" role="tab" id="rv-tab-runs" aria-controls="rv-panel-runs" aria-selected="<?php echo 'runs' === $active ? 'true' : 'false'; ?>" tabindex="<?php echo 'runs' === $active ? '0' : '-1'; ?>" data-rv="runs" href="<?php echo esc_url( add_query_arg( array( 'page' => 'relvato', 'rtab' => 'runs' ), admin_url( 'admin.php' ) ) ); ?>"><span><?php esc_html_e( 'Runs', 'relvato' ); ?></span></a>
			<?php endif; ?>
			<?php foreach ( null !== $runs ? array( 'settings' => __( 'Site settings', 'relvato' ) ) : array( 'runs' => __( 'Runs', 'relvato' ), 'settings' => __( 'Site settings', 'relvato' ) ) as $tab => $label ) : ?>
				<a class="rv-ni" href="<?php echo esc_url( add_query_arg( 'tab', $tab, $app ) ); ?>" target="_blank" rel="noopener"><span><?php echo esc_html( $label ); ?></span><span class="rv-mk-idle" aria-hidden="true">&#8599;</span></a>
			<?php endforeach; ?>
			<div class="rv-nh"><?php esc_html_e( 'Help', 'relvato' ); ?></div>
			<?php foreach ( self::help_links() as $label => $href ) : ?>
				<a class="rv-ni" href="<?php echo esc_url( $href ); ?>" target="_blank" rel="noopener"><span><?php echo esc_html( $label ); ?></span><span class="rv-mk-idle" aria-hidden="true">&#8599;</span></a>
			<?php endforeach; ?>
		</nav>
		<div>

		<section class="rv-panel" role="tabpanel" id="rv-panel-overview" aria-labelledby="rv-tab-overview"<?php echo 'overview' === $active ? '' : ' hidden'; ?>>
			<div class="rv-bhead">
				<div>
					<p class="rv-eyebrow"><?php esc_html_e( 'Overview by Relvato', 'relvato' ); ?></p>
					<h2 class="rv-headline"><?php esc_html_e( 'How this site is doing', 'relvato' ); ?></h2>
				</div>
				<a href="<?php echo esc_url( $app ); ?>" target="_blank" rel="noopener" class="rv-small"><?php esc_html_e( 'View in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
			</div>
			<?php
			if ( is_array( $charts ) ) {
				// One row per chart, in one panel (none when the site has no journeys yet).
				ob_start();
				$this->render_overview_charts( $charts );
				$chart_rows = (string) ob_get_clean();
				if ( '' !== trim( $chart_rows ) ) {
					echo wp_kses( '<div class="rv-csg">' . $chart_rows . '</div>', self::allowed_html() );
				}
			}
			?>
			<h3 class="rv-subhead"><?php esc_html_e( 'Monitoring groups', 'relvato' ); ?></h3>
			<div class="rv-csg">
				<?php foreach ( $groups as $g ) :
					$id = (string) ( $g['id'] ?? '' );
					$n  = (int) ( $g['checks'] ?? 0 );
					$gt = self::cs_group_tone( (string) ( $g['tone'] ?? '' ), $n );
				?>
					<a class="rv-cs-head rv-cs-link rv-t-<?php echo esc_attr( $gt ); ?>" data-rv-go="<?php echo esc_attr( $id ); ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'relvato', 'rtab' => $id ), admin_url( 'admin.php' ) ) ); ?>">
						<span class="rv-cs-ic" aria-hidden="true"><?php echo wp_kses( self::cs_icon( $gt ), self::allowed_html() ); ?></span>
						<span class="rv-cs-tx"><span class="rv-cs-tt"><?php echo esc_html( (string) ( $g['name'] ?? $id ) ); ?> <span class="rv-cs-ct"><?php /* translators: %d: number of monitors in the group. */ echo esc_html( sprintf( _n( '· %d monitor', '· %d monitors', $n, 'relvato' ), $n ) ); ?></span></span><span class="rv-cs-sm"><?php echo esc_html( (string) ( $g['summary'] ?? '' ) ); ?></span></span>
						<span class="rv-cs-bd"><?php echo esc_html( (string) ( $g['label'] ?? '' ) ); ?></span>
						<?php echo wp_kses( self::cs_chevron(), self::allowed_html() ); ?>
					</a>
				<?php endforeach; ?>
			</div>
		</section>

		<?php foreach ( $groups as $g ) :
			$id        = (string) ( $g['id'] ?? '' );
			$attention = array_values( array_filter( (array) ( $g['attention'] ?? array() ), 'is_array' ) );
			$good      = array_values( array_filter( (array) ( $g['good'] ?? array() ), 'is_array' ) );
			$changes   = array_values( array_filter( (array) ( $g['changes'] ?? array() ), 'is_array' ) );
			$wins      = array_slice( array_values( array_filter( (array) ( $g['wins'] ?? array() ), 'is_array' ) ), 0, 3 );
			$search    = array_slice( array_values( array_filter( (array) ( $g['search'] ?? array() ), 'is_array' ) ), 0, 2 );
			$radar     = 'performance' === $id ? array_values( array_filter( (array) ( $g['radar'] ?? array() ), 'is_array' ) ) : array();
			$has_rows  = $wins || $radar || $search || $attention || $good || $changes;
		?>
			<section class="rv-panel" role="tabpanel" id="rv-panel-<?php echo esc_attr( $id ); ?>" aria-labelledby="rv-tab-<?php echo esc_attr( $id ); ?>"<?php echo $id === $active ? '' : ' hidden'; ?>>
				<div class="rv-bhead">
					<div>
						<p class="rv-eyebrow"><?php /* translators: %s: monitoring group name, e.g. Security. */ printf( esc_html__( '%s &middot; overview by Relvato', 'relvato' ), esc_html( (string) ( $g['name'] ?? '' ) ) ); ?></p>
						<h2 class="rv-headline"><?php echo esc_html( (string) ( $g['headline'] ?? '' ) ); ?></h2>
					</div>
					<div class="rv-bhead-act">
						<?php echo wp_kses( $this->group_run_button( $id, (string) ( $g['name'] ?? '' ), $checks ), self::allowed_html() ); ?>
						<?php if ( ! empty( $g['href'] ) ) : ?>
							<a href="<?php echo esc_url( (string) $g['href'] ); ?>" target="_blank" rel="noopener" class="rv-small"><?php esc_html_e( 'View in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
						<?php endif; ?>
					</div>
				</div>

				<?php if ( ! empty( $g['points'] ) ) : ?>
					<ul class="rv-points">
						<?php foreach ( (array) $g['points'] as $p ) : if ( ! is_array( $p ) ) { continue; } ?>
							<li class="rv-<?php echo esc_attr( $tone( $p['tone'] ?? '' ) ); ?>"><?php echo esc_html( (string) ( $p['text'] ?? '' ) ); ?></li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>

				<?php if ( 'security' === $id && is_array( $checks ) ) { echo wp_kses( $this->quarantine_card( $checks['quarantine'] ?? null, self::open_signout_id( $checks ) ), self::allowed_html() ); } ?>
				<?php if ( $has_rows ) : ?><div class="rv-csg"><?php endif; ?>
				<?php if ( $wins ) : ?>
					<?php
					$this->cs_open(
						$id . '-wins',
						__( 'Biggest wins', 'relvato' ),
						/* translators: %s: the title of the biggest win, e.g. "Speed up the server response". */
						sprintf( __( 'Top: %s', 'relvato' ), (string) ( $wins[0]['title'] ?? '' ) ),
						'warn',
						/* translators: %d: number of suggested changes. */
						sprintf( _n( '%d change', '%d changes', count( $wins ), 'relvato' ), count( $wins ) )
					);
					?>
						<ol class="rv-wins">
							<?php foreach ( $wins as $w ) :
								$impact = (string) ( $w['impact'] ?? '' );
								$wtone  = 'high' === $impact ? 'bad' : ( 'medium' === $impact ? 'warn' : 'idle' );
								$srcs   = array();
								foreach ( (array) ( $w['sources'] ?? array() ) as $src ) {
									$srcs[] = 'field' === $src ? __( 'Real visitors', 'relvato' ) : __( 'Lab test', 'relvato' );
								}
								$meta = implode( ' · ', array_merge( array_map( 'strval', array_filter( (array) ( $w['metrics'] ?? array() ), 'is_scalar' ) ), array( implode( ' + ', $srcs ) ) ) );
								$effect = (string) ( $w['effect'] ?? '' );
							?>
								<li class="rv-w rv-<?php echo esc_attr( $wtone ); ?>">
									<span class="rv-wt"><?php echo esc_html( (string) ( $w['title'] ?? '' ) ); ?></span>
									<span class="rv-wm"><span class="rv-pill rv-<?php echo esc_attr( $wtone ); ?>"><?php echo esc_html( 'high' === $impact ? __( 'High impact', 'relvato' ) : ( 'medium' === $impact ? __( 'Medium impact', 'relvato' ) : __( 'Low impact', 'relvato' ) ) ); ?></span> <?php echo esc_html( trim( $meta, ' ·' ) ); ?></span>
									<?php if ( '' !== $effect ) : ?>
										<span class="rv-we"><?php /* translators: %s: the expected effect, e.g. "About +12 lab-score points on mobile". */ echo esc_html( sprintf( __( 'Effect: %s.', 'relvato' ), ucfirst( $effect ) ) ); ?></span>
									<?php endif; ?>
									<?php if ( ! empty( $w['evidence'] ) ) : ?>
										<ul class="rv-wv">
											<?php foreach ( (array) $w['evidence'] as $e ) : if ( ! is_scalar( $e ) ) { continue; } ?>
												<li><?php echo esc_html( (string) $e ); ?></li>
											<?php endforeach; ?>
										</ul>
									<?php endif; ?>
									<?php if ( ! empty( $w['steps'] ) ) : ?>
										<ol class="rv-ws">
											<?php foreach ( (array) $w['steps'] as $st ) : if ( ! is_scalar( $st ) ) { continue; } ?>
												<li><?php echo esc_html( (string) $st ); ?></li>
											<?php endforeach; ?>
										</ol>
									<?php endif; ?>
									<?php if ( ! empty( $w['target'] ) && is_scalar( $w['target'] ) ) : ?>
										<code class="rv-wg"><?php echo esc_html( (string) $w['target'] ); ?></code>
									<?php endif; ?>
								</li>
							<?php endforeach; ?>
						</ol>
						<?php if ( ! empty( $g['winsBasis'] ) && is_scalar( $g['winsBasis'] ) ) : ?>
							<p class="rv-wb"><?php echo esc_html( (string) $g['winsBasis'] . ' ' . __( 'Effects are estimates.', 'relvato' ) ); ?></p>
						<?php endif; ?><?php $this->cs_close(); ?>
				<?php endif; ?>
				<?php if ( $radar ) { $this->render_perf_radar( $radar ); } ?>

				<?php foreach ( $search as $s ) :
					// SEO / AEO (1.23.0): each search engine's headline numbers, written by the app from its latest check.
					$eng   = preg_replace( '/[^a-z]/', '', (string) ( $s['engine'] ?? '' ) );
					$tiles = array_slice( array_values( array_filter( (array) ( $s['tiles'] ?? array() ), 'is_array' ) ), 0, 6 );
				?>
					<?php $this->cs_open( $id . '-search-' . $eng, (string) ( $s['title'] ?? __( 'Search performance', 'relvato' ) ), (string) ( $s['summary'] ?? '' ), (string) ( $s['tone'] ?? 'info' ), (string) ( $s['badge'] ?? '' ) ); ?>
						<?php if ( $tiles ) : ?>
							<ul class="rv-st">
								<?php foreach ( $tiles as $t ) : ?>
									<li>
										<span class="rv-sl"><?php echo esc_html( (string) ( $t['label'] ?? '' ) ); ?></span>
										<span class="rv-sv"><?php echo esc_html( (string) ( $t['value'] ?? '' ) ); ?></span>
										<?php if ( ! empty( $t['sub'] ) && is_scalar( $t['sub'] ) ) : ?>
											<span class="rv-ss<?php echo in_array( $t['tone'] ?? '', array( 'good', 'warn' ), true ) ? ' rv-' . esc_attr( (string) $t['tone'] ) : ''; ?>"><?php echo esc_html( (string) $t['sub'] ); ?></span>
										<?php endif; ?>
									</li>
								<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php
						// What the summary counts ("4 things to review"), listed right here (1.32.0) — the row said it and then
						// showed only the numbers.
						$found = array_slice( array_values( array_filter( (array) ( $s['findings'] ?? array() ), 'is_array' ) ), 0, 8 );
						if ( $found ) :
						?>
							<ul class="rv-attn rv-sfind">
								<?php foreach ( $found as $f ) : ?>
									<li class="rv-<?php echo 'bad' === ( $f['tone'] ?? '' ) ? 'bad' : 'warn'; ?>">
										<span class="rv-ac"><?php echo esc_html( (string) ( $f['text'] ?? '' ) ); ?></span>
										<?php if ( ! empty( $f['sub'] ) ) : ?><span class="rv-af"><?php echo esc_html( (string) $f['sub'] ); ?></span><?php endif; ?>
									</li>
								<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php if ( ! empty( $s['href'] ) ) : ?>
							<a class="rv-al" href="<?php echo esc_url( (string) $s['href'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'See the chart, key pages and sitemaps in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
						<?php endif; ?><?php $this->cs_close(); ?>
				<?php endforeach; ?>

				<?php if ( $attention ) : ?>
					<?php
					$this->cs_open(
						$id . '-attn',
						__( 'Needs attention', 'relvato' ),
						trim( (string) ( $attention[0]['name'] ?? '' ) . ' — ' . (string) ( $attention[0]['cause'] ?? '' ), ' —' ),
						in_array( 'bad', array_column( $attention, 'tone' ), true ) ? 'bad' : 'warn',
						/* translators: %d: number of findings to review. */
						sprintf( __( '%d to review', 'relvato' ), count( $attention ) )
					);
					?>
						<ul class="rv-attn">
							<?php foreach ( $attention as $a ) : ?>
								<li class="rv-<?php echo 'bad' === ( $a['tone'] ?? '' ) ? 'bad' : 'warn'; ?>">
									<span class="rv-an"><?php echo esc_html( (string) ( $a['name'] ?? '' ) ); ?></span>
									<span class="rv-ac"><?php echo esc_html( (string) ( $a['cause'] ?? '' ) ); ?></span>
									<span class="rv-af"><?php echo esc_html( (string) ( $a['fix'] ?? '' ) ); ?></span>
									<?php if ( ! empty( $a['href'] ) ) : ?>
										<a class="rv-al" href="<?php echo esc_url( (string) $a['href'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
									<?php endif; ?>
								</li>
							<?php endforeach; ?>
						</ul><?php $this->cs_close(); ?>
				<?php endif; ?>

				<?php if ( $good ) :
					// 1.73.0: monitors on their first run (queued or running, no result yet) aren't "All good" yet.
					$first = count( array_filter( $good, static function ( $j ) { return in_array( (string) ( $j['status'] ?? '' ), array( 'queued', 'running' ), true ); } ) );
					$all_first = count( $good ) === $first;
				?>
					<?php $this->cs_open( $id . '-good', $all_first ? __( 'First run in progress', 'relvato' ) : __( 'All good', 'relvato' ), implode( ', ', array_map( static function ( $j ) { return (string) ( $j['name'] ?? '' ); }, $good ) ), $all_first ? 'run' : 'good', (string) count( $good ) ); ?>
							<table class="rv-rows"><tbody>
								<?php foreach ( $good as $j ) :
									$st = (string) ( $j['status'] ?? '' );
								?>
									<tr>
										<td class="rv-nm"><?php echo esc_html( (string) ( $j['name'] ?? '' ) ); ?>
											<?php if ( 'skipped' === $st && ! empty( $j['label'] ) ) : // 1.66.0: why it didn't judge, in the app's words (e.g. "Collecting data") ?>
												<span class="rv-pill rv-idle" style="margin-left:6px;" title="<?php echo esc_attr( (string) ( $j['hint'] ?? '' ) ); ?>"><?php echo esc_html( (string) $j['label'] ); ?></span>
											<?php elseif ( 'skipped' === $st || 'none' === $st ) : ?>
												<span class="rv-pill rv-idle" style="margin-left:6px;"><?php echo 'none' === $st ? esc_html__( 'Not run yet', 'relvato' ) : esc_html__( 'Didn&#8217;t run', 'relvato' ); ?></span>
											<?php endif; ?>
											<?php if ( ! empty( $j['pending'] ) ) : // 1.73.0: in the queue or running now (its first run, or a re-run) ?>
												<span class="rv-pill rv-run" style="margin-left:6px;"><?php echo 'running' === $j['pending'] ? esc_html__( 'Running', 'relvato' ) : esc_html__( 'Queued', 'relvato' ); ?></span>
											<?php endif; ?>
										</td>
										<td><?php echo wp_kses( $this->history_strip( (array) ( $j['history'] ?? array() ), 16 ), self::allowed_html() ); ?></td>
										<td class="rv-num"><?php echo ( isset( $j['passRate'] ) && null !== $j['passRate'] ) ? esc_html( (int) $j['passRate'] . '%' ) : '—'; ?></td>
										<td class="rv-num"><?php echo esc_html( $this->human_time( isset( $j['lastRunAt'] ) ? (string) $j['lastRunAt'] : null ) ); ?></td>
									</tr>
								<?php endforeach; ?>
							</tbody></table><?php $this->cs_close(); ?>
				<?php endif; ?>

				<?php if ( $changes ) : ?>
					<?php /* translators: %s: the latest change, as Relvato describes it. */ $this->cs_open( $id . '-changes', __( 'What changed', 'relvato' ), sprintf( __( 'And what Relvato re-checked · latest: %s', 'relvato' ), (string) ( $changes[0]['text'] ?? '' ) ), 'info', (string) count( $changes ) ); ?>
						<ul class="rv-changes">
							<?php foreach ( $changes as $c ) :
								$ct = isset( $c['tone'] ) ? $tone( $c['tone'] ) : '';
							?>
								<li class="<?php echo $ct ? esc_attr( 'rv-check rv-' . $ct ) : ''; ?>">
									<span class="rv-when"><?php echo esc_html( $this->human_time( isset( $c['at'] ) ? (string) $c['at'] : null ) ); ?></span>
									<span class="rv-mk" aria-hidden="true"></span>
									<span class="rv-txt"><?php echo esc_html( (string) ( $c['text'] ?? '' ) ); ?></span>
								</li>
							<?php endforeach; ?>
						</ul><?php $this->cs_close(); ?>
				<?php endif; ?>
				<?php if ( $has_rows ) : ?></div><?php endif; ?>
				<?php if ( ! $good && ! $attention ) : ?>
					<p style="color:var(--rv-text-3);margin:0;"><?php
					printf(
						/* translators: %1$s: opening link tag to the Relvato app, %2$s: closing link tag. */
						esc_html__( 'No monitors in this group yet — add them in the %1$sRelvato app%2$s.', 'relvato' ),
						'<a href="' . esc_url( $this->app_site_url() ) . '" target="_blank" rel="noopener">',
						'</a>'
					);
					?></p>
				<?php endif; ?>
			</section>
		<?php endforeach; ?>
		<?php $this->render_journeys_panel( $checks, 'journeys' === $active ); ?>
		<?php if ( null !== $runs ) { $this->render_runs_panel( $runs, 'runs' === $active ); } ?>
		</div>
		</div>

		<?php
	}

	/** A RUM value as the app shows it: LCP in seconds, INP in ms, CLS unitless. */
	private static function rum_fmt( string $metric, $v ): string {
		if ( 'CLS' === $metric ) {
			return number_format( (float) $v, 2 );
		}
		return 'LCP' === $metric ? number_format( (float) $v / 1000, 2 ) . ' s' : (string) round( (float) $v ) . ' ms';
	}

	/**
	 * The Overview's charts — the same as the app's Overview, from the same data (core site-health.ts): the site
	 * health hero (now / 30 days), health over time (daily / weekly; 28 days / 90 days / 6 months) and the
	 * real-user Web Vitals trend (28 / 90 days). Every variant arrives in the one cached overview payload, so the
	 * switches are plain links (?rhealth, ?rtrend, ?rrange, ?rrum) that need no new request to Relvato.
	 */
	private function render_overview_charts( array $c ): void {
		$pick   = static function ( $k, $allowed, $def ) {
			$v = isset( $_GET[ $k ] ) ? sanitize_key( wp_unslash( $_GET[ $k ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only view choice
			return in_array( $v, $allowed, true ) ? $v : $def;
		};
		$health = $pick( 'rhealth', array( 'now', '30d' ), 'now' );
		$gran   = $pick( 'rtrend', array( 'daily', 'weekly' ), 'daily' );
		$range  = $pick( 'rrange', array( '28d', '90d', '6mo' ), '28d' );
		$rumr   = $pick( 'rrum', array( '28', '90' ), '28' );
		$state  = array( 'page' => 'relvato', 'rtab' => 'overview', 'rhealth' => $health, 'rtrend' => $gran, 'rrange' => $range, 'rrum' => $rumr );
		$href   = static function ( $over ) use ( $state ) {
			return add_query_arg( array_merge( $state, $over ), admin_url( 'admin.php' ) );
		};
		$seg    = static function ( $options, $current, $key ) use ( $href ) {
			$out = '<span class="rv-seg">';
			foreach ( $options as $val => $label ) {
				$out .= '<a class="' . ( $val === $current ? 'on' : '' ) . '" href="' . esc_url( $href( array( $key => $val ) ) ) . '">' . esc_html( $label ) . '</a>';
			}
			return $out . '</span>';
		};
		$colors = array( 'passed' => 'var(--rv-good)', 'failed' => 'var(--rv-bad)', 'skipped' => 'var(--rv-text-3)', 'none' => 'var(--rv-border)' );
		if ( empty( $c['hasJourneys'] ) ) {
			return;
		}

		// ── Site health ────────────────────────────────────────────────────────────────────────────────
		$now = 'now' === $health;
		$h   = isset( $c['hero'][ $now ? 'now' : 'd30' ] ) && is_array( $c['hero'][ $now ? 'now' : 'd30' ] ) ? $c['hero'][ $now ? 'now' : 'd30' ] : array();
		$bars = array_values( array_filter( (array) ( $h['days'] ?? array() ), 'is_array' ) );
		$rate = isset( $h['rate'] ) && null !== $h['rate'] ? (float) $h['rate'] : null;
		$delta = ! $now && isset( $h['delta'] ) && null !== $h['delta'] ? (float) $h['delta'] : null;
		$checks = (int) ( $h['checks'] ?? 0 );
		$jn     = (int) ( $h['journeys'] ?? 0 );
		// 1.75.0: how many passed, and how many the rate leaves out (couldn't run / not run yet), so a 100% that
		// covers 27 of 30 monitors says so on the closed row. Servers before these counts: the old summary.
		$has_counts = $now && isset( $h['healthy'] );
		$now_sum    = __( 'Latest run of each monitor', 'relvato' );
		if ( $has_counts ) {
			$waiting = (int) ( $h['waiting'] ?? 0 );
			if ( $waiting > 0 ) {
				$now_sum = (string) ( $h['note'] ?? $now_sum );
			} else {
				$parts = array(
					$checks > 0
						/* translators: %1$d: monitors passing, %2$d: monitors with a result. */
						? sprintf( __( '%1$d of %2$d passing', 'relvato' ), (int) $h['healthy'], $checks )
						: __( 'No results yet', 'relvato' ),
				);
				$nr = (int) ( $h['notRun'] ?? 0 );
				$nv = (int) ( $h['neverRun'] ?? 0 );
				$nc = (int) ( $h['collecting'] ?? 0 ); // 1.75.1: still collecting data is ready, not "couldn't run"
				if ( $nr > 0 ) {
					/* translators: %d: number of monitors whose latest run couldn't run. */
					$parts[] = sprintf( _n( '%d couldn’t run', '%d couldn’t run', $nr, 'relvato' ), $nr );
				}
				if ( $nc > 0 ) {
					/* translators: %d: number of monitors still collecting data (e.g. real-user Web Vitals). */
					$parts[] = sprintf( _n( '%d collecting data', '%d collecting data', $nc, 'relvato' ), $nc );
				}
				if ( $nv > 0 ) {
					/* translators: %d: number of monitors that haven't run yet. */
					$parts[] = sprintf( _n( '%d not run yet', '%d not run yet', $nv, 'relvato' ), $nv );
				}
				$now_sum = implode( ' · ', $parts );
			}
		}
		?>
		<?php
		$this->cs_open(
			'ov-health',
			__( 'Monitors passing', 'relvato' ),
			$now
				? $now_sum
				/* translators: %d: number of days shown. */
				: sprintf( _n( 'All runs, last %d day', 'All runs, last %d days', count( $bars ), 'relvato' ), count( $bars ) ),
			null === $rate ? 'off' : ( $rate >= 95 ? 'good' : ( $rate >= 80 ? 'warn' : 'bad' ) ),
			null === $rate ? '' : number_format( $rate, 1 ) . '%'
		);
		?>
		<div class="rv-chart">
			<div class="rv-chead">
				<div class="rv-ctitle"><?php esc_html_e( 'Monitors passing', 'relvato' ); ?> <span>&middot; <?php echo $now ? esc_html__( 'now', 'relvato' ) : esc_html( /* translators: %d: number of days shown. */ sprintf( _n( 'last %d days', 'last %d days', count( $bars ), 'relvato' ), count( $bars ) ) ); ?></span></div>
				<div class="rv-ctools">
					<span class="rv-legend"><span><i class="rv-sw" style="background:var(--rv-good)"></i><?php esc_html_e( 'Pass', 'relvato' ); ?></span><span><i class="rv-sw" style="background:var(--rv-bad)"></i><?php esc_html_e( 'Issue found', 'relvato' ); ?></span><span><i class="rv-sw" style="background:var(--rv-text-3);opacity:.5"></i><?php echo $now ? esc_html__( 'Flaky', 'relvato' ) : esc_html__( 'Couldn&#8217;t run', 'relvato' ); ?></span></span>
					<?php echo wp_kses( $seg( array( 'now' => __( 'Now', 'relvato' ), '30d' => __( '30 days', 'relvato' ) ), $health, 'rhealth' ), self::allowed_html() ); ?>
				</div>
			</div>
			<div class="rv-hero">
				<div>
					<div class="rv-small" style="color:var(--rv-text-2)"><?php echo $now ? esc_html__( 'Passing now', 'relvato' ) : esc_html__( 'Runs passing', 'relvato' ); ?></div>
					<div style="display:flex;align-items:baseline;gap:8px">
						<span class="rv-big"><?php echo null === $rate ? '&mdash;' : esc_html( number_format( $rate, 1 ) . '%' ); ?></span>
						<?php if ( null !== $delta && abs( $delta ) >= 0.1 ) : ?>
							<span class="<?php echo $delta >= 0 ? 'rv-vg' : 'rv-vb'; ?>" style="font-size:12px"><?php echo ( $delta >= 0 ? '&#9650; ' : '&#9660; ' ) . esc_html( number_format( abs( $delta ), 1 ) ); ?></span>
						<?php endif; ?>
					</div>
					<div class="rv-small"><?php
					echo esc_html(
						$now
							? ( $has_counts
								/* translators: %1$d: monitors passing, %2$d: monitors with a result. */
								? sprintf( __( '%1$d of %2$d passing · latest run each', 'relvato' ), (int) $h['healthy'], $checks )
								/* translators: %1$d: monitors with a result, %2$d: monitors enabled. */
								: sprintf( _n( '%1$d of %2$d monitor · latest run each', '%1$d of %2$d monitors · latest run each', $jn, 'relvato' ), $checks, $jn ) )
							/* translators: %d: number of runs. */
							: sprintf( _n( '%d run', '%d runs', $checks, 'relvato' ), $checks )
					);
					?></div>
					<?php if ( ! empty( $h['note'] ) ) : ?><div class="rv-small"><?php echo esc_html( (string) $h['note'] ); ?></div><?php endif; ?>
				</div>
				<div class="rv-bars" role="img" aria-label="<?php echo esc_attr( $now ? __( 'Current status per enabled monitor', 'relvato' ) : /* translators: %d: number of days shown. */ sprintf( _n( 'Runs passing per day, last %d day', 'Runs passing per day, last %d days', count( $bars ), 'relvato' ), count( $bars ) ) ); ?>">
					<?php
					$day_status = array( 'passed' => __( 'all passed', 'relvato' ), 'failed' => __( 'issue found', 'relvato' ), 'skipped' => __( 'nothing could run', 'relvato' ), 'none' => __( 'no runs', 'relvato' ) );
					foreach ( $bars as $b ) :
						$st = in_array( $b['status'] ?? '', array( 'passed', 'failed', 'skipped', 'none' ), true ) ? $b['status'] : 'none';
						$tt = isset( $b['title'] ) ? (string) $b['title'] : ( substr( (string) ( $b['date'] ?? '' ), 0, 10 ) . ' · ' . $day_status[ $st ] );
					?>
						<span title="<?php echo esc_attr( $tt ); ?>" style="background:<?php echo esc_attr( $colors[ $st ] ); ?>;opacity:<?php echo 'none' === $st ? '.5' : ( 'skipped' === $st ? '.4' : '.9' ); ?>"></span>
					<?php endforeach; ?>
				</div>
			</div>
		</div>
		<?php $this->cs_close(); ?>
		<?php

		// ── Health over time ───────────────────────────────────────────────────────────────────────────
		$tr     = isset( $c['trend'][ $gran . '-' . $range ] ) && is_array( $c['trend'][ $gran . '-' . $range ] ) ? $c['trend'][ $gran . '-' . $range ] : array();
		$pts    = array_values( array_filter( (array) ( $tr['points'] ?? array() ), 'is_array' ) );
		$first  = null;
		foreach ( $pts as $i => $pt ) {
			if ( null !== ( $pt[1] ?? null ) ) {
				$first = $i;
				break;
			}
		}
		$shown  = null === $first ? $pts : array_slice( $pts, $first );
		$with   = array_values( array_filter( $shown, static function ( $pt ) { return null !== ( $pt[1] ?? null ); } ) );
		if ( null !== $first && $first > 0 && count( $with ) >= 2 ) {
			$hist = 'daily' === $gran
				/* translators: %d: number of days with runs. */
				? sprintf( _n( '%d day of history so far', '%d days of history so far', count( $with ), 'relvato' ), count( $with ) )
				/* translators: %d: number of weeks with runs. */
				: sprintf( _n( '%d week of history so far', '%d weeks of history so far', count( $with ), 'relvato' ), count( $with ) );
		} else {
			/* translators: %s: the range shown, e.g. 28d. */
			$hist = sprintf( __( 'last %s', 'relvato' ), (string) ( $tr['rangeLabel'] ?? '' ) );
		}
		?>
		<?php
		$lastv = $with ? (float) $with[ count( $with ) - 1 ][1] : null;
		$this->cs_open(
			'ov-trend',
			__( 'Passing over time', 'relvato' ),
			/* translators: %s: the latest percentage of monitors passing, without the % sign. */
			( null === $lastv ? __( 'No history yet', 'relvato' ) : sprintf( __( 'Latest %s%%', 'relvato' ), round( $lastv ) ) ) . ' · ' . $hist,
			null === $lastv ? 'off' : ( $lastv >= 95 ? 'good' : ( $lastv >= 80 ? 'warn' : 'bad' ) )
		);
		?>
		<div class="rv-chart">
			<div class="rv-chead">
				<div class="rv-ctitle"><?php esc_html_e( 'Passing over time', 'relvato' ); ?> <span>&middot; <?php echo esc_html( $hist ); ?></span></div>
				<div class="rv-ctools">
					<?php if ( count( $with ) >= 2 ) : ?>
						<span class="rv-legend"><span><i style="width:14px;height:2px;background:var(--rv-accent);display:inline-block"></i><?php esc_html_e( 'Health', 'relvato' ); ?></span><span><i style="width:14px;border-top:2px dashed var(--rv-accent-2);display:inline-block"></i><?php echo esc_html( (string) ( $tr['avgLabel'] ?? '' ) ); ?></span></span>
					<?php endif; ?>
					<?php echo wp_kses( $seg( array( '28d' => __( '28 days', 'relvato' ), '90d' => __( '90 days', 'relvato' ), '6mo' => __( '6 months', 'relvato' ) ), $range, 'rrange' ), self::allowed_html() ); ?>
					<?php echo wp_kses( $seg( array( 'daily' => __( 'Daily', 'relvato' ), 'weekly' => __( 'Weekly', 'relvato' ) ), $gran, 'rtrend' ), self::allowed_html() ); ?>
				</div>
			</div>
			<?php if ( count( $with ) < 2 ) : ?>
				<p class="rv-small" style="margin:14px 2px"><?php esc_html_e( 'Not enough history yet — this chart fills in as runs accumulate.', 'relvato' ); ?></p>
			<?php else :
				$W = 760; $H = 180; $pl = 34; $pr = 12; $pt0 = 14; $pb = 26;
				$pw = $W - $pl - $pr; $ph = $H - $pt0 - $pb; $n = count( $shown ); $yb = $pt0 + $ph;
				$x = static function ( $i ) use ( $n, $pl, $pw ) { return $n > 1 ? $pl + ( $i / ( $n - 1 ) ) * $pw : $pl + $pw / 2; };
				$y = static function ( $v ) use ( $pt0, $ph ) { return $pt0 + ( 1 - (float) $v / 100 ) * $ph; };
				$path = static function ( $col ) use ( $shown, $x, $y ) {
					$d = ''; $pts = array();
					foreach ( $shown as $i => $pt ) {
						if ( null === ( $pt[ $col ] ?? null ) ) {
							continue;
						}
						$d    .= ( '' === $d ? 'M' : ' L' ) . round( $x( $i ), 1 ) . ' ' . round( $y( $pt[ $col ] ), 1 );
						$pts[] = array( $i, (float) $pt[ $col ] );
					}
					return array( $d, $pts );
				};
				list( $hd, $hp ) = $path( 1 );
				list( $ad )      = $path( 3 );
				$last = end( $hp );
				$area = $hd . ' L' . round( $x( $last[0] ), 1 ) . ' ' . $yb . ' L' . round( $x( $hp[0][0] ), 1 ) . ' ' . $yb . ' Z';
				$ly   = $y( $last[1] );
				$xl   = array_values( array_unique( array( 0, (int) round( ( $n - 1 ) * 0.25 ), (int) round( ( $n - 1 ) * 0.5 ), (int) round( ( $n - 1 ) * 0.75 ), $n - 1 ) ) );
			?>
				<svg viewBox="0 0 <?php echo (int) $W; ?> <?php echo (int) $H; ?>" width="100%" style="display:block;height:auto" role="img" aria-label="<?php /* translators: %1$s: daily or weekly, %2$s: the range shown (e.g. "last 28d"), %3$s: the latest percentage of monitors passing, without the % sign. */ echo esc_attr( sprintf( __( 'Monitors passing, %1$s, %2$s. Latest %3$s%%.', 'relvato' ), 'daily' === $gran ? __( 'daily', 'relvato' ) : __( 'weekly', 'relvato' ), $hist, round( $last[1] ) ) ); ?>">
					<?php foreach ( array( 0, 50, 100 ) as $g ) : ?>
						<line x1="<?php echo (int) $pl; ?>" y1="<?php echo esc_attr( (string) $y( $g ) ); ?>" x2="<?php echo (int) ( $W - $pr ); ?>" y2="<?php echo esc_attr( (string) $y( $g ) ); ?>" style="stroke:var(--rv-border)"/>
						<text x="<?php echo (int) ( $pl - 6 ); ?>" y="<?php echo esc_attr( (string) ( $y( $g ) + 3.5 ) ); ?>" text-anchor="end" font-size="10.5" style="fill:var(--rv-text-3)"><?php echo (int) $g; ?></text>
					<?php endforeach; ?>
					<path d="<?php echo esc_attr( $area ); ?>" style="fill:var(--rv-accent)" fill-opacity=".08"/>
					<path d="<?php echo esc_attr( $ad ); ?>" fill="none" style="stroke:var(--rv-accent-2)" stroke-width="1.75" stroke-dasharray="4 3" stroke-linejoin="round" stroke-linecap="round"/>
					<path d="<?php echo esc_attr( $hd ); ?>" fill="none" style="stroke:var(--rv-accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
					<?php if ( $n <= 40 ) : foreach ( $hp as $p ) : ?>
						<circle cx="<?php echo esc_attr( (string) round( $x( $p[0] ), 1 ) ); ?>" cy="<?php echo esc_attr( (string) round( $y( $p[1] ), 1 ) ); ?>" r="2" style="fill:var(--rv-accent)" opacity=".55"/>
					<?php endforeach; endif; ?>
					<circle cx="<?php echo esc_attr( (string) round( $x( $last[0] ), 1 ) ); ?>" cy="<?php echo esc_attr( (string) round( $ly, 1 ) ); ?>" r="3.6" style="fill:var(--rv-accent);stroke:var(--rv-card)" stroke-width="1.5"/>
					<text x="<?php echo esc_attr( (string) round( $x( $last[0] ), 1 ) ); ?>" y="<?php echo esc_attr( (string) round( $ly - 8 < $pt0 + 6 ? $ly + 16 : $ly - 8, 1 ) ); ?>" text-anchor="end" font-size="12" font-weight="700" style="fill:var(--rv-text)"><?php echo (int) round( $last[1] ); ?>%</text>
					<?php foreach ( $xl as $i ) : ?>
						<text x="<?php echo esc_attr( (string) round( $x( $i ), 1 ) ); ?>" y="<?php echo (int) ( $H - 8 ); ?>" text-anchor="<?php echo 0 === $i ? 'start' : ( $n - 1 === $i ? 'end' : 'middle' ); ?>" font-size="10.5" style="fill:var(--rv-text-3)"><?php echo esc_html( (string) ( $shown[ $i ][0] ?? '' ) ); ?></text>
					<?php endforeach; ?>
					<?php foreach ( $shown as $i => $pt ) : ?>
						<circle cx="<?php echo esc_attr( (string) round( $x( $i ), 1 ) ); ?>" cy="<?php echo esc_attr( (string) round( null !== ( $pt[1] ?? null ) ? $y( $pt[1] ) : $yb, 1 ) ); ?>" r="9" fill="transparent"><title><?php
						echo esc_html(
							(string) $pt[0] . ' · '
							/* translators: %s: health percentage, without the % sign. */
							. ( null !== ( $pt[1] ?? null ) ? sprintf( __( '%s%% healthy', 'relvato' ), round( $pt[1] ) ) : __( 'no runs', 'relvato' ) )
							/* translators: %d: number of monitors that ran. */
							. ( ! empty( $pt[2] ) ? ' ' . sprintf( _n( '(%d monitor)', '(%d monitors)', (int) $pt[2], 'relvato' ), (int) $pt[2] ) : '' )
						);
						?></title></circle>
					<?php endforeach; ?>
				</svg>
			<?php endif; ?>
		</div>
		<?php $this->cs_close(); ?>
		<?php

		// ── Real-user Web Vitals ───────────────────────────────────────────────────────────────────────
		$rum = isset( $c['rum'] ) && is_array( $c['rum'] ) ? $c['rum'] : null;
		if ( ! $rum || empty( $rum['series'] ) ) {
			return;
		}
		$days   = array_values( (array) ( $rum['days'] ?? array() ) );
		$start  = max( 0, count( $days ) - (int) $rumr );
		$series = array();
		foreach ( (array) $rum['series'] as $srs ) {
			if ( is_array( $srs ) ) {
				$srs['p75'] = array_slice( array_values( (array) ( $srs['p75'] ?? array() ) ), $start );
				$series[]   = $srs;
			}
		}
		$days = array_slice( $days, $start );
		$from = count( $days );
		foreach ( $days as $i => $d ) {
			foreach ( $series as $srs ) {
				if ( null !== ( $srs['p75'][ $i ] ?? null ) ) {
					$from = $i;
					break 2;
				}
			}
		}
		$days = array_slice( $days, $from );
		foreach ( $series as $k => $srs ) {
			$series[ $k ]['p75'] = array_slice( $srs['p75'], $from );
		}
		$thr     = array( 'LCP' => array( 2500, 4000 ), 'INP' => array( 200, 500 ), 'CLS' => array( 0.1, 0.25 ) );
		$sub     = array( 'LCP' => __( 'Loading', 'relvato' ), 'INP' => __( 'Responsiveness', 'relvato' ), 'CLS' => __( 'Visual stability', 'relvato' ) );
		$devices = array( 'mobile' => array( __( 'Mobile', 'relvato' ), 'var(--rv-accent)' ), 'desktop' => array( __( 'Desktop', 'relvato' ), 'var(--rv-series-2)' ) );
		$rating  = static function ( $m, $v ) use ( $thr ) { return $v <= $thr[ $m ][0] ? 'rv-vg' : ( $v <= $thr[ $m ][1] ? 'rv-vw' : 'rv-vb' ); };
		$present = array_values( array_unique( array_map( static function ( $srs ) { return (string) ( $srs['device'] ?? '' ); }, $series ) ) );
		?>
		<?php
		// The worst latest p75 across metrics and devices sets the row's tone.
		$worst = 0;
		foreach ( $series as $srs ) {
			$m0 = (string) ( $srs['metric'] ?? '' );
			if ( ! isset( $thr[ $m0 ] ) ) {
				continue;
			}
			for ( $k = count( $srs['p75'] ) - 1; $k >= 0; $k-- ) {
				if ( null !== $srs['p75'][ $k ] ) {
					$r0    = $rating( $m0, (float) $srs['p75'][ $k ] );
					$worst = max( $worst, 'rv-vb' === $r0 ? 2 : ( 'rv-vw' === $r0 ? 1 : 0 ) );
					break;
				}
			}
		}
		$enough = count( $days ) >= 2;
		$window = (int) ( $rum['windowDays'] ?? 7 );
		$this->cs_open(
			'ov-rum',
			__( 'Real-user performance', 'relvato' ),
			/* translators: %d: number of days each point covers. */
			sprintf( _n( 'p75 of the trailing %d days · all pages', 'p75 of the trailing %d days · all pages', $window, 'relvato' ), $window ),
			$enough ? array( 'good', 'warn', 'bad' )[ $worst ] : 'info',
			$enough ? array( __( 'Good', 'relvato' ), __( 'Needs improvement', 'relvato' ), __( 'Poor', 'relvato' ) )[ $worst ] : __( 'Collecting', 'relvato' )
		);
		?>
		<div class="rv-chart">
			<div class="rv-chead">
				<div class="rv-ctitle"><?php esc_html_e( 'Real-user performance', 'relvato' ); ?> <span>&middot; <?php /* translators: %d: number of days each point covers. */ echo esc_html( sprintf( _n( 'p75 of the trailing %d days', 'p75 of the trailing %d days', $window, 'relvato' ), $window ) ); ?> &middot; <?php esc_html_e( 'all pages', 'relvato' ); ?> &middot; <?php esc_html_e( 'dashed = good / poor', 'relvato' ); ?></span></div>
				<div class="rv-ctools">
					<?php if ( count( $present ) > 1 ) : ?>
						<span class="rv-legend"><?php foreach ( $devices as $dk => $dv ) : if ( in_array( $dk, $present, true ) ) : ?><span><i style="width:14px;height:2px;background:<?php echo esc_attr( $dv[1] ); ?>;display:inline-block"></i><?php echo esc_html( $dv[0] ); ?></span><?php endif; endforeach; ?></span>
					<?php endif; ?>
					<?php echo wp_kses( $seg( array( '28' => __( '28 days', 'relvato' ), '90' => __( '90 days', 'relvato' ) ), $rumr, 'rrum' ), self::allowed_html() ); ?>
				</div>
			</div>
			<?php if ( count( $days ) < 2 ) : ?>
				<p class="rv-small" style="margin:14px 2px"><?php /* translators: %1$d: minimum number of real-visitor samples, %2$d: number of days. */ echo esc_html( sprintf( _n( 'Not enough real-visitor history yet — each point needs %1$d+ samples over %2$d days.', 'Not enough real-visitor history yet — each point needs %1$d+ samples over %2$d days.', $window, 'relvato' ), (int) ( $rum['minSamples'] ?? 0 ), $window ) ); ?></p>
			<?php else : ?>
				<div class="rv-rum">
					<?php foreach ( array( 'LCP', 'INP', 'CLS' ) as $m ) :
						$ms = array_values( array_filter( $series, static function ( $srs ) use ( $m ) { return ( $srs['metric'] ?? '' ) === $m; } ) );
						if ( ! $ms ) {
							continue;
						}
						$W = 320; $H = 172; $pl = 40; $pr = 10; $pt0 = 10; $pb = 22;
						$pw = $W - $pl - $pr; $ph = $H - $pt0 - $pb; $n = count( $days );
						$vals = array();
						foreach ( $ms as $srs ) {
							foreach ( $srs['p75'] as $v ) {
								if ( null !== $v ) {
									$vals[] = (float) $v;
								}
							}
						}
						$ymax = max( $thr[ $m ][1] * 1.12, ( $vals ? max( $vals ) : 0 ) * 1.1 );
						$x    = static function ( $i ) use ( $n, $pl, $pw ) { return $n > 1 ? $pl + ( $i / ( $n - 1 ) ) * $pw : $pl + $pw / 2; };
						$y    = static function ( $v ) use ( $pt0, $ph, $ymax ) { return $pt0 + ( 1 - min( (float) $v, $ymax ) / $ymax ) * $ph; };
					?>
						<div>
							<div class="rv-rum-h">
								<span><b><?php echo esc_html( $m ); ?></b> <span class="rv-small"><?php echo esc_html( $sub[ $m ] ); ?></span></span>
								<span class="rv-rum-v">
									<?php foreach ( $devices as $dk => $dv ) :
										foreach ( $ms as $srs ) {
											if ( ( $srs['device'] ?? '' ) !== $dk ) {
												continue;
											}
											$lv = null;
											for ( $i = count( $srs['p75'] ) - 1; $i >= 0; $i-- ) {
												if ( null !== $srs['p75'][ $i ] ) {
													$lv = (float) $srs['p75'][ $i ];
													break;
												}
											}
											if ( null !== $lv ) {
												echo '<span title="' . esc_attr( $dv[0] ) . '"><i class="rv-sw" style="background:' . esc_attr( $dv[1] ) . '"></i> <span class="' . esc_attr( $rating( $m, $lv ) ) . '">' . esc_html( self::rum_fmt( $m, $lv ) ) . '</span></span>';
											}
										}
									endforeach; ?>
								</span>
							</div>
							<svg viewBox="0 0 <?php echo (int) $W; ?> <?php echo (int) $H; ?>" width="100%" style="display:block;height:auto" role="img" aria-label="<?php /* translators: %1$s: metric (LCP, INP or CLS), %2$d: number of days shown. */ echo esc_attr( sprintf( _n( '%1$s real-user p75 over %2$d days', '%1$s real-user p75 over %2$d days', $n, 'relvato' ), $m, $n ) ); ?>">
								<rect x="<?php echo (int) $pl; ?>" y="<?php echo esc_attr( (string) round( $y( $ymax ), 1 ) ); ?>" width="<?php echo (int) $pw; ?>" height="<?php echo esc_attr( (string) max( 0, round( $y( $thr[ $m ][1] ) - $y( $ymax ), 1 ) ) ); ?>" style="fill:var(--rv-bad)" fill-opacity=".07"/>
								<?php foreach ( $thr[ $m ] as $g ) : ?>
									<line x1="<?php echo (int) $pl; ?>" x2="<?php echo (int) ( $W - $pr ); ?>" y1="<?php echo esc_attr( (string) round( $y( $g ), 1 ) ); ?>" y2="<?php echo esc_attr( (string) round( $y( $g ), 1 ) ); ?>" style="stroke:var(--rv-border-strong)" stroke-dasharray="3 3"/>
									<text x="<?php echo (int) ( $pl - 5 ); ?>" y="<?php echo esc_attr( (string) round( $y( $g ) + 3.5, 1 ) ); ?>" text-anchor="end" font-size="9.5" style="fill:var(--rv-text-3)"><?php echo esc_html( self::rum_fmt( $m, $g ) ); ?></text>
								<?php endforeach; ?>
								<line x1="<?php echo (int) $pl; ?>" x2="<?php echo (int) ( $W - $pr ); ?>" y1="<?php echo esc_attr( (string) round( $y( 0 ), 1 ) ); ?>" y2="<?php echo esc_attr( (string) round( $y( 0 ), 1 ) ); ?>" style="stroke:var(--rv-border)"/>
								<?php foreach ( $devices as $dk => $dv ) :
									foreach ( $ms as $srs ) {
										if ( ( $srs['device'] ?? '' ) !== $dk ) {
											continue;
										}
										$d = ''; $pen = false; $end = null;
										foreach ( $srs['p75'] as $i => $v ) {
											if ( null === $v ) {
												$pen = false;
												continue;
											}
											$d  .= ( $pen ? 'L' : 'M' ) . round( $x( $i ), 1 ) . ' ' . round( $y( $v ), 1 ) . ' ';
											$pen = true;
											$end = array( $i, $v );
										}
										echo '<path d="' . esc_attr( trim( $d ) ) . '" fill="none" stroke="' . esc_attr( $dv[1] ) . '" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>';
										if ( $end ) {
											echo '<circle cx="' . esc_attr( (string) round( $x( $end[0] ), 1 ) ) . '" cy="' . esc_attr( (string) round( $y( $end[1] ), 1 ) ) . '" r="3.5" style="fill:' . esc_attr( $dv[1] ) . ';stroke:var(--rv-card)" stroke-width="2"/>';
										}
									}
								endforeach; ?>
								<?php foreach ( array_values( array_unique( array( 0, (int) round( ( $n - 1 ) / 2 ), $n - 1 ) ) ) as $i ) : ?>
									<text x="<?php echo esc_attr( (string) round( $x( $i ), 1 ) ); ?>" y="<?php echo (int) ( $H - 6 ); ?>" text-anchor="<?php echo 0 === $i ? 'start' : ( $n - 1 === $i ? 'end' : 'middle' ); ?>" font-size="9.5" style="fill:var(--rv-text-3)"><?php echo esc_html( gmdate( 'M j', (int) strtotime( (string) $days[ $i ] . ' 00:00:00 UTC' ) ) ); ?></text>
								<?php endforeach; ?>
							</svg>
						</div>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>
		</div>
		<?php $this->cs_close(); ?>
		<?php
	}

	/**
	 * Relvato → Dashboard: a READ-ONLY mirror of the site's overview from the app (journeys, statuses,
	 * pass rates, recent runs) plus a prominent link to the full dashboard. Nothing here is actionable —
	 * running checks, reviewing what they found, and managing journeys all happen in the app.
	 */
	/**
	 * WordPress's time zone as an IANA name Relvato can use (1.59.0, the onboarding's "when they run"). A named zone is
	 * passed as is; a whole-hour UTC offset ("+03:00", from Settings → General) becomes its Etc/GMT zone (sign inverted,
	 * as tz data defines it); anything else is empty — Relvato then uses the account's time zone, and the screen says so.
	 */
	public static function iana_timezone( string $wp_tz ): string {
		if ( 'UTC' === $wp_tz || preg_match( '#^[A-Za-z]+(?:/[A-Za-z0-9_+\-]+)+$#', $wp_tz ) ) {
			return $wp_tz;
		}
		if ( preg_match( '/^([+-])(\d{1,2}):00$/', $wp_tz, $m ) ) {
			$h = (int) $m[2];
			if ( 0 === $h ) {
				return 'UTC';
			}
			if ( $h <= 12 ) {
				return 'Etc/GMT' . ( '+' === $m[1] ? '-' : '+' ) . $h;
			}
		}
		return '';
	}

	/** One monitor in the onboarding's plan: its name, what it still needs, and how it lands (added / plan / set up). */
	private static function onboarding_plan_item( array $i ): string {
		$status = (string) ( $i['status'] ?? '' );
		if ( 'add' === $status ) {
			$tag = '<span class="rv-ob-st rv-ob-st-add">' . esc_html__( 'added', 'relvato' ) . '</span>';
		} elseif ( 'needs-plan' === $status ) {
			/* translators: %s: a Relvato plan name, e.g. "Business". */
			$tag = '<span class="rv-ob-st rv-ob-st-plan">' . esc_html( sprintf( __( '%s plan', 'relvato' ), (string) ( $i['minPlan'] ?? '' ) ) ) . '</span>';
		} else {
			$tag = '<span class="rv-ob-st rv-ob-st-setup">' . esc_html__( 'set up next', 'relvato' ) . '</span>';
		}
		$note = ! empty( $i['note'] ) ? '<small>' . esc_html( (string) $i['note'] ) . '</small>' : '';
		return '<li class="rv-ob-pi" data-key="' . esc_attr( (string) ( $i['key'] ?? '' ) ) . '" data-status="' . esc_attr( $status ) . '"><span>' . esc_html( (string) ( $i['label'] ?? '' ) ) . $note . '</span>' . $tag . '</li>';
	}

	/**
	 * "Your monitoring plan" (both steps): every goal's monitors, those of the goals not chosen hidden — admin.js shows
	 * them as goals are ticked, and adds up the runs — then the basics every plan includes, and the runs one full pass
	 * takes against the plan's monthly runs.
	 */
	private static function onboarding_plan_panel( array $ob, array $chosen ): string {
		$quota = (int) ( $ob['plan']['quota'] ?? 0 );
		$add   = array();
		$out   = '<aside class="rv-ob-plan" aria-label="' . esc_attr__( 'Your monitoring plan', 'relvato' ) . '" data-rv-ob-plan data-quota="' . esc_attr( (string) $quota ) . '">'
			. '<h3 class="rv-ob-ph3">' . esc_html__( 'Your monitoring plan', 'relvato' ) . '</h3>'
			. '<p class="rv-ob-empty" data-rv-ob-empty' . ( $chosen ? ' hidden' : '' ) . '>' . esc_html__( 'Tick what matters on the left — the monitors that cover it appear here.', 'relvato' ) . '</p>';
		foreach ( (array) ( $ob['goals'] ?? array() ) as $g ) {
			if ( ! is_array( $g ) || empty( $g['items'] ) ) {
				continue;
			}
			$on   = in_array( (string) ( $g['id'] ?? '' ), $chosen, true );
			$out .= '<div class="rv-ob-pg" data-rv-plan-goal="' . esc_attr( (string) $g['id'] ) . '"' . ( $on ? '' : ' hidden' ) . '><div class="rv-ob-gh">' . esc_html( (string) ( $g['group'] ?? '' ) ) . '</div><ul>';
			foreach ( (array) $g['items'] as $i ) {
				if ( is_array( $i ) ) {
					$out .= self::onboarding_plan_item( $i );
					if ( $on && 'add' === ( $i['status'] ?? '' ) ) {
						$add[ (string) $i['key'] ] = true;
					}
				}
			}
			$out .= '</ul></div>';
		}
		$basics = isset( $ob['basics'] ) && is_array( $ob['basics'] ) ? $ob['basics'] : array();
		$out   .= '<div class="rv-ob-pg"><div class="rv-ob-gh">' . esc_html( (string) ( $basics['name'] ?? '' ) ) . '</div><ul>';
		foreach ( (array) ( $basics['items'] ?? array() ) as $i ) {
			if ( is_array( $i ) ) {
				$out .= self::onboarding_plan_item( $i );
				if ( 'add' === ( $i['status'] ?? '' ) ) {
					$add[ (string) $i['key'] ] = true;
				}
			}
		}
		$runs = count( $add );
		$pct  = $quota > 0 ? min( 100, (int) round( $runs / $quota * 100 ) ) : 0;
		/* translators: %1$s: runs one full pass of the monitors takes, %2$s: the plan's runs a month. */
		$tpl  = __( '%1$s of %2$s monthly runs', 'relvato' );
		$free = 'free' === ( $ob['plan']['tier'] ?? '' );
		$out .= '</ul></div><div class="rv-ob-budget"><div class="rv-ob-row"><span>' . esc_html__( 'One full run', 'relvato' ) . '</span>'
			. '<span data-rv-ob-runs data-tpl="' . esc_attr( $tpl ) . '">' . esc_html( sprintf( $tpl, number_format_i18n( $runs ), number_format_i18n( $quota ) ) ) . '</span></div>'
			. '<div class="rv-ob-bar"><i data-rv-ob-bar style="width:' . esc_attr( (string) $pct ) . '%"></i></div><p>'
			. ( $free
				? esc_html__( 'On Free, monitors run when you press Run or weekly — this first one starts as soon as you turn them on. Pro re-runs them after every update.', 'relvato' )
				: esc_html__( 'Their first run starts as soon as you turn them on; then they re-run after every update, and on the schedule you set.', 'relvato' ) )
			. '</p></div></aside>';
		return $out;
	}

	/**
	 * The onboarding (1.59.0) — the app's goals → schedule setup, inside wp-admin, shown instead of the dashboard while
	 * the site has nothing set up (Relvato decides: the checks payload's `onboarding`). Pure: the request's choices come
	 * in `$state` (step, chosen goals, whether to skip waiting) and the URLs / nonce field in `$ctx`, so it renders the
	 * same in tests. Step 1 is a GET form (choosing changes nothing), step 2 posts start_goals; "I'll pick monitors
	 * myself" posts finish_setup. Everything works without JavaScript; admin.js adds the live plan and the reload
	 * when learning ends.
	 */
	public static function onboarding_markup( array $ob, array $state, array $ctx ): string {
		$offered = array();
		foreach ( (array) ( $ob['goals'] ?? array() ) as $g ) {
			if ( is_array( $g ) && isset( $g['id'] ) ) {
				$offered[] = (string) $g['id'];
			}
		}
		$chosen   = array_values( array_intersect( $offered, array_map( 'strval', (array) ( $state['goals'] ?? array() ) ) ) );
		$step     = ( 'when' === ( $state['step'] ?? '' ) && $chosen ) ? 'when' : 'goals';
		$learning = ! empty( $ob['learning'] ) && empty( $state['continue'] );
		$skip     = '<form method="post" action="' . esc_url( (string) $ctx['post_url'] ) . '" id="rv-ob-skip" class="rv-ob-skipform">'
			. '<input type="hidden" name="action" value="relvato_check"><input type="hidden" name="op" value="finish_setup">' . $ctx['nonce_field'] . '</form>';
		$head = '<div class="rv-ob-head"><h2 class="rv-ob-title" id="rv-ob-title">' . esc_html__( 'Set up monitoring', 'relvato' ) . '</h2>';

		if ( $learning ) {
			$out = '<section class="rv-ob rv-ob-learn" aria-labelledby="rv-ob-title" data-rv-learning data-rv-ob-nonce="' . esc_attr( (string) $ctx['status_nonce'] ) . '">'
				. $head . '<p class="rv-sub">' . esc_html__( 'Connected to Relvato. Getting to know the site first, so the plan fits what it runs.', 'relvato' ) . '</p></div>'
				. '<div class="rv-ob-card" role="status" aria-live="polite"><p class="rv-ob-wait"><span class="rv-ob-spin" aria-hidden="true"></span><b>' . esc_html__( 'Getting to know your site…', 'relvato' ) . '</b></p>'
				. '<ul class="rv-ob-learnlist"><li>' . esc_html__( 'Reading your pages', 'relvato' ) . '</li><li>' . esc_html__( 'Looking for WooCommerce and its payment methods', 'relvato' ) . '</li><li>' . esc_html__( 'Finding your forms', 'relvato' ) . '</li><li>' . esc_html__( 'Checking the login and account pages', 'relvato' ) . '</li></ul>'
				. '<p class="rv-sub">' . esc_html__( 'This page moves on by itself — usually within a minute or two.', 'relvato' ) . '</p>';
			if ( ! empty( $state['slow'] ) ) {
				$out .= '<p class="rv-note">' . esc_html__( 'Taking longer than usual.', 'relvato' ) . ' <a href="' . esc_url( (string) $ctx['continue_url'] ) . '">' . esc_html__( 'Continue without waiting', 'relvato' ) . '</a> — ' . esc_html__( 'the plan just won\'t be tailored to the site yet.', 'relvato' ) . '</p>';
			}
			return $out . '<p class="rv-ob-foot">' . esc_html__( 'Relvato only reads public pages and what the plugin reports — nothing on the site changes.', 'relvato' ) . '</p></div></section>';
		}

		$steps = '<ol class="rv-ob-steps" aria-label="' . esc_attr__( 'Setup steps', 'relvato' ) . '">'
			. '<li class="' . ( 'goals' === $step ? 'cur' : 'done' ) . '"' . ( 'goals' === $step ? ' aria-current="step"' : '' ) . '><span class="rv-ob-n" aria-hidden="true">' . ( 'goals' === $step ? '1' : '&#10003;' ) . '</span>' . esc_html__( 'What to watch', 'relvato' ) . '</li>'
			. '<li class="' . ( 'when' === $step ? 'cur' : '' ) . '"' . ( 'when' === $step ? ' aria-current="step"' : '' ) . '><span class="rv-ob-n" aria-hidden="true">2</span>' . esc_html__( 'When they run', 'relvato' ) . '</li></ol>';
		$out = '<section class="rv-ob" aria-labelledby="rv-ob-title" data-rv-ob>' . $head
			. '<p class="rv-sub">' . esc_html__( 'Two quick choices, then Relvato starts watching. You can change everything later in the Monitors tab.', 'relvato' ) . '</p></div>' . $steps
			. '<div class="rv-ob-grid">';
		$skip_btn = '<button type="submit" form="rv-ob-skip" class="rv-ob-link">' . esc_html__( 'I\'ll pick monitors myself', 'relvato' ) . '</button>';

		if ( 'goals' === $step ) {
			$out .= '<form method="get" action="' . esc_url( (string) $ctx['admin_url'] ) . '" class="rv-ob-q" data-rv-ob-goals>'
				. '<input type="hidden" name="page" value="relvato"><input type="hidden" name="rv_step" value="when">'
				. ( ! empty( $state['continue'] ) ? '<input type="hidden" name="rv_continue" value="1">' : '' )
				. '<h3 class="rv-ob-h">' . esc_html__( 'What should Relvato watch for you?', 'relvato' ) . '</h3><p class="rv-sub">' . esc_html__( 'Pick everything that matters — you can change it any time.', 'relvato' ) . '</p>';
			if ( ! empty( $state['error'] ) ) {
				$out .= '<p class="rv-note rv-note-warn" role="alert">' . esc_html( (string) $state['error'] ) . '</p>';
			}
			$stack = array_filter( array_map( 'strval', (array) ( $ob['stack'] ?? array() ) ) );
			if ( $stack ) {
				$chips = '';
				foreach ( $stack as $name ) {
					$chips .= '<span class="rv-ob-chip">' . esc_html( $name ) . '</span>';
				}
				/* translators: %s: the plugins Relvato found on the site, e.g. "WooCommerce Contact Form 7", shown as chips. */
				$out .= '<p class="rv-ob-noticed">' . sprintf( esc_html__( 'We noticed %s so the plan fits your site.', 'relvato' ), $chips ) . '</p>';
			}
			$out .= '<div class="rv-ob-goals">';
			foreach ( (array) ( $ob['goals'] ?? array() ) as $g ) {
				if ( ! is_array( $g ) || ! isset( $g['id'] ) ) {
					continue;
				}
				$on   = in_array( (string) $g['id'], $chosen, true );
				$out .= '<label class="rv-ob-goal' . ( $on ? ' on' : '' ) . '"><input type="checkbox" name="rv_goals[]" value="' . esc_attr( (string) $g['id'] ) . '"' . checked( $on, true, false ) . '>'
					. '<span><b>' . esc_html( (string) ( $g['title'] ?? '' ) ) . ( ! empty( $g['isNew'] ) ? ' <em class="rv-ob-new">' . esc_html__( 'new', 'relvato' ) . '</em>' : '' ) . '</b>'
					. '<span>' . esc_html( (string) ( $g['sub'] ?? '' ) ) . '</span></span></label>';
			}
			$out .= '</div><div class="rv-ob-actions"><button type="submit" class="rv-btn rv-btn-primary rv-btn-lg" data-rv-ob-next>' . esc_html__( 'Next: when they run', 'relvato' ) . ' &rarr;</button>'
				. '<span class="rv-ob-why" data-rv-ob-why hidden>' . esc_html__( 'Pick at least one thing to watch.', 'relvato' ) . '</span>' . $skip_btn . '</div></form>';
		} else {
			$tz_note = '' !== (string) $ctx['tz']
				/* translators: %s: a time zone, e.g. "Europe/Bucharest". */
				? sprintf( __( 'Times are in %s — from your WordPress settings.', 'relvato' ), (string) $ctx['tz_label'] )
				: __( 'Times are in your Relvato account\'s time zone.', 'relvato' );
			$defaults = isset( $ob['defaults'] ) && is_array( $ob['defaults'] ) ? $ob['defaults'] : array();
			$allowed  = array();
			foreach ( (array) ( $ob['frequencies'] ?? array() ) as $f ) {
				if ( is_array( $f ) && ! empty( $f['allowed'] ) ) {
					$allowed[] = (string) $f['id'];
				}
			}
			$pick  = in_array( (string) ( $defaults['schedule'] ?? '' ), $allowed, true ) ? (string) $defaults['schedule'] : ( $allowed ? $allowed[0] : 'off' );
			$freq  = '';
			$locks = array();
			foreach ( (array) ( $ob['frequencies'] ?? array() ) as $f ) {
				if ( ! is_array( $f ) ) {
					continue;
				}
				$ok = ! empty( $f['allowed'] );
				if ( ! $ok && ! empty( $f['minPlan'] ) ) {
					$locks[] = array( (string) ( $f['label'] ?? '' ), (string) $f['minPlan'] );
				}
				$freq .= '<label class="rv-ob-opt' . ( $ok ? '' : ' off' ) . '"><input type="radio" name="schedule" value="' . esc_attr( (string) $f['id'] ) . '"' . checked( $pick, (string) $f['id'], false ) . disabled( $ok, false, false ) . '>' . esc_html( (string) ( $f['label'] ?? '' ) ) . '</label>';
			}
			$plans_link = '<a href="' . esc_url( (string) ( $ob['plan']['href'] ?? '' ) ) . '" target="_blank" rel="noopener">' . esc_html__( 'See plans', 'relvato' ) . '&nbsp;&#8599;</a>';
			// The app's one sentence naming the next plan up (1.71.0: "Daily scheduled monitors are on the Pro plan and up.");
			// null when nothing is locked. An older app: no schedule at all → when scheduling starts, else each faster choice.
			$lock_text = '';
			if ( array_key_exists( 'scheduleLock', $ob ) ) {
				$lock_text = is_string( $ob['scheduleLock'] ) ? $ob['scheduleLock'] : '';
			} elseif ( $locks && count( $allowed ) <= 1 ) {
				/* translators: %s: a Relvato plan name, e.g. "Pro". */
				$lock_text = sprintf( __( 'Scheduled monitors are on the %s plan and up.', 'relvato' ), $locks[0][1] );
			} elseif ( $locks ) {
				foreach ( $locks as $l ) {
					/* translators: %1$s: how often, e.g. "Every 15 min", %2$s: a Relvato plan name, e.g. "Agency". */
					$lock_text .= ( '' === $lock_text ? '' : ' ' ) . sprintf( __( '%1$s is on the %2$s plan and up.', 'relvato' ), $l[0], $l[1] );
				}
			}
			$lock_note = '' !== $lock_text ? '<p class="rv-ob-lock">' . esc_html( $lock_text ) . ' ' . $plans_link . '</p>' : '';
			$days = array( __( 'Sunday', 'relvato' ), __( 'Monday', 'relvato' ), __( 'Tuesday', 'relvato' ), __( 'Wednesday', 'relvato' ), __( 'Thursday', 'relvato' ), __( 'Friday', 'relvato' ), __( 'Saturday', 'relvato' ) );
			$dow  = '';
			foreach ( $days as $i => $d ) {
				$dow .= '<option value="' . esc_attr( (string) $i ) . '"' . selected( (int) ( $defaults['dow'] ?? 1 ), $i, false ) . '>' . esc_html( $d ) . '</option>';
			}
			$ev_ok   = ! empty( $ob['eventsAllowed'] );
			$ev_on   = array_map( 'strval', (array) ( $defaults['events'] ?? array() ) );
			$events  = '';
			foreach ( (array) ( $ob['events'] ?? array() ) as $e ) {
				if ( is_array( $e ) ) {
					$events .= '<label><input type="checkbox" name="events[]" value="' . esc_attr( (string) $e['id'] ) . '"' . checked( $ev_ok && in_array( (string) $e['id'], $ev_on, true ), true, false ) . disabled( $ev_ok, false, false ) . '>' . esc_html( (string) ( $e['label'] ?? '' ) ) . '</label>';
				}
			}
			$fields = '';
			foreach ( $chosen as $g ) {
				$fields .= '<input type="hidden" name="goals[]" value="' . esc_attr( $g ) . '">';
			}
			$adding = 0;
			$seen   = array();
			foreach ( (array) ( $ob['goals'] ?? array() ) as $g ) {
				if ( is_array( $g ) && in_array( (string) ( $g['id'] ?? '' ), $chosen, true ) ) {
					foreach ( (array) ( $g['items'] ?? array() ) as $i ) {
						if ( is_array( $i ) && 'add' === ( $i['status'] ?? '' ) && empty( $seen[ (string) $i['key'] ] ) ) {
							$seen[ (string) $i['key'] ] = true;
							++$adding;
						}
					}
				}
			}
			foreach ( (array) ( $ob['basics']['items'] ?? array() ) as $i ) {
				if ( is_array( $i ) && 'add' === ( $i['status'] ?? '' ) && empty( $seen[ (string) $i['key'] ] ) ) {
					$seen[ (string) $i['key'] ] = true;
					++$adding;
				}
			}
			$back = add_query_arg( array( 'page' => 'relvato', 'rv_goals' => $chosen ) + ( ! empty( $state['continue'] ) ? array( 'rv_continue' => '1' ) : array() ), (string) $ctx['admin_url'] );
			$out .= '<form method="post" action="' . esc_url( (string) $ctx['post_url'] ) . '" class="rv-ob-q" data-rv-ob-when>'
				. '<input type="hidden" name="action" value="relvato_check"><input type="hidden" name="op" value="start_goals">' . $ctx['nonce_field'] . $fields
				. '<h3 class="rv-ob-h">' . esc_html__( 'When should they run?', 'relvato' ) . '</h3>'
				. '<div class="rv-ob-card"><h4>' . esc_html__( 'How often', 'relvato' ) . '</h4>' . $lock_note
				. '<div class="rv-ob-freq" role="radiogroup" aria-label="' . esc_attr__( 'How often', 'relvato' ) . '">' . $freq . '</div>'
				. '<div class="rv-ob-time" data-rv-ob-time><label>' . esc_html__( 'Weekday', 'relvato' ) . ' <select name="dow">' . $dow . '</select></label>'
				. '<label>' . esc_html__( 'Time', 'relvato' ) . ' <input type="time" name="at" value="' . esc_attr( (string) ( $defaults['at'] ?? '08:00' ) ) . '"></label>'
				. '<span class="rv-ob-tz">' . esc_html( $tz_note ) . '</span></div></div>'
				. '<div class="rv-ob-card"><h4>' . esc_html__( 'Run them again after updates to', 'relvato' ) . '</h4>'
				. '<p class="rv-sub">' . esc_html__( 'When WordPress, a theme or a plugin updates, Relvato automatically re-verifies what it could have broken.', 'relvato' ) . '</p>'
				. '<div class="rv-ob-events">' . $events . '</div>'
				/* translators: %s: a Relvato plan name, e.g. "Pro". */
				. ( $ev_ok ? '' : '<p class="rv-ob-lock">' . esc_html( sprintf( __( 'Re-running after updates is on the %s plan and up.', 'relvato' ), (string) ( $ob['eventsMinPlan'] ?? 'Pro' ) ) ) . ' ' . $plans_link . '</p>' )
				. '</div>';
			$out .= self::onboarding_optins_card( $ob, $chosen, (array) ( $ctx['optins_on'] ?? array() ) );
			if ( in_array( 'search', $chosen, true ) ) {
				// 1.72.0: the link opens a page in Relvato that only connects the accounts (not the app's own setup), and
				// what's connected shows here — refreshed by admin.js when this tab gets focus back, so the choices made on
				// this screen aren't lost to a reload.
				$linked = array_values( array_filter( array_map( 'strval', (array) ( $ob['searchConnected'] ?? array() ) ) ) );
				/* translators: %s: the connected accounts, e.g. "Google Search Console and Bing Webmaster Tools". */
				$ok_tpl = __( '✓ %s connected.', 'relvato' );
				$out   .= '<div class="rv-ob-card" data-rv-ob-search data-rv-ob-nonce="' . esc_attr( (string) ( $ctx['status_nonce'] ?? '' ) ) . '"><h4>' . esc_html__( 'Connect your search accounts', 'relvato' ) . '</h4>'
					. '<p class="rv-sub">' . esc_html__( 'Relvato reads your daily clicks, impressions and the pages showing in search, so it can tell you the week search traffic drops — and what changed on the site just before.', 'relvato' ) . ' '
					. esc_html__( 'Google Search and Bing need you to sign in once — that happens in Relvato, in a new tab. Everything else starts now either way.', 'relvato' ) . '</p>'
					. '<p class="rv-ob-searchok" role="status" data-rv-ob-search-status data-tpl="' . esc_attr( $ok_tpl ) . '" data-and="' . esc_attr_x( 'and', 'joins two account names, e.g. Google and Bing', 'relvato' ) . '"' . ( $linked ? '' : ' hidden' ) . '>'
					. ( $linked ? esc_html( sprintf( $ok_tpl, implode( ' ' . _x( 'and', 'joins two account names, e.g. Google and Bing', 'relvato' ) . ' ', $linked ) ) ) : '' ) . '</p>'
					. '<a class="rv-btn" data-rv-ob-search-link href="' . esc_url( (string) ( $ob['searchHref'] ?? '' ) ) . '" target="_blank" rel="noopener">' . esc_html__( 'Connect Google Search Console or Bing', 'relvato' ) . '&nbsp;&#8599;<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'relvato' ) . '</span></a></div>';
			}
			/* translators: %d: number of monitors to turn on. */
			$cta  = sprintf( _n( 'Turn on %d monitor and run it now', 'Turn on %d monitors and run them now', $adding, 'relvato' ), $adding );
			$out .= '<div class="rv-ob-actions"><button type="submit" class="rv-btn rv-btn-primary rv-btn-lg" data-pending="' . esc_attr__( 'Starting…', 'relvato' ) . '">' . esc_html( $cta ) . '</button>'
				. '<a class="rv-ob-link" href="' . esc_url( $back ) . '">&larr; ' . esc_html__( 'Back to what to watch', 'relvato' ) . '</a>' . $skip_btn . '</div></form>';
		}
		return $out . self::onboarding_plan_panel( $ob, $chosen ) . '</div>' . $skip . '</section>';
	}

	/**
	 * 1.74.0: the plugin switches the monitors being added need (each off until the owner turns it on — see OPT_INS),
	 * offered on step 2 with what each does, ticked: pressing "Turn on N monitors" turns them on with the monitors, and
	 * the owner can untick any first. Only the ones a chosen monitor needs, and only while they're off.
	 */
	const OPT_IN_MONITORS = array(
		'test_login'   => array( 'account-login', 'woo-checkout-auth', 'password-reset' ),
		'field_vitals' => array( 'field-vitals' ),
		'form_tests'   => array( 'contact-form' ),
		'activity_log' => array( 'admin-logins', 'silent-failures' ),
	);

	/**
	 * The settings with the switches ticked on step 2 turned on. 1.74.1: carries the `opt_ins_form` mark — without it
	 * sanitize_settings keeps the saved switches (its guard against a stale Settings tab) and threw the ticked Test
	 * login, form tests and activity log away; only Real-user Web Vitals, outside that guard, went on. The rest of the
	 * array is the saved settings, so every other switch and the connection stay as they are.
	 */
	public static function with_setup_optins( array $opts, array $ticked ): array {
		foreach ( array_intersect( $ticked, array_keys( self::OPT_IN_MONITORS ) ) as $feature ) {
			$opts[ $feature ] = '1';
		}
		$opts['opt_ins_form'] = '1';
		return $opts;
	}

	/** The monitor keys step 2 is about to turn on: the chosen goals' monitors and the basics, as the plan lists them. */
	private static function onboarding_adding_keys( array $ob, array $chosen ): array {
		$keys = array();
		foreach ( (array) ( $ob['goals'] ?? array() ) as $g ) {
			if ( is_array( $g ) && in_array( (string) ( $g['id'] ?? '' ), $chosen, true ) ) {
				foreach ( (array) ( $g['items'] ?? array() ) as $i ) {
					if ( is_array( $i ) && 'add' === ( $i['status'] ?? '' ) ) {
						$keys[] = (string) ( $i['key'] ?? '' );
					}
				}
			}
		}
		foreach ( (array) ( $ob['basics']['items'] ?? array() ) as $i ) {
			if ( is_array( $i ) && 'add' === ( $i['status'] ?? '' ) ) {
				$keys[] = (string) ( $i['key'] ?? '' );
			}
		}
		return array_values( array_unique( array_filter( $keys ) ) );
	}

	/** The switches the chosen monitors need that are still off (feature => monitor keys that need it). */
	private static function onboarding_needed_optins( array $ob, array $chosen, array $on ): array {
		$adding = self::onboarding_adding_keys( $ob, $chosen );
		$need   = array();
		foreach ( self::OPT_IN_MONITORS as $feature => $monitors ) {
			if ( empty( $on[ $feature ] ) && array_intersect( $monitors, $adding ) ) {
				$need[ $feature ] = array_values( array_intersect( $monitors, $adding ) );
			}
		}
		return $need;
	}

	private static function onboarding_optins_card( array $ob, array $chosen, array $on ): string {
		$need = self::onboarding_needed_optins( $ob, $chosen, $on );
		if ( ! $need ) {
			return '';
		}
		$what = array(
			'test_login'   => array( __( 'Test login', 'relvato' ), __( 'Relvato signs in as a test customer it creates (never an administrator) to test customer login and logged-in checkout. To test the real login form, it gets that account\'s username and a new random password the plugin sets each time.', 'relvato' ) ),
			'field_vitals' => array( __( 'Real-user Web Vitals', 'relvato' ), __( 'A small script on your pages measures how fast they load for real visitors and sends those timings to Relvato.', 'relvato' ) ),
			'form_tests'   => array( __( 'Form tests', 'relvato' ), __( 'Relvato\'s test message goes to its own test inbox instead of your team, and skips CAPTCHA and Akismet for that one marked message.', 'relvato' ) ),
			'activity_log' => array( __( 'Activity log', 'relvato' ), __( 'Records sign-ins, failed sign-ins, key setting and file edits, PHP errors and failed emails, and sends them to Relvato.', 'relvato' ) ),
		);
		// 1.76.0: the two that send other people's data — visitors' page timings, your users' sign-ins — start unticked, so
		// they go on only when the owner ticks them (WordPress.org guideline 7: explicit consent). Test login and form
		// tests send nothing about anyone and start ticked.
		$ticked = array( 'test_login' => true, 'form_tests' => true );
		$rows   = '';
		foreach ( $need as $feature => $monitors ) {
			$rows .= '<label class="rv-ob-optin"><input type="checkbox" name="optins[]" value="' . esc_attr( $feature ) . '"' . ( isset( $ticked[ $feature ] ) ? ' checked="checked"' : '' ) . '>'
				. '<span><strong>' . esc_html( $what[ $feature ][0] ) . '</strong> — ' . esc_html( $what[ $feature ][1] ) . '</span></label>';
		}
		return '<div class="rv-ob-card" data-rv-ob-optins><h4>' . esc_html__( 'What these monitors need', 'relvato' ) . '</h4>'
			. '<p class="rv-sub">' . esc_html__( 'Tick the ones to switch on in this plugin with your monitors. A monitor whose switch stays off waits, and says so. You can change them later in Relvato → Settings.', 'relvato' ) . '</p>'
			. $rows . '</div>';
	}

	/** The onboarding for this request: the step and goals from the URL (display only — choosing changes nothing). */
	private function render_onboarding( array $ob ): string {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only: which step of the setup to show
		$state = array(
			'step'     => isset( $_GET['rv_step'] ) ? sanitize_key( wp_unslash( $_GET['rv_step'] ) ) : '',
			'goals'    => isset( $_GET['rv_goals'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_GET['rv_goals'] ) ) : array(),
			'continue' => ! empty( $_GET['rv_continue'] ),
		);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( 'when' === $state['step'] && ! $state['goals'] ) {
			$state['error'] = __( 'Pick at least one thing to watch.', 'relvato' );
		}
		if ( ! empty( $ob['learning'] ) && ! $state['continue'] ) {
			// "Taking longer than usual" after three minutes on this screen (calibration that stalled mustn't trap the page).
			$since = (int) get_transient( 'relvato_ob_learning_since' );
			if ( ! $since ) {
				$since = time();
				set_transient( 'relvato_ob_learning_since', $since, HOUR_IN_SECONDS );
			}
			$state['slow'] = time() - $since > 3 * MINUTE_IN_SECONDS;
		}
		$wp_tz = function_exists( 'wp_timezone_string' ) ? wp_timezone_string() : 'UTC';
		$tz    = self::iana_timezone( $wp_tz );
		return self::onboarding_markup(
			$ob,
			$state,
			array(
				'admin_url'    => admin_url( 'admin.php' ),
				'post_url'     => admin_url( 'admin-post.php' ),
				'continue_url' => admin_url( 'admin.php?page=relvato&rv_continue=1' ),
				'nonce_field'  => wp_nonce_field( 'relvato_check', '_wpnonce', true, false ),
				'status_nonce' => wp_create_nonce( 'relvato_onboarding_status' ),
				'optins_on'    => array_combine( self::OPT_INS, array_map( array( $this, 'opt_in_enabled' ), self::OPT_INS ) ),
				'tz'           => $tz,
				'tz_label'     => 0 === strpos( $tz, 'Etc/' ) ? 'UTC' . $wp_tz : $tz,
			)
		);
	}

	/** While Relvato is still learning the site, the onboarding asks every few seconds whether it's done (fresh, signed). */
	public function ajax_onboarding_status(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		check_ajax_referer( 'relvato_onboarding_status' );
		$data = $this->fetch_checks( true );
		if ( ! is_array( $data ) ) {
			wp_send_json_error( null, 502 );
		}
		wp_send_json_success(
			array(
				'learning' => ! empty( $data['onboarding']['learning'] ),
				// 1.72.0: the search accounts connected in Relvato's tab, for the setup's "Connect your search accounts".
				'search'   => array_values( array_filter( array_map( 'strval', (array) ( $data['onboarding']['searchConnected'] ?? array() ) ) ) ),
			)
		);
	}

	public function render_dashboard_page(): void {
		$connected = $this->is_configured();
		$app       = $this->app_site_url();
		$data      = $connected ? $this->fetch_overview() : null;
		$checks    = $connected ? $this->fetch_checks() : null;
		// 1.59.0: while the site has nothing set up, Relvato sends the onboarding — shown instead of the dashboard.
		$ob        = is_array( $checks ) && isset( $checks['onboarding'] ) && is_array( $checks['onboarding'] ) ? $checks['onboarding'] : null;
		$site_name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		?>
		<div class="wrap rv-app">
			<div class="rv-top">
				<div>
					<p class="rv-eyebrow">Relvato</p>
					<div class="rv-titlerow">
						<h1 class="rv-h1"><?php echo esc_html( '' !== $site_name ? $site_name : home_url() ); ?></h1>
						<?php echo wp_kses( self::plan_badge( $checks ), self::allowed_html() ); ?>
					</div>
					<div class="rv-sub">
						<?php if ( $data && ! empty( $data['summary']['lastCheckedAt'] ) ) : ?>
							<?php /* translators: %1$d: number of monitors, %2$s: how long ago, e.g. "5 mins ago". */ echo esc_html( sprintf( _n( '%1$d monitor · last checked %2$s', '%1$d monitors · last checked %2$s', (int) ( $data['summary']['journeys'] ?? 0 ), 'relvato' ), (int) ( $data['summary']['journeys'] ?? 0 ), $this->human_time( (string) $data['summary']['lastCheckedAt'] ) ) ); ?>
						<?php else : ?>
							<?php esc_html_e( 'Continuous verification for this site.', 'relvato' ); ?>
						<?php endif; ?>
						<?php echo wp_kses( $data ? self::queue_line( $data['queue'] ?? ( is_array( $checks ) ? ( $checks['queue'] ?? null ) : null ) ) : '', self::allowed_html() ); ?>
					</div>
				</div>
				<?php if ( $connected ) : ?>
					<a class="rv-btn rv-btn-primary" href="<?php echo esc_url( $app ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open in Relvato', 'relvato' ); ?>&nbsp;&#8599;</a>
				<?php else : ?>
					<a class="rv-btn rv-btn-primary" href="<?php echo esc_url( $this->connect_start_url() ); ?>" target="_blank" rel="noopener" data-rv-connect><?php esc_html_e( 'Connect with Relvato', 'relvato' ); ?>&nbsp;&#8599;<span class="screen-reader-text"> <?php esc_html_e( '(opens in a new tab)', 'relvato' ); ?></span></a>
				<?php endif; ?>
			</div>
			<hr class="wp-header-end">
			<?php $this->render_flash(); ?>
			<?php if ( $connected && ! $ob ) { echo wp_kses( $this->render_suggestions( $checks ), self::allowed_html() ); } ?>
			<?php if ( $connected && isset( $_GET['relvato_connected'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only: the message after one-click connect ?>
				<div class="rv-flash rv-flash-ok" role="status">
					&#10003; <?php if ( $ob ) : ?>
						<?php esc_html_e( 'Connected to Relvato. Two quick choices below, and it starts watching.', 'relvato' ); ?>
					<?php else : ?>
						<?php esc_html_e( 'Connected to Relvato. Next, choose what it watches on this site — it takes about two minutes, and the first results follow right after.', 'relvato' ); ?>
						<a href="<?php echo esc_url( $app ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Choose what to watch', 'relvato' ); ?>&nbsp;&#8599;</a>
					<?php endif; ?>
				</div>
			<?php endif; ?>
			<?php if ( ! $connected ) : ?>
				<p class="rv-note rv-note-warn">
					<?php
					printf(
						/* translators: %1$s: opening link tag that starts connecting, %2$s: closing link tag, %3$s: opening link tag to the Relvato Settings page, %4$s: closing link tag. */
						esc_html__( 'This site isn\'t connected to Relvato yet. %1$sConnect it%2$s — free, no card; Relvato opens in a new tab and this page updates once you\'re connected — or paste a connect token in %3$sSettings%4$s.', 'relvato' ),
						'<a href="' . esc_url( $this->connect_start_url() ) . '" target="_blank" rel="noopener" data-rv-connect>',
						'</a>',
						'<a href="' . esc_url( admin_url( 'admin.php?page=relvato-settings' ) ) . '">',
						'</a>'
					);
					?>
				</p>
				<?php echo wp_kses( $this->render_preview(), self::allowed_html() ); ?>
			<?php endif; ?>

			<?php if ( $ob ) : ?>
				<?php echo wp_kses( $this->render_onboarding( $ob ), self::allowed_html() ); ?>
			<?php elseif ( $data && ! empty( $data['groups'] ) && is_array( $data['groups'] ) ) : ?>
				<?php $this->render_groups( $data['groups'], isset( $data['defaultGroup'] ) ? (string) $data['defaultGroup'] : '', isset( $data['charts'] ) && is_array( $data['charts'] ) ? $data['charts'] : null, $checks, $data['runs'] ?? null ); ?>
			<?php elseif ( $data ) : // Older app without groups — the flat journeys table.
				$s = isset( $data['summary'] ) && is_array( $data['summary'] ) ? $data['summary'] : array();
			?>
				<div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px;">
					<?php $this->stat_card( __( 'Monitors', 'relvato' ), (string) ( $s['journeys'] ?? 0 ) ); ?>
					<?php $this->stat_card( __( 'Healthy', 'relvato' ), (string) ( $s['healthy'] ?? 0 ) ); ?>
					<?php $this->stat_card( __( 'Need attention', 'relvato' ), (string) ( $s['failing'] ?? 0 ) ); ?>
					<?php if ( ! empty( $s['lastCheckedAt'] ) ) : ?>
						<?php $this->stat_card( __( 'Last checked', 'relvato' ), $this->human_time( (string) $s['lastCheckedAt'] ) ); ?>
					<?php endif; ?>
				</div>

				<?php if ( ( isset( $s['passRate'] ) && null !== $s['passRate'] ) || ! empty( $s['history'] ) ) : ?>
					<div style="display:flex;align-items:center;gap:18px;background:var(--rv-card);border:1px solid var(--rv-border);border-radius:8px;padding:14px 18px;margin-bottom:22px;max-width:840px;flex-wrap:wrap;">
						<?php echo wp_kses( $this->pass_ring( isset( $s['passRate'] ) ? $s['passRate'] : null, 56 ), self::allowed_html() ); ?>
						<div style="flex:1;min-width:180px;">
							<div style="font-size:11px;color:var(--rv-text-2);text-transform:uppercase;letter-spacing:.05em;margin-bottom:7px;"><?php esc_html_e( 'Recent runs &middot; all monitors', 'relvato' ); ?></div>
							<?php echo wp_kses( $this->history_strip( (array) ( $s['history'] ?? array() ), 28 ), self::allowed_html() ); ?>
						</div>
					</div>
				<?php endif; ?>

				<h2><?php esc_html_e( 'Monitors', 'relvato' ); ?></h2>
				<table class="widefat striped" style="max-width:840px;"><thead><tr>
					<th><?php esc_html_e( 'Monitor', 'relvato' ); ?></th><th><?php esc_html_e( 'Status', 'relvato' ); ?></th><th><?php esc_html_e( 'History', 'relvato' ); ?></th><th><?php esc_html_e( 'Pass rate', 'relvato' ); ?></th><th><?php esc_html_e( 'Last run', 'relvato' ); ?></th>
				</tr></thead><tbody>
				<?php foreach ( (array) ( $data['journeys'] ?? array() ) as $j ) : ?>
					<tr>
						<td><strong><?php echo esc_html( $j['name'] ?? '' ); ?></strong></td>
						<td><?php echo wp_kses( $this->status_pill( (string) ( $j['status'] ?? '' ) ), self::allowed_html() ); ?></td>
						<td><?php echo wp_kses( $this->history_strip( (array) ( $j['history'] ?? array() ), 20 ), self::allowed_html() ); ?></td>
						<td><?php echo ( isset( $j['passRate'] ) && null !== $j['passRate'] ) ? esc_html( $j['passRate'] . '%' ) : '—'; ?></td>
						<td><?php echo esc_html( $this->human_time( isset( $j['lastRunAt'] ) ? (string) $j['lastRunAt'] : null ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				<?php if ( empty( $data['journeys'] ) ) : ?>
					<tr><td colspan="5"><?php esc_html_e( 'No monitors yet — add them in the app.', 'relvato' ); ?></td></tr>
				<?php endif; ?>
				</tbody></table>

				<h2 style="margin-top:24px;"><?php esc_html_e( 'Recent runs', 'relvato' ); ?></h2>
				<table class="widefat striped" style="max-width:840px;"><thead><tr>
					<th><?php esc_html_e( 'Monitor', 'relvato' ); ?></th><th><?php esc_html_e( 'Status', 'relvato' ); ?></th><th><?php esc_html_e( 'When', 'relvato' ); ?></th>
				</tr></thead><tbody>
				<?php foreach ( (array) ( $data['recentRuns'] ?? array() ) as $r ) : ?>
					<tr>
						<td><?php echo esc_html( $r['journey'] ?? '' ); ?></td>
						<td><?php echo wp_kses( $this->status_pill( (string) ( $r['status'] ?? '' ) ), self::allowed_html() ); ?></td>
						<td><?php echo esc_html( $this->human_time( isset( $r['at'] ) ? (string) $r['at'] : null ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				<?php if ( empty( $data['recentRuns'] ) ) : ?>
					<tr><td colspan="3"><?php esc_html_e( 'No runs yet.', 'relvato' ); ?></td></tr>
				<?php endif; ?>
				</tbody></table>
			<?php elseif ( $connected ) : ?>
				<p class="rv-note"><?php
				printf(
					/* translators: %1$s: opening link tag to the Relvato dashboard, %2$s: closing link tag. */
					esc_html__( 'Couldn\'t load your overview right now — it\'ll refresh shortly. Meanwhile, open the %1$sRelvato dashboard%2$s.', 'relvato' ),
					'<a href="' . esc_url( $app ) . '" target="_blank" rel="noopener">',
					'</a>'
				);
				?></p>
			<?php endif; ?>
			<?php self::render_page_footer(); ?>
		</div>
		<?php
	}

	public function register_settings(): void {
		register_setting( 'relvato', 'relvato_settings', array(
			'type'              => 'array',
			'sanitize_callback' => array( $this, 'sanitize_settings' ),
			'default'           => array(),
		) );
	}

	/**
	 * Decode a Relvato connect token (`relvato_v1_<base64(json)>`) into endpoint/site_id/signing_secret.
	 * One pasted value replaces the three hand-copied fields. Returns null if malformed.
	 */
	private function parse_connect_token( string $token ) {
		$prefix = 'relvato_v1_';
		if ( 0 !== strpos( $token, $prefix ) ) {
			return null;
		}
		$json = base64_decode( substr( $token, strlen( $prefix ) ), true );
		if ( false === $json ) {
			return null;
		}
		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || empty( $data['e'] ) || empty( $data['s'] ) || empty( $data['k'] ) ) {
			return null;
		}
		// Events are sent to this endpoint: https only, except a local development app (1.17.0).
		$e = wp_parse_url( (string) $data['e'] );
		$local = in_array( strtolower( (string) ( $e['host'] ?? '' ) ), array( 'localhost', '127.0.0.1' ), true );
		if ( 'https' !== strtolower( (string) ( $e['scheme'] ?? '' ) ) && ! $local ) {
			return null;
		}
		return array(
			'endpoint'       => esc_url_raw( (string) $data['e'] ),
			'site_id'        => sanitize_text_field( (string) $data['s'] ),
			'signing_secret' => sanitize_text_field( (string) $data['k'] ),
		);
	}

	public function sanitize_settings( $input ): array {
		// 1.68.0: update_option() on an option that doesn't exist yet hands over to add_option(), which sanitizes AGAIN —
		// with this call's output (no connect token) as input, while the option still reads empty. The second pass then
		// threw the new connection away: the first connect on a fresh install saved nothing. Already sanitized → as is.
		static $last = null;
		if ( null !== $last && $input === $last ) {
			return $last;
		}
		$input    = is_array( $input ) ? $input : array();
		$existing = get_option( 'relvato_settings', array() );

		// Connection comes from ONE connect token; a blank token keeps the current connection.
		$endpoint = (string) ( $existing['endpoint'] ?? '' );
		$site_id  = (string) ( $existing['site_id'] ?? '' );
		$secret   = (string) ( $existing['signing_secret'] ?? '' );
		$token    = isset( $input['connect_token'] ) ? trim( (string) $input['connect_token'] ) : '';
		if ( '' !== $token ) {
			$parsed = $this->parse_connect_token( $token );
			if ( $parsed ) {
				$endpoint = $parsed['endpoint'];
				$site_id  = $parsed['site_id'];
				$secret   = $parsed['signing_secret'];
				// 1.55.0: say it worked, and what's next (WordPress's own "Settings saved." would say neither).
				add_settings_error(
					'relvato_settings',
					'relvato_connected',
					sprintf(
						/* translators: %1$s: opening link tag to the site in the Relvato app, %2$s: closing link tag. */
						esc_html__( 'Connected to Relvato. Next, %1$schoose what it watches on this site%2$s — about two minutes, and the first results follow right after.', 'relvato' ),
						'<a href="' . esc_url( trailingslashit( $endpoint ) . 'sites/' . rawurlencode( $site_id ) . '?from=wp' ) . '" target="_blank" rel="noopener">',
						'</a>'
					),
					'success'
				);
				// New/changed connection → re-announce to Relvato on the next admin request (the
				// redirect back to Settings), so a fresh connect is confirmed within seconds.
				delete_transient( 'relvato_hello_sent' );
				delete_transient( 'relvato_overview' );
			} else {
				add_settings_error( 'relvato_settings', 'relvato_bad_token', __( 'That connect token was not valid — connection left unchanged.', 'relvato' ) );
			}
		}

		$out = array(
			'enabled'        => empty( $input['enabled'] ) ? '' : '1',
			'endpoint'       => $endpoint,
			'site_id'        => $site_id,
			'signing_secret' => $secret,
			'verify_user'    => isset( $input['verify_user'] ) ? sanitize_user( trim( (string) $input['verify_user'] ) ) : '',
			'cleanup_orders' => empty( $input['cleanup_orders'] ) ? '' : '1',
			'field_vitals'   => empty( $input['field_vitals'] ) ? '' : '1',
			'ai_abilities'   => empty( $input['ai_abilities'] ) ? '' : '1',
			'activity_log'   => empty( $input['activity_log'] ) ? '' : '1',
			'test_login'     => empty( $input['test_login'] ) ? '' : '1',
			'form_tests'     => empty( $input['form_tests'] ) ? '' : '1',
			'outbound_map'   => empty( $input['outbound_map'] ) ? '' : '1',
		);
		// The form marks that it carries the switches (1.49.0). A save without the mark (a Settings tab opened before the
		// update) leaves them as they were, instead of reading the missing boxes as unticked.
		if ( empty( $input['opt_ins_form'] ) ) {
			foreach ( array( 'activity_log', 'test_login', 'form_tests', 'outbound_map' ) as $key ) {
				$out[ $key ] = (string) ( $existing[ $key ] ?? '' );
			}
		}
		$last = $out;
		return $out;
	}

	/**
	 * The settings changed, by any route (the form, WP-CLI, a management tool): when a switch did, the next admin
	 * request tells Relvato, so the monitors that need a switched-off feature skip instead of failing.
	 */
	public function on_settings_updated( $old, $new ): void {
		$old = is_array( $old ) ? $old : array();
		$new = is_array( $new ) ? $new : array();
		// Switching the outside-services map off forgets what it recorded.
		if ( '1' === (string) ( $old['outbound_map'] ?? '' ) && '1' !== (string) ( $new['outbound_map'] ?? '' ) ) {
			delete_option( 'relvato_outbound' );
		}
		foreach ( self::OPT_INS as $key ) {
			if ( (string) ( $old[ $key ] ?? '' ) !== (string) ( $new[ $key ] ?? '' ) ) {
				delete_transient( 'relvato_hello_sent' );
				return;
			}
		}
	}

	/**
	 * The features that send Relvato more than the change events, or change how the site treats Relvato's test
	 * requests. Each is off until the owner turns it on in Relvato → Settings (1.45.0; before, all four were on):
	 *   field_vitals  the real-user speed script;
	 *   activity_log  sign-ins, failed sign-ins, key settings, file edits, application passwords, PHP fatals, failed emails;
	 *   test_login    the test customer Relvato signs in as (token login, login credential, password reset);
	 *   form_tests    a marked test submission: its email goes to the Relvato inbox, CAPTCHA and Akismet are skipped.
	 *   outbound_map  (1.50.0) the outside services each plugin and theme contacts — host names only (record_outbound()).
	 */
	const OPT_INS = array( 'field_vitals', 'activity_log', 'test_login', 'form_tests', 'outbound_map' );

	/** The opt-ins that existed before 1.45.0 — the only ones the one-time migration may turn on for a connected site.
	 *  A feature added later starts off everywhere: it was never on, so there's nothing to keep. */
	const PRE_145_FEATURES = array( 'field_vitals', 'activity_log', 'test_login', 'form_tests' );

	private function opt_in_enabled( string $key ): bool {
		return '1' === (string) $this->get_option( $key, '' );
	}

	/** Whether the Core Web Vitals beacon is enabled. Off until turned on (see OPT_INS). */
	private function field_vitals_enabled(): bool {
		return $this->opt_in_enabled( 'field_vitals' );
	}

	private function activity_log_enabled(): bool {
		return $this->opt_in_enabled( 'activity_log' );
	}

	private function test_login_enabled(): bool {
		return $this->opt_in_enabled( 'test_login' );
	}

	private function form_tests_enabled(): bool {
		return $this->opt_in_enabled( 'form_tests' );
	}

	private function outbound_map_enabled(): bool {
		return $this->opt_in_enabled( 'outbound_map' );
	}

	/** For the hello: which opt-in features are on, so Relvato skips the monitors that need one that's off. */
	private function opt_in_features(): array {
		return array(
			'activity_log' => $this->activity_log_enabled() ? 1 : 0,
			'test_login'   => $this->test_login_enabled() ? 1 : 0,
			'form_tests'   => $this->form_tests_enabled() ? 1 : 0,
		);
	}

	private function test_login_off(): WP_REST_Response {
		return new WP_REST_Response( array( 'error' => 'test login is turned off in the Relvato plugin settings', 'off' => 'test_login' ), 409 );
	}

	/**
	 * Once, on the first request after updating to 1.45.0: a site that was already connected keeps what it had, so each
	 * opt-in it never saved is turned on (the Web Vitals script stays off if it was switched off). A new install, or one
	 * not yet connected, starts with all of them off — so on any install made from 1.45.0 on (every WordPress.org install)
	 * this only records that it ran and changes nothing.
	 */
	private function maybe_migrate_opt_ins(): void {
		if ( get_option( 'relvato_opt_ins_migrated' ) ) {
			return;
		}
		$opts = get_option( 'relvato_settings', array() );
		if ( is_array( $opts ) && ! empty( $opts['site_id'] ) ) {
			foreach ( self::PRE_145_FEATURES as $key ) {
				if ( ! isset( $opts[ $key ] ) ) {
					$opts[ $key ] = '1';
				}
			}
			update_option( 'relvato_settings', $opts );
		}
		update_option( 'relvato_opt_ins_migrated', RELVATO_VERSION );
	}

	/** Coarse template label for the current front-end request (grouping for p75). */
	private function vitals_template(): string {
		if ( is_front_page() || is_home() ) {
			return 'home';
		}
		if ( function_exists( 'is_product' ) && is_product() ) {
			return 'product';
		}
		if ( function_exists( 'is_cart' ) && is_cart() ) {
			return 'cart';
		}
		if ( function_exists( 'is_checkout' ) && is_checkout() ) {
			return 'checkout';
		}
		if ( function_exists( 'is_shop' ) && is_shop() ) {
			return 'shop';
		}
		if ( function_exists( 'is_product_category' ) && is_product_category() ) {
			return 'category';
		}
		if ( is_singular( 'post' ) ) {
			return 'post';
		}
		if ( is_page() ) {
			return 'page';
		}
		if ( is_search() ) {
			return 'search';
		}
		if ( is_archive() || is_category() || is_tag() ) {
			return 'archive';
		}
		return 'other';
	}

	/**
	 * <meta name="relvato-site" content="<site id>"> on the front page. Relvato counts the plugin as connected
	 * only when it sees the plugin from outside — its REST API answering, or this tag — never from a message the
	 * plugin sends (the site owner's Relvato account holds the same signing secret). The site id isn't a secret:
	 * it names the Relvato site, and grants nothing.
	 */
	public function print_site_marker(): void {
		if ( is_admin() || ! $this->is_configured() || ! ( is_front_page() || is_home() ) ) {
			return;
		}
		printf( '<meta name="relvato-site" content="%s">' . "\n", esc_attr( (string) $this->get_option( 'site_id' ) ) );
	}

	/** The beacon generation assets/vitals-beacon.js sends (core BEACON_VERSION; CI keeps the two equal). */
	const BEACON_VERSION = 3;

	/**
	 * The Core Web Vitals beacon on public pages, when enabled and connected. Since 1.46.0 it's the plugin's own file
	 * (assets/vitals-beacon.js, generated from Relvato's beacon source), enqueued async in the footer; before, the
	 * plugin loaded it from Relvato, which WordPress.org doesn't allow. Its config comes just before it. Cookieless,
	 * no personal data; ~15% of page views sampled.
	 */
	public function enqueue_vitals_beacon(): void {
		if ( is_admin() || ! $this->field_vitals_enabled() || ! $this->is_configured() ) {
			return;
		}
		wp_enqueue_script( 'relvato-vitals', plugins_url( 'assets/vitals-beacon.js', __FILE__ ), array(), RELVATO_VERSION, array( 'in_footer' => true, 'strategy' => 'async' ) );
		$config = array(
			'site'     => (string) $this->get_option( 'site_id' ),
			'endpoint' => trailingslashit( RELVATO_APP_URL ) . 'api/vitals',
			'sample'   => 0.15,
			'template' => $this->vitals_template(),
			'bv'       => self::BEACON_VERSION,
		);
		wp_add_inline_script( 'relvato-vitals', 'window.relvatoVitals = ' . wp_json_encode( $config ) . ';', 'before' );
	}

	/**
	 * 1.53.0: before connecting, what Relvato would watch on this site — read here, from what WordPress already knows
	 * (active plugins, pending updates), and nothing is sent. Pure: the facts are passed in. Each item: a title and a line.
	 */
	public function preview_items( array $caps, int $updates, int $plugins, bool $registration ): array {
		$names = array(
			'cf7'          => 'Contact Form 7',
			'wpforms'      => 'WPForms',
			'gravityforms' => 'Gravity Forms',
			'fluentform'   => 'Fluent Forms',
			'ninjaforms'   => 'Ninja Forms',
			'formidable'   => 'Formidable Forms',
		);
		$woo   = ! empty( $caps['woocommerce'] );
		$forms = array_values( array_filter( array_map( static function ( $f ) use ( $names ) { return $names[ (string) $f ] ?? null; }, is_array( $caps['forms'] ?? null ) ? $caps['forms'] : array() ) ) );
		$items = array();
		if ( $woo ) {
			$items[] = array( __( 'Your checkout', 'relvato' ), __( 'A real browser browses, adds to cart and goes through checkout, the way a customer does.', 'relvato' ) );
		}
		if ( $forms ) {
			/* translators: %s: the form plugins on the site, e.g. "Contact Form 7". */
			$items[] = array( sprintf( __( 'Your forms (%s)', 'relvato' ), implode( ', ', $forms ) ), __( 'They load and, with form tests turned on, a test message gets through.', 'relvato' ) );
		}
		if ( $woo || $registration ) {
			$items[] = array( __( 'Customer login and password reset', 'relvato' ), __( 'Your customers can still sign in and get back in when they forget their password.', 'relvato' ) );
		}
		$items[] = array(
			__( 'Security', 'relvato' ),
			/* translators: %d: number of active plugins. */
			sprintf( _n( 'Known vulnerabilities in your %d active plugin, changed WordPress files, new administrator accounts.', 'Known vulnerabilities in your %d active plugins, changed WordPress files, new administrator accounts.', $plugins, 'relvato' ), $plugins ),
		);
		if ( $updates > 0 ) {
			$items[] = array(
				/* translators: %d: number of plugins with an update waiting. */
				sprintf( _n( '%d plugin has an update waiting', '%d plugins have updates waiting', $updates, 'relvato' ), $updates ),
				__( 'Updates are where sites break. Check the site after updating: Free runs when you press Run or weekly, Pro re-runs by itself after every update.', 'relvato' ),
			);
		}
		$items[] = array( __( 'Speed and search', 'relvato' ), __( 'Core Web Vitals, broken links and images, and whether search engines can still read your pages.', 'relvato' ) );
		$items[] = array( __( 'Uptime, SSL and domain', 'relvato' ), __( 'Warns you before the certificate or the domain expires.', 'relvato' ) );
		return $items;
	}

	/** The preview card, from this site's facts. Escaped HTML. */
	private function render_preview(): string {
		$pending  = get_site_transient( 'update_plugins' );
		$updates  = is_object( $pending ) && isset( $pending->response ) && is_array( $pending->response ) ? count( $pending->response ) : 0;
		$active   = count( (array) get_option( 'active_plugins', array() ) );
		$items    = $this->preview_items( $this->detect_capabilities(), $updates, $active, (bool) get_option( 'users_can_register' ) );
		$html     = '<section class="rv-preview" aria-labelledby="rv-preview-h"><h2 id="rv-preview-h">' . esc_html__( 'What Relvato would watch on this site', 'relvato' ) . '</h2>';
		$html    .= '<p class="rv-small">' . esc_html__( 'Read here in WordPress from what this site runs. Nothing is sent to Relvato until you connect.', 'relvato' ) . '</p><ul>';
		foreach ( $items as $it ) {
			$html .= '<li><span class="rv-dot" aria-hidden="true"></span><b>' . esc_html( $it[0] ) . '</b><span>' . esc_html( $it[1] ) . '</span></li>';
		}
		$html .= '</ul><p><a class="rv-btn rv-btn-primary" href="' . esc_url( $this->connect_start_url() ) . '" target="_blank" rel="noopener" data-rv-connect>' . esc_html__( 'Connect with Relvato — free, no card', 'relvato' ) . '&nbsp;&#8599;<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'relvato' ) . '</span></a></p></section>';
		return $html;
	}

	/** The Relvato app's address before the plugin is connected (the `relvato_connect_url` filter points it elsewhere). */
	private function app_base(): string {
		$connect = (string) apply_filters( 'relvato_connect_url', RELVATO_CONNECT_URL );
		return untrailingslashit( (string) preg_replace( '#/connect/?$#', '', $connect ) );
	}

	/** "Connect with Relvato": the one-click connect (1.52.0), a nonce-checked admin action on this site. */
	private function connect_start_url(): string {
		return wp_nonce_url( admin_url( 'admin-post.php?action=relvato_connect_start' ), 'relvato_connect_start' );
	}

	/**
	 * 1.52.0 one-click connect, step 1 (the whole flow is described in the app's lib/wp-connect.ts). Keeps a random
	 * state for this admin for 15 minutes and sends them to Relvato with this site's address, the way back (the finish
	 * action, with its nonce), the state's sha256 — never the state itself — and the plugins it runs, to show there.
	 * Nothing is sent to Relvato before the admin clicks.
	 */
	public function connect_start(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'relvato' ), 403 );
		}
		check_admin_referer( 'relvato_connect_start' );
		$state = wp_generate_password( 43, false, false );
		set_transient( 'relvato_connect_state_' . get_current_user_id(), $state, 15 * MINUTE_IN_SECONDS );
		$caps  = $this->detect_capabilities();
		$stack = array_merge(
			empty( $caps['woocommerce'] ) ? array() : array( 'woocommerce' ),
			is_array( $caps['forms'] ?? null ) ? $caps['forms'] : array(),
			array_filter( array( $caps['pageBuilder'] ?? null, $caps['i18n'] ?? null, $caps['security'] ?? null ) )
		);
		$back = add_query_arg(
			array(
				'action'   => 'relvato_connect_finish',
				'_wpnonce' => wp_create_nonce( 'relvato_connect_finish' ),
			),
			admin_url( 'admin-post.php' )
		);
		$url  = add_query_arg(
			array_map(
				'rawurlencode',
				array(
					'site'      => home_url( '/' ),
					'return'    => $back,
					'challenge' => hash( 'sha256', $state ),
					'stack'     => implode( ',', array_map( 'strval', $stack ) ),
				)
			),
			$this->app_base() . '/connect/wp'
		);
		$host = (string) wp_parse_url( $this->app_base(), PHP_URL_HOST );
		add_filter(
			'allowed_redirect_hosts',
			static function ( $hosts ) use ( $host ) {
				$hosts[] = $host;
				return $hosts;
			}
		);
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * 1.52.0 one-click connect, step 3: Relvato sent the admin back with a one-time code. Trade it, with the state kept
	 * in step 1, for this site's connect token (server to server), and save it as a pasted token would be. Anything
	 * wrong lands on Settings with the reason, where pasting the token still works.
	 */
	public function connect_finish(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'relvato' ), 403 );
		}
		check_admin_referer( 'relvato_connect_finish' );
		$key   = 'relvato_connect_state_' . get_current_user_id();
		$state = get_transient( $key );
		delete_transient( $key );
		$code = isset( $_GET['code'] ) ? sanitize_text_field( wp_unslash( $_GET['code'] ) ) : '';
		if ( ! is_string( $state ) || '' === $state || ! preg_match( '/^[A-Za-z0-9_-]{32}$/', $code ) ) {
			$this->connect_failed( __( 'That connection link has expired. Click Connect with Relvato again.', 'relvato' ) );
			return;
		}
		$res = wp_remote_post(
			$this->app_base() . '/api/plugin/connect/exchange',
			array(
				'timeout' => 15,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode(
					array(
						'code'  => $code,
						'state' => $state,
						'home'  => home_url( '/' ),
					)
				),
			)
		);
		if ( is_wp_error( $res ) ) {
			/* translators: %s: the network error. */
			$this->connect_failed( sprintf( __( 'This site couldn\'t reach Relvato (%s). Paste the connect token below instead.', 'relvato' ), $res->get_error_message() ) );
			return;
		}
		$body  = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		$token = is_array( $body ) && isset( $body['token'] ) ? (string) $body['token'] : '';
		if ( '' === $token || ! $this->parse_connect_token( $token ) ) {
			$this->connect_failed( is_array( $body ) && ! empty( $body['error'] ) ? (string) $body['error'] : __( 'Relvato didn\'t send the connection back. Paste the connect token below instead.', 'relvato' ) );
			return;
		}
		// Saved through sanitize_settings like a pasted token: the other settings keep their values, and a new install
		// gets the form's defaults (change events and AI assistants on, every opt-in off).
		$input                  = (array) get_option( 'relvato_settings', array() );
		$input['connect_token'] = $token;
		$input['enabled']       = array_key_exists( 'enabled', $input ) ? $input['enabled'] : '1';
		$input['ai_abilities']  = array_key_exists( 'ai_abilities', $input ) ? $input['ai_abilities'] : '1';
		update_option( 'relvato_settings', $input );
		delete_transient( 'relvato_checks' ); // 1.59.0: the next load asks Relvato afresh — the onboarding, if it applies
		delete_transient( 'relvato_overview' );
		wp_safe_redirect( admin_url( 'admin.php?page=relvato&relvato_connected=1' ) );
		exit;
	}

	/**
	 * 1.58.0: "Connect with Relvato" opens Relvato in a new tab, so the admin keeps this one. While the plugin isn't
	 * connected, the screens that offer the link — the Relvato pages, and the Dashboard and Plugins list where the connect
	 * notice shows — load assets/connect.js. Once a Connect link was clicked and the admin comes back to this tab, it asks
	 * this site (admin-ajax, nonce-checked, nothing sent elsewhere) whether it's connected now, and if so opens the
	 * connected Dashboard. The new tab finishes the connection on its own (connect_finish), as before.
	 */
	public function enqueue_connect_script( $hook_suffix ): void {
		if ( $this->is_configured() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! in_array( $hook_suffix, $this->admin_pages, true ) && ! in_array( $hook_suffix, array( 'index.php', 'plugins.php' ), true ) ) {
			return;
		}
		wp_enqueue_script( 'relvato-connect', plugins_url( 'assets/connect.js', __FILE__ ), array(), RELVATO_VERSION, array( 'in_footer' => true ) );
		$config = array(
			'ajaxUrl' => admin_url( 'admin-ajax.php' ),
			'nonce'   => wp_create_nonce( 'relvato_connect_status' ),
			'done'    => admin_url( 'admin.php?page=relvato&relvato_connected=1' ),
		);
		wp_add_inline_script( 'relvato-connect', 'window.relvatoConnect = ' . wp_json_encode( $config ) . ';', 'before' );
	}

	/** connect.js asks: is this site connected yet? (1.58.0) */
	public function ajax_connect_status(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		check_ajax_referer( 'relvato_connect_status' );
		wp_send_json_success( array( 'connected' => $this->is_configured() ) );
	}

	/** One-click connect didn't finish: back to Settings with the reason. */
	private function connect_failed( string $why ): void {
		$this->flash( false, $why );
		wp_safe_redirect( admin_url( 'admin.php?page=relvato-settings' ) );
		exit;
	}

	/**
	 * Prompt admins to connect while the plugin is unconfigured — only on the Dashboard and the Plugins list (where an
	 * owner looks right after installing), and never again once they dismiss it (WordPress.org guideline 11).
	 */
	public function connect_notice(): void {
		if ( $this->is_configured() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins' ), true ) ) {
			return;
		}
		if ( get_user_meta( get_current_user_id(), 'relvato_connect_notice_dismissed', true ) ) {
			return;
		}
		printf(
			'<div class="notice notice-info"><p>%1$s <a href="%2$s" target="_blank" rel="noopener" data-rv-connect>%3$s&nbsp;&#8599;<span class="screen-reader-text"> %6$s</span></a> &middot; <a href="%4$s">%5$s</a></p></div>',
			wp_kses( __( '<strong>Relvato</strong> is installed but not connected.', 'relvato' ), array( 'strong' => array() ) ),
			esc_url( $this->connect_start_url() ),
			esc_html__( 'Connect it — free, no card', 'relvato' ),
			esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=relvato_dismiss_connect_notice' ), 'relvato_dismiss_connect_notice' ) ),
			esc_html__( 'Dismiss', 'relvato' ),
			esc_html__( '(opens in a new tab)', 'relvato' )
		);
	}

	/** "Dismiss" on the connect notice: remembered for this administrator. */
	public function dismiss_connect_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'relvato' ), 403 );
		}
		check_admin_referer( 'relvato_dismiss_connect_notice' );
		update_user_meta( get_current_user_id(), 'relvato_connect_notice_dismissed', 1 );
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url() );
		exit;
	}

	/**
	 * Relvato → MCP connector (1.29.0): what connecting Claude (or another AI assistant that speaks MCP) to Relvato does,
	 * the server address, and where to read more — the Developers page, and the guide to running WP-CLI on this site
	 * with Claude while Relvato checks every change. Nothing to configure here: the connection is made in the assistant.
	 */
	public function render_mcp_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$base = (string) $this->get_option( 'endpoint' );
		if ( '' === $base ) {
			$base = defined( 'RELVATO_APP_URL' ) ? RELVATO_APP_URL : 'https://app.relvato.com';
		}
		$app    = trailingslashit( $base );
		$mcp    = $app . 'api/mcp';
		$site   = 'https://www.relvato.com';
		$guide  = $site . '/guides/connect-claude-to-wordpress';
		$devs   = $site . '/developers';
		$claude = 'https://claude.ai/directory/relvato';
		?>
		<div class="wrap rv-app">
			<div class="rv-top">
				<div>
					<p class="rv-eyebrow">Relvato</p>
					<h1 class="rv-h1"><?php esc_html_e( 'MCP connector', 'relvato' ); ?></h1>
					<div class="rv-sub"><?php esc_html_e( 'Look after this site by asking Claude &mdash; or any AI assistant that speaks MCP.', 'relvato' ); ?></div>
				</div>
				<a class="rv-btn rv-btn-primary" href="<?php echo esc_url( $claude ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open in Claude', 'relvato' ); ?>&nbsp;&#8599;</a>
			</div>
			<hr class="wp-header-end">
			<div class="rv-mcp">
				<section class="rv-panel">
					<p class="rv-eyebrow"><?php esc_html_e( 'What it does', 'relvato' ); ?></p>
					<h2 class="rv-headline"><?php esc_html_e( 'Your monitoring, in a conversation', 'relvato' ); ?></h2>
					<p><?php esc_html_e( 'Connect Relvato to Claude and ask: &ldquo;set up monitors for my shop&rdquo;, &ldquo;why did last night&rsquo;s checkout run fail?&rdquo;, &ldquo;run the security monitors now&rdquo;. Claude can add a site, pick and schedule its monitors, run them, explain the results and read a failed run&rsquo;s fix brief with you &mdash; with your Relvato account, plan and rules.', 'relvato' ); ?></p>
					<p><?php esc_html_e( 'With WP-CLI as well, Claude can make a change on this site &mdash; update a plugin, adjust a setting &mdash; and have Relvato check the site right after.', 'relvato' ); ?></p>
					<p class="rv-small"><?php esc_html_e( 'Approving baselines, ignoring warnings and applying fixes stay in the Relvato app.', 'relvato' ); ?></p>
				</section>
				<section class="rv-panel">
					<p class="rv-eyebrow"><?php esc_html_e( 'Connect it', 'relvato' ); ?></p>
					<ol class="rv-steps">
						<li><?php /* translators: %1$s: opening bold tag, %2$s: closing bold tag. */ printf( esc_html__( 'In Claude, add Relvato from the %1$sConnectors Directory%2$s &mdash; or add a custom connector with this address:', 'relvato' ), '<b>', '</b>' ); ?></li>
					</ol>
					<div class="rv-copy"><code id="rv-mcp-url"><?php echo esc_html( $mcp ); ?></code><button type="button" class="rv-btn rv-btn-sm" data-rv-copy="rv-mcp-url"><?php esc_html_e( 'Copy', 'relvato' ); ?></button></div>
					<ol class="rv-steps" start="2">
						<li><?php esc_html_e( 'Sign in with your Relvato account when Claude asks, and allow access. No key needed.', 'relvato' ); ?></li>
						<li><?php /* translators: %1$s: opening link tag to API access in the Relvato app, %2$s: closing link tag. */ printf( esc_html__( 'Ask about your sites. Another client that needs a key? Create one under %1$sAPI access%2$s in the Relvato app.', 'relvato' ), '<a href="' . esc_url( $app . 'api-access' ) . '" target="_blank" rel="noopener">', '&nbsp;&#8599;</a>' ); ?></li>
					</ol>
				</section>
				<section class="rv-panel">
					<p class="rv-eyebrow"><?php esc_html_e( 'Read more', 'relvato' ); ?></p>
					<div class="rv-mcp-links">
						<a class="rv-mcp-link" href="<?php echo esc_url( $guide ); ?>" target="_blank" rel="noopener"><b><?php esc_html_e( 'Connect Claude to WordPress', 'relvato' ); ?></b><span class="rv-small"><?php esc_html_e( 'Run WP-CLI on your site with Claude, and check every change with Relvato.', 'relvato' ); ?></span></a>
						<a class="rv-mcp-link" href="<?php echo esc_url( $devs ); ?>" target="_blank" rel="noopener"><b><?php esc_html_e( 'Developers', 'relvato' ); ?></b><span class="rv-small"><?php esc_html_e( 'The REST API and MCP server: tools, sign-in, keys and limits.', 'relvato' ); ?></span></a>
						<a class="rv-mcp-link" href="<?php echo esc_url( $app . 'mcp' ); ?>" target="_blank" rel="noopener"><b><?php esc_html_e( 'MCP connector in the Relvato app', 'relvato' ); ?></b><span class="rv-small"><?php esc_html_e( 'The same page in your Relvato account.', 'relvato' ); ?></span></a>
					</div>
				</section>
			</div>
			<?php self::render_page_footer(); ?>
		</div>
		<?php
	}

	public function render_settings_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$o          = get_option( 'relvato_settings', array() );
		$configured = $this->is_configured();
		// Change events default ON for a fresh install (no saved setting yet); once saved, honour the
		// stored choice. sanitize_settings always writes the key, so an ABSENT key reliably means "new".
		$enabled    = array_key_exists( 'enabled', $o ) ? ! empty( $o['enabled'] ) : true;
		$has_woo    = class_exists( 'WooCommerce' );
		?>
		<div class="wrap rv-app">
			<div class="rv-top">
				<div>
					<p class="rv-eyebrow">Relvato</p>
					<h1 class="rv-h1"><?php esc_html_e( 'Settings', 'relvato' ); ?></h1>
					<div class="rv-sub"><?php esc_html_e( 'What this plugin does on this site. Monitors, schedules and alerts are managed in the Relvato app, or under Relvato &rarr; Dashboard &rarr; Monitors.', 'relvato' ); ?></div>
				</div>
				<?php if ( $configured && $enabled ) : ?>
					<span class="rv-state rv-state-good"><?php esc_html_e( 'Connected &amp; active', 'relvato' ); ?></span>
				<?php elseif ( $configured ) : ?>
					<span class="rv-state rv-state-warn"><?php esc_html_e( 'Configured but disabled', 'relvato' ); ?></span>
				<?php else : ?>
					<span class="rv-state rv-state-bad"><?php esc_html_e( 'Not configured', 'relvato' ); ?></span>
				<?php endif; ?>
			</div>
			<hr class="wp-header-end">
			<p class="rv-small" style="margin:0 0 14px"><?php
			printf(
				/* translators: %1$s, %3$s: opening bold tags, %2$s, %4$s: closing bold tags. */
				esc_html__( 'Detects site changes (core, plugin, theme, WooCommerce updates) and asks Relvato to re-run the monitors on your critical customer flows. Connect it with the button below, or paste the %1$sconnect token%2$s from the Relvato app (the site\'s %3$sSettings &rarr; Connection%4$s).', 'relvato' ),
				'<strong>',
				'</strong>',
				'<strong>',
				'</strong>'
			);
			?></p>
			<?php settings_errors( 'general' ); // WordPress's "Settings saved." after any other save (1.55.0). ?>
			<?php settings_errors( 'relvato_settings' ); ?>
			<?php $this->render_flash(); ?>
			<?php if ( ! $configured ) : ?>
				<div class="notice notice-info inline" style="padding:12px 16px;margin:12px 0;">
					<p style="margin:0 0 8px;font-size:14px;"><strong><?php esc_html_e( 'Connect this site to Relvato.', 'relvato' ); ?></strong>
						<?php esc_html_e( 'Free, no card. Relvato opens in a new tab: sign up or sign in and confirm this site — this page updates once it\'s connected.', 'relvato' ); ?></p>
					<p style="margin:0;">
						<a class="button button-primary" href="<?php echo esc_url( $this->connect_start_url() ); ?>" target="_blank" rel="noopener" data-rv-connect><?php esc_html_e( 'Connect with Relvato', 'relvato' ); ?>&nbsp;&#8599;<span class="screen-reader-text"> <?php esc_html_e( '(opens in a new tab)', 'relvato' ); ?></span></a>
						<span class="description" style="margin-left:8px;"><?php esc_html_e( 'Already have a connect token? Paste it below and save.', 'relvato' ); ?></span>
					</p>
				</div>
			<?php endif; ?>
			<form action="options.php" method="post" class="rv-panel">
				<?php settings_fields( 'relvato' ); ?>
				<input type="hidden" name="relvato_settings[opt_ins_form]" value="1">
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Enabled', 'relvato' ); ?></th>
						<td>
							<label>
								<input type="checkbox" id="relvato_enabled" name="relvato_settings[enabled]" value="1" <?php checked( $enabled ); ?>>
								<?php esc_html_e( 'Send change events to Relvato', 'relvato' ); ?>
							</label>
							<p class="description"><?php esc_html_e( 'The plugin tells Relvato the moment a plugin, theme, WordPress or WooCommerce update lands. On Pro and up, that re-runs the monitors the update can affect, right then; on the free plan you start the runs yourself, or run them weekly. Recommended.', 'relvato' ); ?></p>
							<p id="relvato_enabled_warn" class="notice notice-warning inline" style="padding:8px 12px;margin:8px 0 0;<?php echo $enabled ? 'display:none;' : ''; ?>">
								<?php /* translators: %1$s: opening bold tag, %2$s: closing bold tag. */ printf( esc_html__( '%1$sHeads up:%2$s with change events off, Relvato isn\'t told when your site changes — verification only runs on its schedule or when you trigger it manually, so a break introduced by an update can go unnoticed until the next scheduled run. We recommend keeping this on.', 'relvato' ), '<strong>', '</strong>' ); ?>
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="relvato_connect_token"><?php esc_html_e( 'Connect token', 'relvato' ); ?></label></th>
						<td>
							<textarea id="relvato_connect_token" name="relvato_settings[connect_token]" class="large-text code"
								rows="2" autocomplete="off" placeholder="relvato_v1_…"></textarea>
							<p class="description">
								<?php if ( $configured ) : ?>
									<?php
									printf(
										/* translators: %1$s: the site's Relvato id, %2$s: the Relvato address it reports to. */
										esc_html__( 'Connected to site %1$s at %2$s. Paste a new token to reconnect; leave blank to keep the current connection.', 'relvato' ),
										'<code>' . esc_html( $o['site_id'] ?? '' ) . '</code>',
										'<code>' . esc_html( $o['endpoint'] ?? '' ) . '</code>'
									);
									?>
								<?php else : ?>
									<?php esc_html_e( 'Paste the connect token from the Relvato app (the site\'s Settings → Connection). Keep it private.', 'relvato' ); ?>
								<?php endif; ?>
							</p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="relvato_verify_user"><?php esc_html_e( 'Verification user', 'relvato' ); ?></label></th>
						<td>
							<input type="text" id="relvato_verify_user" name="relvato_settings[verify_user]" class="regular-text"
								value="<?php echo esc_attr( $o['verify_user'] ?? '' ); ?>" placeholder="relvato-verify">
							<p class="description"><?php /* translators: %s: the default username, relvato-verify. */ printf( esc_html__( 'Username Relvato logs in as for logged-in checkout monitors (auto-created as a customer if missing). Leave blank to use %s.', 'relvato' ), '<code>relvato-verify</code>' ); ?></p>
						</td>
					</tr>
					<?php $cleanup_on = ( $o['cleanup_orders'] ?? '1' ) === '1'; ?>
					<tr>
						<th scope="row" style="<?php echo $has_woo ? '' : 'opacity:.5;'; ?>"><?php esc_html_e( 'Test orders', 'relvato' ); ?></th>
						<td>
							<?php if ( ! $has_woo ) : ?>
								<?php // Disabled checkboxes don't submit — carry the current value so save doesn't clobber it. ?>
								<input type="hidden" name="relvato_settings[cleanup_orders]" value="<?php echo $cleanup_on ? '1' : ''; ?>">
							<?php endif; ?>
							<label style="<?php echo $has_woo ? '' : 'opacity:.5;'; ?>">
								<input type="checkbox" name="relvato_settings[cleanup_orders]" value="1" <?php checked( $cleanup_on ); ?> <?php disabled( ! $has_woo ); ?>>
								<?php esc_html_e( 'Protect stock &amp; auto-remove verification orders', 'relvato' ); ?>
							</label>
							<p class="description">
								<?php if ( $has_woo ) : ?>
									<?php esc_html_e( 'Verification checkouts won\'t decrement inventory, and the resulting test orders are moved to Trash automatically. Recommended.', 'relvato' ); ?>
									<br><?php esc_html_e( 'Either way, test orders are marked (order meta _relvato_test) and kept out of Google Analytics, Google Ads, Meta, the other tracking plugins Relvato knows, and WooCommerce Analytics (WooCommerce 10.7 and later).', 'relvato' ); ?>
								<?php else : ?>
									<?php esc_html_e( 'Applies to WooCommerce stores only — no WooCommerce was detected on this site, so there are no test orders to manage.', 'relvato' ); ?>
								<?php endif; ?>
							</p>
						</td>
					</tr>
				</table>
				<?php // Real-user Core Web Vitals (off by default). ?>
					<table class="form-table" role="presentation">
						<?php $vitals_on = ( $o['field_vitals'] ?? '' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'Real-user Web Vitals', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[field_vitals]" value="1" <?php checked( $vitals_on ); ?>>
									<?php esc_html_e( 'Collect anonymous page-speed metrics from real visitors', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'Adds a tiny, cookieless script that measures real visitors\' Core Web Vitals (LCP, INP, CLS) and sends anonymous, aggregated timings to Relvato — no page URLs, no personal data, ~15% of page views. For slow page views it also names the element or script involved (CSS selector / script address without query strings), so you can see what to fix. Lets Relvato catch an update that slows the site for actual users, not just in a lab test. Off until you turn it on.', 'relvato' ); ?>
								</p>
							</td>
						</tr>
						<?php $activity_on = ( $o['activity_log'] ?? '' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'Activity log', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[activity_log]" value="1" <?php checked( $activity_on ); ?>>
									<?php esc_html_e( 'Send sign-ins, key changes and errors to Relvato', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'Reports administrator and editor sign-ins (login name, role and the first part of the IP address), counts of failed sign-ins (never the usernames tried), changes to key settings, edits in the theme and plugin file editors, application passwords, deleted administrators, and new PHP fatal errors and failed emails (the recipient\'s domain only). Relvato keeps the log outside your site and alerts you when an admin signs in from a new network. Needed by the Admin logins and Silent failures monitors. Off until you turn it on.', 'relvato' ); ?>
								</p>
							</td>
						</tr>
						<?php $test_login_on = ( $o['test_login'] ?? '' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'Test login', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[test_login]" value="1" <?php checked( $test_login_on ); ?>>
									<?php esc_html_e( 'Let Relvato sign in as a test customer', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'Relvato\'s monitors sign in as the verification user above (a customer account, never an administrator; created when first needed) to test logged-in checkout, the login form and password reset. Only requests signed with your site\'s secret can do this. Needed by the Account login, Logged-in checkout and Password reset monitors. Off until you turn it on.', 'relvato' ); ?>
								</p>
							</td>
						</tr>
						<?php $form_tests_on = ( $o['form_tests'] ?? '' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'Form tests', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[form_tests]" value="1" <?php checked( $form_tests_on ); ?>>
									<?php esc_html_e( 'Let Relvato submit test messages through your forms', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'For a signed test submission carrying Relvato\'s marker only: its notification email goes to your site\'s Relvato inbox instead of your team, the form plugin\'s CAPTCHA check and Akismet are skipped for it, and the test entry is deleted afterwards. Nothing changes for any other submission. Needed by the Contact form monitor. Off until you turn it on.', 'relvato' ); ?>
								</p>
							</td>
						</tr>
						<?php $outbound_on = ( $o['outbound_map'] ?? '' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'Outside services', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[outbound_map]" value="1" <?php checked( $outbound_on ); ?>>
									<?php esc_html_e( 'Record which outside services each plugin and theme contacts', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'When a plugin or theme calls another server from your site (an update or licence check, a remote feed, an API), Relvato records which plugin called which host name — never the full address, what was sent or what came back — and the day it was first and last seen. Relvato\'s Exposure scan lists them and tells you when a plugin starts contacting a new service, which is how a compromised vendor feed would reach your site. Only calls made by your server are seen, not ones made by scripts in a visitor\'s or administrator\'s browser. Switching this off deletes what was recorded. Off until you turn it on.', 'relvato' ); ?>
								</p>
							</td>
						</tr>
						<?php $abilities_on = ( $o['ai_abilities'] ?? '1' ) === '1'; ?>
						<tr>
							<th scope="row"><?php esc_html_e( 'AI assistants', 'relvato' ); ?></th>
							<td>
								<label>
									<input type="checkbox" name="relvato_settings[ai_abilities]" value="1" <?php checked( $abilities_on ); ?>>
									<?php esc_html_e( 'Let AI assistants on this site use Relvato', 'relvato' ); ?>
								</label>
								<p class="description">
									<?php esc_html_e( 'On WordPress 6.9 and later, Relvato registers four abilities with the WordPress Abilities API: get the site\'s status, list its monitors, get a fix brief for an issue, and run monitors now. An AI assistant connected through the WordPress MCP Adapter (or the REST API) can then use them, signed in as an administrator. None changes your site or a monitor\'s settings; runs count toward your plan. On by default — uncheck to remove them.', 'relvato' ); ?>
									<?php if ( ! function_exists( 'wp_register_ability' ) ) : ?>
										<br><em><?php /* translators: %s: the WordPress version this site runs. */ echo esc_html( sprintf( __( 'This site runs WordPress %s, which has no Abilities API yet.', 'relvato' ), get_bloginfo( 'version' ) ) ); ?></em>
									<?php endif; ?>
								</p>
							</td>
						</tr>
					</table>
					<?php submit_button(); ?>
			</form>
			<?php self::render_page_footer(); ?>
		</div>
		<?php
	}

	/* ============================ Security hardening ============================ */

	/**
	 * The hardening settings Relvato can switch on — a CLOSED set, mirrored in core hardening.ts (the app
	 * proposes them from the exposure scan's findings). Each switches off one thing the scan reports and is
	 * enforced by this plugin on every request; nothing on the site is edited, so Undo (next to the finding
	 * in the Relvato app) turns just that one back off and WordPress's default returns.
	 */
	const HARDENING_ITEMS = array(
		'disable_xmlrpc'        => array( 'Turn off XML-RPC', 'xmlrpc.php answers 403. Not applied while Jetpack is active, because Jetpack needs it.' ),
		'hide_rest_users'       => array( 'Hide the public user list', '/wp-json/wp/v2/users only answers logged-in users. The block editor keeps working.' ),
		'block_author_scan'     => array( 'Stop username lookups by number', '/?author=1 goes to the homepage instead of revealing a username. Author pages keep working.' ),
		'remove_generator'      => array( 'Remove the WordPress version tag', 'Drops the generator meta tag that tells visitors which WordPress version to attack.' ),
		'remove_powered_by'     => array( 'Remove the X-Powered-By header', 'Stops pages announcing the PHP version. The Server header belongs to your web server and stays.' ),
		'disable_file_editor'   => array( 'Turn off the theme and plugin file editor', 'Same effect as DISALLOW_FILE_EDIT: one stolen admin session can no longer rewrite live PHP.' ),
		'safe_security_headers' => array( 'Add safe security headers', 'X-Content-Type-Options, Referrer-Policy and X-Frame-Options (SAMEORIGIN), only where your site doesn\'t send them already. No CSP or HSTS: those can break a site and need a person to set them.' ),
		'block_uploads_listing' => array( 'Stop browsing the uploads folder', 'Adds an empty index.php to the uploads folders; turning this off removes only the ones Relvato added.' ),
	);

	/** Marker in the index.php files Relvato adds to uploads folders — only files carrying it are ever removed. */
	const UPLOADS_INDEX_MARKER = 'Added by Relvato to stop directory listing';

	/** The switched-on hardening items (known ids only, in catalog order). */
	private function hardening_active(): array {
		$saved = get_option( 'relvato_hardening', array() );
		return array_values( array_intersect( array_keys( self::HARDENING_ITEMS ), is_array( $saved ) ? array_map( 'strval', $saved ) : array() ) );
	}

	private function jetpack_active(): bool {
		return class_exists( 'Jetpack' ) || defined( 'JETPACK__VERSION' );
	}

	/** Media queries a preload may carry (core LCP_PRELOAD_MEDIA): the beacon's 768 px phone / desktop split. */
	const LCP_PRELOAD_MEDIA = array( '(max-width: 767px)', '(min-width: 768px)' );

	/**
	 * A page path as the preload fix stores and matches it: starts with "/", ends with "/" (WordPress's own
	 * permalinks), no query, no characters that could leave an attribute. null when it isn't one.
	 */
	private static function lcp_preload_path( string $p ): ?string {
		if ( '' === $p || '/' !== $p[0] || strlen( $p ) > 300 || false !== strpbrk( $p, " \t\r\n<>\"'?#\\" ) ) {
			return null;
		}
		return '/' === $p ? '/' : '/' . trim( $p, '/' ) . '/';
	}

	/** Whether `url` is on the site `home` (same host, or a subdomain of it — www. ignored on both). Pure. */
	public static function same_site_url( string $url, string $home ): bool {
		$base = static function ( $u ) {
			$h = strtolower( (string) wp_parse_url( $u, PHP_URL_HOST ) );
			return 0 === strpos( $h, 'www.' ) ? substr( $h, 4 ) : $h;
		};
		$h = $base( $url );
		$s = $base( $home );
		return '' !== $h && '' !== $s && ( $h === $s || substr( $h, -strlen( '.' . $s ) ) === '.' . $s );
	}

	/** Hook the preload printer only when a preload fix is on (called from the constructor). */
	public function enforce_lcp_preloads(): void {
		$all = get_option( 'relvato_lcp_preloads', array() );
		if ( is_array( $all ) && $all ) {
			add_filter( 'wp_preload_resources', array( $this, 'lcp_preload_resources' ) ); // 1.70.0: WordPress prints it, at wp_head 1
		}
	}

	/**
	 * The preload fix's images for the page being viewed (1.65.0), added to WordPress's own preload list (1.70.0) —
	 * WordPress prints and escapes the <link rel="preload"> tags, ahead of the stylesheets.
	 */
	public function lcp_preload_resources( $resources ) {
		$resources = is_array( $resources ) ? $resources : array();
		if ( is_admin() || is_feed() ) {
			return $resources;
		}
		$all = get_option( 'relvato_lcp_preloads', array() );
		$raw = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only compared with the stored paths, never printed or stored
		$uri = (string) wp_parse_url( $raw, PHP_URL_PATH );
		$key = self::lcp_preload_path( '' === $uri ? '/' : $uri );
		if ( ! is_array( $all ) || null === $key || empty( $all[ $key ] ) || ! is_array( $all[ $key ] ) ) {
			return $resources;
		}
		foreach ( $all[ $key ] as $img ) {
			if ( ! is_array( $img ) || empty( $img['href'] ) ) {
				continue;
			}
			$res = array( 'href' => esc_url_raw( (string) $img['href'] ), 'as' => 'image', 'fetchpriority' => 'high' ); // fetchpriority: WordPress 6.6+
			if ( isset( $img['media'] ) && in_array( $img['media'], self::LCP_PRELOAD_MEDIA, true ) ) {
				$res['media'] = $img['media'];
			}
			$resources[] = $res;
		}
		return $resources;
	}

	/**
	 * Enforce the switched-on hardening settings. Called from the constructor — i.e. while plugins load,
	 * after WordPress's default filters exist (so remove_action works) and before any page is rendered.
	 */
	public function enforce_hardening(): void {
		// Keep the uploads index files in step with the setting, however it changes (Fix, Undo, undo_last).
		add_action( 'add_option_relvato_hardening', array( $this, 'on_hardening_added' ), 10, 2 );
		add_action( 'update_option_relvato_hardening', array( $this, 'on_hardening_updated' ), 10, 2 );

		$on = array_flip( $this->hardening_active() );
		if ( ! $on ) {
			return;
		}
		if ( isset( $on['disable_file_editor'] ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true ); // the constant WordPress itself checks; one already set in wp-config.php wins
		}
		if ( isset( $on['disable_xmlrpc'] ) ) {
			add_action( 'plugins_loaded', array( $this, 'maybe_refuse_xmlrpc' ), 0 ); // after Jetpack could have loaded
			add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );
			add_filter( 'wp_headers', array( $this, 'filter_drop_pingback_header' ) );
			remove_action( 'wp_head', 'rsd_link' );
		}
		if ( isset( $on['hide_rest_users'] ) ) {
			add_filter( 'rest_endpoints', array( $this, 'filter_hide_rest_users' ) );
		}
		if ( isset( $on['block_author_scan'] ) ) {
			add_action( 'template_redirect', array( $this, 'maybe_block_author_scan' ), 0 ); // before redirect_canonical (10)
		}
		if ( isset( $on['remove_generator'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' ); // feeds too
		}
		if ( isset( $on['remove_powered_by'] ) ) {
			add_action( 'send_headers', array( $this, 'remove_powered_by_header' ) );
		}
		if ( isset( $on['safe_security_headers'] ) ) {
			add_action( 'send_headers', array( $this, 'send_safe_security_headers' ) );
		}
		if ( isset( $on['block_uploads_listing'] ) ) {
			add_filter( 'wp_handle_upload', array( $this, 'on_upload_add_index' ) ); // a new month's folder gets one too
		}
	}

	public function maybe_refuse_xmlrpc(): void {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && ! $this->jetpack_active() ) {
			if ( function_exists( 'status_header' ) ) {
				status_header( 403 );
			}
			header( 'Content-Type: text/plain; charset=utf-8' );
			echo esc_html__( 'XML-RPC is turned off on this site.', 'relvato' );
			exit;
		}
	}

	public function filter_xmlrpc_enabled( $enabled ) {
		return $this->jetpack_active() ? $enabled : false;
	}

	public function filter_drop_pingback_header( $headers ) {
		if ( is_array( $headers ) && ! $this->jetpack_active() ) {
			unset( $headers['X-Pingback'] );
		}
		return $headers;
	}

	/** Logged-out visitors don't get the user routes; the block editor (logged in, with a nonce) still does. */
	public function filter_hide_rest_users( $endpoints ) {
		if ( ! is_array( $endpoints ) || ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( (string) $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/** /?author=<number> — the username lookup — goes to the homepage for visitors. /author/<name>/ is untouched. */
	public function maybe_block_author_scan(): void {
		$author = isset( $_GET['author'] ) ? sanitize_text_field( wp_unslash( $_GET['author'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a public URL, only compared
		if ( '' === $author || ! preg_match( '/^\d+$/', $author ) || is_user_logged_in() ) {
			return;
		}
		wp_safe_redirect( home_url( '/' ), 301 );
		exit;
	}

	public function remove_powered_by_header(): void {
		if ( function_exists( 'header_remove' ) && ! headers_sent() ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/** The safe headers to add, given the (lower-case) names already on the response. Pure, for the check. */
	public static function missing_safe_headers( array $already ): array {
		$want = array(
			'X-Content-Type-Options' => 'nosniff',
			'Referrer-Policy'        => 'strict-origin-when-cross-origin',
			'X-Frame-Options'        => 'SAMEORIGIN',
		);
		$have = array_flip( array_map( 'strtolower', $already ) );
		$out  = array();
		foreach ( $want as $name => $value ) {
			if ( ! isset( $have[ strtolower( $name ) ] ) ) {
				$out[ $name ] = $value;
			}
		}
		return $out;
	}

	public function send_safe_security_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		$already = array();
		foreach ( headers_list() as $line ) {
			$already[] = trim( (string) strstr( $line, ':', true ) );
		}
		foreach ( self::missing_safe_headers( $already ) as $name => $value ) {
			header( $name . ': ' . $value );
		}
	}

	public function on_hardening_added( $option, $value ): void {
		$this->sync_uploads_index( array(), is_array( $value ) ? $value : array() );
	}

	public function on_hardening_updated( $old, $value ): void {
		$this->sync_uploads_index( is_array( $old ) ? $old : array(), is_array( $value ) ? $value : array() );
	}

	/** Add the uploads index files when the setting turns on; remove Relvato's own when it turns off. */
	private function sync_uploads_index( array $old, array $new ): void {
		$was = in_array( 'block_uploads_listing', $old, true );
		$now = in_array( 'block_uploads_listing', $new, true );
		if ( $now && ! $was ) {
			$this->add_uploads_index_files();
		} elseif ( $was && ! $now ) {
			$this->remove_uploads_index_files();
		}
	}

	/** Every uploads folder WordPress files into — the root and two levels down (year/month) — bounded. */
	private function uploads_dirs(): array {
		$info = function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array();
		$base = isset( $info['basedir'] ) ? rtrim( (string) $info['basedir'], '/\\' ) : '';
		if ( '' === $base || ! is_dir( $base ) ) {
			return array();
		}
		$dirs = array( $base );
		foreach ( (array) glob( $base . '/*', GLOB_ONLYDIR ) as $d1 ) {
			$dirs[] = $d1;
			foreach ( (array) glob( $d1 . '/*', GLOB_ONLYDIR ) as $d2 ) {
				$dirs[] = $d2;
			}
			if ( count( $dirs ) > 2000 ) {
				break;
			}
		}
		return array_slice( $dirs, 0, 2000 );
	}

	/** Drop a marked index.php where a folder has no index file of its own. Returns the files created. */
	private function add_uploads_index_files( ?array $dirs = null ): array {
		$created = array();
		foreach ( null === $dirs ? $this->uploads_dirs() : $dirs as $dir ) {
			if ( file_exists( $dir . '/index.php' ) || file_exists( $dir . '/index.html' ) || file_exists( $dir . '/index.htm' ) ) {
				continue; // never overwrite — and a folder that already has one isn't listable anyway
			}
			if ( self::put_file( $dir . '/index.php', "<?php\n// Silence is golden. " . self::UPLOADS_INDEX_MARKER . ".\n" ) ) {
				$created[] = $dir . '/index.php';
			}
		}
		if ( $created ) {
			$known = get_option( 'relvato_uploads_index', array() );
			update_option( 'relvato_uploads_index', array_values( array_unique( array_merge( is_array( $known ) ? $known : array(), $created ) ) ), false );
		}
		return $created;
	}

	/** Remove the index.php files Relvato added — only ones still carrying the marker. Returns the count. */
	private function remove_uploads_index_files(): int {
		$known   = get_option( 'relvato_uploads_index', array() );
		$removed = 0;
		foreach ( is_array( $known ) ? $known : array() as $file ) {
			$head = is_file( $file ) ? (string) @file_get_contents( $file, false, null, 0, 200 ) : ''; // phpcs:ignore
			if ( false !== strpos( $head, self::UPLOADS_INDEX_MARKER ) && self::delete_file( $file ) ) {
				$removed++;
			}
		}
		update_option( 'relvato_uploads_index', array(), false );
		return $removed;
	}

	public function on_upload_add_index( $upload ) {
		if ( is_array( $upload ) && ! empty( $upload['file'] ) ) {
			$this->add_uploads_index_files( array( dirname( (string) $upload['file'] ) ) );
		}
		return $upload;
	}

	/** Pending Action Scheduler jobs right now (null when the table isn't there). */
	private function action_queue_pending() {
		global $wpdb;
		$table = $wpdb->prefix . 'actionscheduler_actions';
		if ( ! $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) ) {
			return null;
		}
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE status = 'pending'" ); // phpcs:ignore
	}

	/** Flush the known caching layers. Returns which ones were cleared. */
	private function flush_caches(): array {
		$cleared = array();
		wp_cache_flush();
		$cleared[] = 'object-cache';
		if ( function_exists( 'w3tc_flush_all' ) ) { w3tc_flush_all(); $cleared[] = 'w3tc'; }
		if ( function_exists( 'wp_cache_clear_cache' ) ) { wp_cache_clear_cache(); $cleared[] = 'wp-super-cache'; }
		if ( function_exists( 'rocket_clean_domain' ) ) { rocket_clean_domain(); $cleared[] = 'wp-rocket'; }
		if ( class_exists( 'LiteSpeed\\Purge' ) && method_exists( 'LiteSpeed\\Purge', 'purge_all' ) ) { \LiteSpeed\Purge::purge_all(); $cleared[] = 'litespeed'; }
		// Cloudflare's edge (APO caches whole pages, /wp-json/ included) — via the official Cloudflare plugin,
		// when it's installed. Best effort: guarded, since it's another plugin's internals.
		if ( class_exists( '\CF\WordPress\Hooks' ) && method_exists( '\CF\WordPress\Hooks', 'purgeCacheEverything' ) ) {
			try {
				( new \CF\WordPress\Hooks() )->purgeCacheEverything();
				$cleared[] = 'cloudflare';
			} catch ( \Throwable $e ) { // phpcs:ignore -- a failed purge must never fail the fix
			}
		}
		return $cleared;
	}

	/* ============================ Plugin rollback + update holds ============================ */

	/** Plugin versions held back after a rollback: slug => { version, name, to, at }. */
	private function update_holds(): array {
		$holds = get_option( 'relvato_update_holds', array() );
		return is_array( $holds ) ? $holds : array();
	}

	/** wordpress.org plugin slugs and version strings only — they become part of a download URL. */
	public static function valid_plugin_slug( $s ): bool {
		return is_string( $s ) && (bool) preg_match( '/^[a-z0-9][a-z0-9-]{0,99}$/', $s );
	}

	public static function valid_plugin_version( $v ): bool {
		return is_string( $v ) && strlen( $v ) <= 40 && (bool) preg_match( '/^\d+(?:\.[0-9A-Za-z-]+){0,5}$/', $v );
	}

	/** The installed plugin in directory `slug`: [ file, name, version ] — or null. */
	private function installed_plugin( string $slug ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $meta ) {
			if ( dirname( $file ) === $slug ) {
				return array( 'file' => $file, 'name' => (string) ( $meta['Name'] ?? $slug ), 'version' => (string) ( $meta['Version'] ?? '' ) );
			}
		}
		return null;
	}

	/**
	 * Why a rollback of `slug` from `from` to `to` must not happen — or null when it may. Pure checks on
	 * what's installed, before anything is downloaded. Each refusal says what to do instead.
	 */
	public static function rollback_refusal( $slug, $from, $to, $installed, $self_slug, $wc_db_version, $schema_change = null ) {
		if ( ! self::valid_plugin_slug( $slug ) || ! self::valid_plugin_version( $from ) || ! self::valid_plugin_version( $to ) ) {
			return 'not a valid plugin or version';
		}
		if ( $slug === $self_slug ) {
			return 'Relvato does not roll itself back';
		}
		if ( ! $installed ) {
			return "that plugin isn't installed on this site";
		}
		if ( $installed['version'] !== $from ) {
			return "this site runs {$installed['name']} {$installed['version']}, not {$from} — nothing was rolled back";
		}
		if ( version_compare( $to, $from, '>=' ) ) {
			return "{$to} isn't older than {$from}";
		}
		// WooCommerce migrates its database on update and doesn't support running older code on it.
		if ( 'woocommerce' === $slug && $wc_db_version && version_compare( $wc_db_version, $to, '>' ) ) {
			return "WooCommerce already upgraded its database to {$wc_db_version}, and running {$to} on it isn't supported. Restore your host's backup from before the update instead";
		}
		// 1.80.3: any plugin whose update changed the database since (schema_change_since): older code on the newer
		// database may not work, and restoring a database backup would lose what arrived since. A plan, not a rollback.
		if ( is_array( $schema_change ) && $schema_change ) {
			return "The site's database changed since {$installed['name']} was updated to {$from} (" . self::schema_change_summary( $schema_change ) . "), so Relvato won't put {$to} back: older code may not work on the newer database, and restoring a database backup would lose what arrived since. Keep {$from} and see the plan in WordPress → Relvato";
		}
		return null;
	}

	/** Why an update of `slug` from `from` to `to` must not happen — or null when it may. Pure, like rollback_refusal. */
	public static function update_refusal( $slug, $from, $to, $installed, $self_slug, $held_version ) {
		if ( ! self::valid_plugin_slug( $slug ) || ! self::valid_plugin_version( $from ) || ! self::valid_plugin_version( $to ) ) {
			return 'not a valid plugin or version';
		}
		if ( $slug === $self_slug ) {
			return 'Relvato updates itself through WordPress, not through a fix';
		}
		if ( ! $installed ) {
			return "that plugin isn't installed on this site";
		}
		if ( $installed['version'] !== $from ) {
			return "this site runs {$installed['name']} {$installed['version']}, not {$from} — nothing was updated";
		}
		if ( version_compare( $to, $from, '<=' ) ) {
			return "{$to} isn't newer than {$from}";
		}
		if ( $held_version && (string) $held_version === (string) $to ) {
			return "{$to} is held back on this site because it broke its monitors before — release the hold first";
		}
		return null;
	}

	/** Plugins whose tables don't start with their folder name (WooCommerce's wc_… and the Action Scheduler it ships). */
	const SCHEMA_TABLE_PREFIXES = array( 'woocommerce' => array( 'wc_', 'woocommerce_', 'actionscheduler_' ) );

	/** Core's own tables, on any site of a network: a WordPress update changes their layout, never a plugin update. */
	const SCHEMA_CORE_TABLES = 'posts|postmeta|comments|commentmeta|terms|termmeta|term_taxonomy|term_relationships|options|links|users|usermeta|blogs|blogmeta|site|sitemeta|signups|registration_log';

	/**
	 * The database's layout (1.80.3): each of the site's tables except core's own, as a short hash of its columns (name,
	 * type, null-ability), and the options named as a database or schema version (gf_db_version, woocommerce_db_version…).
	 * Not plain `*_version` options: many plugins rewrite those on every update, which would make every update look like
	 * a migration. Table and option names and version numbers only, never a row. Read once per request.
	 */
	private function schema_snapshot(): array {
		if ( null !== $this->schema_now ) {
			return $this->schema_now;
		}
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT TABLE_NAME AS t, COLUMN_NAME AS c, COLUMN_TYPE AS y, IS_NULLABLE AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE %s ORDER BY TABLE_NAME, ORDINAL_POSITION', $wpdb->esc_like( $wpdb->base_prefix ) . '%' ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the layout itself, read when a plugin updates
		$core = '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?(' . self::SCHEMA_CORE_TABLES . ')$/';
		$cols = array();
		foreach ( (array) $rows as $r ) {
			$t = (string) $r['t'];
			if ( ! preg_match( $core, $t ) ) {
				$cols[ $t ] = ( $cols[ $t ] ?? '' ) . $r['c'] . ' ' . $r['y'] . ' ' . $r['n'] . ';';
			}
		}
		// Past 3000 tables (a large network) no layout is kept — an empty layout makes no claim either way — rather than a
		// slice whose edge moves as tables are added and reads as tables removed.
		$tables = array();
		if ( count( $cols ) <= 3000 ) {
			foreach ( $cols as $t => $sig ) {
				$tables[ substr( $t, strlen( $wpdb->base_prefix ) ) ] = substr( md5( $sig ), 0, 12 );
			}
		}
		$options = array();
		$found   = $wpdb->get_results( "SELECT option_name AS n, option_value AS v FROM {$wpdb->options} WHERE option_name REGEXP '(^|_)(db|database|schema)_?ver(sion)?$' AND option_name NOT IN ('db_version', 'initial_db_version') LIMIT 200", ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- options by the shape of their name, which get_option can't ask
		foreach ( (array) $found as $o ) {
			$options[ (string) $o['n'] ] = substr( (string) $o['v'], 0, 40 );
		}
		ksort( $options );
		$this->schema_now = array( 'tables' => $tables, 'options' => $options );
		return $this->schema_now;
	}

	/**
	 * Keep the layout before a plugin update (`$file` updated from `$from`) — or, with no file, a boundary — in the site's
	 * options (not autoloaded): the last 8, for at most 60 days, since an Undo is for an update that just broke something.
	 * A bulk update takes one layout, before its first plugin. Relvato's own rollback takes none.
	 */
	private function keep_schema_snapshot( $file, string $from ): void {
		$slug = null === $file ? null : dirname( (string) $file );
		if ( $this->rolling_back || ( null !== $file && ( '.' === $slug || $this->is_self_plugin( (string) $file ) || ! self::valid_plugin_version( $from ) ) ) ) {
			return;
		}
		$snaps = get_option( 'relvato_schema_snaps', array() );
		$snaps = is_array( $snaps ) ? array_values( $snaps ) : array();
		if ( null === $this->schema_taken ) {
			$cut   = time() - 60 * DAY_IN_SECONDS;
			$snaps = array_slice( array_values( array_filter( $snaps, static function ( $x ) use ( $cut ) {
				return is_array( $x ) && (int) ( $x['at'] ?? 0 ) > $cut;
			} ) ), -7 );
			$snaps[]            = array( 'at' => time(), 'plugins' => array(), 'layout' => $this->schema_snapshot() );
			$this->schema_taken = count( $snaps ) - 1;
		}
		if ( null !== $slug && isset( $snaps[ $this->schema_taken ] ) ) {
			$snaps[ $this->schema_taken ]['plugins'][ $slug ] = $from;
		}
		update_option( 'relvato_schema_snaps', $snaps, false );
	}

	/**
	 * activate_plugin, before the plugin runs its activation: a boundary, so the tables a newly activated plugin creates
	 * aren't put down to an earlier update. Not for a plugin with a kept layout of its own: WordPress re-activates a plugin
	 * after updating it, and its migration belongs to that update. Nothing to tell apart without a kept layout.
	 */
	public function note_schema_boundary( $plugin ): void {
		$snaps = get_option( 'relvato_schema_snaps', array() );
		if ( ! is_array( $snaps ) || ! $snaps || $this->is_self_plugin( (string) $plugin ) ) {
			return;
		}
		$slug = dirname( (string) $plugin );
		foreach ( $snaps as $x ) {
			if ( is_array( $x ) && isset( $x['plugins'][ $slug ] ) ) {
				return;
			}
		}
		$this->keep_schema_snapshot( null, '' );
	}

	/** A boundary whatever the plugin (an uninstall, a new network site): what follows is never an earlier update's. */
	public function note_schema_cut(): void {
		$snaps = get_option( 'relvato_schema_snaps', array() );
		if ( is_array( $snaps ) && $snaps ) {
			$this->keep_schema_snapshot( null, '' );
		}
	}

	/** The folder names of every installed plugin, active or not (whose tables a change may belong to). */
	private function schema_installed_slugs(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( array_keys( (array) get_plugins() ) as $file ) {
			$slug = dirname( (string) $file );
			if ( '.' !== $slug ) {
				$out[ $slug ] = true;
			}
		}
		return array_keys( $out );
	}

	/**
	 * What changed in the database since `slug` was updated from `before` (1.80.3): its layout before that update against
	 * the next kept layout (a later update's or activation's change isn't this one's), or against the database now. Null
	 * when nothing changed that this can see, or when no layout was kept (an update before 1.80.3) — both mean the Undo
	 * stays as it was, with no claim either way: a migration that only rewrites data changes no layout.
	 */
	private function schema_change_since( string $slug, string $before ): ?array {
		$snaps = get_option( 'relvato_schema_snaps', array() );
		$snaps = is_array( $snaps ) ? array_values( $snaps ) : array();
		for ( $i = count( $snaps ) - 1; $i >= 0; $i-- ) {
			if ( ! is_array( $snaps[ $i ] ) || ( $snaps[ $i ]['plugins'][ $slug ] ?? null ) !== $before ) {
				continue;
			}
			$next = isset( $snaps[ $i + 1 ]['layout'] ) && is_array( $snaps[ $i + 1 ]['layout'] ) ? $snaps[ $i + 1 ]['layout'] : $this->schema_snapshot();
			$diff = self::schema_diff( (array) ( $snaps[ $i ]['layout'] ?? array() ), $next );
			// A change goes to the plugin it looks most like among every installed one (and the ones updated together): a
			// table another plugin creates on first use is that plugin's. A name like nobody's stays — the doubt counts
			// against the rollback.
			$others = array_values( array_diff( array_unique( array_merge( array_map( 'strval', array_keys( (array) ( $snaps[ $i ]['plugins'] ?? array() ) ) ), $diff ? $this->schema_installed_slugs() : array() ) ), array( $slug ) ) );
			$diff   = $diff && $others ? self::schema_diff_for( $slug, $others, $diff ) : $diff;
			return $diff ? array_merge( $diff, array( 'since' => (int) ( $snaps[ $i ]['at'] ?? 0 ) ) ) : null;
		}
		return null;
	}

	/**
	 * Two layouts compared (1.80.3): tables added, changed or removed, and database-version options set, changed or
	 * removed. Null when nothing differs — or when either layout holds no tables (the database's layout couldn't be read,
	 * or the site has too many), since nothing can be said. Pure.
	 */
	public static function schema_diff( array $before, array $after ): ?array {
		$tb = (array) ( $before['tables'] ?? array() );
		$ta = (array) ( $after['tables'] ?? array() );
		if ( ! $tb || ! $ta ) {
			return null; // either read came back empty (an error, no access, too many tables): nothing can be said
		}
		$altered = array();
		foreach ( array_intersect_key( $ta, $tb ) as $t => $h ) {
			if ( (string) $tb[ $t ] !== (string) $h ) {
				$altered[] = (string) $t;
			}
		}
		$ob      = (array) ( $before['options'] ?? array() );
		$oa      = (array) ( $after['options'] ?? array() );
		$options = array();
		foreach ( array_unique( array_merge( array_keys( $ob ), array_keys( $oa ) ) ) as $n ) {
			$was = array_key_exists( $n, $ob ) ? (string) $ob[ $n ] : null;
			$now = array_key_exists( $n, $oa ) ? (string) $oa[ $n ] : null;
			if ( $was !== $now ) {
				$options[] = array( 'name' => (string) $n, 'from' => $was, 'to' => $now );
			}
		}
		$c = array(
			'added'   => array_map( 'strval', array_keys( array_diff_key( $ta, $tb ) ) ),
			'altered' => $altered,
			'removed' => array_map( 'strval', array_keys( array_diff_key( $tb, $ta ) ) ),
			'options' => $options,
		);
		return $c['added'] || $c['altered'] || $c['removed'] || $c['options'] ? $c : null;
	}

	/**
	 * How much a table or option name (prefix stripped) looks like `slug`'s own: 2 when it starts with the whole slug
	 * ("forms" → forms_entries), 1 with its first distinctive word ("wpforms-lite" → wpforms_…), else 0. Generic words
	 * never decide. Pure.
	 */
	public static function schema_name_match( string $slug, string $name ): int {
		$slug = strtolower( $slug );
		$name = (string) preg_replace( '/^\d+_/', '', strtolower( $name ) ); // a network site's tables: "7_wpforms_entries"
		foreach ( self::SCHEMA_TABLE_PREFIXES[ $slug ] ?? array() as $p ) {
			if ( 0 === strpos( $name, $p ) ) {
				return 2;
			}
		}
		if ( 0 === strpos( $name, str_replace( '-', '_', $slug ) ) ) {
			return 2;
		}
		foreach ( (array) preg_split( '/[-_]/', $slug ) as $w ) {
			if ( strlen( (string) $w ) >= 3 && ! in_array( $w, array( 'woocommerce', 'wordpress', 'lite', 'pro', 'premium', 'plugin', 'for', 'the', 'and' ), true ) ) {
				return 0 === strpos( $name, (string) $w ) ? 1 : 0;
			}
		}
		return 0;
	}

	/**
	 * A shared layout's change, for `slug`: each name goes to the plugin(s) it looks most like among those updated together
	 * (`others`), and a name like none of them goes to all — so the doubt counts against each rollback. Pure.
	 */
	public static function schema_diff_for( string $slug, array $others, array $c ): ?array {
		$mine = static function ( string $name ) use ( $slug, $others ): bool {
			$me   = self::schema_name_match( $slug, $name );
			$best = $me;
			foreach ( $others as $o ) {
				$best = max( $best, self::schema_name_match( (string) $o, $name ) );
			}
			return 0 === $best || $me === $best;
		};
		$out = array();
		foreach ( array( 'added', 'altered', 'removed' ) as $k ) {
			$out[ $k ] = array_values( array_filter( (array) ( $c[ $k ] ?? array() ), $mine ) );
		}
		$out['options'] = array_values( array_filter( (array) ( $c['options'] ?? array() ), static function ( $o ) use ( $mine ) {
			return $mine( (string) $o['name'] );
		} ) );
		return $out['added'] || $out['altered'] || $out['removed'] || $out['options'] ? $out : null;
	}

	/** A schema_diff in a line: "new tables: a, b; wpforms_db_version 1.7 → 1.8". Pure. */
	public static function schema_change_summary( array $c ): string {
		$list  = static function ( array $names ): string {
			$more = count( $names ) - 4;
			/* translators: %d: how many more tables. */
			return implode( ', ', array_slice( $names, 0, 4 ) ) . ( $more > 0 ? ' ' . sprintf( __( 'and %d more', 'relvato' ), $more ) : '' );
		};
		$parts = array();
		if ( ! empty( $c['added'] ) ) {
			/* translators: %s: table names. */
			$parts[] = sprintf( __( 'new tables: %s', 'relvato' ), $list( (array) $c['added'] ) );
		}
		if ( ! empty( $c['altered'] ) ) {
			/* translators: %s: table names. */
			$parts[] = sprintf( __( 'changed tables: %s', 'relvato' ), $list( (array) $c['altered'] ) );
		}
		if ( ! empty( $c['removed'] ) ) {
			/* translators: %s: table names. */
			$parts[] = sprintf( __( 'removed tables: %s', 'relvato' ), $list( (array) $c['removed'] ) );
		}
		foreach ( array_slice( (array) ( $c['options'] ?? array() ), 0, 3 ) as $o ) {
			$parts[] = null === $o['from'] ? $o['name'] . ' → ' . $o['to'] : ( null === $o['to'] ? $o['name'] . ' ✕' : $o['name'] . ' ' . $o['from'] . ' → ' . $o['to'] );
		}
		return implode( '; ', $parts );
	}

	/** 1.80.3: why a rollback must wait for its plan (the database changed since that update), or null when it may go ahead. */
	private function schema_blocks_rollback( $action ): ?string {
		if ( ! is_array( $action ) || 'rollback_plugin' !== (string) ( $action['type'] ?? '' ) ) {
			return null;
		}
		$slug = (string) ( $action['slug'] ?? '' );
		$to   = (string) ( $action['to'] ?? '' );
		if ( ! self::valid_plugin_slug( $slug ) || ! self::valid_plugin_version( $to ) || ! $this->schema_change_since( $slug, $to ) ) {
			return null;
		}
		return __( 'The database changed since that update, so Relvato won\'t put the older version back. Its plan is on this page instead.', 'relvato' );
	}

	/** 1.80.3: what arrived since `ts` that restoring a database backup would lose, as far as the plugin can count. */
	private function records_since( int $ts ): array {
		global $wpdb;
		$orders = null;
		if ( function_exists( 'wc_get_orders' ) ) {
			// HPOS or posts, whichever the store uses; Relvato's own test orders aside.
			$ids    = wc_get_orders( array( 'date_created' => '>' . $ts, 'return' => 'ids', 'limit' => 1000, 'meta_query' => array( array( 'key' => '_relvato_test', 'compare' => 'NOT EXISTS' ) ) ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- a bounded count
			$orders = is_array( $ids ) ? count( $ids ) : null;
		}
		$accounts = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->users} WHERE user_registered > %s", gmdate( 'Y-m-d H:i:s', $ts ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a count by registration time
		return array( 'orders' => $orders, 'accounts' => $accounts );
	}

	/**
	 * 1.80.3: the plan shown instead of an Undo that would put an older plugin back on a database its update changed —
	 * what changed, what arrived since that a database restore would lose, and the ways forward. Null when nothing changed
	 * that this can see, or no layout was kept: the Undo stays as it was. Escaped HTML.
	 */
	private function rollback_plan( array $action ): ?array {
		$slug = (string) ( $action['slug'] ?? '' );
		$from = (string) ( $action['from'] ?? '' );
		$to   = (string) ( $action['to'] ?? '' );
		if ( ! self::valid_plugin_slug( $slug ) || ! self::valid_plugin_version( $to ) ) {
			return null;
		}
		$c = $this->schema_change_since( $slug, $to );
		if ( ! $c ) {
			return null;
		}
		$inst  = $this->installed_plugin( $slug );
		$name  = $inst ? (string) $inst['name'] : $slug;
		$got   = $this->records_since( (int) $c['since'] );
		$when  = wp_date( (string) get_option( 'date_format' ) . ' ' . (string) get_option( 'time_format' ), (int) $c['since'] );
		$since = array();
		if ( null !== $got['orders'] ) {
			/* translators: %d: number of WooCommerce orders. */
			$since[] = sprintf( _n( '%d order', '%d orders', (int) $got['orders'], 'relvato' ), (int) $got['orders'] );
		}
		/* translators: %d: number of new user accounts. */
		$since[] = sprintf( _n( '%d new account', '%d new accounts', (int) $got['accounts'], 'relvato' ), (int) $got['accounts'] );
		$this->queue_schema_report( $slug, $from, $to, $c, $got );
		$steps = array(
			/* translators: 1: plugin name, 2: the version it runs now. */
			sprintf( __( 'Keep %1$s %2$s and fix forward: ask its author about the problem, or install their next release. Relvato re-runs your monitors when it updates.', 'relvato' ), $name, $from ),
			/* translators: %s: date and time of the update. */
			sprintf( __( 'If you have to go back, restore your host\'s backup from before %s to a staging copy first, then bring over the orders, entries and accounts created since. Restoring it over the live site would lose them.', 'relvato' ), $when ),
			/* translators: 1: plugin name, 2: the older version. */
			sprintf( __( 'Put %2$s back only if %1$s says its older version works with the upgraded database.', 'relvato' ), $name, $to ),
		);
		$li = '';
		foreach ( $steps as $step ) {
			$li .= '<li>' . esc_html( $step ) . '</li>';
		}
		return array(
			/* translators: 1: plugin name, 2: the older version. */
			'title' => sprintf( __( 'Don\'t put %1$s %2$s back with an Undo: the database changed since its update', 'relvato' ), $name, $to ),
			'html'  => '<span class="rv-small"><b>' . esc_html__( 'What changed since the update:', 'relvato' ) . '</b> ' . esc_html( self::schema_change_summary( $c ) ) . '</span>'
				/* translators: 1: date and time of the update, 2: what arrived, e.g. "12 orders, 3 new accounts". */
				. '<span class="rv-small">' . esc_html( sprintf( __( 'Since %1$s: %2$s. Relvato can\'t count form entries or other plugins\' records, so check those too.', 'relvato' ), $when, implode( ', ', $since ) ) ) . '</span>'
				. '<ul class="rv-sg-items">' . $li . '</ul>',
		);
	}

	/** 1.80.3: tell Relvato once — in the background, not while the page renders — that this Undo became a plan. Counts only. */
	private function queue_schema_report( string $slug, string $from, string $to, array $c, array $got ): void {
		$key  = $slug . '@' . $to . '@' . (int) $c['since'];
		$done = get_option( 'relvato_schema_reported', array() );
		$done = is_array( $done ) ? $done : array();
		if ( in_array( $key, $done, true ) || ! $this->is_configured() ) {
			return;
		}
		$done[] = $key;
		update_option( 'relvato_schema_reported', array_slice( $done, -20 ), false );
		wp_schedule_single_event(
			time(),
			'relvato_report_schema',
			array(
				array(
					'slug'     => $slug,
					'from'     => $from,
					'to'       => $to,
					'since'    => (int) $c['since'],
					'tables'   => count( $c['added'] ) + count( $c['altered'] ) + count( $c['removed'] ),
					'options'  => count( $c['options'] ),
					'orders'   => $got['orders'],
					'accounts' => (int) $got['accounts'],
				),
			)
		);
	}

	/** relvato_report_schema (cron): the report itself, signed like every plugin action. */
	public function report_schema_change( $schema ): void {
		if ( is_array( $schema ) ) {
			$this->report_applied( 'schema_change', array( 'schema' => $schema ) );
		}
	}

	/**
	 * Roll a wordpress.org plugin back to an older version and hold the version it replaced.
	 * The package URL is built here from a validated slug + version — never taken from the request — and
	 * the plugin must be exactly wordpress.org's copy of the installed version (checksums), so a paid plugin
	 * sharing a slug, or local edits, are never overwritten. Returns the result, or [ 'error' => … ].
	 */
	private function rollback_plugin( $action ): array {
		$slug = is_array( $action ) ? (string) ( $action['slug'] ?? '' ) : '';
		$from = is_array( $action ) ? (string) ( $action['from'] ?? '' ) : '';
		$to   = is_array( $action ) ? (string) ( $action['to'] ?? '' ) : '';
		$inst = self::valid_plugin_slug( $slug ) ? $this->installed_plugin( $slug ) : null;
		$why  = self::rollback_refusal( $slug, $from, $to, $inst, dirname( plugin_basename( __FILE__ ) ), get_option( 'woocommerce_db_version' ), $inst ? $this->schema_change_since( $slug, $to ) : null );
		if ( $why ) {
			return array( 'error' => $why );
		}
		// 1.69.0: only back to a version this site actually ran before an update (recorded by backup_before_plugin_update)
		// or has a backup of — never any older release, which a stolen signing secret could pick for a known hole.
		$ran = get_option( 'relvato_plugin_history', array() );
		if ( ! ( is_array( $ran ) && in_array( $to, (array) ( $ran[ $slug ] ?? array() ), true ) ) && ! $this->find_backup( $slug, $to ) ) {
			return array( 'error' => "this site didn't run {$inst['name']} {$to} before an update Relvato saw, so it won't install it — restore your host's backup instead" );
		}
		// A backup Relvato took before the update (any plugin wordpress.org can't give back) wins; otherwise
		// reinstall wordpress.org's copy.
		$this->rolling_back = true; // this reinstall isn't an update: no layout is kept for it
		try {
			$done = $this->restore_plugin_backup( $slug, $from, $to, $inst );
			if ( null === $done ) {
				$done = $this->reinstall_plugin( $slug, $from, $to, $inst, 'earlier' );
			}
		} finally {
			$this->rolling_back = false;
		}
		if ( isset( $done['error'] ) ) {
			return $done;
		}
		$holds          = $this->update_holds();
		$holds[ $slug ] = array( 'version' => $from, 'name' => $inst['name'], 'to' => $to, 'at' => gmdate( 'c' ) );
		update_option( 'relvato_update_holds', $holds, true ); // small, read on every request (1.68.0: autoloaded)
		return array_merge( $done, array( 'held' => $from ) );
	}

	/**
	 * Update a wordpress.org plugin to a specific newer version (a vulnerability's fixed version) — the same
	 * checks and install path as a rollback, in the other direction. A version held back after a rollback is
	 * refused. Verifying the update, and undoing it if it breaks a check, is Relvato's job (safe-change.ts).
	 */
	private function update_plugin( $action ): array {
		$slug  = is_array( $action ) ? (string) ( $action['slug'] ?? '' ) : '';
		$from  = is_array( $action ) ? (string) ( $action['from'] ?? '' ) : '';
		$to    = is_array( $action ) ? (string) ( $action['to'] ?? '' ) : '';
		$inst  = self::valid_plugin_slug( $slug ) ? $this->installed_plugin( $slug ) : null;
		$holds = $this->update_holds();
		$why   = self::update_refusal( $slug, $from, $to, $inst, dirname( plugin_basename( __FILE__ ) ), $holds[ $slug ]['version'] ?? null );
		if ( $why ) {
			return array( 'error' => $why );
		}
		$bad = $this->verify_plugin_checksums( $slug, $from );
		if ( null === $bad ) {
			// Not on wordpress.org: install what the vendor offers through WordPress, after a backup.
			return $this->update_vendor_plugin( $slug, $from, $to, $inst );
		}
		return $this->reinstall_plugin( $slug, $from, $to, $inst, 'newer', $bad );
	}

	/**
	 * Replace the installed wordpress.org copy of `slug` (`from`) with its version `to`. Refuses unless the
	 * installed files are exactly wordpress.org's `from`; confirms WordPress then reports `to`; keeps the
	 * plugin active if it was.
	 */
	private function reinstall_plugin( string $slug, string $from, string $to, array $inst, string $which, $bad = false ): array {
		// Must be wordpress.org's plugin, unmodified — that's also what makes its other versions trustworthy.
		// (`$bad` false = not checked yet; the update path has already asked.)
		if ( false === $bad ) {
			$bad = $this->verify_plugin_checksums( $slug, $from );
		}
		if ( null === $bad ) {
			return array( 'error' => "wordpress.org has no record of {$inst['name']} {$from}, so there's no official {$which} version to install. Relvato only changes plugins from wordpress.org" );
		}
		if ( $bad ) {
			return array( 'error' => "{$inst['name']}'s files differ from wordpress.org's copy of {$from} (for example " . $bad[0] . '), so Relvato won\'t overwrite them' );
		}

		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		if ( 'direct' !== get_filesystem_method() || ! WP_Filesystem() ) {
			return array( 'error' => 'WordPress on this server needs FTP details to change plugin files, so Relvato can\'t do it for you. Change it from your host\'s control panel instead' );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 ); // phpcs:ignore -- a large plugin's download + unzip
		}
		$was_active = is_plugin_active( $inst['file'] );
		$upgrader   = new Plugin_Upgrader( new WP_Ajax_Upgrader_Skin() );
		$installed  = $upgrader->install( "https://downloads.wordpress.org/plugin/{$slug}.{$to}.zip", array( 'overwrite_package' => true ) );
		if ( is_wp_error( $installed ) || ! $installed ) {
			$msg = is_wp_error( $installed ) ? $installed->get_error_message() : implode( ' ', (array) $upgrader->skin->get_error_messages() );
			return array( 'error' => "installing {$to} failed" . ( $msg ? ": {$msg}" : '' ) );
		}
		wp_clean_plugins_cache();
		$now = $this->installed_plugin( $slug );
		if ( ! $now || $now['version'] !== $to ) {
			return array( 'error' => "the install finished but WordPress reports " . ( $now ? $now['version'] : 'no plugin' ) . " instead of {$to}" );
		}
		$reactivated = false;
		if ( $was_active && ! is_plugin_active( $now['file'] ) ) {
			$act         = activate_plugin( $now['file'] );
			$reactivated = ! is_wp_error( $act );
		}
		return array(
			'slug'        => $slug,
			'name'        => $inst['name'],
			'from'        => $from,
			'to'          => $to,
			'active'      => is_plugin_active( $now['file'] ),
			'reactivated' => $reactivated,
			'cleared'     => $this->flush_caches(),
		);
	}

	/* ============================ Vendor plugins: offers, failed updates, backups ============================ */

	/** A plugin folder bigger than this isn't zipped before an update (a huge plugin on a small host). */
	const BACKUP_MAX_BYTES = 80 * 1024 * 1024;
	/** Backups older than this are deleted — by then the update has long been verified. */
	const BACKUP_MAX_AGE_DAYS = 60;

	/** WordPress's pending update for a plugin file: [ version, package (downloadable?) ] — or null. */
	private function update_offer( string $file ) {
		$t = get_site_transient( 'update_plugins' );
		$r = ( is_object( $t ) && isset( $t->response ) && is_array( $t->response ) && isset( $t->response[ $file ] ) ) ? (object) $t->response[ $file ] : null;
		$v = $r && isset( $r->new_version ) ? (string) $r->new_version : '';
		return '' === $v ? null : array( 'version' => $v, 'package' => ! empty( $r->package ) );
	}

	/** Whether WordPress's update data says the plugin comes from wordpress.org ("w.org/plugins/…"); null when it has none. */
	private function is_wporg_plugin( string $file ) {
		$t = get_site_transient( 'update_plugins' );
		if ( ! is_object( $t ) ) {
			return null;
		}
		foreach ( array( 'response', 'no_update' ) as $k ) {
			$list = isset( $t->$k ) && is_array( $t->$k ) ? $t->$k : array();
			if ( isset( $list[ $file ] ) ) {
				$e = (object) $list[ $file ];
				return isset( $e->id ) && 0 === strpos( (string) $e->id, 'w.org/plugins/' );
			}
		}
		return null;
	}

	/** Updates of each plugin that didn't install: slug => { version (offered), count, at, error }. */
	private function failed_updates(): array {
		$f = get_option( 'relvato_failed_updates', array() );
		return is_array( $f ) ? $f : array();
	}

	private function failed_update( string $slug ) {
		$f = $this->failed_updates();
		return isset( $f[ $slug ] ) ? $f[ $slug ] : null;
	}

	/**
	 * Remember an update of `file` that didn't install. `$same_version`: WordPress installed a package that
	 * held the version already there (a vendor serving its old files — typically when the licence isn't
	 * active); otherwise the install itself failed.
	 */
	private function note_failed_update( string $file, string $error, bool $same_version = false ): void {
		$slug  = dirname( $file );
		$slug  = '.' === $slug ? basename( $file, '.php' ) : $slug;
		$offer = $this->update_offer( $file );
		$f     = $this->failed_updates();
		$prev  = $f[ $slug ] ?? null;
		$ver   = $offer ? $offer['version'] : ( $prev['version'] ?? null );
		$f[ $slug ] = array(
			'version'      => $ver,
			'count'        => ( $prev && ( $prev['version'] ?? null ) === $ver ) ? (int) $prev['count'] + 1 : 1,
			'at'           => gmdate( 'c' ),
			'error'        => substr( $error, 0, 300 ),
			'same_version' => $same_version,
		);
		update_option( 'relvato_failed_updates', $f, false );
	}

	private function clear_failed_update( string $file ): void {
		$slug = dirname( $file );
		$slug = '.' === $slug ? basename( $file, '.php' ) : $slug;
		$f    = $this->failed_updates();
		if ( isset( $f[ $slug ] ) ) {
			unset( $f[ $slug ] );
			update_option( 'relvato_failed_updates', $f, false );
		}
	}

	/** What an upgrader said went wrong, as plain text (empty when it reported nothing). */
	private function upgrader_error( $upgrader ): string {
		$msgs = array();
		if ( is_object( $upgrader ) ) {
			if ( isset( $upgrader->result ) && is_wp_error( $upgrader->result ) ) {
				$msgs[] = $upgrader->result->get_error_message();
			}
			$skin = isset( $upgrader->skin ) && is_object( $upgrader->skin ) ? $upgrader->skin : null;
			if ( $skin && isset( $skin->result ) && is_wp_error( $skin->result ) ) {
				$msgs[] = $skin->result->get_error_message();
			}
			if ( $skin && method_exists( $skin, 'get_error_messages' ) ) {
				$msgs[] = (string) $skin->get_error_messages();
			}
		}
		$msgs = array_filter( array_map( 'trim', array_map( 'wp_strip_all_tags', $msgs ) ) );
		return implode( ' ', array_unique( $msgs ) );
	}

	/** Background auto-update results: note each plugin update that failed outright (e.g. a refused download). */
	public function on_auto_updates_complete( $results ): void {
		foreach ( (array) ( $results['plugin'] ?? array() ) as $r ) {
			$file = is_object( $r ) && isset( $r->item->plugin ) ? (string) $r->item->plugin : '';
			if ( '' === $file || $this->is_self_plugin( $file ) || ! isset( $r->result ) || true === $r->result ) {
				continue;
			}
			$err = is_wp_error( $r->result ) ? $r->result->get_error_message() : implode( ' ', array_slice( (array) ( $r->messages ?? array() ), -2 ) );
			$this->note_failed_update( $file, wp_strip_all_tags( (string) $err ) );
		}
	}

	private function backup_root(): string {
		return WP_CONTENT_DIR . '/relvato-backups';
	}

	/** Backups taken: slug => list of { version, file, at }, newest last. */
	private function backup_index(): array {
		$b = get_option( 'relvato_plugin_backups', array() );
		return is_array( $b ) ? $b : array();
	}

	/** The zip holding `slug` at `version`, when Relvato has one — else null. */
	private function find_backup( string $slug, string $version ) {
		foreach ( array_reverse( $this->backup_index()[ $slug ] ?? array() ) as $b ) {
			$path = $this->backup_root() . '/' . $slug . '/' . $b['file'];
			if ( (string) $b['version'] === $version && is_file( $path ) ) {
				return $path;
			}
		}
		return null;
	}

	private function latest_backup_version( string $slug ) {
		foreach ( array_reverse( $this->backup_index()[ $slug ] ?? array() ) as $b ) {
			if ( is_file( $this->backup_root() . '/' . $slug . '/' . $b['file'] ) ) {
				return (string) $b['version'];
			}
		}
		return null;
	}

	/** Before WordPress replaces a plugin, zip it — unless wordpress.org can give that version back. Never blocks the update. */
	public function backup_before_plugin_update( $response, $hook_extra ) {
		if ( is_wp_error( $response ) || empty( $hook_extra['plugin'] ) ) {
			return $response;
		}
		$file = (string) $hook_extra['plugin'];
		// The version being replaced, as installed right now — the true "from" of this update (the stored
		// snapshot can be stale: a restore, or a plugin copied in by FTP, doesn't pass through here).
		$meta = $this->plugin_meta( $file );
		if ( null !== $meta['version'] ) {
			$this->pre_install_versions[ $file ] = $meta['version'];
			// 1.69.0: the versions each plugin ran before an update — the only ones a rollback may go back to.
			$slug = dirname( $file );
			if ( '.' !== $slug && self::valid_plugin_version( (string) $meta['version'] ) ) {
				$ran          = get_option( 'relvato_plugin_history', array() );
				$ran          = is_array( $ran ) ? $ran : array();
				$list         = array_values( array_diff( (array) ( $ran[ $slug ] ?? array() ), array( $meta['version'] ) ) );
				$list[]       = (string) $meta['version'];
				$ran[ $slug ] = array_slice( $list, -10 );
				update_option( 'relvato_plugin_history', array_slice( $ran, -200, null, true ), false );
			}
			// 1.80.3: the database's layout before this update, so an Undo can tell whether the update changed it.
			$this->keep_schema_snapshot( $file, (string) $meta['version'] );
		}
		// 1.76.0: only once the site is connected — a backup exists to roll back from Relvato, so none before then.
		if ( $this->is_configured() && ! $this->is_self_plugin( $file ) && true !== $this->is_wporg_plugin( $file ) ) {
			$this->backup_plugin( $file ); // best effort: a failed backup only means no restore later
		}
		return $response;
	}

	/**
	 * Zip a plugin's folder into wp-content/relvato-backups/<slug>/ (denied to web visitors, random name).
	 * Keeps the two newest per plugin and drops backups older than BACKUP_MAX_AGE_DAYS. Returns
	 * [ 'version', 'file' ] or [ 'error' => … ].
	 */
	private function backup_plugin( string $file ): array {
		$slug = dirname( $file );
		if ( '.' === $slug || ! self::valid_plugin_slug( $slug ) ) {
			return array( 'error' => 'only plugins in their own folder can be backed up' );
		}
		$inst = $this->installed_plugin( $slug );
		$src  = WP_PLUGIN_DIR . '/' . $slug;
		if ( ! $inst || ! is_dir( $src ) ) {
			return array( 'error' => "that plugin isn't installed on this site" );
		}
		$version = self::valid_plugin_version( $inst['version'] ) ? $inst['version'] : '';
		if ( '' === $version ) {
			return array( 'error' => "its version ({$inst['version']}) can't be recorded" );
		}
		if ( $this->find_backup( $slug, $version ) ) {
			return array( 'version' => $version, 'existing' => true ); // already have this exact version
		}
		$files = array();
		$bytes = 0;
		try {
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $src, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
			foreach ( $it as $f ) {
				if ( $f->isFile() ) {
					$bytes  += (int) $f->getSize();
					$files[] = $f->getPathname();
					if ( $bytes > self::BACKUP_MAX_BYTES ) {
						return array( 'error' => "{$inst['name']} is too large to back up (over " . (int) ( self::BACKUP_MAX_BYTES / 1048576 ) . ' MB)' );
					}
				}
			}
		} catch ( \Throwable $e ) {
			return array( 'error' => "its files couldn't be read" );
		}
		$root = $this->backup_root();
		$dir  = $root . '/' . $slug;
		if ( ! wp_mkdir_p( $dir ) ) {
			return array( 'error' => "wp-content/relvato-backups couldn't be created" );
		}
		// Nothing in here is for the web: deny it (Apache) and blank the listing (everywhere else).
		if ( ! is_file( $root . '/.htaccess' ) ) {
			self::put_file( $root . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" );
		}
		foreach ( array( $root, $dir ) as $d ) {
			if ( ! is_file( $d . '/index.php' ) ) {
				self::put_file( $d . '/index.php', "<?php\n// Silence is golden.\n" );
			}
		}
		$name = $version . '-' . wp_generate_password( 20, false, false ) . '.zip';
		$zip  = $dir . '/' . $name;
		$base = strlen( WP_PLUGIN_DIR ) + 1;
		if ( class_exists( 'ZipArchive' ) ) {
			$z = new ZipArchive();
			if ( true !== $z->open( $zip, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) {
				return array( 'error' => "the backup file couldn't be written" );
			}
			foreach ( $files as $f ) {
				$z->addFile( $f, str_replace( '\\', '/', substr( $f, $base ) ) );
			}
			if ( ! $z->close() ) {
				self::delete_file( $zip );
				return array( 'error' => "the backup file couldn't be written" );
			}
		} else {
			require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
			$z = new PclZip( $zip );
			if ( 0 === $z->create( $files, PCLZIP_OPT_REMOVE_PATH, WP_PLUGIN_DIR ) ) {
				self::delete_file( $zip );
				return array( 'error' => "the backup file couldn't be written" );
			}
		}
		$index          = $this->backup_index();
		$list           = $index[ $slug ] ?? array();
		$list[]         = array( 'version' => $version, 'file' => $name, 'at' => gmdate( 'c' ) );
		$cutoff         = time() - self::BACKUP_MAX_AGE_DAYS * DAY_IN_SECONDS;
		$keep           = array();
		foreach ( array_reverse( $list ) as $b ) {
			$fresh = strtotime( (string) $b['at'] ) >= $cutoff;
			if ( count( $keep ) < 2 && $fresh ) {
				$keep[] = $b;
			} else {
				self::delete_file( $dir . '/' . $b['file'] );
			}
		}
		$index[ $slug ] = array_reverse( $keep );
		update_option( 'relvato_plugin_backups', $index, false );
		return array( 'version' => $version, 'file' => $name );
	}

	/**
	 * Put back the folder Relvato zipped before `slug` went from `to` to `from` (a rollback). Null when there's
	 * no backup of `to` — the caller falls back to wordpress.org. Unzips into WordPress's temp folder, checks it is
	 * `to`, stages it beside the installed folder, then swaps by renames, so a failure leaves the installed plugin as it was.
	 */
	private function restore_plugin_backup( string $slug, string $from, string $to, array $inst ) {
		$zip = $this->find_backup( $slug, $to );
		if ( ! $zip ) {
			return null;
		}
		require_once ABSPATH . 'wp-admin/includes/file.php';
		if ( 'direct' !== get_filesystem_method() || ! WP_Filesystem() ) {
			return array( 'error' => 'WordPress on this server needs FTP details to change plugin files, so Relvato can\'t do it for you. Change it from your host\'s control panel instead' );
		}
		global $wp_filesystem;
		$work = trailingslashit( get_temp_dir() ) . 'relvato-restore-' . wp_generate_password( 12, false, false );
		$res  = unzip_file( $zip, $work );
		if ( is_wp_error( $res ) ) {
			$wp_filesystem->delete( $work, true );
			return array( 'error' => "the backup of {$inst['name']} {$to} couldn't be unpacked: " . $res->get_error_message() );
		}
		$main = $work . '/' . $slug . '/' . basename( $inst['file'] );
		$data = is_file( $main ) ? get_plugin_data( $main, false, false ) : array();
		if ( (string) ( $data['Version'] ?? '' ) !== $to ) {
			$wp_filesystem->delete( $work, true );
			return array( 'error' => "the backup doesn't hold {$inst['name']} {$to}, so nothing was changed" );
		}
		// The writes below go into wp-content/plugins: a rollback puts another plugin's verified backup in place of its
		// folder, as WordPress's upgrader does (never this plugin's own folder, never data kept there). First the backup
		// is copied NEXT to the installed folder: a copy from temp can cross disks and fail halfway, and then only that
		// staged copy is incomplete. Then two renames on the same disk, each all-or-nothing: installed → aside, staged →
		// in place (and aside → back if that fails). Dot-names keep both out of WordPress's plugin list.
		$dest  = WP_PLUGIN_DIR . '/' . $slug;
		$stage = WP_PLUGIN_DIR . '/.relvato-restore-' . $slug;
		$aside = WP_PLUGIN_DIR . '/.relvato-replaced-' . $slug;
		$wp_filesystem->delete( $stage, true );
		$wp_filesystem->delete( $aside, true );
		$staged = move_dir( $work . '/' . $slug, $stage ); // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- staging a plugin's backup beside it
		$wp_filesystem->delete( $work, true );
		if ( true !== $staged ) {
			$wp_filesystem->delete( $stage, true );
			return array( 'error' => "the backup of {$inst['name']} {$to} couldn't be copied into place, so nothing was changed" );
		}
		if ( ! $wp_filesystem->move( $dest, $aside ) ) { // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- moving the installed version aside
			$wp_filesystem->delete( $stage, true );
			return array( 'error' => "{$inst['name']}'s folder couldn't be moved aside, so nothing was changed" );
		}
		if ( ! $wp_filesystem->move( $stage, $dest ) ) { // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- putting the backup in place
			$back = $wp_filesystem->move( $aside, $dest ); // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- putting the installed version back
			$wp_filesystem->delete( $stage, true );
			return array( 'error' => $back
				? "the backup couldn't be put in place, so {$inst['name']} {$from} was kept"
				: "the backup couldn't be put in place, and {$inst['name']} {$from} couldn't be moved back: it is in wp-content/plugins/.relvato-replaced-{$slug}" );
		}
		$wp_filesystem->delete( $aside, true );
		wp_clean_plugins_cache();
		$now = $this->installed_plugin( $slug );
		if ( ! $now || $now['version'] !== $to ) {
			return array( 'error' => 'the restore finished but WordPress reports ' . ( $now ? $now['version'] : 'no plugin' ) . " instead of {$to}" );
		}
		// A restore doesn't pass through WordPress's upgrader: keep the version snapshot true (the next update's
		// "from"), and report the change as a wordpress.org rollback's reinstall would be.
		$snap                              = get_option( 'relvato_version_snapshot', array() );
		$snap['plugins'][ $inst['file'] ] = $to;
		update_option( 'relvato_version_snapshot', $snap, false );
		$this->queue_event( array(
			'reason'  => 'upgrade',
			'type'    => 'plugin',
			'action'  => 'update',
			'targets' => array( $inst['file'] ),
			'changes' => array( array( 'slug' => $inst['file'], 'name' => $inst['name'], 'from' => $from, 'to' => $to ) ),
		) );
		return array(
			'slug'     => $slug,
			'name'     => $inst['name'],
			'from'     => $from,
			'to'       => $to,
			'restored' => 'backup',
			'active'   => is_plugin_active( $now['file'] ),
			'cleared'  => $this->flush_caches(),
		);
	}

	/** Why a vendor plugin can't be updated to `to` right now — or null. `offer` is WordPress's update_offer(). Pure. */
	public static function vendor_update_refusal( $name, $to, $offer ) {
		if ( ! $offer ) {
			return "WordPress isn't offering an update for {$name} right now. Check for updates in WordPress, then run the scan again";
		}
		if ( (string) $offer['version'] !== (string) $to ) {
			return "WordPress now offers {$name} {$offer['version']}, not {$to}. Run the scan again to update to it";
		}
		if ( empty( $offer['package'] ) ) {
			return "{$name}'s vendor isn't providing the download to this site — usually because {$name}'s licence isn't active here. Activate the licence in {$name}'s settings, then try again";
		}
		return null;
	}

	/**
	 * Update a plugin wordpress.org doesn't host to the version its vendor offers, through WordPress's own
	 * updater — only after a backup, since that backup is the only way back if the update breaks a check.
	 */
	private function update_vendor_plugin( string $slug, string $from, string $to, array $inst ): array {
		$why = self::vendor_update_refusal( $inst['name'], $to, $this->update_offer( $inst['file'] ) );
		if ( $why ) {
			return array( 'error' => $why );
		}
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		if ( 'direct' !== get_filesystem_method() || ! WP_Filesystem() ) {
			return array( 'error' => 'WordPress on this server needs FTP details to change plugin files, so Relvato can\'t do it for you. Change it from your host\'s control panel instead' );
		}
		$backup = $this->backup_plugin( $inst['file'] );
		if ( isset( $backup['error'] ) ) {
			return array( 'error' => "Relvato couldn't back up {$inst['name']} first ({$backup['error']}), so it won't update it — the update couldn't be undone" );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 ); // phpcs:ignore -- the vendor's download + unzip
		}
		$was_active = is_plugin_active( $inst['file'] );
		$upgrader   = new Plugin_Upgrader( new WP_Ajax_Upgrader_Skin() );
		$res        = $upgrader->upgrade( $inst['file'] );
		if ( is_wp_error( $res ) || ! $res ) {
			$msg = is_wp_error( $res ) ? $res->get_error_message() : $this->upgrader_error( $upgrader );
			return array( 'error' => "updating to {$to} failed" . ( $msg ? ": {$msg}" : '' ) );
		}
		wp_clean_plugins_cache();
		$now = $this->installed_plugin( $slug );
		if ( $now && $now['version'] === $from ) {
			return array( 'error' => "{$inst['name']} is still {$from} after the update — the download from its vendor held the same version. Vendor plugins usually deliver updates only while their licence is active on the site" );
		}
		if ( ! $now || $now['version'] !== $to ) {
			return array( 'error' => 'the update finished but WordPress reports ' . ( $now ? $now['version'] : 'no plugin' ) . " instead of {$to}" );
		}
		$reactivated = false;
		if ( $was_active && ! is_plugin_active( $now['file'] ) ) {
			$act         = activate_plugin( $now['file'] );
			$reactivated = ! is_wp_error( $act );
		}
		return array(
			'slug'        => $slug,
			'name'        => $inst['name'],
			'from'        => $from,
			'to'          => $to,
			'backup'      => $from,
			'active'      => is_plugin_active( $now['file'] ),
			'reactivated' => $reactivated,
			'cleared'     => $this->flush_caches(),
		);
	}

	/**
	 * Why `slug` must not be deactivated — or null when it may. Never Relvato (it verifies the change) or
	 * WooCommerce (the store), never a plugin other active plugins depend on, and only an active plugin.
	 */

	public static function deactivate_refusal( $slug, $installed, $self_slug, $active, $dependents ) {
		if ( ! self::valid_plugin_slug( $slug ) ) {
			return 'not a valid plugin';
		}
		if ( $slug === $self_slug ) {
			return 'Relvato does not deactivate itself';
		}
		if ( 'woocommerce' === $slug ) {
			return 'deactivating WooCommerce would take the store offline';
		}
		if ( isset( self::SECURITY_PLUGINS[ $slug ] ) ) {
			return 'Relvato does not deactivate security plugins — update it instead, or deactivate it yourself from WordPress → Plugins';
		}
		if ( ! $installed ) {
			return "that plugin isn't installed on this site";
		}
		if ( ! $active ) {
			return "{$installed['name']} is already inactive";
		}
		if ( $dependents ) {
			return "other active plugins need {$installed['name']} (" . implode( ', ', array_slice( (array) $dependents, 0, 3 ) ) . '), so deactivating it would break them';
		}
		return null;
	}

	private function deactivate_plugin( $action ): array {
		$slug = is_array( $action ) ? (string) ( $action['slug'] ?? '' ) : '';
		$inst = self::valid_plugin_slug( $slug ) ? $this->installed_plugin( $slug ) : null;
		$deps = array();
		if ( $inst && class_exists( 'WP_Plugin_Dependencies' ) && method_exists( 'WP_Plugin_Dependencies', 'get_dependents' ) ) {
			// WordPress 6.5+ plugin dependencies ("Requires Plugins"): active plugins that need this one.
			foreach ( (array) WP_Plugin_Dependencies::get_dependents( $slug ) as $dep_file ) {
				if ( is_plugin_active( $dep_file ) ) {
					$deps[] = dirname( $dep_file );
				}
			}
		}
		$why = self::deactivate_refusal( $slug, $inst, dirname( plugin_basename( __FILE__ ) ), $inst && is_plugin_active( $inst['file'] ), $deps );
		if ( $why ) {
			return array( 'error' => $why );
		}
		deactivate_plugins( $inst['file'] );
		if ( is_plugin_active( $inst['file'] ) ) {
			return array( 'error' => "WordPress kept {$inst['name']} active" );
		}
		// 1.69.0: remembered, so the undo (reactivate_plugin) can switch back on only what Relvato switched off.
		$off          = get_option( 'relvato_deactivated', array() );
		$off          = is_array( $off ) ? $off : array();
		$off[ $slug ] = time();
		update_option( 'relvato_deactivated', $off, false );
		return array( 'slug' => $slug, 'name' => $inst['name'], 'active' => false, 'cleared' => $this->flush_caches() );
	}

	/** Reactivate a plugin (undoing a deactivation). Runs its activation as WordPress does; reports a failure. */
	private function reactivate_plugin( $action ): array {
		$slug = is_array( $action ) ? (string) ( $action['slug'] ?? '' ) : '';
		$inst = self::valid_plugin_slug( $slug ) ? $this->installed_plugin( $slug ) : null;
		if ( ! $inst ) {
			return array( 'error' => "that plugin isn't installed on this site" );
		}
		if ( is_plugin_active( $inst['file'] ) ) {
			return array( 'slug' => $slug, 'name' => $inst['name'], 'active' => true, 'already' => true );
		}
		// 1.69.0: only a plugin Relvato itself deactivated (the undo of that) — never any dormant plugin on the site,
		// which a stolen signing secret could otherwise switch on (an old, vulnerable one left installed).
		$off = get_option( 'relvato_deactivated', array() );
		if ( ! is_array( $off ) || ! isset( $off[ $slug ] ) ) {
			return array( 'error' => "Relvato didn't deactivate {$inst['name']}, so it won't activate it — do that from WordPress → Plugins" );
		}
		$res = activate_plugin( $inst['file'] );
		if ( is_wp_error( $res ) ) {
			return array( 'error' => "WordPress couldn't reactivate {$inst['name']}: " . $res->get_error_message() );
		}
		unset( $off[ $slug ] );
		update_option( 'relvato_deactivated', $off, false );
		return array( 'slug' => $slug, 'name' => $inst['name'], 'active' => is_plugin_active( $inst['file'] ), 'cleared' => $this->flush_caches() );
	}

	/**
	 * Keep held versions from coming back: WordPress's auto-updater skips them, and any installer that
	 * goes through WordPress (a person, WP-CLI, ManageWP/MainWP, a host's update tool) is refused that
	 * exact version. A NEWER release installs normally. The hold is shown on the Plugins screen.
	 */
	public function enforce_update_holds(): void {
		if ( ! $this->update_holds() ) {
			return;
		}
		add_filter( 'auto_update_plugin', array( $this, 'filter_auto_update_hold' ), 20, 2 );
		add_filter( 'upgrader_source_selection', array( $this, 'refuse_held_package' ), 5, 4 );
		add_filter( 'plugin_row_meta', array( $this, 'hold_row_meta' ), 10, 2 );
		add_action( 'admin_post_relvato_release_hold', array( $this, 'admin_release_hold' ) );
	}

	/** "Release the hold" on the Plugins screen (1.70.0): the held version may install again. Relvato learns it from the plugin. */
	public function admin_release_hold(): void {
		$slug = isset( $_GET['slug'] ) ? sanitize_key( wp_unslash( $_GET['slug'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified just below, per slug
		if ( ! current_user_can( 'update_plugins' ) || ! self::valid_plugin_slug( $slug ) ) {
			wp_die( esc_html__( 'You are not allowed to change plugin updates.', 'relvato' ), 403 );
		}
		check_admin_referer( 'relvato_release_hold_' . $slug );
		$holds = $this->update_holds();
		if ( isset( $holds[ $slug ] ) ) {
			unset( $holds[ $slug ] );
			update_option( 'relvato_update_holds', $holds, true );
			$this->report_applied( 'fix_applied', array( 'local' => array( 'type' => 'release_hold', 'slug' => $slug ), 'ok' => true ) );
		}
		wp_safe_redirect( admin_url( 'plugins.php' ) );
		exit;
	}

	/** The hold on `slug` if `version` is exactly the held one — else null. */
	private function hold_for( $slug, $version ) {
		$holds = $this->update_holds();
		return isset( $holds[ $slug ] ) && (string) $holds[ $slug ]['version'] === (string) $version ? $holds[ $slug ] : null;
	}

	public function filter_auto_update_hold( $update, $item ) {
		$slug = is_object( $item ) ? (string) ( $item->slug ?? ( isset( $item->plugin ) ? dirname( (string) $item->plugin ) : '' ) ) : '';
		$ver  = is_object( $item ) ? (string) ( $item->new_version ?? '' ) : '';
		return $this->hold_for( $slug, $ver ) ? false : $update;
	}

	/** Refuse to install a held version, whoever asks. Reads the version from the unpacked package itself. */
	public function refuse_held_package( $source, $remote_source = null, $upgrader = null, $hook_extra = array() ) {
		if ( is_wp_error( $source ) || ! is_string( $source ) || ! is_dir( $source ) ) {
			return $source;
		}
		$slug = ! empty( $hook_extra['plugin'] ) ? dirname( (string) $hook_extra['plugin'] ) : basename( untrailingslashit( $source ) );
		$holds = $this->update_holds();
		if ( ! isset( $holds[ $slug ] ) ) {
			return $source;
		}
		if ( ! function_exists( 'get_plugin_data' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( (array) glob( trailingslashit( $source ) . '*.php' ) as $php ) {
			$data = get_plugin_data( $php, false, false );
			if ( ! empty( $data['Name'] ) ) {
				$hold = $this->hold_for( $slug, (string) $data['Version'] );
				if ( $hold ) {
					return new WP_Error(
						'relvato_held',
						/* translators: %1$s: plugin name, %2$s: the version it stays on, %3$s: the version held back. */
						sprintf( __( 'Relvato is holding %1$s at %2$s: version %3$s made this site\'s monitors fail, so it was rolled back. Release the hold in Relvato to install %3$s anyway — any newer version installs normally.', 'relvato' ), $hold['name'], $hold['to'], $hold['version'] )
					);
				}
				break;
			}
		}
		return $source;
	}

	public function hold_row_meta( $meta, $file ) {
		$holds = $this->update_holds();
		$slug  = dirname( (string) $file );
		if ( is_array( $meta ) && isset( $holds[ $slug ] ) ) {
			/* translators: %s: the plugin version Relvato holds back. */
			$line = esc_html( sprintf( __( 'Relvato: version %s is held back (it made this site\'s monitors fail). Newer versions install normally.', 'relvato' ), $holds[ $slug ]['version'] ) );
			// 1.70.0: the site's own admin can let it install again, from here — not only from Relvato.
			if ( current_user_can( 'update_plugins' ) ) {
				$url   = wp_nonce_url( add_query_arg( array( 'action' => 'relvato_release_hold', 'slug' => $slug ), admin_url( 'admin-post.php' ) ), 'relvato_release_hold_' . $slug );
				$line .= ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Release the hold', 'relvato' ) . '</a>';
			}
			$meta[] = $line;
		}
		return $meta;
	}

	/* ============================ Deactivation & uninstall ============================ */

	/**
	 * Deactivated: nothing of Relvato's may keep acting on the site. The coupon goes first — while the plugin
	 * is off, the filter that limits it to verified requests doesn't run. Pending cron events go too.
	 */
	public static function on_deactivate( $network_wide = false ): void {
		if ( is_multisite() && $network_wide ) {
			self::for_each_site( array( __CLASS__, 'deactivate_site' ) ); // 1.68.0: every site of a network, not just this one
			return;
		}
		self::deactivate_site();
	}

	/** Run a cleanup on every site of a multisite network (1.68.0). */
	private static function for_each_site( callable $fn ): void {
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $blog_id ) {
			switch_to_blog( (int) $blog_id );
			try {
				call_user_func( $fn );
			} finally {
				restore_current_blog();
			}
		}
	}

	private static function deactivate_site(): void {
		self::delete_verification_coupons();
		wp_clear_scheduled_hook( 'relvato_dispatch_event' );
		wp_clear_scheduled_hook( 'relvato_rest_self_check' );
		wp_clear_scheduled_hook( 'relvato_flush_failed_logins' );
		if ( function_exists( 'wp_unschedule_hook' ) ) {
			wp_unschedule_hook( 'relvato_cleanup_test_order' );
		}
	}

	/**
	 * Uninstalled: remove what the plugin created — the coupon, the settings (including the signing secret),
	 * its records and caches, the plugin backups, and the verification user it provisioned (only when that
	 * account is plainly Relvato's own: its email is the verification inbox and it can't edit anything).
	 */
	public static function on_uninstall(): void {
		if ( is_multisite() ) {
			self::for_each_site( array( __CLASS__, 'uninstall_site' ) ); // 1.68.0: each site's settings, secret, records
		} else {
			self::uninstall_site();
		}
		self::uninstall_files();
	}

	private static function uninstall_site(): void {
		self::deactivate_site();
		$opts  = get_option( 'relvato_settings', array() );
		$login = is_array( $opts ) && ! empty( $opts['verify_user'] ) ? (string) $opts['verify_user'] : 'relvato-verify';
		$user  = get_user_by( 'login', $login );
		$fallback = (string) get_option( 'relvato_verify_login', '' ); // 1.61.0: Relvato's own name when the usual one was taken
		foreach ( array_filter( array_unique( array( $login, $fallback ) ) ) as $name ) {
			$user   = get_user_by( 'login', $name );
			$marked = $user && get_user_meta( (int) $user->ID, 'relvato_verification_user', true );
			if ( $user && ! user_can( $user, 'edit_posts' ) && ( $marked || preg_match( '/@(verify\.relvato\.com|relvato-verify\.invalid)$/i', (string) $user->user_email ) ) ) {
				if ( ! function_exists( 'wp_delete_user' ) ) {
					require_once ABSPATH . 'wp-admin/includes/user.php';
				}
				wp_delete_user( (int) $user->ID );
			}
		}
		delete_option( 'relvato_verify_login' );
		foreach ( array( 'relvato_settings', 'relvato_failed_updates', 'relvato_failed_logins', 'relvato_failures', 'relvato_fix_log', 'relvato_form_tests', 'relvato_hardening', 'relvato_last_wc_version', 'relvato_lcp_preloads', 'relvato_plugin_arrivals', 'relvato_plugin_backups', 'relvato_quarantine', 'relvato_fp_baseline', 'relvato_rest_gate', 'relvato_update_holds', 'relvato_version_snapshot', 'relvato_opt_ins_migrated', 'relvato_outbound', 'relvato_coupon_virtual', 'relvato_deactivated', 'relvato_plugin_history' ) as $name ) {
			delete_option( $name );
		}
		foreach ( array( 'relvato_hello_sent', 'relvato_overview', 'relvato_pending_events', 'relvato_update_info', 'relvato_checks', 'relvato_ob_learning_since' ) as $name ) {
			delete_transient( $name );
		}
		delete_metadata( 'user', 0, 'relvato_connect_notice_dismissed', '', true );
		delete_metadata( 'user', 0, 'relvato_verification_user', '', true );
		delete_metadata( 'user', 0, 'relvato_last_login', '', true );
		delete_option( 'relvato_login_tracking_since' );
		delete_option( 'relvato_editor_tracking_since' );
		// The Dashboard's one-off messages (relvato_flash_<user id>, two minutes each).
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_relvato_flash_' ) . '%', $wpdb->esc_like( '_transient_timeout_relvato_flash_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- uninstall cleanup
		// …and a Connect started but never finished (relvato_connect_state_<user id>, 15 minutes each).
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_relvato_connect_state_' ) . '%', $wpdb->esc_like( '_transient_timeout_relvato_connect_state_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- uninstall cleanup
		// The index.php files the "uploads listing" hardening added — only ones still carrying Relvato's marker.
		$known = get_option( 'relvato_uploads_index', array() );
		foreach ( is_array( $known ) ? $known : array() as $file ) {
			$head = is_file( $file ) ? (string) file_get_contents( $file, false, null, 0, 200 ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file Relvato wrote.
			if ( false !== strpos( $head, self::UPLOADS_INDEX_MARKER ) ) {
				wp_delete_file( $file );
			}
		}
		delete_option( 'relvato_uploads_index' );
	}

	/** Files shared by a whole network: wp-content/relvato-backups (once, after every site's records are gone). */
	private static function uninstall_files(): void {
		// Relvato's backups of other plugins, through the WordPress filesystem API. Where it needs credentials (no direct
		// write access), the folder stays: wp-content/relvato-backups can then be removed by hand.
		$dir = WP_CONTENT_DIR . '/relvato-backups';
		if ( is_dir( $dir ) ) {
			if ( ! function_exists( 'WP_Filesystem' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			global $wp_filesystem;
			if ( WP_Filesystem() && $wp_filesystem ) {
				$wp_filesystem->delete( $dir, true );
			}
		}
	}

	/* ============================ Helpers ============================ */

	/**
	 * Write a small file through WordPress's filesystem API (1.70.0). Only where WordPress can write directly — a
	 * background request can't ask for FTP details — else it reports false and the caller carries on without it.
	 */
	private static function put_file( string $path, string $contents ): bool {
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( 'direct' !== get_filesystem_method( array(), dirname( $path ) ) || ! WP_Filesystem() ) {
			return false;
		}
		global $wp_filesystem;
		return (bool) $wp_filesystem->put_contents( $path, $contents, defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 );
	}

	/** Delete a file with WordPress's wp_delete_file() (1.70.0); true when it's gone. */
	private static function delete_file( string $path ): bool {
		wp_delete_file( $path );
		return ! file_exists( $path );
	}

	private function get_option( string $key, $default = '' ) {
		$opts = get_option( 'relvato_settings', array() );
		return $opts[ $key ] ?? $default;
	}

	/**
	 * 1.76.0: suggested wording for the site's privacy policy (Settings → Privacy → Policy Guide), for the two optional
	 * features that handle other people's data — the real-user speed script and the activity log. Both are off until the
	 * owner turns them on; the text says so, so the owner keeps only what applies.
	 */
	public function add_privacy_policy_content(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$p = static function ( string $text ): string {
			return '<p>' . esc_html( $text ) . '</p>';
		};
		$content = $p( __( 'This site uses Relvato to check that it keeps working (website monitoring). Relvato\'s monitors visit the site the way a visitor does; they don\'t collect information about you.', 'relvato' ) )
			. '<p><strong>' . esc_html__( 'Only if real-user speed measurement is turned on:', 'relvato' ) . '</strong> '
			. esc_html__( 'a small script measures how fast pages load for a sample of visitors and sends the timings, the page type, whether the device is a phone or a computer and, for slow pages, the slow element to Relvato (app.relvato.com). It sets no cookies and doesn\'t identify you.', 'relvato' ) . '</p>'
			. '<p><strong>' . esc_html__( 'Only if the activity log is turned on:', 'relvato' ) . '</strong> '
			. esc_html__( 'when an administrator or editor signs in, their login name, role and the first part of their IP address are sent to Relvato, to warn the site owner about sign-ins from new networks. Failed sign-ins are only counted; the usernames tried are never sent.', 'relvato' ) . '</p>'
			. $p( __( 'Relvato\'s privacy policy: https://www.relvato.com/privacy', 'relvato' ) );
		wp_add_privacy_policy_content( 'Relvato', wp_kses_post( $content ) );
	}

	private function is_configured(): bool {
		return $this->get_option( 'endpoint' ) && $this->get_option( 'signing_secret' ) && $this->get_option( 'site_id' );
	}
}
endif;

/**
 * Is this order one of Relvato's test orders (placed by a checkout monitor)? For a store's own reports, exports
 * or conversion uploads: skip the orders this returns true for. Accepts a WC_Order or an order id.
 *
 * @param WC_Order|int $order The order.
 */
if ( ! function_exists( 'relvato_is_test_order' ) ) :
	function relvato_is_test_order( $order ): bool {
		return Relvato_Plugin::instance()->is_test_order( $order );
	}
endif;

register_deactivation_hook( __FILE__, array( 'Relvato_Plugin', 'on_deactivate' ) );
register_uninstall_hook( __FILE__, array( 'Relvato_Plugin', 'on_uninstall' ) );
Relvato_Plugin::instance();
