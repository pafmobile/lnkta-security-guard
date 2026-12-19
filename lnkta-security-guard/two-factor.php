<?php
if (!defined('ABSPATH')) { exit; }
/** Opt-in integration with a pinned, packaged WordPress Two Factor engine. */
final class LNKTA_Guard_2FA {
    const VERSION = '0.17.0';
    const OPTION = 'lnkta_guard_2fa_enabled';
    const ROLES = 'lnkta_guard_2fa_roles';
    private static $ready = false;
    public static function boot() {
        add_action('plugins_loaded', array(__CLASS__, 'load'), 99);
        add_action('admin_menu', array(__CLASS__, 'menu'));
    }
    public static function emergency() {
        return defined('LNKTA_GUARD_DISABLE_2FA') && LNKTA_GUARD_DISABLE_2FA === true;
    }
    public static function enabled() {
        return !self::emergency() && (bool)get_option(self::OPTION, false);
    }
    private static function engine() { return __DIR__.'/vendor/two-factor/two-factor.php'; }
    public static function key() {
        if (!defined('LNKTA_GUARD_2FA_KEY') || !is_string(LNKTA_GUARD_2FA_KEY) ||
            !function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) return false;
        $key = base64_decode(LNKTA_GUARD_2FA_KEY, true);
        return is_string($key) && strlen($key) === 32 ? $key : false;
    }
    public static function seal($user_id, $secret) {
        $key = self::key();
        if ($key === false || !is_string($secret) || !preg_match('/^[A-Z2-7]+$/D', $secret)) return false;
        $nonce = random_bytes(24);
        return 'v1:'.base64_encode($nonce.sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($secret, 'lnkta-totp:'.(int)$user_id, $nonce, $key));
    }
    public static function open($user_id, $value) {
        $key = self::key();
        if ($key === false || !is_string($value) || strpos($value, 'v1:') !== 0) return '';
        $raw = base64_decode(substr($value, 3), true);
        if (!is_string($raw) || strlen($raw) < 41) return '';
        try {
            $secret = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw, 24), 'lnkta-totp:'.(int)$user_id, substr($raw, 0, 24), $key);
            return is_string($secret) ? $secret : '';
        } catch (Throwable $e) { return ''; }
    }
    /** Claim strictly increasing TOTP ticks atomically across simultaneous requests. */
    public static function claim_tick($user_id, $tick) {
        global $wpdb;
        $tick = (int)$tick;
        if ($tick <= 0) return false;
        $table = $wpdb->prefix.'lnkta_guard';
        $bucket = hash('sha256', 'lnkta-2fa-tick|'.(int)$user_id);
        $expires = time()+86400;
        if ($wpdb->query($wpdb->prepare('INSERT IGNORE INTO '.$table.' (bucket,hits,expires) VALUES (%s,0,%d)', $bucket, $expires)) === false) return false;
        return $wpdb->query($wpdb->prepare('UPDATE '.$table.' SET hits=%d,expires=%d WHERE bucket=%s AND hits<%d', $tick, $expires, $bucket, $tick)) === 1;
    }
    public static function providers($providers) {
        return array_intersect_key($providers, array('Two_Factor_Totp'=>true,'Two_Factor_Backup_Codes'=>true));
    }
    public static function required($required, $user) {
        if ($required) return true;
        if (!$user instanceof WP_User) return false;
        if (array_intersect((array)$user->roles, (array)get_option(self::ROLES, array()))) return true;
        // A registered but unavailable enrolled factor must never silently become password-only.
        return (bool)array_intersect((array)Two_Factor_Core::get_enabled_providers_for_user($user), array('Two_Factor_Totp','Two_Factor_Backup_Codes'));
    }
    private static function prerequisites() {
        global $wp_version;
        if (is_multisite()) return 'Single-site only.';
        if (version_compare((string)$wp_version, '7.0', '<')) return 'WordPress 7.0 or later is required for this module.';
        if (!self::key()) return 'Configure the dedicated 32-byte base64 key in wp-config.php; PHP sodium is required.';
        if (!is_readable(self::engine())) return 'Install the complete, verified Security Guard package.';
        if (!self::$ready && (class_exists('Two_Factor_Core', false) || defined('TWO_FACTOR_DIR'))) return 'A separate Two Factor engine is active. Do not mix engines or their metadata.';
        return '';
    }
    public static function load() {
        if (!self::enabled()) return;
        $error = self::prerequisites();
        if ($error !== '') {
            // Fail closed rather than quietly downgrading an enabled factor.
            add_filter('authenticate', array(__CLASS__, 'unavailable'), PHP_INT_MAX, 3);
            return;
        }
        add_filter('two_factor_providers', array(__CLASS__, 'providers'), PHP_INT_MAX);
        add_filter('two_factor_fallback_provider_for_user', '__return_empty_string', PHP_INT_MAX);
        add_filter('two_factor_is_required_for_user', array(__CLASS__, 'required'), PHP_INT_MAX, 2);
        require_once self::engine();
        self::$ready = true;
        // Existing Guard throttle remains active; upstream calls wp_login_failed on bad 2FA.
        add_action('two_factor_user_authenticated', array(__CLASS__, 'authenticated'), 10, 2);
    }
    public static function unavailable($user, $name, $password) {
        if ($user instanceof WP_User) return new WP_Error('lnkta_2fa_unavailable', 'Two-factor service unavailable. Contact the site administrator.');
        return $user;
    }
    public static function authenticated($user, $provider) {
        $backup = $provider instanceof Two_Factor_Backup_Codes;
        LNKTA_Security_Guard::event($backup ? '2FA recovery code used' : '2FA verified', $user->ID);
        if ($backup && get_option('lnkta_guard_2fa_email', false) && LNKTA_Guard_Hardening::reserve_email()) {
            $email = get_option('lnkta_guard_alert_email');
            if (is_email($email)) wp_mail($email, '[LNKTA Security] 2FA recovery code used', 'A recovery code was used on '.home_url('/').' for user ID '.(int)$user->ID.'. Review this if unexpected.');
        }
    }
    public static function menu() {
        add_management_page('LNKTA Two-Factor Authentication', 'LNKTA Two-Factor Authentication', 'manage_options', 'lnkta-guard-2fa', array(__CLASS__, 'page'));
    }
    public static function page() {
        if (!current_user_can('manage_options')) return;
        nocache_headers();
        $error = self::prerequisites();
        $notice = '';
        if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
            check_admin_referer('lnkta_guard_2fa');
            $password = isset($_POST['current_password']) && is_string($_POST['current_password']) ? wp_unslash($_POST['current_password']) : '';
            $user = wp_get_current_user();
            if (!is_ssl() || !wp_check_password($password, $user->user_pass, $user->ID)) {
                $notice = 'HTTPS and the correct current password are required.';
            } elseif (self::emergency() || $error !== '') {
                $notice = 'Resolve the configuration issue before enabling 2FA.';
            } elseif (!self::enabled()) {
                // Refuse ambiguous migration of secrets from a previous standalone engine.
                global $wpdb;
                $existing = $wpdb->get_var($wpdb->prepare('SELECT COUNT(*) FROM '.$wpdb->usermeta.' WHERE meta_key=%s', '_two_factor_totp_key'));
                if ($existing === null || (int)$existing !== 0) {
                    $notice = 'Existing TOTP records or a database error require a reviewed migration.';
                } else {
                    update_option(self::OPTION, true, false);
                    LNKTA_Security_Guard::event('2FA module enabled', $user->ID);
                    $notice = 'Enabled. Reload this page, enrol your phone under Users → Profile, and test a separate browser.';
                }
            } elseif (!self::$ready || !Two_Factor_Core::is_current_user_session_two_factor()) {
                $notice = 'Sign in again using your authenticator before changing enforcement policy.';
            } else {
                $roles = array_keys(wp_roles()->roles);
                $requested = isset($_POST['roles']) && is_array($_POST['roles']) ? array_values(array_intersect($roles, array_filter(wp_unslash($_POST['roles']), 'is_string'))) : array();
                $unenrolled = 0;
                if ($requested) {
                    $users = get_users(array('role__in'=>$requested,'number'=>1001));
                    if (count($users)>1000) $unenrolled = 1;
                    else foreach ($users as $account) {
                        $providers = Two_Factor_Core::get_available_providers_for_user($account);
                        if (!is_array($providers) || !isset($providers['Two_Factor_Totp'])) $unenrolled++;
                    }
                }
                if ($unenrolled) $notice = 'Policy not changed: enrol all selected-role users first (maximum 1000 accounts per check).';
                else {
                    update_option(self::ROLES, $requested, false);
                    update_option('lnkta_guard_2fa_email', isset($_POST['email']), false);
                    LNKTA_Security_Guard::event('2FA enforcement policy changed', $user->ID);
                    $notice = 'Policy saved. Existing sessions are not retroactively upgraded; review and revoke old sessions if appropriate.';
                }
            }
        }
        echo '<div class="wrap"><h1>LNKTA Two-Factor Authentication</h1>';
        if ($notice !== '') echo '<div class="notice notice-info"><p>'.esc_html($notice).'</p></div>';
        echo '<p>Status: '.(self::emergency() ? 'Emergency bypass active' : (self::enabled() ? (self::$ready ? 'Enabled' : 'Enabled — engine unavailable or reload required') : 'Disabled')).'</p>';
        if ($error !== '') echo '<div class="notice notice-warning"><p>'.esc_html($error).'</p></div>';
        echo '<p>Google Authenticator, Microsoft Authenticator, Aegis and other TOTP apps work offline. Enrol under <a href="'.esc_url(admin_url('profile.php')).'">Users → Profile</a>. Save one-time recovery codes offline. No trusted-device bypass.</p>';
        echo '<form method="post" autocomplete="off">';
        wp_nonce_field('lnkta_guard_2fa');
        if (self::$ready) {
            echo '<h2>Require 2FA for roles</h2><p>Enrol every account before enforcing. Newly created accounts in required roles need administrator-assisted enrolment before first sign-in.</p>';
            foreach (wp_roles()->roles as $role=>$data) echo '<p><label><input type="checkbox" name="roles[]" value="'.esc_attr($role).'" '.checked(in_array($role,(array)get_option(self::ROLES,array()),true),true,false).'> '.esc_html(translate_user_role($data['name'])).'</label></p>';
            echo '<p><label><input type="checkbox" name="email" value="1" '.checked(get_option('lnkta_guard_2fa_email',false),true,false).'> Email alerts when a recovery code is used</label></p>';
        }
        echo '<p><label>Current password <input type="password" name="current_password" required autocomplete="current-password"></label></p>';
        submit_button(self::enabled() ? 'Save policy' : 'Enable two-factor authentication');
        echo '</form><p>Emergency recovery from trusted hosting access: define <code>LNKTA_GUARD_DISABLE_2FA</code> as true in wp-config.php. Remove it once recovered. Keep a secure backup of the separate encryption key; rotating WordPress salts does not rotate this key.</p></div>';
    }
}
LNKTA_Guard_2FA::boot();
