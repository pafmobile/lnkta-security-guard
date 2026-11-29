<?php
if (!defined('ABSPATH')) { exit; }
/** Login entry relocation only; authentication and authorization remain WordPress core. */
final class LNKTA_Guard_Login {
    public static function enabled() {
        return !is_multisite() && !(defined('LNKTA_GUARD_DISABLE_DOOR') && LNKTA_GUARD_DISABLE_DOOR) && (bool)get_option('lnkta_guard_door_enabled',false);
    }
    public static function path($url) {
        $p=parse_url($url,PHP_URL_PATH);
        if(!is_string($p))return '/';
        $p=rawurldecode($p);
        $p=str_replace('\\','/',$p);$out=array();
        foreach(explode('/',$p) as $part){if($part===''||$part==='.')continue;if($part==='..')array_pop($out);else $out[]=$part;}
        return '/'.implode('/',$out);
    }
    public static function kind($uri,$site,$home) {
        $path=self::path($uri);$base=rtrim(self::path($site),'/');$door=rtrim(self::path($home),'/').'/door';
        if($path===$door)return 'door';
        $low=strtolower($path);$login=strtolower($base.'/wp-login.php');$admin=strtolower($base.'/wp-admin');
        if($low===$login||strpos($low,$login.'/')===0)return 'old-login';
        if($low===$admin||strpos($low,$admin.'/')===0) {
            if(in_array($low,array($admin.'/admin-ajax.php',$admin.'/admin-post.php'),true))return 'public-handler';
            return 'admin';
        }
        return 'other';
    }
    public static function url() { return home_url('/door'); }
    public static function current_kind() { return self::kind($_SERVER['REQUEST_URI']??'/',site_url(),home_url()); }
    public static function boot() {
        add_filter('site_url',array(__CLASS__,'replace_url'),999,4);
        add_filter('network_site_url',array(__CLASS__,'replace_url'),999,3);
        add_action('init',array(__CLASS__,'protect'),-999);
        add_action('wp_loaded',array(__CLASS__,'route'),999);
        add_action('admin_menu',function(){add_management_page('LNKTA Login Address','LNKTA Login Address','manage_options','lnkta-guard-login',array(__CLASS__,'page'));});
        if(self::enabled() && self::current_kind()==='door' && !defined('DONOTCACHEPAGE'))define('DONOTCACHEPAGE',true);
    }
    public static function replace_url($url,$path='',$scheme=null,$blog_id=null) {
        if(!self::enabled() || !is_string($url))return $url;
        $u=parse_url($url);$site=parse_url(get_option('siteurl'));
        if(!$u||!$site||!isset($u['host'],$site['host'])||strtolower($u['host'])!==strtolower($site['host'])||($u['port']??null)!==($site['port']??null))return $url;
        if(self::path($url)!==rtrim(self::path(get_option('siteurl')),'/').'/wp-login.php')return $url;
        $door=self::url();
        // Honor WordPress's requested HTTPS login scheme without trusting forwarded headers.
        if(($u['scheme']??'')==='https')$door=preg_replace('~^http:~','https:',$door);
        return $door.(isset($u['query'])?'?'.$u['query']:'').(isset($u['fragment'])?'#'.$u['fragment']:'');
    }
    public static function protect() {
        if(!self::enabled() || (defined('WP_CLI')&&WP_CLI))return;
        $kind=self::current_kind();
        if($kind==='old-login' || ($kind==='admin'&&!is_user_logged_in())) {
            nocache_headers();status_header(404);
            wp_die('Page not found.','Not found',array('response'=>404));
        }
        if($kind==='door')$GLOBALS['pagenow']='wp-login.php';
    }
    public static function route() {
        if(!self::enabled() || self::current_kind()!=='door' || (defined('WP_CLI')&&WP_CLI))return;
        // Core login helpers explicitly read these globals when loaded from this method.
        global $error,$interim_login,$action,$user_login,$errors,$redirect_to,$reauth;
        $GLOBALS['pagenow']='wp-login.php';
        nocache_headers();status_header(200);
        if(!defined('DONOTCACHEPAGE'))define('DONOTCACHEPAGE',true);
        require ABSPATH.'wp-login.php';
        exit;
    }
    public static function page() {
        if(!current_user_can('manage_options'))return;
        if(($_SERVER['REQUEST_METHOD']??'')==='POST') {
            check_admin_referer('lnkta_guard_login');
            if(is_multisite())echo '<div class="notice notice-error"><p>Multisite is not supported. Nothing changed.</p></div>';
            elseif(isset($_POST['enable']) && (get_option('permalink_structure')==='' || get_page_by_path('door',OBJECT,get_post_types(array('public'=>true)))))echo '<div class="notice notice-error"><p>Nothing changed. Enable pretty permalinks and remove or rename any existing public page at /door first.</p></div>';
            else {update_option('lnkta_guard_door_enabled',isset($_POST['enable']),false);echo '<div class="notice notice-success"><p>Saved. Bookmark the login address below and exclude /door from server/CDN caches.</p></div>';}
        }
        echo '<div class="wrap"><h1>LNKTA Login Address</h1><p>Login address: <a href="'.esc_url(self::url()).'">'.esc_html(self::url()).'</a></p><p>When enabled, the WordPress login form, password reset, registration and logout links use /door. Direct wp-login.php access and anonymous wp-admin requests return 404 without revealing the new address. Signed-in users still use the normal wp-admin dashboard. Public admin-ajax.php and admin-post.php handlers keep their normal WordPress permissions.</p><form method="post">';
        wp_nonce_field('lnkta_guard_login');
        echo '<p><label><input type="checkbox" name="enable" value="1" '.(self::enabled()?'checked':'').'> Enable /door as the login address</label></p>';
        submit_button('Save login address');
        echo '</form><p>This reduces automated requests to the usual login address; it does not replace strong passwords, 2FA or malware cleanup. Updates leave this setting unchanged. Supported on single-site installations with pretty permalinks. Exclude /door and its query strings from all page/CDN caches. Test custom login and social-login integrations separately.</p><p>Recovery through trusted hosting access: add <code>define(\'LNKTA_GUARD_DISABLE_DOOR\', true);</code> to wp-config.php, or use <code>wp option update lnkta_guard_door_enabled 0</code>. This restores the original login entry without turning off the other Guard protections.</p></div>';
    }
}
LNKTA_Guard_Login::boot();
