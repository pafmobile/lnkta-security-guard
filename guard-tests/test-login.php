<?php
error_reporting(E_ALL);
define('ABSPATH',__DIR__.'/login-fixture/');
$GLOBALS['opts']=array('siteurl'=>'https://example.invalid/wp','home'=>'https://example.invalid','lnkta_guard_door_enabled'=>false);$GLOBALS['signed']=false;
function add_action(...$a){}function add_filter(...$a){}function is_multisite(){return false;}
function get_option($key,$default=false){return $GLOBALS['opts'][$key]??$default;}
function home_url($path=''){return $GLOBALS['opts']['home'].$path;}function site_url(){return $GLOBALS['opts']['siteurl'];}
function is_user_logged_in(){return $GLOBALS['signed'];}function nocache_headers(){}function status_header($s){$GLOBALS['status']=$s;}
class LoginBlocked extends Exception{}
function wp_die($message,$title,$args){throw new LoginBlocked((string)$args['response']);}
require __DIR__.'/../lnkta-security-guard/login.php';
function check($v,$name){if(!$v)throw new Exception('FAIL '.$name);echo 'PASS '.$name."\n";}
function blocked($uri){$_SERVER['REQUEST_URI']=$uri;try{LNKTA_Guard_Login::protect();return false;}catch(LoginBlocked $e){return $e->getMessage()==='404';}}
check(!LNKTA_Guard_Login::enabled(),'updates do not silently change login routes');
check(!blocked('/wp/wp-login.php'),'disabled module preserves original login');
$GLOBALS['opts']['lnkta_guard_door_enabled']=true;
foreach(array('/door','/door/','/door?action=lostpassword','/door?key=token&login=user','/%64oor') as $uri)check(LNKTA_Guard_Login::kind($uri,site_url(),home_url())==='door','door route '.$uri);
foreach(array('/wp/wp-login.php','/wp/wp-login.php/extra','/wp/%77p-login.php?action=login','/wp/wp-admin','/wp/wp-admin/','/wp/wp-admin/index.php','/wp/a/../wp-admin') as $uri)check(blocked($uri),'anonymous legacy entry blocked '.$uri);
foreach(array('/wp/wp-admin/admin-ajax.php?action=test','/wp/wp-admin/admin-post.php?action=form','/wp-json/wp/v2/posts','/portfolio/test','/?door=1') as $uri)check(!blocked($uri),'public route/handler preserved '.$uri);
check(blocked('/wp/wp-admin/admin-ajax.php/extra'),'handler exception is exact');
$GLOBALS['signed']=true;check(!blocked('/wp/wp-admin/edit.php'),'signed-in dashboard preserved');check(blocked('/wp/wp-login.php'),'old login does not redirect and reveal door');$GLOBALS['signed']=false;
$_SERVER['REQUEST_URI']='/door';LNKTA_Guard_Login::protect();check($GLOBALS['pagenow']==='wp-login.php','core login context set');
foreach(array('','?action=lostpassword','?action=logout&_wpnonce=nonce','?action=rp&key=a%2Bb&login=user&redirect_to=%2Fwp%2Fwp-admin%2F','?interim-login=1','?action=register') as $suffix){$url=LNKTA_Guard_Login::replace_url(site_url().'/wp-login.php'.$suffix);check($url===home_url('/door').$suffix,'login action and encoded query preserved '.$suffix);}
check(LNKTA_Guard_Login::replace_url('https://foreign.invalid/wp/wp-login.php')==='https://foreign.invalid/wp/wp-login.php','foreign login URLs untouched');
check(LNKTA_Guard_Login::replace_url('https://example.invalid/wp/wp-login.php-not')==='https://example.invalid/wp/wp-login.php-not','unrelated path not rewritten');
check(LNKTA_Guard_Login::replace_url(site_url().'/wp-admin/')===site_url().'/wp-admin/','dashboard URLs not rewritten');
$GLOBALS['opts']['siteurl']='https://example.invalid';$GLOBALS['opts']['home']='https://example.invalid/sub';check(LNKTA_Guard_Login::kind('/sub/door',site_url(),home_url())==='door','home subdirectory supported');
check(LNKTA_Guard_Login::replace_url('https://example.invalid/wp-login.php?action=rp')==='https://example.invalid/sub/door?action=rp','split home/site location supported');
$GLOBALS['opts']['home']='http://example.invalid/sub';check(strpos(LNKTA_Guard_Login::replace_url('https://example.invalid/wp-login.php'),'https://')===0,'HTTPS login scheme retained');
define('LNKTA_GUARD_DISABLE_DOOR',true);check(!LNKTA_Guard_Login::enabled(),'hosting recovery switch restores original entry');check(!blocked('/wp-login.php'),'recovery unblocks legacy login');
echo "Login route tests passed.\n";
