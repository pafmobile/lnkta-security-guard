<?php
error_reporting(E_ALL);
define('ABSPATH', __DIR__.'/');
define('LNKTA_GUARD_2FA_KEY', base64_encode(str_repeat('k',32)));
$GLOBALS['options']=array();
function add_action(...$a){}
function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;}
class WP_User { public $roles=array('administrator'); }
class Two_Factor_Core { public static $providers=array(); public static function get_enabled_providers_for_user($u){return self::$providers;} }
require __DIR__.'/../lnkta-security-guard/two-factor.php';
function check($ok,$msg){if(!$ok)throw new Exception('FAIL '.$msg);echo 'PASS '.$msg."\n";}
check(!LNKTA_Guard_2FA::enabled(),'upgrade is opt-in');
$key='JBSWY3DPEHPK3PXP';
$a=LNKTA_Guard_2FA::seal(1,$key);
$b=LNKTA_Guard_2FA::seal(1,$key);
check(is_string($a)&&$a!==$b&&strpos($a,$key)===false,'random nonce and encrypted secret');
check(LNKTA_Guard_2FA::open(1,$a)===$key,'decrypt correct secret');
check(LNKTA_Guard_2FA::open(2,$a)==='','ciphertext bound to user');
check(LNKTA_Guard_2FA::open(1,$a.'!')==='','reject malformed ciphertext');
check(LNKTA_Guard_2FA::open(1,$key)==='','reject plaintext fallback');
$raw=base64_decode(substr($a,3));$raw[30]=chr(ord($raw[30])^1);
check(LNKTA_Guard_2FA::open(1,'v1:'.base64_encode($raw))==='','reject modified ciphertext');
$u=new WP_User();
check(!LNKTA_Guard_2FA::required(false,$u),'unenrolled user is optional');
$GLOBALS['options']['lnkta_guard_2fa_roles']=array('administrator');
check(LNKTA_Guard_2FA::required(false,$u),'required role fails closed');
$GLOBALS['options']['lnkta_guard_2fa_roles']=array();
Two_Factor_Core::$providers=array('Two_Factor_Totp');
check(LNKTA_Guard_2FA::required(false,$u),'unavailable enrolled provider still requires factor');
check(array_keys(LNKTA_Guard_2FA::providers(array('Two_Factor_Totp'=>1,'Two_Factor_Email'=>2,'Two_Factor_Backup_Codes'=>3,'Two_Factor_Dummy'=>4)))===array('Two_Factor_Totp','Two_Factor_Backup_Codes'),'only app and backup providers permitted');
class TickDB {
 public $prefix='wp_'; private $hits=0;
 public function prepare($sql,...$args){return array($sql,$args);}
 public function query($q){if(strpos($q[0],'INSERT')===0)return 1;if($this->hits >= $q[1][0])return 0;$this->hits=$q[1][0];return 1;}
}
$GLOBALS['wpdb']=new TickDB();
check(LNKTA_Guard_2FA::claim_tick(1,100),'first tick claimed');
check(!LNKTA_Guard_2FA::claim_tick(1,100),'same tick rejected');
check(!LNKTA_Guard_2FA::claim_tick(1,99),'older tick rejected');
check(LNKTA_Guard_2FA::claim_tick(1,101),'newer tick accepted');
$GLOBALS['options']['lnkta_guard_2fa_enabled']=true;
check(LNKTA_Guard_2FA::enabled(),'explicit opt-in');
define('LNKTA_GUARD_DISABLE_2FA',true);
check(!LNKTA_Guard_2FA::enabled(),'hosting emergency recovery');
