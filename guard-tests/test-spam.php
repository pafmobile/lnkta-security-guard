<?php
error_reporting(E_ALL);define('ABSPATH',__DIR__.'/spam-fixture/');define('WP_PLUGIN_DIR',ABSPATH.'plugins');
$GLOBALS['opts']=array();$GLOBALS['mails']=array();$GLOBALS['scheduled']=array();
function add_action(...$a){}function add_filter(...$a){}function get_option($k,$d=false){return $GLOBALS['opts'][$k]??$d;}
function update_option($k,$v,...$a){$GLOBALS['opts'][$k]=$v;return true;}function delete_option($k){unset($GLOBALS['opts'][$k]);}
function add_option($k,$v,...$a){if(isset($GLOBALS['opts'][$k]))return false;$GLOBALS['opts'][$k]=$v;return true;}
function wp_next_scheduled($h){return $GLOBALS['scheduled'][$h]??false;}function wp_schedule_event($t,$s,$h){$GLOBALS['scheduled'][$h]=$t;return true;}
function home_url($p=''){return 'https://example.test'.$p;}function admin_url($p){return home_url('/wp-admin/'.$p);}
function is_wp_error($r){return isset($r['error']);}function wp_remote_retrieve_response_code($r){return $r['status'];}
function wp_remote_retrieve_header($r,$h){return $r[$h]??'';}function wp_remote_retrieve_body($r){return $r['body'];}
function wp_safe_remote_get($u,$args){$GLOBALS['request']=array($u,$args);return $GLOBALS['response'];}
class LNKTA_Guard_Hardening {static function notice($s,$details){$key='lnkta_guard_last_email_'.hash('sha256',$s);$hash=hash('sha256',serialize($details));if(get_option($key)===$hash)return false;if(count($GLOBALS['mails'])>=2)return false;$GLOBALS['mails'][]=array($s,$details);update_option($key,$hash);return true;}}
require __DIR__.'/../lnkta-security-guard/spam.php';
function check($v,$s){if(!$v)throw new Exception('FAIL '.$s);echo 'PASS '.$s."\n";}
$links='<a href="https://casino-one.test/offer?token=private">Casino offer</a><a href="https://casino-two.test/bonus">Casino bonus</a><a href="https://news-three.test/">News</a>';
$html='<html><body><div class="content-block" style="position: absolute; left: -7395px; top: -7026px;">'.$links.'</div></body></html>';
$r=LNKTA_Guard_Spam::inspect_html($html,home_url(),'homepage');check(count($r['findings'])===1,'observed offscreen hidden-link pattern detected');
$f=$r['findings'][0];check($f['link_count']===3&&$f['domain_count']===3,'link and domain evidence counted');check(strpos(serialize($f),'token=')===false&&strpos(serialize($f),'private')===false,'query secrets absent from evidence');
check(LNKTA_Guard_Spam::inspect_html('<body>'.$links.'</body>',home_url(),'visible')['findings']===array(),'visible editorial links not treated as spam');
check(LNKTA_Guard_Spam::inspect_html('<div style="display:none"><a href="https://help.test">Help</a><a href="https://docs.test">Docs</a></div>',home_url(),'menu')['findings']===array(),'ordinary hidden menu not flagged');
check(LNKTA_Guard_Spam::inspect_html('<a style="position:absolute;left:-10000px" href="#content">Skip to content</a>',home_url(),'accessibility')['findings']===array(),'accessibility skip link not flagged');
check(LNKTA_Guard_Spam::inspect_html('<div style="position:absolute;left:-9000px"><a href="/local">One</a><a href="https://sub.example.test">Two</a><a href="https://www.example.test">Three</a></div>',home_url(),'local')['findings']===array(),'same-site and subdomain links ignored');
check(!LNKTA_Guard_Spam::external('https://www.example.test/',home_url())&&LNKTA_Guard_Spam::external('https://example.test.evil.test/',home_url()),'domain boundary comparison is exact');
check(count(LNKTA_Guard_Spam::inspect_html('<style>.concealed {position:absolute;left:-12000px}</style><div class="concealed">'.$links.'</div>',home_url(),'css')['findings'])===1,'simple CSS class hiding detected');
check(count(LNKTA_Guard_Spam::inspect_html('<div style="display:none">'.$links.'</div>',home_url(),'hidden')['findings'])===1,'hidden spam topics require multiple external domains');
check(count(LNKTA_Guard_Spam::inspect_html('<div style="position:absolute;left:-9999px"><div style="position:absolute;left:-9999px">'.$links.'</div></div>',home_url(),'nested')['findings'])===1,'nested hidden wrappers do not duplicate evidence');
check(!empty(LNKTA_Guard_Spam::inspect_html(str_repeat('x',LNKTA_Guard_Spam::LIMIT+1),home_url(),'large')['errors']),'oversized HTML reported incomplete');
$sample="<?php class Example_Link_Injector { const CACHE='flm_config_cache'; protected function config(){ return array('blocks_template'=>'<div style=\"position:absolute;left:-7395px;top:-7026px\">{blocks}</div>'); } }";
check(count(LNKTA_Guard_Spam::source_findings('plugins/renamed/file.php',$sample))===1,'renamed injector source detected structurally without execution');
check(LNKTA_Guard_Spam::source_findings('plugins/footer-links-manager/example.php','<?php // normal footer utility')===array(),'folder name alone never proves spam');
check(LNKTA_Guard_Spam::source_findings('plugins/guard/spam.php',file_get_contents(__DIR__.'/../lnkta-security-guard/spam.php'))===array(),'detector does not flag its own signatures');
@mkdir(WP_PLUGIN_DIR.'/footer-links-manager',0700,true);file_put_contents(WP_PLUGIN_DIR.'/footer-links-manager/footer-links-manager.php',$sample);
$GLOBALS['response']=array('status'=>200,'content-type'=>'text/html','body'=>$html);
LNKTA_Guard_Spam::schedule();LNKTA_Guard_Spam::schedule();check(count($GLOBALS['scheduled'])===1,'single bounded background schedule');
$r=LNKTA_Guard_Spam::scan();check(count($r['findings'])===2,'published HTML and injector source reported together');
check($GLOBALS['request'][1]['redirection']===0&&$GLOBALS['request'][1]['limit_response_size']===LNKTA_Guard_Spam::LIMIT+1,'loopback redirects and response size bounded');
check(count($GLOBALS['mails'])===1&&$r['email_accepted'],'evidence eligible for existing capped mailer');
LNKTA_Guard_Spam::scan();check(count($GLOBALS['mails'])===1,'unchanged evidence not emailed repeatedly');
check(is_file(WP_PLUGIN_DIR.'/footer-links-manager/footer-links-manager.php'),'detection does not delete source');
unlink(WP_PLUGIN_DIR.'/footer-links-manager/footer-links-manager.php');$GLOBALS['response']['body']='<html><body>clean</body></html>';
LNKTA_Guard_Spam::scan();$GLOBALS['response']['body']=$html;LNKTA_Guard_Spam::scan();check(count($GLOBALS['mails'])===2,'recurrence can alert after a complete clean observation');
$GLOBALS['response']['status']=302;$r=LNKTA_Guard_Spam::scan();check(!empty($r['errors']),'redirect is incomplete coverage, never certified clean');
$GLOBALS['response']=array('error'=>true);check(!empty(LNKTA_Guard_Spam::scan()['errors']),'HTTP failure preserved as incomplete coverage');
check(get_option('lnkta_guard_spam_lock',null)===null,'lock released after failures');
echo "SEO spam detection tests passed.\n";
