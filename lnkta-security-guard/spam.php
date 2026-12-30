<?php
if(!defined('ABSPATH'))exit;
/** Bounded, read-only SEO-spam inspection. Never buffer visitor responses or execute inspected code. */
final class LNKTA_Guard_Spam {
    const LIMIT=2097152;
    const SUBJECT='Hidden SEO spam needs review';
    public static function boot(){
        add_action('init',array(__CLASS__,'schedule'));
        add_action('lnkta_guard_spam_scan',array(__CLASS__,'scan'));
        add_action('admin_menu',function(){add_management_page('LNKTA Spam Check','LNKTA Spam Check','manage_options','lnkta-guard-spam',array(__CLASS__,'page'));});
    }
    public static function schedule(){
        if(!wp_next_scheduled('lnkta_guard_spam_scan'))wp_schedule_event(time()+30,'twicedaily','lnkta_guard_spam_scan');
    }
    public static function source_findings($path,$source){
        if(!is_string($source)||strlen($source)>1048576||strpos($source,'flm_config_cache')===false||strpos($source,'blocks_template')===false||!function_exists('token_get_all'))return array();
        $has_class=false;$literals=array();
        foreach(token_get_all($source) as $token)if(is_array($token)){
            if($token[0]===T_CLASS)$has_class=true;
            if($token[0]===T_CONSTANT_ENCAPSED_STRING)$literals[]=substr($token[1],1,-1);
        }
        if(!$has_class||!in_array('flm_config_cache',$literals,true)||!in_array('blocks_template',$literals,true))return array();
        foreach($literals as $literal)if(self::hidden_reason($literal)==='offscreen')return array('Possível injetor de spam SEO: código combina configuração de links, blocos HTML e posicionamento muito fora do ecrã. Rever o ficheiro: '.$path);
        return array();
    }
    public static function hidden_reason($style){
        $s=strtolower(preg_replace('/\s+/',' ',(string)$style));
        if(preg_match('/(?:^|[;"\s])position\s*:\s*(?:absolute|fixed)\b/',$s)&&preg_match_all('/(?:left|right|top|bottom)\s*:\s*(-\d+(?:\.\d+)?)\s*px\b/',$s,$m))foreach($m[1] as $n)if((float)$n<=-1000)return 'offscreen';
        if(preg_match('/(?:^|[;"\s])(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\s*!important)?\s*(?:;|$)|font-size\s*:\s*0(?:px|em|rem|%)?\s*(?:;|$))/',$s))return 'hidden';
        return '';
    }
    private static function host($url){return strtolower(preg_replace('/^www\./i','',(string)parse_url($url,PHP_URL_HOST)));}
    public static function external($url,$home){
        if(strpos($url,'//')===0)$url='https:'.$url;
        if(!preg_match('~^https?://~i',$url))return false;
        $host=self::host($url);$own=self::host($home);
        return $host!==''&&$own!==''&&$host!==$own&&substr($host,-strlen('.'.$own))!=='.'.$own;
    }
    private static function clean_url($url){
        if(strpos($url,'//')===0)$url='https:'.$url;
        $p=parse_url($url);if(!$p||empty($p['host']))return '';
        return substr(($p['scheme']??'https').'://'.$p['host'].($p['path']??'/'),0,220);
    }
    public static function inspect_html($html,$home,$location){
        $result=array('findings'=>array(),'errors'=>array());
        if(!is_string($html)||strlen($html)>self::LIMIT){$result['errors'][]='HTML não verificado: excede o limite de 2 MiB.';return $result;}
        if(!class_exists('DOMDocument')){$result['errors'][]='HTML não verificado: a extensão PHP DOM não está disponível.';return $result;}
        $dom=new DOMDocument();$dom->resolveExternals=false;$dom->substituteEntities=false;
        $previous=libxml_use_internal_errors(true);
        try{$ok=$dom->loadHTML('<?xml encoding="utf-8" ?>'.$html,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING);}finally{libxml_clear_errors();libxml_use_internal_errors($previous);}
        if(!$ok){$result['errors'][]='Não foi possível analisar o HTML recebido.';return $result;}
        $xpath=new DOMXPath($dom);$css=array();
        // Only simple class/id rules from inline <style>; no external stylesheet requests.
        foreach($dom->getElementsByTagName('style') as $sheet){
            if(preg_match_all('/([^{}]+)\{([^{}]+)\}/',substr($sheet->textContent,0,131072),$rules,PREG_SET_ORDER))foreach($rules as $rule){
                $reason=self::hidden_reason($rule[2]);if(!$reason)continue;
                foreach(explode(',',$rule[1]) as $selector)if(count($css)<100&&preg_match('/^[.#][a-zA-Z_][\w-]*$/',trim($selector)))$css[trim($selector)]=$rule[2];
            }
        }
        $nodes=$xpath->query('//*[@style or @hidden or @class or @id]');$seen=array();$checked=0;$link_budget=0;
        foreach($nodes as $node){
            if(++$checked>15000){$result['errors'][]='Análise HTML parcial: limite de 15 000 elementos atingido.';break;}
            $style=$node->getAttribute('style');$classes=preg_split('/\s+/',trim($node->getAttribute('class')));
            foreach($classes as $class)if(isset($css['.'.$class]))$style.=';'.$css['.'.$class];
            if(isset($css['#'.$node->getAttribute('id')]))$style.=';'.$css['#'.$node->getAttribute('id')];
            $reason=self::hidden_reason($style);if(!$reason&&$node->hasAttribute('hidden'))$reason='hidden';if(!$reason)continue;
            $links=array();$domains=array();$topic=false;$scanned=0;$paths=array();
            foreach($node->getElementsByTagName('a') as $a){
                if(++$link_budget>20000){$result['errors'][]='Análise HTML parcial: limite total de 20 000 visitas a links atingido.';return $result;}
                if(++$scanned>1000){$result['errors'][]='Análise de um bloco parcial: limite de 1 000 links atingido.';break;}
                $href=trim($a->getAttribute('href'));$key=$a->getNodePath();
                if(isset($seen[$key])||!self::external($href,$home))continue;
                $host=self::host(strpos($href,'//')===0?'https:'.$href:$href);$domains[$host]=true;$paths[]=$key;
                $text=trim(preg_replace('/\s+/u',' ',$a->textContent));
                if(preg_match('/casino|cassino|jackpot|sportsbook|viagra|cialis|payday[\s-]*loan|porn/i',$host.' '.$text))$topic=true;
                $links[]=array('url'=>self::clean_url($href),'text'=>substr($text,0,100));
            }
            $count=count($links);$suspicious=($reason==='offscreen'&&$count>=3&&count($domains)>=2)||($topic&&$count>=2&&count($domains)>=2);
            if(!$suspicious)continue;
            foreach($paths as $key)$seen[$key]=true;
            $hosts=array_keys($domains);sort($hosts);
            $result['findings'][]=array('type'=>'hidden_links','location'=>$location,'reason'=>$reason==='offscreen'?'Links externos num bloco posicionado muito fora do ecrã':'Links externos com termos de spam num bloco oculto','link_count'=>$count,'domain_count'=>count($hosts),'domains'=>array_slice($hosts,0,12),'examples'=>array_slice($links,0,6));
            if(count($result['findings'])>=20){$result['errors'][]='Relatório limitado a 20 blocos suspeitos.';break;}
        }
        $result['errors']=array_values(array_unique($result['errors']));return $result;
    }
    public static function scan(){
        $lock=(int)get_option('lnkta_guard_spam_lock',0);if($lock&&time()-$lock<120)return get_option('lnkta_guard_spam_report',array());
        if($lock)delete_option('lnkta_guard_spam_lock');if(!add_option('lnkta_guard_spam_lock',time(),'','no'))return array();
        try{
            $report=array('time'=>gmdate('c'),'findings'=>array(),'errors'=>array(),'coverage'=>'Página inicial pública, HTML manual guardado pelo injetor conhecido e ficheiro conhecido. A pesquisa de cópias renomeadas integra a verificação de ficheiros.');
            $url=home_url('/');
            $response=wp_safe_remote_get($url,array('timeout'=>12,'redirection'=>0,'limit_response_size'=>self::LIMIT+1,'cookies'=>array(),'headers'=>array('Accept'=>'text/html'),'user-agent'=>'LNKTA-Security-Guard/1.6.0 SEO-check'));
            if(is_wp_error($response))$report['errors'][]='Página inicial não verificada: o pedido HTTP falhou.';
            elseif(wp_remote_retrieve_response_code($response)!==200)$report['errors'][]='Página inicial não verificada: resposta HTTP '.(int)wp_remote_retrieve_response_code($response).'. Redirecionamentos não são seguidos.';
            elseif(stripos(wp_remote_retrieve_header($response,'content-type'),'text/html')===false)$report['errors'][]='Página inicial não verificada: a resposta não é HTML.';
            else{$r=self::inspect_html(wp_remote_retrieve_body($response),$url,$url);$report['findings']=$r['findings'];$report['errors']=$r['errors'];}
            $manual=get_option('flm_manual_html','');
            if(is_string($manual)&&trim($manual)!==''){$r=self::inspect_html($manual,$url,'Opção WordPress flm_manual_html');$report['findings']=array_merge($report['findings'],$r['findings']);$report['errors']=array_merge($report['errors'],$r['errors']);}
            $relative='footer-links-manager/footer-links-manager.php';$path=WP_PLUGIN_DIR.'/'.$relative;
            if(is_link($path))$report['errors'][]='O ficheiro conhecido é uma ligação simbólica e não foi seguido.';
            elseif(is_file($path)){
                $size=@filesize($path);
                if($size!==false&&$size<=1048576){$source=@file_get_contents($path);if($source===false)$report['errors'][]='Não foi possível ler o ficheiro conhecido do injetor.';foreach(self::source_findings('plugins/'.$relative,$source) as $message)$report['findings'][]=array('type'=>'injector_source','location'=>'plugins/'.$relative,'reason'=>$message);}
                else $report['errors'][]='O ficheiro conhecido do injetor não pôde ser verificado dentro do limite de 1 MiB.';
            }
            $report['errors']=array_values(array_unique($report['errors']));$report['email_accepted']=false;
            update_option('lnkta_guard_spam_report',$report,false);
            if($report['findings']){
                $details=array('O que foi encontrado: '.count($report['findings']).' sinal(is) de possível spam SEO. Rever os locais e links abaixo.','O que o plugin fez: analisou HTML e código sem os executar. Não removeu conteúdo nem desativou plugins.');
                foreach($report['findings'] as $f){$details[]='Local: '.$f['location'].' — '.$f['reason'];if(isset($f['link_count']))$details[]='Links externos no bloco: '.$f['link_count'].'; domínios: '.implode(', ',$f['domains']);foreach($f['examples']??array() as $e)$details[]='Exemplo: '.$e['url'].' — '.$e['text'];}
                $details[]='Próximo passo: confirmar a origem, desativar o injetor não autorizado e limpar as cópias em cache. Investigar também como foi instalado.';
                $details[]='Relatório: '.admin_url('tools.php?page=lnkta-guard-spam');
                $report['email_accepted']=LNKTA_Guard_Hardening::notice(self::SUBJECT,$details);
            }elseif(!$report['errors'])delete_option('lnkta_guard_last_email_'.hash('sha256',self::SUBJECT));
            update_option('lnkta_guard_spam_report',$report,false);return $report;
        }finally{delete_option('lnkta_guard_spam_lock');}
    }
    public static function page(){
        if(!current_user_can('manage_options'))return;
        if(($_SERVER['REQUEST_METHOD']??'')==='POST'){check_admin_referer('lnkta_guard_spam');self::scan();}
        $r=get_option('lnkta_guard_spam_report',array());
        echo '<div class="wrap"><h1>LNKTA Spam Check</h1><p>Deteta blocos de links externos escondidos, combinações de termos de spam e o injetor de links identificado. Verificação automática da página inicial duas vezes por dia, com limites de tempo e tamanho. Não analisa todas as páginas, JavaScript executado no navegador ou folhas de estilo externas. Não existe análise adicional em cada visita.</p><form method="post">';wp_nonce_field('lnkta_guard_spam');submit_button('Verificar spam agora');echo '</form>';
        if($r){echo '<p>Última verificação: '.esc_html($r['time']).'</p><p>'.esc_html($r['coverage']).'</p>';
            if(!$r['findings'])echo '<p>'.($r['errors']?'Não foram encontrados sinais nos dados analisados, mas a cobertura ficou incompleta.':'Não foram encontrados sinais nas verificações efetuadas. Isto não certifica que o site esteja limpo.').'</p>';
            foreach($r['findings'] as $f){echo '<div class="notice notice-warning inline"><p><strong>'.esc_html($f['location']).'</strong><br>'.esc_html($f['reason']).'</p>';if(isset($f['link_count']))echo '<p>'.esc_html((string)$f['link_count']).' links externos; '.esc_html((string)$f['domain_count']).' domínios.</p>';foreach($f['examples']??array() as $e)echo '<p><code>'.esc_html($e['url']).'</code> — '.esc_html($e['text']).'</p>';echo '</div>';}
            foreach($r['errors'] as $error)echo '<p><strong>Verificação incompleta:</strong> '.esc_html($error).'</p>';
            echo '<p>Email: '.(!empty($r['email_accepted'])?'aceite pelo serviço de envio; chegada à caixa de entrada não verificada.':'não confirmado nesta execução; pode estar repetido, limitado pela quota diária ou ter falhado.').'</p>';
        }
        echo '<p>Os alertas partilham o limite diário de emails do Guard (por defeito, dois). O mesmo sinal não é reenviado enquanto permanecer igual. Nada é removido automaticamente; os resultados podem ter falsos positivos e devem ser revistos.</p></div>';
    }
}
LNKTA_Guard_Spam::boot();
